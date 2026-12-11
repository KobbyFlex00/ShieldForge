"""Scans API + pipeline tests. Network is mocked: scope checks and HTTP fetches are patched or use MockTransport."""
import io
import os
import shutil
import tempfile
import zipfile
from unittest import mock

import httpx
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.accounts.models import AuditLog, Role, User
from apps.projects.models import Project
from sfcore import scope

from . import tasks
from .models import Alert, HeaderAudit, ScanJob, ScanSchedule, ScanToolRun, Vulnerability
from .tools import headers as headers_tool
from .tools import http

PUBLIC = scope.ValidatedTarget(url="http://demo-target:5000", scheme="http", host="demo-target", port=5000,
                               ips=("172.18.0.5",), lab=True)
DEMO_HEADERS = [("Content-Type", "text/html"), ("Set-Cookie", "session=anon-secret; Path=/")]


def fake_fetch(target, lab, **_):
    return http.FetchResult(url=target.url + "/", status=200, headers=DEMO_HEADERS, hops=[target.url])


TEST_SOURCES = tempfile.mkdtemp(prefix="sf-test-sources-")


# Tests must never drive the real ZAP or Semgrep containers, nor touch the real source volume.
@override_settings(ZAP_API_KEY="", SEMGREP_URL="http://127.0.0.1:9", NMAP_URL="http://127.0.0.1:9",
                   SOURCE_ROOT=TEST_SOURCES)
class Base(TestCase):
    @classmethod
    def setUpTestData(cls):
        mk = lambda e, r: User.objects.create_user(email=e, password="Zq8!long-enough-pw", full_name=e, role=r)
        cls.admin, cls.dev, cls.dev2, cls.aud = (mk("a@x.io", Role.ADMIN), mk("d@x.io", Role.DEVELOPER),
                                                 mk("d2@x.io", Role.DEVELOPER), mk("au@x.io", Role.AUDITOR))
        cls.project = Project.objects.create(owner=cls.dev, name="Demo", target_url="http://demo-target:5000",
                                             language="PYTHON", verification_status="LAB_MODE")
        cls.unverified = Project.objects.create(owner=cls.dev, name="Pub", target_url="https://example.com")

    def client_for(self, user):
        c = APIClient()
        c.force_authenticate(user)
        return c

    def setUp(self):
        from django.core.cache import cache
        cache.clear()  # throttle counters (e.g. scan_trigger 10/min) must not leak between tests
        p = mock.patch("apps.scans.services.recheck_scope", return_value=(PUBLIC, ["demo-target"]))
        self.recheck = p.start()
        self.addCleanup(p.stop)
        d = mock.patch.object(tasks.run_scan, "delay")
        self.delay = d.start()
        self.addCleanup(d.stop)

    def trigger(self, user, **body):
        body = {"project": str(self.project.id), "attest": True, **body}
        with self.captureOnCommitCallbacks(execute=True):
            return self.client_for(user).post("/api/v1/scans/trigger/", body, format="json")


class TriggerAccessTests(Base):
    def test_developer_triggers_own_project(self):
        r = self.trigger(self.dev)
        self.assertEqual(r.status_code, 202, r.data)
        self.assertEqual(r.data["status"], "QUEUED")
        # no source code linked, so SAST is left out of the default
        self.assertEqual(sorted(t["tool"] for t in r.data["tool_runs"]), ["HEADERS", "NMAP", "ZAP"])
        self.delay.assert_called_once_with(r.data["id"])
        self.assertTrue(AuditLog.objects.filter(action="SCAN_TRIGGERED", entity_id=r.data["id"]).exists())

    def test_auditor_cannot_trigger(self):
        self.assertEqual(self.trigger(self.aud).status_code, 403)

    def test_other_developer_gets_404(self):
        self.assertEqual(self.trigger(self.dev2).status_code, 404)
        self.assertFalse(ScanJob.objects.exists())

    def test_unverified_project_rejected(self):
        self.assertEqual(self.trigger(self.dev, project=str(self.unverified.id)).status_code, 400)

    def test_scope_recheck_failure_blocks_and_is_audited(self):
        self.recheck.side_effect = scope.ScopeError("Target resolves to a private address, which is not allowed.")
        r = self.trigger(self.dev)
        self.assertEqual(r.status_code, 400)
        self.assertTrue(AuditLog.objects.filter(action="SCAN_BLOCKED", entity_id=self.project.id).exists())
        self.assertFalse(ScanJob.objects.exists())

    def test_one_active_scan_per_project(self):
        self.assertEqual(self.trigger(self.dev).status_code, 202)
        self.assertEqual(self.trigger(self.dev).status_code, 409)

    def test_attest_required(self):
        self.assertEqual(self.trigger(self.dev, attest=False).status_code, 400)

    def test_scan_types_subset_and_deduplicated(self):
        r = self.trigger(self.dev, scan_types=["HEADERS", "HEADERS", "DAST"])
        self.assertEqual(r.data["scan_types"], ["DAST", "HEADERS"])


class ScanVisibilityTests(Base):
    def setUp(self):
        super().setUp()
        self.scan_id = self.trigger(self.dev).data["id"]

    def test_other_developer_cannot_see_scan(self):
        c = self.client_for(self.dev2)
        self.assertEqual(c.get(f"/api/v1/scans/{self.scan_id}/").status_code, 404)
        self.assertEqual(c.get(f"/api/v1/scans/{self.scan_id}/findings/").status_code, 404)
        self.assertEqual(c.get(f"/api/v1/scans/{self.scan_id}/header-audits/").status_code, 404)
        self.assertEqual(c.get("/api/v1/scans/").data["count"], 0)

    def test_auditor_and_admin_can_read(self):
        for u in (self.aud, self.admin):
            self.assertEqual(self.client_for(u).get(f"/api/v1/scans/{self.scan_id}/").status_code, 200)

    def test_unauthenticated_rejected(self):
        self.assertEqual(APIClient().get("/api/v1/scans/").status_code, 401)


class PipelineTests(Base):
    def run_scan(self, **trigger_body):
        scan_id = self.trigger(self.dev, **trigger_body).data["id"]
        with mock.patch.object(http, "fetch", side_effect=fake_fetch):
            tasks.run_scan(scan_id)
        return ScanJob.objects.get(id=scan_id)

    def test_full_scan_is_partial_when_some_tools_fail(self):
        scan = self.run_scan()
        self.assertEqual(scan.status, "PARTIAL")
        runs = dict(scan.tool_runs.values_list("tool", "status"))
        self.assertEqual(runs["HEADERS"], "COMPLETED")
        self.assertEqual({runs[t] for t in ("ZAP", "NMAP")}, {"FAILED"})
        self.assertIn("ZAP is not configured", scan.tool_runs.get(tool="ZAP").error_message)
        cookie = scan.vulnerabilities.get(parameter="session")
        self.assertEqual((cookie.severity, cookie.cwe_id, cookie.source_tools), ("HIGH", "CWE-614", ["HEADERS"]))
        self.assertNotIn("anon-secret", str(cookie.http_evidence))
        self.assertNotIn("anon-secret", str(scan.tool_runs.get(tool="HEADERS").raw_output))
        self.assertEqual(scan.header_audits.count(), 6)
        # 1 HIGH, 2 MEDIUM (CSP, HSTS), 3 LOW
        self.assertEqual(scan.security_score, 100 - 10 - 2 * 4 - 3)

    def test_headers_only_scan_completes(self):
        self.assertEqual(self.run_scan(scan_types=["HEADERS"]).status, "COMPLETED")

    def test_scope_failure_at_scan_start_fails_everything(self):
        scan_id = self.trigger(self.dev).data["id"]
        self.recheck.side_effect = scope.ScopeError("Target resolves to a metadata address, which is not allowed.")
        tasks.run_scan(scan_id)
        scan = ScanJob.objects.get(id=scan_id)
        self.assertEqual(scan.status, "FAILED")
        self.assertIsNone(scan.security_score)
        self.assertTrue(all("Scope re-check failed" in m for m in scan.tool_runs.values_list("error_message", flat=True)))
        self.assertTrue(AuditLog.objects.filter(action="SCAN_BLOCKED", entity_id=scan.id).exists())

    def test_unreachable_target_fails_tool_with_message(self):
        scan_id = self.trigger(self.dev, scan_types=["HEADERS"]).data["id"]
        with mock.patch.object(http, "fetch", side_effect=http.FetchError("Request to x failed: ConnectError")):
            tasks.run_scan(scan_id)
        run = ScanToolRun.objects.get(scan_job_id=scan_id)
        self.assertEqual((run.status, run.error_message), ("FAILED", "Request to x failed: ConnectError"))
        self.assertEqual(ScanJob.objects.get(id=scan_id).status, "FAILED")

    def test_runner_crash_is_generic_and_leaves_no_partial_rows(self):
        scan_id = self.trigger(self.dev, scan_types=["HEADERS"]).data["id"]
        with mock.patch.object(http, "fetch", side_effect=fake_fetch), \
             mock.patch.object(HeaderAudit.objects, "create", side_effect=RuntimeError("db exploded at /secret/path")):
            tasks.run_scan(scan_id)
        run = ScanToolRun.objects.get(scan_job_id=scan_id)
        self.assertEqual(run.error_message, "Internal error in the HEADERS runner.")
        self.assertFalse(Vulnerability.objects.filter(scan_job_id=scan_id).exists())  # rolled back

    def test_task_is_idempotent(self):
        scan = self.run_scan(scan_types=["HEADERS"])
        before = scan.vulnerabilities.count()
        tasks.run_scan(str(scan.id))  # redelivered task: not QUEUED any more, so nothing happens
        self.assertEqual(scan.vulnerabilities.count(), before)

    def test_first_seen_and_false_positive_carry_forward(self):
        first = self.run_scan(scan_types=["HEADERS"])
        first.vulnerabilities.filter(parameter="Referrer-Policy").update(status="FALSE_POSITIVE")
        second = self.run_scan(scan_types=["HEADERS"])
        self.assertTrue(all(v.first_seen_scan_id == first.id for v in second.vulnerabilities.all()))
        self.assertEqual(second.vulnerabilities.get(parameter="Referrer-Policy").status, "FALSE_POSITIVE")
        # FALSE_POSITIVE findings do not count against the score
        self.assertEqual(second.security_score, first.security_score + 1)

    def test_findings_filter_and_ordering(self):
        scan = self.run_scan(scan_types=["HEADERS"])
        c = self.client_for(self.aud)
        sev = [f["severity"] for f in c.get(f"/api/v1/scans/{scan.id}/findings/").data["results"]]
        self.assertEqual(sev[0], "HIGH")
        low = c.get(f"/api/v1/scans/{scan.id}/findings/?severity=low").data["results"]
        self.assertEqual({f["severity"] for f in low}, {"LOW"})


class PinnedFetchTests(TestCase):
    def mock_client(self, handler):
        return lambda: httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)

    def test_connects_to_pinned_ip_with_original_host_header(self):
        seen = {}

        def handler(request):
            seen["host"], seen["header"] = request.url.host, request.headers["host"]
            return httpx.Response(200, headers={"X-Frame-Options": "DENY"})

        target = scope.ValidatedTarget("http://app.example:8080/", "http", "app.example", 8080, ("93.184.216.34",), False)
        result = http.fetch(target, [], client_factory=self.mock_client(handler))
        self.assertEqual(seen, {"host": "93.184.216.34", "header": "app.example:8080"})
        self.assertEqual(result.status, 200)

    def test_redirect_to_metadata_is_blocked(self):
        def handler(request):
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

        target = scope.ValidatedTarget("http://app.example/", "http", "app.example", 80, ("93.184.216.34",), False)
        with self.assertRaisesRegex(http.FetchError, "blocked"):
            http.fetch(target, [], client_factory=self.mock_client(handler))

    def test_redirect_hop_is_revalidated_and_repinned(self):
        calls = []

        def handler(request):
            calls.append((request.url.host, request.headers["host"]))
            if len(calls) == 1:
                return httpx.Response(301, headers={"Location": "https://www.app.example/home"})
            return httpx.Response(200)

        validate = lambda url, **kw: scope.validate_target(url, resolver=lambda h: ["93.184.216.35"], **kw)
        target = scope.ValidatedTarget("http://app.example/", "http", "app.example", 80, ("93.184.216.34",), False)
        result = http.fetch(target, [], validate=validate, client_factory=self.mock_client(handler))
        self.assertEqual(calls, [("93.184.216.34", "app.example"), ("93.184.216.35", "www.app.example")])
        self.assertEqual(result.url, "https://www.app.example/home")

    def test_redirect_loop_stops(self):
        handler = lambda request: httpx.Response(302, headers={"Location": "/again"})
        validate = lambda url, **kw: scope.validate_target(url, resolver=lambda h: ["93.184.216.34"], **kw)
        target = scope.ValidatedTarget("http://app.example/", "http", "app.example", 80, ("93.184.216.34",), False)
        with self.assertRaisesRegex(http.FetchError, "redirects"):
            http.fetch(target, [], validate=validate, client_factory=self.mock_client(handler))

    def test_redact(self):
        out = headers_tool.redact([("Set-Cookie", "sid=topsecret; HttpOnly"), ("Server", "x")])
        self.assertEqual(out, [["Set-Cookie", "sid=<redacted>; HttpOnly"], ["Server", "x"]])


class FakeZap:
    """In-memory stand-in for the ZAP REST API (records calls; spider/ascan finish immediately)."""

    def __init__(self, ascan_status=100, alerts=None):
        self.calls, self.rules, self.ascan_status = [], [], ascan_status
        self.alerts = alerts if alerts is not None else [
            {"pluginId": "40018", "alert": "SQL Injection - SQLite", "risk": "High", "confidence": "Medium",
             "cweid": "89", "url": "http://demo-target:5000/login", "param": "username", "method": "POST",
             "messageId": "5", "attack": "'", "tags": {"OWASP_2021_A03": "x"}},
            {"pluginId": "10010", "alert": "Cookie No HttpOnly Flag", "risk": "Low", "confidence": "Medium",
             "cweid": "1004", "url": "http://demo-target:5000/", "param": "session", "messageId": "1"},
        ]

    def __call__(self, request):
        op = request.url.path.strip("/").split("/", 1)[1]  # JSON/<op>/ -> <op>
        q = dict(request.url.params)
        self.calls.append((op, q))
        data = {
            "core/action/newSession": {"Result": "OK"},
            "network/view/getRateLimitRules": {"getRateLimitRules": [{"description": d} for d in self.rules]},
            "context/action/newContext": {"contextId": "3"},
            "spider/action/scan": {"scan": "0"}, "spider/view/status": {"status": "100"},
            "spider/view/results": {"results": ["http://demo-target:5000/", "http://demo-target:5000/login"]},
            "pscan/view/recordsToScan": {"recordsToScan": "0"},
            "ascan/action/scan": {"scan": "1"}, "ascan/view/status": {"status": str(self.ascan_status)},
            "core/view/alerts": {"alerts": self.alerts if q.get("start") == "0" else []},
            "core/view/message": {"message": {"requestHeader": "POST /login HTTP/1.1\r\nCookie: session=secretval",
                                              "responseHeader": "HTTP/1.1 500 INTERNAL SERVER ERROR"}},
        }.get(op, {"Result": "OK"})
        if op == "network/action/addRateLimitRule":
            self.rules.append(q["description"])
        if op == "network/action/removeRateLimitRule":
            self.rules.remove(q["description"])
        return httpx.Response(200, json=data)

    def ops(self):
        return [op for op, _ in self.calls]


@mock.patch("apps.scans.tools.zap.sleep", lambda s: None)
class ZapRunnerTests(Base):
    def make_scan(self, types=("DAST", "HEADERS")):
        from . import services
        scan = services.create_scan(self.project, self.dev, list(types))
        return scan, services.previous_index(scan)

    def run_zap(self, fake, scan_types=("DAST", "HEADERS")):
        from .tools import zap
        scan, prev = self.make_scan(scan_types)
        factory = lambda: httpx.Client(base_url="http://zap:8080", transport=httpx.MockTransport(fake))
        raw = zap.run(run=None, scan=scan, target=PUBLIC, lab=[], prev_index=prev, client_factory=factory)
        return scan, raw

    def test_full_flow_records_findings_with_safety_controls(self):
        fake = FakeZap()
        scan, raw = self.run_zap(fake)
        ops = fake.ops()
        self.assertEqual(ops[0], "core/action/newSession")  # fresh session: no alerts from earlier scans
        self.assertLess(ops.index("network/action/addRateLimitRule"), ops.index("spider/action/scan"))
        self.assertLess(ops.index("spider/action/scan"), ops.index("ascan/action/scan"))
        self.assertEqual(fake.rules, [])  # rate-limit rule removed afterwards
        params = dict(fake.calls)
        self.assertEqual(params["spider/action/scan"]["contextName"], f"sf-{scan.id}")
        self.assertEqual(params["spider/action/scan"]["subtreeOnly"], "true")
        self.assertEqual(params["ascan/action/scan"]["contextId"], "3")
        self.assertEqual(params["context/action/includeInContext"]["regex"], r"^http://demo\-target:5000(?:[/?#].*)?$")
        self.assertEqual(params["network/action/addRateLimitRule"]["matchString"], "demo-target")
        for opt in ("spider/action/setOptionMaxDuration", "ascan/action/setOptionMaxScanDurationInMins",
                    "ascan/action/setOptionThreadPerHost"):
            self.assertIn(opt, ops)
        sqli = scan.vulnerabilities.get(cwe_id="CWE-89")
        self.assertEqual((sqli.severity, sqli.parameter, sqli.source_tools, sqli.language), ("HIGH", "username", ["ZAP"], "PYTHON"))
        self.assertNotIn("secretval", str(sqli.http_evidence))
        # Cookie alert is left to the HEADERS tool when it is part of the scan
        self.assertFalse(scan.vulnerabilities.filter(cwe_id="CWE-1004").exists())
        self.assertEqual((raw["alerts_total"], raw["findings_recorded"], raw["spider"]["urls_found"]), (2, 1, 2))

    def test_cookie_alert_kept_when_headers_tool_not_selected(self):
        scan, _ = self.run_zap(FakeZap(), scan_types=("DAST",))
        self.assertTrue(scan.vulnerabilities.filter(cwe_id="CWE-1004").exists())

    def test_stale_rate_limit_rules_are_cleaned(self):
        fake = FakeZap()
        fake.rules = ["sf-old-crashed-scan", "someone-else"]
        self.run_zap(fake)
        self.assertEqual(fake.rules, ["someone-else"])

    def test_ascan_over_budget_is_stopped(self):
        from .tools import zap
        fake = FakeZap(ascan_status=40)
        clock = iter(range(0, 10**6, 1000))  # every reading jumps 1000 s
        with mock.patch.object(zap.time, "monotonic", lambda: next(clock)):
            scan, raw = self.run_zap(fake)
        self.assertIn("ascan/action/stop", fake.ops())
        self.assertEqual(raw["active_scan"], {"percent": 40, "completed": False})

    def test_unreachable_or_wrong_key_is_a_clean_tool_error(self):
        from .services import ToolError
        def refuse(request):
            raise httpx.RemoteProtocolError("Server disconnected without sending a response.")
        with self.assertRaisesRegex(ToolError, "not reachable or rejected the API key"):
            self.run_zap(refuse)

    def test_busy_lock_is_a_clean_tool_error(self):
        from django.core.cache import cache
        from .services import ToolError
        from .tools import zap
        cache.set(zap.LOCK_KEY, "other-scan", 60)
        try:
            with mock.patch.object(zap, "LOCK_WAIT", 0), self.assertRaisesRegex(ToolError, "busy"):
                self.run_zap(FakeZap())
        finally:
            cache.delete(zap.LOCK_KEY)

    def test_lock_released_after_run(self):
        from django.core.cache import cache
        from .tools import zap
        self.run_zap(FakeZap())
        self.assertIsNone(cache.get(zap.LOCK_KEY))

    def test_context_regex_does_not_match_lookalike_hosts(self):
        import re
        from .tools.zap import context_regex
        rx = re.compile(context_regex("http://demo-target:5000"))
        self.assertTrue(rx.match("http://demo-target:5000/login?x=1"))
        self.assertTrue(rx.match("http://demo-target:5000"))
        for bad in ("http://demo-target:50001/", "http://demo-target:5000.evil.com/", "http://evil.com/?u=http://demo-target:5000"):
            self.assertIsNone(rx.match(bad), bad)


# ---------------------------------------------------------------------------------------------- Batch 3
DEMO_APP = '''from flask import Flask, make_response, request
app = Flask(__name__)


@app.route("/")
def index():
    resp = make_response("hi")
    resp.set_cookie("session", "x")
    return resp


@app.route("/login", methods=["GET", "POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    query = "SELECT id FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    row = db.execute(query).fetchone()
    resp = make_response("Welcome, " + username)
    resp.set_cookie("session", "uid")
    return resp


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return "<p>Results for " + q + "</p>"
'''


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def upload_file(data, name="src.zip"):
    from django.core.files.uploadedfile import SimpleUploadedFile
    return SimpleUploadedFile(name, data, content_type="application/zip")


def semgrep_result(rule, cwe, sev, line, shortname, path="app.py"):
    return {"check_id": f"rules.{rule}", "path": path, "start": {"line": line}, "end": {"line": line},
            "extra": {"severity": sev, "message": f"{shortname} message", "lines": "requires login",
                      "metadata": {"cwe": [f"{cwe}: x"], "owasp": ["A03:2021 - Injection"], "confidence": "HIGH",
                                   "shortname": shortname}}}


# Line numbers match DEMO_APP: set_cookie 8 (index), sqli 17, xss 18 (login), cookie 19, xss 26 (search)
DEMO_RESULTS = [
    semgrep_result("sf-python-insecure-cookie", "CWE-614", "WARNING", 8, "Insecure Cookie"),
    semgrep_result("sf-python-sqli", "CWE-89", "ERROR", 17, "SQL Injection"),
    semgrep_result("sf-python-xss", "CWE-79", "ERROR", 18, "Cross-Site Scripting"),
    semgrep_result("sf-python-insecure-cookie", "CWE-614", "WARNING", 19, "Insecure Cookie"),
    semgrep_result("sf-python-xss", "CWE-79", "ERROR", 26, "Cross-Site Scripting"),
]


def fake_semgrep(results=DEMO_RESULTS, status=200, seen=None):
    def handler(request):
        import json
        if seen is not None:
            seen.append(json.loads(request.content))
        body = {"version": "1.188.0", "results": results, "errors": [], "scanned": 1} if status == 200 else {"error": "boom"}
        return httpx.Response(status, json=body)
    return lambda: httpx.Client(base_url="http://semgrep:8090", transport=httpx.MockTransport(handler))


class SourceUploadTests(Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(shutil.rmtree, os.path.join(TEST_SOURCES, str(self.project.id)), True)

    def upload(self, user, data, project=None):
        return self.client_for(user).post(f"/api/v1/projects/{(project or self.project).id}/source/",
                                          {"archive": upload_file(data)}, format="multipart")

    def test_owner_uploads_zip_and_sast_becomes_default(self):
        r = self.upload(self.dev, zip_bytes([("demo/app.py", DEMO_APP), ("demo/node_modules/x.js", "1")]))
        self.assertEqual(r.status_code, 200, r.data)
        self.assertEqual((r.data["repo_type"], r.data["repo_location"]), ("ZIP", "upload:src.zip"))
        self.assertTrue(os.path.isfile(os.path.join(TEST_SOURCES, str(self.project.id), "current", "demo", "app.py")))
        self.assertTrue(AuditLog.objects.filter(action="SOURCE_UPLOADED", entity_id=self.project.id).exists())
        tools = sorted(t["tool"] for t in self.trigger(self.dev).data["tool_runs"])
        self.assertEqual(tools, ["HEADERS", "NMAP", "SEMGREP", "ZAP"])

    def test_access_control(self):
        data = zip_bytes([("app.py", "x")])
        self.assertEqual(self.upload(self.aud, data).status_code, 403)
        self.assertEqual(self.upload(self.dev2, data).status_code, 404)
        self.assertEqual(self.upload(self.admin, data).status_code, 200)

    def test_zip_slip_rejected_and_current_source_kept(self):
        self.assertEqual(self.upload(self.dev, zip_bytes([("app.py", "good")])).status_code, 200)
        r = self.upload(self.dev, zip_bytes([("ok.py", "1"), ("../../../etc/cron.d/x", "pwn")]))
        self.assertEqual(r.status_code, 400)
        self.assertIn("traversal", str(r.data["archive"]))
        with open(os.path.join(TEST_SOURCES, str(self.project.id), "current", "app.py")) as fh:
            self.assertEqual(fh.read(), "good")  # a bad upload never damages the current source
        self.assertTrue(AuditLog.objects.filter(action="SOURCE_REJECTED").exists())
        self.assertEqual(self.upload(self.dev, b"not a zip").status_code, 400)

    def test_size_limit(self):
        with override_settings(ZIP_MAX_BYTES=100):
            self.assertEqual(self.upload(self.dev, zip_bytes([("a.py", "x" * 500)])).status_code, 413)

    def test_upload_refused_while_scanning(self):
        self.trigger(self.dev)
        self.assertEqual(self.upload(self.dev, zip_bytes([("app.py", "x")])).status_code, 409)

    def test_explicit_sast_without_source_is_400(self):
        r = self.trigger(self.dev, scan_types=["SAST"])
        self.assertEqual(r.status_code, 400)
        self.assertIn("source code", str(r.data["scan_types"]))


class SourceFixture(Base):
    """Demo app source installed as a ZIP, plus helpers that run the pipeline with fake ZAP/Semgrep."""

    def setUp(self):
        super().setUp()
        from apps.projects import source
        source.install_zip(self.project.id, io.BytesIO(zip_bytes([("app.py", DEMO_APP)])))
        Project.objects.filter(id=self.project.id).update(repo_type="ZIP")
        self.project.refresh_from_db()
        self.addCleanup(shutil.rmtree, os.path.join(TEST_SOURCES, str(self.project.id)), True)

    def run_pipeline(self, zap_alerts, results=DEMO_RESULTS, types=("DAST", "SAST", "HEADERS")):
        scan_id = self.trigger(self.dev, scan_types=list(types)).data["id"]
        return self.run_mocked(scan_id, zap_alerts, results)

    def run_mocked(self, scan_id, zap_alerts, results=DEMO_RESULTS):
        from .tools import semgrep, zap
        zap_factory = lambda: httpx.Client(base_url="http://zap:8080", transport=httpx.MockTransport(FakeZap(alerts=zap_alerts)))
        orig_zap, orig_sg = zap.run, semgrep.run
        with mock.patch.object(http, "fetch", side_effect=fake_fetch), \
             mock.patch("apps.scans.tools.zap.sleep", lambda s: None), \
             mock.patch.dict(tasks.RUNNERS, {"ZAP": lambda **kw: orig_zap(client_factory=zap_factory, **kw),
                                             "SEMGREP": lambda **kw: orig_sg(client_factory=fake_semgrep(results), **kw)}):
            tasks.run_scan(scan_id)
        return ScanJob.objects.get(id=scan_id)

    ZAP_ALERTS = [
        {"pluginId": "40018", "alert": "SQL Injection", "risk": "High", "confidence": "Medium", "cweid": "89",
         "url": "http://demo-target:5000/login", "param": "username", "messageId": "1"},
        {"pluginId": "40018", "alert": "SQL Injection", "risk": "High", "confidence": "Medium", "cweid": "89",
         "url": "http://demo-target:5000/login", "param": "password", "messageId": "1"},
        {"pluginId": "40012", "alert": "Cross Site Scripting (Reflected)", "risk": "High", "confidence": "Medium",
         "cweid": "79", "url": "http://demo-target:5000/search?q=%3Cscript%3E", "param": "q", "messageId": "2"},
        {"pluginId": "10202", "alert": "Absence of Anti-CSRF Tokens", "risk": "Medium", "confidence": "Low",
         "cweid": "352", "url": "http://demo-target:5000/login", "param": "", "messageId": "3"},
    ]


class SemgrepAndCorrelationTests(SourceFixture):
    def test_dast_and_sast_correlate_to_critical(self):
        scan = self.run_pipeline(self.ZAP_ALERTS)
        self.assertEqual(scan.status, "COMPLETED")
        sqli = scan.vulnerabilities.filter(cwe_id="CWE-89", source_tools=["SEMGREP", "ZAP"])
        self.assertEqual(sorted(sqli.values_list("parameter", flat=True)), ["password", "username"])
        for v in sqli:
            self.assertEqual((v.severity, v.confidence, v.file_path, v.line_number), ("CRITICAL", "VERIFIED_CORRELATED", "app.py", 17))
            self.assertIn("db.execute(query)", v.vulnerable_snippet)
            self.assertIn("SQL Injection message", v.remediation_guidance)
        xss = scan.vulnerabilities.get(cwe_id="CWE-79", parameter="q")
        self.assertEqual((xss.severity, xss.line_number), ("CRITICAL", 26))  # the search() sink, not login()'s
        # The HEADERS cookie finding on "/" correlates with the set_cookie in index()
        cookie = scan.vulnerabilities.get(cwe_id="CWE-614", parameter="session")
        self.assertEqual((cookie.severity, cookie.line_number, cookie.source_tools), ("CRITICAL", 8, ["HEADERS", "SEMGREP"]))
        # CSRF has no SAST counterpart: unchanged
        self.assertEqual(scan.vulnerabilities.get(cwe_id="CWE-352").confidence, "MEDIUM")
        # Unconsumed SAST findings recorded once per (CWE, file): the login() XSS and the login() cookie
        sast_only = scan.vulnerabilities.filter(source_tools=["SEMGREP"])
        self.assertEqual(sorted((v.cwe_id, v.line_number, v.severity) for v in sast_only),
                         [("CWE-614", 19, "MEDIUM"), ("CWE-79", 18, "HIGH")])
        run = scan.tool_runs.get(tool="SEMGREP")
        self.assertEqual(run.raw_output["correlation"], {"correlated": 4, "sast_recorded": 2, "enabled": True})

    def test_correlation_is_idempotent(self):
        from . import services
        scan = self.run_pipeline(self.ZAP_ALERTS)
        before = scan.vulnerabilities.count()
        services.correlate_and_record(scan, services.previous_index(scan))
        self.assertEqual(scan.vulnerabilities.count(), before)

    def test_rescan_keeps_first_seen_for_correlated_findings(self):
        first = self.run_pipeline(self.ZAP_ALERTS)
        second = self.run_pipeline(self.ZAP_ALERTS)
        self.assertTrue(all(v.first_seen_scan_id == first.id for v in second.vulnerabilities.all()))
        self.assertEqual(set(first.vulnerabilities.values_list("fingerprint", flat=True)),
                         set(second.vulnerabilities.values_list("fingerprint", flat=True)))

    def test_sast_only_scan_records_deduplicated_findings(self):
        scan = self.run_pipeline([], types=("SAST",))
        self.assertEqual(scan.status, "COMPLETED")
        self.assertEqual(sorted((v.cwe_id, v.line_number) for v in scan.vulnerabilities.all()),
                         [("CWE-614", 8), ("CWE-79", 18), ("CWE-89", 17)])

    def test_correlation_crash_still_records_sast(self):
        from . import services
        with mock.patch.object(services, "_resolver", side_effect=RuntimeError("bad ast")):
            scan = self.run_pipeline(self.ZAP_ALERTS)
        self.assertEqual(scan.vulnerabilities.filter(source_tools=["SEMGREP"]).count(), 3)
        self.assertFalse(scan.vulnerabilities.filter(confidence="VERIFIED_CORRELATED").exists())

    def test_runner_errors_are_clean(self):
        from .services import ToolError
        from .tools import semgrep
        scan = ScanJob.objects.create(project=self.project, scan_types=["SAST"])
        with self.assertRaisesRegex(ToolError, "Semgrep failed: boom"):
            semgrep.run(run=None, scan=scan, client_factory=fake_semgrep(status=502))
        def refuse(request):
            raise httpx.ConnectError("refused")
        with self.assertRaisesRegex(ToolError, "not reachable"):
            semgrep.run(run=None, scan=scan, client_factory=lambda: httpx.Client(transport=httpx.MockTransport(refuse)))

    def test_runner_sends_only_the_workspace_path(self):
        from .tools import semgrep
        seen = []
        scan = ScanJob.objects.create(project=self.project, scan_types=["SAST"])
        raw = semgrep.run(run=None, scan=scan, client_factory=fake_semgrep(seen=seen))
        self.assertEqual(seen, [{"workspace": f"{self.project.id}/current"}])
        self.assertEqual(len(raw["findings"]), 5)
        self.assertNotIn("requires login", raw["findings"][1]["vulnerable_snippet"])


class GitCloneTests(Base):
    def test_disallowed_urls_rejected_before_running_git(self):
        from apps.projects import source
        with mock.patch.object(source.subprocess, "run") as run:
            for url in ("http://github.com/a/b", "https://evil.example/a/b", "https://user:pw@github.com/a/b",
                        "https://github.com:8443/a/b", "file:///etc", "ssh://git@github.com/a/b"):
                with self.assertRaises(source.SourceError, msg=url):
                    source.clone_git(self.project.id, "s1", url)
            run.assert_not_called()

    def test_clone_command_is_locked_down(self):
        from apps.projects import source
        def fake_run(cmd, env, **kw):
            dest = cmd[-1]
            os.makedirs(os.path.join(dest, ".git"))
            with open(os.path.join(dest, "app.py"), "w") as fh:
                fh.write("x")
            fake_run.cmd, fake_run.env, fake_run.kw = cmd, env, kw
            return mock.Mock(returncode=0, stderr="")
        with mock.patch.object(source.subprocess, "run", side_effect=fake_run):
            rel = source.clone_git(self.project.id, "s1", "https://github.com/acme/app")
        self.addCleanup(source.remove_scan_workspace, rel)
        cmd = " ".join(fake_run.cmd)
        for flag in ("protocol.allow=never", "protocol.https.allow=always", "http.followRedirects=false",
                     "core.symlinks=false", "--depth 1", "--no-recurse-submodules", "-- https://github.com/acme/app"):
            self.assertIn(flag, cmd)
        self.assertEqual(fake_run.env["GIT_TERMINAL_PROMPT"], "0")
        self.assertIn("timeout", fake_run.kw)
        self.assertFalse(os.path.exists(os.path.join(source.abs_path(rel), ".git")))  # history removed

    def test_failed_clone_is_a_clean_error_and_cleans_up(self):
        from apps.projects import source
        with mock.patch.object(source.subprocess, "run", return_value=mock.Mock(returncode=128,
                               stderr="fatal: could not read Username for 'https://github.com'")):
            with self.assertRaisesRegex(source.SourceError, "is the repository public"):
                source.clone_git(self.project.id, "s2", "https://github.com/acme/private")
        self.assertFalse(os.path.exists(source.abs_path(f"{self.project.id}/scan-s2")))


# ---------------------------------------------------------------------------------------------- Batch 4
NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun><host><ports>
<port protocol="tcp" portid="5000"><state state="open"/><service name="http" product="Werkzeug httpd" version="3.1.9"/></port>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>
</ports></host></nmaprun>"""


def fake_nmap(xml=NMAP_XML, status=200, seen=None):
    def handler(request):
        import json
        if seen is not None:
            seen.append(json.loads(request.content))
        body = {"xml": xml, "command": "nmap -sT ..."} if status == 200 else {"error": "Nmap exited with code 1."}
        return httpx.Response(status, json=body)
    return lambda: httpx.Client(base_url="http://nmap-ctl:8091", transport=httpx.MockTransport(handler))


class NmapRunnerTests(Base):
    def run_nmap(self, **kw):
        from . import services
        from .tools import nmap
        # created finished, so repeated calls do not trip the one-active-scan constraint
        scan = ScanJob.objects.create(project=self.project, scan_types=["NMAP"], status="COMPLETED")
        raw = nmap.run(run=None, scan=scan, target=PUBLIC, prev_index=services.previous_index(scan), **kw)
        return scan, raw

    def test_sends_only_the_pinned_ip_and_records_services(self):
        seen = []
        scan, raw = self.run_nmap(client_factory=fake_nmap(seen=seen))
        self.assertEqual(seen[0]["ip"], "172.18.0.5")  # the scope-checked address, never a hostname
        self.assertIn(5000, seen[0]["ports"])          # the target's own port is always scanned
        self.assertEqual(sorted(scan.services.values_list("port", "service_name")), [(5000, "http"), (6379, "redis")])
        redis = scan.vulnerabilities.get(parameter="6379/tcp")
        self.assertEqual((redis.severity, redis.cwe_id, redis.source_tools), ("MEDIUM", "CWE-284", ["NMAP"]))
        self.assertEqual(scan.vulnerabilities.get(parameter="5000/tcp").severity, "INFO")
        self.assertEqual(raw["open_ports"][0]["service"], "http")

    def test_errors_are_clean(self):
        from .services import ToolError
        with self.assertRaisesRegex(ToolError, "Nmap failed: Nmap exited"):
            self.run_nmap(client_factory=fake_nmap(status=502))
        with self.assertRaisesRegex(ToolError, "not valid XML"):
            self.run_nmap(client_factory=fake_nmap(xml="<nmaprun"))
        def refuse(request):
            raise httpx.ConnectError("refused")
        with self.assertRaisesRegex(ToolError, "not reachable"):
            self.run_nmap(client_factory=lambda: httpx.Client(transport=httpx.MockTransport(refuse)))

    def test_full_scan_completes_and_services_endpoint(self):
        from .tools import nmap
        scan_id = self.trigger(self.dev, scan_types=["HEADERS", "NMAP"]).data["id"]
        orig = nmap.run
        with mock.patch.object(http, "fetch", side_effect=fake_fetch), \
             mock.patch.dict(tasks.RUNNERS, {"NMAP": lambda **kw: orig(client_factory=fake_nmap(), **kw)}):
            tasks.run_scan(scan_id)
        self.assertEqual(ScanJob.objects.get(id=scan_id).status, "COMPLETED")
        r = self.client_for(self.aud).get(f"/api/v1/scans/{scan_id}/services/")
        self.assertEqual([(s["port"], s["service_version"]) for s in r.data["results"]],
                         [(5000, "Werkzeug httpd 3.1.9"), (6379, "")])
        self.assertEqual(self.client_for(self.dev2).get(f"/api/v1/scans/{scan_id}/services/").status_code, 404)

    def test_nmap_findings_never_correlate(self):
        """A tcp:// endpoint normalizes to "/" but must not be matched against route handlers."""
        from . import services
        scan, _ = self.run_nmap(client_factory=fake_nmap())
        dast = [v for v in scan.vulnerabilities.all() if set(v.source_tools) & {"ZAP", "HEADERS"}]
        self.assertEqual(dast, [])


# ---------------------------------------------------------------------------------------------- Phase 3 batch 1
class PatchGenerationTests(SourceFixture):
    """Runs the real pipeline (fake ZAP + Semgrep transports) and checks the attached patches."""

    def setUp(self):
        super().setUp()
        from django.core.management import call_command
        call_command("seed_templates", verbosity=0)

    def test_patches_attached_to_supported_findings(self):
        scan = self.run_pipeline(self.ZAP_ALERTS)
        sqli = scan.vulnerabilities.get(cwe_id="CWE-89", parameter="username")
        self.assertIn("--- a/app.py\n+++ b/app.py\n", sqli.remediation_patch)
        # DEMO_APP does not import sqlite3, so the driver-neutral %s placeholder style is used
        self.assertIn('+    query = "SELECT id FROM users WHERE username = %s AND password = %s"', sqli.remediation_patch)
        self.assertIn("+    row = db.execute(query, (username, password)).fetchone()", sqli.remediation_patch)
        self.assertTrue(sqli.remediation_guidance.startswith("Auto-generated patch: Builds the SQL text"))
        xss = scan.vulnerabilities.get(cwe_id="CWE-79", parameter="q")
        self.assertIn('+    return "<p>Results for " + html.escape(q) + "</p>"', xss.remediation_patch)
        self.assertIn("+import html", xss.remediation_patch)
        cookie = scan.vulnerabilities.get(cwe_id="CWE-614", parameter="session")
        self.assertIn('secure=True, httponly=True, samesite="Lax")', cookie.remediation_patch)
        # SAST-only findings are patched too
        self.assertIn("html.escape(username)", scan.vulnerabilities.get(cwe_id="CWE-79", line_number=18).remediation_patch)
        # Findings without a source location never get a patch (Doc 02 s.6)
        self.assertIsNone(scan.vulnerabilities.get(cwe_id="CWE-352").remediation_patch)
        r = self.client_for(self.aud).get(f"/api/v1/scans/{scan.id}/findings/?severity=critical")
        self.assertTrue(all(f["remediation_patch"] for f in r.data["results"]))

    def test_unsupported_shape_gets_template_guidance_not_a_patch(self):
        odd = [semgrep_result("sf-python-sqli", "CWE-89", "ERROR", 10, "SQL Injection")]  # line 10: no execute()
        scan = self.run_pipeline([], results=odd, types=("SAST",))
        v = scan.vulnerabilities.get(cwe_id="CWE-89")
        self.assertIsNone(v.remediation_patch)
        self.assertIn("No automatic patch for this code shape. Secure pattern (Use parameterized queries)",
                      v.remediation_guidance)

    def test_patch_crash_does_not_fail_the_scan(self):
        from sfcore import patcher
        with mock.patch.object(patcher, "generate", side_effect=RuntimeError("boom")):
            scan = self.run_pipeline(self.ZAP_ALERTS)
        self.assertEqual(scan.status, "COMPLETED")
        self.assertFalse(scan.vulnerabilities.exclude(remediation_patch=None).exists())


# ---------------------------------------------------------------------------------------------- Phase 3 batch 2
class TriageAndRescanTests(SourceFixture):
    """Doc 03 phase 5: claim a fix, re-scan, and let only the worker set VERIFIED_FIXED."""

    def setUp(self):
        super().setUp()
        self.scan = self.run_pipeline(self.ZAP_ALERTS)
        self.sqli = self.scan.vulnerabilities.get(cwe_id="CWE-89", parameter="username")  # ZAP + SEMGREP

    def set_status(self, user, finding, status, **extra):
        return self.client_for(user).patch(f"/api/v1/findings/{finding.id}/status/", {"status": status, **extra},
                                           format="json")

    def rescan(self, user, finding):
        with self.captureOnCommitCallbacks(execute=True):
            return self.client_for(user).post(f"/api/v1/findings/{finding.id}/rescan/")

    def test_finding_detail_visibility(self):
        url = f"/api/v1/findings/{self.sqli.id}/"
        for u in (self.dev, self.admin, self.aud):
            self.assertEqual(self.client_for(u).get(url).status_code, 200)
        self.assertEqual(self.client_for(self.dev2).get(url).status_code, 404)  # not their project
        self.assertEqual(self.set_status(self.dev2, self.sqli, "FIX_CLAIMED").status_code, 404)
        self.assertEqual(self.rescan(self.dev2, self.sqli).status_code, 404)

    def test_status_changes_are_role_checked_audited_and_rescored(self):
        self.assertEqual(self.scan.security_score, 0)
        self.assertEqual(self.set_status(self.aud, self.sqli, "FIX_CLAIMED").status_code, 403)
        r = self.set_status(self.dev, self.sqli, "VERIFIED_FIXED")
        self.assertEqual(r.status_code, 400)
        self.assertIn("only by a re-scan", str(r.data))
        self.assertEqual(self.set_status(self.dev, self.sqli, "BOGUS").status_code, 400)
        r = self.set_status(self.dev, self.sqli, "FIX_CLAIMED", note="parameterized the query")
        self.assertEqual((r.status_code, r.data["status"]), (200, "FIX_CLAIMED"))
        log = AuditLog.objects.filter(action="FINDING_STATUS_CHANGED").get()
        self.assertEqual((log.user, log.details["status_before"], log.details["status_after"], log.details["note"]),
                         (self.dev, "OPEN", "FIX_CLAIMED", "parameterized the query"))
        # every non-INFO finding marked a false positive: the score recovers (FIX_CLAIMED still counts)
        for v in self.scan.vulnerabilities.exclude(severity="INFO").exclude(id=self.sqli.id):
            self.assertEqual(self.set_status(self.admin, v, "FALSE_POSITIVE").status_code, 200)
        self.scan.refresh_from_db()
        self.assertEqual(self.scan.security_score, 75)  # only the FIX_CLAIMED CRITICAL is left: 100 - 25
        self.assertEqual(self.set_status(self.dev, self.sqli, "FIX_CLAIMED").status_code, 200)  # no-op
        self.assertEqual(AuditLog.objects.filter(action="FINDING_STATUS_CHANGED", entity_id=self.sqli.id).count(), 1)

    def test_rescan_requires_a_fix_claim_and_runs_only_the_reporting_tools(self):
        self.assertEqual(self.rescan(self.dev, self.sqli).status_code, 409)
        self.set_status(self.dev, self.sqli, "FIX_CLAIMED")
        self.assertEqual(self.rescan(self.aud, self.sqli).status_code, 403)
        r = self.rescan(self.dev, self.sqli)
        self.assertEqual(r.status_code, 202)
        self.assertEqual((r.data["scan_kind"], str(r.data["rescan_finding"])), ("RESCAN", str(self.sqli.id)))
        self.assertEqual(sorted(t["tool"] for t in r.data["tool_runs"]), ["SEMGREP", "ZAP"])
        self.assertTrue(AuditLog.objects.filter(action="RESCAN_TRIGGERED").exists())
        # while it runs: no second scan, and the claim cannot be flipped under the worker
        self.assertEqual(self.rescan(self.dev, self.sqli).status_code, 409)
        self.assertEqual(self.set_status(self.dev, self.sqli, "OPEN").status_code, 409)

    def claim_and_rescan(self, finding, zap_alerts, results):
        self.set_status(self.dev, finding, "FIX_CLAIMED")
        scan_id = self.rescan(self.dev, finding).data["id"]
        rescan = self.run_mocked(scan_id, zap_alerts, results)
        finding.refresh_from_db()
        return rescan

    def test_fixed_code_becomes_verified_fixed(self):
        fixed_zap = [a for a in self.ZAP_ALERTS if a["cweid"] != "89"]
        fixed_sg = [r for r in DEMO_RESULTS if "sqli" not in r["check_id"]]
        rescan = self.claim_and_rescan(self.sqli, fixed_zap, fixed_sg)
        self.assertEqual(rescan.status, "COMPLETED")
        self.assertIsNone(rescan.security_score)  # targeted re-scans get no score
        self.assertEqual(self.sqli.status, "VERIFIED_FIXED")
        self.assertEqual(self.sqli.verified_fixed_scan_id, rescan.id)
        self.assertIsNone(self.sqli.status_changed_by)
        log = AuditLog.objects.get(action="FINDING_VERIFIED_FIXED")
        self.assertEqual((log.details["outcome"], log.details["set_by"]), ("ABSENT", "re-scan worker"))
        # verified fixed is final for clients
        self.assertEqual(self.set_status(self.dev, self.sqli, "OPEN").status_code, 409)
        # the next full scan uses the last FULL scan as its baseline, not the targeted re-scan
        from . import services
        nxt = services.create_scan(self.project, self.dev, ["HEADERS"])
        self.assertTrue(any(f.id == self.sqli.id for f in services.previous_index(nxt).findings))

    def test_still_vulnerable_reopens(self):
        self.claim_and_rescan(self.sqli, self.ZAP_ALERTS, DEMO_RESULTS)
        self.assertEqual(self.sqli.status, "OPEN")
        self.assertEqual(AuditLog.objects.get(action="FINDING_REOPENED").details["outcome"], "PRESENT")

    def test_failed_tool_is_inconclusive_and_never_verifies(self):
        self.set_status(self.dev, self.sqli, "FIX_CLAIMED")
        scan_id = self.rescan(self.dev, self.sqli).data["id"]
        boom = mock.Mock(side_effect=services_tool_error())
        with mock.patch.dict(tasks.RUNNERS, {"SEMGREP": boom}):
            from .tools import zap
            orig = zap.run
            zap_factory = lambda: httpx.Client(base_url="http://zap:8080",
                                               transport=httpx.MockTransport(FakeZap(alerts=[])))
            with mock.patch("apps.scans.tools.zap.sleep", lambda s: None), \
                 mock.patch.dict(tasks.RUNNERS, {"ZAP": lambda **kw: orig(client_factory=zap_factory, **kw)}):
                tasks.run_scan(scan_id)
        self.sqli.refresh_from_db()
        self.assertEqual(ScanJob.objects.get(id=scan_id).status, "PARTIAL")
        self.assertEqual(self.sqli.status, "FIX_CLAIMED")  # ZAP saw nothing, but Semgrep did not run
        self.assertEqual(AuditLog.objects.get(action="RESCAN_INCONCLUSIVE").details["outcome"], "UNKNOWN")

    def test_rescan_of_code_finding_needs_source(self):
        sast_only = self.scan.vulnerabilities.get(cwe_id="CWE-79", line_number=18)
        self.set_status(self.dev, sast_only, "FIX_CLAIMED")
        from apps.projects import source
        source.remove_project_sources(self.project.id)
        r = self.rescan(self.dev, sast_only)
        self.assertEqual(r.status_code, 400)
        self.assertIn("needs source", str(r.data))

    def test_false_positive_carries_into_the_next_full_scan(self):
        csrf = self.scan.vulnerabilities.get(cwe_id="CWE-352")
        self.set_status(self.dev, csrf, "FALSE_POSITIVE")
        nxt = self.run_pipeline(self.ZAP_ALERTS)
        self.assertEqual(nxt.vulnerabilities.get(cwe_id="CWE-352").status, "FALSE_POSITIVE")


def services_tool_error():
    from .services import ToolError
    return ToolError("Semgrep is unreachable.")


# ---------------------------------------------------------------------------------------------- Phase 3 batch 3
class ReportTests(SourceFixture):
    """FR-06: PDF and JSON exports of one report; read access for every role that can see the scan."""

    def setUp(self):
        super().setUp()
        from django.core.management import call_command
        call_command("seed_templates", verbosity=0)
        self.scan = self.run_pipeline(self.ZAP_ALERTS)

    def get(self, user, fmt, scan=None):
        return self.client_for(user).get(f"/api/v1/scans/{(scan or self.scan).id}/report/{fmt}/")

    def test_json_report_contents(self):
        import json
        csrf = self.scan.vulnerabilities.get(cwe_id="CWE-352")
        self.client_for(self.dev).patch(f"/api/v1/findings/{csrf.id}/status/", {"status": "FALSE_POSITIVE"}, format="json")
        r = self.get(self.aud, "json")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r["Content-Type"], "application/json")
        self.assertEqual(r["Content-Disposition"], f'attachment; filename="shieldforge-report-demo-{str(self.scan.id)[:8]}.json"')
        self.assertEqual(r["Cache-Control"], "no-store")
        d = json.loads(r.content)
        self.assertEqual(d["schema_version"], "1.0")
        self.assertEqual(d["generated_by"], "au@x.io")
        ex = d["executive_summary"]
        self.assertEqual(ex["total_findings"], self.scan.vulnerabilities.count())
        self.assertEqual(ex["by_status"]["FALSE_POSITIVE"], 1)  # status as of generation time
        self.assertEqual(ex["by_severity"]["CRITICAL"], 4)  # SQLi x2, XSS, cookie
        self.assertGreater(ex["correlated"], 0)
        self.assertGreater(ex["with_patch"], 0)
        self.assertEqual(d["findings"][0]["severity"], "CRITICAL")  # most urgent first
        self.assertEqual(ex["top_risks"][0]["severity"], "CRITICAL")
        sqli = next(f for f in d["findings"] if f["cwe_id"] == "CWE-89" and f["parameter"] == "username")
        self.assertIn("+++ b/app.py", sqli["remediation_patch"])
        self.assertEqual(sorted(t["tool"] for t in d["scan"]["tool_runs"]), ["HEADERS", "SEMGREP", "ZAP"])
        self.assertTrue(d["header_audits"])
        log = AuditLog.objects.get(action="REPORT_EXPORTED")
        self.assertEqual((log.user, log.details["format"]), (self.aud, "JSON"))

    def test_pdf_report_for_every_role_that_can_see_the_scan(self):
        for u in (self.dev, self.admin, self.aud):
            r = self.get(u, "pdf")
            self.assertEqual(r.status_code, 200, u.email)
            self.assertEqual(r["Content-Type"], "application/pdf")
            self.assertTrue(r.content.startswith(b"%PDF-"))
            self.assertTrue(r["Content-Disposition"].endswith('.pdf"'))
        self.assertGreaterEqual(r.content.count(b"/Type /Page\n") + r.content.count(b"/Type /Page "), 2)
        self.assertEqual(self.get(self.dev2, "pdf").status_code, 404)
        self.assertEqual(self.get(self.dev2, "json").status_code, 404)
        r = self.client_for(self.aud).get(f"/api/v1/scans/{self.scan.id}/report/pdf/", HTTP_ACCEPT="application/pdf")
        self.assertEqual(r.status_code, 200)

    def test_evidence_text_formats(self):
        from .reports import evidence_text
        self.assertEqual(evidence_text({"request": {"method": "GET", "url": "http://t/"},
                                        "response": {"status": 200, "headers": [["Server", "x"]]}}),
                         "GET http://t/\n\nHTTP 200\nServer: x")
        self.assertEqual(evidence_text({"request": "GET / HTTP/1.1\r\n", "response": None}), "GET / HTTP/1.1")
        self.assertEqual(evidence_text(None), "")
        from .reports import _clip, _when
        self.assertEqual(_clip("one two three four", 12), "one two ... (full text in the JSON export)")
        self.assertEqual(_clip("short", 12), "short")
        self.assertEqual(_when("2026-12-10T17:24:39.155316+00:00"), "2026-12-10 17:24 UTC")
        self.assertEqual(_when(None), "-")

    def test_hostile_scan_data_cannot_break_the_pdf(self):
        v = self.scan.vulnerabilities.first()
        v.title = '<para><font name="x">& </b>unbalanced <img src="/etc/passwd"/>'
        v.remediation_guidance = "<br/><<script>alert(1)</script>" + "x" * 5000
        v.vulnerable_snippet = "\t<?php echo $_GET['q']; ?> " + "y" * 400  # (Postgres rejects NUL bytes)
        v.remediation_patch = None
        v.http_evidence = {"request": "GET /?q=<script> HTTP/1.1\r\n" * 50, "response": "HTTP/1.1 200 OK"}
        v.save()
        self.project.name = "Ünïcode ☃ <Project>"
        self.project.save()
        r = self.get(self.dev, "pdf")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.content.startswith(b"%PDF-"))
        self.assertIn("shieldforge-report-n-code-project-", r["Content-Disposition"])

    def test_running_scan_has_no_report_and_rescans_are_unscored(self):
        import json
        ScanJob.objects.filter(id=self.scan.id).update(status="RUNNING")
        self.assertEqual(self.get(self.dev, "pdf").status_code, 409)
        ScanJob.objects.filter(id=self.scan.id).update(status="COMPLETED", scan_kind="RESCAN", security_score=None)
        d = json.loads(self.get(self.dev, "json").content)
        self.assertIsNone(d["executive_summary"]["security_score"])
        self.assertIn("carries no Security Score", d["executive_summary"]["text"][0])
        self.assertEqual(self.get(self.dev, "pdf").status_code, 200)


class PaginationTests(Base):
    def test_page_size_is_honoured_and_capped(self):
        from apps.projects.models import Project
        Project.objects.bulk_create([Project(owner=self.dev, name=f"P{i}", target_url="http://demo-target:5000",
                                             verification_status="LAB_MODE") for i in range(60)])
        c = self.client_for(self.dev)
        self.assertEqual(len(c.get("/api/v1/projects/").data["results"]), 50)
        self.assertEqual(len(c.get("/api/v1/projects/?page_size=100").data["results"]), 62)
        self.assertEqual(len(c.get("/api/v1/projects/?page_size=5").data["results"]), 5)
        with mock.patch("shieldforge.pagination.StandardPagination.max_page_size", 10):
            self.assertEqual(len(c.get("/api/v1/projects/?page_size=100").data["results"]), 10)


class DashboardSummaryTests(Base):
    URL = "/api/v1/dashboard/summary/"

    def scan(self, project, score, days_ago=0, kind="FULL", status="COMPLETED", findings=()):
        from datetime import timedelta
        from django.utils import timezone
        when = timezone.now() - timedelta(days=days_ago)
        s = ScanJob.objects.create(project=project, scan_types=["HEADERS"], scan_kind=kind, status=status,
                                   security_score=score, created_at=when, completed_at=when)
        for i, (sev, st) in enumerate(findings):
            Vulnerability.objects.create(scan_job=s, fingerprint=f"fp{i}", title="t", severity=sev,
                                         confidence="HIGH", source_tools=["ZAP"], status=st)
        return s

    def test_kpis_use_latest_full_scan_and_respect_visibility(self):
        other = Project.objects.create(owner=self.dev2, name="Other", target_url="http://demo-target:5000",
                                       verification_status="LAB_MODE")
        # Older scan: its findings must not be counted again.
        self.scan(self.project, 20, days_ago=5, findings=[("CRITICAL", "OPEN")] * 3)
        latest = self.scan(self.project, 60, days_ago=1,
                           findings=[("CRITICAL", "OPEN"), ("HIGH", "FIX_CLAIMED"), ("LOW", "FALSE_POSITIVE"),
                                     ("MEDIUM", "VERIFIED_FIXED")])
        self.scan(self.project, None, kind="RESCAN", findings=[("CRITICAL", "OPEN")] * 5)  # never counted
        self.scan(self.project, None, status="RUNNING")  # unfinished: ignored
        self.scan(other, 90, findings=[("HIGH", "OPEN")])
        self.scan(self.project, 5, days_ago=200)  # outside the 90-day trend window

        d = self.client_for(self.dev).get(self.URL).json()
        self.assertEqual(d["security_score"], 60)
        self.assertEqual(d["active_critical"], 1)
        self.assertEqual(d["active_by_severity"], {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0})
        self.assertEqual(d["verified_fixes"], 1)
        self.assertEqual((d["scanned_assets"], d["total_projects"]), (1, 2))  # Demo scanned, Pub not
        self.assertEqual([p["score"] for p in d["trend"]], [20, 60])
        self.assertEqual(next(p for p in d["projects"] if p["name"] == "Demo")["scan_id"], str(latest.id))

        for user in (self.admin, self.aud):  # all projects
            d = self.client_for(user).get(self.URL).json()
            self.assertEqual(d["security_score"], 75)  # mean of 60 and 90
            self.assertEqual(d["active_by_severity"]["HIGH"], 2)
            self.assertEqual(len(d["trend"]), 3)

        d = self.client_for(self.dev2).get(self.URL).json()
        self.assertEqual((d["security_score"], d["total_projects"], d["verified_fixes"]), (90, 1, 0))

    def test_empty_and_anonymous(self):
        d = self.client_for(self.dev2).get(self.URL).json()
        self.assertEqual((d["security_score"], d["scanned_assets"], d["trend"]), (None, 0, []))
        self.assertEqual(APIClient().get(self.URL).status_code, 401)


class AdminConsoleTests(Base):
    def test_lab_toggle_is_admin_only_audited_and_pattern_immutable(self):
        from apps.projects.models import TargetAllowlist
        e = TargetAllowlist.objects.create(pattern="demo-target", is_lab_target=True)
        url = f"/api/v1/admin/allowlist/{e.id}/"
        for user in (self.dev, self.aud):
            self.assertEqual(self.client_for(user).patch(url, {"is_lab_target": False}, format="json").status_code, 403)
        r = self.client_for(self.admin).patch(url, {"is_lab_target": False, "pattern": "evil.example"}, format="json")
        self.assertEqual(r.status_code, 200)
        e.refresh_from_db()
        self.assertEqual((e.is_lab_target, e.pattern), (False, "demo-target"))
        log = AuditLog.objects.get(action="ALLOWLIST_UPDATED")
        self.assertEqual(log.details["after"], {"lab": False})
        self.assertEqual(self.client_for(self.admin).put(url, {"is_lab_target": True}, format="json").status_code, 405)

    def test_audit_log_filters_and_actions(self):
        AuditLog.objects.create(user=self.dev, action="LOGIN", entity_type="user")
        AuditLog.objects.create(user=self.aud, action="LOGIN_FAILED", entity_type="user")
        AuditLog.objects.create(user=self.dev, action="SCAN_TRIGGERED", entity_type="scan")
        c = self.client_for(self.aud)
        ids = lambda q: [r["action"] for r in c.get(f"/api/v1/admin/audit-log/{q}").json()["results"]]
        self.assertEqual(ids("?action=login_failed"), ["LOGIN_FAILED"])
        self.assertEqual(sorted(ids("?user=d@x")), ["LOGIN", "SCAN_TRIGGERED"])
        self.assertEqual(ids("?entity_type=scan"), ["SCAN_TRIGGERED"])
        self.assertEqual(c.get("/api/v1/admin/audit-log/actions/").json()["actions"],
                         ["LOGIN", "LOGIN_FAILED", "SCAN_TRIGGERED"])
        self.assertEqual(self.client_for(self.dev).get("/api/v1/admin/audit-log/actions/").status_code, 403)


class MonitoringTests(Base):
    """Scheduled scans (Celery beat) and risk alerts (in-app + email)."""

    def sched_url(self, project=None, run=False):
        return f"/api/v1/projects/{(project or self.project).id}/schedule/{'run/' if run else ''}"

    def put(self, user, project=None, **body):
        body = {"enabled": True, "frequency": "DAILY", "attest": True, **body}
        return self.client_for(user).put(self.sched_url(project), body, format="json")

    def full_scan(self, score, findings=(), days_ago=0, status="COMPLETED", trigger="MANUAL"):
        from datetime import timedelta
        from django.utils import timezone
        when = timezone.now() - timedelta(days=days_ago)
        s = ScanJob.objects.create(project=self.project, scan_types=["DAST"], status=status, security_score=score,
                                   created_at=when, completed_at=when, trigger=trigger, triggered_by=self.dev)
        for title, sev, st, param in findings:
            v = Vulnerability(scan_job=s, title=title, severity=sev, confidence="HIGH", source_tools=["ZAP"],
                              status=st, cwe_id="CWE-89", endpoint_url="http://demo-target:5000/login", parameter=param)
            from sfcore.fingerprint import fingerprint
            v.fingerprint = fingerprint(v.cwe_id, v.endpoint_url, v.parameter, v.file_path)
            v.save()
        return s

    # ---- schedule API
    def test_get_default_schedule_is_disabled(self):
        r = self.client_for(self.aud).get(self.sched_url())
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.data["enabled"])
        self.assertIsNone(r.data["next_run_at"])

    def test_enable_needs_attestation_and_is_audited(self):
        self.assertEqual(self.put(self.dev, attest=False).status_code, 400)
        r = self.put(self.dev, frequency="WEEKLY")
        self.assertEqual(r.status_code, 200, r.data)
        self.assertTrue(r.data["enabled"])
        self.assertEqual(r.data["attested_by_email"], "d@x.io")
        self.assertEqual(r.data["effective_scan_types"], ["DAST", "HEADERS", "NMAP"])  # no source: no SAST
        self.assertIsNotNone(r.data["next_run_at"])
        self.assertTrue(AuditLog.objects.filter(action="SCHEDULE_UPDATED", entity_id=self.project.id).exists())

    def test_disable_clears_next_run(self):
        self.put(self.dev)
        r = self.put(self.dev, enabled=False, attest=False)
        self.assertEqual(r.status_code, 200)
        self.assertIsNone(r.data["next_run_at"])

    def test_access_rules(self):
        self.assertEqual(self.put(self.aud).status_code, 403)          # auditors read only
        self.assertEqual(self.put(self.dev2).status_code, 404)         # not their project
        self.assertEqual(self.client_for(self.dev2).get(self.sched_url()).status_code, 404)
        self.assertEqual(self.put(self.dev, project=self.unverified).status_code, 400)  # unverified project
        self.assertEqual(self.put(self.dev, scan_types=["SAST"]).status_code, 400)       # SAST without source

    # ---- running a schedule
    def test_run_now_queues_a_scheduled_scan(self):
        self.put(self.dev)
        with self.captureOnCommitCallbacks(execute=True):
            r = self.client_for(self.dev).post(self.sched_url(run=True))
        self.assertEqual(r.status_code, 202, r.data)
        self.assertEqual(r.data["outcome"], "QUEUED")
        self.assertEqual(r.data["scan"]["trigger"], "SCHEDULED")
        self.delay.assert_called_once_with(r.data["scan"]["id"])
        log = AuditLog.objects.get(action="SCAN_TRIGGERED", entity_id=r.data["scan"]["id"])
        self.assertTrue(log.details["scheduled"])
        self.assertEqual(log.details["attested_by"], "d@x.io")
        # a second run while that scan is active is refused
        self.assertEqual(self.client_for(self.dev).post(self.sched_url(run=True)).status_code, 409)

    def test_run_now_needs_an_enabled_schedule(self):
        self.assertEqual(self.client_for(self.dev).post(self.sched_url(run=True)).status_code, 400)

    def test_scope_failure_blocks_and_alerts(self):
        self.put(self.dev)
        self.recheck.side_effect = scope.ScopeError("lab mode is off for this host")
        r = self.client_for(self.dev).post(self.sched_url(run=True))
        self.assertEqual(r.status_code, 400)
        self.assertFalse(ScanJob.objects.filter(project=self.project).exists())
        self.assertTrue(AuditLog.objects.filter(action="SCHEDULED_SCAN_BLOCKED").exists())
        alerts = Alert.objects.filter(kind="SCAN_BLOCKED")
        self.assertEqual(sorted(a.recipient.email for a in alerts), ["a@x.io", "d@x.io"])  # owner + admin

    def test_beat_dispatch_starts_due_schedules_once(self):
        from datetime import timedelta
        from django.utils import timezone
        from . import monitor
        self.put(self.dev)
        ScanSchedule.objects.filter(project=self.project).update(next_run_at=timezone.now() - timedelta(minutes=1))
        with self.captureOnCommitCallbacks(execute=True):
            started = monitor.dispatch_due()
        self.assertEqual([o for o, _, _ in started], ["QUEUED"])
        s = ScanSchedule.objects.get(project=self.project)
        self.assertGreater(s.next_run_at, timezone.now())        # moved to the next slot
        self.assertEqual(s.last_outcome, "QUEUED")
        self.assertEqual(monitor.dispatch_due(), [])             # not due any more
        self.assertEqual(ScanJob.objects.filter(trigger="SCHEDULED").count(), 1)

    # ---- alerts
    def test_new_critical_finding_raises_alert_and_email(self):
        from django.core import mail
        from . import monitor
        self.full_scan(100, days_ago=1)
        scan = self.full_scan(75, [("SQL Injection", "CRITICAL", "OPEN", "username")])
        with self.captureOnCommitCallbacks(execute=True):
            made = monitor.after_scan(scan)
        self.assertEqual(sorted(a.kind for a in made), ["NEW_FINDINGS", "NEW_FINDINGS", "SCORE_DROP", "SCORE_DROP"])
        self.assertEqual(len(mail.outbox), 4)
        self.assertIn("[ShieldForge] Demo:", mail.outbox[0].subject)
        self.assertIn(f"/scans/{scan.id}", mail.outbox[0].body)
        self.assertTrue(Alert.objects.filter(emailed_at__isnull=False).exists())

    def test_first_scan_and_unchanged_scans_raise_nothing(self):
        from . import monitor
        first = self.full_scan(75, [("SQL Injection", "CRITICAL", "OPEN", "username")], days_ago=1)
        self.assertEqual(monitor.after_scan(first), [])
        again = self.full_scan(75, [("SQL Injection", "CRITICAL", "OPEN", "username")])
        self.assertEqual(monitor.after_scan(again), [])

    def test_regressed_fix_alert(self):
        from . import monitor
        self.full_scan(100, [("SQL Injection", "CRITICAL", "VERIFIED_FIXED", "username")], days_ago=1)
        scan = self.full_scan(75, [("SQL Injection", "CRITICAL", "OPEN", "username")])
        kinds = {a.kind for a in monitor.after_scan(scan)}
        self.assertIn("REGRESSION", kinds)
        self.assertNotIn("NEW_FINDINGS", kinds)

    def test_failed_scheduled_scan_alerts(self):
        from . import monitor
        scan = self.full_scan(None, status="FAILED", trigger="SCHEDULED")
        self.assertEqual({a.kind for a in monitor.after_scan(scan)}, {"SCAN_FAILED"})
        manual = self.full_scan(None, status="FAILED")
        self.assertEqual(monitor.after_scan(manual), [])

    def test_alert_inbox_is_private(self):
        from . import monitor
        from sfcore.monitoring import AlertSpec
        monitor.raise_alerts(self.project, None, [AlertSpec("SCORE_DROP", "MEDIUM", "t", "m")])
        mine = self.client_for(self.dev)
        self.assertEqual(mine.get("/api/v1/alerts/unread-count/").data["unread"], 1)
        alert_id = mine.get("/api/v1/alerts/").data["results"][0]["id"]
        self.assertEqual(self.client_for(self.dev2).post(f"/api/v1/alerts/{alert_id}/read/").status_code, 404)
        self.assertEqual(self.client_for(self.dev2).get("/api/v1/alerts/").data["count"], 0)
        self.assertEqual(mine.post(f"/api/v1/alerts/{alert_id}/read/").status_code, 200)
        self.assertEqual(mine.get("/api/v1/alerts/?unread=true").data["count"], 0)
        admin = self.client_for(self.admin)
        self.assertEqual(admin.post("/api/v1/alerts/read-all/").data["updated"], 1)
