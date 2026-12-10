"""Scans API + pipeline tests. Network is mocked: scope checks and HTTP fetches are patched or use MockTransport."""
from unittest import mock

import httpx
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import AuditLog, Role, User
from apps.projects.models import Project
from sfcore import scope

from . import tasks
from .models import HeaderAudit, ScanJob, ScanToolRun, Vulnerability
from .tools import headers as headers_tool
from .tools import http

PUBLIC = scope.ValidatedTarget(url="http://demo-target:5000", scheme="http", host="demo-target", port=5000,
                               ips=("172.18.0.5",), lab=True)
DEMO_HEADERS = [("Content-Type", "text/html"), ("Set-Cookie", "session=anon-secret; Path=/")]


def fake_fetch(target, lab, **_):
    return http.FetchResult(url=target.url + "/", status=200, headers=DEMO_HEADERS, hops=[target.url])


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
        self.assertEqual(sorted(t["tool"] for t in r.data["tool_runs"]), ["HEADERS", "NMAP", "SEMGREP", "ZAP"])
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

    def test_full_scan_is_partial_until_other_tools_exist(self):
        scan = self.run_scan()
        self.assertEqual(scan.status, "PARTIAL")
        runs = dict(scan.tool_runs.values_list("tool", "status"))
        self.assertEqual(runs["HEADERS"], "COMPLETED")
        self.assertEqual({runs[t] for t in ("ZAP", "SEMGREP", "NMAP")}, {"FAILED"})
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
