import unittest

from sfcore import correlation as c
from sfcore.fingerprint import fingerprint, normalize_endpoint
from sfcore.patch_scope import canonical_cwe, is_patchable
from sfcore.scoring import security_score
from sfcore.severity import (from_semgrep, from_zap_risk, header_audit_severity, nmap_severity,
                             promote_if_correlated)
from sfcore.verification import (check_dns_txt, check_file_token, file_path, new_token, txt_record_name,
                                 txt_record_value)

FLASK_APP = '''
from flask import Flask
app = Flask(__name__)

@app.route("/login", methods=["POST"])
def login():
    q = "SELECT * FROM users WHERE name = '" + name + "'"
    return q

@app.get("/search")
def search():
    return "<p>" + q + "</p>"
'''

DJANGO_URLS = '''
from django.urls import path
from . import views
urlpatterns = [path("results/<int:sid>/", views.results), path("api/", include("x.urls"))]
'''
DJANGO_VIEWS = '''
def results(request, sid):
    return None
'''


class SeverityScoringTests(unittest.TestCase):
    def test_mappings(self):
        self.assertEqual(from_zap_risk("Informational"), "INFO")
        self.assertEqual(from_zap_risk(3), "HIGH")
        self.assertEqual(from_semgrep("ERROR"), "HIGH")
        with self.assertRaises(ValueError):
            from_zap_risk("critical")
        self.assertEqual(promote_if_correlated("HIGH", "VERIFIED_CORRELATED"), "CRITICAL")
        self.assertEqual(promote_if_correlated("HIGH", "HIGH"), "HIGH")
        self.assertEqual(promote_if_correlated("MEDIUM", "VERIFIED_CORRELATED"), "MEDIUM")
        self.assertEqual(header_audit_severity("COOKIE", "session", False, session_cookie=True), "HIGH")
        self.assertEqual(header_audit_severity("HEADER", "Content-Security-Policy", False), "MEDIUM")
        self.assertEqual(header_audit_severity("HEADER", "X-Frame-Options", False), "LOW")
        self.assertEqual(header_audit_severity("HEADER", "X-Frame-Options", True), "INFO")
        self.assertEqual(nmap_severity(3306), "MEDIUM")
        self.assertEqual(nmap_severity(443), "INFO")

    def test_score(self):
        self.assertEqual(security_score([]), 100)
        self.assertEqual(security_score([("CRITICAL", "OPEN"), ("HIGH", "FIX_CLAIMED"), ("MEDIUM", "OPEN"),
                                         ("LOW", "OPEN"), ("INFO", "OPEN")]), 100 - 25 - 10 - 4 - 1)
        self.assertEqual(security_score([("CRITICAL", "VERIFIED_FIXED"), ("HIGH", "FALSE_POSITIVE")]), 100)
        self.assertEqual(security_score([("CRITICAL", "OPEN")] * 5), 0)


class FingerprintTests(unittest.TestCase):
    def test_line_number_excluded_and_ids_collapsed(self):
        a = fingerprint("CWE-89", "http://x.test/results/42?id=1", "id", "app/views.py")
        b = fingerprint("89", "https://other.test/results/7", "ID", "./app/views.py")
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)
        self.assertNotEqual(a, fingerprint("CWE-79", "/results/42", "id", "app/views.py"))
        self.assertEqual(normalize_endpoint("/Users/<int:pk>/Edit/"), "/users/{id}/edit")


class CorrelationTests(unittest.TestCase):
    def dast(self, **kw):
        base = dict(title="SQL Injection", severity="HIGH", source_tools=["ZAP"], cwe_id="CWE-89",
                    endpoint_url="http://t.test/login", parameter="username", confidence="HIGH",
                    http_evidence={"request": "POST /login"})
        base.update(kw)
        return c.Finding(**base)

    def sast(self, **kw):
        base = dict(title="tainted SQL string", severity="HIGH", source_tools=["SEMGREP"], cwe_id="CWE-89",
                    file_path="app.py", line_number=7, language="PYTHON", vulnerable_snippet="q = ...")
        base.update(kw)
        return c.Finding(**base)

    def resolver(self):
        return c.make_resolver("PYTHON", python_sources={"app.py": FLASK_APP})

    def test_flask_routes_extracted(self):
        routes = c.build_python_route_map({"app.py": FLASK_APP})
        self.assertEqual(routes["/login"].name, "login")
        self.assertEqual(routes["/search"].file, "app.py")

    def test_django_route_via_urls(self):
        routes = c.build_python_route_map({"shop/urls.py": DJANGO_URLS, "shop/views.py": DJANGO_VIEWS})
        self.assertEqual(routes["/results/{id}"].file, "shop/views.py")

    def test_verified_correlated_and_promoted(self):
        out = c.correlate([self.dast()], [self.sast()], self.resolver())
        self.assertEqual(len(out), 1)
        f = out[0]
        self.assertEqual((f.confidence, f.severity), ("VERIFIED_CORRELATED", "CRITICAL"))
        self.assertEqual(f.source_tools, ["SEMGREP", "ZAP"])
        self.assertEqual((f.file_path, f.line_number, f.parameter), ("app.py", 7, "username"))
        self.assertEqual(f.http_evidence, {"request": "POST /login"})

    def test_no_match_keeps_both_and_never_verified(self):
        for sast in (self.sast(cwe_id="CWE-79"), self.sast(line_number=30), self.sast(file_path="other.py")):
            out = c.correlate([self.dast()], [sast], self.resolver())
            self.assertEqual(len(out), 2)
            self.assertNotIn("VERIFIED_CORRELATED", [f.confidence for f in out])
            self.assertEqual(sorted(f.severity for f in out), ["HIGH", "HIGH"])

    def test_unresolvable_endpoint(self):
        out = c.correlate([self.dast(endpoint_url="http://t.test/unknown")], [self.sast()], self.resolver())
        self.assertEqual(len(out), 2)

    def test_medium_correlated_not_critical(self):
        out = c.correlate([self.dast(severity="MEDIUM")], [self.sast(severity="MEDIUM")], self.resolver())
        self.assertEqual((out[0].confidence, out[0].severity), ("VERIFIED_CORRELATED", "MEDIUM"))

    def test_related_cwe_family_matches(self):
        out = c.correlate([self.dast(cwe_id="CWE-89")], [self.sast(cwe_id="CWE-564")], self.resolver())
        self.assertEqual(out[0].confidence, "VERIFIED_CORRELATED")

    def test_php_resolution(self):
        files = ["public/login.php", "public/index.php", "lib/db.php"]
        self.assertEqual(c.resolve_php("http://t.test/login.php", files).file, "public/login.php")
        self.assertEqual(c.resolve_php("http://t.test/login", files).file, "public/login.php")
        self.assertEqual(c.resolve_php("http://t.test/", files).file, "public/index.php")
        self.assertIsNone(c.resolve_php("http://t.test/missing", files))

    def test_dedupe_by_fingerprint(self):
        a = self.dast(severity="MEDIUM")
        b = self.dast(severity="HIGH")
        out = c.dedupe([a, b])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].severity, "HIGH")


class VerificationAndPatchScopeTests(unittest.TestCase):
    def test_dns_and_file_checks(self):
        token = new_token()
        self.assertEqual(txt_record_name("app.test"), "_shieldforge-verify.app.test")
        ok = lambda name: ['"' + txt_record_value(token) + '"']
        self.assertTrue(check_dns_txt("app.test", token, ok))
        self.assertFalse(check_dns_txt("app.test", token, lambda n: ["shieldforge-verify=" + "0" * 32]))
        self.assertTrue(check_file_token("https://app.test/anything", token, lambda u: (200, token + "\n")))
        self.assertFalse(check_file_token("https://app.test", token, lambda u: (404, token)))
        self.assertFalse(check_file_token("https://app.test", token, lambda u: (200, "nope")))
        seen = []
        check_file_token("https://app.test:8443/x", token, lambda u: (seen.append(u) or (200, token)))
        self.assertEqual(seen, ["https://app.test:8443" + file_path(token)])
        for bad in ("../../etc/passwd", "ABC", "", None):
            with self.assertRaises(ValueError):
                file_path(bad)

    def test_patch_scope(self):
        self.assertEqual(canonical_cwe("CWE-1004"), "CWE-614")
        self.assertEqual(canonical_cwe("CWE-564"), "CWE-89")
        self.assertTrue(is_patchable("CWE-89", "python"))
        self.assertFalse(is_patchable("CWE-89", "java"))
        self.assertFalse(is_patchable("CWE-284", "PHP"))


if __name__ == "__main__":
    unittest.main()
