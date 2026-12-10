import unittest

from sfcore.headers import audit_response, parse_set_cookie

HARDENED = [
    ("Content-Security-Policy", "default-src 'self'"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Set-Cookie", "session=abc; Path=/; Secure; HttpOnly; SameSite=Strict"),
]


def by_name(items):
    return {i.name: i for i in items}


class HeaderAuditTests(unittest.TestCase):
    def test_hardened_response_is_compliant(self):
        items = audit_response(HARDENED, is_https=True)
        self.assertTrue(all(i.compliant for i in items), [i for i in items if not i.compliant])
        self.assertTrue(all(i.severity == "INFO" for i in items))

    def test_bare_demo_response(self):
        # What the demo target's /login returns: no security headers, insecure session cookie.
        items = by_name(audit_response([("Content-Type", "text/html"), ("Set-Cookie", "session=uid-1; Path=/")], False))
        self.assertEqual(items["Content-Security-Policy"].severity, "MEDIUM")
        self.assertEqual(items["Strict-Transport-Security"].severity, "MEDIUM")
        self.assertIn("plain HTTP", items["Strict-Transport-Security"].observed)
        self.assertEqual(items["X-Frame-Options"].severity, "LOW")
        cookie = items["session"]
        self.assertEqual((cookie.item_type, cookie.severity, cookie.cwe_id), ("COOKIE", "HIGH", "CWE-614"))
        self.assertIn("missing: HttpOnly, Secure, SameSite", cookie.observed)
        self.assertNotIn("uid-1", cookie.observed)  # cookie values are never stored

    def test_cookie_severity_rules(self):
        items = by_name(audit_response([
            ("Set-Cookie", "sessionid=x; Secure; SameSite=Lax"),        # session, missing HttpOnly -> HIGH
            ("Set-Cookie", "theme=dark"),                                # not a session cookie -> LOW
            ("Set-Cookie", "auth_token=x; Secure; HttpOnly"),            # session, only SameSite missing -> LOW
        ], True))
        self.assertEqual((items["sessionid"].severity, items["sessionid"].cwe_id), ("HIGH", "CWE-1004"))
        self.assertEqual(items["theme"].severity, "LOW")
        self.assertEqual((items["auth_token"].severity, items["auth_token"].cwe_id), ("LOW", "CWE-1275"))

    def test_weak_values(self):
        items = by_name(audit_response([
            ("Strict-Transport-Security", "max-age=60"),
            ("X-Content-Type-Options", "sniff-please"),
            ("Referrer-Policy", "unsafe-url"),
            ("Content-Security-Policy", "frame-ancestors 'none'"),
        ], True))
        self.assertFalse(items["Strict-Transport-Security"].compliant)
        self.assertFalse(items["X-Content-Type-Options"].compliant)
        self.assertFalse(items["Referrer-Policy"].compliant)
        self.assertTrue(items["X-Frame-Options"].compliant)  # satisfied by CSP frame-ancestors

    def test_config_snippets_and_header_name_case(self):
        items = by_name(audit_response([("x-frame-options", "sameorigin")], True))
        self.assertTrue(items["X-Frame-Options"].compliant)
        cfg = items["Content-Security-Policy"].recommended_config
        self.assertIn("add_header Content-Security-Policy", cfg)
        self.assertIn("Header always set Content-Security-Policy", cfg)
        self.assertIn('header("Content-Security-Policy:', cfg)

    def test_hostile_cookie_name_is_sanitized_in_config(self):
        items = audit_response([("Set-Cookie", "a'b<script>=1")], True)
        cookie = [i for i in items if i.item_type == "COOKIE"][0]
        self.assertNotIn("<script>", cookie.recommended_config)
        self.assertNotIn("'b", cookie.recommended_config)

    def test_parse_set_cookie(self):
        c = parse_set_cookie("id=1; Domain=example.com; Path=/; secure; HTTPONLY; samesite=lax")
        self.assertEqual((c.name, c.secure, c.httponly, c.samesite), ("id", True, True, "Lax"))
        self.assertIsNone(parse_set_cookie("garbage"))


if __name__ == "__main__":
    unittest.main()
