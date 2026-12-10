import unittest

from sfcore.zap_normalize import HEADER_COOKIE_PLUGINS, normalize_alert, normalize_alerts, owasp_category, redact_http

SQLI = {
    "pluginId": "40018", "alert": "SQL Injection - SQLite", "risk": "High", "confidence": "Medium", "cweid": "89",
    "url": "http://demo-target:5000/login", "param": "username", "method": "POST",
    "attack": "' OR '1'='1", "evidence": "sqlite3.OperationalError", "messageId": "42",
    "solution": "Use parameterized queries.", "reference": "https://owasp.org/x",
    "description": "SQL injection may be possible.",
    "tags": {"OWASP_2021_A03": "https://owasp.org/Top10/A03_2021-Injection/", "WSTG-v42-INPV-05": "x"},
}
XSS = {"pluginId": "40012", "alert": "Cross Site Scripting (Reflected)", "risk": "High", "confidence": "Medium",
       "cweid": "79", "url": "http://demo-target:5000/search?q=%3Cscript%3E", "param": "q", "messageId": "7"}


class ZapNormalizeTests(unittest.TestCase):
    def test_sqli_alert(self):
        f = normalize_alert(SQLI, {"requestHeader": "POST /login HTTP/1.1\r\nCookie: session=abc123; theme=d",
                                   "requestBody": "username=%27+OR", "responseHeader": "HTTP/1.1 500\r\nSet-Cookie: session=zzz; Path=/"})
        self.assertEqual((f["severity"], f["cwe_id"], f["confidence"], f["parameter"]), ("HIGH", "CWE-89", "MEDIUM", "username"))
        self.assertEqual(f["owasp_category"], "A03:2021 Injection")
        self.assertEqual(f["source_tools"], ["ZAP"])
        self.assertIn("Use parameterized queries.", f["remediation_guidance"])
        ev = f["http_evidence"]
        self.assertEqual((ev["method"], ev["attack"]), ("POST", "' OR '1'='1"))
        self.assertNotIn("abc123", ev["request"])
        self.assertNotIn("zzz", ev["response"])
        self.assertIn("session=<redacted>; theme=<redacted>", ev["request"])

    def test_severity_mapping_and_false_positives(self):
        self.assertEqual(normalize_alert({**XSS, "risk": "Informational"})["severity"], "INFO")
        self.assertEqual(normalize_alert({**XSS, "risk": "Low"})["severity"], "LOW")
        self.assertIsNone(normalize_alert({**XSS, "confidence": "False Positive"}))
        self.assertIsNone(normalize_alert({**XSS, "risk": "nonsense"}))
        self.assertEqual(normalize_alert({**XSS, "confidence": "Confirmed"})["confidence"], "HIGH")
        self.assertEqual(normalize_alert({**XSS, "cweid": "-1"})["cwe_id"], "")

    def test_owasp_fallback_from_cwe(self):
        self.assertEqual(owasp_category({"cweid": "79"}), "A03:2021 Injection")
        self.assertEqual(owasp_category({"cweid": "12345"}), "")

    def test_dedupe_keeps_most_severe_instance(self):
        low = {**XSS, "risk": "Low", "url": "http://demo-target:5000/search?q=a"}
        out = normalize_alerts([low, XSS, {**XSS, "url": "http://demo-target:5000/search?q=b"}])
        self.assertEqual(len(out), 1)  # same CWE + path + param: one finding
        self.assertEqual(out[0]["severity"], "HIGH")

    def test_distinct_params_and_no_cwe_alerts_stay_separate(self):
        a = {**SQLI, "param": "password"}
        no_cwe1 = {"pluginId": "1", "alert": "A", "risk": "Low", "confidence": "Low", "cweid": "0", "url": "http://t/"}
        no_cwe2 = {**no_cwe1, "pluginId": "2", "alert": "B"}
        self.assertEqual(len(normalize_alerts([SQLI, a, no_cwe1, no_cwe2])), 4)

    def test_header_cookie_plugins_skipped_when_headers_tool_ran(self):
        cookie = {"pluginId": "10010", "alert": "Cookie No HttpOnly Flag", "risk": "Low", "confidence": "Medium",
                  "cweid": "1004", "url": "http://t/", "param": "session"}
        self.assertEqual(len(normalize_alerts([cookie, SQLI], skip_plugins=HEADER_COOKIE_PLUGINS)), 1)
        self.assertEqual(len(normalize_alerts([cookie, SQLI])), 2)

    def test_messages_attached_by_id(self):
        out = normalize_alerts([SQLI], messages={"42": {"requestHeader": "POST /login HTTP/1.1"}})
        self.assertIn("request", out[0]["http_evidence"])

    def test_site_wide_header_alert_is_one_finding_per_site(self):
        base = {"pluginId": "10036", "alert": "Server Leaks Version", "risk": "Low", "confidence": "High", "cweid": "497"}
        out = normalize_alerts([{**base, "url": u} for u in ("http://t:5000/", "http://t:5000/login", "http://t:5000/search?q=1")])
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["endpoint_url"], out[0]["parameter"]), ("http://t:5000/", ""))

    def test_tie_break_is_order_independent(self):
        dom = {**XSS, "pluginId": "40026", "alert": "Cross Site Scripting (DOM Based)"}
        self.assertEqual(normalize_alerts([dom, XSS])[0]["title"], normalize_alerts([XSS, dom])[0]["title"])
        self.assertEqual(normalize_alerts([dom, XSS])[0]["title"], "Cross Site Scripting (Reflected)")

    def test_redact_http_plain(self):
        self.assertEqual(redact_http("Set-Cookie: a=1\r\nX: y"), "Set-Cookie: a=<redacted>\r\nX: y")


if __name__ == "__main__":
    unittest.main()
