import unittest

from sfcore.semgrep_normalize import normalize_result, normalize_results, owasp_label

SQLI = {
    "check_id": "rules.sf-python-sqli", "path": "./app.py",
    "start": {"line": 44, "col": 11}, "end": {"line": 44, "col": 33},
    "extra": {"severity": "ERROR", "message": "User input reaches a SQL query string.", "lines": "requires login",
              "metadata": {"cwe": ["CWE-89: Improper Neutralization ..."], "owasp": ["A03:2021 - Injection"],
                           "confidence": "HIGH", "shortname": "SQL Injection", "references": ["https://x/y"]}},
}


class SemgrepNormalizeTests(unittest.TestCase):
    def test_result(self):
        f = normalize_result(SQLI, "PYTHON")
        self.assertEqual((f["title"], f["cwe_id"], f["severity"], f["confidence"]), ("SQL Injection", "CWE-89", "HIGH", "HIGH"))
        self.assertEqual((f["file_path"], f["line_number"], f["end_line"], f["rule_id"]), ("app.py", 44, 44, "sf-python-sqli"))
        self.assertEqual((f["owasp_category"], f["language"], f["source_tools"]), ("A03:2021 Injection", "PYTHON", ["SEMGREP"]))
        self.assertIn("References:\nhttps://x/y", f["remediation_guidance"])

    def test_severity_mapping_and_unknown(self):
        warn = {**SQLI, "extra": {**SQLI["extra"], "severity": "WARNING"}}
        info = {**SQLI, "extra": {**SQLI["extra"], "severity": "INFO"}}
        bad = {**SQLI, "extra": {**SQLI["extra"], "severity": "BOGUS"}}
        self.assertEqual([f["severity"] for f in normalize_results([warn, info, bad])], ["MEDIUM", "LOW"])

    def test_sparse_metadata(self):
        f = normalize_result({"check_id": "x.y.my-rule", "path": "src\\a.php", "start": {"line": 3},
                              "extra": {"severity": "ERROR", "message": "m", "metadata": {"cwe": "CWE-79: XSS"}}})
        self.assertEqual((f["title"], f["cwe_id"], f["confidence"], f["file_path"]), ("my-rule", "CWE-79", "MEDIUM", "src/a.php"))
        self.assertEqual(f["end_line"], 3)

    def test_owasp_label(self):
        self.assertEqual(owasp_label("A05:2021 - Security Misconfiguration"), "A05:2021 Security Misconfiguration")
        self.assertEqual(owasp_label([]), "")


if __name__ == "__main__":
    unittest.main()
