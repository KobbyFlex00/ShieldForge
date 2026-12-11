import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sfcore import monitoring as m


def f(title="SQL Injection", severity="CRITICAL", status="OPEN", cwe="CWE-89", ep="http://t/login", param="username",
      path="", tools=("ZAP",), id=None):
    return SimpleNamespace(id=id or title, title=title, severity=severity, status=status, cwe_id=cwe,
                           endpoint_url=ep, parameter=param, file_path=path, source_tools=list(tools), fingerprint="")


T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


class NextRunTests(unittest.TestCase):
    def test_first_run_is_one_period_from_now(self):
        self.assertEqual(m.next_run("DAILY", None, T0), T0 + timedelta(days=1))
        self.assertEqual(m.next_run("WEEKLY", None, T0), T0 + timedelta(days=7))

    def test_keeps_the_grid(self):
        self.assertEqual(m.next_run("DAILY", T0, T0 + timedelta(minutes=1)), T0 + timedelta(days=1))

    def test_missed_runs_are_skipped_not_replayed(self):
        self.assertEqual(m.next_run("DAILY", T0, T0 + timedelta(days=3, hours=2)), T0 + timedelta(days=4))

    def test_unknown_frequency_rejected(self):
        with self.assertRaises(KeyError):
            m.next_run("HOURLY", None, T0)


class EvaluateTests(unittest.TestCase):
    def kinds(self, alerts):
        return [a.kind for a in alerts]

    def test_first_scan_has_no_baseline_and_no_alerts(self):
        self.assertEqual(m.evaluate([f()], None, current_score=0), [])

    def test_unchanged_findings_raise_nothing(self):
        self.assertEqual(m.evaluate([f()], [f()], current_score=75, baseline_score=75), [])

    def test_new_critical_finding(self):
        alerts = m.evaluate([f(), f("XSS", "HIGH", cwe="CWE-79", param="q")], [f()])
        self.assertEqual(self.kinds(alerts), ["NEW_FINDINGS"])
        self.assertEqual(alerts[0].severity, "HIGH")
        self.assertEqual(alerts[0].findings, ["XSS"])
        self.assertIn("[HIGH] XSS", alerts[0].message)

    def test_new_medium_or_low_findings_do_not_alert(self):
        self.assertEqual(m.evaluate([f("CSRF", "MEDIUM", cwe="CWE-352", param="")], []), [])

    def test_false_positives_never_alert(self):
        self.assertEqual(m.evaluate([f(status="FALSE_POSITIVE")], []), [])

    def test_regression_of_a_verified_fix(self):
        fixed = f(status="VERIFIED_FIXED", id="old")
        alerts = m.evaluate([f(id="new")], [], verified_fixed=[fixed])
        self.assertEqual(self.kinds(alerts), ["REGRESSION"])  # not also reported as "new"
        self.assertEqual(alerts[0].findings, ["new"])
        self.assertEqual(alerts[0].severity, "CRITICAL")

    def test_regression_matches_across_tools(self):
        # fixed when seen by ZAP + Semgrep; comes back seen by Semgrep alone (same CWE family and file)
        fixed = f(status="VERIFIED_FIXED", path="app.py", tools=("ZAP", "SEMGREP"))
        back = f(ep="", param="", path="app.py", tools=("SEMGREP",), cwe="CWE-564")
        self.assertEqual(self.kinds(m.evaluate([back], [], verified_fixed=[fixed])), ["REGRESSION"])

    def test_other_parameter_on_the_same_line_is_not_a_regression(self):
        # Two injectable parameters share one query: only the one that was verified fixed regresses.
        fixed = f(status="VERIFIED_FIXED", path="app.py", tools=("ZAP", "SEMGREP"), param="username")
        other = f(path="app.py", tools=("ZAP", "SEMGREP"), param="password", id="pw")
        same = f(path="app.py", tools=("ZAP", "SEMGREP"), param="username", id="user")
        alerts = m.evaluate([same, other], [other], verified_fixed=[fixed])
        self.assertEqual([(a.kind, a.findings) for a in alerts], [("REGRESSION", ["user"])])
        self.assertIn("SQL Injection (username)", alerts[0].message)

    def test_regression_is_reported_once(self):
        fixed = f(status="VERIFIED_FIXED", id="old")
        back_open = f(id="b1")  # the previous scan already had it open again: reported back then
        self.assertEqual(m.evaluate([f(id="b2")], [back_open], verified_fixed=[fixed]), [])
        # ...but if the previous scan still showed it fixed, it has just come back
        self.assertEqual(self.kinds(m.evaluate([f(id="b2")], [fixed], verified_fixed=[fixed])), ["REGRESSION"])

    def test_score_drop(self):
        alerts = m.evaluate([], [], current_score=60, baseline_score=72)
        self.assertEqual(self.kinds(alerts), ["SCORE_DROP"])
        self.assertEqual(alerts[0].severity, "MEDIUM")
        self.assertEqual(m.evaluate([], [], current_score=40, baseline_score=60)[0].severity, "HIGH")

    def test_small_score_drop_is_ignored(self):
        self.assertEqual(m.evaluate([], [], current_score=91, baseline_score=100), [])

    def test_long_lists_are_summarised(self):
        cur = [f(f"Issue {i}", "HIGH", param=f"p{i}") for i in range(8)]
        msg = m.evaluate(cur, [])[0].message
        self.assertIn("and 3 more", msg)
        self.assertEqual(msg.count("[HIGH]"), 5)


if __name__ == "__main__":
    unittest.main()
