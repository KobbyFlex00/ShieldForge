import unittest

from sfcore import report


def f(sev, status="OPEN", conf="HIGH", title="t", patch=None, **kw):
    return {"severity": sev, "status": status, "confidence": conf, "title": title, "remediation_patch": patch, **kw}


class SummaryTests(unittest.TestCase):
    def test_counts_score_and_posture_follow_current_status(self):
        fs = [f("CRITICAL", conf="VERIFIED_CORRELATED", patch="diff"), f("CRITICAL", "VERIFIED_FIXED"),
              f("HIGH", "FIX_CLAIMED"), f("MEDIUM", "FALSE_POSITIVE"), f("LOW"), f("INFO")]
        s = report.summarize(fs)
        self.assertEqual(s["security_score"], 100 - 25 - 10 - 1)  # fixed and false positives do not count
        self.assertEqual(s["posture"], "Weak")  # 64
        self.assertEqual(s["by_severity"], {"CRITICAL": 2, "HIGH": 1, "MEDIUM": 1, "LOW": 1, "INFO": 1})
        self.assertEqual(s["active_by_severity"], {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 1})
        self.assertEqual(s["by_status"], {"OPEN": 3, "FIX_CLAIMED": 1, "VERIFIED_FIXED": 1, "FALSE_POSITIVE": 1})
        self.assertEqual((s["total_findings"], s["active_findings"], s["correlated"], s["with_patch"]), (6, 4, 1, 1))

    def test_unscored_rescan_and_posture_bands(self):
        s = report.summarize([f("HIGH")], scored=False)
        self.assertIsNone(s["security_score"])
        self.assertEqual(s["posture"], "Not scored")
        self.assertEqual([report.posture(x) for x in (100, 90, 89, 70, 40, 39, 0)],
                         ["Strong", "Strong", "Fair", "Fair", "Weak", "Critical", "Critical"])

    def test_order_and_top_risks(self):
        fs = [f("HIGH", title="b"), f("CRITICAL", "VERIFIED_FIXED", title="fixed"), f("LOW", title="l"),
              f("HIGH", conf="VERIFIED_CORRELATED", title="z"), f("CRITICAL", title="c"), f("INFO", title="i")]
        self.assertEqual([x["title"] for x in report.sort_findings(fs)], ["c", "fixed", "z", "b", "l", "i"])
        self.assertEqual([x["title"] for x in report.top_risks(fs)], ["c", "z", "b"])
        self.assertEqual(len(report.top_risks([f("HIGH")] * 9)), 5)

    def test_executive_text(self):
        s = report.summarize([f("CRITICAL", conf="VERIFIED_CORRELATED", patch="d"), f("HIGH", "VERIFIED_FIXED")])
        text = " ".join(report.executive_text(s, "Demo", "PARTIAL"))
        self.assertIn("Demo scores 75/100 (Fair). 1 issue still needs attention", text)
        self.assertIn("1 finding was confirmed by both", text)
        self.assertIn("code fix for 1 finding.", text)
        self.assertIn("1 verified fixed by a re-scan", text)
        self.assertIn("may be incomplete", text)
        s = report.summarize([f("LOW"), f("INFO"), f("INFO")])
        self.assertIn("1 issue still needs attention: 0 critical, 0 high, 0 medium and 1 low. "
                      "There are also 2 informational notes.", report.executive_text(s, "D", "COMPLETED")[0])
        self.assertIn("carries no Security Score", report.executive_text(report.summarize([], scored=False), "D", "COMPLETED")[0])
        self.assertEqual(len(report.executive_text(report.summarize([]), "D", "COMPLETED")), 1)


if __name__ == "__main__":
    unittest.main()
