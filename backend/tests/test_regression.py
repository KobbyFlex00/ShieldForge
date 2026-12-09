import unittest

from sfcore import regression as r
from sfcore.correlation import Finding, assign_fingerprints


def zap(cwe="CWE-89", ep="http://t/login", param="username"):
    return Finding(title="SQLi", severity="HIGH", source_tools=["ZAP"], cwe_id=cwe, endpoint_url=ep, parameter=param)


def sem(cwe="CWE-89", path="app.py", line=30):
    return Finding(title="SQLi", severity="HIGH", source_tools=["SEMGREP"], cwe_id=cwe, file_path=path, line_number=line)


def correlated():
    return Finding(title="SQLi", severity="CRITICAL", source_tools=["SEMGREP", "ZAP"], cwe_id="CWE-89",
                   confidence="VERIFIED_CORRELATED", endpoint_url="http://t/login", parameter="username",
                   file_path="app.py", line_number=30)


ALL = {"ZAP", "SEMGREP", "NMAP", "HEADERS"}


class RescanPresenceTests(unittest.TestCase):
    def idx(self, *fs):
        return r.ScanIndex(assign_fingerprints(list(fs)))

    def test_correlated_finding_seen_by_zap_only_in_partial_rescan_is_present(self):
        # Semgrep failed: only ZAP's half comes back, with a different full fingerprint.
        prev = assign_fingerprints([correlated()])[0]
        self.assertEqual(r.presence(prev, self.idx(zap()), {"ZAP", "NMAP", "HEADERS"}), r.PRESENT)

    def test_correlated_finding_seen_by_semgrep_only_is_present(self):
        prev = assign_fingerprints([correlated()])[0]
        self.assertEqual(r.presence(prev, self.idx(sem(line=99)), {"SEMGREP"}), r.PRESENT)

    def test_partial_rescan_with_no_match_is_unknown_not_fixed(self):
        prev = assign_fingerprints([correlated()])[0]
        outcome = r.presence(prev, self.idx(), {"ZAP"})  # Semgrep failed, ZAP saw nothing
        self.assertEqual(outcome, r.UNKNOWN)
        self.assertEqual(r.rescan_status("FIX_CLAIMED", outcome), "FIX_CLAIMED")

    def test_full_rescan_with_no_match_is_absent_and_verified_fixed(self):
        prev = assign_fingerprints([correlated()])[0]
        outcome = r.presence(prev, self.idx(), ALL)
        self.assertEqual(outcome, r.ABSENT)
        self.assertEqual(r.rescan_status("FIX_CLAIMED", outcome), "VERIFIED_FIXED")

    def test_still_present_reopens(self):
        prev = assign_fingerprints([correlated()])[0]
        self.assertEqual(r.rescan_status("FIX_CLAIMED", r.presence(prev, self.idx(correlated()), ALL)), "OPEN")

    def test_only_fix_claimed_findings_change(self):
        for status in ("OPEN", "FALSE_POSITIVE", "VERIFIED_FIXED"):
            self.assertEqual(r.rescan_status(status, r.ABSENT), status)

    def test_line_shift_and_related_cwe_still_match(self):
        prev = assign_fingerprints([sem(cwe="CWE-89", line=30)])[0]
        self.assertEqual(r.presence(prev, self.idx(sem(cwe="CWE-564", line=48)), ALL), r.PRESENT)

    def test_different_parameter_or_file_does_not_match(self):
        prev = assign_fingerprints([zap(param="username")])[0]
        self.assertEqual(r.presence(prev, self.idx(zap(param="password")), ALL), r.ABSENT)
        prev = assign_fingerprints([sem(path="app.py")])[0]
        self.assertEqual(r.presence(prev, self.idx(sem(path="other.py")), ALL), r.ABSENT)

    def test_dast_only_finding_unknown_when_zap_failed(self):
        prev = assign_fingerprints([zap()])[0]
        self.assertEqual(r.presence(prev, self.idx(), {"SEMGREP"}), r.UNKNOWN)

    def test_carry_forward_matches_partial_result_to_earlier_correlated_finding(self):
        earlier = self.idx(correlated())
        self.assertIsNotNone(r.carry_forward(assign_fingerprints([zap()])[0], earlier))
        self.assertIsNone(r.carry_forward(assign_fingerprints([zap(ep="http://t/search", param="q", cwe="CWE-79")])[0], earlier))

    def test_tools_ok_from_runs(self):
        runs = [{"tool": "ZAP", "status": "COMPLETED"}, {"tool": "SEMGREP", "status": "FAILED"}]
        self.assertEqual(r.tools_ok_from_runs(runs), {"ZAP"})


if __name__ == "__main__":
    unittest.main()
