"""Re-scan and regression matching (Doc 02, Section 5; Doc 03, Phase 5). Pure Python, no Django.

The full fingerprint covers CWE + endpoint + parameter + file. A correlated finding therefore hashes
differently when a re-scan ends PARTIAL (e.g. Semgrep failed, so only ZAP's half is seen). To avoid
false "fixed" or false "new" results, each finding also gets per-tool keys:

  * DAST key  = CWE family + endpoint + parameter   (ZAP, HEADERS and NMAP evidence)
  * SAST key  = CWE family + file path              (SEMGREP evidence)

A finding is PRESENT in a re-scan if any key matches, ABSENT only when every tool that originally
reported it ran successfully and none of its keys matched, and UNKNOWN otherwise. UNKNOWN never
produces VERIFIED_FIXED.

Trade-off: the SAST key has no line number, so two same-CWE findings in one file share it. Fixing one
while the other remains reports the fixed one as PRESENT (reopened), never falsely VERIFIED_FIXED.
"""
from __future__ import annotations

import hashlib
from typing import Iterable, Optional, Sequence, Set

from .correlation import CWE_FAMILIES, cwe_number
from .fingerprint import fingerprint, normalize_endpoint, normalize_file

DAST_TOOLS = frozenset({"ZAP", "HEADERS", "NMAP"})
SAST_TOOLS = frozenset({"SEMGREP"})

PRESENT, ABSENT, UNKNOWN = "PRESENT", "ABSENT", "UNKNOWN"


def cwe_family(cwe) -> str:
    """Canonical CWE for a family (lowest member), so CWE-564 and CWE-89 share keys."""
    n = cwe_number(cwe)
    if n is None:
        return ""
    for fam in CWE_FAMILIES:
        if n in fam:
            return f"CWE-{min(fam)}"
    return f"CWE-{n}"


def _h(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def dast_key(f) -> Optional[str]:
    if not getattr(f, "endpoint_url", None):
        return None
    return _h("D", cwe_family(f.cwe_id), normalize_endpoint(f.endpoint_url), str(f.parameter or "").strip().lower())


def sast_key(f) -> Optional[str]:
    if not getattr(f, "file_path", None):
        return None
    return _h("S", cwe_family(f.cwe_id), normalize_file(f.file_path))


def full_key(f) -> str:
    return getattr(f, "fingerprint", "") or fingerprint(f.cwe_id, f.endpoint_url, f.parameter, f.file_path)


def keys_for(f) -> Set[str]:
    return {k for k in (full_key(f), dast_key(f), sast_key(f)) if k}


class ScanIndex:
    """All match keys of the findings produced by one scan."""

    def __init__(self, findings: Iterable):
        self.findings = list(findings)
        self._by_key = {}
        for f in self.findings:
            for k in keys_for(f):
                self._by_key.setdefault(k, f)

    def find(self, f):
        """The finding in this scan that matches `f` (full fingerprint first, then per-tool keys)."""
        for k in (full_key(f), dast_key(f), sast_key(f)):
            if k and k in self._by_key:
                return self._by_key[k]
        return None


def presence(prev, rescan: ScanIndex, tools_ok: Iterable[str]) -> str:
    """Is a previously reported finding still present in a re-scan whose successful tools are `tools_ok`?"""
    ok = {t.upper() for t in tools_ok}
    sources = {t.upper() for t in (prev.source_tools or [])}
    checks = []  # (tool family ran OK?, key)
    if sources & DAST_TOOLS:
        checks.append((bool(sources & DAST_TOOLS & ok), dast_key(prev)))
    if sources & SAST_TOOLS:
        checks.append((bool(sources & SAST_TOOLS & ok), sast_key(prev)))
    if rescan.find(prev) is not None:
        return PRESENT
    if not checks or not all(ran and key for ran, key in checks):
        return UNKNOWN  # a tool that reported it did not run successfully, or there is nothing to match on
    return ABSENT


def rescan_status(current_status: str, outcome: str) -> str:
    """Status after a targeted re-scan. Only this function (run by the re-scan worker) yields VERIFIED_FIXED."""
    if current_status != "FIX_CLAIMED":
        return current_status
    return {PRESENT: "OPEN", ABSENT: "VERIFIED_FIXED"}.get(outcome, "FIX_CLAIMED")


def carry_forward(current, previous: ScanIndex):
    """The matching finding from an earlier scan (for first_seen), or None if the finding is new."""
    return previous.find(current)


def tools_ok_from_runs(runs: Sequence) -> Set[str]:
    """Tool names whose scan_tool_runs row COMPLETED. Accepts objects or dicts with tool/status."""
    out = set()
    for r in runs:
        tool = r["tool"] if isinstance(r, dict) else r.tool
        status = r["status"] if isinstance(r, dict) else r.status
        if status == "COMPLETED":
            out.add(tool.upper())
    return out
