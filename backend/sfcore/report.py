"""Report content (FR-06; Doc 05 /scans/{id}/report/json/ and /pdf/). Pure Python, no Django.

The JSON export and the PDF are two renderings of one report dict, so they always agree. This module
holds the parts worth unit-testing on their own: the executive summary numbers, finding order, and the
plain-language summary text.

Finding statuses are reported as they stand when the report is generated (a finding can be verified
fixed or marked a false positive after its scan), and the Security Score is recomputed the same way.
"""
from __future__ import annotations

from typing import Dict, Iterable, List

from .scoring import COUNTED_STATUSES, security_score

SCHEMA_VERSION = "1.0"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
STATUSES = ("OPEN", "FIX_CLAIMED", "VERIFIED_FIXED", "FALSE_POSITIVE")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
STATUS_RANK = {s: i for i, s in enumerate(STATUSES)}

# Posture bands for the executive summary. Like the score weights (Doc 02 s.4), these are tunable.
POSTURE_BANDS = ((90, "Strong"), (70, "Fair"), (40, "Weak"), (0, "Critical"))


def posture(score) -> str:
    if score is None:
        return "Not scored"
    for floor, label in POSTURE_BANDS:
        if score >= floor:
            return label
    return "Critical"


def is_active(f) -> bool:
    return f.get("status") in COUNTED_STATUSES


def sort_key(f):
    """Most urgent first: severity, then still-active before resolved, then correlated, then title."""
    return (SEV_RANK.get(f.get("severity"), 9), 0 if is_active(f) else 1, STATUS_RANK.get(f.get("status"), 9),
            0 if f.get("confidence") == "VERIFIED_CORRELATED" else 1, f.get("title") or "",
            f.get("endpoint_url") or "", f.get("file_path") or "", f.get("line_number") or 0)


def sort_findings(findings: Iterable[dict]) -> List[dict]:
    return sorted(findings, key=sort_key)


def summarize(findings: Iterable[dict], scored: bool = True) -> Dict:
    findings = list(findings)
    total = {s: 0 for s in SEVERITIES}
    active = {s: 0 for s in SEVERITIES}
    by_status = {s: 0 for s in STATUSES}
    for f in findings:
        sev = f.get("severity")
        if sev in total:
            total[sev] += 1
            if is_active(f):
                active[sev] += 1
        if f.get("status") in by_status:
            by_status[f["status"]] += 1
    score = security_score((f["severity"], f["status"]) for f in findings) if scored else None
    return {
        "security_score": score,
        "posture": posture(score),
        "total_findings": len(findings),
        "active_findings": sum(active.values()),
        "by_severity": total,
        "active_by_severity": active,
        "by_status": by_status,
        "correlated": sum(1 for f in findings if f.get("confidence") == "VERIFIED_CORRELATED"),
        "with_patch": sum(1 for f in findings if f.get("remediation_patch")),
    }


def top_risks(findings: Iterable[dict], limit: int = 5) -> List[dict]:
    """Active CRITICAL and HIGH findings, most urgent first."""
    return [f for f in sort_findings(findings) if is_active(f) and f.get("severity") in ("CRITICAL", "HIGH")][:limit]


def _plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def executive_text(summary: Dict, project_name: str, scan_status: str) -> List[str]:
    """Plain-language paragraphs for non-technical readers."""
    out = []
    a = summary["active_by_severity"]
    if summary["security_score"] is None:
        out.append(f"This targeted re-scan of {project_name} checks specific findings, so it carries no "
                   "Security Score. See each finding's status below.")
    else:
        issues = summary["active_findings"] - a["INFO"]
        line = (f"{project_name} scores {summary['security_score']}/100 ({summary['posture']}). "
                f"{_plural(issues, 'issue')} still need{'s' if issues == 1 else ''} attention: "
                f"{a['CRITICAL']} critical, {a['HIGH']} high, {a['MEDIUM']} medium and {a['LOW']} low.")
        if a["INFO"]:
            line += f" There {'is' if a['INFO'] == 1 else 'are'} also {_plural(a['INFO'], 'informational note')}."
        out.append(line)
    if summary["correlated"]:
        verb = "was" if summary["correlated"] == 1 else "were"
        out.append(f"{_plural(summary['correlated'], 'finding')} {verb} confirmed by both the live attack scan "
                   "and the source code scan, so they are very unlikely to be false alarms. Fix these first.")
    if summary["with_patch"]:
        out.append(f"ShieldForge generated a ready-to-apply code fix for {_plural(summary['with_patch'], 'finding')}.")
    s = summary["by_status"]
    if s["VERIFIED_FIXED"] or s["FIX_CLAIMED"] or s["FALSE_POSITIVE"]:
        out.append(f"Progress: {s['VERIFIED_FIXED']} verified fixed by a re-scan, {s['FIX_CLAIMED']} awaiting "
                   f"verification, and {s['FALSE_POSITIVE']} marked as false positives.")
    if scan_status == "PARTIAL":
        out.append("Some scanners did not finish, so this report may be incomplete. See Scan coverage.")
    elif scan_status == "FAILED":
        out.append("The scan failed, so this report contains no reliable results.")
    return out
