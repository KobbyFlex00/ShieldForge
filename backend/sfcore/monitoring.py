"""Continuous monitoring: scan schedules and risk alerts. Pure Python, no Django.

After each finished full scan, its findings are compared with the project's baseline (the latest
COMPLETED full scan before it) and with every finding the re-scan worker has VERIFIED_FIXED:

  * REGRESSION   - a finding matches one that was verified fixed: the flaw came back (reported once).
  * NEW_FINDINGS - CRITICAL or HIGH findings that the baseline did not have.
  * SCORE_DROP   - the Security Score fell by SCORE_DROP_POINTS or more.

A project's first scan has no baseline, so it raises no alerts (everything would look "new").
Findings marked FALSE_POSITIVE never raise alerts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, List, Optional

from .regression import ScanIndex, dast_key, full_key, sast_key
from .severity import rank

FREQUENCIES = {"DAILY": timedelta(days=1), "WEEKLY": timedelta(days=7)}
ALERT_SEVERITIES = frozenset({"CRITICAL", "HIGH"})
SCORE_DROP_POINTS = 10
MAX_LISTED = 5  # findings named in one alert; the rest are summarised as "and N more"


def next_run(frequency: str, previous: Optional[datetime], now: datetime) -> datetime:
    """The first run time after `now` on the schedule's grid. Missed runs (the stack was off) are not
    replayed one by one: the schedule simply moves to its next slot."""
    step = FREQUENCIES[frequency]
    nxt = previous or now
    while nxt <= now:
        nxt += step
    return nxt


class StrictIndex:
    """Matches findings for alerts (verified fixes, the baseline's open findings), more strictly than
    re-scan presence. A finding seen at a URL
    must match on its full fingerprint or URL + parameter: the file-level SAST key alone would tie every
    same-CWE finding in one file (e.g. two injectable parameters on one query) to a single fix. Findings
    with no URL (code-only) still match on file + CWE family, so a fix seen by ZAP + Semgrep that comes back
    in Semgrep alone is caught."""

    def __init__(self, fixed: Iterable):
        self.keys = set()
        for g in fixed:
            self.keys.update(k for k in (full_key(g), dast_key(g), sast_key(g)) if k)

    def match(self, f) -> bool:
        keys = [full_key(f), dast_key(f)] + ([] if getattr(f, "endpoint_url", None) else [sast_key(f)])
        return any(k and k in self.keys for k in keys)


@dataclass
class AlertSpec:
    kind: str
    severity: str
    title: str
    message: str
    findings: List[str] = field(default_factory=list)  # ids of the findings involved


def _worst(findings) -> str:
    return max((f.severity for f in findings), key=rank)


def _where(f) -> str:
    where = getattr(f, "parameter", "") or getattr(f, "file_path", "") or getattr(f, "endpoint_url", "")
    return f" ({where})" if where else ""


def _listing(findings) -> str:
    ordered = sorted(findings, key=lambda f: (-rank(f.severity), f.title, _where(f)))
    lines = [f"- [{f.severity}] {f.title}{_where(f)}" for f in ordered[:MAX_LISTED]]
    if len(ordered) > MAX_LISTED:
        lines.append(f"- and {len(ordered) - MAX_LISTED} more")
    return "\n".join(lines)


def evaluate(current: Iterable, baseline: Optional[Iterable], verified_fixed: Iterable = (),
             current_score: Optional[int] = None, baseline_score: Optional[int] = None) -> List[AlertSpec]:
    """Alerts for a finished full scan. `current`/`baseline`/`verified_fixed` are finding objects with
    title, severity, status, cwe_id, endpoint_url, parameter, file_path, source_tools (and id).
    `baseline` is None when the project has no earlier completed full scan."""
    if baseline is None:
        return []
    baseline = list(baseline)
    prev, fixed = ScanIndex(baseline), StrictIndex(verified_fixed)
    open_before = StrictIndex(g for g in baseline if g.status != "VERIFIED_FIXED")
    live = [f for f in current if f.status != "FALSE_POSITIVE"]
    # A regression is reported once, when the flaw comes back: if the baseline already had it open again,
    # it was reported then (it stays visible as an open finding).
    regressions = [f for f in live if fixed.match(f) and not open_before.match(f)]
    back = {id(f) for f in regressions}
    new = [f for f in live if id(f) not in back and f.severity in ALERT_SEVERITIES and prev.find(f) is None]

    alerts = []
    if regressions:
        n = len(regressions)
        alerts.append(AlertSpec(
            "REGRESSION", _worst(regressions),
            f"{n} verified fix{'es' if n > 1 else ''} regressed",
            ("These findings were" if n > 1 else "This finding was")
            + " verified fixed by a re-scan, but this scan found " + ("them" if n > 1 else "it") + " again:\n"
            + _listing(regressions), [str(f.id) for f in regressions if getattr(f, "id", None)]))
    if new:
        n = len(new)
        alerts.append(AlertSpec(
            "NEW_FINDINGS", _worst(new),
            f"{n} new {'critical' if _worst(new) == 'CRITICAL' else 'high'}-risk finding{'s' if n > 1 else ''}",
            "This scan found high-risk " + ("issues" if n > 1 else "an issue") + " that the previous scan did not have:\n"
            + _listing(new),
            [str(f.id) for f in new if getattr(f, "id", None)]))
    if current_score is not None and baseline_score is not None and baseline_score - current_score >= SCORE_DROP_POINTS:
        alerts.append(AlertSpec(
            "SCORE_DROP", "HIGH" if current_score < 50 else "MEDIUM",
            f"Security Score dropped from {baseline_score} to {current_score}",
            f"The Security Score fell by {baseline_score - current_score} points since the previous scan."))
    return alerts
