"""Security Score (Doc 02, Section 4). Baseline weights are tunable in Phase 3."""
from __future__ import annotations

from typing import Iterable, Tuple

WEIGHTS = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 4, "LOW": 1, "INFO": 0}
COUNTED_STATUSES = frozenset({"OPEN", "FIX_CLAIMED"})


def security_score(findings: Iterable[Tuple[str, str]]) -> int:
    """findings: iterable of (severity, status). Returns an int in 0..100."""
    penalty = 0
    for severity, status in findings:
        if status in COUNTED_STATUSES:
            penalty += WEIGHTS[severity]
    return max(0, 100 - penalty)
