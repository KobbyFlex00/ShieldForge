"""Semgrep JSON results -> Normalized Finding Schema (Doc 02, Sections 2 and 4). Pure Python, no I/O."""
from __future__ import annotations

import re
from typing import List, Optional

from .fingerprint import normalize_cwe, normalize_file
from .severity import from_semgrep


def _first(value):
    if isinstance(value, (list, tuple)):
        return value[0] if value else ""
    return value or ""


def owasp_label(value) -> str:
    """'A03:2021 - Injection' -> 'A03:2021 Injection' (the format ZAP findings use)."""
    text = str(_first(value)).strip()
    m = re.match(r"^(A\d\d:\d{4})\s*-?\s*(.*)$", text)
    return f"{m.group(1)} {m.group(2)}".strip() if m else text


def normalize_result(result: dict, language: str = "") -> Optional[dict]:
    """One Semgrep result -> finding fields (Vulnerability model names), plus `end_line` and `rule_id`
    for the caller. None if the severity is unknown."""
    extra = result.get("extra") or {}
    meta = extra.get("metadata") or {}
    try:
        severity = from_semgrep(extra.get("severity", ""))
    except ValueError:
        return None
    rule_id = str(result.get("check_id", "")).rsplit(".", 1)[-1]
    refs = meta.get("references") or []
    refs = [refs] if isinstance(refs, str) else refs
    guidance = str(extra.get("message", "")).strip()
    if refs:
        guidance += "\n\nReferences:\n" + "\n".join(str(r) for r in refs[:5])
    start = (result.get("start") or {}).get("line")
    end = (result.get("end") or {}).get("line") or start
    return {
        "title": str(meta.get("shortname") or rule_id or "Semgrep finding")[:200],
        "cwe_id": normalize_cwe(_first(meta.get("cwe"))),
        "owasp_category": owasp_label(meta.get("owasp"))[:100],
        "severity": severity,
        "confidence": "HIGH" if str(meta.get("confidence", "")).upper() == "HIGH" else "MEDIUM",
        "source_tools": ["SEMGREP"],
        "file_path": normalize_file(result.get("path"))[:255],
        "line_number": start,
        "language": language,
        "remediation_guidance": guidance,
        "end_line": end,
        "rule_id": rule_id,
    }


def normalize_results(results, language: str = "") -> List[dict]:
    out = [normalize_result(r, language) for r in results or []]
    return [f for f in out if f is not None]
