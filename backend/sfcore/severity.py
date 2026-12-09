"""Severity normalization (Doc 02, Section 4). Pure Python, no Django."""
from __future__ import annotations

SEVERITY_ORDER = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")

_ZAP = {
    "high": "HIGH", "3": "HIGH",
    "medium": "MEDIUM", "2": "MEDIUM",
    "low": "LOW", "1": "LOW",
    "informational": "INFO", "info": "INFO", "0": "INFO",
}
_SEMGREP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}

# Unexpected exposed admin / database / remote-desktop ports = MEDIUM; everything else INFO.
RISKY_PORTS = frozenset({23, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017})


def rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity)


def max_severity(*severities: str) -> str:
    return max(severities, key=rank)


def from_zap_risk(risk) -> str:
    """ZAP has no Critical level: High/Medium/Low/Informational (or riskcode 3..0)."""
    key = str(risk).strip().lower()
    if key not in _ZAP:
        raise ValueError(f"Unknown ZAP risk level: {risk!r}")
    return _ZAP[key]


def from_semgrep(severity: str) -> str:
    key = str(severity).strip().upper()
    if key not in _SEMGREP:
        raise ValueError(f"Unknown Semgrep severity: {severity!r}")
    return _SEMGREP[key]


def promote_if_correlated(severity: str, confidence: str) -> str:
    """CRITICAL is assigned only when a HIGH finding is VERIFIED_CORRELATED."""
    if severity == "HIGH" and confidence == "VERIFIED_CORRELATED":
        return "CRITICAL"
    return severity


def header_audit_severity(item_type: str, name: str, is_compliant: bool, session_cookie: bool = False) -> str:
    """Missing HttpOnly/Secure on a session cookie = HIGH; missing CSP/HSTS = MEDIUM; other = LOW."""
    if is_compliant:
        return "INFO"
    if item_type == "COOKIE":
        return "HIGH" if session_cookie else "LOW"
    if name.strip().lower() in {"content-security-policy", "strict-transport-security"}:
        return "MEDIUM"
    return "LOW"


def nmap_severity(port: int) -> str:
    return "MEDIUM" if int(port) in RISKY_PORTS else "INFO"
