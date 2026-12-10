"""OWASP ZAP alerts -> Normalized Finding Schema (Doc 02, Sections 2 and 4). Pure Python, no I/O."""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from .fingerprint import fingerprint
from .severity import from_zap_risk, rank

OWASP_2021 = {
    "A01": "Broken Access Control", "A02": "Cryptographic Failures", "A03": "Injection",
    "A04": "Insecure Design", "A05": "Security Misconfiguration", "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures", "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures", "A10": "Server-Side Request Forgery",
}
# Fallback when an alert carries no OWASP tag.
CWE_TO_OWASP = {89: "A03", 79: "A03", 78: "A03", 77: "A03", 22: "A01", 639: "A01", 352: "A01", 200: "A01",
                614: "A05", 1004: "A05", 693: "A05", 1021: "A05", 16: "A05", 319: "A02", 798: "A07"}

# Passive rules for headers/cookies. The HEADERS tool owns these findings, so when it is part of the scan the
# ZAP copies are dropped (otherwise every missing header would be counted twice in the Security Score).
HEADER_COOKIE_PLUGINS = frozenset({
    "10010",  # Cookie No HttpOnly Flag
    "10011",  # Cookie Without Secure Flag
    "10054",  # Cookie without SameSite Attribute
    "10020",  # Missing Anti-clickjacking Header
    "10021",  # X-Content-Type-Options Header Missing
    "10035",  # Strict-Transport-Security Header Not Set
    "10038",  # Content Security Policy (CSP) Header Not Set
})

# Passive rules about a response header the server sends everywhere: one finding per site, not per URL.
SITE_WIDE_PLUGINS = frozenset({
    "10036",  # Server Leaks Version Information via "Server" header
    "10037",  # Server Leaks Information via "X-Powered-By" header
})

_SET_COOKIE = re.compile(r"(?im)^(set-cookie|cookie):[ \t]*([^\r\n]*)")  # keep CRLF line endings intact


def redact_http(raw: str) -> str:
    """Keep header names and cookie names, drop cookie values (they may be live session tokens)."""
    def repl(m):
        kind, value = m.group(1), m.group(2)
        if kind.lower() == "cookie":
            red = "; ".join(p.split("=", 1)[0].strip() + "=<redacted>" for p in value.split(";") if p.strip())
        else:
            name, _, rest = value.partition("=")
            attrs = rest.split(";", 1)[1] if ";" in rest else ""
            red = f"{name}=<redacted>" + (";" + attrs if attrs else "")
        return f"{kind}: {red}"
    return _SET_COOKIE.sub(repl, raw or "")


def _cwe(alert) -> str:
    try:
        n = int(str(alert.get("cweid", "")).strip() or 0)
    except ValueError:
        n = 0
    return f"CWE-{n}" if n > 0 else ""


def owasp_category(alert) -> str:
    for key in (alert.get("tags") or {}):
        m = re.fullmatch(r"OWASP_2021_(A\d\d)", key)
        if m and m.group(1) in OWASP_2021:
            return f"{m.group(1)}:2021 {OWASP_2021[m.group(1)]}"
    cwe = _cwe(alert)
    code = CWE_TO_OWASP.get(int(cwe[4:])) if cwe else None
    return f"{code}:2021 {OWASP_2021[code]}" if code else ""


def _confidence(alert) -> str:
    return "HIGH" if str(alert.get("confidence", "")).strip().lower() in ("high", "confirmed") else "MEDIUM"


def _clip(text, n) -> str:
    text = str(text or "")
    return text if len(text) <= n else text[:n] + "..."


def normalize_alert(alert: dict, message: Optional[dict] = None) -> Optional[dict]:
    """One ZAP alert -> finding fields (Vulnerability model names). None for false positives (risk -1)."""
    try:
        severity = from_zap_risk(alert.get("risk", ""))
    except ValueError:
        return None
    if str(alert.get("confidence", "")).strip().lower() == "false positive":
        return None
    evidence = {
        "source": "ZAP",
        "plugin_id": str(alert.get("pluginId", "")),
        "method": alert.get("method") or "GET",
        "url": alert.get("url", ""),
        "param": alert.get("param", ""),
        "attack": _clip(alert.get("attack"), 500),
        "evidence": _clip(alert.get("evidence"), 500),
        "zap_confidence": alert.get("confidence", ""),
    }
    if message:
        evidence["request"] = _clip(redact_http(message.get("requestHeader", "")), 4000)
        if message.get("requestBody"):
            evidence["request_body"] = _clip(message["requestBody"], 2000)
        evidence["response"] = _clip(redact_http(message.get("responseHeader", "")), 4000)
        if message.get("responseBody"):
            evidence["response_body_excerpt"] = _clip(message["responseBody"], 2000)
    guidance = "\n\n".join(p for p in (
        _clip(alert.get("description"), 2000), "Solution: " + _clip(alert.get("solution"), 2000) if alert.get("solution") else "",
        "References:\n" + _clip(alert.get("reference"), 1000) if alert.get("reference") else "") if p)
    return {
        "title": _clip(alert.get("alert") or alert.get("name") or "ZAP alert", 197),
        "cwe_id": _cwe(alert),
        "owasp_category": owasp_category(alert)[:100],
        "severity": severity,
        "confidence": _confidence(alert),
        "source_tools": ["ZAP"],
        "endpoint_url": alert.get("url", ""),
        "parameter": str(alert.get("param") or "")[:100],
        "http_evidence": evidence,
        "remediation_guidance": guidance,
    }


def normalize_alerts(alerts: Iterable[dict], messages: Optional[Dict[str, dict]] = None,
                     skip_plugins: Iterable[str] = ()) -> List[dict]:
    """Normalize and de-duplicate: ZAP reports the same issue once per request it saw, but a finding is
    identified by its fingerprint (CWE + endpoint path + parameter), so keep the most severe instance."""
    skip = {str(p) for p in skip_plugins}
    messages = messages or {}
    best: Dict[str, dict] = {}
    for alert in alerts:
        if str(alert.get("pluginId", "")) in skip:
            continue
        f = normalize_alert(alert, messages.get(str(alert.get("messageId", ""))))
        if f is None:
            continue
        plugin = str(alert.get("pluginId", ""))
        if plugin in SITE_WIDE_PLUGINS:
            u = urlsplit(f["endpoint_url"])
            f["endpoint_url"], f["parameter"] = f"{u.scheme}://{u.netloc}/", ""
        f["_rank"] = (rank(f["severity"]), f["confidence"] == "HIGH", -int(plugin) if plugin.isdigit() else 0)
        # Alerts without a CWE still need distinct identities: fold the plugin id into the parameter slot.
        key = fingerprint(f["cwe_id"] or f"ZAP-{alert.get('pluginId', '')}", f["endpoint_url"], f["parameter"], "")
        # Most severe, then most confident, then lowest plugin id: deterministic, so a re-scan that sees the
        # same alerts in a different order keeps the same title.
        if key not in best or f["_rank"] > best[key]["_rank"]:
            best[key] = f
    return [{k: v for k, v in f.items() if k != "_rank"} for f in best.values()]
