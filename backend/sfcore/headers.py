"""HTTP header and cookie audit (Doc 01 "Hardening Simulator", Doc 02 Section 4). Pure Python, no I/O.

Input: the response headers of one fetch. Output: one AuditItem per checked header and per cookie, each
with a severity, a CWE and ready-to-paste Nginx/Apache/PHP (or framework) configuration.
Cookie values are never stored: they may be live session tokens.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

from .severity import header_audit_severity

OWASP_MISCONFIG = "A05:2021 Security Misconfiguration"
SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt|remember|login|user", re.I)


@dataclass
class AuditItem:
    item_type: str  # HEADER or COOKIE
    name: str
    observed: str
    compliant: bool
    severity: str
    cwe_id: str
    title: str
    recommended_config: str
    guidance: str


# name -> (cwe, recommended value, why)
HEADER_RULES = {
    "Content-Security-Policy": (
        "CWE-693", "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        "A Content-Security-Policy limits where scripts may load from, reducing the impact of XSS.",
    ),
    "Strict-Transport-Security": (
        "CWE-319", "max-age=31536000; includeSubDomains",
        "HSTS forces browsers to use HTTPS, preventing downgrade and cookie theft on the network. "
        "Browsers only honour it on HTTPS responses.",
    ),
    "X-Frame-Options": (
        "CWE-1021", "DENY",
        "Prevents the page being framed by other sites (clickjacking). CSP frame-ancestors also satisfies this.",
    ),
    "X-Content-Type-Options": (
        "CWE-693", "nosniff",
        "Stops browsers MIME-sniffing responses into executable types.",
    ),
    "Referrer-Policy": (
        "CWE-200", "strict-origin-when-cross-origin",
        "Stops full URLs (which may contain tokens) leaking to other sites in the Referer header.",
    ),
}


def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.\-]", "_", name)[:100] or "cookie"


def header_config(name: str, value: str) -> str:
    return "\n".join([
        f'# Nginx (server block)\nadd_header {name} "{value}" always;',
        f'# Apache (.htaccess or vhost)\nHeader always set {name} "{value}"',
        f'# PHP (before any output)\nheader("{name}: {value}");',
    ])


def cookie_config(name: str) -> str:
    n = _safe_name(name)
    return "\n".join([
        f"# PHP\nsetcookie('{n}', $value, ['secure' => true, 'httponly' => true, 'samesite' => 'Strict', 'path' => '/']);",
        f"# Python (Flask/Django response)\nresponse.set_cookie('{n}', value, secure=True, httponly=True, samesite='Strict')",
        f"# Nginx (reverse proxy)\nproxy_cookie_flags {n} secure httponly samesite=strict;",
    ])


def _get(headers: Iterable[Tuple[str, str]], name: str) -> Optional[str]:
    values = [v for k, v in headers if k.lower() == name.lower()]
    return ", ".join(values) if values else None


def _check_header(name: str, value: Optional[str], all_headers, is_https: bool) -> Tuple[bool, str]:
    """(compliant, observed note)"""
    if name == "X-Frame-Options":
        csp = (_get(all_headers, "Content-Security-Policy") or "").lower()
        if value and value.strip().upper() in ("DENY", "SAMEORIGIN"):
            return True, value
        if "frame-ancestors" in csp:
            return True, "(covered by CSP frame-ancestors)"
        return False, value or "(missing)"
    if value is None or not value.strip():
        note = "(missing)"
        if name == "Strict-Transport-Security" and not is_https:
            note = "(missing; target is served over plain HTTP)"
        return False, note
    v = value.strip()
    if name == "Strict-Transport-Security":
        m = re.search(r"max-age\s*=\s*\"?(\d+)", v, re.I)
        return bool(m and int(m.group(1)) >= 15552000), v  # at least 180 days
    if name == "X-Content-Type-Options":
        return v.lower() == "nosniff", v
    if name == "Referrer-Policy":
        return "unsafe-url" not in v.lower(), v
    return True, v


@dataclass
class ParsedCookie:
    name: str
    secure: bool
    httponly: bool
    samesite: str  # "" when absent
    other_attrs: List[str]


def parse_set_cookie(raw: str) -> Optional[ParsedCookie]:
    parts = [p.strip() for p in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    if not name:
        return None
    secure = httponly = False
    samesite, other = "", []
    for attr in parts[1:]:
        key, _, val = attr.partition("=")
        k = key.strip().lower()
        if k == "secure":
            secure = True
        elif k == "httponly":
            httponly = True
        elif k == "samesite":
            samesite = val.strip().capitalize()
        elif k:
            other.append(key.strip() + ("=" + val.strip() if val and k in ("path", "domain") else ""))
    return ParsedCookie(name, secure, httponly, samesite, other)


def _audit_cookie(c: ParsedCookie) -> AuditItem:
    missing = [flag for flag, ok in (("HttpOnly", c.httponly), ("Secure", c.secure),
                                     ("SameSite", c.samesite in ("Strict", "Lax"))) if not ok]
    compliant = not missing
    is_session = bool(SESSION_COOKIE.search(c.name))
    session_risk = is_session and ("HttpOnly" in missing or "Secure" in missing)
    severity = header_audit_severity("COOKIE", c.name, compliant, session_cookie=session_risk)
    if "Secure" in missing:
        cwe = "CWE-614"
    elif "HttpOnly" in missing:
        cwe = "CWE-1004"
    else:
        cwe = "CWE-1275"  # SameSite only
    present = [f for f, ok in (("HttpOnly", c.httponly), ("Secure", c.secure)) if ok]
    if c.samesite:
        present.append(f"SameSite={c.samesite}")
    observed = "flags: " + (", ".join(present + c.other_attrs) or "none")
    if missing:
        observed += "; missing: " + ", ".join(missing)
    kind = "session cookie" if is_session else "cookie"
    return AuditItem(
        item_type="COOKIE", name=c.name, observed=observed, compliant=compliant, severity=severity, cwe_id=cwe,
        title=f"Insecure {kind} '{_safe_name(c.name)}' (missing {', '.join(missing)})" if missing
        else f"Cookie '{_safe_name(c.name)}' flags OK",
        recommended_config=cookie_config(c.name),
        guidance="Set HttpOnly so scripts cannot read the cookie, Secure so it is only sent over HTTPS, and "
                 "SameSite=Strict (or Lax) so it is not sent on cross-site requests.",
    )


def audit_response(headers: Iterable[Tuple[str, str]], is_https: bool) -> List[AuditItem]:
    """Audit one response. `headers` is a list of (name, value) pairs; Set-Cookie may repeat."""
    headers = list(headers)
    items: List[AuditItem] = []
    for name, (cwe, recommended, why) in HEADER_RULES.items():
        compliant, observed = _check_header(name, _get(headers, name), headers, is_https)
        items.append(AuditItem(
            item_type="HEADER", name=name, observed=observed, compliant=compliant,
            severity=header_audit_severity("HEADER", name, compliant), cwe_id=cwe,
            title=f"Missing or weak {name} header" if not compliant else f"{name} present",
            recommended_config=header_config(name, recommended), guidance=why,
        ))
    cookies = {}
    for k, v in headers:
        if k.lower() == "set-cookie":
            parsed = parse_set_cookie(v)
            if parsed:
                cookies[parsed.name] = parsed  # last one wins, like a browser
    items.extend(_audit_cookie(c) for c in cookies.values())
    return items
