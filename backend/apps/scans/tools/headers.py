"""HEADERS tool: fetch the target once (scope-pinned) and audit its security headers and cookies."""
from urllib.parse import urlsplit

from sfcore.headers import OWASP_MISCONFIG, audit_response

from .. import services
from ..models import HeaderAudit
from . import http


def redact(headers):
    """Drop cookie values (they may be live session tokens) but keep their attributes."""
    out = []
    for k, v in headers:
        if k.lower() == "set-cookie":
            name, _, rest = v.partition("=")
            attrs = rest.split(";", 1)[1] if ";" in rest else ""
            v = f"{name}=<redacted>" + (";" + attrs if attrs else "")
        out.append([k, v])
    return out


def run(*, run, scan, target, lab, prev_index, **_):
    result = http.fetch(target, lab)
    items = audit_response(result.headers, is_https=urlsplit(result.url).scheme == "https")
    evidence = {"request": {"method": "GET", "url": result.url, "redirects": result.hops[:-1]},
                "response": {"status": result.status, "headers": redact(result.headers)}}
    for item in items:
        vuln = None
        if not item.compliant and item.severity != "INFO":
            vuln = services.record_finding(
                scan, prev_index,
                title=item.title[:200], cwe_id=item.cwe_id, owasp_category=OWASP_MISCONFIG, severity=item.severity,
                confidence="HIGH",  # observed directly in the live response
                source_tools=["HEADERS"], endpoint_url=result.url, parameter=item.name[:100],
                language=scan.project.language or "", http_evidence=evidence,
                remediation_guidance=f"{item.guidance}\n\n{item.recommended_config}",
            )
        HeaderAudit.objects.create(
            scan_job=scan, item_type=item.item_type, header_name=item.name[:100], observed_value=item.observed,
            is_compliant=item.compliant, severity=item.severity, recommended_config=item.recommended_config,
            vulnerability=vuln,
        )
    return {"final_url": result.url, "status": result.status, "redirects": result.hops[:-1],
            "headers": redact(result.headers), "items_checked": len(items),
            "non_compliant": sum(1 for i in items if not i.compliant)}
