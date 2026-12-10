"""Scan reports (FR-06; Doc 05 /scans/{id}/report/json/ and /report/pdf/; Doc 04 Screen 9).

build() gathers one report dict; the JSON export is that dict and the PDF renders it, so both agree.

Safety: every scanned value (titles, URLs, evidence, code) is attacker-influenced. ReportLab Paragraphs
parse a small markup language, so all such text is escaped before it reaches a Paragraph; code, diffs
and HTTP evidence are drawn as plain text. Cookie values in evidence were already redacted at ingestion.
"""
from __future__ import annotations

import io
import json
import re
import textwrap
from xml.sax.saxutils import escape

from django.utils import timezone

from sfcore import report

from .models import ScanJob

FINDING_FIELDS = ("id", "fingerprint", "title", "cwe_id", "owasp_category", "severity", "confidence", "status",
                  "source_tools", "endpoint_url", "parameter", "file_path", "line_number", "language",
                  "vulnerable_snippet", "remediation_patch", "remediation_guidance", "http_evidence",
                  "first_seen_scan_id", "verified_fixed_scan_id", "updated_at")
PDF_MAX_FINDINGS = 200  # the JSON export always has all of them
PDF_MAX_CODE_LINES = 60


def _iso(dt):
    return dt.isoformat() if dt else None


def _jsonable(v):
    if hasattr(v, "isoformat"):
        return v.isoformat()
    if hasattr(v, "hex") and not isinstance(v, (bytes, str)):  # UUID
        return str(v)
    return v


def build(scan: ScanJob, user=None) -> dict:
    project = scan.project
    findings = [{k: _jsonable(getattr(v, k)) for k in FINDING_FIELDS} for v in scan.vulnerabilities.all()]
    findings = report.sort_findings(findings)
    summary = report.summarize(findings, scored=scan.scan_kind == ScanJob.Kind.FULL and scan.security_score is not None)
    return {
        "schema_version": report.SCHEMA_VERSION,
        "generated_at": timezone.now().isoformat(),
        "generated_by": getattr(user, "email", None),
        "statuses_as_of": "generation time",
        "project": {"id": str(project.id), "name": project.name, "target_url": project.target_url,
                    "language": project.language, "source": project.repo_type},
        "scan": {"id": str(scan.id), "kind": scan.scan_kind, "status": scan.status, "scan_types": scan.scan_types,
                 "rescan_finding": str(scan.rescan_finding_id) if scan.rescan_finding_id else None,
                 "security_score_at_completion": scan.security_score,
                 "triggered_by": getattr(scan.triggered_by, "email", None),
                 "created_at": _iso(scan.created_at), "started_at": _iso(scan.started_at),
                 "completed_at": _iso(scan.completed_at),
                 "tool_runs": [{"tool": r.tool, "status": r.status, "error_message": r.error_message,
                                "started_at": _iso(r.started_at), "completed_at": _iso(r.completed_at)}
                               for r in scan.tool_runs.order_by("tool")]},
        "executive_summary": {**summary, "text": report.executive_text(summary, project.name, scan.status),
                              "top_risks": [{"id": f["id"], "title": f["title"], "severity": f["severity"],
                                             "status": f["status"], "cwe_id": f["cwe_id"],
                                             "location": _location(f)} for f in report.top_risks(findings)]},
        "findings": findings,
        "header_audits": [{"item_type": h.item_type, "name": h.header_name, "observed_value": h.observed_value,
                           "is_compliant": h.is_compliant, "severity": h.severity,
                           "recommended_config": h.recommended_config}
                          for h in scan.header_audits.order_by("is_compliant", "item_type", "header_name")],
        "network_services": [{"host": s.host, "port": s.port, "protocol": s.protocol, "state": s.state,
                              "service": s.service_name, "version": s.service_version}
                             for s in scan.services.order_by("port")],
    }


def _location(f):
    if f.get("file_path"):
        return f"{f['file_path']}:{f['line_number']}" if f.get("line_number") else f["file_path"]
    return " ".join(x for x in (f.get("endpoint_url") or "", f"[{f['parameter']}]" if f.get("parameter") else "") if x)


def _http_part(part):
    """ZAP stores raw header text; the HEADERS auditor stores {method, url} / {status, headers}."""
    if isinstance(part, str):
        return part.strip()
    if not isinstance(part, dict):
        return ""
    if "method" in part or "url" in part:
        return f"{part.get('method', 'GET')} {part.get('url', '')}".strip()
    lines = [f"HTTP {part['status']}"] if part.get("status") else []
    headers = part.get("headers") or []
    pairs = headers.items() if isinstance(headers, dict) else headers
    lines += [f"{h[0]}: {h[1]}" for h in pairs if isinstance(h, (list, tuple)) and len(h) == 2]
    return "\n".join(lines)


def evidence_text(ev) -> str:
    if not isinstance(ev, dict):
        return ""
    return "\n\n".join(x for x in (_http_part(ev.get("request")), _http_part(ev.get("response"))) if x)


def render_json(data: dict) -> bytes:
    return json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")


def filename(scan: ScanJob, ext: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", scan.project.name.lower()).strip("-")[:40] or "scan"
    return f"shieldforge-report-{slug}-{str(scan.id)[:8]}.{ext}"


# ============================================================================================ PDF
SEV_COLORS = {"CRITICAL": "#8B0000", "HIGH": "#C62828", "MEDIUM": "#E65100", "LOW": "#1565C0", "INFO": "#546E7A"}


def _p(text, style):
    from reportlab.platypus import Paragraph
    return Paragraph(escape(str(text if text is not None else "")).replace("\n", "<br/>"), style)


def _clip(text, limit):
    """Shorten long prose at a word boundary; the JSON export keeps the full text."""
    text = str(text or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(" .,;:") + " ... (full text in the JSON export)"


def _when(iso):
    """'2026-12-10T17:24:39.155316+00:00' -> '2026-12-10 17:24 UTC' (all stored times are UTC)."""
    return f"{iso[:10]} {iso[11:16]} UTC" if iso and len(iso) >= 16 else (iso or "-")


def _code_lines(text, width, max_lines=PDF_MAX_CODE_LINES):
    lines = []
    for raw in str(text or "").replace("\r\n", "\n").replace("\t", "    ").split("\n"):
        lines += textwrap.wrap(raw, width, drop_whitespace=False, replace_whitespace=False) or [""]
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"... {len(lines) - max_lines} more lines in the JSON export"]
    return lines


def render_pdf(data: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Spacer,
                                    Table, TableStyle)

    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=9.5)
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=16, spaceAfter=6, textColor=colors.HexColor("#0D2B45"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12, spaceBefore=8, textColor=colors.HexColor("#0D2B45"))
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10, spaceBefore=6, spaceAfter=3)
    code = ParagraphStyle("c", fontName="Courier", fontSize=7, leading=8.4)
    big = ParagraphStyle("big", parent=body, fontSize=34, leading=38, alignment=TA_CENTER)
    grid = TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B0BEC5")),
                       ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ECEFF1")),
                       ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 8),
                       ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)])
    page_w = A4[0] - 36 * mm
    proj, scan, ex = data["project"], data["scan"], data["executive_summary"]
    out = []

    def table(rows, widths, header=True):
        t = Table([[c if not isinstance(c, str) else _p(c, small) for c in r] for r in rows], colWidths=widths,
                  repeatRows=1 if header else 0)
        t.setStyle(grid if header else TableStyle(grid.getCommands()[:1] + grid.getCommands()[2:]))
        return t

    def sev(s):
        return Paragraph(f'<font color="{SEV_COLORS.get(s, "#000000")}"><b>{escape(s or "-")}</b></font>', small)

    # ---- cover + executive summary
    out += [_p("ShieldForge Security Assessment Report", h1),
            table([["Project", proj["name"]], ["Target", proj["target_url"]],
                   ["Scan", f"{scan['id']} ({scan['kind']}, {scan['status']})"],
                   ["Scan types", ", ".join(scan["scan_types"] or [])],
                   ["Completed", _when(scan["completed_at"])], ["Requested by", scan["triggered_by"] or "-"],
                   ["Report generated", f"{_when(data['generated_at'])} by {data['generated_by'] or '-'}"]],
                  [32 * mm, page_w - 32 * mm], header=False),
            _p("Executive summary", h2)]
    score = ex["security_score"]
    score_cell = [Paragraph(f"<b>{'-' if score is None else score}</b>", big),
                  _p(f"Security Score / 100 - {ex['posture']}", ParagraphStyle("sc", parent=small, alignment=TA_CENTER))]
    sev_rows = [["Severity", "Active", "Total"]] + [[sev(s), str(ex["active_by_severity"][s]), str(ex["by_severity"][s])]
                                                     for s in report.SEVERITIES]
    out.append(Table([[score_cell, table(sev_rows, [28 * mm, 20 * mm, 20 * mm])]], colWidths=[60 * mm, page_w - 60 * mm],
                     style=[("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    out += [Spacer(1, 4)] + [_p(t, body) for t in ex["text"]]
    st = ex["by_status"]
    out.append(_p(f"Status: {st['OPEN']} open, {st['FIX_CLAIMED']} fix claimed, {st['VERIFIED_FIXED']} verified fixed, "
                  f"{st['FALSE_POSITIVE']} false positive. Statuses are as of report generation.", small))
    if ex["top_risks"]:
        out.append(_p("Top risks", h3))
        out.append(table([["Severity", "Finding", "CWE", "Location", "Status"]] +
                         [[sev(r["severity"]), r["title"], r["cwe_id"] or "-", r["location"] or "-", r["status"]]
                          for r in ex["top_risks"]],
                         [20 * mm, 45 * mm, 18 * mm, page_w - 108 * mm, 25 * mm]))
    out.append(_p("Scan coverage", h3))
    out.append(table([["Tool", "Status", "Note"]] + [[r["tool"], r["status"], r["error_message"] or ""] for r in scan["tool_runs"]],
                     [25 * mm, 25 * mm, page_w - 50 * mm]))

    # ---- technical findings
    out += [PageBreak(), _p("Technical findings", h1)]
    findings = data["findings"]
    if not findings:
        out.append(_p("No findings were recorded for this scan.", body))
    for i, f in enumerate(findings[:PDF_MAX_FINDINGS], 1):
        head = Paragraph(f'{i}. <font color="{SEV_COLORS.get(f["severity"], "#000")}">[{escape(f["severity"])}]</font> '
                         f'{escape(f["title"])}', h3)
        meta = [["CWE / OWASP", f"{f['cwe_id'] or '-'} / {f['owasp_category'] or '-'}"],
                ["Status", f["status"]], ["Confidence", f["confidence"]], ["Found by", " + ".join(f["source_tools"] or [])],
                ["Location", _location(f) or "-"]]
        block = [head, table(meta, [28 * mm, page_w - 28 * mm], header=False)]
        if f["remediation_guidance"]:
            block += [Spacer(1, 3), _p(_clip(f["remediation_guidance"], 1500), small)]
        out.append(KeepTogether(block))
        if f["vulnerable_snippet"] and not f["remediation_patch"]:
            out += [_p("Vulnerable code", small), Preformatted("\n".join(_code_lines(f["vulnerable_snippet"], 110)), code)]
        if f["remediation_patch"]:
            out.append(_p("Auto-generated secure fix (red: remove, green: add)", small))
            rows, styles = [], []
            for n, ln in enumerate(_code_lines(f["remediation_patch"], 110)):
                rows.append([Preformatted(ln, code)])
                if ln.startswith("+") and not ln.startswith("+++"):
                    styles.append(("BACKGROUND", (0, n), (0, n), colors.HexColor("#E6FFEC")))
                elif ln.startswith("-") and not ln.startswith("---"):
                    styles.append(("BACKGROUND", (0, n), (0, n), colors.HexColor("#FFEBE9")))
            out.append(Table(rows, colWidths=[page_w], style=[("TOPPADDING", (0, 0), (-1, -1), 0),
                                                             ("BOTTOMPADDING", (0, 0), (-1, -1), 0)] + styles))
        txt = evidence_text(f.get("http_evidence"))
        if txt:
            out += [_p("HTTP evidence", small), Preformatted("\n".join(_code_lines(txt, 110, 20)), code)]
        out.append(Spacer(1, 6))
    if len(findings) > PDF_MAX_FINDINGS:
        out.append(_p(f"{len(findings) - PDF_MAX_FINDINGS} more findings are in the JSON export.", body))

    # ---- hardening + network
    if data["header_audits"]:
        out += [_p("Security headers and cookies", h2),
                table([["Item", "Compliant", "Severity", "Observed", "Recommended"]] +
                      [[f"{h['name']} ({h['item_type'].lower()})", "yes" if h["is_compliant"] else "NO",
                        h["severity"] or "-", _clip(h["observed_value"] or "(missing)", 300),
                        _clip(h["recommended_config"], 1500)]
                       for h in data["header_audits"]],
                      [35 * mm, 16 * mm, 18 * mm, (page_w - 69 * mm) / 2, (page_w - 69 * mm) / 2])]
    if data["network_services"]:
        out += [_p("Open network services", h2),
                table([["Port", "Service", "Version", "State"]] +
                      [[f"{s['port']}/{s['protocol']}", s["service"] or "-", s["version"] or "-", s["state"] or "-"]
                       for s in data["network_services"]],
                      [25 * mm, 35 * mm, page_w - 85 * mm, 25 * mm])]
    out += [Spacer(1, 10), _p("Automated scanning finds many but not all vulnerabilities; a clean report is not proof "
                              "of security. Scans were run only against targets whose ownership was verified or that "
                              "were registered as lab targets.", small)]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#607D8B"))
        canvas.drawString(18 * mm, 10 * mm, f"ShieldForge - {proj['name'][:60]} - scan {scan['id'][:8]} - CONFIDENTIAL")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=18 * mm, title=f"ShieldForge report - {proj['name']}",
                            author="ShieldForge", subject=f"Scan {scan['id']}", invariant=1)
    doc.build(out, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
