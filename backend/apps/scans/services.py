"""Scan orchestration helpers shared by the API (trigger) and the Celery worker."""
from __future__ import annotations

import logging
import os
from datetime import timedelta

from celery.exceptions import SoftTimeLimitExceeded
from django.db import transaction
from django.utils import timezone

from apps.accounts.models import AuditLog
from apps.projects.serializers import lab_entries
from sfcore import correlation, patch_scope, patcher, regression, scope, scoring
from sfcore.fingerprint import fingerprint
from sfcore.severity import max_severity, promote_if_correlated, rank

from .models import RemediationTemplate, ScanJob, ScanToolRun, Vulnerability

log = logging.getLogger(__name__)

# Doc 05: scan_types DAST, SAST, HEADERS, NMAP map to tool runs ZAP, SEMGREP, HEADERS, NMAP.
TYPE_TO_TOOL = {"DAST": "ZAP", "SAST": "SEMGREP", "HEADERS": "HEADERS", "NMAP": "NMAP"}
ALL_SCAN_TYPES = list(TYPE_TO_TOOL)
ACTIVE = (ScanJob.Status.QUEUED, ScanJob.Status.RUNNING)
STALE_AFTER = timedelta(minutes=45)  # longer than the Celery hard time limit (30 min)


class ToolError(Exception):
    """An expected tool failure (target unreachable, tool not built yet, no source code...).
    Its message is shown to users; any other exception is logged and reported generically."""


def recheck_scope(project):
    """Scope is validated again at trigger time and at scan start (DNS or the allowlist may have changed).
    Returns (ValidatedTarget, lab_allowlist). Raises scope.ScopeError."""
    lab = lab_entries()
    return scope.validate_target(project.target_url, lab_allowlist=lab), lab


def expire_stale_scans(project):
    """A worker crash would leave a scan RUNNING forever and block the project; fail it after STALE_AFTER."""
    cutoff = timezone.now() - STALE_AFTER
    stale = ScanJob.objects.filter(project=project, status__in=ACTIVE, created_at__lt=cutoff)
    for scan in stale:
        scan.tool_runs.filter(status__in=ACTIVE).update(
            status=ScanToolRun.Status.FAILED, error_message="Scan timed out (worker did not finish).",
            completed_at=timezone.now())
        finalize(scan)


def create_scan(project, user, scan_types, rescan_finding=None, trigger=ScanJob.Trigger.MANUAL):
    kind = ScanJob.Kind.RESCAN if rescan_finding is not None else ScanJob.Kind.FULL
    scan = ScanJob.objects.create(project=project, triggered_by=user, scan_types=list(scan_types),
                                  scan_kind=kind, rescan_finding=rescan_finding, trigger=trigger)
    ScanToolRun.objects.bulk_create([ScanToolRun(scan_job=scan, tool=TYPE_TO_TOOL[t]) for t in scan_types])
    return scan


def previous_index(scan):
    """Findings of the project's most recent finished scan before this one, for first_seen and triage carry-over."""
    # Targeted re-scans run a subset of tools, so they never serve as the baseline for later scans.
    prev = (ScanJob.objects.filter(project=scan.project, created_at__lt=scan.created_at, scan_kind=ScanJob.Kind.FULL,
                                   status__in=(ScanJob.Status.COMPLETED, ScanJob.Status.PARTIAL))
            .order_by("-created_at").first())
    return regression.ScanIndex(prev.vulnerabilities.all() if prev else [])


def record_finding(scan, prev_index, **fields):
    v = Vulnerability(scan_job=scan, **fields)
    v.fingerprint = fingerprint(v.cwe_id, v.endpoint_url, v.parameter, v.file_path)
    earlier = prev_index.find(v)
    if earlier is not None:
        v.first_seen_scan_id = earlier.first_seen_scan_id or earlier.scan_job_id
        if earlier.status == Vulnerability.Status.FALSE_POSITIVE:  # a developer's triage decision persists
            v.status = Vulnerability.Status.FALSE_POSITIVE
            v.status_changed_by_id = earlier.status_changed_by_id
    else:
        v.first_seen_scan = scan
    v.save()
    return v


def execute_tool(run, runners, **ctx):
    run.status, run.started_at = ScanToolRun.Status.RUNNING, timezone.now()
    run.save(update_fields=["status", "started_at"])
    runner = runners.get(run.tool)
    try:
        if runner is None:
            raise ToolError(f"{run.tool} is not available yet.")
        with transaction.atomic():  # a failing tool leaves no half-written findings behind
            run.raw_output = runner(run=run, **ctx)
        run.status, run.error_message = ScanToolRun.Status.COMPLETED, ""
    except SoftTimeLimitExceeded:
        run.status, run.error_message = ScanToolRun.Status.FAILED, "Scan time limit reached."
        run.completed_at = timezone.now()
        run.save(update_fields=["status", "error_message", "completed_at"])
        raise
    except ToolError as exc:
        run.status, run.error_message = ScanToolRun.Status.FAILED, str(exc)[:2000]
    except Exception:  # noqa: BLE001 - one tool failing must not sink the scan; details go to logs only
        log.exception("Tool %s crashed in scan %s", run.tool, run.scan_job_id)
        run.status, run.error_message = ScanToolRun.Status.FAILED, f"Internal error in the {run.tool} runner."
    run.completed_at = timezone.now()
    run.save(update_fields=["status", "error_message", "raw_output", "completed_at"])


def finalize(scan):
    runs = list(scan.tool_runs.all())
    done = [r for r in runs if r.status == ScanToolRun.Status.COMPLETED]
    if runs and len(done) == len(runs):
        scan.status = ScanJob.Status.COMPLETED
    elif done:
        scan.status = ScanJob.Status.PARTIAL
    else:
        scan.status = ScanJob.Status.FAILED
    # A targeted re-scan runs only some tools, so a score for it would not be comparable: none is given.
    scan.security_score = (scoring.security_score(scan.vulnerabilities.values_list("severity", "status"))
                           if done and scan.scan_kind == ScanJob.Kind.FULL else None)
    scan.completed_at = timezone.now()
    scan.save(update_fields=["status", "security_score", "completed_at"])
    return scan


def audit(scan, action, **details):
    AuditLog.objects.create(user_id=scan.triggered_by_id, action=action, entity_type="scan", entity_id=scan.id,
                            details=details or None)


# ------------------------------------------------------------------ DAST + SAST correlation (Doc 02, Section 5)
SAST_FIELDS = ("title", "cwe_id", "owasp_category", "severity", "confidence", "source_tools", "file_path",
               "line_number", "language", "remediation_guidance", "vulnerable_snippet")


def _resolver(scan, workspace):
    from apps.projects import source  # local import: keeps services importable without the source volume
    language = (scan.project.language or "").upper()
    if language == "PYTHON":
        return correlation.make_resolver("PYTHON", python_sources=source.read_sources(workspace, ".py"))
    if language == "PHP":
        return correlation.make_resolver("PHP", repo_files=source.list_files(workspace))
    return lambda url: None


def correlate_and_record(scan, prev_index, use_correlation=True):
    """Merge each DAST finding with the SAST finding in the handler its URL resolves to (same CWE family),
    then record the remaining SAST findings. Correlated HIGH findings become CRITICAL. Idempotent."""
    run = scan.tool_runs.filter(tool="SEMGREP", status=ScanToolRun.Status.COMPLETED).first()
    if run is None or not isinstance(run.raw_output, dict) or "correlation" in run.raw_output:
        return
    sast = run.raw_output.get("findings") or []
    dast_rows = [v for v in scan.vulnerabilities.all()
                 if set(v.source_tools or []) & {"ZAP", "HEADERS"} and v.endpoint_url]  # not NMAP: no route
    pairs = []
    if use_correlation and sast and dast_rows:
        resolve = _resolver(scan, run.raw_output["workspace"])
        as_finding = lambda v: correlation.Finding(title=v.title, severity=v.severity, source_tools=v.source_tools,
                                                    cwe_id=v.cwe_id, endpoint_url=v.endpoint_url, parameter=v.parameter)
        sast_f = [correlation.Finding(title=s["title"], severity=s["severity"], source_tools=s["source_tools"],
                                      cwe_id=s["cwe_id"], file_path=s["file_path"], line_number=s["line_number"])
                  for s in sast]
        pairs = [(v, i) for v, i in zip(dast_rows, correlation.match([as_finding(v) for v in dast_rows], sast_f, resolve))
                 if i is not None]
    with transaction.atomic():
        for v, i in pairs:
            s = sast[i]
            v.severity = promote_if_correlated(max_severity(v.severity, s["severity"]), "VERIFIED_CORRELATED")
            v.confidence = Vulnerability.Confidence.VERIFIED_CORRELATED
            v.source_tools = sorted(set(v.source_tools) | {"SEMGREP"})
            v.file_path, v.line_number, v.vulnerable_snippet = s["file_path"], s["line_number"], s.get("vulnerable_snippet", "")
            v.language = s["language"] or v.language
            v.owasp_category = v.owasp_category or s["owasp_category"]
            v.remediation_guidance = s["remediation_guidance"] + ("\n\n" + v.remediation_guidance if v.remediation_guidance else "")
            v.fingerprint = fingerprint(v.cwe_id, v.endpoint_url, v.parameter, v.file_path)
            earlier = prev_index.find(v)
            if earlier is not None:
                v.first_seen_scan_id = earlier.first_seen_scan_id or earlier.scan_job_id
            v.save()
        consumed = {i for _, i in pairs}
        # The fingerprint excludes line numbers, so same-CWE findings in one file are one finding:
        # keep the most severe, then the first by line.
        best = {}
        for i, s in enumerate(sast):
            if i in consumed:
                continue
            key = fingerprint(s["cwe_id"], "", "", s["file_path"])
            if key not in best or (-rank(s["severity"]), s["line_number"] or 0) < (-rank(best[key]["severity"]), best[key]["line_number"] or 0):
                best[key] = s
        for s in best.values():
            record_finding(scan, prev_index, **{k: s.get(k) for k in SAST_FIELDS if s.get(k) is not None})
        run.raw_output = {**run.raw_output, "correlation": {"correlated": len(pairs), "sast_recorded": len(best),
                                                            "enabled": use_correlation}}
        run.save(update_fields=["raw_output"])


def finish_sast(scan, prev_index):
    """Correlate and record SAST results; if correlation itself crashes, still record SAST findings."""
    try:
        correlate_and_record(scan, prev_index)
    except Exception:  # noqa: BLE001
        log.exception("Correlation failed for scan %s; recording SAST findings uncorrelated", scan.id)
        correlate_and_record(scan, prev_index, use_correlation=False)
    try:
        attach_patches(scan)
    except Exception:  # noqa: BLE001 - patches are an extra; their failure must not fail the scan
        log.exception("Patch generation failed for scan %s", scan.id)


# ------------------------------------------------------------------ patch generation (Doc 02 s.6, Doc 03 phase 4)
EXT_LANGUAGE = {".py": "PYTHON", ".php": "PHP"}


def attach_patches(scan):
    """Attach a Git-style diff of the developer's own code to each supported finding that has a source
    location. Unsupported shapes get the template library's secure pattern as written guidance instead
    (remediation_patch stays NULL). Runs while the scan's source workspace still exists."""
    from apps.projects import source
    run = scan.tool_runs.filter(tool="SEMGREP", status=ScanToolRun.Status.COMPLETED).first()
    if run is None or not isinstance(run.raw_output, dict) or not run.raw_output.get("workspace"):
        return 0
    workspace = run.raw_output["workspace"]
    templates = {(t.cwe_id, t.language): t for t in RemediationTemplate.objects.all()}
    texts, made = {}, 0
    for v in scan.vulnerabilities.filter(remediation_patch__isnull=True).exclude(file_path="").exclude(line_number=None):
        language = EXT_LANGUAGE.get(os.path.splitext(v.file_path)[1].lower(), (v.language or "").upper())
        if not patch_scope.is_patchable(v.cwe_id, language):
            continue
        if v.file_path not in texts:
            texts[v.file_path] = source.read_file(workspace, v.file_path)
        patch = patcher.generate(v.cwe_id, language, v.file_path, texts[v.file_path], v.line_number)
        tpl = templates.get((patch_scope.canonical_cwe(v.cwe_id), language))
        if patch is not None:
            v.remediation_patch = patch.diff
            note = "Auto-generated patch: " + patch.summary + (f" {tpl.explanation}" if tpl else "")
            made += 1
        elif tpl is not None:
            note = (f"No automatic patch for this code shape. Secure pattern ({tpl.title}):\n"
                    f"{tpl.secure_template}\n{tpl.explanation}")
        else:
            continue
        if note not in (v.remediation_guidance or ""):
            v.remediation_guidance = note + ("\n\n" + v.remediation_guidance if v.remediation_guidance else "")
        v.save(update_fields=["remediation_patch", "remediation_guidance", "updated_at"])
    return made


# ------------------------------------------------------------------ triage and re-scan verification (Doc 03 phase 5)
TOOL_TO_TYPE = {tool: t for t, tool in TYPE_TO_TOOL.items()}


def rescan_types(finding):
    """The scan types whose tools originally reported this finding: a targeted re-scan runs only those."""
    return sorted({TOOL_TO_TYPE[t] for t in (finding.source_tools or []) if t in TOOL_TO_TYPE})


def rescore(scan):
    """Re-compute a finished FULL scan's Security Score after a finding's status changed (Doc 02 s.4)."""
    if scan.scan_kind != ScanJob.Kind.FULL or scan.security_score is None:
        return
    scan.security_score = scoring.security_score(scan.vulnerabilities.values_list("severity", "status"))
    scan.save(update_fields=["security_score"])


RESCAN_AUDIT = {"VERIFIED_FIXED": "FINDING_VERIFIED_FIXED", "OPEN": "FINDING_REOPENED"}


def verify_rescan(scan):
    """Run by the worker when a targeted re-scan ends. The only code path that sets VERIFIED_FIXED.

    ABSENT (every tool that reported it ran and none matched) -> VERIFIED_FIXED; PRESENT -> OPEN;
    UNKNOWN (a tool failed) -> stays FIX_CLAIMED. A finding moved off FIX_CLAIMED meanwhile is left alone."""
    if scan.scan_kind != ScanJob.Kind.RESCAN or not scan.rescan_finding_id:
        return None
    tools_ok = regression.tools_ok_from_runs(list(scan.tool_runs.all()))
    index = regression.ScanIndex(scan.vulnerabilities.all())
    with transaction.atomic():
        v = Vulnerability.objects.select_for_update().select_related("scan_job").get(id=scan.rescan_finding_id)
        outcome = regression.presence(v, index, tools_ok)
        before, after = v.status, regression.rescan_status(v.status, outcome)
        if after != before:
            v.status, v.status_changed_by = after, None  # set by the worker, not a person
            if after == Vulnerability.Status.VERIFIED_FIXED:
                v.verified_fixed_scan = scan
            v.save(update_fields=["status", "status_changed_by", "verified_fixed_scan", "updated_at"])
            rescore(v.scan_job)
        action = RESCAN_AUDIT.get(after, "RESCAN_INCONCLUSIVE") if after != before else "RESCAN_INCONCLUSIVE"
        audit(scan, action, finding=str(v.id), outcome=outcome, status_before=before, status_after=after,
              tools_ok=sorted(tools_ok), set_by="re-scan worker")  # user = who requested the re-scan
    return outcome
