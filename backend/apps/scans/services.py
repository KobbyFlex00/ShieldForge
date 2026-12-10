"""Scan orchestration helpers shared by the API (trigger) and the Celery worker."""
from __future__ import annotations

import logging
from datetime import timedelta

from celery.exceptions import SoftTimeLimitExceeded
from django.db import transaction
from django.utils import timezone

from apps.accounts.models import AuditLog
from apps.projects.serializers import lab_entries
from sfcore import regression, scope, scoring
from sfcore.fingerprint import fingerprint

from .models import ScanJob, ScanToolRun, Vulnerability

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


def create_scan(project, user, scan_types):
    scan = ScanJob.objects.create(project=project, triggered_by=user, scan_types=list(scan_types))
    ScanToolRun.objects.bulk_create([ScanToolRun(scan_job=scan, tool=TYPE_TO_TOOL[t]) for t in scan_types])
    return scan


def previous_index(scan):
    """Findings of the project's most recent finished scan before this one, for first_seen and triage carry-over."""
    prev = (ScanJob.objects.filter(project=scan.project, created_at__lt=scan.created_at,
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
    scan.security_score = (scoring.security_score(scan.vulnerabilities.values_list("severity", "status"))
                           if done else None)
    scan.completed_at = timezone.now()
    scan.save(update_fields=["status", "security_score", "completed_at"])
    return scan


def audit(scan, action, **details):
    AuditLog.objects.create(user_id=scan.triggered_by_id, action=action, entity_type="scan", entity_id=scan.id,
                            details=details or None)
