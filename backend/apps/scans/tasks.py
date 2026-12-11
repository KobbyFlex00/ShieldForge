"""Celery scan pipeline (Doc 03, Phase 3): QUEUED -> RUNNING -> COMPLETED / PARTIAL / FAILED."""
from celery import shared_task
from celery.exceptions import SoftTimeLimitExceeded
from django.utils import timezone

from apps.projects import source
from sfcore import scope

from . import monitor, services
from .models import ScanJob, ScanToolRun
from .tools import headers, nmap, semgrep, zap

RUNNERS = {"HEADERS": headers.run, "ZAP": zap.run, "SEMGREP": semgrep.run, "NMAP": nmap.run}


@shared_task(acks_late=True, soft_time_limit=60 * 28)
def run_scan(scan_id):
    # Claim the job atomically so a redelivered task never runs the same scan twice.
    claimed = ScanJob.objects.filter(id=scan_id, status=ScanJob.Status.QUEUED).update(
        status=ScanJob.Status.RUNNING, started_at=timezone.now())
    if not claimed:
        return
    scan = ScanJob.objects.select_related("project").get(id=scan_id)
    try:
        try:
            target, lab = services.recheck_scope(scan.project)  # Doc 02 s.7: re-validate at scan start
        except scope.ScopeError as exc:
            scan.tool_runs.update(status=ScanToolRun.Status.FAILED, completed_at=timezone.now(),
                                  error_message=f"Scope re-check failed: {exc}")
            services.audit(scan, "SCAN_BLOCKED", reason=str(exc), target=scan.project.target_url)
            return
        prev_index = services.previous_index(scan)
        for run in scan.tool_runs.order_by("tool"):
            services.execute_tool(run, RUNNERS, scan=scan, target=target, lab=lab, prev_index=prev_index)
        services.finish_sast(scan, prev_index)  # after every tool: DAST + SAST correlation
    except SoftTimeLimitExceeded:
        scan.tool_runs.filter(status__in=services.ACTIVE).update(
            status=ScanToolRun.Status.FAILED, error_message="Scan time limit reached.", completed_at=timezone.now())
    finally:
        source.remove_scan_workspace(semgrep.scan_workspace(scan))  # Git clones live for one scan only
        services.finalize(scan)
        try:
            services.verify_rescan(scan)  # no-op for full scans; failed tools give UNKNOWN (stays FIX_CLAIMED)
        except Exception:  # noqa: BLE001
            services.log.exception("Re-scan verification failed for scan %s", scan.id)
        try:
            monitor.after_scan(scan)  # risk alerts: new high-risk findings, regressed fixes, score drops
        except Exception:  # noqa: BLE001
            services.log.exception("Alert evaluation failed for scan %s", scan.id)


@shared_task
def dispatch_due_schedules():
    """Celery beat, every minute: start each scheduled scan that is due."""
    return [outcome for outcome, _, _ in monitor.dispatch_due()]
