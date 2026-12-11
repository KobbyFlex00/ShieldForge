"""Continuous monitoring (scheduled scans + alerts). Rules live in sfcore.monitoring; this is the Django side.

Scheduled scans go through the same gates as a manual trigger: the project must be VERIFIED or LAB_MODE,
the target is re-checked against the scope rules (anti-SSRF, lab allowlist) now and again when the
worker starts, and only one scan per project may be active. A blocked run scans nothing, is audit-logged
and raises a SCAN_BLOCKED alert. The schedule's standing authorization (who attested, when) is recorded
with every scan it starts.
"""
from __future__ import annotations

import logging

from django.conf import settings
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.accounts.models import AuditLog, Role, User
from apps.projects import source
from sfcore import monitoring, scope

from . import services
from .models import Alert, ScanJob, ScanSchedule, Vulnerability

log = logging.getLogger(__name__)
FINISHED = (ScanJob.Status.COMPLETED, ScanJob.Status.PARTIAL)


def _audit(action, user, entity_type, entity_id, request=None, **details):
    if request is not None:
        from apps.accounts import audit
        return audit.record(request, action, entity_type, entity_id=entity_id, **details)
    return AuditLog.objects.create(user=user, action=action, entity_type=entity_type, entity_id=entity_id,
                                   details=details or None)


# ------------------------------------------------------------------ alerts
def recipients(project):
    """The project owner plus every active admin."""
    users = {u.id: u for u in User.objects.filter(role=Role.ADMIN, is_active=True)}
    if project.owner.is_active:
        users.setdefault(project.owner_id, project.owner)
    return list(users.values())


def _one_line(text):
    return " ".join(str(text).split())[:180]  # mail headers must not contain newlines


def link_for(alert):
    base = settings.FRONTEND_URL.rstrip("/")
    return f"{base}/scans/{alert.scan_id}" if alert.scan_id else f"{base}/projects/{alert.project_id}"


def send_email(alert):
    """Best effort: a mail server being down must never break a scan. Plain text only."""
    if not alert.recipient.email:
        return False
    body = (f"Project: {alert.project.name} ({alert.project.target_url})\n\n{alert.message}\n\n"
            f"Open in ShieldForge: {link_for(alert)}\n\n"
            "You receive this because you own the project or are a ShieldForge administrator.")
    try:
        send_mail(f"[ShieldForge] {_one_line(alert.project.name)}: {_one_line(alert.title)}", body,
                  settings.DEFAULT_FROM_EMAIL, [alert.recipient.email])
    except Exception:  # noqa: BLE001
        log.exception("Could not email alert %s", alert.id)
        return False
    Alert.objects.filter(id=alert.id).update(emailed_at=timezone.now())
    return True


def raise_alerts(project, scan, specs):
    """Store one Alert row per recipient per spec, then email them once the rows are committed."""
    if not specs:
        return []
    made = [Alert.objects.create(recipient=u, project=project, scan=scan, kind=s.kind, severity=s.severity,
                                 title=s.title[:200], message=s.message, findings=s.findings)
            for s in specs for u in recipients(project)]
    for alert in made:
        _audit("ALERT_RAISED", None, "alert", alert.id, kind=alert.kind, project=str(project.id),
               recipient=alert.recipient.email, scan=str(scan.id) if scan else None)
    ids = [a.id for a in made]
    transaction.on_commit(lambda: [send_email(a) for a in Alert.objects.filter(id__in=ids)
                                   .select_related("recipient", "project")])
    return made


def baseline_scan(scan):
    """The latest COMPLETED full scan before this one. PARTIAL scans are not baselines: a tool that failed
    would make its findings look new next time."""
    return (ScanJob.objects.filter(project=scan.project, scan_kind=ScanJob.Kind.FULL,
                                   status=ScanJob.Status.COMPLETED, created_at__lt=scan.created_at)
            .order_by("-created_at").first())


def after_scan(scan):
    """Run by the worker when a scan ends. Full scans are compared with the baseline; a scheduled scan
    that produced nothing raises SCAN_FAILED."""
    scan.refresh_from_db()
    if scan.scan_kind != ScanJob.Kind.FULL:
        return []
    if scan.status not in FINISHED:
        if scan.trigger == ScanJob.Trigger.SCHEDULED:
            return raise_alerts(scan.project, scan, [monitoring.AlertSpec(
                "SCAN_FAILED", "MEDIUM", "Scheduled scan failed",
                "Every tool in this scheduled scan failed, so the project was not checked. "
                "Open the scan to see each tool's error.")])
        return []
    base = baseline_scan(scan)
    fixed = Vulnerability.objects.filter(scan_job__project=scan.project, status=Vulnerability.Status.VERIFIED_FIXED)
    specs = monitoring.evaluate(
        list(scan.vulnerabilities.all()),
        list(base.vulnerabilities.all()) if base else None,
        verified_fixed=list(fixed),
        current_score=scan.security_score,
        baseline_score=base.security_score if base else None)
    return raise_alerts(scan.project, scan, specs)


# ------------------------------------------------------------------ scheduled scans
def default_types(project, wanted=()):
    has_source = source.has_source(project)
    types = [t for t in services.ALL_SCAN_TYPES if not wanted or t in wanted]
    return [t for t in types if t != "SAST" or has_source]


def _block(schedule, reason, actor=None, request=None):
    project = schedule.project
    _audit("SCHEDULED_SCAN_BLOCKED", actor, "project", project.id, request=request, reason=reason,
           schedule=str(schedule.id), target=project.target_url)
    raise_alerts(project, None, [monitoring.AlertSpec(
        "SCAN_BLOCKED", "HIGH", "Scheduled scan blocked",
        f"The scheduled scan did not run, so this project is not being monitored: {reason}")])
    return ScanSchedule.Outcome.BLOCKED, None, reason


def start(schedule, actor=None, request=None):
    """Start the schedule's scan now. Returns (outcome, scan or None, reason).
    `actor` is a person pressing "Run now"; None means the beat scheduler."""
    project = schedule.project
    if not project.is_scannable:
        outcome = _block(schedule, "the project is not verified.", actor, request)
    else:
        try:
            services.recheck_scope(project)
        except scope.ScopeError as exc:
            outcome = _block(schedule, f"the target failed the scope re-check: {exc}", actor, request)
        else:
            outcome = _queue(schedule, actor, request)
    status, scan, _ = outcome
    ScanSchedule.objects.filter(id=schedule.id).update(last_run_at=timezone.now(), last_outcome=status,
                                                       **({"last_scan": scan} if scan else {}))
    return outcome


def _queue(schedule, actor, request):
    from . import tasks
    project, types = schedule.project, default_types(schedule.project, schedule.scan_types)
    by = actor or schedule.attested_by
    try:
        with transaction.atomic():
            locked = type(project).objects.select_for_update().get(id=project.id)
            services.expire_stale_scans(locked)
            if ScanJob.objects.filter(project=locked, status__in=services.ACTIVE).exists():
                raise IntegrityError
            scan = services.create_scan(locked, by, types, trigger=ScanJob.Trigger.SCHEDULED)
            _audit("SCAN_TRIGGERED", by, "scan", scan.id, request=request, project=str(project.id),
                   target=project.target_url, scan_types=types, scheduled=True, run_now=actor is not None,
                   schedule=str(schedule.id), attested_by=getattr(schedule.attested_by, "email", None),
                   attested_at=schedule.attested_at.isoformat() if schedule.attested_at else None)
            transaction.on_commit(lambda: tasks.run_scan.delay(str(scan.id)))
    except IntegrityError:
        _audit("SCHEDULED_SCAN_SKIPPED", actor, "project", project.id, request=request,
               reason="A scan is already running for this project.", schedule=str(schedule.id))
        return ScanSchedule.Outcome.BUSY, None, "A scan is already running for this project."
    return ScanSchedule.Outcome.QUEUED, scan, ""


def dispatch_due(now=None):
    """Called every minute by Celery beat. Each due schedule is claimed under a row lock (so two beat
    processes can never double-start it) and moved to its next slot before its scan starts."""
    now = now or timezone.now()
    started = []
    for sid in ScanSchedule.objects.filter(enabled=True, next_run_at__lte=now).values_list("id", flat=True):
        with transaction.atomic():
            schedule = (ScanSchedule.objects.select_for_update(skip_locked=True, of=("self",)).select_related("project__owner",
                        "attested_by").filter(id=sid, enabled=True, next_run_at__lte=now).first())
            if schedule is None:
                continue
            schedule.next_run_at = monitoring.next_run(schedule.frequency, schedule.next_run_at, now)
            schedule.save(update_fields=["next_run_at", "updated_at"])
        try:
            started.append(start(schedule))
        except Exception:  # noqa: BLE001 - one broken project must not stop the others
            log.exception("Scheduled scan of project %s failed to start", schedule.project_id)
    return started
