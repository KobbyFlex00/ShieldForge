"""Scan data model (Doc 05). Views, Celery tasks and tool integrations arrive in Phase 2/3."""
import uuid

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone


class Severity(models.TextChoices):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ScanJob(models.Model):
    class Kind(models.TextChoices):
        FULL = "FULL"
        RESCAN = "RESCAN"

    class Status(models.TextChoices):
        QUEUED = "QUEUED"
        RUNNING = "RUNNING"
        COMPLETED = "COMPLETED"
        PARTIAL = "PARTIAL"
        FAILED = "FAILED"

    class Trigger(models.TextChoices):
        MANUAL = "MANUAL"
        SCHEDULED = "SCHEDULED"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE, related_name="scans")
    trigger = models.CharField(max_length=10, choices=Trigger.choices, default=Trigger.MANUAL)
    triggered_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                     on_delete=models.SET_NULL, related_name="+")
    scan_kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.FULL)
    rescan_finding = models.ForeignKey("scans.Vulnerability", null=True, blank=True,
                                       on_delete=models.SET_NULL, related_name="+")
    scan_types = models.JSONField()  # e.g. ["DAST", "SAST", "HEADERS", "NMAP"]
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.QUEUED)
    security_score = models.IntegerField(null=True, blank=True)
    # started_at stays NULL while QUEUED, so history is ordered by creation time instead.
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "scan_jobs"
        ordering = ["-created_at"]
        constraints = [
            models.CheckConstraint(
                condition=Q(security_score__isnull=True) | (Q(security_score__gte=0) & Q(security_score__lte=100)),
                name="scan_jobs_score_0_100",
            ),
            # Doc 02 s.7: one active scan per project, enforced by the database, not just the API.
            models.UniqueConstraint(
                fields=["project"], condition=Q(status__in=["QUEUED", "RUNNING"]),
                name="uniq_active_scan_per_project",
            ),
        ]
        indexes = [models.Index(fields=["project", "-created_at"], name="idx_scan_jobs_project")]


class ScanToolRun(models.Model):
    class Tool(models.TextChoices):
        ZAP = "ZAP"
        SEMGREP = "SEMGREP"
        NMAP = "NMAP"
        HEADERS = "HEADERS"

    class Status(models.TextChoices):
        QUEUED = "QUEUED"
        RUNNING = "RUNNING"
        COMPLETED = "COMPLETED"
        FAILED = "FAILED"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan_job = models.ForeignKey(ScanJob, on_delete=models.CASCADE, related_name="tool_runs")
    tool = models.CharField(max_length=10, choices=Tool.choices)  # DAST=ZAP, SAST=SEMGREP
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.QUEUED)
    error_message = models.TextField(blank=True, default="")
    raw_output = models.JSONField(null=True, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "scan_tool_runs"
        constraints = [models.UniqueConstraint(fields=["scan_job", "tool"], name="uniq_scan_tool")]
        indexes = [models.Index(fields=["scan_job"], name="idx_tool_runs_scan")]


class Vulnerability(models.Model):
    class Confidence(models.TextChoices):
        VERIFIED_CORRELATED = "VERIFIED_CORRELATED"
        HIGH = "HIGH"
        MEDIUM = "MEDIUM"

    class Status(models.TextChoices):
        OPEN = "OPEN"
        FIX_CLAIMED = "FIX_CLAIMED"
        VERIFIED_FIXED = "VERIFIED_FIXED"
        FALSE_POSITIVE = "FALSE_POSITIVE"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan_job = models.ForeignKey(ScanJob, on_delete=models.CASCADE, related_name="vulnerabilities")
    fingerprint = models.CharField(max_length=64)
    title = models.CharField(max_length=200)
    cwe_id = models.CharField(max_length=20, blank=True, default="")
    owasp_category = models.CharField(max_length=100, blank=True, default="")
    severity = models.CharField(max_length=15, choices=Severity.choices)
    confidence = models.CharField(max_length=20, choices=Confidence.choices)
    source_tools = models.JSONField()  # e.g. ["ZAP", "SEMGREP"]; both present = correlated
    endpoint_url = models.TextField(blank=True, default="")
    parameter = models.CharField(max_length=100, blank=True, default="")
    file_path = models.CharField(max_length=255, blank=True, default="")
    line_number = models.IntegerField(null=True, blank=True)
    language = models.CharField(max_length=10, blank=True, default="")
    http_evidence = models.JSONField(null=True, blank=True)
    vulnerable_snippet = models.TextField(blank=True, default="")
    remediation_patch = models.TextField(null=True, blank=True)  # NULL = outside supported patch scope
    remediation_guidance = models.TextField(blank=True, default="")
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.OPEN)
    status_changed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                          on_delete=models.SET_NULL, related_name="+")
    first_seen_scan = models.ForeignKey(ScanJob, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    verified_fixed_scan = models.ForeignKey(ScanJob, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "vulnerabilities"
        indexes = [
            models.Index(fields=["scan_job"], name="idx_vuln_scan"),
            models.Index(fields=["fingerprint"], name="idx_vuln_fingerprint"),
            models.Index(fields=["status", "severity"], name="idx_vuln_status_severity"),
        ]


class HeaderAudit(models.Model):
    class ItemType(models.TextChoices):
        HEADER = "HEADER"
        COOKIE = "COOKIE"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan_job = models.ForeignKey(ScanJob, on_delete=models.CASCADE, related_name="header_audits")
    item_type = models.CharField(max_length=10, choices=ItemType.choices, default=ItemType.HEADER)
    header_name = models.CharField(max_length=100)  # header name, or cookie name when item_type = COOKIE
    observed_value = models.TextField(blank=True, default="")
    is_compliant = models.BooleanField()
    severity = models.CharField(max_length=15, choices=Severity.choices, blank=True, default="")
    recommended_config = models.TextField(blank=True, default="")
    vulnerability = models.ForeignKey(Vulnerability, null=True, blank=True, on_delete=models.SET_NULL,
                                      related_name="+")

    class Meta:
        db_table = "header_audits"
        indexes = [models.Index(fields=["scan_job"], name="idx_header_scan")]


class NetworkService(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan_job = models.ForeignKey(ScanJob, on_delete=models.CASCADE, related_name="services")
    host = models.CharField(max_length=255)
    port = models.IntegerField()
    protocol = models.CharField(max_length=5, default="tcp")
    state = models.CharField(max_length=20, blank=True, default="")
    service_name = models.CharField(max_length=60, blank=True, default="")
    service_version = models.CharField(max_length=120, blank=True, default="")

    class Meta:
        db_table = "network_services"
        constraints = [models.CheckConstraint(condition=Q(port__gte=1) & Q(port__lte=65535), name="services_port_range")]
        indexes = [models.Index(fields=["scan_job"], name="idx_services_scan")]


class RemediationTemplate(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    cwe_id = models.CharField(max_length=20)
    language = models.CharField(max_length=10, choices=[("PHP", "PHP"), ("PYTHON", "PYTHON")])
    title = models.CharField(max_length=150)
    vulnerable_pattern = models.TextField(blank=True, default="")
    secure_template = models.TextField()
    explanation = models.TextField(blank=True, default="")

    class Meta:
        db_table = "remediation_templates"
        constraints = [models.UniqueConstraint(fields=["cwe_id", "language"], name="uniq_template_cwe_lang")]


class ScanSchedule(models.Model):
    """Continuous monitoring: a recurring full scan of one project (at most one schedule per project)."""

    class Frequency(models.TextChoices):
        DAILY = "DAILY"
        WEEKLY = "WEEKLY"

    class Outcome(models.TextChoices):
        QUEUED = "QUEUED"
        BLOCKED = "BLOCKED"   # scope re-check or verification failed: nothing was scanned
        BUSY = "BUSY"         # another scan of the project was still running

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    project = models.OneToOneField("projects.Project", on_delete=models.CASCADE, related_name="schedule")
    enabled = models.BooleanField(default=False)
    frequency = models.CharField(max_length=10, choices=Frequency.choices, default=Frequency.WEEKLY)
    scan_types = models.JSONField(default=list)  # empty = every type the project supports at run time
    next_run_at = models.DateTimeField(null=True, blank=True)
    last_run_at = models.DateTimeField(null=True, blank=True)
    last_outcome = models.CharField(max_length=10, choices=Outcome.choices, blank=True, default="")
    last_scan = models.ForeignKey(ScanJob, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    # The standing authorization: who confirmed they may scan this target on a schedule, and when.
    attested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")
    attested_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "scan_schedules"
        indexes = [models.Index(fields=["enabled", "next_run_at"], name="idx_schedules_due")]


class Alert(models.Model):
    """One notification for one recipient (the project owner and every active admin each get a row)."""

    class Kind(models.TextChoices):
        NEW_FINDINGS = "NEW_FINDINGS"
        REGRESSION = "REGRESSION"
        SCORE_DROP = "SCORE_DROP"
        SCAN_BLOCKED = "SCAN_BLOCKED"
        SCAN_FAILED = "SCAN_FAILED"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    recipient = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="alerts")
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE, related_name="alerts")
    scan = models.ForeignKey(ScanJob, null=True, blank=True, on_delete=models.SET_NULL, related_name="alerts")
    kind = models.CharField(max_length=20, choices=Kind.choices)
    severity = models.CharField(max_length=15, choices=Severity.choices)
    title = models.CharField(max_length=200)
    message = models.TextField(blank=True, default="")
    findings = models.JSONField(default=list)  # ids of the findings involved
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    read_at = models.DateTimeField(null=True, blank=True)
    emailed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "alerts"
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["recipient", "read_at"], name="idx_alerts_recipient_unread")]
