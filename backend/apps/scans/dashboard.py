"""GET /api/v1/dashboard/summary/ (Doc 04 Screen 1): KPI cards and the Security Score trend.

Everything is limited to the projects the caller can see (Developers: their own; Admin/Auditor: all). Findings are
stored per scan, so "active" counts come from each project's latest finished full scan only; adding up every scan
would count the same issue once per scan.
"""
from datetime import timedelta

from django.db.models import Count
from django.utils import timezone
from drf_spectacular.utils import extend_schema, inline_serializer
from rest_framework import serializers
from rest_framework.decorators import api_view
from rest_framework.response import Response

from apps.projects.views import visible_projects

from .models import ScanJob, Severity, Vulnerability

FINISHED = [ScanJob.Status.COMPLETED, ScanJob.Status.PARTIAL]
ACTIVE = [Vulnerability.Status.OPEN, Vulnerability.Status.FIX_CLAIMED]
TREND_DAYS = 90
TREND_MAX_POINTS = 200

_point = lambda: inline_serializer("TrendPoint", many=True, fields={
    "scan_id": serializers.UUIDField(), "project_id": serializers.UUIDField(), "project_name": serializers.CharField(),
    "completed_at": serializers.DateTimeField(), "score": serializers.IntegerField(),
})
_project = lambda: inline_serializer("ProjectPosture", many=True, fields={
    "id": serializers.UUIDField(), "name": serializers.CharField(),
    "score": serializers.IntegerField(allow_null=True), "scan_id": serializers.UUIDField(allow_null=True),
    "completed_at": serializers.DateTimeField(allow_null=True),
    "active": serializers.DictField(child=serializers.IntegerField()),
})
SummarySerializer = inline_serializer("DashboardSummary", {
    "security_score": serializers.IntegerField(allow_null=True,
                                               help_text="Mean of each project's latest score; null if none yet."),
    "active_critical": serializers.IntegerField(),
    "active_by_severity": serializers.DictField(child=serializers.IntegerField()),
    "verified_fixes": serializers.IntegerField(),
    "scanned_assets": serializers.IntegerField(),
    "total_projects": serializers.IntegerField(),
    "trend": _point(),
    "projects": _project(),
})


def _zero():
    return {s: 0 for s in Severity.values}


def summarize(user):
    projects = list(visible_projects(user).order_by("name"))
    ids = [p.id for p in projects]
    full = ScanJob.objects.filter(project_id__in=ids, scan_kind=ScanJob.Kind.FULL, status__in=FINISHED)

    latest = {}  # project id -> latest finished full scan
    for scan in full.order_by("project_id", "-completed_at", "-created_at").distinct("project_id"):
        latest[scan.project_id] = scan

    counts = {}  # scan id -> {severity: n}
    rows = (Vulnerability.objects.filter(scan_job_id__in=[s.id for s in latest.values()], status__in=ACTIVE)
            .values("scan_job_id", "severity").annotate(n=Count("id")))
    for r in rows:
        counts.setdefault(r["scan_job_id"], _zero())[r["severity"]] = r["n"]

    total = _zero()
    posture = []
    for p in projects:
        scan = latest.get(p.id)
        active = counts.get(scan.id, _zero()) if scan else _zero()
        for k, v in active.items():
            total[k] += v
        posture.append({"id": p.id, "name": p.name, "score": scan.security_score if scan else None,
                        "scan_id": scan.id if scan else None, "completed_at": scan.completed_at if scan else None,
                        "active": active})

    scores = [s.security_score for s in latest.values() if s.security_score is not None]
    since = timezone.now() - timedelta(days=TREND_DAYS)
    trend_qs = (full.filter(security_score__isnull=False, completed_at__gte=since)
                .select_related("project").order_by("-completed_at")[:TREND_MAX_POINTS])
    trend = [{"scan_id": s.id, "project_id": s.project_id, "project_name": s.project.name,
              "completed_at": s.completed_at, "score": s.security_score} for s in reversed(list(trend_qs))]

    # One issue fixed and verified counts once, even if its row exists in several scans.
    verified = (Vulnerability.objects.filter(scan_job__project_id__in=ids, status=Vulnerability.Status.VERIFIED_FIXED)
                .values("scan_job__project_id", "fingerprint").distinct().count())

    return {
        "security_score": round(sum(scores) / len(scores)) if scores else None,
        "active_critical": total[Severity.CRITICAL],
        "active_by_severity": total,
        "verified_fixes": verified,
        "scanned_assets": len(latest),
        "total_projects": len(projects),
        "trend": trend,
        "projects": posture,
    }


@extend_schema(responses=SummarySerializer, operation_id="dashboard_summary",
               description="KPI cards and Security Score trend for the projects the caller can see (all roles).")
@api_view(["GET"])
def summary(request):
    return Response(summarize(request.user))
