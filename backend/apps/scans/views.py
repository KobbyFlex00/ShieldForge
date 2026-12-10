import uuid

from django.db import IntegrityError, transaction
from django.http import HttpResponse
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema
from rest_framework import mixins, serializers, viewsets
from rest_framework.decorators import action
from rest_framework.renderers import BaseRenderer, JSONRenderer
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle

from apps.accounts import audit
from apps.accounts.permissions import IsAdminOrDeveloper
from apps.projects import source
from apps.projects.views import visible_projects
from sfcore import scope

from . import reports, services, tasks
from .models import ScanJob, Severity
from .serializers import (FindingSerializer, HeaderAuditSerializer, NetworkServiceSerializer, ScanSerializer,
                          TriggerSerializer)

SEVERITY_ORDER = {s: i for i, s in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])}
SEVERITY_VALUES = list(Severity.values)  # module level: inside the viewset body `list` is the list() action


class PDFRenderer(BaseRenderer):
    """Lets clients send Accept: application/pdf. The view returns the PDF itself; this only renders errors."""
    media_type, format, charset = "application/pdf", "pdf", None

    def render(self, data, accepted_media_type=None, renderer_context=None):
        import json
        return json.dumps(data).encode() if not isinstance(data, bytes) else data


def visible_scans(user):
    """A scan is visible exactly when its project is (Developers: own projects only). Others are 404."""
    return ScanJob.objects.filter(project__in=visible_projects(user)).select_related("project", "triggered_by")


def queue_scan(request, project, scan_types, rescan_finding=None):
    """Scope re-check, one-active-scan rule, audit, and dispatch. Shared by trigger and finding re-scan."""
    try:
        services.recheck_scope(project)
    except scope.ScopeError as exc:  # logged outside any transaction so the record survives the 400
        audit.record(request, "SCAN_BLOCKED", "project", entity_id=project.id, reason=str(exc))
        raise serializers.ValidationError({"project": f"Target failed the scope re-check: {exc}"})
    try:
        with transaction.atomic():
            project = type(project).objects.select_for_update().get(id=project.id)  # serialize triggers
            services.expire_stale_scans(project)
            if ScanJob.objects.filter(project=project, status__in=services.ACTIVE).exists():
                return Response({"detail": "A scan is already running for this project."}, status=409)
            scan = services.create_scan(project, request.user, scan_types, rescan_finding=rescan_finding)
            if rescan_finding is None:
                audit.record(request, "SCAN_TRIGGERED", "scan", entity_id=scan.id, project=str(project.id),
                             target=project.target_url, scan_types=scan_types, attested=True)
            else:
                audit.record(request, "RESCAN_TRIGGERED", "scan", entity_id=scan.id, project=str(project.id),
                             target=project.target_url, scan_types=scan_types, finding=str(rescan_finding.id))
            transaction.on_commit(lambda: tasks.run_scan.delay(str(scan.id)))
    except IntegrityError:  # lost a race with a concurrent trigger: the DB constraint caught it
        return Response({"detail": "A scan is already running for this project."}, status=409)
    scan = visible_scans(request.user).prefetch_related("tool_runs").get(id=scan.id)
    return Response(ScanSerializer(scan).data, status=202)


class ScanViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    serializer_class = ScanSerializer

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return ScanJob.objects.none()
        qs = visible_scans(self.request.user).prefetch_related("tool_runs")
        project = self.request.query_params.get("project")
        if project:
            try:
                qs = qs.filter(project_id=uuid.UUID(project))
            except ValueError:
                return qs.none()
        return qs

    def get_permissions(self):
        if self.action == "trigger":
            return [IsAdminOrDeveloper()]
        return super().get_permissions()

    def get_throttles(self):
        if self.action == "trigger":
            self.throttle_scope = "scan_trigger"
            return [ScopedRateThrottle()]
        if self.action in ("report_pdf", "report_json"):
            self.throttle_scope = "report"
            return [ScopedRateThrottle()]
        return super().get_throttles()

    def _report(self, request, fmt):
        scan = self.get_object()
        if scan.status in services.ACTIVE:
            return Response({"detail": "The scan is still running; export its report when it finishes."}, status=409)
        data = reports.build(scan, request.user)
        body, ctype = ((reports.render_pdf(data), "application/pdf") if fmt == "pdf"
                       else (reports.render_json(data), "application/json"))
        audit.record(request, "REPORT_EXPORTED", "scan", entity_id=scan.id, format=fmt.upper())
        resp = HttpResponse(body, content_type=ctype)
        resp["Content-Disposition"] = f'attachment; filename="{reports.filename(scan, fmt)}"'
        resp["Cache-Control"] = "no-store"  # reports hold vulnerability details
        return resp

    @extend_schema(responses={(200, "application/pdf"): OpenApiTypes.BINARY,
                              404: OpenApiResponse(description="Scan not found."),
                              409: OpenApiResponse(description="Scan still running.")},
                   description="Executive and technical PDF audit report. Finding statuses and the Security Score "
                               "are as of generation time. Audit-logged.")
    @action(detail=True, methods=["get"], url_path="report/pdf", renderer_classes=[JSONRenderer, PDFRenderer])
    def report_pdf(self, request, pk=None):
        return self._report(request, "pdf")

    @extend_schema(responses={(200, "application/json"): OpenApiTypes.OBJECT,
                              404: OpenApiResponse(description="Scan not found."),
                              409: OpenApiResponse(description="Scan still running.")},
                   description="JSON export of the same report (schema_version 1.0), with every finding, its "
                               "evidence and patch. Downloaded as a file. Audit-logged.")
    @action(detail=True, methods=["get"], url_path="report/json")
    def report_json(self, request, pk=None):
        return self._report(request, "json")

    @extend_schema(parameters=[OpenApiParameter("project", OpenApiTypes.UUID, description="Filter by project.")])
    def list(self, request, *args, **kwargs):
        return super().list(request, *args, **kwargs)

    @extend_schema(
        request=TriggerSerializer,
        responses={202: ScanSerializer, 400: OpenApiResponse(description="Project unverified or out of scope."),
                   404: OpenApiResponse(description="Project not found."),
                   409: OpenApiResponse(description="A scan is already active for this project.")},
        description="Queues a unified scan. Requires a VERIFIED or LAB_MODE project; scope is re-validated now "
                    "and again when the worker starts. One active scan per project.",
    )
    @action(detail=False, methods=["post"])
    def trigger(self, request):
        data = TriggerSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        project = visible_projects(request.user).filter(id=data.validated_data["project"]).first()
        if project is None:
            return Response({"detail": "Not found."}, status=404)
        if not project.is_scannable:
            raise serializers.ValidationError({"project": "Verify ownership of this project before scanning."})
        has_source = source.has_source(project)
        scan_types = data.validated_data.get("scan_types")
        if not scan_types:  # default: every scan type this project supports
            scan_types = [t for t in services.ALL_SCAN_TYPES if t != "SAST" or has_source]
        elif "SAST" in scan_types and not has_source:
            raise serializers.ValidationError(
                {"scan_types": "SAST needs source code: link a Git repository or upload a ZIP first."})
        return queue_scan(request, project, scan_types)

    @extend_schema(responses=FindingSerializer(many=True),
                   parameters=[OpenApiParameter("severity", OpenApiTypes.STR, enum=SEVERITY_VALUES),
                               OpenApiParameter("status", OpenApiTypes.STR)])
    @action(detail=True, methods=["get"])
    def findings(self, request, pk=None):
        scan = self.get_object()
        qs = scan.vulnerabilities.all()
        for field in ("severity", "status"):
            value = request.query_params.get(field)
            if value:
                qs = qs.filter(**{field: value.upper()})
        rows = sorted(qs, key=lambda v: (SEVERITY_ORDER.get(v.severity, 9), v.title))
        page = self.paginate_queryset(rows)
        return self.get_paginated_response(FindingSerializer(page, many=True).data)

    @extend_schema(responses=HeaderAuditSerializer(many=True))
    @action(detail=True, methods=["get"], url_path="header-audits")
    def header_audits(self, request, pk=None):
        scan = self.get_object()
        rows = sorted(scan.header_audits.all(), key=lambda h: (h.is_compliant, SEVERITY_ORDER.get(h.severity, 9),
                                                                h.item_type, h.header_name))
        page = self.paginate_queryset(rows)
        return self.get_paginated_response(HeaderAuditSerializer(page, many=True).data)

    @extend_schema(responses=NetworkServiceSerializer(many=True))
    @action(detail=True, methods=["get"], url_path="services")
    def network_services(self, request, pk=None):
        """Open ports and services discovered by Nmap, by port."""
        scan = self.get_object()
        page = self.paginate_queryset(list(scan.services.order_by("port", "protocol")))
        return self.get_paginated_response(NetworkServiceSerializer(page, many=True).data)
