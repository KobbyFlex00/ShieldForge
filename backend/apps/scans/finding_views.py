"""Finding triage and re-scan verification (Doc 05: /api/v1/findings/; Doc 03 phase 5; Doc 04 Screen 3).

Visibility follows the scan's project (Developers: own projects only); anything else is 404.
Auditors are read-only: status changes and re-scans are refused for them (403).
"""
from django.db import transaction
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import mixins, serializers, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle

from apps.accounts import audit
from apps.accounts.permissions import IsAdminOrDeveloper
from apps.projects import source

from . import services
from .models import ScanJob, Vulnerability
from .serializers import FindingSerializer, FindingStatusSerializer, ScanSerializer
from .views import queue_scan, visible_scans

S = Vulnerability.Status


def active_rescan(finding):
    return ScanJob.objects.filter(rescan_finding=finding, status__in=services.ACTIVE).exists()


class FindingViewSet(mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    serializer_class = FindingSerializer

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return Vulnerability.objects.none()
        return Vulnerability.objects.filter(scan_job__in=visible_scans(self.request.user)).select_related(
            "scan_job", "scan_job__project")

    def get_permissions(self):
        if self.action in ("set_status", "rescan"):
            return [IsAdminOrDeveloper()]
        return super().get_permissions()

    def get_throttles(self):
        if self.action == "rescan":
            self.throttle_scope = "scan_trigger"
            return [ScopedRateThrottle()]
        return super().get_throttles()

    @extend_schema(
        request=FindingStatusSerializer,
        responses={200: FindingSerializer,
                   400: OpenApiResponse(description="Invalid status (VERIFIED_FIXED cannot be set by clients)."),
                   404: OpenApiResponse(description="Finding not found."),
                   409: OpenApiResponse(description="Already verified fixed, or a re-scan of it is running.")},
        description="Developers set FIX_CLAIMED or FALSE_POSITIVE (or OPEN to undo). VERIFIED_FIXED can only be "
                    "set by the re-scan worker. Every change is audit-logged.",
    )
    @action(detail=True, methods=["patch"], url_path="status")
    def set_status(self, request, pk=None):
        if request.data.get("status") == S.VERIFIED_FIXED:
            raise serializers.ValidationError(
                {"status": "VERIFIED_FIXED is set only by a re-scan. Mark the finding FIX_CLAIMED and re-scan it."})
        data = FindingStatusSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        new, note = data.validated_data["status"], data.validated_data.get("note", "")
        finding = self.get_object()
        with transaction.atomic():
            finding = Vulnerability.objects.select_for_update().select_related("scan_job").get(id=finding.id)
            if finding.status == S.VERIFIED_FIXED:
                return Response({"detail": "This finding is verified fixed. If it comes back, a new scan "
                                           "reports it as a new finding."}, status=409)
            if active_rescan(finding):
                return Response({"detail": "A re-scan of this finding is running; wait for its result."},
                                status=409)
            before = finding.status
            if new != before:
                finding.status, finding.status_changed_by = new, request.user
                finding.save(update_fields=["status", "status_changed_by", "updated_at"])
                services.rescore(finding.scan_job)
                audit.record(request, "FINDING_STATUS_CHANGED", "finding", entity_id=finding.id,
                             scan=str(finding.scan_job_id), status_before=before, status_after=new,
                             **({"note": note} if note else {}))
        return Response(FindingSerializer(finding).data)

    @extend_schema(
        request=None,
        responses={202: ScanSerializer,
                   400: OpenApiResponse(description="Project unverified or out of scope, or source code missing."),
                   404: OpenApiResponse(description="Finding not found."),
                   409: OpenApiResponse(description="Finding is not FIX_CLAIMED, or a scan is already running.")},
        description="Queues a targeted re-scan that runs only the tools that reported this finding. When it ends, "
                    "the worker sets VERIFIED_FIXED if the finding is gone, reopens it (OPEN) if it is still "
                    "there, or leaves it FIX_CLAIMED if a tool failed and the result is unknown.",
    )
    @action(detail=True, methods=["post"])
    def rescan(self, request, pk=None):
        finding = self.get_object()
        if finding.status != S.FIX_CLAIMED:
            return Response({"detail": "Mark the finding as Fix Claimed before re-scanning it."}, status=409)
        project = finding.scan_job.project
        if not project.is_scannable:
            raise serializers.ValidationError({"project": "Verify ownership of this project before scanning."})
        scan_types = services.rescan_types(finding)
        if not scan_types:
            raise serializers.ValidationError({"detail": "This finding has no scanner to re-run."})
        if "SAST" in scan_types and not source.has_source(project):
            raise serializers.ValidationError(
                {"detail": "Re-scanning a code finding needs source: link a Git repository or upload a ZIP."})
        return queue_scan(request, project, scan_types, rescan_finding=finding)
