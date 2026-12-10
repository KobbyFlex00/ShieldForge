import os
import re

from django.conf import settings
from django.utils import timezone
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import mixins, serializers, viewsets
from rest_framework.decorators import action
from rest_framework.parsers import MultiPartParser
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle

from apps.accounts import audit
from apps.accounts.models import Role
from apps.accounts.permissions import IsAdmin, IsAdminOrDeveloper
from sfcore import scope, verification

from apps.scans.models import ScanJob

from . import checks, source
from .models import Project, TargetAllowlist
from .serializers import (AllowlistSerializer, AllowlistToggleSerializer, ProjectCreateSerializer, ProjectSerializer,
                          SourceUploadSerializer,
                          VerifyRequestSerializer, lab_entries)


def visible_projects(user):
    """Object-level access: Admin/Auditor see all projects; a Developer sees only their own.
    Anything outside this queryset is a 404, never a 403, so IDs cannot be enumerated."""
    qs = Project.objects.select_related("owner")
    if user.role in (Role.ADMIN, Role.AUDITOR):
        return qs
    return qs.filter(owner=user)


class ProjectViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.CreateModelMixin,
                     viewsets.GenericViewSet):
    serializer_class = ProjectSerializer

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):  # OpenAPI generation runs without a real user
            return Project.objects.none()
        return visible_projects(self.request.user)

    def get_permissions(self):
        if self.action in ("create", "verify", "upload_source"):
            return [IsAdminOrDeveloper()]
        return super().get_permissions()

    def get_serializer_class(self):
        return ProjectCreateSerializer if self.action == "create" else ProjectSerializer

    @extend_schema(request=ProjectCreateSerializer, responses={201: ProjectSerializer})
    def create(self, request, *args, **kwargs):
        serializer = ProjectCreateSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        project = serializer.save()
        audit.record(request, "PROJECT_REGISTERED", "project", entity_id=project.id,
                     target=project.target_url, status=project.verification_status, attested=True)
        return Response(ProjectSerializer(project, context={"request": request}).data, status=201)

    @extend_schema(request=VerifyRequestSerializer,
                   responses={200: ProjectSerializer, 400: OpenApiResponse(description="Token not found.")})
    @action(detail=True, methods=["post"], url_path="verify")
    def verify(self, request, pk=None):
        project = self.get_object()
        if project.is_scannable:
            return Response(ProjectSerializer(project, context={"request": request}).data)
        payload = VerifyRequestSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        method = payload.validated_data["method"]
        try:  # scope is re-checked here: DNS may have changed since registration
            target = scope.validate_target(project.target_url, lab_allowlist=lab_entries())
        except scope.ScopeError as exc:
            raise serializers.ValidationError({"target_url": str(exc)})
        if method == Project.VerificationMethod.DNS_TXT:
            ok = verification.check_dns_txt(target.host, project.verification_token, checks.dns_txt_lookup)
        else:
            ok = verification.check_file_token(project.target_url, project.verification_token, checks.http_fetch)
        audit.record(request, "PROJECT_VERIFY_ATTEMPT", "project", entity_id=project.id, method=method, success=ok)
        if not ok:
            return Response({"detail": "Verification token not found. Publish it and try again."}, status=400)
        project.verification_status = Project.VerificationStatus.VERIFIED
        project.verification_method = method
        project.verified_at = timezone.now()
        project.save(update_fields=["verification_status", "verification_method", "verified_at"])
        return Response(ProjectSerializer(project, context={"request": request}).data)

    def get_throttles(self):
        if self.action == "upload_source":
            self.throttle_scope = "source_upload"
            return [ScopedRateThrottle()]
        return super().get_throttles()

    @extend_schema(request={"multipart/form-data": SourceUploadSerializer},
                   responses={200: ProjectSerializer, 400: OpenApiResponse(description="Invalid or unsafe archive."),
                              409: OpenApiResponse(description="A scan is running."),
                              413: OpenApiResponse(description="Larger than 50 MB.")})
    @action(detail=True, methods=["post"], url_path="source", parser_classes=[MultiPartParser])
    def upload_source(self, request, pk=None):
        """Upload the application source as a ZIP (Doc 02, Section 8). Replaces any earlier upload or Git URL."""
        project = self.get_object()  # 404 outside the caller's projects
        too_big = Response({"detail": "The archive is larger than 50 MB."}, status=413)
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            declared = 0
        if declared > settings.ZIP_MAX_BYTES + 64 * 1024:  # refuse before reading the body
            return too_big
        payload = SourceUploadSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        upload = payload.validated_data["archive"]
        if upload.size > settings.ZIP_MAX_BYTES:
            return too_big
        if ScanJob.objects.filter(project=project, status__in=("QUEUED", "RUNNING")).exists():
            return Response({"detail": "A scan is running for this project. Upload again when it finishes."}, status=409)
        try:
            stats = source.install_zip(project.id, upload)
        except source.SourceError as exc:
            audit.record(request, "SOURCE_REJECTED", "project", entity_id=project.id, reason=str(exc))
            raise serializers.ValidationError({"archive": str(exc)})
        name = re.sub(r"[^\w.\- ]", "_", os.path.basename(upload.name or "source.zip"))[:200]
        project.repo_type, project.repo_location = Project.RepoType.ZIP, f"upload:{name}"
        project.save(update_fields=["repo_type", "repo_location"])
        audit.record(request, "SOURCE_UPLOADED", "project", entity_id=project.id, files=stats.files,
                     bytes=stats.bytes, skipped=stats.skipped)
        return Response(ProjectSerializer(project, context={"request": request}).data)


class AllowlistViewSet(mixins.ListModelMixin, mixins.CreateModelMixin, mixins.UpdateModelMixin,
                       mixins.DestroyModelMixin, viewsets.GenericViewSet):
    """Target allowlist (Admin only). PATCH toggles lab mode; the pattern itself cannot be edited (remove and
    re-add instead). Turning lab mode off takes effect at the next scan trigger, which re-checks scope."""

    permission_classes = [IsAdmin]
    queryset = TargetAllowlist.objects.all()
    http_method_names = ["get", "post", "patch", "delete", "head", "options"]

    def get_serializer_class(self):
        return AllowlistToggleSerializer if self.action == "partial_update" else AllowlistSerializer

    def perform_update(self, serializer):
        before = serializer.instance.is_lab_target
        entry = serializer.save()
        audit.record(self.request, "ALLOWLIST_UPDATED", "allowlist", entity_id=entry.id, pattern=entry.pattern,
                     before={"lab": before}, after={"lab": entry.is_lab_target})

    def perform_create(self, serializer):
        entry = serializer.save(added_by=self.request.user)
        audit.record(self.request, "ALLOWLIST_ADDED", "allowlist", entity_id=entry.id,
                     pattern=entry.pattern, lab=entry.is_lab_target)

    def perform_destroy(self, instance):
        audit.record(self.request, "ALLOWLIST_REMOVED", "allowlist", entity_id=instance.id, pattern=instance.pattern)
        instance.delete()
