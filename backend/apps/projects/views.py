from django.utils import timezone
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import mixins, serializers, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from apps.accounts import audit
from apps.accounts.models import Role
from apps.accounts.permissions import IsAdmin, IsAdminOrDeveloper
from sfcore import scope, verification

from . import checks
from .models import Project, TargetAllowlist
from .serializers import (AllowlistSerializer, ProjectCreateSerializer, ProjectSerializer, VerifyRequestSerializer,
                          lab_entries)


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
        if self.action in ("create", "verify"):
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


class AllowlistViewSet(mixins.ListModelMixin, mixins.CreateModelMixin, mixins.DestroyModelMixin,
                       viewsets.GenericViewSet):
    permission_classes = [IsAdmin]
    serializer_class = AllowlistSerializer
    queryset = TargetAllowlist.objects.all()

    def perform_create(self, serializer):
        entry = serializer.save(added_by=self.request.user)
        audit.record(self.request, "ALLOWLIST_ADDED", "allowlist", entity_id=entry.id,
                     pattern=entry.pattern, lab=entry.is_lab_target)

    def perform_destroy(self, instance):
        audit.record(self.request, "ALLOWLIST_REMOVED", "allowlist", entity_id=instance.id, pattern=instance.pattern)
        instance.delete()
