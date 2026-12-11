"""Monitoring API: a project's scan schedule, "run now", and the signed-in user's alerts."""
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema, inline_serializer
from rest_framework import mixins, serializers, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import SAFE_METHODS
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from apps.accounts import audit
from apps.accounts.permissions import AuditorReadOnly
from apps.projects import source
from apps.projects.views import visible_projects
from sfcore import monitoring

from . import monitor
from .models import Alert, ScanSchedule
from .serializers import ScanSerializer
from .services import ALL_SCAN_TYPES


class ScheduleSerializer(serializers.ModelSerializer):
    attested_by_email = serializers.EmailField(source="attested_by.email", read_only=True, default=None)
    effective_scan_types = serializers.SerializerMethodField(
        help_text="The scan types the next run will use (SAST only when source code is linked).")

    class Meta:
        model = ScanSchedule
        fields = ["project", "enabled", "frequency", "scan_types", "effective_scan_types", "next_run_at",
                  "last_run_at", "last_outcome", "last_scan", "attested_by_email", "attested_at", "updated_at"]
        read_only_fields = fields

    def get_effective_scan_types(self, obj) -> list[str]:
        return monitor.default_types(obj.project, obj.scan_types)


class ScheduleUpdateSerializer(serializers.Serializer):
    enabled = serializers.BooleanField()
    frequency = serializers.ChoiceField(choices=ScanSchedule.Frequency.choices)
    scan_types = serializers.ListField(child=serializers.ChoiceField(choices=ALL_SCAN_TYPES), required=False,
                                       help_text="Empty or omitted = every type the project supports.")
    attest = serializers.BooleanField(required=False, default=False, write_only=True,
                                      help_text="Required when enabled: the caller confirms they are authorized "
                                                "to scan this target on a recurring basis.")

    def validate(self, data):
        if data["enabled"] and data.get("attest") is not True:
            raise serializers.ValidationError(
                {"attest": "Confirm you are authorized to scan this target on a schedule."})
        data["scan_types"] = [t for t in ALL_SCAN_TYPES if t in set(data.get("scan_types") or [])]
        return data


class RunNowSerializer(serializers.Serializer):
    outcome = serializers.ChoiceField(choices=ScanSchedule.Outcome.choices)
    scan = ScanSerializer(allow_null=True)


def _project(request, pk):
    return get_object_or_404(visible_projects(request.user), pk=pk)  # other people's projects are 404


class ScheduleView(APIView):
    permission_classes = [AuditorReadOnly]

    def _schedule(self, project):
        return ScanSchedule.objects.select_related("project", "attested_by").filter(project=project).first() \
            or ScanSchedule(project=project)

    @extend_schema(responses={200: ScheduleSerializer, 404: OpenApiResponse(description="Project not found.")},
                   description="The project's recurring-scan schedule (disabled defaults when none is set).")
    def get(self, request, pk):
        return Response(ScheduleSerializer(self._schedule(_project(request, pk))).data)

    @extend_schema(request=ScheduleUpdateSerializer,
                   responses={200: ScheduleSerializer, 400: OpenApiResponse(description="Invalid or not attested."),
                              404: OpenApiResponse(description="Project not found.")},
                   description="Create or change the schedule. Enabling needs `attest: true`; the attestation is "
                               "stored and audit-logged as the standing authorization for every scheduled scan.")
    def put(self, request, pk):
        project = _project(request, pk)
        data = ScheduleUpdateSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        v = data.validated_data
        if "SAST" in v["scan_types"] and not source.has_source(project):
            raise serializers.ValidationError(
                {"scan_types": "SAST needs source code: link a Git repository or upload a ZIP first."})
        if v["enabled"] and not project.is_scannable:
            raise serializers.ValidationError({"enabled": "Verify ownership of this project before scheduling scans."})
        now = timezone.now()
        with transaction.atomic():
            schedule, _ = ScanSchedule.objects.select_for_update().get_or_create(project=project)
            timing_changed = v["enabled"] and (not schedule.enabled or schedule.frequency != v["frequency"]
                                               or schedule.next_run_at is None)
            schedule.enabled, schedule.frequency, schedule.scan_types = v["enabled"], v["frequency"], v["scan_types"]
            if v["enabled"]:
                schedule.attested_by, schedule.attested_at = request.user, now
                if timing_changed:
                    schedule.next_run_at = monitoring.next_run(v["frequency"], None, now)
            else:
                schedule.next_run_at = None
            schedule.save()
            audit.record(request, "SCHEDULE_UPDATED", "project", entity_id=project.id, enabled=v["enabled"],
                         frequency=v["frequency"], scan_types=v["scan_types"] or "all supported",
                         attested=bool(v["enabled"]), target=project.target_url)
        return Response(ScheduleSerializer(self._schedule(project)).data)


class ScheduleRunView(APIView):
    permission_classes = [AuditorReadOnly]
    throttle_scope = "scan_trigger"
    throttle_classes = [ScopedRateThrottle]

    @extend_schema(request=None,
                   responses={202: RunNowSerializer,
                              400: OpenApiResponse(description="Schedule disabled, or the scope re-check failed."),
                              404: OpenApiResponse(description="Project not found."),
                              409: OpenApiResponse(description="A scan is already active for this project.")},
                   description="Runs the scheduled job immediately, exactly as the scheduler would (same scope "
                               "re-check, same alerts). Does not move the next scheduled run.")
    def post(self, request, pk):
        project = _project(request, pk)
        schedule = ScanSchedule.objects.select_related("project__owner", "attested_by").filter(project=project).first()
        if schedule is None or not schedule.enabled:
            return Response({"detail": "Enable the schedule first."}, status=400)
        outcome, scan, reason = monitor.start(schedule, actor=request.user, request=request)
        if outcome == ScanSchedule.Outcome.BLOCKED:
            return Response({"detail": f"Scheduled scan blocked: {reason}"}, status=400)
        if outcome == ScanSchedule.Outcome.BUSY:
            return Response({"detail": reason}, status=409)
        scan = type(scan).objects.select_related("project", "triggered_by").prefetch_related("tool_runs").get(id=scan.id)
        return Response({"outcome": outcome, "scan": ScanSerializer(scan).data}, status=202)


class AlertSerializer(serializers.ModelSerializer):
    project_name = serializers.CharField(source="project.name", read_only=True)

    class Meta:
        model = Alert
        fields = ["id", "project", "project_name", "scan", "kind", "severity", "title", "message", "findings",
                  "created_at", "read_at", "emailed_at"]
        read_only_fields = fields


class AlertViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    """The signed-in user's own alerts. Nobody can see or change another user's alerts."""
    serializer_class = AlertSerializer

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return Alert.objects.none()
        qs = Alert.objects.filter(recipient=self.request.user).select_related("project")
        if self.action == "list" and self.request.query_params.get("unread") in ("1", "true"):
            qs = qs.filter(read_at__isnull=True)
        return qs

    @extend_schema(parameters=[OpenApiParameter("unread", bool, description="Only unread alerts.")])
    def list(self, request, *args, **kwargs):
        return super().list(request, *args, **kwargs)

    @extend_schema(responses=inline_serializer("UnreadCount", {"unread": serializers.IntegerField()}))
    @action(detail=False, methods=["get"], url_path="unread-count")
    def unread_count(self, request):
        return Response({"unread": self.get_queryset().filter(read_at__isnull=True).count()})

    @extend_schema(request=None, responses=AlertSerializer)
    @action(detail=True, methods=["post"])
    def read(self, request, pk=None):
        alert = self.get_object()
        if alert.read_at is None:
            alert.read_at = timezone.now()
            alert.save(update_fields=["read_at"])
        return Response(AlertSerializer(alert).data)

    @extend_schema(request=None, responses=inline_serializer("ReadAll", {"updated": serializers.IntegerField()}))
    @action(detail=False, methods=["post"], url_path="read-all")
    def read_all(self, request):
        return Response({"updated": self.get_queryset().filter(read_at__isnull=True).update(read_at=timezone.now())})
