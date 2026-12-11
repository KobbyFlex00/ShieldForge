from rest_framework import serializers

from .models import HeaderAudit, NetworkService, ScanJob, ScanToolRun, Vulnerability
from .services import ALL_SCAN_TYPES


class TriggerSerializer(serializers.Serializer):
    project = serializers.UUIDField()
    scan_types = serializers.ListField(
        child=serializers.ChoiceField(choices=ALL_SCAN_TYPES), required=False, allow_empty=False,
        help_text="Defaults to every type the project supports: DAST, HEADERS, NMAP, plus SAST when source code is linked.",
    )
    attest = serializers.BooleanField(write_only=True, help_text="Screen 2: the caller confirms they are authorized.")

    def validate_attest(self, value):
        if value is not True:
            raise serializers.ValidationError("You must confirm you are authorized to scan this target.")
        return value

    def validate_scan_types(self, value):
        return [t for t in ALL_SCAN_TYPES if t in set(value)]  # de-duplicate, canonical order


class ToolRunSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScanToolRun
        fields = ["tool", "status", "error_message", "started_at", "completed_at"]


class ScanSerializer(serializers.ModelSerializer):
    project_name = serializers.CharField(source="project.name", read_only=True)
    target_url = serializers.CharField(source="project.target_url", read_only=True)
    triggered_by_email = serializers.EmailField(source="triggered_by.email", read_only=True, default=None)
    tool_runs = ToolRunSerializer(many=True, read_only=True)
    finding_counts = serializers.SerializerMethodField()

    class Meta:
        model = ScanJob
        fields = ["id", "project", "project_name", "target_url", "scan_kind", "trigger", "rescan_finding", "scan_types", "status",
                  "security_score", "triggered_by_email", "created_at", "started_at", "completed_at",
                  "tool_runs", "finding_counts"]
        read_only_fields = fields

    def get_finding_counts(self, obj) -> dict:
        counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
        for sev in obj.vulnerabilities.values_list("severity", flat=True):
            counts[sev] = counts.get(sev, 0) + 1
        return counts


class FindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Vulnerability
        fields = ["id", "scan_job", "fingerprint", "title", "cwe_id", "owasp_category", "severity", "confidence",
                  "source_tools", "endpoint_url", "parameter", "file_path", "line_number", "language",
                  "http_evidence", "vulnerable_snippet", "remediation_patch", "remediation_guidance", "status",
                  "first_seen_scan", "verified_fixed_scan", "updated_at"]
        read_only_fields = fields


class HeaderAuditSerializer(serializers.ModelSerializer):
    class Meta:
        model = HeaderAudit
        fields = ["id", "item_type", "header_name", "observed_value", "is_compliant", "severity",
                  "recommended_config", "vulnerability"]
        read_only_fields = fields


class NetworkServiceSerializer(serializers.ModelSerializer):
    class Meta:
        model = NetworkService
        fields = ["id", "host", "port", "protocol", "state", "service_name", "service_version"]
        read_only_fields = fields


class FindingStatusSerializer(serializers.Serializer):
    status = serializers.ChoiceField(
        choices=["OPEN", "FIX_CLAIMED", "FALSE_POSITIVE"],
        help_text="VERIFIED_FIXED is set only by the re-scan worker. OPEN reverts a claim or a false-positive mark.")
    note = serializers.CharField(required=False, allow_blank=True, max_length=500,
                                 help_text="Optional reason, kept in the audit log.")
