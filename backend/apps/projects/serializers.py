from urllib.parse import urlsplit

from django.conf import settings
from django.utils import timezone
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from sfcore import scope, verification

from .models import Project, TargetAllowlist


def lab_entries():
    return list(TargetAllowlist.objects.filter(is_lab_target=True).values_list("pattern", flat=True))


def validate_target_or_400(url):
    try:
        return scope.validate_target(url, lab_allowlist=lab_entries())
    except scope.ScopeError as exc:
        raise serializers.ValidationError({"target_url": str(exc)})


class _DnsTxtSerializer(serializers.Serializer):
    name = serializers.CharField()
    value = serializers.CharField()


class _FileTokenSerializer(serializers.Serializer):
    path = serializers.CharField()
    content = serializers.CharField()


class VerificationInstructionsSerializer(serializers.Serializer):
    dns_txt = _DnsTxtSerializer()
    file_token = _FileTokenSerializer()


class VerifyRequestSerializer(serializers.Serializer):
    method = serializers.ChoiceField(choices=[Project.VerificationMethod.DNS_TXT.value,
                                              Project.VerificationMethod.FILE_TOKEN.value])


class SourceUploadSerializer(serializers.Serializer):
    archive = serializers.FileField(help_text="ZIP of the application source, at most 50 MB. Never executed.")


class ProjectSerializer(serializers.ModelSerializer):
    owner_email = serializers.EmailField(source="owner.email", read_only=True)
    verification = serializers.SerializerMethodField()

    class Meta:
        model = Project
        fields = ["id", "name", "target_url", "language", "repo_type", "repo_location", "owner", "owner_email",
                  "verification_status", "verification_method", "verified_at", "created_at", "verification"]
        read_only_fields = fields

    @extend_schema_field(VerificationInstructionsSerializer(allow_null=True))
    def get_verification(self, obj):
        """Instructions are only shown to the owner/admin while the project is unverified."""
        if obj.verification_status != Project.VerificationStatus.UNVERIFIED or not obj.verification_token:
            return None
        request = self.context.get("request")
        if request is None or request.user.role not in ("ADMIN", "DEVELOPER"):
            return None
        host = urlsplit(obj.target_url).hostname or ""
        return {
            "dns_txt": {"name": verification.txt_record_name(host), "value": verification.txt_record_value(obj.verification_token)},
            "file_token": {"path": verification.file_path(obj.verification_token), "content": obj.verification_token},
        }


class ProjectCreateSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=100)
    target_url = serializers.CharField(max_length=255)
    language = serializers.ChoiceField(choices=Project.Language.choices, required=False, allow_blank=True, default="")
    repo_type = serializers.ChoiceField(choices=[Project.RepoType.GIT.value, Project.RepoType.NONE.value],
                                        required=False, default=Project.RepoType.NONE)
    repo_location = serializers.CharField(max_length=255, required=False, allow_blank=True, default="")
    attest = serializers.BooleanField(write_only=True)

    def validate_attest(self, value):
        if value is not True:
            raise serializers.ValidationError("You must confirm you are authorized to scan this target.")
        return value

    def validate(self, attrs):
        attrs["validated_target"] = validate_target_or_400(attrs["target_url"])
        repo_type, location = attrs["repo_type"], attrs["repo_location"].strip()
        if repo_type == Project.RepoType.GIT:
            parts = urlsplit(location)
            if parts.scheme != "https" or (parts.hostname or "").lower() not in settings.GIT_HOST_ALLOWLIST:
                raise serializers.ValidationError(
                    {"repo_location": "Git sources must be https:// URLs on: " + ", ".join(settings.GIT_HOST_ALLOWLIST)}
                )
            if parts.username or parts.password:
                raise serializers.ValidationError({"repo_location": "Credentials in the Git URL are not allowed."})
        else:
            location = ""
        attrs["repo_location"] = location
        return attrs

    def create(self, validated):
        user = self.context["request"].user
        now = timezone.now()
        target = validated["validated_target"]
        project = Project(
            owner=user, name=validated["name"], target_url=target.url, language=validated["language"],
            repo_type=validated["repo_type"], repo_location=validated["repo_location"],
            attested_by=user, attested_at=now,
        )
        if target.lab:
            project.verification_status = Project.VerificationStatus.LAB_MODE
            project.verification_method = Project.VerificationMethod.LAB_ALLOWLIST
            project.verified_at = now
        else:
            project.verification_token = verification.new_token()
        project.save()
        return project


class AllowlistSerializer(serializers.ModelSerializer):
    class Meta:
        model = TargetAllowlist
        fields = ["id", "pattern", "is_lab_target", "added_by", "created_at"]
        read_only_fields = ["id", "added_by", "created_at"]

    def validate_pattern(self, value):
        import ipaddress
        import re

        value = value.strip().lower()
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*", value):
                raise serializers.ValidationError("Enter a hostname, IP address or CIDR block.")
        return value


class AllowlistToggleSerializer(serializers.ModelSerializer):
    """PATCH body for an allowlist entry: only the lab-mode flag can change."""

    class Meta:
        model = TargetAllowlist
        fields = ["id", "pattern", "is_lab_target", "added_by", "created_at"]
        read_only_fields = ["id", "pattern", "added_by", "created_at"]
