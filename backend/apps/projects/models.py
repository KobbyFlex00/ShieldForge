import uuid

from django.conf import settings
from django.db import models


class Project(models.Model):
    class Language(models.TextChoices):
        PHP = "PHP"
        PYTHON = "PYTHON"
        OTHER = "OTHER"

    class RepoType(models.TextChoices):
        GIT = "GIT"
        ZIP = "ZIP"
        NONE = "NONE"

    class VerificationStatus(models.TextChoices):
        UNVERIFIED = "UNVERIFIED"
        VERIFIED = "VERIFIED"
        LAB_MODE = "LAB_MODE"

    class VerificationMethod(models.TextChoices):
        DNS_TXT = "DNS_TXT"
        FILE_TOKEN = "FILE_TOKEN"
        LAB_ALLOWLIST = "LAB_ALLOWLIST"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="projects")
    name = models.CharField(max_length=100)
    target_url = models.CharField(max_length=255)
    language = models.CharField(max_length=10, choices=Language.choices, blank=True, default="")
    repo_type = models.CharField(max_length=10, choices=RepoType.choices, default=RepoType.NONE)
    repo_location = models.CharField(max_length=255, blank=True, default="")
    verification_status = models.CharField(
        max_length=20, choices=VerificationStatus.choices, default=VerificationStatus.UNVERIFIED
    )
    verification_method = models.CharField(max_length=20, choices=VerificationMethod.choices, blank=True, default="")
    verification_token = models.CharField(max_length=64, blank=True, default="")
    verified_at = models.DateTimeField(null=True, blank=True)
    attested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    attested_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "projects"
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["owner"], name="idx_projects_owner")]

    @property
    def is_scannable(self):
        return self.verification_status in (self.VerificationStatus.VERIFIED, self.VerificationStatus.LAB_MODE)


class TargetAllowlist(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    pattern = models.CharField(max_length=255)  # hostname, IP address or CIDR block
    is_lab_target = models.BooleanField(default=False)  # True permits a private/loopback target (e.g. the demo app)
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "target_allowlist"
        ordering = ["created_at"]
