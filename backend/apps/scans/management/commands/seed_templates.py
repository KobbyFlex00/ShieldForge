from django.core.management.base import BaseCommand

from apps.scans.models import RemediationTemplate
from sfcore.templates_seed import TEMPLATES


class Command(BaseCommand):
    help = "Create or update the built-in remediation templates (idempotent)."

    def handle(self, *args, **options):
        for t in TEMPLATES:
            RemediationTemplate.objects.update_or_create(
                cwe_id=t["cwe_id"], language=t["language"],
                defaults={k: v for k, v in t.items() if k not in ("cwe_id", "language")},
            )
        self.stdout.write(self.style.SUCCESS(f"{len(TEMPLATES)} remediation templates ready."))
