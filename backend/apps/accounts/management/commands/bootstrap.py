import os
import secrets

from django.core.management.base import BaseCommand, CommandError

from apps.accounts.models import Role, User
from apps.projects.models import TargetAllowlist


class Command(BaseCommand):
    help = (
        "Create the first Admin from ADMIN_EMAIL / ADMIN_PASSWORD. With --demo, also create a Developer and an "
        "Auditor with random passwords (printed once) and allowlist the local demo target as a lab target."
    )

    def add_arguments(self, parser):
        parser.add_argument("--demo", action="store_true")

    def handle(self, *args, **opts):
        email, password = os.environ.get("ADMIN_EMAIL", ""), os.environ.get("ADMIN_PASSWORD", "")
        if not email or not password:
            raise CommandError("Set ADMIN_EMAIL and ADMIN_PASSWORD in the environment.")
        if not User.objects.filter(email=email.lower()).exists():
            User.objects.create_superuser(email=email, password=password, full_name="ShieldForge Admin")
            self.stdout.write(self.style.SUCCESS(f"Admin {email} created."))
        if opts["demo"]:
            for role, who in ((Role.DEVELOPER, "developer"), (Role.AUDITOR, "auditor")):
                addr = f"{who}@shieldforge.local"
                if not User.objects.filter(email=addr).exists():
                    pw = secrets.token_urlsafe(14)
                    User.objects.create_user(email=addr, password=pw, full_name=f"Demo {who.title()}", role=role)
                    self.stdout.write(f"{addr} / {pw}   (shown once)")
            # Only the demo app's Compose hostname. "localhost" is NOT allowlisted: inside the containers it is the
            # scanner's own loopback, so a lab project on localhost:8000 would point ShieldForge at itself.
            TargetAllowlist.objects.get_or_create(pattern="demo-target", defaults={"is_lab_target": True})
            self.stdout.write(self.style.SUCCESS("Lab target allowlisted: demo-target (use http://demo-target:5000)."))
