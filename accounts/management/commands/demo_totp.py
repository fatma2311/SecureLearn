"""
python manage.py demo_totp <username>
DEMO ONLY: prints the current MFA code of a demo account, so the presentation does not depend
on a phone. It refuses to run unless DEMO_TOOLS_ENABLED=True in .env. On a real server this
setting is False, and the command needs server shell access anyway.
"""
import pyotp
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from accounts.models import User


class Command(BaseCommand):
    help = "Print the current TOTP code for a demo account (demo environments only)."

    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, **options):
        if not settings.DEMO_TOOLS_ENABLED:
            raise CommandError("Demo tools are disabled (DEMO_TOOLS_ENABLED=False).")
        user = User.objects.filter(username=options["username"], mfa_enabled=True).first()
        if user is None:
            raise CommandError("No account with MFA enabled has that username.")
        self.stdout.write(pyotp.TOTP(user.get_mfa_secret()).now())
