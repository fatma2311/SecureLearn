"""
python manage.py generate_key
Prints a new random AES-256 key for FIELD_ENCRYPTION_KEYS (Lecture 6: use a proper random key,
never invent one by hand). For the very first key, before .env exists, README.txt shows
the equivalent one-line Python command.
"""
import base64
import os

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Print a new random 256-bit key for field encryption."

    def handle(self, *args, **options):
        self.stdout.write(base64.urlsafe_b64encode(os.urandom(32)).decode())
