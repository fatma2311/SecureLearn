"""
python manage.py rotate_keys
Key rotation (Lecture 6: "keys must be regularly rotated ... re-encrypt data").

Procedure:
  1. python manage.py generate_key                       -> new key K2
  2. In .env put the new key FIRST:  FIELD_ENCRYPTION_KEYS=2:K2,1:K1
  3. python manage.py rotate_keys                        -> every value is re-encrypted with key 2
  4. Remove "1:K1" from .env and delete every copy of it -> key destruction
"""
from django.core.management.base import BaseCommand

from accounts.models import User
from security.crypto import decrypt_text, encrypt_text, key_version_of, load_keys
from security.events import log_event

ENCRYPTED_FIELDS = ["national_id_encrypted", "phone_encrypted", "mfa_secret_encrypted"]


class Command(BaseCommand):
    help = "Re-encrypt all encrypted fields with the current (first) key."

    def handle(self, *args, **options):
        current_version, _ = load_keys()
        changed = 0
        for user in User.objects.all():
            updated_fields = []
            for field in ENCRYPTED_FIELDS:
                token = getattr(user, field)
                if token and key_version_of(token) != current_version:
                    setattr(user, field, encrypt_text(decrypt_text(token)))
                    updated_fields.append(field)
            if updated_fields:
                user.save(update_fields=updated_fields)
                changed += len(updated_fields)
        log_event(None, "key_rotation", f"{changed} values re-encrypted with key v{current_version}")
        self.stdout.write(self.style.SUCCESS(f"Re-encrypted {changed} values with key version {current_version}."))
