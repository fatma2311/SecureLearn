"""
python manage.py rotate_keys            re-encrypt every value with the current key, then verify
python manage.py rotate_keys --verify   only verify (run this before removing an old key)

Key rotation (Lecture 6: "keys must be regularly rotated ... re-encrypt data").

Procedure:
  1. python manage.py generate_key                       -> new key K2
  2. In .env put the new key FIRST:  FIELD_ENCRYPTION_KEYS=2:K2,1:K1   (restart every worker)
  3. python manage.py rotate_keys                        -> every value is re-encrypted with key 2
                                                            and then verified
  4. Only if step 3 ends with "Verification passed": remove "1:K1" from .env.
     Keep an offline copy of K1 for as long as backups encrypted with it are kept.

M4-KEY-01: each account is re-read and LOCKED (select_for_update) inside its own transaction,
so a profile edit or an MFA reset that happens during rotation waits and is never overwritten
with stale data.
M4-KEY-02: a verification stage checks every value: current key version, decrypts, MFA secrets
present for MFA-enabled accounts. Any problem -> non-zero exit, "do NOT remove the old key".
M4-KEY-03: accounts are processed one by one in primary-key batches (bounded memory); a value
that already uses the current key is skipped, so the command can be interrupted and re-run.
Output and events contain counts and account ids only, never keys or plaintext.
"""
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from accounts.models import User
from security.crypto import DecryptionError, decrypt_text, encrypt_text, key_version_of, load_keys
from security.events import log_event

ENCRYPTED_FIELDS = ["national_id_encrypted", "phone_encrypted", "mfa_secret_encrypted"]


def account_ids(batch_size):
    last = 0
    while True:
        batch = list(User.objects.filter(pk__gt=last).order_by("pk").values_list("pk", flat=True)[:batch_size])
        if not batch:
            return
        yield from batch
        last = batch[-1]


def verify(current_version, batch_size):
    """Return a list of "account <id>: <field>: <problem>" strings (empty = all good)."""
    problems = []
    for pk in account_ids(batch_size):
        user = User.objects.get(pk=pk)
        for field in ENCRYPTED_FIELDS:
            token = getattr(user, field)
            if not token:
                continue
            try:
                decrypt_text(token)
            except DecryptionError:
                problems.append(f"account {pk}: {field}: cannot be decrypted")
                continue
            if key_version_of(token) != current_version:
                problems.append(f"account {pk}: {field}: still uses key v{key_version_of(token)}")
        if user.mfa_enabled and not user.mfa_secret_encrypted:
            problems.append(f"account {pk}: MFA enabled but no secret")
    return problems


class Command(BaseCommand):
    help = "Re-encrypt all encrypted fields with the current (first) key, then verify every value."

    def add_arguments(self, parser):
        parser.add_argument("--verify", action="store_true", help="only verify, change nothing")
        parser.add_argument("--batch-size", type=int, default=200)

    def handle(self, *args, **options):
        current_version, _ = load_keys()
        batch_size = min(1000, max(1, options["batch_size"]))
        changed = failed = 0
        if not options["verify"]:
            for pk in account_ids(batch_size):
                with transaction.atomic():
                    user = User.objects.select_for_update().get(pk=pk)     # fresh, locked copy
                    updated_fields = []
                    for field in ENCRYPTED_FIELDS:
                        token = getattr(user, field)
                        if not token:
                            continue
                        try:
                            if key_version_of(token) == current_version:
                                continue
                            plain = decrypt_text(token)
                        except DecryptionError:
                            failed += 1                                    # left unchanged for investigation
                            continue
                        new_token = encrypt_text(plain)
                        if decrypt_text(new_token) != plain:               # paranoid round-trip check
                            raise CommandError(f"account {pk}: {field}: round-trip check failed")
                        setattr(user, field, new_token)
                        updated_fields.append(field)
                    if updated_fields:
                        user.save(update_fields=updated_fields)
                        changed += len(updated_fields)
            self.stdout.write(f"Re-encrypted {changed} values with key version {current_version}; "
                              f"{failed} could not be decrypted.")

        problems = verify(current_version, batch_size)
        log_event(None, "key_rotation",
                  f"{'verify only; ' if options['verify'] else ''}{changed} values re-encrypted with key "
                  f"v{current_version}; {len(problems)} problems")
        if problems:
            for line in problems[:50]:
                self.stderr.write(line)
            raise CommandError(f"Verification FAILED: {len(problems)} problems. Do NOT remove the old key.")
        self.stdout.write(self.style.SUCCESS(
            f"Verification passed: every encrypted value uses key version {current_version} and decrypts."))
