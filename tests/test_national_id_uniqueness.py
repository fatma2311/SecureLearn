import base64
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
import secrets
from threading import Barrier
from unittest.mock import patch

from django.conf import settings
from django.core import checks
from django.core.management import call_command
from django.db import IntegrityError, close_old_connections, connection, connections, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.migrations.recorder import MigrationRecorder
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse

from accounts.identity import identity_conflict
from accounts.models import NationalIDKeyBinding, User
from accounts.national_id import NationalIDConfigurationError, load_national_id_key
from security.crypto import encrypt_text
from security.models import SecurityEvent
from tests.base import bind_test_national_id_key

NATIONAL_ID = f"{15:014d}"
OTHER_ID = f"{16:014d}"
BEFORE = ("accounts", "0002_identity_uniqueness")
AFTER = ("accounts", "0003_national_id_uniqueness")


def fresh_key():
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def registration(username, national_id=NATIONAL_ID, role=User.ROLE_STUDENT):
    password = "Temporary-Fictional-Password-2046"
    return {
        "username": username, "first_name": "Fictional", "last_name": "Person",
        "email": f"{username}@example.test", "account_type": role, "national_id": national_id,
        "password1": password, "password2": password,
    }


def account(username, national_id=NATIONAL_ID, **kwargs):
    user = User(username=username, **kwargs)
    user.set_national_id(national_id)
    user.save()
    return user


@override_settings(SECURE_SSL_REDIRECT=False)
class NationalIDTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        bind_test_national_id_key()

    def test_randomized_ciphertexts_and_equal_blind_indexes(self):
        owner = account("id-owner")
        contender = User(username="id-contender")
        contender.set_national_id(NATIONAL_ID)
        self.assertTrue(owner.national_id_encrypted != contender.national_id_encrypted)
        self.assertTrue(owner.national_id_blind_index == contender.national_id_blind_index)
        self.assertTrue(owner.get_national_id() == NATIONAL_ID)
        with self.assertRaises(IntegrityError) as caught, transaction.atomic():
            contender.save()
        self.assertEqual(identity_conflict(caught.exception)[0], "national_id")

    def test_blank_cli_accounts_and_database_pair_constraint(self):
        for username in ("cli-first", "cli-second"):
            user = User.objects.create_superuser(username)
            self.assertIsNone(user.national_id_blind_index)
        user = account("has-identity")
        for encrypted, digest in ((user.national_id_encrypted, None), ("", user.national_id_blind_index),
                                  (user.national_id_encrypted, bytes(31))):
            with self.assertRaises(IntegrityError) as caught, transaction.atomic():
                User.objects.create(username="invalid-pair", national_id_encrypted=encrypted,
                                    national_id_blind_index=digest)
            self.assertEqual(caught.exception.__cause__.diag.constraint_name, "accounts_user_national_id_pair")
            self.assertIsNone(identity_conflict(caught.exception))

    def test_duplicate_registration_is_role_and_status_independent(self):
        account("inactive-owner", role=User.ROLE_ADMIN, is_active=False)
        response = self.client.post(reverse("accounts:register"), registration("candidate", role=User.ROLE_INSTRUCTOR))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Registration could not be completed with the supplied ID.")
        self.assertTrue(NATIONAL_ID.encode("ascii") not in response.content)
        self.assertFalse(User.objects.filter(username="candidate").exists())
        self.assertFalse(SecurityEvent.objects.filter(event_type="registration").exists())
        response = self.client.post(reverse("accounts:register"), registration("distinct", OTHER_ID))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(SecurityEvent.objects.filter(event_type="registration").count(), 1)

    def test_canonicalization_preserves_leading_zeroes_and_existing_outer_trimming(self):
        for invalid in ("", NATIONAL_ID[:-1], NATIONAL_ID + "1", "١" * 14, NATIONAL_ID[:4] + " " + NATIONAL_ID[5:]):
            data = registration("invalid.case", invalid)
            response = self.client.post(reverse("accounts:register"), data)
            self.assertEqual(response.status_code, 200)
            self.assertIn("national_id", response.context["form"].errors)
        response = self.client.post(reverse("accounts:register"), registration("trimmed", f" {NATIONAL_ID} "))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(User.objects.get(username="trimmed").get_national_id() == NATIONAL_ID)
        self.assertFalse(User.objects.filter(username="invalid.case").exists())

    def test_key_validation_rejects_missing_malformed_and_reused_keys(self):
        encryption_key = settings.FIELD_ENCRYPTION_KEYS.split(",")[0].split(":", 1)[1]
        for invalid in ("", "invalid", base64.urlsafe_b64encode(bytes(32)).decode(), encryption_key):
            with override_settings(NATIONAL_ID_BLIND_INDEX_KEY=invalid):
                with self.assertRaises(NationalIDConfigurationError):
                    load_national_id_key()
                ids = {issue.id for issue in checks.run_checks(include_deployment_checks=True)}
                self.assertIn("security.E007", ids)

    def test_wrong_key_or_missing_binding_fails_closed(self):
        with override_settings(NATIONAL_ID_BLIND_INDEX_KEY=fresh_key()):
            response = self.client.post(reverse("accounts:register"), registration("wrong.key"))
            self.assertEqual(response.status_code, 503)
        NationalIDKeyBinding.objects.all().delete()
        response = self.client.post(reverse("accounts:register"), registration("missing.binding"))
        self.assertEqual(response.status_code, 503)
        self.assertFalse(User.objects.filter(username__in=["wrong.key", "missing.binding"]).exists())
        self.assertFalse(SecurityEvent.objects.filter(event_type="registration").exists())

    def test_aes_rotation_preserves_index_and_duplicate_detection(self):
        owner = account("rotate-owner")
        digest = bytes(owner.national_id_blind_index)
        prior = owner.national_id_encrypted
        new_keys = f"42:{fresh_key()},{settings.FIELD_ENCRYPTION_KEYS}"
        with override_settings(FIELD_ENCRYPTION_KEYS=new_keys):
            call_command("rotate_keys", stdout=StringIO())
        with override_settings(FIELD_ENCRYPTION_KEYS=new_keys.split(",")[0]):
            owner.refresh_from_db()
            self.assertTrue(owner.national_id_encrypted != prior)
            self.assertTrue(owner.get_national_id() == NATIONAL_ID)
            self.assertTrue(digest == bytes(owner.national_id_blind_index))
            response = self.client.post(reverse("accounts:register"), registration("after.rotation"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Registration could not be completed with the supplied ID.")


@override_settings(SECURE_SSL_REDIRECT=False)
class NationalIDConcurrencyTests(TransactionTestCase):
    def test_two_overlapping_registrations_commit_at_most_one_account(self):
        bind_test_national_id_key()
        barrier = Barrier(2, timeout=8)
        original_save = User.save

        def synchronize_insert(user, *args, **kwargs):
            if user.username in ("race.student", "race.instructor"):
                barrier.wait()
            return original_save(user, *args, **kwargs)

        def submit(username, role):
            close_old_connections()
            try:
                response = Client().post(reverse("accounts:register"), registration(username, role=role))
                return response.status_code
            finally:
                connections.close_all()

        with patch.object(User, "save", synchronize_insert), ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(submit, "race.student", User.ROLE_STUDENT)
            second = pool.submit(submit, "race.instructor", User.ROLE_INSTRUCTOR)
            self.assertEqual(sorted([first.result(timeout=20), second.result(timeout=20)]), [200, 302])
        self.assertEqual(User.objects.filter(username__in=["race.student", "race.instructor"]).count(), 1)
        self.assertEqual(SecurityEvent.objects.filter(event_type="registration").count(), 1)


class NationalIDMigrationTests(TransactionTestCase):
    def setUp(self):
        self.addCleanup(self.restore_current_schema)
        self.LegacyUser = self.migrate(BEFORE).get_model("accounts", "User")

    def restore_current_schema(self):
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())

    def migrate(self, target):
        return MigrationExecutor(connection).migrate([target]).apps

    def test_backfill_and_reverse_preserve_ciphertext_and_idless_accounts(self):
        encrypted = encrypt_text(NATIONAL_ID)
        recorded = self.LegacyUser.objects.create(username="historical", national_id_encrypted=encrypted)
        self.LegacyUser.objects.create(username="idless")
        migrated = self.migrate(AFTER).get_model("accounts", "User")
        self.assertTrue(migrated.objects.get(pk=recorded.pk).national_id_encrypted == encrypted)
        self.assertIsNotNone(migrated.objects.get(pk=recorded.pk).national_id_blind_index)
        self.assertIsNone(migrated.objects.get(username="idless").national_id_blind_index)
        self.assertTrue(NationalIDKeyBinding.objects.filter(pk=1).exists())
        reversed_user = self.migrate(BEFORE).get_model("accounts", "User")
        self.assertTrue(reversed_user.objects.get(pk=recorded.pk).national_id_encrypted == encrypted)
        self.assertEqual(reversed_user.objects.count(), 2)

    def test_duplicate_and_bad_ciphertext_abort_atomically_with_counts_only(self):
        tokens = [encrypt_text(NATIONAL_ID), encrypt_text(NATIONAL_ID), "corrupt-fixture",
                  encrypt_text("invalid-fictional-value")]
        with transaction.atomic():
            for number, encrypted in enumerate(tokens):
                self.LegacyUser.objects.create(username=f"legacy-{number}", national_id_encrypted=encrypted)
            with self.assertRaises(RuntimeError) as caught:
                self.migrate(AFTER)
            message = str(caught.exception)
            self.assertIn("Duplicate groups: 1. Affected accounts: 2.", message)
            self.assertIn("Unreadable values: 1. Invalid values: 1.", message)
            self.assertTrue(all(token not in message for token in tokens))
            self.assertTrue(NATIONAL_ID not in message)
            self.assertNotIn("legacy-", message)
            self.assertNotIn(AFTER, MigrationRecorder(connection).applied_migrations())
            with connection.cursor() as cursor:
                columns = connection.introspection.get_table_description(cursor, "accounts_user")
                self.assertNotIn("national_id_blind_index", {column.name for column in columns})
                self.assertNotIn("accounts_nationalidkeybinding", connection.introspection.table_names(cursor))
            stored = list(self.LegacyUser.objects.order_by("username").values_list(
                "national_id_encrypted", flat=True,
            ))
            self.assertTrue(stored == tokens)
            transaction.set_rollback(True)
