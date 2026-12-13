import base64
import json
import logging
import os
import secrets
import stat
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pyotp
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import CommandError, SystemCheckError
from django.db import connection, OperationalError
from django.test import SimpleTestCase, TransactionTestCase, override_settings
from django.urls import reverse

from accounts.management.commands.seed_demo import DEMO_USERS, Command
from tests.base import bind_test_national_id_key
from accounts.models import User
from assignments.models import Submission
from courses.models import Course, Material
from security.checks import production_configuration_check
from security.crypto import decrypt_text, encrypt_text, generate_key, key_version_of
from security.files import read_verified
from security.private_storage import FINAL_STORAGE_FOLDERS


class DemoGateTests(SimpleTestCase):
    def test_denied_settings_and_confirmation_leave_database_and_storage_untouched(self):
        with TemporaryDirectory() as work:
            root = Path(work) / "private"
            for tools, scanner, confirm in (
                (False, "production", True),
                (False, "demo", True),
                (True, "production", True),
                (True, "demo", False),
            ):
                with self.subTest(tools=tools, scanner=scanner, confirm=confirm), self.settings(
                    DEMO_TOOLS_ENABLED=tools, MALWARE_SCAN_MODE=scanner,
                    PRIVATE_STORAGE_ROOT=root, FILE_UPLOAD_TEMP_DIR=root / "tmp",
                ), patch.object(Command, "check") as checks, patch(
                    "accounts.management.commands.seed_demo.private_storage_lock",
                ) as lock:
                    with self.assertRaises(CommandError):
                        call_command("seed_demo", confirm_disposable_demo=confirm)
                    checks.assert_not_called()
                    lock.assert_not_called()
                    self.assertFalse(root.exists())

    @override_settings(DEMO_TOOLS_ENABLED=True, MALWARE_SCAN_MODE="demo")
    def test_checkout_storage_is_rejected_before_checks_or_locking(self):
        with self.settings(PRIVATE_STORAGE_ROOT=Path(settings.BASE_DIR) / "private_storage"), patch.object(
            Command, "check",
        ) as checks, patch("accounts.management.commands.seed_demo.private_storage_lock") as lock:
            with self.assertRaisesMessage(CommandError, "outside the source checkout"):
                call_command("seed_demo", confirm_disposable_demo=True)
            checks.assert_not_called()
            lock.assert_not_called()


@override_settings(DEMO_TOOLS_ENABLED=True, MALWARE_SCAN_MODE="demo", SECURE_SSL_REDIRECT=False)
class DemoSeedTests(TransactionTestCase):
    def setUp(self):
        bind_test_national_id_key()
        self.root = Path(self.enterContext(TemporaryDirectory()))
        (self.root / "tmp").mkdir(mode=0o700)
        self.enterContext(self.settings(PRIVATE_STORAGE_ROOT=self.root, FILE_UPLOAD_TEMP_DIR=self.root / "tmp"))
        self.bundle = self.root / "demo-credentials" / "credentials.json"
        self.output = StringIO()
        self.errors = StringIO()

    def seed(self):
        call_command("seed_demo", confirm_disposable_demo=True, stdout=self.output, stderr=self.errors)

    def credentials(self):
        return json.loads(self.bundle.read_text())

    def test_generated_credentials_are_unique_and_use_existing_storage_contracts(self):
        fixture = Command._generate_credentials()
        with self.assertNoLogs("accounts.management.commands.seed_demo", level=logging.INFO):
            self.seed()
        credentials = self.credentials()
        passwords = {entry["password"] for entry in credentials.values()}
        seeds = {entry["mfa_seed"] for entry in credentials.values() if "mfa_seed" in entry}
        self.assertEqual((len(credentials), len(passwords), len(seeds)), (7, 7, 3))
        fixture_values = {value for item in fixture.values() for value in item.values()}
        self.assertTrue((passwords | seeds).isdisjoint(fixture_values))
        output = self.output.getvalue() + self.errors.getvalue()
        self.assertTrue(all(value not in output for value in passwords | seeds))
        self.assertIn("demo-credentials/credentials.json", output)
        for user in User.objects.all():
            entry = credentials[user.username]
            self.assertTrue(user.check_password(entry["password"]))
            self.assertTrue(user.password != entry["password"])
            if "mfa_seed" in entry:
                self.assertTrue(user.mfa_enabled)
                self.assertTrue(secrets.compare_digest(user.get_mfa_secret(), entry["mfa_seed"]))
                self.assertTrue(entry["mfa_seed"] not in user.mfa_secret_encrypted)
        self.assertFalse(User.objects.get(username="pending.instructor").is_active)

    def test_seeded_admin_uses_normal_login_and_mfa(self):
        self.seed()
        admin = self.credentials()["admin.demo"]
        response = self.client.post(reverse("accounts:login"), {
            "username": "admin.demo", "password": admin["password"],
        })
        self.assertEqual((response.status_code, response.url), (302, reverse("accounts:mfa_verify")))
        response = self.client.post(reverse("accounts:mfa_verify"), {"code": pyotp.TOTP(admin["mfa_seed"]).now()})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(self.client.session.get("_auth_user_id"))

    def test_bundle_permissions_and_exclusion_from_downloads_and_reconciliation(self):
        self.seed()
        self.assertEqual(stat.S_IMODE(self.bundle.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.bundle.parent.stat().st_mode), 0o700)
        self.assertNotIn("demo-credentials", FINAL_STORAGE_FOLDERS)
        with self.assertRaises(ValueError):
            read_verified("demo-credentials", "a" * 32 + ".pdf", "0" * 64)
        os.utime(self.bundle, (1, 1))
        call_command("reconcile_private_files", apply=True, min_age=1, stdout=StringIO())
        self.assertTrue(self.bundle.is_file())

    def test_repeat_seed_keeps_existing_accounts_and_bundle(self):
        self.seed()
        before = self.bundle.stat().st_ino
        self.seed()
        self.assertEqual(User.objects.count(), 7)
        self.assertEqual(self.bundle.stat().st_ino, before)
        self.assertIn("already exists", self.output.getvalue())

    def test_existing_bundle_blocks_seed_without_overwrite(self):
        self.bundle.parent.mkdir(mode=0o700)
        self.bundle.touch(mode=0o600)
        self.bundle.write_text("fixture")
        with self.assertRaisesMessage(CommandError, "already exists"):
            self.seed()
        self.assertEqual(self.bundle.read_text(), "fixture")
        self.assertFalse(User.objects.exists())
        self.assertFalse(Course.objects.exists())

    def test_confirmed_rollback_removes_bundle_and_promoted_demo_files(self):
        with patch.object(Submission.objects, "create", side_effect=OperationalError("fixture")):
            with self.assertRaises(OperationalError):
                self.seed()
        self.assertFalse(self.bundle.exists())
        self.assertFalse(User.objects.exists())
        self.assertFalse(Course.objects.exists())
        self.assertFalse(Material.objects.exists())
        self.assertFalse(Submission.objects.exists())
        self.assertFalse(list((self.root / "materials").glob("*.pdf")))
        self.assertFalse(list((self.root / "submissions").glob("*.pdf")))
        self.assertFalse(list((self.root / "tmp").glob("*.part")))

    def test_national_id_conflict_rolls_back_demo_without_disclosing_the_id(self):
        fixture_id = DEMO_USERS[1][4]
        existing = User(username="existing-demo-fixture")
        existing.set_national_id(fixture_id)
        existing.save()
        with self.assertRaisesMessage(CommandError, "could not reserve a fictional national ID") as caught:
            self.seed()
        self.assertEqual(User.objects.count(), 1)
        self.assertFalse(Course.objects.exists())
        self.assertFalse(self.bundle.exists())
        message = str(caught.exception) + self.output.getvalue() + self.errors.getvalue()
        self.assertTrue(fixture_id not in message)

    def test_uncertain_commit_retains_bundle_and_referenced_files(self):
        commit = connection.commit

        def commit_then_lose_acknowledgement():
            commit()
            raise OperationalError("fixture lost commit acknowledgement")

        with patch.object(connection, "commit", side_effect=commit_then_lose_acknowledgement):
            with self.assertRaises(OperationalError):
                self.seed()
        self.assertEqual(User.objects.count(), 7)
        self.assertTrue(self.bundle.is_file())
        self.assertEqual(stat.S_IMODE(self.bundle.stat().st_mode), 0o600)
        for material in Material.objects.all():
            self.assertTrue((self.root / "materials" / material.stored_name).is_file())
        self.assertNotIn("Demo data created", self.output.getvalue())


class DeploymentConfigurationTests(SimpleTestCase):
    def test_deploy_command_fails_on_demo_configuration_without_leaking_values(self):
        with self.settings(DEMO_TOOLS_ENABLED=True, MALWARE_SCAN_MODE="demo", SECRET_KEY="change-me"), patch.dict(
            settings.DATABASES["default"], PASSWORD="change-me",
        ), patch("security.checks.check_scanner"):
            call_command("check", tags=["security"], stdout=StringIO())
            with self.assertRaises(SystemCheckError) as error:
                call_command("check", tags=["security"], deploy=True, stdout=StringIO())
        message = str(error.exception)
        for check in ("security.E003", "security.E004", "security.E005"):
            self.assertIn(check, message)
        self.assertTrue("change-me" not in message)

    @override_settings(DEMO_TOOLS_ENABLED=False, MALWARE_SCAN_MODE="production")
    def test_deployment_rejects_malformed_duplicate_and_placeholder_encryption_keys(self):
        valid = generate_key()
        placeholder = base64.urlsafe_b64encode(bytes(32)).decode()
        for invalid in ("", f"bad:{valid}", f"1:{valid}!", f"1:{valid},1:{valid}", f"1:{placeholder}",
                        "1:" + base64.urlsafe_b64encode(b"fixture").decode()):
            with self.settings(FIELD_ENCRYPTION_KEYS=invalid):
                errors = production_configuration_check(None)
            self.assertIn("security.E006", {err.id for err in errors})

    @override_settings(DEMO_TOOLS_ENABLED=False, MALWARE_SCAN_MODE="production")
    def test_valid_deployment_rotation_list_preserves_existing_ciphertext(self):
        old, new = generate_key(), generate_key()
        with self.settings(FIELD_ENCRYPTION_KEYS=f"1:{old}"):
            original = encrypt_text("fixture")
        with self.settings(SECRET_KEY=secrets.token_urlsafe(64), FIELD_ENCRYPTION_KEYS=f"2:{new},1:{old}"), patch.dict(
            settings.DATABASES["default"], PASSWORD=secrets.token_urlsafe(32),
        ):
            self.assertEqual(production_configuration_check(None), [])
            self.assertEqual(decrypt_text(original), "fixture")
            rotated = encrypt_text("fixture")
            self.assertEqual(key_version_of(rotated), 2)
            self.assertEqual(decrypt_text(rotated), "fixture")
