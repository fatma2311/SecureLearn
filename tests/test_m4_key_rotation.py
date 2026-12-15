"""
Member 4 - M4-KEY-01..04: key rotation for ALL encrypted fields, verification, re-runs,
damaged values and concurrent writes. All keys are random test keys.
"""
import base64
import io
import os
import threading
import time
from unittest import mock

import pyotp
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test import TransactionTestCase, override_settings

from accounts.models import User
from security import crypto

from .base import bind_test_national_id_key, SecureLearnTestCase, make_user

NEW_KEY = base64.urlsafe_b64encode(os.urandom(32)).decode()


def rotate(*args):
    out = io.StringIO()
    call_command("rotate_keys", *args, stdout=out, stderr=io.StringIO())
    return out.getvalue()


class KeyRotationTests(SecureLearnTestCase):

    def setUp(self):
        super().setUp()
        self.old_keys = settings.FIELD_ENCRYPTION_KEYS                  # "1:..." = key v1
        self.both = f"2:{NEW_KEY},{self.old_keys}"
        self.secret = pyotp.random_base32()
        self.sara.set_phone("01012345678")
        self.sara.set_mfa_secret(self.secret)
        self.sara.mfa_enabled = True
        self.sara.save()
        self.karim.phone_encrypted = ""                                  # an empty field
        self.karim.save()

    def test_m4_key04_all_fields_rotated_same_plaintext(self):
        national_id_before_rotation = self.sara.get_national_id()
        blind_index_before_rotation = bytes(self.sara.national_id_blind_index)
        with override_settings(FIELD_ENCRYPTION_KEYS=self.both):
            output = rotate()
        self.assertIn("Verification passed", output)
        with override_settings(FIELD_ENCRYPTION_KEYS=f"2:{NEW_KEY}"):    # old key removed (isolated test)
            sara = User.objects.get(pk=self.sara.pk)
            for field in ["national_id_encrypted", "phone_encrypted", "mfa_secret_encrypted"]:
                self.assertTrue(getattr(sara, field).startswith("v2:"), field)
            self.assertEqual(sara.get_national_id(), national_id_before_rotation)
            self.assertEqual(bytes(sara.national_id_blind_index), blind_index_before_rotation)
            self.assertEqual(sara.get_phone(), "01012345678")
            self.assertEqual(sara.get_mfa_secret(), self.secret)
            self.assertTrue(pyotp.TOTP(sara.get_mfa_secret()).verify(pyotp.TOTP(self.secret).now()))
            self.assertEqual(User.objects.get(pk=self.karim.pk).phone_encrypted, "")   # empty stays empty

    def test_m4_key03_mixed_records_and_rerun_is_idempotent(self):
        with override_settings(FIELD_ENCRYPTION_KEYS=self.both):
            self.mona.set_phone("01100000000")                          # already v2
            self.mona.save()
            mona_phone = User.objects.get(pk=self.mona.pk).phone_encrypted
            rotate()
            self.assertEqual(User.objects.get(pk=self.mona.pk).phone_encrypted, mona_phone)  # not redone
            snapshot = list(User.objects.order_by("pk").values_list(
                "national_id_encrypted", "phone_encrypted", "mfa_secret_encrypted"))
            self.assertIn("Re-encrypted 0 values", rotate())             # second run changes nothing
            self.assertEqual(snapshot, list(User.objects.order_by("pk").values_list(
                "national_id_encrypted", "phone_encrypted", "mfa_secret_encrypted")))

    def test_m4_key02_verify_only_detects_old_key_and_changes_nothing(self):
        with override_settings(FIELD_ENCRYPTION_KEYS=self.both):
            before = User.objects.get(pk=self.sara.pk).phone_encrypted
            with self.assertRaisesMessage(CommandError, "Do NOT remove the old key"):
                rotate("--verify")
            self.assertEqual(User.objects.get(pk=self.sara.pk).phone_encrypted, before)
            rotate()
            self.assertIn("Verification passed", rotate("--verify"))

    def test_m4_key02_corrupted_value_fails_verification_and_is_kept(self):
        damaged = "v1:" + base64.urlsafe_b64encode(os.urandom(40)).decode()
        User.objects.filter(pk=self.karim.pk).update(phone_encrypted=damaged)
        with override_settings(FIELD_ENCRYPTION_KEYS=self.both):
            with self.assertRaisesMessage(CommandError, "Verification FAILED"):
                rotate()
            self.assertEqual(User.objects.get(pk=self.karim.pk).phone_encrypted, damaged)   # kept
            self.assertTrue(User.objects.get(pk=self.sara.pk).phone_encrypted.startswith("v2:"))  # others done
        self.assertFalse(any(damaged in e.details for e in self.events("key_rotation")))

    def test_malformed_version_is_reported_and_left_intact(self):
        damaged = "invalid-version:fictional-ciphertext"
        User.objects.filter(pk=self.karim.pk).update(phone_encrypted=damaged)
        with override_settings(FIELD_ENCRYPTION_KEYS=self.both):
            with self.assertRaisesMessage(CommandError, "Verification FAILED") as error:
                rotate()
        self.assertNotIn(damaged, str(error.exception))
        self.karim.refresh_from_db()
        self.assertTrue(self.karim.phone_encrypted == damaged)

    def test_m4_key02_missing_old_key_fails_and_overwrites_nothing(self):
        before = User.objects.get(pk=self.sara.pk).national_id_encrypted
        with override_settings(FIELD_ENCRYPTION_KEYS=f"2:{NEW_KEY}"):   # old key already gone
            with self.assertRaisesMessage(CommandError, "Verification FAILED"):
                rotate()
        self.assertEqual(User.objects.get(pk=self.sara.pk).national_id_encrypted, before)


class ConcurrentRotationTests(TransactionTestCase):
    """M4-KEY-01: a phone change made WHILE rotation handles that account is not lost."""

    def test_m4_key01_concurrent_update_not_lost(self):
        bind_test_national_id_key()
        user = make_user("rotate.target", User.ROLE_STUDENT)
        user.set_phone("01000000001")
        user.save()
        both = f"2:{NEW_KEY},{settings.FIELD_ENCRYPTION_KEYS}"
        real_decrypt = crypto.decrypt_text
        writer_done = threading.Event()
        started = []

        def writer():
            try:
                User.objects.filter(pk=user.pk).update(phone_encrypted=crypto.encrypt_text("01099999999"))
            finally:
                writer_done.set()
                connection.close()

        def decrypt_and_meanwhile_write(token):
            if not started and token == user.phone_encrypted:
                started.append(threading.Thread(target=writer))
                started[0].start()
                writer_done.wait(timeout=1)          # old code: the write lands now; new code: it waits
            return real_decrypt(token)

        with override_settings(FIELD_ENCRYPTION_KEYS=both):
            with mock.patch("security.management.commands.rotate_keys.decrypt_text",
                            side_effect=decrypt_and_meanwhile_write):
                rotate()
            started[0].join(timeout=10)
            time.sleep(0.1)
            self.assertEqual(User.objects.get(pk=user.pk).get_phone(), "01099999999")   # the user's edit won
