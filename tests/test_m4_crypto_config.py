"""
Member 4 - M4-CRYPTO-04 / 05 (key configuration) and M4-CRYPTO-06 (decryption failures).

No real key is used or printed here: every key below is random and exists only in the test.
"""
import base64
import os

import pyotp
from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase, override_settings
from django.urls import reverse

from accounts import mfa
from security import crypto

from .base import PASSWORD, SecureLearnTestCase


def new_key(size=32):
    return base64.urlsafe_b64encode(os.urandom(size)).decode()


K1, K2 = new_key(), new_key()


class KeyConfigurationTests(SimpleTestCase):
    """M4-CRYPTO-04 / 05: the table of configuration cases in the guide."""

    def load(self, value):
        with override_settings(FIELD_ENCRYPTION_KEYS=value):
            return crypto.load_keys()

    def test_m4_crypto04_valid_configurations_accepted(self):
        self.assertEqual(self.load(f"1:{K1}")[0], 1)
        current, keys = self.load(f"2:{K2},1:{K1}")
        self.assertEqual((current, sorted(keys)), (2, [1, 2]))

    def test_m4_crypto04_invalid_configurations_rejected(self):
        cases = {
            "duplicate version": f"1:{K1},1:{K2}",
            "invalid base64": "1:" + "!" * 43 + "=",
            "16-byte key": f"1:{new_key(16)}",
            "empty": "",
            "missing version": K1,
            "invalid version": f"v1:{K1}",
            "zero version": f"0:{K1}",
            "empty entry": f"1:{K1},",
        }
        for name, value in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ImproperlyConfigured) as caught:
                    self.load(value)
                self.assertNotIn(K1, str(caught.exception))          # never echo key material
                self.assertNotIn(K2, str(caught.exception))

    def test_m4_crypto05_current_key_must_be_newest(self):
        with self.assertRaises(ImproperlyConfigured):
            self.load(f"1:{K1},2:{K2}")                               # old key first = accidental downgrade

    def test_m4_crypto04_system_check_reports_bad_config(self):
        with override_settings(FIELD_ENCRYPTION_KEYS=f"1:{K1},1:{K2}"):
            errors = crypto.check_encryption_keys()
        self.assertEqual([error.id for error in errors], ["securelearn.E001"])


class DecryptionFailureTests(SecureLearnTestCase):
    """M4-CRYPTO-06: fail closed, controlled message, sanitized event, nothing overwritten."""

    def test_m4_crypto06_every_failure_is_a_decryption_error(self):
        good = crypto.encrypt_text("29912310100099")
        raw = bytearray(base64.urlsafe_b64decode(good.split(":", 1)[1]))
        raw[-1] ^= 1
        broken = {
            "tampered": "v1:" + base64.urlsafe_b64encode(bytes(raw)).decode(),
            "unknown key version": "v7" + good[2:],
            "no separator": "garbage",
            "bad base64": "v1:@@@@",
            "bad version": "vX:" + good.split(":", 1)[1],
        }
        for name, token in broken.items():
            with self.subTest(case=name):
                with self.assertRaises(crypto.DecryptionError) as caught:
                    crypto.decrypt_text(token)
                self.assertNotIn("29912310100099", str(caught.exception))
                self.assertNotIn(token, str(caught.exception))

    def test_m4_crypto06_corrupted_mfa_secret_blocks_login_and_keeps_mfa_on(self):
        secret = pyotp.random_base32()
        self.sara.set_mfa_secret(secret)
        self.sara.mfa_enabled = True
        self.sara.save()
        damaged = "v1:" + base64.urlsafe_b64encode(os.urandom(40)).decode()
        type(self.sara).objects.filter(pk=self.sara.pk).update(mfa_secret_encrypted=damaged)
        self.sara.refresh_from_db()

        self.assertFalse(mfa.verify_user_code(self.sara, pyotp.TOTP(secret).now()))
        self.sara.refresh_from_db()
        self.assertTrue(self.sara.mfa_enabled)                           # MFA NOT silently disabled
        self.assertEqual(self.sara.mfa_secret_encrypted, damaged)        # evidence kept
        event = self.events("integrity_failed").get(username="sara")
        self.assertNotIn(damaged, event.details)

    def test_m4_crypto06_corrupted_national_id_page_still_safe(self):
        damaged = "v1:" + base64.urlsafe_b64encode(os.urandom(40)).decode()
        type(self.mona).objects.filter(pk=self.mona.pk).update(national_id_encrypted=damaged,
                                                               phone_encrypted=damaged)
        self.client.post(reverse("accounts:login"), {"username": "mona", "password": PASSWORD})
        response = self.client.get(reverse("accounts:profile"))
        self.assertEqual(response.status_code, 200)                      # no HTTP 500
        self.assertContains(response, "[unavailable]")
        self.assertNotContains(response, damaged)
        self.assertTrue(self.events("integrity_failed").filter(username="mona").exists())
        self.mona.refresh_from_db()
        self.assertEqual(self.mona.phone_encrypted, damaged)            # not overwritten
