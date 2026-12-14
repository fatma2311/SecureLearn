"""
Member 4 - M4-MFA-06 / M4-B12: turning MFA off is a sensitive action.

The original mfa_disable() recorded a wrong password as "login_failed" but never asked the
lockout (is_locked_out) BEFORE checking the password, so this page could be used to keep
guessing a student's password after the login page had already locked that account/IP.
After a successful disable, the MFA counter is cleared and the user's OTHER sessions end.
"""
import pyotp
from django.test import Client
from django.urls import reverse

from .base import PASSWORD, SecureLearnTestCase


class MfaDisableTests(SecureLearnTestCase):

    def mona_with_mfa_logged_in(self):
        secret = pyotp.random_base32()
        self.mona.set_mfa_secret(secret)
        self.mona.mfa_enabled = True
        self.mona.save()
        client = Client()
        client.post(reverse("accounts:login"), {"username": "mona", "password": PASSWORD})
        client.post(reverse("accounts:mfa_verify"), {"code": pyotp.TOTP(secret).now()})
        self.assertEqual(int(client.session["_auth_user_id"]), self.mona.id)
        return client

    def test_m4_b12_lockout_applies_to_mfa_disable(self):
        """M4-B12: after 5 wrong passwords, even the CORRECT password cannot turn MFA off."""
        client = self.mona_with_mfa_logged_in()
        url = reverse("accounts:mfa_disable")
        for _ in range(5):
            response = client.post(url, {"password": "Wrong-Guess-2026"})
            self.assertEqual(response.status_code, 200)
        client.post(url, {"password": PASSWORD})
        self.mona.refresh_from_db()
        self.assertTrue(self.mona.mfa_enabled)                       # still protected
        self.assertTrue(self.events("login_blocked").filter(username="mona").exists())

    def test_m4_m22_disable_clears_state_and_ends_other_sessions(self):
        """M4-M22: authorized disable clears the secret and counter, and logs out other sessions."""
        client = self.mona_with_mfa_logged_in()
        other_device = self.mona_with_mfa_logged_in()
        response = client.post(reverse("accounts:mfa_disable"), {"password": PASSWORD})
        self.assertRedirects(response, reverse("accounts:profile"), fetch_redirect_response=False)
        self.mona.refresh_from_db()
        self.assertFalse(self.mona.mfa_enabled)
        self.assertEqual(self.mona.mfa_secret_encrypted, "")
        self.assertEqual(self.mona.mfa_last_counter, 0)
        self.assertEqual(client.get(reverse("accounts:profile")).status_code, 200)        # this session stays
        self.assertEqual(other_device.get(reverse("accounts:profile")).status_code, 302)  # others end
        self.assertTrue(self.events("mfa_disabled").filter(username="mona").exists())
