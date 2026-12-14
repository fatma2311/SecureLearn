"""
Member 4 - M4-MFA-02 (F91) and M4-MFA-07 (F23): MFA enrollment state and caching.

M4-MFA-02: the setup secret kept in the session was not bound to an account. If user A opened
the MFA setup page and did not finish, and user B then logged in from the same browser, B was
shown (and could enroll with) A's secret - so A could generate B's codes.
M4-MFA-07: pages that show the MFA secret / QR code or take a code were only marked
"no-store" for logged-in users; during a pending login the user is not logged in yet.
"""
import pyotp
from django.test import Client
from django.urls import reverse

from accounts.models import User

from .base import PASSWORD, SecureLearnTestCase


class MfaSetupStateTests(SecureLearnTestCase):

    def start_setup(self, client, username):
        response = client.post(reverse("accounts:login"), {"username": username, "password": PASSWORD})
        self.assertRedirects(response, reverse("accounts:mfa_setup"))
        response = client.get(reverse("accounts:mfa_setup"))
        self.assertEqual(response.status_code, 200)
        return response

    def test_m4_m17_setup_secret_not_shared_between_accounts(self):
        """M4-M17: an unfinished setup of account A is not reused for account B in the same browser."""
        browser = Client()
        secret_a = self.start_setup(browser, "omar").context["secret"]      # A starts, does not finish
        secret_b = self.start_setup(browser, "sara").context["secret"]      # B logs in, same browser
        self.assertNotEqual(secret_a, secret_b)

        response = browser.post(reverse("accounts:mfa_setup"), {"code": pyotp.TOTP(secret_a).now()})
        self.assertNotIn("_auth_user_id", browser.session)                  # A's secret cannot enroll B
        self.sara.refresh_from_db()
        self.assertFalse(self.sara.mfa_enabled)

        response = browser.post(reverse("accounts:mfa_setup"), {"code": pyotp.TOTP(secret_b).now()})
        self.assertRedirects(response, reverse("accounts:dashboard"), fetch_redirect_response=False)
        self.sara.refresh_from_db()
        self.assertTrue(self.sara.mfa_enabled)
        self.assertEqual(self.sara.get_mfa_secret(), secret_b)
        self.assertNotIn("mfa_setup_secret", browser.session)               # temporary state removed

    def test_m4_m24_mfa_pages_are_not_cached(self):
        """M4-M24 / M4-S22: setup and verification pages send Cache-Control: no-store before login."""
        browser = Client()
        response = self.start_setup(browser, "omar")                         # shows the secret + QR
        self.assertIn("no-store", response.get("Cache-Control", ""))

        secret = pyotp.random_base32()
        self.sara.set_mfa_secret(secret)
        self.sara.mfa_enabled = True
        self.sara.save()
        other = Client()
        other.post(reverse("accounts:login"), {"username": "sara", "password": PASSWORD})
        response = other.get(reverse("accounts:mfa_verify"))
        self.assertIn("no-store", response.get("Cache-Control", ""))
        response = Client().get(reverse("accounts:login"))
        self.assertIn("no-store", response.get("Cache-Control", ""))
