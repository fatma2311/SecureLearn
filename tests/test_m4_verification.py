"""
Member 4 - final verification tests for the remaining guide items that are checks, not bugs:
M4-AUTH-03 (no account enumeration), M4-MFA-03 (pending login expires), M4-MFA-04 (no MFA bypass
through direct URLs), M4-RBAC-07 (approval / deactivation), M4-CRYPTO-01 (all sensitive fields
encrypted at rest), M4-CRYPTO-02 (random nonces).
"""
import time

import pyotp
from django.conf import settings
from django.db import connection
from django.test import Client
from django.urls import reverse

from accounts.models import User
from security import crypto

from .base import PASSWORD, SecureLearnTestCase

LOGIN = "accounts:login"
GENERIC_ERROR = "Invalid username or password, or the account is not active yet."


class VerificationTests(SecureLearnTestCase):

    def post_login(self, username, password, client=None):
        client = client or self.client
        return client.post(reverse(LOGIN), {"username": username, "password": password})

    def sara_with_mfa(self):
        secret = pyotp.random_base32()
        self.sara.set_mfa_secret(secret)
        self.sara.mfa_enabled = True
        self.sara.save()
        return secret

    # ---- M4-AUTH-03 -----------------------------------------------------------------
    def test_m4_auth03_same_answer_for_unknown_user_wrong_password_and_inactive(self):
        pending = User.objects.create_user("pending.instr", "p@example.test", PASSWORD,
                                           role=User.ROLE_INSTRUCTOR, is_active=False)
        answers = [self.post_login(name, pw, Client()) for name, pw in
                   [("no.such.user", PASSWORD), ("mona", "Wrong-Guess-2026"), (pending.username, PASSWORD)]]
        for response in answers:
            self.assertEqual(response.status_code, 200)
            self.assertContains(response, GENERIC_ERROR)

    # ---- M4-MFA-03 / M4-MFA-04 -----------------------------------------------------
    def test_m4_mfa03_pending_login_expires(self):
        secret = self.sara_with_mfa()
        self.post_login("sara", PASSWORD)
        session = self.client.session
        session["mfa_pending_since"] = time.time() - settings.MFA_PENDING_SECONDS - 1
        session.save()
        response = self.client.post(reverse("accounts:mfa_verify"), {"code": pyotp.TOTP(secret).now()})
        self.assertRedirects(response, reverse(LOGIN), fetch_redirect_response=False)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_m4_mfa04_no_access_between_password_and_code(self):
        self.sara_with_mfa()
        self.post_login("sara", PASSWORD)
        for url in [reverse("accounts:dashboard"), reverse("accounts:profile"),
                    reverse("courses:instructor_dashboard"), reverse("accounts:mfa_disable")]:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302, url)
            self.assertTrue(response["Location"].startswith(reverse(LOGIN)), url)
        self.assertIn(self.client.get("/api/profile/").status_code, (401, 403))
        self.assertNotIn("_auth_user_id", self.client.session)

    # ---- M4-RBAC-07 ----------------------------------------------------------------
    def test_m4_rbac07_instructor_approval_and_deactivation(self):
        self.client.post(reverse("accounts:register"), {
            "username": "new.instructor", "first_name": "New", "last_name": "Teacher",
            "email": "new.instructor@example.test", "account_type": "instructor",
            "national_id": "30101010100012", "password1": "Strong-Teacher-2026",
            "password2": "Strong-Teacher-2026"})
        new = User.objects.get(username="new.instructor")
        self.assertFalse(new.is_active)                                      # pending approval
        self.assertContains(self.post_login("new.instructor", "Strong-Teacher-2026", Client()), GENERIC_ERROR)

        student = self.login_as(self.mona, Client())
        self.assertEqual(student.post(reverse("security:user_action", args=[new.pk, "approve"])).status_code, 403)
        new.refresh_from_db()
        self.assertFalse(new.is_active)                                      # student cannot approve

        admin = self.login_as(self.admin, Client())
        admin.post(reverse("security:user_action", args=[new.pk, "approve"]))
        new.refresh_from_db()
        self.assertTrue(new.is_active)
        response = self.post_login("new.instructor", "Strong-Teacher-2026", Client())
        self.assertRedirects(response, reverse("accounts:mfa_setup"))        # approved staff must set up MFA

        karim = self.login_as(self.karim, Client())
        response = admin.post(reverse("security:user_action", args=[self.karim.pk, "deactivate"]))
        self.assertRedirects(response, reverse("security:users"), fetch_redirect_response=False)
        self.karim.refresh_from_db()
        self.assertFalse(self.karim.is_active)
        self.assertEqual(karim.get(reverse("accounts:profile")).status_code, 302)   # session ended

        admin.post(reverse("security:user_action", args=[self.admin.pk, "deactivate"]))
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.is_active)                                # no self-deactivation

        admin.post(reverse("security:user_action", args=[self.karim.pk, "activate"]))
        self.assertEqual(karim.get(reverse("accounts:profile")).status_code, 302)   # old session stays dead
        fresh = Client()
        self.post_login("karim", PASSWORD, fresh)
        self.assertEqual(fresh.get(reverse("accounts:profile")).status_code, 200)   # fresh login works

    # ---- M4-CRYPTO-01 / M4-CRYPTO-02 ------------------------------------------------
    def test_m4_crypto01_sensitive_fields_are_ciphertext_in_postgresql(self):
        secret = self.sara_with_mfa()
        self.sara.set_phone("01012345678")
        self.sara.save()
        with connection.cursor() as cursor:
            cursor.execute("SELECT national_id_encrypted, phone_encrypted, mfa_secret_encrypted "
                           "FROM accounts_user WHERE id = %s", [self.sara.pk])
            row = cursor.fetchone()
        for stored, plain in zip(row, ["29912310100099", "01012345678", secret]):
            self.assertRegex(stored, r"^v[0-9]+:")
            self.assertNotIn(plain, stored)

    def test_m4_crypto02_nonces_are_unique(self):
        nonces = set()
        for _ in range(500):
            token = crypto.encrypt_text("same value")
            nonces.add(token.split(":", 1)[1][:16])                          # first 12 bytes = nonce
        self.assertEqual(len(nonces), 500)
