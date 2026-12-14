"""Lecture 6 - Secure Authentication and Cryptographic Protection (TC-15 .. TC-21)."""
import base64
import io
import os
import time

import pyotp
from django.contrib.sessions.models import Session
from django.core.management import call_command
from django.db import IntegrityError, connection, transaction
from django.test import Client, override_settings
from django.urls import reverse

from accounts.models import User
from security import crypto

from .base import FIXTURE_NATIONAL_ID, PASSWORD, SecureLearnTestCase, make_user


class AuthenticationTests(SecureLearnTestCase):

    def post_login(self, username, password, client=None):
        client = client or self.client
        return client.post(reverse("accounts:login"), {"username": username, "password": password})

    def test_tc15_password_hashing_and_salting(self):
        """TC-15: passwords are stored as salted PBKDF2 hashes; same password -> different hashes."""
        user_a = make_user("hash.a", User.ROLE_STUDENT, password="Same-Password-2026")
        user_b = make_user("hash.b", User.ROLE_STUDENT, password="Same-Password-2026")
        for user in (user_a, user_b):
            algorithm, iterations, salt, digest = user.password.split("$")
            self.assertEqual(algorithm, "pbkdf2_sha256")
            self.assertGreaterEqual(int(iterations), 1_000_000)      # key stretching
            self.assertGreaterEqual(len(salt), 16)
            self.assertNotIn("Same-Password-2026", user.password)
        self.assertNotEqual(user_a.password, user_b.password)        # unique salts
        self.assertTrue(user_a.check_password("Same-Password-2026"))
        self.assertFalse(user_a.check_password("same-password-2026"))

    def test_tc16_password_policy(self):
        """TC-16: weak passwords are rejected at registration with a reason."""
        base = {"username": "weak.user", "first_name": "Weak", "last_name": "User", "email": "weak@example.test",
                "account_type": "student", "national_id": "30101010100012"}
        for weak in ["password123", "password1234", "12345678901234", "short1", "abcdefghijklmn", "weak.user2026"]:
            response = self.client.post(reverse("accounts:register"), {**base, "password1": weak, "password2": weak})
            self.assertIn("password1", response.context["form"].errors, weak)
        self.assertFalse(User.objects.filter(username="weak.user").exists())

    def test_tc17_brute_force_lockout(self):
        """TC-17: after 5 wrong passwords even the CORRECT password is refused for 15 minutes."""
        for _ in range(5):
            response = self.post_login("mona", "wrong-password-1")
            self.assertContains(response, "Invalid username or password")
        response = self.post_login("mona", PASSWORD)
        self.assertContains(response, "Too many failed attempts")
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(self.events("login_failed").filter(username="mona").count(), 5)
        self.assertTrue(self.events("login_blocked").filter(username="mona").exists())

    def test_tc17b_ip_limit_against_credential_stuffing(self):
        """TC-17 (extra): 20 failures across many usernames from one IP block that IP."""
        for number in range(20):
            self.post_login(f"victim{number}", "Password-Guess-1")
        response = self.post_login("karim", PASSWORD)
        self.assertContains(response, "Too many failed attempts")

    def test_tc18_mfa_totp(self):
        """TC-18: staff must pass TOTP; wrong and reused codes are refused."""
        secret = pyotp.random_base32()
        self.sara.set_mfa_secret(secret)
        self.sara.mfa_enabled = True
        self.sara.save()

        response = self.post_login("sara", PASSWORD)
        self.assertRedirects(response, reverse("accounts:mfa_verify"))
        self.assertNotIn("_auth_user_id", self.client.session)          # NOT logged in after the password

        totp, now = pyotp.TOTP(secret), time.time()
        valid_now = {totp.at(now + drift) for drift in (-60, -30, 0, 30, 60)}
        wrong = next(f"{n:06d}" for n in range(1000000) if f"{n:06d}" not in valid_now)
        response = self.client.post(reverse("accounts:mfa_verify"), {"code": wrong})
        self.assertContains(response, "The code is not valid")
        self.assertTrue(self.events("mfa_failed").filter(username="sara").exists())

        code = pyotp.TOTP(secret).now()
        response = self.client.post(reverse("accounts:mfa_verify"), {"code": code})
        self.assertRedirects(response, reverse("accounts:dashboard"), fetch_redirect_response=False)
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.sara.id)

        second = Client()                                                 # replay the same code
        self.post_login("sara", PASSWORD, client=second)
        response = second.post(reverse("accounts:mfa_verify"), {"code": code})
        self.assertContains(response, "The code is not valid")
        self.assertNotIn("_auth_user_id", second.session)

    def test_tc18b_staff_without_mfa_must_set_it_up(self):
        """TC-18 (extra): an instructor without MFA is sent to setup and is not logged in until done."""
        response = self.post_login("omar", PASSWORD)
        self.assertRedirects(response, reverse("accounts:mfa_setup"))
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(self.client.get(reverse("courses:instructor_dashboard")).status_code, 302)

    def test_tc19_session_security(self):
        """TC-19: cookie flags, new session ID at login, absolute timeout, POST-only logout."""
        self.client.get(reverse("accounts:login"))
        self.client.session.save()
        before = self.client.session.session_key
        response = self.post_login("mona", PASSWORD)
        cookie = response.cookies["securelearn_session"]
        self.assertTrue(cookie["secure"])
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Lax")
        after = self.client.session.session_key
        self.assertNotEqual(before, after)                                # session fixation prevented

        from django.conf import settings
        self.assertEqual(settings.SESSION_COOKIE_AGE, 1800)               # idle timeout 30 min
        self.assertTrue(settings.SESSION_SAVE_EVERY_REQUEST)

        self.assertEqual(self.client.get(reverse("accounts:logout")).status_code, 405)   # GET refused
        self.client.post(reverse("accounts:logout"))
        self.assertFalse(Session.objects.filter(session_key=after).exists())             # deleted on server

        self.login_as(self.mona)
        session = self.client.session
        session["login_time"] = time.time() - 9 * 3600                    # 9 hours ago
        session.save()
        response = self.client.get(reverse("courses:student_dashboard"))
        self.assertRedirects(response, reverse("accounts:login"))
        self.assertTrue(self.events("session_expired").exists())

    def test_tc20_role_based_and_object_access(self):
        """TC-20: wrong role or wrong owner -> HTTP 403 and an access_denied event."""
        self.login_as(self.mona)
        for url in [reverse("security:admin_dashboard"), reverse("security:users"),
                    reverse("courses:course_create"), reverse("courses:instructor_dashboard"),
                    "/api/admin/security-events/"]:
            self.assertEqual(self.client.get(url).status_code, 403, url)

        self.login_as(self.omar)                                          # instructor, not the owner
        self.assertEqual(self.client.get(reverse("courses:course_edit", args=[self.css404.id])).status_code, 403)
        self.assertEqual(self.client.post(reverse("courses:course_delete", args=[self.css404.id])).status_code, 403)
        self.assertEqual(self.client.get(reverse("security:users")).status_code, 403)
        self.assertGreaterEqual(self.events("access_denied").count(), 8)

        self.client.logout()
        response = self.client.get(reverse("security:admin_dashboard"))
        self.assertEqual(response.status_code, 302)                       # anonymous -> login page

    def test_tc21_field_encryption_and_key_rotation(self):
        """TC-21: national ID is AES-256-GCM ciphertext in PostgreSQL; tampering and key rotation."""
        with connection.cursor() as cursor:
            cursor.execute("SELECT national_id_encrypted FROM accounts_user WHERE username = %s", ["mona"])
            stored = cursor.fetchone()[0]
        self.assertTrue(stored.startswith("v1:"))
        self.assertNotIn(FIXTURE_NATIONAL_ID, stored)
        self.assertEqual(crypto.decrypt_text(stored), FIXTURE_NATIONAL_ID)
        self.assertNotEqual(crypto.encrypt_text("same"), crypto.encrypt_text("same"))   # random nonce

        raw = bytearray(base64.urlsafe_b64decode(stored[3:]))
        raw[-1] ^= 1                                                       # flip one bit
        with self.assertRaises(crypto.DecryptionError):                    # M4-CRYPTO-06: no raw InvalidTag
            crypto.decrypt_text("v1:" + base64.urlsafe_b64encode(bytes(raw)).decode())

        from django.conf import settings
        blind_index = bytes(self.mona.national_id_blind_index)
        old_keys = settings.FIELD_ENCRYPTION_KEYS
        new_key = base64.urlsafe_b64encode(os.urandom(32)).decode()
        with override_settings(FIELD_ENCRYPTION_KEYS=f"2:{new_key},{old_keys}"):
            call_command("rotate_keys", stdout=io.StringIO())
            self.mona.refresh_from_db()
            self.assertTrue(self.mona.national_id_encrypted.startswith("v2:"))
            self.assertEqual(bytes(self.mona.national_id_blind_index), blind_index)
            duplicate = User(username="rotation.duplicate", role=User.ROLE_INSTRUCTOR)
            duplicate.set_national_id(FIXTURE_NATIONAL_ID)
            with self.assertRaises(IntegrityError), transaction.atomic():
                duplicate.save()
        with override_settings(FIELD_ENCRYPTION_KEYS=f"2:{new_key}"):     # old key destroyed
            self.assertEqual(self.mona.get_national_id(), FIXTURE_NATIONAL_ID)
