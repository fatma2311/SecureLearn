from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import time
from unittest.mock import patch

from django.contrib.auth.hashers import make_password
from django.contrib.auth.tokens import default_token_generator
from django.db import DatabaseError, connection
from django.db.models import F
from django.test import Client, RequestFactory, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from accounts.forms import PasswordStateChanged, SecurePasswordChangeForm, SecureSetPasswordForm
from accounts.lockout import reserve_attempt
from accounts.models import User
from security.models import SecurityEvent

from .base import PASSWORD, SecureLearnTestCase

NEW_PASSWORD = "Valid-Renewed-Password-41"


class AccountIntegrationTests(SecureLearnTestCase):
    def password_fields(self):
        return {"new_password1": NEW_PASSWORD, "new_password2": NEW_PASSWORD}

    def test_password_change_preserves_a_concurrent_profile_edit_and_revokes_other_sessions(self):
        other = Client()
        self.login_as(self.mona, client=other)
        form = SecurePasswordChangeForm(self.mona, {"old_password": PASSWORD, **self.password_fields()})
        self.assertTrue(form.is_valid())
        User.objects.filter(pk=self.mona.pk).update(first_name="Concurrent")
        saved = form.save()
        saved.refresh_from_db()
        self.assertEqual(saved.first_name, "Concurrent")
        self.assertTrue(saved.check_password(NEW_PASSWORD))
        self.assertEqual(saved.security_version, 1)
        self.assertEqual(other.get(reverse("accounts:profile")).status_code, 302)

    def test_password_change_rejects_stale_security_state_without_writing(self):
        form = SecurePasswordChangeForm(self.mona, {"old_password": PASSWORD, **self.password_fields()})
        self.assertTrue(form.is_valid())
        User.objects.filter(pk=self.mona.pk).update(is_active=False, security_version=F("security_version") + 1)
        with self.assertRaises(PasswordStateChanged):
            form.save()
        self.mona.refresh_from_db()
        self.assertFalse(self.mona.is_active)
        self.assertEqual(self.mona.security_version, 1)
        self.assertTrue(self.mona.check_password(PASSWORD))

    def test_two_validated_resets_cannot_both_update_the_password(self):
        first = SecureSetPasswordForm(self.mona, self.password_fields())
        other = SecureSetPasswordForm(User.objects.get(pk=self.mona.pk), self.password_fields())
        self.assertTrue(first.is_valid() and other.is_valid())
        first.save()
        with self.assertRaises(PasswordStateChanged):
            other.save()
        self.mona.refresh_from_db()
        self.assertEqual(self.mona.security_version, 1)
        self.assertTrue(self.mona.check_password(NEW_PASSWORD))

    def test_reset_revokes_an_already_pending_mfa_login(self):
        pending = Client()
        pending.post(reverse("accounts:login"), {"username": self.sara.username, "password": PASSWORD})
        self.assertIn("mfa_pending_user", pending.session)
        uid = urlsafe_base64_encode(force_bytes(self.sara.pk))
        reset = Client()
        reset.get(reverse("accounts:password_reset_confirm", args=[uid, default_token_generator.make_token(self.sara)]))
        response = reset.post(reverse("accounts:password_reset_confirm", args=[uid, "set-password"]),
                              self.password_fields())
        self.assertRedirects(response, reverse("accounts:password_reset_complete"))
        self.assertRedirects(pending.get(reverse("accounts:mfa_setup")), reverse("accounts:login"))
        self.assertNotIn("mfa_pending_user", pending.session)

    def test_a_late_password_rehash_cannot_overwrite_a_reset(self):
        replacement = make_password(NEW_PASSWORD)

        def rehash(raw, encoded, setter):
            User.objects.filter(pk=self.mona.pk).update(password=replacement, security_version=1)
            setter(raw)
            return True

        with patch("accounts.models.check_password", side_effect=rehash):
            self.assertFalse(self.mona.check_password(PASSWORD))
        self.mona.refresh_from_db()
        self.assertTrue(self.mona.check_password(NEW_PASSWORD))

    def test_login_audit_failure_stops_before_authentication(self):
        with patch("security.events.SecurityEvent.objects.create", side_effect=DatabaseError), \
                patch("accounts.views.authenticate") as authenticate:
            response = self.client.post(reverse("accounts:login"), {"username": self.mona.username, "password": PASSWORD})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("_auth_user_id", self.client.session)
        authenticate.assert_not_called()

    def test_unknown_login_reservation_and_completion_keep_a_keyed_identifier(self):
        unknown = "customer-data@example.test"
        with self.captureOnCommitCallbacks(execute=True), patch("security.events.logger.log") as logger:
            self.client.post(reverse("accounts:login"), {"username": unknown, "password": PASSWORD})
        event = self.events("login_failed").get()
        self.assertTrue(event.username.startswith("unknown:"))
        self.assertNotIn(unknown, event.username)
        self.assertFalse(self.events("login_attempt").exists())
        self.assertNotIn(unknown, repr(logger.call_args_list))

    def test_in_flight_mfa_enrollment_cannot_undo_an_account_change(self):
        self.client.post(reverse("accounts:login"), {"username": self.sara.username, "password": PASSWORD})
        self.client.get(reverse("accounts:mfa_setup"))

        def revoke(*args):
            User.objects.filter(pk=self.sara.pk).update(is_active=False, security_version=1)
            return 100

        with patch("accounts.views.mfa.check_code", side_effect=revoke):
            response = self.client.post(reverse("accounts:mfa_setup"), {"code": "123456"})
        self.assertRedirects(response, reverse("accounts:login"))
        self.sara.refresh_from_db()
        self.assertFalse(self.sara.is_active)
        self.assertFalse(self.sara.mfa_enabled)
        self.assertEqual(self.sara.mfa_secret_encrypted, "")
        self.assertFalse(self.events("mfa_enabled").exists())

    def test_nonfinite_session_timestamp_is_rejected(self):
        for timestamp in ("NaN", time.time() + 60):
            with self.subTest(timestamp_type=type(timestamp).__name__):
                self.login_as(self.mona)
                session = self.client.session
                session["login_time"] = timestamp
                session.save()
                self.assertRedirects(self.client.get(reverse("accounts:profile")), reverse("accounts:login"))


class DistributedReservationTests(TransactionTestCase):
    @override_settings(LOGIN_ACCOUNT_FAILURE_LIMIT=3)
    def test_reservations_for_one_account_serialize_across_different_ips(self):
        user = User.objects.create_user("parallel-account", password=PASSWORD)
        barrier = Barrier(6, timeout=10)

        def attempt(number):
            try:
                request = RequestFactory().post("/accounts/login/", REMOTE_ADDR=f"192.0.2.{number + 1}")
                barrier.wait()
                username = user.username.upper() if number % 2 else user.username
                return reserve_attempt(request, username) is not None
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = [executor.submit(attempt, number) for number in range(6)]
            results = [future.result(timeout=20) for future in futures]
        self.assertEqual(sum(results), 3)
        self.assertEqual(SecurityEvent.objects.filter(event_type="login_attempt", username=user.username).count(), 3)
