"""
Member 4 - Lecture 6 regression tests: security-sensitive account changes must end old sessions.

Finding M4-RBAC-02 (F109): an administrator promotes a student to instructor. The student's
old session was created with the password only (students do not need MFA). That session must
NOT receive instructor privileges; a fresh login, which then requires MFA, is needed.
Finding M4-RBAC-03 (F110): after an administrator resets a user's MFA, old sessions end.
Finding M4-SESSION-06: deactivating and re-activating an account does not silently restore
an old session.

The students and staff here log in through the real login (and MFA) pages, not force_login(),
so the tests exercise the actual authentication flow (guide Part 19.5).
"""
import pyotp
from django.test import Client
from django.urls import reverse

from accounts.models import User

from .base import PASSWORD, SecureLearnTestCase


class SessionRevocationTests(SecureLearnTestCase):

    def real_login(self, user, code_secret=None):
        """Log in through the login page (and the MFA page when a secret is given)."""
        client = Client()
        response = client.post(reverse("accounts:login"), {"username": user.username, "password": PASSWORD})
        if code_secret:
            self.assertRedirects(response, reverse("accounts:mfa_verify"))
            client.post(reverse("accounts:mfa_verify"), {"code": pyotp.TOTP(code_secret).now()})
        self.assertEqual(int(client.session["_auth_user_id"]), user.id)
        return client

    def admin_action(self, target, action, data=None):
        admin_client = self.login_as(self.admin, client=Client())
        response = admin_client.post(reverse("security:user_action", args=[target.id, action]), data or {})
        self.assertRedirects(response, reverse("security:users"), fetch_redirect_response=False)

    def assert_logged_out(self, client, url):
        response = client.get(url)
        self.assertEqual(response.status_code, 302, "old session still grants access")
        self.assertTrue(response.url.startswith(reverse("accounts:login")))
        self.assertNotIn("_auth_user_id", client.session)

    def test_m4_s16_role_promotion_requires_fresh_login_with_mfa(self):
        """M4-R16 / M4-S16: student promoted during a password-only session gets no instructor access."""
        student = self.real_login(self.karim)                       # password only, no MFA
        instructor_page = reverse("courses:instructor_dashboard")
        self.assertEqual(student.get(instructor_page).status_code, 403)

        self.admin_action(self.karim, "role", {"role": User.ROLE_INSTRUCTOR})
        self.karim.refresh_from_db()
        self.assertEqual(self.karim.role, User.ROLE_INSTRUCTOR)

        self.assert_logged_out(student, instructor_page)            # old session is revoked

        fresh = Client()                                            # a new login now needs MFA
        response = fresh.post(reverse("accounts:login"), {"username": "karim", "password": PASSWORD})
        self.assertRedirects(response, reverse("accounts:mfa_setup"))
        self.assertNotIn("_auth_user_id", fresh.session)

    def test_m4_s17_mfa_reset_revokes_existing_sessions(self):
        """M4-R17 / M4-S17: after an admin resets an instructor's MFA, the old session ends."""
        secret = pyotp.random_base32()
        self.sara.set_mfa_secret(secret)
        self.sara.mfa_enabled = True
        self.sara.save()
        instructor = self.real_login(self.sara, code_secret=secret)
        instructor_page = reverse("courses:instructor_dashboard")
        self.assertEqual(instructor.get(instructor_page).status_code, 200)

        self.admin_action(self.sara, "reset_mfa")

        self.assert_logged_out(instructor, instructor_page)
        fresh = Client()                                            # must enroll MFA again
        response = fresh.post(reverse("accounts:login"), {"username": "sara", "password": PASSWORD})
        self.assertRedirects(response, reverse("accounts:mfa_setup"))

    def test_m4_s18_deactivate_then_reactivate_does_not_restore_old_session(self):
        """M4-S18: an old session does not silently come back after deactivation + reactivation."""
        student = self.real_login(self.mona)
        student_page = reverse("courses:student_dashboard")
        self.assertEqual(student.get(student_page).status_code, 200)

        self.admin_action(self.mona, "deactivate")
        self.admin_action(self.mona, "activate")                    # no request from mona in between

        self.assert_logged_out(student, student_page)

    def test_m4_unrelated_change_keeps_session(self):
        """Control: an unrelated admin action on ANOTHER account does not log this user out."""
        student = self.real_login(self.mona)
        self.admin_action(self.karim, "role", {"role": User.ROLE_INSTRUCTOR})
        self.assertEqual(student.get(reverse("courses:student_dashboard")).status_code, 200)

    def test_m4_m23_account_change_invalidates_pending_mfa_login(self):
        """M4-M16/M4-M23: a password step done BEFORE an admin change cannot be completed after it."""
        secret = pyotp.random_base32()
        self.sara.set_mfa_secret(secret)
        self.sara.mfa_enabled = True
        self.sara.save()
        client = Client()
        response = client.post(reverse("accounts:login"), {"username": "sara", "password": PASSWORD})
        self.assertRedirects(response, reverse("accounts:mfa_verify"))      # password step done

        self.admin_action(self.sara, "role", {"role": User.ROLE_STUDENT})  # account changes meanwhile

        response = client.post(reverse("accounts:mfa_verify"), {"code": pyotp.TOTP(secret).now()})
        self.assertRedirects(response, reverse("accounts:login"))           # must start again
        self.assertNotIn("_auth_user_id", client.session)
