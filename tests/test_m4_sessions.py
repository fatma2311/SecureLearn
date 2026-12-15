"""
Member 4 - M4-SESSION-01..05: session expiry, fixation, logout and cookie flags.

TC-19 only checked the SETTINGS (SESSION_COOKIE_AGE == 1800 ...). These tests make real sessions
expire (by editing expire_date / login_time instead of waiting) and check pages AND the API.
No cookie values are printed (the guide forbids them in evidence).
"""
import time
from datetime import timedelta

import pyotp
from django.conf import settings
from django.contrib.sessions.models import Session
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from .base import PASSWORD, SecureLearnTestCase

PAGE = "accounts:profile"
API = "/api/profile/"


class SessionLifetimeTests(SecureLearnTestCase):

    def login_mona(self, client=None):
        client = client or self.client
        client.post(reverse("accounts:login"), {"username": "mona", "password": PASSWORD})
        self.assertEqual(int(client.session["_auth_user_id"]), self.mona.id)
        return client.session.session_key

    def set_login_time(self, value):
        session = self.client.session
        session["login_time"] = value
        session.save()

    def assert_logged_out(self, client, key):
        response = client.get(reverse(PAGE))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith(reverse("accounts:login")))
        self.assertIn(client.get(API).status_code, (401, 403))
        self.assertFalse(Session.objects.filter(session_key=key, expire_date__gt=timezone.now()).exists())

    # ---- M4-SESSION-01: idle timeout (30 minutes) ---------------------------------
    def test_m4_session01_idle_expired_session_denied(self):
        key = self.login_mona()
        self.assertEqual(self.client.get(reverse(PAGE)).status_code, 200)
        self.assertEqual(self.client.get(API).status_code, 200)
        Session.objects.filter(session_key=key).update(expire_date=timezone.now() - timedelta(seconds=1))
        self.assert_logged_out(self.client, key)

    def test_m4_session01_activity_refreshes_idle_timeout(self):
        key = self.login_mona()
        Session.objects.filter(session_key=key).update(expire_date=timezone.now() + timedelta(minutes=1))
        self.assertEqual(self.client.get(reverse(PAGE)).status_code, 200)       # activity ...
        expires = Session.objects.get(session_key=key).expire_date
        self.assertGreater(expires, timezone.now() + timedelta(seconds=settings.SESSION_COOKIE_AGE - 60))

    # ---- M4-SESSION-02: absolute timeout (8 hours) -------------------------------
    def test_m4_session02_recent_login_accepted(self):
        self.login_mona()
        self.set_login_time(time.time() - settings.SESSION_ABSOLUTE_TIMEOUT + 120)
        self.assertEqual(self.client.get(reverse(PAGE)).status_code, 200)

    def test_m4_session02_active_user_forced_out_at_absolute_limit(self):
        key = self.login_mona()
        self.set_login_time(time.time() - settings.SESSION_ABSOLUTE_TIMEOUT - 1)
        self.assert_logged_out(self.client, key)
        self.assertTrue(self.events("session_expired").filter(username="mona").exists())

    def test_m4_session02_expired_session_on_api_gets_unauthenticated_answer(self):
        key = self.login_mona()
        self.set_login_time(time.time() - settings.SESSION_ABSOLUTE_TIMEOUT - 1)
        response = self.client.get(API)
        self.assertIn(response.status_code, (401, 403))                  # JSON error, not an HTML redirect
        self.assertEqual(response["Content-Type"], "application/json")
        self.assertFalse(Session.objects.filter(session_key=key).exists())

    def test_m4_session02_missing_login_time_ends_session(self):
        key = self.login_mona()
        session = self.client.session
        del session["login_time"]
        session.save()
        self.assert_logged_out(self.client, key)

    def test_m4_session02_invalid_login_time_ends_session(self):
        for bad in ["not-a-number", None, time.time() + 3600]:            # garbage, empty, in the future
            with self.subTest(login_time=bad):
                self.client = Client()
                key = self.login_mona()
                self.set_login_time(bad)
                self.assert_logged_out(self.client, key)                  # no HTTP 500, no endless session

    # ---- M4-SESSION-03: session fixation ------------------------------------------
    def test_m4_session03_new_session_id_after_mfa_login(self):
        secret = pyotp.random_base32()
        self.sara.set_mfa_secret(secret)
        self.sara.mfa_enabled = True
        self.sara.save()
        self.client.get(reverse("accounts:login"))
        self.client.session.save()
        before = self.client.session.session_key
        self.client.post(reverse("accounts:login"), {"username": "sara", "password": PASSWORD})
        self.client.post(reverse("accounts:mfa_verify"), {"code": pyotp.TOTP(secret).now()})
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.sara.id)
        self.assertNotEqual(self.client.session.session_key, before)
        self.assertFalse(Session.objects.filter(session_key=before).exists())

    def test_m4_session03_new_session_id_after_password_change(self):
        before = self.login_mona()
        new_password = "Another-Horse-2027"
        self.client.post(reverse("accounts:password_change"), {
            "old_password": PASSWORD, "new_password1": new_password, "new_password2": new_password})
        self.assertNotEqual(self.client.session.session_key, before)
        self.assertEqual(self.client.get(reverse(PAGE)).status_code, 200)
        self.assertFalse(Session.objects.filter(session_key=before).exists())

    # ---- M4-SESSION-04: logout ----------------------------------------------------
    def test_m4_session04_secure_logout(self):
        client = Client(enforce_csrf_checks=True)
        client.get(reverse("accounts:login"))
        token = client.cookies[settings.CSRF_COOKIE_NAME].value
        client.post(reverse("accounts:login"), {"username": "mona", "password": PASSWORD,
                                                "csrfmiddlewaretoken": token})
        key = client.session.session_key
        self.assertEqual(client.get(reverse(PAGE)).status_code, 200)

        self.assertEqual(client.get(reverse("accounts:logout")).status_code, 405)   # GET refused
        self.assertEqual(client.post(reverse("accounts:logout")).status_code, 403)  # no CSRF token
        self.assertTrue(Session.objects.filter(session_key=key).exists())           # still logged in

        token = client.cookies[settings.CSRF_COOKIE_NAME].value
        client.post(reverse("accounts:logout"), {"csrfmiddlewaretoken": token})
        self.assertFalse(Session.objects.filter(session_key=key).exists())          # deleted on server

        replay = Client()
        replay.cookies[settings.SESSION_COOKIE_NAME] = key                          # old cookie reused
        self.assertEqual(replay.get(reverse(PAGE)).status_code, 302)
        self.assertIn(replay.get(API).status_code, (401, 403))

    # ---- M4-SESSION-05: cookie flags ----------------------------------------------
    def test_m4_session05_cookie_flags(self):
        self.client.get(reverse("accounts:login"))
        response = self.client.post(reverse("accounts:login"), {"username": "mona", "password": PASSWORD})
        session_cookie = response.cookies[settings.SESSION_COOKIE_NAME]
        self.assertTrue(session_cookie["secure"])
        self.assertTrue(session_cookie["httponly"])
        self.assertEqual(session_cookie["samesite"], "Lax")
        self.assertEqual(session_cookie["max-age"], "")                  # ends when the browser closes
        csrf_cookie = self.client.cookies[settings.CSRF_COOKIE_NAME]
        self.assertTrue(csrf_cookie["secure"])
        self.assertTrue(csrf_cookie["httponly"])
        self.assertEqual(csrf_cookie["samesite"], "Lax")
