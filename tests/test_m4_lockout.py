"""
Member 4 - M4-LOCK-01 / M4-B08 and M4-LOCK-03.

LOCK-01: the login view checked the failure count, then hashed the password, then recorded the
failure, as three separate steps. Requests that arrive together all pass the check before any of
them records a failure, so 10 parallel guesses got 10 password checks although the limit is 5.

LOCK-03: the old tests only proved "5 failures -> blocked". These also prove that the 15-minute
window really ends, and that only failures inside the window are counted (no waiting: the
events are back-dated).
"""
import threading
from datetime import timedelta

from django.conf import settings
from django.db import connection
from django.test import Client, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import User
from security.models import SecurityEvent

from .base import bind_test_national_id_key, PASSWORD, SecureLearnTestCase, make_user

LOGIN = "accounts:login"


def add_failures(count, minutes_ago, username="mona", ip="127.0.0.1"):
    """Insert failed-login events that happened `minutes_ago` minutes in the past."""
    ids = [SecurityEvent.objects.create(event_type="login_failed", category="security", severity="warning",
                                        username=username, ip_address=ip).pk for _ in range(count)]
    SecurityEvent.objects.filter(pk__in=ids).update(created_at=timezone.now() - timedelta(minutes=minutes_ago))


class LockoutWindowTests(SecureLearnTestCase):
    """M4-LOCK-03: every row of the table in the guide."""

    def post_login(self, username, password):
        return self.client.post(reverse(LOGIN), {"username": username, "password": password})

    def test_m4_lock03_four_recent_failures_next_attempt_evaluated(self):
        add_failures(4, minutes_ago=1)
        response = self.post_login("mona", PASSWORD)
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.mona.id)
        self.assertNotContains(response, "Too many failed attempts", status_code=302)

    def test_m4_lock03_five_recent_failures_blocked_even_with_correct_password(self):
        add_failures(5, minutes_ago=1)
        response = self.post_login("mona", PASSWORD)
        self.assertContains(response, "Too many failed attempts")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_m4_lock03_failures_older_than_window_not_counted(self):
        add_failures(5, minutes_ago=settings.LOGIN_LOCKOUT_MINUTES + 1)
        self.post_login("mona", PASSWORD)
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.mona.id)

    def test_m4_lock03_mixture_only_recent_failures_counted(self):
        add_failures(10, minutes_ago=settings.LOGIN_LOCKOUT_MINUTES + 1)   # expired
        add_failures(4, minutes_ago=2)                                     # still inside the window
        self.post_login("mona", PASSWORD)
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.mona.id)

    def test_m4_lock03_ip_threshold_enforced(self):
        for number in range(settings.LOGIN_IP_FAILURE_LIMIT):
            add_failures(1, minutes_ago=1, username=f"victim{number}")
        response = self.post_login("karim", PASSWORD)
        self.assertContains(response, "Too many failed attempts")

    def test_m4_lock03_other_ip_not_affected(self):
        add_failures(5, minutes_ago=1, ip="10.0.0.9")
        self.post_login("mona", PASSWORD)
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.mona.id)


@override_settings(SECURE_SSL_REDIRECT=False)
class ConcurrentLockoutTests(TransactionTestCase):
    """M4-LOCK-01 / M4-B08: real concurrency with separate PostgreSQL connections."""

    PARALLEL = 10

    def test_m4_lock01_concurrent_guesses_do_not_exceed_limit(self):
        bind_test_national_id_key()
        make_user("lock.target", User.ROLE_STUDENT)
        barrier = threading.Barrier(self.PARALLEL, timeout=20)
        errors = []

        def guess():
            try:
                client = Client()
                barrier.wait()                                   # all guesses arrive together
                client.post(reverse(LOGIN), {"username": "lock.target", "password": "Wrong-Guess-2026"})
            except Exception as error:                           # report, do not hide, thread errors
                errors.append(repr(error))
            finally:
                connection.close()

        threads = [threading.Thread(target=guess) for _ in range(self.PARALLEL)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertEqual(errors, [])

        checked = SecurityEvent.objects.filter(event_type="login_failed", username="lock.target").count()
        blocked = SecurityEvent.objects.filter(event_type="login_blocked", username="lock.target").count()
        self.assertLessEqual(checked, settings.LOGIN_FAILURE_LIMIT)      # at most 5 passwords were tried
        self.assertEqual(checked + blocked, self.PARALLEL)              # every request was accounted for
        response = Client().post(reverse(LOGIN), {"username": "lock.target", "password": PASSWORD})
        self.assertContains(response, "Too many failed attempts")
