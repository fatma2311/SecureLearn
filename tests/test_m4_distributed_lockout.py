"""
Member 4 - M4-LOCK-02 (distributed guessing), M4-LOCK-04 (trusted client IP) and
M4-LOCK-05 (lockout shared by all Gunicorn workers).
"""
from django.conf import settings
from django.core.cache import cache
from django.test import Client
from django.urls import reverse

from .base import PASSWORD, SecureLearnTestCase

LOGIN = "accounts:login"
ACCOUNT_LIMIT = getattr(settings, "LOGIN_ACCOUNT_FAILURE_LIMIT", 30)   # policy chosen for M4-LOCK-02


class DistributedLockoutTests(SecureLearnTestCase):

    def attempt(self, password, ip, client=None, **headers):
        client = client or Client()
        return client.post(reverse(LOGIN), {"username": "mona", "password": password},
                           REMOTE_ADDR=ip, **headers)

    def test_m4_lock02_guesses_spread_over_many_ips_are_limited(self):
        """30 wrong guesses from 10 IPs (3 each, never reaching the per-IP limit) lock the account."""
        for number in range(ACCOUNT_LIMIT):
            self.attempt("Wrong-Guess-2026", f"10.0.{number % 10}.1")
        response = self.attempt(PASSWORD, "10.9.9.9")                        # a brand-new IP
        self.assertContains(response, "Too many failed attempts")
        self.assertTrue(self.events("login_blocked").filter(username="mona").exists())

    def test_m4_lock02_account_limit_is_temporary_and_not_triggered_by_few_failures(self):
        for number in range(ACCOUNT_LIMIT - 1):
            self.attempt("Wrong-Guess-2026", f"10.1.{number % 10}.1")
        client = Client()
        self.attempt(PASSWORD, "10.9.9.9", client=client)                    # still below: login works
        self.assertEqual(int(client.session["_auth_user_id"]), self.mona.id)

    def test_m4_lock04_forwarded_header_does_not_change_the_ip(self):
        for _ in range(settings.LOGIN_FAILURE_LIMIT):
            self.attempt("Wrong-Guess-2026", "10.2.0.1")
        response = self.attempt(PASSWORD, "10.2.0.1", HTTP_X_FORWARDED_FOR="198.51.100.7",
                                HTTP_X_REAL_IP="198.51.100.8")
        self.assertContains(response, "Too many failed attempts")            # spoofed header ignored
        event = self.events("login_blocked").latest("created_at")
        self.assertEqual(event.ip_address, "10.2.0.1")

    def test_m4_lock05_lockout_does_not_depend_on_worker_memory(self):
        """Each worker has its own LocMemCache; clearing it (= another worker) must not reset lockout."""
        for _ in range(settings.LOGIN_FAILURE_LIMIT):
            self.attempt("Wrong-Guess-2026", "10.3.0.1")
            cache.clear()
        response = self.attempt(PASSWORD, "10.3.0.1")
        self.assertContains(response, "Too many failed attempts")
