"""
Member 4 - M4-MFA-01 (F73) / M4-TEST-01 (F90): TOTP replay protection must hold for CONCURRENT requests.

The original verify_user_code() read mfa_last_counter, checked the code, and saved the new
counter as separate steps. Two requests that both read the old counter before either one saved
it would both accept the same code. The fix is an atomic compare-and-set UPDATE in PostgreSQL:
only the request that moves mfa_last_counter forward wins.
"""
import threading

import pyotp
from django.db import connection
from django.test import TestCase, TransactionTestCase

from accounts import mfa
from accounts.models import User

from .base import bind_test_national_id_key, make_user


def mfa_user(username):
    bind_test_national_id_key()
    user = make_user(username, User.ROLE_INSTRUCTOR)
    secret = pyotp.random_base32()
    user.set_mfa_secret(secret)
    user.mfa_enabled = True
    user.save()
    return user, secret


class TotpReplayTests(TestCase):

    def test_m4_m11_sequential_replay_rejected(self):
        """M4-M11: the same code used twice in a row is accepted once."""
        user, secret = mfa_user("replay.seq")
        code = pyotp.TOTP(secret).now()
        self.assertTrue(mfa.verify_user_code(User.objects.get(pk=user.pk), code))
        self.assertFalse(mfa.verify_user_code(User.objects.get(pk=user.pk), code))

    def test_m4_m12_stale_read_replay_rejected(self):
        """M4-M12: two requests that loaded the account BEFORE either used the code (the race)."""
        user, secret = mfa_user("replay.stale")
        first_request = User.objects.get(pk=user.pk)        # both read mfa_last_counter = 0
        second_request = User.objects.get(pk=user.pk)
        code = pyotp.TOTP(secret).now()
        results = [mfa.verify_user_code(first_request, code), mfa.verify_user_code(second_request, code)]
        self.assertEqual(results, [True, False])

    def test_m4_mfa_reset_during_verification_rejected(self):
        """M4-MFA-01: a code checked against a secret that an admin has just reset is not accepted."""
        user, secret = mfa_user("replay.reset")
        loaded = User.objects.get(pk=user.pk)                # request loaded the old secret
        User.objects.filter(pk=user.pk).update(mfa_enabled=False, mfa_secret_encrypted="", mfa_last_counter=0)
        self.assertFalse(mfa.verify_user_code(loaded, pyotp.TOTP(secret).now()))


class ConcurrentTotpReplayTests(TransactionTestCase):
    """Real concurrency: two threads, two separate PostgreSQL connections, released together."""

    def test_m4_m12_concurrent_replay_only_one_accepted(self):
        user, secret = mfa_user("replay.threads")
        code = pyotp.TOTP(secret).now()
        barrier = threading.Barrier(2, timeout=10)
        results, errors = [], []

        def attempt():
            try:
                loaded = User.objects.get(pk=user.pk)        # each thread reads the old counter
                barrier.wait()                               # ... then both verify at the same moment
                results.append(mfa.verify_user_code(loaded, code))
            except Exception as error:                       # report, do not hide, thread errors
                errors.append(repr(error))
            finally:
                connection.close()                           # each thread has its own DB connection

        threads = [threading.Thread(target=attempt) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(results), [False, True])     # exactly one request wins
        user.refresh_from_db()
        self.assertGreater(user.mfa_last_counter, 0)
