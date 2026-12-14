"""
Brute-force and credential-stuffing protection (Lecture 6).

We count recent failed logins (and failed MFA codes) recorded in the SecurityEvent table:
  - 5 failures for the same username from the same IP in 15 minutes  -> that pair is blocked
  - 20 failures from one IP (any usernames) in 15 minutes             -> that IP is blocked
Blocked attempts are refused BEFORE the password is checked, so an attacker learns nothing.

M4-LOCK-01: check-then-record was not atomic, so parallel requests all passed the check.
reserve_attempt() now checks AND records the attempt ("login_attempt") in one short transaction,
serialized per client IP with a PostgreSQL advisory lock. The lock is shared by every Gunicorn
worker (it lives in the database) and is released before the slow PBKDF2 password check.
An attempt in progress counts as a failure until finish_attempt() records its result.
"""
import hashlib
from datetime import timedelta

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone

from security.events import get_client_ip, log_event, logger
from security.models import EVENT_TYPES, SecurityEvent

FAILURE_TYPES = ["login_failed", "mfa_failed", "login_attempt"]


def is_locked_out(request, username):
    """
    M4-LOCK-02 policy (documented trade-off):
      - 5 per username+IP and 20 per IP stop one attacker quickly;
      - 30 per account from ALL IPs stops guessing spread over many IPs (botnet). It is higher
        than the per-IP limit and lasts only the 15-minute window (never permanent), so an attacker
        can at most delay - not take over - a real user; the login_blocked events show it.
    All counters live in PostgreSQL, so every Gunicorn worker sees the same numbers (M4-LOCK-05).
    """
    since = timezone.now() - timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
    ip = get_client_ip(request)
    window = SecurityEvent.objects.filter(event_type__in=FAILURE_TYPES, created_at__gte=since)
    recent = window.filter(ip_address=ip)

    failures_for_user = recent.filter(username__iexact=username).count()
    failures_for_ip = recent.count()
    failures_for_account = window.filter(username__iexact=username).count()
    return (failures_for_user >= settings.LOGIN_FAILURE_LIMIT
            or failures_for_ip >= settings.LOGIN_IP_FAILURE_LIMIT
            or failures_for_account >= settings.LOGIN_ACCOUNT_FAILURE_LIMIT)


def _lock_key(ip):
    """A 64-bit number for pg_advisory_xact_lock, the same in every worker for the same IP."""
    digest = hashlib.sha256(f"securelearn-login:{ip}".encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def reserve_attempt(request, username):
    """Return a reserved "login_attempt" event, or None if this username/IP is locked out."""
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [_lock_key(get_client_ip(request))])
        if is_locked_out(request, username):
            return None
        return log_event(request, "login_attempt", "password check in progress", username=username)
    # the lock ends with the transaction, before the password is hashed


def finish_attempt(attempt, success, details=""):
    """Record the result of a reserved attempt (the same row, so nothing is counted twice)."""
    attempt.event_type = "login_password_ok" if success else "login_failed"
    attempt.category, attempt.severity = EVENT_TYPES[attempt.event_type]
    attempt.details = str(details)[:500]
    attempt.save(update_fields=["event_type", "category", "severity", "details"])
    logger.info("%s user=%s ip=%s details=%s", attempt.event_type, attempt.username,
                attempt.ip_address, attempt.details)
