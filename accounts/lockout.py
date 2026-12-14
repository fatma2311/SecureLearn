"""Reserve recent password and MFA attempts before checking credentials."""

import hashlib
from datetime import timedelta

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone

from security.events import (
    LOCKOUT_FAILURE_EVENTS, finish_login_attempt, get_client_ip, log_event, login_audit_username,
)
from security.models import SecurityEvent


def is_locked_out(request, username):
    since = timezone.now() - timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
    ip = get_client_ip(request)
    account = login_audit_username(request, username)
    window = SecurityEvent.objects.filter(event_type__in=LOCKOUT_FAILURE_EVENTS, created_at__gte=since)
    recent = window.filter(ip_address=ip)
    return (
        recent.filter(username__iexact=account).count() >= settings.LOGIN_FAILURE_LIMIT
        or recent.count() >= settings.LOGIN_IP_FAILURE_LIMIT
        or window.filter(username__iexact=account).count() >= settings.LOGIN_ACCOUNT_FAILURE_LIMIT
    )


def _lock_key(scope, value):
    digest = hashlib.sha256(f"securelearn-login:{scope}:{value}".encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def reserve_attempt(request, username, *, user=None):
    """Count a pending attempt against both limits before performing expensive checks."""
    account = login_audit_username(request, username)
    keys = {_lock_key("ip", get_client_ip(request)), _lock_key("account", account)}
    with transaction.atomic():
        with connection.cursor() as cursor:
            # A shared order also covers concurrent requests for the same account via different IPs.
            for key in sorted(keys):
                cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])
        if is_locked_out(request, username):
            return None
        return log_event(request, "login_attempt", "credential check in progress", user=user, username=username)


def finish_attempt(attempt, success, details="", *, mfa=False):
    if mfa:
        event_type = "login_mfa_ok" if success else "mfa_failed"
    else:
        event_type = "login_password_ok" if success else "login_failed"
    finish_login_attempt(attempt, event_type, details)
