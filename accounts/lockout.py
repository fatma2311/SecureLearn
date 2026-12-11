"""
Brute-force and credential-stuffing protection (Lecture 6).

We count recent failed logins (and failed MFA codes) recorded in the SecurityEvent table:
  - 5 failures for the same username from the same IP in 15 minutes  -> that pair is blocked
  - 20 failures from one IP (any usernames) in 15 minutes             -> that IP is blocked
Blocked attempts are refused BEFORE the password is checked, so an attacker learns nothing.
"""
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from security.events import get_client_ip, login_audit_username
from security.models import SecurityEvent

FAILURE_TYPES = ["login_failed", "mfa_failed"]


def is_locked_out(request, username):
    since = timezone.now() - timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
    ip = get_client_ip(request)
    recent = SecurityEvent.objects.filter(event_type__in=FAILURE_TYPES, created_at__gte=since, ip_address=ip)

    failures_for_user = recent.filter(username__iexact=login_audit_username(request, username)).count()
    failures_for_ip = recent.count()
    return (failures_for_user >= settings.LOGIN_FAILURE_LIMIT
            or failures_for_ip >= settings.LOGIN_IP_FAILURE_LIMIT)
