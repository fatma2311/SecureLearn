"""Persist security audit records and emit a metadata-only operational copy."""

import ipaddress
import logging
import re

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import DatabaseError, transaction
from django.utils.crypto import salted_hmac

from config.secure_logging import RejectionLogBudget, report_logging_failure

from .models import EVENT_TYPES, SecurityEvent

logger = logging.getLogger("securelearn")

REJECTED_REQUEST_EVENTS = ("invalid_request_framing", "request_too_large", "rate_limited")
LOCKOUT_FAILURE_EVENTS = ("login_failed", "mfa_failed", "login_attempt")
LOG_LEVELS = {"info": logging.INFO, "warning": logging.WARNING, "critical": logging.CRITICAL}
ROUTE_PARAMETER = re.compile(r"<(?:(\w+):)?(\w+)>")


rejection_budget = RejectionLogBudget()


def get_client_ip(request):
    """Use only a validated address supplied by the trusted server environment."""
    if request is None:
        return None
    address = request.META.get("REMOTE_ADDR")
    if address == "" and settings.SECURELEARN_PROXY_SOCKET:
        # Gunicorn leaves REMOTE_ADDR empty for a Unix peer. The front proxy
        # overwrites this header, and the startup gate requires a private socket.
        address = request.META.get("HTTP_X_SECURELEARN_CLIENT_IP")
    if not isinstance(address, str) or len(address) > 45 or "%" in address:
        return None
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return None


def _bounded_text(value, limit):
    return "".join(character if character.isprintable() else " " for character in value[:limit])


def _audit_path(request):
    match = getattr(request, "resolver_match", None)
    if match is None:
        return ""

    def safe_parameter(parameter):
        converter, name = parameter.groups()
        value = match.kwargs.get(name)
        if converter == "int" and type(value) is int and 0 <= value <= 2**63 - 1:
            return str(value)
        return "[redacted]"

    return _bounded_text("/" + ROUTE_PARAMETER.sub(safe_parameter, match.route), 255)


def login_audit_username(request, username):
    """Use a known account name or a keyed identifier for an unknown login input."""
    cached = getattr(request, "_login_audit_name", None)
    if cached and cached[0] == username:
        return cached[1]
    account = (get_user_model().objects.filter(username__iexact=username)
               .values_list("username", flat=True).first())
    safe_name = _bounded_text(account, 150) if account else "unknown:" + salted_hmac(
        "securelearn.login-audit", username.lower(), algorithm="sha256"
    ).hexdigest()
    request._login_audit_name = (username, safe_name)
    return safe_name


def _emit(level, **fields):
    try:
        logger.log(level, "security event", extra=fields)
    except Exception:
        report_logging_failure()


def log_event(request, event_type, details="", user=None, username=""):
    """Save one audit event and copy only allow-listed metadata to the log sink."""
    category, severity = EVENT_TYPES[event_type]
    if event_type in REJECTED_REQUEST_EVENTS:
        keep, suppressed = rejection_budget.take(event_type)
        if suppressed:
            _emit(logging.WARNING, event_type=event_type, category=category, suppressed=suppressed)
        if not keep:
            return None

    request_user = getattr(request, "user", None)
    if user is None and request_user is not None and request_user.is_authenticated:
        user = request_user
    if username and request is not None and event_type in (*LOCKOUT_FAILURE_EVENTS, "login_blocked"):
        username = login_audit_username(request, username)
    elif user is not None:
        username = user.username

    fields = {"event_type": event_type, "category": category, "actor_id": getattr(user, "pk", None)}
    try:
        # Isolate audit-write errors from an enclosing business transaction.
        with transaction.atomic():
            event = SecurityEvent.objects.create(
                event_type=event_type, category=category, severity=severity, user=user,
                username=_bounded_text(username, 150), ip_address=get_client_ip(request),
                path=_audit_path(request), details=_bounded_text(details, 500),
            )
    except DatabaseError:
        _emit(logging.ERROR, **fields, persisted=False)
        if event_type in LOCKOUT_FAILURE_EVENTS:
            raise
        return None

    transaction.on_commit(lambda: _emit(LOG_LEVELS[severity], **fields, persisted=True, event_id=event.pk))
    return event


def finish_login_attempt(event, event_type, details):
    """Replace a pending attempt and emit only committed, allow-listed telemetry."""
    category, severity = EVENT_TYPES[event_type]
    fields = {"event_type": event_type, "category": category, "actor_id": event.user_id}
    event.event_type, event.category, event.severity = event_type, category, severity
    event.details = _bounded_text(details, 500)
    try:
        with transaction.atomic():
            event.save(update_fields=["event_type", "category", "severity", "details"])
    except DatabaseError:
        _emit(logging.ERROR, **fields, event_id=event.pk, persisted=False)
        raise
    transaction.on_commit(lambda: _emit(LOG_LEVELS[severity], **fields, persisted=True, event_id=event.pk))
