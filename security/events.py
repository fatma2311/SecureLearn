"""
log_event(): the single function every part of the app uses to record a security or audit event.
"""
import logging

from .models import EVENT_TYPES, SecurityEvent

logger = logging.getLogger("securelearn")


def get_client_ip(request):
    """
    The client's IP address.
    We only trust REMOTE_ADDR (set by the server). X-Forwarded-For is a header the client
    can forge, so it is ignored (Lecture 8: headers are attacker-controlled).
    """
    return request.META.get("REMOTE_ADDR") or None


def log_event(request, event_type, details="", user=None, username=""):
    """Save one SecurityEvent and copy it to logs/app.log."""
    category, severity = EVENT_TYPES[event_type]   # KeyError = programming mistake, fails loudly in tests

    request_user = getattr(request, "user", None)        # not set yet in early middleware
    if user is None and request_user is not None and request_user.is_authenticated:
        user = request_user
    if user is not None and not username:
        username = user.username

    event = SecurityEvent.objects.create(
        event_type=event_type,
        category=category,
        severity=severity,
        user=user,
        username=username[:150],
        ip_address=get_client_ip(request) if request is not None else None,
        path=(request.path[:255] if request is not None else ""),
        details=str(details)[:500],    # bounded length (Lecture 4)
    )
    logger.info("%s user=%s ip=%s details=%s", event_type, username, event.ip_address, event.details)
    return event
