"""
DRF exception handler that also writes API security events (Lecture 8: API rate limiting,
endpoint protection) and never returns internal error details to the client (Lecture 3).
"""
from rest_framework import exceptions
from rest_framework.views import exception_handler

from .events import log_event


def logging_exception_handler(exc, context):
    request = context.get("request")
    if isinstance(exc, exceptions.Throttled):
        log_event(request, "rate_limited", "API throttle limit reached")
    elif isinstance(exc, (exceptions.PermissionDenied, exceptions.NotAuthenticated)):
        log_event(request, "access_denied", f"API: {type(exc).__name__}")

    response = exception_handler(exc, context)   # standard DRF JSON error for known errors
    # Unknown errors return None here; Django then shows our generic 500 page (no stack trace).
    return response
