"""
Role-based access control (Lecture 6: authorization happens on EVERY request).

@role_required("instructor") on a view means:
  1. not logged in      -> redirect to the login page
  2. wrong role         -> SecurityEvent "access_denied" + HTTP 403
Hiding a menu link is NOT security; this server-side check is.

deny(request, reason) is used inside views for object-level checks
(e.g. an instructor trying to edit a course that belongs to someone else).
"""
from functools import wraps

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied

from security.events import log_event


def deny(request, reason):
    log_event(request, "access_denied", reason)
    raise PermissionDenied


def role_required(*allowed_roles):
    def decorator(view_function):
        @wraps(view_function)
        @login_required
        def wrapper(request, *args, **kwargs):
            if request.user.role not in allowed_roles:
                deny(request, f"role '{request.user.role}' tried {request.path[:100]}")
            return view_function(request, *args, **kwargs)
        return wrapper
    return decorator
