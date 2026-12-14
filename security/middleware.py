"""
Two small middleware classes.

RequestSizeLimitMiddleware (Lecture 9: request size restrictions, DoS)
    Rejects a request whose Content-Length is too large (11 MB for file uploads, 1 MB for
    anything else) before Django reads the body, so a huge request cannot fill memory or disk.

NoStoreForLoggedInUsersMiddleware (Lecture 8; found by OWASP ZAP, VULN-05)
    Pages for logged-in users contain personal data (grades, profile). "Cache-Control: no-store"
    tells the browser and any proxy not to keep a copy, e.g. on a shared lab computer.

AbsoluteSessionTimeoutMiddleware (Lecture 6/8: absolute session expiration)
    The idle timeout (30 min) is handled by Django's SESSION_COOKIE_AGE + SESSION_SAVE_EVERY_REQUEST.
    This adds the absolute limit: 8 hours after login, the session ends even if the user is active.
"""
import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.http import HttpResponse
from django.shortcuts import redirect
from django.utils.cache import add_never_cache_headers

from .events import log_event


class RequestSizeLimitMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        length_text = request.META.get("CONTENT_LENGTH") or "0"
        # File uploads (multipart) may be up to 11 MB; any other body (forms, JSON) up to 1 MB.
        is_upload = request.META.get("CONTENT_TYPE", "").startswith("multipart/form-data")
        limit = settings.MAX_REQUEST_BYTES if is_upload else settings.DATA_UPLOAD_MAX_MEMORY_SIZE
        if not length_text.isdigit() or int(length_text) > limit:
            # Runs before authentication, so the event records the IP and path but no user.
            log_event(request, "request_too_large", f"length={length_text[:20]}")
            return HttpResponse("Request is too large.", status=413, content_type="text/plain")
        return self.get_response(request)


class AbsoluteSessionTimeoutMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            # M4-SESSION-02: a missing, broken or future login_time ends the session (no HTTP 500,
            # no session that never expires).
            try:
                age = time.time() - float(request.session.get("login_time", 0))
            except (TypeError, ValueError):
                age = -1
            if age < 0 or age > settings.SESSION_ABSOLUTE_TIMEOUT:
                log_event(request, "session_expired", "absolute timeout reached or invalid login time")
                logout(request)               # deletes the server-side session
                if request.path.startswith("/api/"):
                    # the user is anonymous now: DRF answers with its normal JSON "not authenticated" error
                    return self.get_response(request)
                messages.info(request, "Your session expired. Please log in again.")
                return redirect(settings.LOGIN_URL)
        return self.get_response(request)


class NoStoreForLoggedInUsersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if request.user.is_authenticated:
            add_never_cache_headers(response)   # Cache-Control: max-age=0, no-cache, no-store, must-revalidate, private
        return response
