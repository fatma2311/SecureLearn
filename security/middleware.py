"""Request body limits, session expiry, and caching controls.

RequestSizeLimitMiddleware (Lecture 9) checks WSGI framing and route-specific
body limits before Django parses a request.

NoStoreForLoggedInUsersMiddleware (Lecture 8; found by OWASP ZAP, VULN-05)
    Pages for logged-in users contain personal data (grades, profile). "Cache-Control: no-store"
    tells the browser and any proxy not to keep a copy, e.g. on a shared lab computer.

AbsoluteSessionTimeoutMiddleware (Lecture 6/8: absolute session expiration)
    The idle timeout (30 min) is handled by Django's SESSION_COOKIE_AGE + SESSION_SAVE_EVERY_REQUEST.
    This adds the absolute limit: 8 hours after login, the session ends even if the user is active.
"""
import math
import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.http import HttpResponse
from django.shortcuts import redirect
from django.urls import Resolver404, resolve
from django.utils.cache import add_never_cache_headers

from .events import log_event
from .upload_handlers import CourseworkFileLimitHandler


COURSEWORK_UPLOAD_VIEWS = {"courses:material_upload", "assignments:submit"}
BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def request_too_large(request, *, file_limit=False):
    log_event(request, "request_too_large", "coursework file limit" if file_limit else "request body limit")
    text = "The file is larger than the 10 MB limit." if file_limit else "Request is too large."
    response = HttpResponse(text, status=413, content_type="text/plain")
    add_never_cache_headers(response)
    return response


def invalid_request_framing(request, message, status):
    log_event(request, "invalid_request_framing", message)
    return HttpResponse(message, status=status, content_type="text/plain")


class RequestSizeLimitMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        length = request.META.get("CONTENT_LENGTH", "")
        transfer_encoding = request.META.get("HTTP_TRANSFER_ENCODING")
        if transfer_encoding is not None:
            if length:
                return invalid_request_framing(request, "Invalid request framing.", 400)
            # Django WSGI does not expose chunked request bodies to its parsers.
            return invalid_request_framing(request, "Content-Length is required.", 411)
        if not length:
            if request.method in BODY_METHODS and request.content_type:
                return invalid_request_framing(request, "Content-Length is required.", 411)
            return self.get_response(request)
        if not length.isascii() or not length.isdecimal():
            return invalid_request_framing(request, "Invalid Content-Length.", 400)
        # Bound int conversion, even for extremely long values containing only digits.
        if len(length) > 20:
            return request_too_large(request)

        is_multipart_post = request.method == "POST" and request.content_type == "multipart/form-data"
        coursework_upload = is_multipart_post and self._is_coursework_upload(request)
        limit = settings.MAX_REQUEST_BYTES if coursework_upload else settings.DATA_UPLOAD_MAX_MEMORY_SIZE
        if int(length) > limit:
            return request_too_large(request)
        if is_multipart_post:
            # Django's multipart parser expects the media type in lowercase. Keep the boundary intact.
            _, separator, params = request.META["CONTENT_TYPE"].partition(";")
            request.META["CONTENT_TYPE"] = request.content_type + separator + params
            if coursework_upload:
                request.upload_handlers.insert(0, CourseworkFileLimitHandler(request))

        response = None
        try:
            response = self.get_response(request)
        finally:
            if request.content_type == "multipart/form-data" and (response is None or response.status_code >= 400):
                # A parser failure can leave the active spool outside request.FILES.
                for handler in request.upload_handlers:
                    handler.upload_interrupted()
        if response.status_code == 400 and getattr(request, "coursework_file_too_large", False):
            return request_too_large(request, file_limit=True)
        return response

    def _is_coursework_upload(self, request):
        try:
            match = resolve(request.path_info, urlconf=getattr(request, "urlconf", None))
        except Resolver404:
            return False
        return match.view_name in COURSEWORK_UPLOAD_VIEWS


class AbsoluteSessionTimeoutMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            # M4-SESSION-02: a missing, broken or future login_time ends the session (no HTTP 500,
            # no session that never expires).
            try:
                age = time.time() - float(request.session.get("login_time", 0))
            except (TypeError, ValueError, OverflowError):
                age = -1
            if not math.isfinite(age) or not 0 <= age <= settings.SESSION_ABSOLUTE_TIMEOUT:
                log_event(request, "session_expired", "absolute timeout reached or invalid login time")
                logout(request)               # deletes the server-side session
                if request.path.startswith("/api/"):
                    # the user is anonymous now: DRF answers with its normal JSON "not authenticated" error
                    return self.get_response(request)
                messages.info(request, "Your session expired. Please log in again.")
                return redirect(settings.LOGIN_URL)
        return self.get_response(request)


class NoStoreForLoggedInUsersMiddleware:
    SENSITIVE_PATHS = (
        "/accounts/login/",
        "/accounts/register/",
        "/accounts/password/",
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)

        is_sensitive_page = request.path_info.startswith(self.SENSITIVE_PATHS)

        if request.user.is_authenticated or is_sensitive_page:
            add_never_cache_headers(response)

        return response
