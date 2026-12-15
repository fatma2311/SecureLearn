"""
Registration, login with MFA, logout, profile (Lecture 6).

Login is a two-step process when MFA applies:
  step 1  username + password  -> the user is NOT logged in yet; we only remember
          "user X passed the password step at time T" in the session
  step 2  6-digit TOTP code    -> only now is login() called
login() creates a NEW session ID (prevents session fixation) and we store the login time
for the 8-hour absolute timeout.
"""
import math
import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import PasswordChangeView, PasswordResetConfirmView
from django.db import DatabaseError, IntegrityError, transaction
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST

from security.events import log_event

from . import mfa
from .forms import (
    LoginForm, MFACodeForm, PasswordConfirmForm, PasswordStateChanged, ProfileForm, RegistrationForm,
    SecurePasswordChangeForm, SecureSetPasswordForm,
)
from .identity import identity_conflict
from .lockout import finish_attempt, reserve_attempt
from .models import User
from .national_id import NationalIDConfigurationError

LOCKED_MESSAGE = "Too many failed attempts. Please wait 15 minutes and try again."


# ---------------------------------------------------------------- helpers
def start_pending_login(request, user):
    """Password was correct; remember it for up to 5 minutes while we ask for the MFA code."""
    clear_pending_login(request)        # M4-MFA-02: drop any half-finished state of an earlier login
    request.session["mfa_pending_user"] = user.pk
    request.session["mfa_pending_since"] = time.time()
    request.session["mfa_pending_version"] = user.security_version


def pending_time_valid(since):
    try:
        age = time.time() - float(since)
    except (TypeError, ValueError, OverflowError):
        return False
    return math.isfinite(age) and 0 <= age <= settings.MFA_PENDING_SECONDS


def get_pending_user(request):
    """The user who passed the password step, or None if there is none or it expired."""
    user_id = request.session.get("mfa_pending_user")
    since = request.session.get("mfa_pending_since", 0)
    if type(user_id) is not int or not pending_time_valid(since):
        clear_pending_login(request)
        return None
    user = User.objects.filter(pk=user_id, is_active=True).first()
    if user is None or user.security_version != request.session.get("mfa_pending_version"):
        # The account changed (role, MFA reset, status) after the password step: start again.
        clear_pending_login(request)
        return None
    return user


def clear_pending_login(request):
    for key in ("mfa_pending_user", "mfa_pending_since", "mfa_pending_version",
                "mfa_setup_secret", "mfa_setup_user", "mfa_setup_since"):
        request.session.pop(key, None)


def complete_login(request, user):
    clear_pending_login(request)
    login(request, user, backend="django.contrib.auth.backends.ModelBackend")  # rotates the session ID
    request.session["login_time"] = time.time()
    log_event(request, "login_success", user=user)
    return redirect("accounts:dashboard")


# ---------------------------------------------------------------- views
@sensitive_post_parameters("national_id", "password1", "password2")
def register(request):
    if request.user.is_authenticated:
        return redirect("accounts:dashboard")
    form = RegistrationForm(request.POST or None)
    if request.method == "POST":
        if form.is_valid():
            try:
                with transaction.atomic():
                    user = form.save()
            except IntegrityError as error:
                conflict = identity_conflict(error)
                if conflict is None:
                    raise
                form.add_error(*conflict)
            except NationalIDConfigurationError:
                form.add_error(None, "Registration is temporarily unavailable.")
                return render(request, "accounts/register.html", {"form": form}, status=503)
            else:
                log_event(request, "registration", f"role={user.role}", user=user)
                if user.is_active:
                    messages.success(request, "Account created. You can log in now.")
                else:
                    messages.info(request, "Instructor account requested. An administrator must approve it first.")
                return redirect("accounts:login")
        log_event(request, "invalid_input", "registration form rejected: " + ",".join(form.errors.keys()))
    return render(request, "accounts/register.html", {"form": form})


@never_cache            # M4-MFA-07: Cache-Control: no-store on authentication pages
@sensitive_post_parameters("password")
def login_view(request):
    if request.user.is_authenticated:
        return redirect("accounts:dashboard")
    form = LoginForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        username = form.cleaned_data["username"]
        # 1) refuse early if this username/IP is locked - the password is not even checked.
        #    M4-LOCK-01: the check and the attempt record happen atomically (see lockout.py).
        try:
            attempt = reserve_attempt(request, username)
        except DatabaseError:
            form.add_error(None, "Login is temporarily unavailable.")
            return render(request, "accounts/login.html", {"form": form}, status=503)
        if attempt is None:
            log_event(request, "login_blocked", "locked out", username=username)
            form.add_error(None, LOCKED_MESSAGE)
            return render(request, "accounts/login.html", {"form": form})

        # 2) check the password (PBKDF2 hash comparison inside Django)
        user = authenticate(request, username=username, password=form.cleaned_data["password"])
        try:
            finish_attempt(attempt, success=user is not None,
                           details="" if user is not None else "wrong username or password")
        except DatabaseError:
            form.add_error(None, "Login is temporarily unavailable.")
            return render(request, "accounts/login.html", {"form": form}, status=503)
        if user is None:
            # one generic message: it does not reveal whether the username exists
            form.add_error(None, "Invalid username or password, or the account is not active yet.")
            return render(request, "accounts/login.html", {"form": form})

        # 3) second factor
        if user.mfa_enabled:
            start_pending_login(request, user)
            return redirect("accounts:mfa_verify")
        if user.mfa_required:
            start_pending_login(request, user)
            messages.info(request, "Your role requires two-step verification. Please set it up now.")
            return redirect("accounts:mfa_setup")
        return complete_login(request, user)
    return render(request, "accounts/login.html", {"form": form})


@never_cache
@sensitive_post_parameters("code")
def mfa_verify(request):
    user = get_pending_user(request)
    if user is None:
        messages.error(request, "Please log in again.")
        return redirect("accounts:login")

    form = MFACodeForm(request.POST or None)
    if request.method == "POST":
        attempt = reserve_attempt(request, user.username, user=user)
        if attempt is None:
            log_event(request, "login_blocked", "locked out at MFA step", user=user)
            clear_pending_login(request)
            messages.error(request, LOCKED_MESSAGE)
            return redirect("accounts:login")
        accepted = form.is_valid() and mfa.verify_user_code(user, form.cleaned_data["code"])
        finish_attempt(attempt, accepted, "" if accepted else "wrong or reused code", mfa=True)
        if accepted:
            return complete_login(request, user)
        form.add_error(None, "The code is not valid. Wait for a new code and try again.")
    return render(request, "accounts/mfa_verify.html", {"form": form})


@never_cache            # this page shows the shared secret and its QR code
@sensitive_post_parameters("code")
def mfa_setup(request):
    """Used by a pending staff login (MFA required) or by a logged-in student who wants MFA."""
    pending_user = None if request.user.is_authenticated else get_pending_user(request)
    user = request.user if request.user.is_authenticated else pending_user
    if user is None:
        return redirect("accounts:login")
    if user.mfa_enabled:
        return redirect("accounts:dashboard")

    # M4-MFA-02: the setup secret belongs to ONE account and expires; never reuse another one's.
    secret = request.session.get("mfa_setup_secret")
    if (not secret or request.session.get("mfa_setup_user") != user.pk
            or not pending_time_valid(request.session.get("mfa_setup_since", 0))):
        secret = mfa.new_secret()
        request.session["mfa_setup_secret"] = secret
        request.session["mfa_setup_user"] = user.pk
        request.session["mfa_setup_since"] = time.time()

    form = MFACodeForm(request.POST or None)
    if request.method == "POST":
        attempt = reserve_attempt(request, user.username, user=user)
        if attempt is None:
            log_event(request, "login_blocked", "locked out at MFA setup", user=user)
            clear_pending_login(request)
            return redirect("accounts:login")
        counter = mfa.check_code(secret, form.cleaned_data["code"], 0) if form.is_valid() else None
        finish_attempt(attempt, counter is not None, "" if counter is not None else "wrong code during setup",
                       mfa=True)
        if counter is not None:
            user.set_mfa_secret(secret)
            next_version = user.security_version + 1
            updated = User.objects.filter(
                pk=user.pk, is_active=True, mfa_enabled=False, security_version=user.security_version,
            ).update(mfa_secret_encrypted=user.mfa_secret_encrypted, mfa_enabled=True,
                     mfa_last_counter=counter, security_version=next_version)
            if not updated:
                clear_pending_login(request)
                return redirect("accounts:login")
            user.mfa_enabled, user.mfa_last_counter, user.security_version = True, counter, next_version
            for key in ("mfa_setup_secret", "mfa_setup_user", "mfa_setup_since"):
                request.session.pop(key, None)
            log_event(request, "mfa_enabled", user=user)
            if pending_user is not None:
                return complete_login(request, user)
            update_session_auth_hash(request, user)
            messages.success(request, "Two-step verification is now on.")
            return redirect("accounts:profile")
        form.add_error(None, "The code is not valid. Check the time on your phone and try again.")

    uri = mfa.provisioning_uri(secret, user.username)
    return render(request, "accounts/mfa_setup.html",
                  {"form": form, "secret": secret, "qr_code": mfa.qr_code_data_uri(uri)})


@never_cache
@login_required
@sensitive_post_parameters("password")
def mfa_disable(request):
    """Students may turn MFA off, but only after typing their password again (re-authentication)."""
    if request.user.mfa_required:
        messages.error(request, "Two-step verification is required for your role.")
        return redirect("accounts:profile")
    form = PasswordConfirmForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        # M4-MFA-06 / M4-B12: the same brute-force limit as the login page, checked BEFORE the password
        attempt = reserve_attempt(request, request.user.username)
        if attempt is None:
            log_event(request, "login_blocked", "locked out when disabling MFA")
            form.add_error(None, LOCKED_MESSAGE)
            return render(request, "accounts/mfa_disable.html", {"form": form})
        user = request.user
        accepted = user.check_password(form.cleaned_data["password"])
        finish_attempt(attempt, accepted, "" if accepted else "wrong password when disabling MFA")
        if accepted:
            next_version = user.security_version + 1
            updated = User.objects.filter(
                pk=user.pk, is_active=True, role=User.ROLE_STUDENT, mfa_enabled=True,
                security_version=user.security_version, password=user.password,
            ).update(mfa_enabled=False, mfa_secret_encrypted="", mfa_last_counter=0, security_version=next_version)
            if not updated:
                return redirect("accounts:profile")
            user.mfa_enabled, user.mfa_secret_encrypted, user.mfa_last_counter = False, "", 0
            user.security_version = next_version
            update_session_auth_hash(request, user)
            log_event(request, "mfa_disabled", "other sessions revoked")
            messages.success(request, "Two-step verification was turned off.")
            return redirect("accounts:profile")
        form.add_error("password", "Wrong password.")
    return render(request, "accounts/mfa_disable.html", {"form": form})


@require_POST          # logout changes state, so GET is not allowed (a link/image cannot log you out)
def logout_view(request):
    if request.user.is_authenticated:
        log_event(request, "logout")
    logout(request)    # deletes the session on the server, not just the cookie
    messages.info(request, "You have been logged out.")
    return redirect("public:home")


@login_required
def dashboard(request):
    """Send each role to its own dashboard."""
    if request.user.is_admin_role:
        return redirect("security:admin_dashboard")
    if request.user.is_instructor:
        return redirect("courses:instructor_dashboard")
    return redirect("courses:student_dashboard")


@login_required
def profile(request):
    form = ProfileForm(request.POST or None, instance=request.user)
    if request.method == "POST":
        if form.is_valid():
            try:
                with transaction.atomic(using=form.instance._state.db):
                    form.save()
            except IntegrityError as error:
                conflict = identity_conflict(error)
                if conflict is None or conflict[0] != "email":
                    raise
                form.add_error(*conflict)
            else:
                messages.success(request, "Profile updated.")
                return redirect("accounts:profile")
        log_event(request, "invalid_input", "profile form rejected: " + ",".join(form.errors.keys()))
    return render(request, "accounts/profile.html", {"form": form})


class SecurePasswordChangeView(PasswordChangeView):
    """Django's view asks for the old password (re-authentication); we add the audit event."""
    form_class = SecurePasswordChangeForm
    template_name = "accounts/password_change.html"
    success_url = reverse_lazy("accounts:profile")

    def form_valid(self, form):
        try:
            response = super().form_valid(form)
        except PasswordStateChanged:
            form.add_error(None, "Account security settings changed. Please start again.")
            return self.form_invalid(form)
        log_event(self.request, "password_changed")
        messages.success(self.request, "Password changed.")
        return response


class SecurePasswordResetConfirmView(PasswordResetConfirmView):
    form_class = SecureSetPasswordForm

    def form_valid(self, form):
        try:
            response = super().form_valid(form)
        except PasswordStateChanged:
            form.add_error(None, "Account security settings changed. Please start again.")
            return self.form_invalid(form)
        log_event(self.request, "password_changed", "password reset", user=form.user)
        return response
