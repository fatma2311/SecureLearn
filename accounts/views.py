"""
Registration, login with MFA, logout, profile (Lecture 6).

Login is a two-step process when MFA applies:
  step 1  username + password  -> the user is NOT logged in yet; we only remember
          "user X passed the password step at time T" in the session
  step 2  6-digit TOTP code    -> only now is login() called
login() creates a NEW session ID (prevents session fixation) and we store the login time
for the 8-hour absolute timeout.
"""
import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import PasswordChangeView
from django.db.models import F
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from security.events import log_event

from . import mfa
from .forms import LoginForm, MFACodeForm, PasswordConfirmForm, ProfileForm, RegistrationForm
from .lockout import finish_attempt, is_locked_out, reserve_attempt
from .models import User

LOCKED_MESSAGE = "Too many failed attempts. Please wait 15 minutes and try again."


# ---------------------------------------------------------------- helpers
def start_pending_login(request, user):
    """Password was correct; remember it for up to 5 minutes while we ask for the MFA code."""
    clear_pending_login(request)        # M4-MFA-02: drop any half-finished state of an earlier login
    request.session["mfa_pending_user"] = user.pk
    request.session["mfa_pending_since"] = time.time()
    request.session["mfa_pending_version"] = user.security_version


def get_pending_user(request):
    """The user who passed the password step, or None if there is none or it expired."""
    user_id = request.session.get("mfa_pending_user")
    since = request.session.get("mfa_pending_since", 0)
    if not user_id or time.time() - since > settings.MFA_PENDING_SECONDS:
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
def register(request):
    if request.user.is_authenticated:
        return redirect("accounts:dashboard")
    form = RegistrationForm(request.POST or None)
    if request.method == "POST":
        if form.is_valid():
            user = form.save()
            log_event(request, "registration", f"role={user.role}", user=user)
            if user.is_active:
                messages.success(request, "Account created. You can log in now.")
            else:
                messages.info(request, "Instructor account requested. An administrator must approve it first.")
            return redirect("accounts:login")
        log_event(request, "invalid_input", "registration form rejected: " + ",".join(form.errors.keys()))
    return render(request, "accounts/register.html", {"form": form})


@never_cache            # M4-MFA-07: Cache-Control: no-store on authentication pages
def login_view(request):
    if request.user.is_authenticated:
        return redirect("accounts:dashboard")
    form = LoginForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        username = form.cleaned_data["username"]
        # 1) refuse early if this username/IP is locked - the password is not even checked.
        #    M4-LOCK-01: the check and the attempt record happen atomically (see lockout.py).
        attempt = reserve_attempt(request, username)
        if attempt is None:
            log_event(request, "login_blocked", "locked out", username=username)
            form.add_error(None, LOCKED_MESSAGE)
            return render(request, "accounts/login.html", {"form": form})

        # 2) check the password (PBKDF2 hash comparison inside Django)
        user = authenticate(request, username=username, password=form.cleaned_data["password"])
        finish_attempt(attempt, success=user is not None,
                       details="" if user is not None else "wrong username or password")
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
def mfa_verify(request):
    user = get_pending_user(request)
    if user is None:
        messages.error(request, "Please log in again.")
        return redirect("accounts:login")

    form = MFACodeForm(request.POST or None)
    if request.method == "POST":
        if is_locked_out(request, user.username):
            log_event(request, "login_blocked", "locked out at MFA step", user=user)
            clear_pending_login(request)
            messages.error(request, LOCKED_MESSAGE)
            return redirect("accounts:login")
        if form.is_valid() and mfa.verify_user_code(user, form.cleaned_data["code"]):
            return complete_login(request, user)
        log_event(request, "mfa_failed", "wrong or reused code", user=user)
        form.add_error(None, "The code is not valid. Wait for a new code and try again.")
    return render(request, "accounts/mfa_verify.html", {"form": form})


@never_cache            # this page shows the shared secret and its QR code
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
            or time.time() - request.session.get("mfa_setup_since", 0) > settings.MFA_PENDING_SECONDS):
        secret = mfa.new_secret()
        request.session["mfa_setup_secret"] = secret
        request.session["mfa_setup_user"] = user.pk
        request.session["mfa_setup_since"] = time.time()

    form = MFACodeForm(request.POST or None)
    if request.method == "POST":
        if is_locked_out(request, user.username):
            log_event(request, "login_blocked", "locked out at MFA setup", user=user)
            clear_pending_login(request)
            return redirect("accounts:login")
        counter = mfa.check_code(secret, form.cleaned_data["code"], 0) if form.is_valid() else None
        if counter is not None:
            user.set_mfa_secret(secret)
            user.mfa_enabled = True
            user.mfa_last_counter = counter
            user.save(update_fields=["mfa_secret_encrypted", "mfa_enabled", "mfa_last_counter"])
            for key in ("mfa_setup_secret", "mfa_setup_user", "mfa_setup_since"):
                request.session.pop(key, None)
            log_event(request, "mfa_enabled", user=user)
            if pending_user is not None:
                return complete_login(request, user)
            messages.success(request, "Two-step verification is now on.")
            return redirect("accounts:profile")
        log_event(request, "mfa_failed", "wrong code during setup", user=user)
        form.add_error(None, "The code is not valid. Check the time on your phone and try again.")

    uri = mfa.provisioning_uri(secret, user.username)
    return render(request, "accounts/mfa_setup.html",
                  {"form": form, "secret": secret, "qr_code": mfa.qr_code_data_uri(uri)})


@never_cache
@login_required
def mfa_disable(request):
    """Students may turn MFA off, but only after typing their password again (re-authentication)."""
    if request.user.mfa_required:
        messages.error(request, "Two-step verification is required for your role.")
        return redirect("accounts:profile")
    form = PasswordConfirmForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        # M4-MFA-06 / M4-B12: the same brute-force limit as the login page, checked BEFORE the password
        if is_locked_out(request, request.user.username):
            log_event(request, "login_blocked", "locked out when disabling MFA")
            form.add_error(None, LOCKED_MESSAGE)
            return render(request, "accounts/mfa_disable.html", {"form": form})
        if request.user.check_password(form.cleaned_data["password"]):
            user = request.user
            user.mfa_enabled = False
            user.mfa_secret_encrypted = ""
            user.mfa_last_counter = 0
            user.security_version = F("security_version") + 1     # end the user's OTHER sessions
            user.save(update_fields=["mfa_enabled", "mfa_secret_encrypted", "mfa_last_counter",
                                     "security_version"])
            user.refresh_from_db(fields=["security_version"])
            update_session_auth_hash(request, user)               # ... but keep this one
            log_event(request, "mfa_disabled", "other sessions revoked")
            messages.success(request, "Two-step verification was turned off.")
            return redirect("accounts:profile")
        log_event(request, "login_failed", "wrong password when disabling MFA")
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
            form.save()
            messages.success(request, "Profile updated.")
            return redirect("accounts:profile")
        log_event(request, "invalid_input", "profile form rejected: " + ",".join(form.errors.keys()))
    return render(request, "accounts/profile.html", {"form": form})


class SecurePasswordChangeView(PasswordChangeView):
    """Django's view asks for the old password (re-authentication); we add the audit event."""
    template_name = "accounts/password_change.html"
    success_url = reverse_lazy("accounts:profile")

    def form_valid(self, form):
        response = super().form_valid(form)
        log_event(self.request, "password_changed")
        messages.success(self.request, "Password changed.")
        return response
