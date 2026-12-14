"""
Time-based One-Time Passwords (TOTP) for MFA (Lecture 6: "something you have").

How TOTP works: the server and the user's authenticator app share a random secret.
Every 30 seconds both calculate HMAC-SHA1(secret, current_30s_counter) and turn it into
a 6-digit code. If the codes match, the user has the phone that holds the secret.

Our rules:
  - the code must be exactly 6 digits (allow list)
  - we accept the current window and one window either side (clock drift)
  - codes are compared with hmac.compare_digest (constant time, Lecture 6 lab)
  - a code/window that was already used is refused (replay protection)
"""
import base64
import hmac
import io
import re
import time

import pyotp
import qrcode
from django.conf import settings

from security.crypto import DecryptionError
from security.events import log_event

from .models import User

STEP_SECONDS = 30


def new_secret():
    return pyotp.random_base32()          # 160-bit random secret


def provisioning_uri(secret, username):
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=settings.MFA_ISSUER_NAME)


def qr_code_data_uri(uri):
    """PNG QR code as a data: URI so the page needs no external image service."""
    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode()


def check_code(secret, code, last_counter):
    """
    Returns the matched 30-second counter (int) if the code is valid and unused, otherwise None.
    The caller saves the returned counter as user.mfa_last_counter.
    """
    if not re.fullmatch(r"[0-9]{6}", code or ""):
        return None
    totp = pyotp.TOTP(secret)
    now = time.time()
    for drift in (-STEP_SECONDS, 0, STEP_SECONDS):
        moment = now + drift
        counter = int(moment // STEP_SECONDS)
        if hmac.compare_digest(totp.at(moment), code):
            if counter <= last_counter:
                return None               # replay of an already used code
            return counter
    return None


def verify_user_code(user, code):
    """
    Check a code for a user with MFA enabled and remember the used window.

    M4-MFA-01 (F73): checking the counter and saving it used to be two separate steps, so two
    concurrent requests that both read the old counter could both accept the same code.
    Now the counter is moved forward with ONE conditional UPDATE (compare-and-set). PostgreSQL
    locks the row, and the second request re-checks the WHERE clause after the first one
    commits, so for one code (counter) only one request can win. The same statement also
    refuses the code if, meanwhile, the account was deactivated, MFA was reset or the secret
    was replaced.
    """
    try:
        secret = user.get_mfa_secret()
    except DecryptionError:
        # M4-CRYPTO-06: a damaged MFA secret blocks the login. MFA is NOT switched off and the
        # stored value is kept unchanged for investigation; an administrator can reset MFA.
        log_event(None, "integrity_failed", "MFA secret could not be decrypted", user=user)
        return False
    if not secret:
        log_event(None, "integrity_failed", "enabled MFA secret missing", user=user)
        return False
    counter = check_code(secret, code, user.mfa_last_counter)
    if counter is None:
        return False
    won = User.objects.filter(
        pk=user.pk,
        is_active=True,
        security_version=user.security_version,
        mfa_enabled=True,
        mfa_secret_encrypted=user.mfa_secret_encrypted,   # same secret the code was checked with
        mfa_last_counter__lt=counter,                     # nobody has used this window yet
    ).update(mfa_last_counter=counter)
    if won != 1:
        return False
    user.mfa_last_counter = counter
    return True
