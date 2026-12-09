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
    """Check a code for a user with MFA enabled and remember the used window."""
    counter = check_code(user.get_mfa_secret(), code, user.mfa_last_counter)
    if counter is None:
        return False
    user.mfa_last_counter = counter
    user.save(update_fields=["mfa_last_counter"])
    return True
