"""Version 1 of the national ID blind index, independent of field encryption."""
import base64
import binascii
import hmac
import re

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.views.decorators.debug import sensitive_variables

from security.crypto import load_keys


class NationalIDConfigurationError(ImproperlyConfigured):
    pass


def is_canonical_national_id(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9]{14}", value) is not None


@sensitive_variables()
def load_national_id_key():
    encoded = settings.NATIONAL_ID_BLIND_INDEX_KEY
    message = "Configure a dedicated 32-byte national ID blind-index key."
    if not isinstance(encoded, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}=", encoded):
        raise NationalIDConfigurationError(message)
    try:
        key = base64.b64decode(encoded, altchars=b"-_", validate=True)
        _, encryption_keys = load_keys()
    except (TypeError, ValueError, binascii.Error):
        raise NationalIDConfigurationError(message) from None
    if (base64.urlsafe_b64encode(key).decode("ascii") != encoded
            or len(set(key)) < 2 or key in encryption_keys.values()
            or encoded == settings.SECRET_KEY):
        raise NationalIDConfigurationError(message)
    return key


@sensitive_variables()
def national_id_digest_v1(value, key):
    if not is_canonical_national_id(value):
        raise ValueError("National ID must be exactly 14 ASCII digits.")
    return hmac.digest(key, b"SecureLearn/accounts/national-id/v1\x00" + value.encode("ascii"), "sha256")


@sensitive_variables()
def national_id_key_verifier_v1(key):
    return hmac.digest(key, b"SecureLearn/accounts/national-id/key-binding/v1", "sha256")
