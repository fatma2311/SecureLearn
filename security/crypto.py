"""
Field encryption with AES-256-GCM (Lecture 6: symmetric encryption + key management).

- AES-256-GCM encrypts AND authenticates: if anyone changes the stored ciphertext,
  decryption fails instead of returning wrong data.
- Every value gets a fresh random 12-byte nonce, so encrypting the same text twice
  gives two different results.
- Keys come from the FIELD_ENCRYPTION_KEYS environment variable, never from the code.
- Each stored value starts with its key version ("v2:..."), so keys can be rotated:
  the newest key encrypts, older keys can still decrypt until the data is re-encrypted.

Stored format:  v<version>:<base64(nonce + ciphertext_with_tag)>

M4-CRYPTO-04/05: FIELD_ENCRYPTION_KEYS is validated strictly (duplicate or malformed versions,
bad Base64, wrong key length, empty list are refused) and the FIRST key - the one that encrypts
new data - must have the HIGHEST version, so a re-ordered list cannot silently switch new data
back to an old key. `manage.py check` reports a broken configuration at startup.
Error messages never contain key material.
M4-CRYPTO-06: every decryption failure raises DecryptionError (no raw exception, no key, no
plaintext); callers decide how to fail closed.
"""
import base64
import binascii
import os
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.core import checks
from django.core.exceptions import ImproperlyConfigured

NONCE_BYTES = 12
KEY_BYTES = 32
MAX_KEY_VERSION = 9999
_ENTRY = re.compile(r"([1-9][0-9]{0,3}):([A-Za-z0-9_-]{43}=)")     # version 1..9999, 32 bytes in urlsafe Base64


class DecryptionError(ValueError):
    """A stored value could not be decrypted (tampered, unknown key version or malformed)."""


def load_keys():
    """
    Parse "2:BASE64KEY,1:BASE64KEY" into {2: key_bytes, 1: key_bytes}.
    Returns (current_version, keys). The first key in the list is the current one and must
    have the highest version number.
    """
    return _parse_keys(settings.FIELD_ENCRYPTION_KEYS)


def validate_deployment_keys(config):
    """Apply the runtime format checks and reject placeholder deployment keys."""
    _, keys = _parse_keys(config)
    if any(len(set(key)) < 2 for key in keys.values()):
        raise ImproperlyConfigured("Placeholder field encryption keys are forbidden.")


def _parse_keys(config):
    text = config.strip() if isinstance(config, str) else ""
    if not text:
        raise ImproperlyConfigured("FIELD_ENCRYPTION_KEYS is empty.")
    keys = {}
    order = []
    for position, item in enumerate(text.split(","), start=1):
        match = _ENTRY.fullmatch(item.strip())
        if not match:
            raise ImproperlyConfigured(
                f"FIELD_ENCRYPTION_KEYS entry {position} must look like <version 1-{MAX_KEY_VERSION}>:"
                f"<32-byte urlsafe Base64 key>.")
        version = int(match.group(1))
        if version in keys:
            raise ImproperlyConfigured(f"FIELD_ENCRYPTION_KEYS lists key version {version} twice.")
        try:
            key = base64.b64decode(match.group(2), altchars=b"-_", validate=True)
        except (binascii.Error, ValueError):
            raise ImproperlyConfigured(f"FIELD_ENCRYPTION_KEYS entry {position} is not valid Base64.") from None
        if len(key) != KEY_BYTES or base64.urlsafe_b64encode(key).decode() != match.group(2):
            raise ImproperlyConfigured("Each encryption key must be canonical Base64 for 32 bytes (AES-256).")
        keys[version] = key
        order.append(version)
    if order[0] != max(order):
        raise ImproperlyConfigured("The first key in FIELD_ENCRYPTION_KEYS (used for new data) "
                                   "must have the highest version number.")
    return order[0], keys


@checks.register(checks.Tags.security)
def check_encryption_keys(app_configs=None, **kwargs):
    """`manage.py check` (and runserver/migrate) fail early on a broken key configuration."""
    try:
        load_keys()
    except ImproperlyConfigured as error:
        return [checks.Error(str(error), id="securelearn.E001")]
    return []


def generate_key():
    """A new random 256-bit key, base64 encoded (used by the generate_key command)."""
    return base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode()


def encrypt_text(plain_text):
    """Encrypt a string. Empty input stays empty (nothing to protect)."""
    if not plain_text:
        return ""
    version, keys = load_keys()
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(keys[version]).encrypt(nonce, plain_text.encode("utf-8"), None)
    return f"v{version}:" + base64.urlsafe_b64encode(nonce + ciphertext).decode()


def decrypt_text(token):
    """Decrypt a value made by encrypt_text(). Raises DecryptionError if it cannot be trusted."""
    if not token:
        return ""
    _, keys = load_keys()                        # a configuration error is NOT a data error
    try:
        version = key_version_of(token)
        _, data_part = token.split(":", 1)
        key = keys[version]        # KeyError if that key was destroyed
        raw = base64.b64decode(data_part, altchars=b"-_", validate=True)
        nonce, ciphertext = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
        return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")
    except (InvalidTag, KeyError, ValueError, TypeError, AttributeError) as error:
        # the message names only the failure type: no token, key or plaintext
        raise DecryptionError(f"stored value could not be decrypted ({type(error).__name__})") from None


def key_version_of(token):
    """Which key version encrypted this value (0 for empty values)."""
    if not token:
        return 0
    if isinstance(token, str):
        version, delimiter, _ = token.partition(":")
        if delimiter and re.fullmatch(r"v[1-9][0-9]{0,3}", version):
            return int(version[1:])
    raise DecryptionError("Stored value has an invalid key version.")
