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
"""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings

NONCE_BYTES = 12


def load_keys():
    """
    Parse "2:BASE64KEY,1:BASE64KEY" into {2: key_bytes, 1: key_bytes}.
    Returns (current_version, keys). The first key in the list is the current one.
    """
    return _parse_keys(settings.FIELD_ENCRYPTION_KEYS)


def validate_deployment_keys(config):
    """Validate the deployed key list without changing runtime key loading."""
    if not isinstance(config, str):
        raise ValueError("Configure a versioned encryption key list.")
    _parse_keys(config, strict=True)


def _parse_keys(config, *, strict=False):
    keys = {}
    current_version = None
    for item in config.split(","):
        version_text, key_b64 = item.strip().split(":", 1)
        version = int(version_text)
        key = (base64.b64decode(key_b64, altchars=b"-_", validate=True) if strict
               else base64.urlsafe_b64decode(key_b64))
        if len(key) != 32:
            raise ValueError("Each encryption key must be 32 bytes (AES-256).")
        if strict and (version in keys or not any(key)):
            raise ValueError("Key versions must be unique and placeholder keys are forbidden.")
        keys[version] = key
        if current_version is None:
            current_version = version
    return current_version, keys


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
    """Decrypt a value made by encrypt_text(). Raises an error if it was tampered with."""
    if not token:
        return ""
    version_part, data_part = token.split(":", 1)
    _, keys = load_keys()
    key = keys[int(version_part[1:])]            # KeyError if that key was destroyed
    raw = base64.urlsafe_b64decode(data_part)
    nonce, ciphertext = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
    return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")


def key_version_of(token):
    """Which key version encrypted this value (0 for empty values)."""
    if not token:
        return 0
    return int(token.split(":", 1)[0][1:])
