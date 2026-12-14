import os

from django.conf import settings
from django.core.checks import Error, Tags, register
from django.core.exceptions import ImproperlyConfigured

from accounts.national_id import NationalIDConfigurationError, load_national_id_key
from security.crypto import validate_deployment_keys
from security.malware import ScannerUnavailable, check_scanner
from security.private_storage import (
    STORAGE_FOLDERS, UnsafeStorage, is_private_file, open_configured_root, storage_directory,
)


@register(Tags.security)
def private_storage_check(app_configs, **kwargs):
    try:
        with open_configured_root() as root:
            try:
                lock = os.stat(".write.lock", dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not is_private_file(lock):
                    raise UnsafeStorage("Unsafe writer lock. Verify a service-owned, single-link regular file with mode 0600.")
            for section in STORAGE_FOLDERS:
                try:
                    with storage_directory(section):
                        pass
                except FileNotFoundError:
                    if section == "tmp":
                        raise UnsafeStorage("Provision the tmp directory with service-account ownership and mode 0700.") from None
    except FileNotFoundError:
        return [Error("Provision PRIVATE_STORAGE_ROOT and its tmp directory as the service account with mode 0700.",
                      id="security.E001")]
    except OSError as error:
        return [Error(str(error), id="security.E001")]
    return []


@register(Tags.security)
def malware_scanner_check(app_configs, **kwargs):
    try:
        check_scanner()
    except (OSError, ScannerUnavailable) as error:
        return [Error(str(error), id="security.E002")]
    return []


def _unsafe_deployment_secret(value):
    if not isinstance(value, str) or not value.strip():
        return True
    value = value.strip().lower()
    return value == "change-me" or value.startswith(("ci-only", "django-insecure-"))


@register(Tags.security, deploy=True)
def production_configuration_check(app_configs, **kwargs):
    """Enforce the production profile when the operator invokes check --deploy."""
    errors = []
    if settings.DEMO_TOOLS_ENABLED or settings.MALWARE_SCAN_MODE != "production":
        errors.append(Error("Disable demo tools and configure production malware scanning.", id="security.E003"))
    if _unsafe_deployment_secret(settings.SECRET_KEY):
        errors.append(Error("Configure a non-placeholder Django signing key.", id="security.E004"))
    if _unsafe_deployment_secret(settings.DATABASES["default"].get("PASSWORD")):
        errors.append(Error("Configure a non-placeholder production database password.", id="security.E005"))
    try:
        validate_deployment_keys(settings.FIELD_ENCRYPTION_KEYS)
    except ImproperlyConfigured:
        errors.append(Error("Configure valid, distinct versioned field encryption keys without placeholders.",
                            id="security.E006"))
    try:
        load_national_id_key()
    except NationalIDConfigurationError:
        errors.append(Error("Configure a separate national ID blind-index key.", id="security.E007"))
    return errors
