import os

from django.core.checks import Error, Tags, register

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
