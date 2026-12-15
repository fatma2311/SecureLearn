"""Fail closed before the supported Gunicorn launcher opens its listeners."""

import os
import stat
from hmac import compare_digest
from pathlib import Path

import django
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command
from django.core.management.base import SystemCheckError
from django.db import DatabaseError, connections


class StartupRejected(RuntimeError):
    """An operator-facing startup failure without configuration values."""


def validate_proxy_socket(config, socket):
    if not socket:
        return
    path = Path(socket)
    if not (
        path.is_absolute() and str(path) == socket and config.address == [socket] and not config.is_ssl
        and config.secure_scheme_headers == {"X-FORWARDED-PROTO": "https"}
        and not config.forwarder_headers and not config.forwarded_allow_ips
        and not os.environ.get("LISTEN_FDS") and not os.environ.get("GUNICORN_FD")
    ):
        raise StartupRejected("Proxy mode requires the configured private Unix socket and trusted scheme policy.")
    for directory in path.parents:
        info = directory.lstat()
        mode = info.st_mode
        if not stat.S_ISDIR(mode):
            raise StartupRejected("Proxy socket directory paths must use real directories.")
        if directory == path.parent:
            safe = info.st_uid == os.geteuid() and stat.S_IMODE(mode) == 0o700
        else:
            safe = info.st_uid in (0, os.geteuid()) and (
                not mode & 0o022 or (info.st_uid == 0 and mode & stat.S_ISVTX)
            )
        if not safe:
            raise StartupRejected("Provision a service-owned proxy socket directory with mode 0700 and trusted parents.")


def validate_startup(config):
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    try:
        django.setup()
        mode = settings.SECURELEARN_DEPLOYMENT_MODE
        if mode not in ("production", "demo"):
            raise StartupRejected("Set SECURELEARN_DEPLOYMENT_MODE to production or demo.")
        validate_proxy_socket(config, settings.SECURELEARN_PROXY_SOCKET)
        if mode == "production":
            if (settings.DEBUG or not settings.SECURE_SSL_REDIRECT
                    or not settings.SESSION_COOKIE_SECURE or not settings.CSRF_COOKIE_SECURE
                    or not (config.is_ssl or settings.SECURELEARN_PROXY_SOCKET)):
                raise StartupRejected("Production requires TLS, HTTPS enforcement, secure cookies, and DEBUG disabled.")
        elif settings.MALWARE_SCAN_MODE != "demo":
            raise StartupRejected("Local demo launch requires demo scanner mode.")
        call_command("check", deploy=mode == "production", verbosity=0)
        call_command("migrate", check_unapplied=True, interactive=False, verbosity=0)

        from accounts.models import NationalIDKeyBinding
        from accounts.national_id import load_national_id_key, national_id_key_verifier_v1

        verifier = NationalIDKeyBinding.objects.filter(pk=1).values_list("verifier", flat=True).first()
        if verifier is None or not compare_digest(verifier, national_id_key_verifier_v1(load_national_id_key())):
            raise StartupRejected("The configured national ID key does not match this database.")
    except (SystemCheckError, ImproperlyConfigured, DatabaseError, OSError, KeyError, SystemExit):
        raise StartupRejected(
            "Startup checks failed. Verify deployment settings, private storage, scanner, database and migrations."
        ) from None
    finally:
        if settings.configured:
            connections.close_all()
