"""M3-16 regressions for audit privacy, rotation, and rejection logging."""

import json
import logging
import os
import stat
from datetime import timedelta
from types import SimpleNamespace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import DataError, IntegrityError, transaction
from django.test import RequestFactory, SimpleTestCase
from django.urls import resolve, reverse

from accounts.lockout import is_locked_out
from config.secure_logging import (
    MetadataGunicornLogger, OperationalLogFilter, PrivateWatchedFileHandler, RejectionLogBudget, SecurityJSONFormatter,
)
from security.events import get_client_ip, log_event
from security.models import SecurityEvent

from .base import SecureLearnTestCase


class StructuredLogTests(SimpleTestCase):
    def test_formatter_serializes_only_bounded_metadata_and_no_lookup_tokens(self):
        try:
            raise ValueError("fictional exception detail")
        except ValueError:
            import sys

            record = logging.LogRecord("django.request", logging.ERROR, "fixture.py", 1,
                                       "request with %s", ("fictional request body",), sys.exc_info(), "response")
        record.status_code = 500
        decoded = json.loads(SecurityJSONFormatter().format(record))
        self.assertEqual(decoded["exception"], "ValueError")
        self.assertEqual(decoded["status_code"], 500)
        self.assertNotIn("message", decoded)

        access = logging.LogRecord("gunicorn.access", logging.INFO, "fixture.py", 1, "%(r)s", ({
            "r": "GET /accounts/password/reset/fictional/token/?secret=fictional",
            "{authorization}i": "fictional authorization", "s": "200", "B": "42", "D": "7",
        },), None, "access")
        decoded = json.loads(SecurityJSONFormatter().format(access))
        self.assertEqual((decoded["status_code"], decoded["response_bytes"], decoded["duration_us"]), (200, 42, 7))
        self.assertFalse(any("fictional" in str(value) for value in decoded.values()))

    def test_gunicorn_only_builds_numeric_access_atoms(self):
        logger = object.__new__(MetadataGunicornLogger)
        response = SimpleNamespace(status="413 Request Entity Too Large", sent=42)
        atoms = logger.atoms(response, None, None, timedelta(microseconds=99))
        self.assertEqual(atoms, {"s": "413", "B": 42, "D": 99})

    def test_rotation_reopens_private_file_and_failure_notice_is_bounded(self):
        record = logging.LogRecord("securelearn", logging.INFO, "fixture.py", 1, "fictional private text", (), None)
        with TemporaryDirectory() as temp:
            path = Path(temp) / "app.log"
            rotated = path.with_suffix(".log.1")
            handler = PrivateWatchedFileHandler(path, delay=True, encoding="utf-8")
            self.addCleanup(handler.close)
            handler.setFormatter(SecurityJSONFormatter())
            handler.emit(record)
            path.rename(rotated)
            handler.emit(record)
            for log_path in (path, rotated):
                self.assertEqual(stat.S_IMODE(log_path.stat().st_mode), 0o600)
                lines = log_path.read_text().splitlines()
                self.assertEqual(len(lines), 1)
                self.assertNotIn("fictional private text", lines[0])
                self.assertEqual(json.loads(lines[0])["logger"], "securelearn")

            path.unlink()
            path.symlink_to(rotated)
            with patch("config.secure_logging._next_failure_notice", 0.0), patch(
                "config.secure_logging.sys.stderr"
            ) as stderr:
                handler.emit(record)
                handler.emit(record)
                stderr.write.assert_called_once()
                self.assertIn("log_sink_failed", stderr.write.call_args.args[0])
            self.assertEqual(len(rotated.read_text().splitlines()), 1)

    def test_gunicorn_rejection_budget_has_fixed_keys(self):
        log_filter = OperationalLogFilter()
        with patch("config.secure_logging.monotonic", return_value=100):
            records = [logging.LogRecord("gunicorn.access", logging.INFO, "fixture.py", 1,
                                         "%(r)s", ({"s": "413", "r": str(i)},), None) for i in range(25)]
            self.assertEqual(sum(log_filter.filter(record) for record in records), 20)
        self.assertEqual(set(log_filter.budget.windows), {413})
        with patch("config.secure_logging.monotonic", return_value=161):
            self.assertTrue(log_filter.filter(records[-1]))
        self.assertEqual(records[-1].suppressed, 5)
        duplicate = logging.LogRecord("django.security.RequestDataTooBig", logging.ERROR, "fixture.py", 1,
                                      "oversized", (), None)
        self.assertFalse(log_filter.filter(duplicate))


class AuditLogTests(SecureLearnTestCase):
    def test_token_routes_and_control_characters_are_safe_in_database_audit(self):
        url = reverse("accounts:password_reset_confirm", args=["fictional-uid", "fictional-token"])
        request = RequestFactory().get(url, {"key": "fictional query"}, REMOTE_ADDR="::1",
                                       HTTP_X_FORWARDED_FOR="192.0.2.1")
        request.resolver_match = resolve(request.path_info)
        details = "category\r\n\x00\u202e" + "a" * 600
        event = log_event(request, "access_denied", details)
        self.assertEqual(event.path, "/accounts/password/reset/[redacted]/[redacted]/")
        self.assertEqual(len(event.details), 500)
        self.assertTrue(event.details.isprintable())
        self.assertEqual(event.ip_address, "::1")
        request.META["REMOTE_ADDR"] = "invalid"
        self.assertIsNone(get_client_ip(request))

    def test_unknown_login_input_is_keyed_and_still_counts_toward_lockout(self):
        request = RequestFactory().post(reverse("accounts:login"), REMOTE_ADDR="192.0.2.10")
        unknown = "fictional-private-login-input"
        for _ in range(settings.LOGIN_FAILURE_LIMIT):
            log_event(request, "login_failed", "authentication failed", username=unknown)
        names = set(self.events("login_failed").values_list("username", flat=True))
        self.assertEqual(len(names), 1)
        stored = names.pop()
        self.assertTrue(stored.startswith("unknown:"))
        self.assertNotIn(unknown, stored)
        self.assertTrue(is_locked_out(request, unknown.upper()))

    def test_rejection_burst_bounds_database_writes_and_reports_suppression(self):
        url = reverse("courses:material_upload", args=[self.css404.pk])
        with patch("security.events.rejection_budget", RejectionLogBudget()), patch("security.events._emit") as emit:
            with patch("config.secure_logging.monotonic", return_value=100):
                for _ in range(25):
                    response = self.client.post(url, {}, CONTENT_LENGTH=str(settings.MAX_REQUEST_BYTES + 1))
                    self.assertEqual(response.status_code, 413)
            self.assertEqual(self.events("request_too_large").count(), 20)
            with patch("config.secure_logging.monotonic", return_value=161):
                response = self.client.post(url, {}, CONTENT_LENGTH=str(settings.MAX_REQUEST_BYTES + 1))
            self.assertEqual(response.status_code, 413)
            self.assertEqual(self.events("request_too_large").count(), 21)
            self.assertEqual(emit.call_args.kwargs["suppressed"], 5)

    def test_failed_audit_write_preserves_rejection_and_enclosing_transaction(self):
        create = SecurityEvent.objects.create

        def fail_db_write(**fields):
            return create(**{**fields, "event_type": "x" * 41})

        with patch("security.events.rejection_budget", RejectionLogBudget()), patch(
            "security.events._emit"
        ) as emit, patch.object(SecurityEvent.objects, "create", side_effect=fail_db_write):
            with transaction.atomic():
                response = self.client.post(reverse("courses:material_upload", args=[self.css404.pk]), {},
                                            CONTENT_LENGTH=str(settings.MAX_REQUEST_BYTES + 1))
                self.assertEqual(response.status_code, 413)
                self.assertFalse(self.events("request_too_large").exists())
            self.assertFalse(emit.call_args.kwargs["persisted"])
            with self.assertRaises(DataError):
                log_event(RequestFactory().post("/"), "login_failed", user=self.mona)
            self.assertFalse(self.events("login_failed").exists())

    def test_audit_sink_only_sees_committed_rows_and_file_failure_keeps_audit(self):
        with patch("security.events.logger.log") as sink:
            with self.assertRaises(IntegrityError), transaction.atomic():
                log_event(None, "password_changed", user=self.mona)
                raise IntegrityError("fictional rollback")
            sink.assert_not_called()
            self.assertFalse(self.events("password_changed").exists())
        with patch("security.events.logger.log", side_effect=OSError("fictional private detail")), patch(
            "security.events.report_logging_failure"
        ) as notice, self.captureOnCommitCallbacks(execute=True):
            log_event(None, "password_changed", user=self.mona)
        self.assertTrue(self.events("password_changed").exists())
        notice.assert_called_once()

    def test_rejected_file_name_is_excluded_from_audit_details(self):
        self.login_as(self.sara)
        response = self.client.post(reverse("courses:material_upload", args=[self.css404.pk]), {
            "title": "Fictional upload", "file": SimpleUploadedFile("private-name.pdf", b"not a PDF"),
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.events("upload_rejected").get().details, "upload validation rejected")
        self.assertFalse(self.events("file_uploaded").exists())

    def test_password_reset_links_go_to_private_outbox(self):
        with self.settings(EMAIL_BACKEND="accounts.mail.PrivateOutboxBackend"), patch(
            "sys.stdout"
        ) as stdout, patch("sys.stderr") as stderr:
            response = self.client.post(reverse("accounts:password_reset"), {"email": self.mona.email})
        self.assertEqual(response.status_code, 302)
        directory = settings.PRIVATE_STORAGE_ROOT / "mail-outbox"
        try:
            messages = list(directory.glob("*.eml"))
            self.assertEqual(len(messages), 1)
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(messages[0].stat().st_mode), 0o600)
            self.assertIn(b"/accounts/password/reset/", messages[0].read_bytes())
            stdout.write.assert_not_called()
            stderr.write.assert_not_called()
        finally:
            if directory.exists():
                for message in directory.iterdir():
                    os.unlink(message)
                directory.rmdir()
