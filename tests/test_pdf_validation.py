"""M3-07 regressions for strict, bounded PDF upload validation."""

import os
import signal
import subprocess
import sys
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, patch

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase
from django.urls import reverse
from pypdf import PdfWriter
from pypdf.generic import NameObject, NullObject

from accounts.management.commands.seed_demo import demo_pdf
from courses.models import Material
from security.files import FileRejected, read_verified, store_upload
from security.pdf_validation import (
    WORKER_CPU_SECONDS,
    WORKER_MEMORY_BYTES,
    PdfResult,
    _validate_document,
    _worker,
    inspect_pdf,
)

from .base import SecureLearnTestCase


def writer_pdf(*, password=None, active_marker=False):
    output = BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    if password is not None:
        writer.encrypt(password)
    if active_marker:
        writer.root_object[NameObject("/PlaceholderX")] = NullObject()
    writer.write(output)
    document = output.getvalue()
    if active_marker:
        # Keep all cross-reference offsets intact and use an escaped PDF name.
        document = document.replace(b"/PlaceholderX", b"/Open#41ction")
    return document


class PdfUploadTests(SecureLearnTestCase):
    def upload(self, data):
        return SimpleUploadedFile("document.pdf", data, content_type="application/octet-stream")

    def test_valid_pdfs_are_stored_with_validated_mime_and_verified_digest(self):
        for data in (demo_pdf("Fictional worksheet (draft)"), writer_pdf()):
            with self.subTest(size=len(data)):
                stored = store_upload(self.upload(data), "materials")
                self.assertEqual(stored["content_type"], "application/pdf")
                self.assertEqual(read_verified("materials", stored["stored_name"], stored["sha256"]), data)

    def test_structural_errors_fail_before_malware_scanning_or_promotion(self):
        valid = demo_pdf("Fictional worksheet")
        final_files = set((settings.PRIVATE_STORAGE_ROOT / "materials").iterdir())
        for label, data in (
            ("markers only", b"%PDF-1.4\nxref\nstartxref\n9\n%%EOF\n"),
            ("truncated EOF", valid[:-3]),
            ("wrong root type", valid.replace(b"/Catalog", b"/Example")),
            ("broken object reference", valid.replace(b"/Contents 4 0 R", b"/Contents 9 0 R")),
            ("damaged stream", valid.replace(b"endstream", b"badstream")),
        ):
            with self.subTest(label=label), patch("security.files.scan_for_malware") as scanner:
                with self.assertRaisesMessage(FileRejected, "malformed, incomplete"):
                    store_upload(self.upload(data), "materials")
                scanner.assert_not_called()
        self.assertEqual(set((settings.PRIVATE_STORAGE_ROOT / "materials").iterdir()), final_files)
        self.assertFalse(list(settings.FILE_UPLOAD_TEMP_DIR.glob("*.part")))

    def test_parsed_active_content_name_is_blocked(self):
        with self.assertRaisesMessage(FileRejected, "PDF files with scripts"):
            store_upload(self.upload(writer_pdf(active_marker=True)), "materials")

    def test_encrypted_files_are_rejected_even_with_empty_password(self):
        for password in ("fictional-password", ""):
            with self.subTest(password=bool(password)):
                with self.assertRaisesMessage(FileRejected, "Encrypted PDF files are not allowed"):
                    store_upload(self.upload(writer_pdf(password=password)), "materials")

    def test_worker_failures_show_safe_errors_without_retaining_upload(self):
        self.login_as(self.sara)
        materials = settings.PRIVATE_STORAGE_ROOT / "materials"
        final_files = set(materials.iterdir())
        for failure, message in (
            (subprocess.TimeoutExpired("pdf worker", 5), "exceeds validation limits"),
            (OSError("internal worker details"), "PDF validation could not be completed"),
        ):
            with self.subTest(failure=type(failure).__name__), patch(
                "security.pdf_validation.subprocess.run", side_effect=failure,
            ):
                response = self.client.post(reverse("courses:material_upload", args=[self.css404.pk]), {
                    "title": "Failed PDF", "file": self.upload(demo_pdf("Fictional worksheet")),
                })
                self.assertEqual(response.status_code, 200)
                error = response.context["form"].errors["file"][0]
                self.assertIn(message, error)
                self.assertNotIn("internal worker details", error)
                self.assertFalse(Material.objects.filter(title="Failed PDF").exists())
                self.assertEqual(set(materials.iterdir()), final_files)
                self.assertFalse(list(settings.FILE_UPLOAD_TEMP_DIR.glob("*.part")))


class PdfWorkerTests(SimpleTestCase):
    def test_worker_applies_limits_before_parsing(self):
        import resource

        with patch("resource.setrlimit") as set_limit, patch(
            "security.pdf_validation._validate_document"
        ) as validate:
            def verify_limits(path):
                self.assertEqual(path, "staged.pdf")
                self.assertEqual(set_limit.call_args_list, [
                    call(resource.RLIMIT_AS, (WORKER_MEMORY_BYTES, WORKER_MEMORY_BYTES)),
                    call(resource.RLIMIT_CPU, (WORKER_CPU_SECONDS, WORKER_CPU_SECONDS + 1)),
                    call(resource.RLIMIT_CORE, (0, 0)),
                ])
                return PdfResult.VALID

            validate.side_effect = verify_limits
            self.assertEqual(_worker("staged.pdf"), PdfResult.VALID)

        with patch("resource.setrlimit", side_effect=OSError), patch(
            "security.pdf_validation._validate_document"
        ) as validate:
            self.assertEqual(_worker("staged.pdf"), PdfResult.UNAVAILABLE)
            validate.assert_not_called()

    def test_worker_rejects_unknown_exit_and_cannot_inherit_application_environment(self):
        with patch("security.pdf_validation.subprocess.run") as run, self.assertLogs(
            "security.pdf_validation", "ERROR"
        ):
            run.return_value = subprocess.CompletedProcess("worker", 1)
            self.assertEqual(inspect_pdf("staged.pdf"), PdfResult.UNAVAILABLE)
            self.assertEqual(run.call_args.kwargs["env"], {})
            self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)
            self.assertGreater(run.call_args.kwargs["timeout"], 0)
        with patch("security.pdf_validation.subprocess.run", side_effect=OSError), self.assertLogs(
            "security.pdf_validation", "ERROR"
        ):
            self.assertEqual(inspect_pdf("staged.pdf"), PdfResult.UNAVAILABLE)

    def test_missing_staged_file_is_a_service_failure(self):
        with TemporaryDirectory() as temp_dir:
            with self.assertLogs("security.pdf_validation", "ERROR"):
                self.assertEqual(inspect_pdf(Path(temp_dir) / "missing.pdf"), PdfResult.UNAVAILABLE)

    def test_time_limited_child_is_killed_and_reaped(self):
        run = subprocess.run
        popen = subprocess.Popen
        children = []

        def capture_child(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            return child

        def run_waiting_child(command, **kwargs):
            # Use a harmless child that remains alive until the real timeout kills it.
            return run([sys.executable, "-IB", "-c", "import threading; threading.Event().wait()"], **kwargs)

        with patch("security.pdf_validation.WORKER_TIMEOUT_SECONDS", 0.2), patch(
            "security.pdf_validation.subprocess.run", side_effect=run_waiting_child,
        ), patch("subprocess.Popen", side_effect=capture_child):
            self.assertEqual(inspect_pdf("unused.pdf"), PdfResult.INVALID)

        self.assertEqual(len(children), 1)
        self.assertEqual(children[0].returncode, -signal.SIGKILL)
        with self.assertRaises(ChildProcessError):
            os.waitpid(children[0].pid, os.WNOHANG)

    def test_structural_resource_budget_fails_closed(self):
        with TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "bounded.pdf"
            path.write_bytes(demo_pdf("Fictional worksheet"))
            self.assertEqual(_validate_document(path), PdfResult.VALID)
            with patch("security.pdf_validation.MAX_PDF_OBJECTS", 3):
                self.assertEqual(_validate_document(path), PdfResult.INVALID)
