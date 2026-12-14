"""Lecture 9 - Malware Prevention and Secure Resource Handling (TC-32 .. TC-36)."""
import json
import os
import subprocess
from unittest import mock

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test.client import BOUNDARY, encode_multipart
from django.db import OperationalError, connection, transaction
from django.urls import reverse

from assignments.models import Submission
from courses.models import Enrollment

from .base import TEST_STORAGE, SecureLearnTestCase, pdf_upload

# Built from two halves so this source file is not itself flagged by antivirus software.
EICAR = (r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + r"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()


class ResourceTests(SecureLearnTestCase):

    def test_tc32_malware_upload_blocked(self):
        """TC-32: a PDF carrying the EICAR test signature is blocked and logged as malware."""
        infected = SimpleUploadedFile("homework.pdf", b"%PDF-1.4\n" + EICAR + b"\n%%EOF\n")
        self.login_as(self.mona)
        response = self.client.post(reverse("assignments:submit", args=[self.assignment.id]), {"file": infected})
        self.assertEqual(response.status_code, 302)
        self.assertFalse(Submission.objects.filter(student=self.mona).exists())
        event = self.events("malware_detected").get()
        self.assertEqual(event.severity, "critical")
        self.assertEqual([n for n in os.listdir(TEST_STORAGE / "tmp") if n.endswith(".part")], [])

        with self.settings(CLAMSCAN_PATH=""):          # built-in signature check when ClamAV is absent
            response = self.client.post(reverse("assignments:submit", args=[self.assignment.id]),
                                        {"file": SimpleUploadedFile("hw.pdf", b"%PDF-1.4\n" + EICAR)})
        self.assertEqual(self.events("malware_detected").count(), 2)

    def test_tc33_request_size_limits(self):
        """TC-33: oversized requests are refused before the body is read; oversized files are not stored."""
        self.login_as(self.sara)
        response = self.client.post(reverse("courses:material_upload", args=[self.css404.id]), data={"a": "b"},
                                    CONTENT_LENGTH=str(50 * 1024 * 1024))
        self.assertEqual(response.status_code, 413)
        self.assertTrue(self.events("request_too_large").exists())

        big = SimpleUploadedFile("big.pdf", b"%PDF-1.4\n" + b"0" * (settings.MAX_UPLOAD_BYTES + 1))
        with self.settings(MAX_REQUEST_BYTES=20 * 1024 * 1024):   # let it past the middleware to test the file cap
            response = self.client.post(reverse("courses:material_upload", args=[self.css404.id]),
                                        {"title": "Big", "file": big})
        self.assertIn("10 MB", str(response.context["form"].errors["file"]))

        self.login_as(self.mona)                                  # JSON body over 1 MB to the API
        response = self.client.patch("/api/profile/", content_type="application/json",
                                     data=json.dumps({"first_name": "M" * (1024 * 1024 + 10)}))
        self.assertEqual(response.status_code, 413)

    def test_tc34_integrity_verification(self):
        """TC-34: a stored file changed on disk is detected by SHA-256 and not served."""
        path = TEST_STORAGE / "materials" / self.material.stored_name
        with open(path, "r+b") as stored_file:
            stored_file.seek(10)
            stored_file.write(b"X")                               # tamper with one byte
        self.login_as(self.mona)
        response = self.client.get(reverse("courses:material_download", args=[self.material.id]))
        self.assertEqual(response.status_code, 302)               # refused, back to the course page
        self.assertTrue(self.events("integrity_failed").exists())
        self.assertFalse(self.events("file_downloaded").exists())

    def test_tc35_secure_csv_parsing(self):
        """TC-35: the bulk-enroll CSV parser rejects oversized, malformed, formula and non-UTF-8 input."""
        self.login_as(self.admin)
        url = reverse("security:bulk_enroll")

        def post_csv(content, name="enroll.csv"):
            return self.client.post(url, {"file": SimpleUploadedFile(name, content)}, follow=True)

        bad_files = {
            "too many rows": b"username,course_code\n" + b"karim,CSS404\n" * 501,
            "wrong header": b"user,course\nkarim,CSS404\n",
            "formula cell": b"username,course_code\n=cmd|' /C calc'!A0,CSS404\n",
            "extra column": b"username,course_code\nkarim,CSS404,admin\n",
            "not utf-8": b"username,course_code\n\xff\xfe\xfa,CSS404\n",
            "bad format": b"username,course_code\nkarim;drop,CSS404\n",
            "eval attempt": b"username,course_code\n__import__('os').system('id'),CSS404\n",
        }
        for label, content in bad_files.items():
            post_csv(content)
            self.assertFalse(Enrollment.objects.filter(student=self.karim).exists(), label)
        post_csv(b"username,course_code\nkarim,CSS404\n", name="enroll.txt")      # wrong extension
        self.assertFalse(Enrollment.objects.filter(student=self.karim).exists())

        post_csv(b"username,course_code\nkarim,CSS404\nkarim,MTH201\nmona,CSS404\n")
        self.assertEqual(Enrollment.objects.filter(student=self.karim).count(), 2)
        self.assertTrue(self.events("bulk_enroll").exists())
    def test_tc40_csv_actual_size_limit(self):
        """TC-40: reject CSV content exceeding 100 KB even if reported size is smaller."""
        from security.csv_import import CSVRejected, parse_enrollment_csv

        class MisreportedSizeUpload(SimpleUploadedFile):
            def __init__(self, name, content):
                super().__init__(name, content)
                self.size = 10

        content = b"username,course_code\n" + (b"karim,CSS404\n" * 10000)
        uploaded_file = MisreportedSizeUpload("oversized.csv", content)

        with self.assertRaises(CSVRejected):
            parse_enrollment_csv(uploaded_file)
    def test_tc41_invalid_content_length_rejected(self):
        """TC-41: reject requests with a non-numeric Content-Length."""
        self.login_as(self.sara)
        response = self.client.post(
            reverse("courses:material_upload", args=[self.css404.id]),
            data={"title": "Invalid length"},
            CONTENT_LENGTH="not-a-number",
        )
        self.assertEqual(response.status_code, 413)
        self.assertTrue(self.events("request_too_large").exists())
    def test_tc42_multiple_files_rejected(self):
        """TC-42: reject a multipart request containing two uploaded files."""
        self.login_as(self.sara)

        boundary = BOUNDARY
        body = encode_multipart(boundary, {
            "title": "Multiple files",
            "file": [
                SimpleUploadedFile("first.pdf", b"%PDF-1.4 first"),
                SimpleUploadedFile("second.pdf", b"%PDF-1.4 second"),
            ],
        })
        response = self.client.post(
            reverse("courses:material_upload", args=[self.css404.id]),
            data=body,
            content_type=f"multipart/form-data; boundary={boundary}",
        )

        self.assertEqual(response.status_code, 400)
    def test_tc36_database_statement_timeout(self):
        """TC-36: PostgreSQL cancels any query that runs longer than 5 seconds (execution timeout)."""
        with self.assertRaises(OperationalError) as context:
            with transaction.atomic():
                with connection.cursor() as cursor:
                    cursor.execute("SELECT pg_sleep(6)")
        self.assertIn("statement timeout", str(context.exception))
    def test_tc37_scanner_error_rejects_upload(self):
        """TC-37: a ClamAV error must reject the upload and clean the temporary file."""
        from security import files

        self.login_as(self.mona)
        with self.settings(CLAMSCAN_PATH="/fake/clamscan", CLAMSCAN_DATABASE=""):
            with mock.patch.object(
                files.subprocess,
                "run",
                return_value=mock.Mock(returncode=2, stdout="", stderr="scanner error"),
            ):
                response = self.client.post(
                    reverse("assignments:submit", args=[self.assignment.id]),
                    {"file": pdf_upload("scanner-error.pdf")},
                )

        self.assertEqual(response.status_code, 302)
        self.assertFalse(Submission.objects.filter(student=self.mona).exists())
        self.assertTrue(self.events("upload_rejected").exists())
        self.assertEqual(
            [n for n in os.listdir(TEST_STORAGE / "tmp") if n.endswith(".part")],
            [],
        )
    def test_tc38_scanner_timeout_rejects_upload(self):
        """TC-38: a ClamAV timeout must reject the upload and clean the temporary file."""
        from security import files

        self.login_as(self.mona)
        with self.settings(CLAMSCAN_PATH="/fake/clamscan", CLAMSCAN_DATABASE=""):
            with mock.patch.object(
                files.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd="clamscan", timeout=60),
            ):
                response = self.client.post(
                    reverse("assignments:submit", args=[self.assignment.id]),
                    {"file": pdf_upload("scanner-timeout.pdf")},
                )

        self.assertEqual(response.status_code, 302)
        self.assertFalse(Submission.objects.filter(student=self.mona).exists())
        self.assertTrue(self.events("upload_rejected").exists())
        self.assertEqual(
            [n for n in os.listdir(TEST_STORAGE / "tmp") if n.endswith(".part")],
            [],
        )
    def test_tc39_temp_file_cleaned_when_copy_fails(self):
        """TC-39: a temporary upload file must be removed if reading the upload fails."""
        from security import files

        class BrokenUpload(SimpleUploadedFile):
            def chunks(self, chunk_size=None):
                yield b"%PDF-1.4 partial content"
                raise OSError("simulated upload read failure")

        broken_upload = BrokenUpload("broken.pdf", b"")
        with self.assertRaises(OSError):
            files.copy_to_private_temp(broken_upload, max_bytes=1024)

        self.assertEqual(
            [name for name in os.listdir(TEST_STORAGE / "tmp") if name.endswith(".part")],
            [],
        )
