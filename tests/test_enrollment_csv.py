"""M3-11 regression tests for bounded enrollment CSV parsing."""
import csv
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from courses.models import Enrollment
from security.csv_import import CSVRejected, MAX_CSV_BYTES, MAX_ROWS, parse_enrollment_csv

from .base import SecureLearnTestCase


HEADER = b"username,course_code\n"
ROW = b"karim,CSS404"


def upload(content, name="enroll.csv"):
    return SimpleUploadedFile(name, content, content_type="text/csv")


class EnrollmentCSVTests(SecureLearnTestCase):
    def test_actual_byte_limit_including_underreported_size(self):
        exact = HEADER + ROW
        exact += b" " * (MAX_CSV_BYTES - len(exact))
        self.assertEqual(parse_enrollment_csv(upload(exact)), [(self.karim.pk, self.css404.pk)])
        oversized = upload(exact + b" ")
        with self.assertRaisesMessage(CSVRejected, "100 KiB"):
            parse_enrollment_csv(oversized)
        for size in (MAX_CSV_BYTES, None):
            with self.subTest(declared_size=size):
                oversized.seek(0)
                oversized.size = size
                with self.assertRaisesMessage(CSVRejected, "100 KiB"):
                    parse_enrollment_csv(oversized)

    def test_record_limit_and_batched_lookups(self):
        records = (ROW + b"\n") * MAX_ROWS
        with self.assertNumQueries(2):
            pairs = parse_enrollment_csv(upload(HEADER + records))
        self.assertEqual(pairs, [(self.karim.pk, self.css404.pk)] * MAX_ROWS)
        with self.assertNumQueries(0), self.assertRaisesMessage(CSVRejected, "Too many rows"):
            parse_enrollment_csv(upload(HEADER + records + ROW + b"\n"))

    def test_reading_stops_at_first_record_over_limit(self):
        def records():
            yield ["username", "course_code"]
            for _ in range(MAX_ROWS + 1):
                yield ["karim", "CSS404"]
            self.fail("CSV parser read past the first excess record")

        with patch("security.csv_import.csv.reader", return_value=records()):
            with self.assertRaisesMessage(CSVRejected, "Too many rows"):
                parse_enrollment_csv(upload(HEADER))

    def test_strict_syntax_encoding_and_structural_errors(self):
        for content, message in (
            (HEADER + b'karim,"CSS404', "malformed CSV"),
            (HEADER + b'karim,"CSS404"x\n', "malformed CSV"),
            (HEADER + b"karim,\xff\n", "not valid UTF-8"),
            (HEADER + b"karim\n", "expected 2 values"),
            (HEADER + b"karim,CSS404,extra\n", "expected 2 values"),
            (HEADER + b"karim,\n", "invalid username or course code"),
            (HEADER + b",CSS404\n", "invalid username or course code"),
            (HEADER + b"=formula,CSS404\n", "formula"),
            (HEADER, "No enrollment rows supplied"),
            (b"student,course\n" + ROW, "The first line"),
        ):
            with self.subTest(message=message), self.assertNumQueries(0):
                with self.assertRaisesMessage(CSVRejected, message):
                    parse_enrollment_csv(upload(content))
        with patch("security.csv_import.csv.reader", side_effect=csv.Error("private csv text")):
            with self.assertRaisesMessage(CSVRejected, "malformed CSV") as error:
                parse_enrollment_csv(upload(HEADER))
        self.assertNotIn("private csv text", str(error.exception))

    def test_valid_bom_crlf_and_quoted_columns(self):
        content = b'\xef\xbb\xbfusername,course_code\r\n"karim","CSS404"\r\n'
        self.assertEqual(parse_enrollment_csv(upload(content)), [(self.karim.pk, self.css404.pk)])

    def test_unresolved_identifiers_are_batched_and_not_echoed(self):
        content = HEADER + b"unknown.student,CSS404\nkarim,XXX404\n"
        with self.assertNumQueries(2), self.assertRaises(CSVRejected) as error:
            parse_enrollment_csv(upload(content))
        self.assertEqual(len(error.exception.errors), 2)
        self.assertNotIn("unknown.student", str(error.exception))
        self.assertNotIn("XXX404", str(error.exception))

    def test_invalid_csv_records_rejection_without_success_or_partial_writes(self):
        self.login_as(self.admin)
        url = reverse("security:bulk_enroll")
        response = self.client.post(url, {
            "file": upload(HEADER + ROW + b'\nkarim,"MTH201'),
        }, follow=True)
        self.assertContains(response, "malformed CSV")
        self.assertFalse(Enrollment.objects.filter(student=self.karim).exists())
        self.assertFalse(self.events("bulk_enroll").exists())
        self.assertTrue(self.events("invalid_input").exists())

    def test_upload_authorization_csrf_and_extension(self):
        url = reverse("security:bulk_enroll")
        self.login_as(self.karim)
        self.assertEqual(self.client.post(url, {"file": upload(HEADER + ROW)}).status_code, 403)
        self.login_as(self.admin)
        self.client.handler.enforce_csrf_checks = True
        try:
            self.assertEqual(self.client.post(url, {"file": upload(HEADER + ROW)}).status_code, 403)
        finally:
            self.client.handler.enforce_csrf_checks = False
        response = self.client.post(url, {"file": upload(HEADER + ROW, "enroll.txt")}, follow=True)
        self.assertContains(response, "The file must be a .csv file.")
        self.assertFalse(Enrollment.objects.filter(student=self.karim).exists())
