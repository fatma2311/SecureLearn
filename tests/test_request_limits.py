"""M3-12 request-boundary and private-spool regressions."""

from contextlib import contextmanager
from unittest.mock import Mock, patch

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.http import HttpResponse
from django.test import Client, RequestFactory
from django.urls import reverse

from accounts.management.commands.seed_demo import demo_pdf
from courses.models import Material
from security.middleware import RequestSizeLimitMiddleware
from security.upload_handlers import PrivateTemporaryUploadHandler

from .base import SecureLearnTestCase, pdf_upload


class RequestLimitTests(SecureLearnTestCase):
    def setUp(self):
        super().setUp()
        self.material_url = reverse("courses:material_upload", args=[self.css404.pk])
        self.submission_url = reverse("assignments:submit", args=[self.assignment.pk])
        self.profile_url = reverse("api_profile")
        self.bulk_url = reverse("security:bulk_enroll")

    def test_declared_limits_apply_before_downstream_processing_or_reads(self):
        for url, media, limit in (
            (self.material_url, "multipart/form-data; boundary=fixture", settings.MAX_REQUEST_BYTES),
            (self.submission_url, "Multipart/Form-Data; boundary=fixture", settings.MAX_REQUEST_BYTES),
            (self.bulk_url, "multipart/form-data; boundary=fixture", settings.DATA_UPLOAD_MAX_MEMORY_SIZE),
            (self.profile_url, "multipart/form-data; boundary=fixture", settings.DATA_UPLOAD_MAX_MEMORY_SIZE),
            (self.material_url, "multipart/form-data-extra", settings.DATA_UPLOAD_MAX_MEMORY_SIZE),
            (self.profile_url, "application/json", settings.DATA_UPLOAD_MAX_MEMORY_SIZE),
        ):
            for delta, status in ((0, 200), (1, 413)):
                with self.subTest(url=url, media=media, delta=delta):
                    request = RequestFactory().post(url, b"x", content_type=media, CONTENT_LENGTH=str(limit + delta))
                    downstream = Mock(return_value=HttpResponse())
                    with patch.object(request, "read", side_effect=AssertionError("body read by size middleware")):
                        response = RequestSizeLimitMiddleware(downstream)(request)
                    self.assertEqual(response.status_code, status)
                    self.assertEqual(downstream.call_count, int(delta == 0))

    def test_unusable_framing_rejected_without_body_parsing(self):
        cases = (
            ({"CONTENT_LENGTH": "１２"}, 400),
            ({"CONTENT_LENGTH": "+12"}, 400),
            ({"CONTENT_LENGTH": "1, 1"}, 400),
            ({"CONTENT_LENGTH": "-1"}, 400),
            ({"CONTENT_LENGTH": "9" * 5000}, 413),
            ({"CONTENT_LENGTH": "", "HTTP_TRANSFER_ENCODING": "chunked"}, 411),
            ({"CONTENT_LENGTH": "1", "HTTP_TRANSFER_ENCODING": "chunked"}, 400),
            ({"CONTENT_LENGTH": ""}, 411),
        )
        for overrides, status in cases:
            with self.subTest(status=status, header_count=len(overrides)):
                request = RequestFactory().post(self.profile_url, b"x", content_type="application/json", **overrides)
                downstream = Mock()
                with patch.object(request, "read", side_effect=AssertionError("invalid framing read")):
                    response = RequestSizeLimitMiddleware(downstream)(request)
                self.assertEqual(response.status_code, status)
                downstream.assert_not_called()
        response = self.client.get(reverse("public:home"))
        self.assertEqual(response.status_code, 200)

    def test_exact_json_boundary_succeeds_and_one_extra_byte_does_not_update(self):
        self.login_as(self.mona)
        valid = b'{"first_name":"Fictional"}'
        body = valid.ljust(settings.DATA_UPLOAD_MAX_MEMORY_SIZE, b" ")
        response = self.client.patch(self.profile_url, body, content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.mona.refresh_from_db()
        self.assertEqual(self.mona.first_name, "Fictional")

        larger = b'{"first_name":"Replacement"}'.ljust(len(body) + 1, b" ")
        response = self.client.patch(self.profile_url, larger, content_type="application/json")
        self.assertEqual(response.status_code, 413)
        self.mona.refresh_from_db()
        self.assertEqual(self.mona.first_name, "Fictional")

    def test_material_upload_accepts_a_valid_exact_limit_file(self):
        self.login_as(self.sara)
        pdf = demo_pdf("Fictional coursework")
        padding = b" " * (settings.MAX_UPLOAD_BYTES - len(pdf) - 2)
        pdf = pdf.replace(b"\nstartxref\n", b"\n%" + padding + b"\nstartxref\n", 1)
        self.assertEqual(len(pdf), settings.MAX_UPLOAD_BYTES)
        with self.watch_upload_spools() as spools:
            response = self.client.post(self.material_url, {"title": "Exact size", "file": pdf_upload_bytes(pdf)})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(Material.objects.get(title="Exact size").size_bytes, len(pdf))
        self.assert_closed_spools(spools)

    def test_over_limit_file_and_malformed_multipart_clean_up_spools(self):
        self.login_as(self.sara)
        final = set((settings.PRIVATE_STORAGE_ROOT / "materials").iterdir())
        for fields, overrides in (
            ({"file": pdf_upload_bytes(b"x" * 200_000)}, {"MAX_UPLOAD_BYTES": 100_000}),
            ({"file": [pdf_upload(), pdf_upload("second.pdf")]}, {}),
            ({"file": pdf_upload(), "too_many_fields": ["x"] * 202}, {}),
            ({"file": pdf_upload(), "too_much_text": "x" * settings.DATA_UPLOAD_MAX_MEMORY_SIZE}, {}),
        ):
            with self.subTest(fields=tuple(fields)), self.settings(FILE_UPLOAD_MAX_MEMORY_SIZE=1, **overrides):
                with self.watch_upload_spools() as spools:
                    response = self.client.post(self.material_url, {"title": "Rejected", **fields})
                self.assertEqual(response.status_code, 413)
                self.assert_closed_spools(spools)
        self.assertFalse(Material.objects.filter(title="Rejected").exists())
        self.assertEqual(set((settings.PRIVATE_STORAGE_ROOT / "materials").iterdir()), final)
        self.assertEqual(self.events("request_too_large").count(), 4)
        self.assertFalse(self.events("file_uploaded").exists())

    def test_in_limit_upload_still_requires_csrf_and_closes_spool(self):
        client = self.login_as(self.sara, client=Client(enforce_csrf_checks=True))
        with self.settings(FILE_UPLOAD_MAX_MEMORY_SIZE=1):
            with self.watch_upload_spools() as spools:
                response = client.post(self.material_url, {"title": "No CSRF", "file": pdf_upload()})
            self.assertEqual(response.status_code, 403)
            self.assertEqual(spools, [])

            # A cookie without the form token makes Django parse the multipart body.
            client.cookies[settings.CSRF_COOKIE_NAME] = "a" * 32
            with self.watch_upload_spools() as spools:
                response = client.post(self.material_url, {"title": "No CSRF", "file": pdf_upload()})
            self.assertEqual(response.status_code, 403)
            self.assert_closed_spools(spools)
        self.assertFalse(Material.objects.filter(title="No CSRF").exists())

    @contextmanager
    def watch_upload_spools(self):
        spools = []
        new_file = PrivateTemporaryUploadHandler.new_file

        def track(handler, *args, **kwargs):
            new_file(handler, *args, **kwargs)
            spools.append(handler.file.file)

        with patch.object(PrivateTemporaryUploadHandler, "new_file", track):
            yield spools

    def assert_closed_spools(self, spools):
        self.assertTrue(spools)
        self.assertTrue(all(stream.closed for stream in spools))
        self.assertFalse(list(settings.FILE_UPLOAD_TEMP_DIR.glob("*.part")))


def pdf_upload_bytes(data):
    return SimpleUploadedFile("fixture.pdf", data, content_type="application/pdf")
