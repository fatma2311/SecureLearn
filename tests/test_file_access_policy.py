"""M3-15 authorization and storage-boundary regressions."""

import re
from unittest.mock import patch

from django.contrib.auth import REDIRECT_FIELD_NAME
from django.test import Client
from django.urls import reverse

from accounts.models import User
from assignments.models import Submission
from courses.models import Enrollment
from security.files import store_upload

from .base import SecureLearnTestCase, pdf_upload


class FileAccessPolicyTests(SecureLearnTestCase):
    def setUp(self):
        super().setUp()
        self.submission = Submission.objects.create(
            assignment=self.assignment, student=self.mona,
            **store_upload(pdf_upload("monas-submission.pdf"), "submissions"),
        )
        self.material_url = reverse("courses:material_download", args=[self.material.pk])
        self.submission_url = reverse("assignments:submission_download", args=[self.submission.pk])

    def assert_download(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.content.startswith(b"%PDF-"))
        self.assertTrue(response["Content-Disposition"].startswith("attachment"))
        self.assertIn("no-store", response["Cache-Control"])

    def test_student_material_requires_current_enrollment_and_publication(self):
        self.login_as(self.mona)
        self.assert_download(self.material_url)

        Enrollment.objects.filter(course=self.css404, student=self.mona).delete()
        with patch("courses.views.read_verified") as read:
            self.assertEqual(self.client.get(self.material_url).status_code, 404)
            read.assert_not_called()

        Enrollment.objects.create(course=self.css404, student=self.mona)
        self.css404.is_published = False
        self.css404.save(update_fields=["is_published"])
        with patch("courses.views.read_verified") as read:
            self.assertEqual(self.client.get(self.material_url).status_code, 404)
            read.assert_not_called()
        self.assertEqual(self.events("access_denied").filter(user=self.mona, path=self.material_url).count(), 2)

    def test_students_keep_only_their_own_historical_downloads(self):
        Enrollment.objects.create(course=self.css404, student=self.karim)
        self.login_as(self.karim)
        with patch("assignments.views.read_verified") as read:
            self.assertEqual(self.client.get(self.submission_url).status_code, 404)
            read.assert_not_called()
        self.assertTrue(self.events("access_denied").filter(user=self.karim, path=self.submission_url).exists())
        grades = self.client.get(reverse("assignments:my_grades"))
        self.assertNotContains(grades, self.submission_url)

        self.login_as(self.mona)
        Enrollment.objects.filter(course=self.css404, student=self.mona).delete()
        self.assert_download(self.submission_url)

        self.css404.is_published = False
        self.css404.save(update_fields=["is_published"])
        grades = self.client.get(reverse("assignments:my_grades"))
        self.assertContains(grades, f'href="{self.submission_url}"')
        self.assert_download(self.submission_url)

    def test_staff_access_is_independent_of_publication_and_enrollment(self):
        for published in (True, False):
            self.css404.is_published = published
            self.css404.save(update_fields=["is_published"])
            for user in (self.sara, self.admin, self.omar):
                with self.subTest(published=published, role=user.role, manages=user != self.omar):
                    self.login_as(user)
                    if user == self.omar:
                        with patch("courses.views.read_verified") as read_material, patch(
                            "assignments.views.read_verified"
                        ) as read_submission:
                            self.assertEqual(self.client.get(self.material_url).status_code, 404)
                            self.assertEqual(self.client.get(self.submission_url).status_code, 404)
                            read_material.assert_not_called()
                            read_submission.assert_not_called()
                    else:
                        self.assert_download(self.material_url)
                        self.assert_download(self.submission_url)

    def test_changed_role_does_not_bypass_instructor_course_scope(self):
        self.login_as(self.mona)
        User.objects.filter(pk=self.mona.pk).update(role=User.ROLE_INSTRUCTOR)
        with patch("assignments.views.read_verified") as read:
            self.assertEqual(self.client.get(self.submission_url).status_code, 404)
            read.assert_not_called()
        self.assertTrue(self.events("access_denied").filter(user=self.mona, path=self.submission_url).exists())

    def test_missing_and_denied_responses_are_identical_without_storage_access(self):
        self.login_as(self.karim)
        cases = (
            (self.material_url, reverse("courses:material_download", args=[0]), "courses.views"),
            (self.submission_url, reverse("assignments:submission_download", args=[0]), "assignments.views"),
        )
        for existing_url, missing_url, view_module in cases:
            with self.subTest(view_module=view_module), patch(f"{view_module}.read_verified") as read:
                # Django computes Expires from the current time for each response.
                with patch("django.utils.cache.time") as cache_clock:
                    cache_clock.time.return_value = 1_700_000_000
                    denied = self.client.get(existing_url)
                    missing = self.client.get(missing_url)
                self.assertEqual(denied.status_code, 404)
                self.assertEqual(missing.status_code, 404)
                self.assertTemplateUsed(denied, "errors/error.html")
                self.assertTemplateUsed(missing, "errors/error.html")
                # The shared base template masks its logout CSRF token on every render.
                csrf_value = rb'(?<=name="csrfmiddlewaretoken" value=")[^"]+'
                self.assertEqual(re.sub(csrf_value, b"", denied.content), re.sub(csrf_value, b"", missing.content))
                self.assertEqual(denied.headers, missing.headers)
                read.assert_not_called()
                self.assertTrue(self.events("access_denied").filter(user=self.karim, path=existing_url).exists())
        self.assertFalse(self.events("file_downloaded").exists())

    def test_anonymous_and_deactivated_sessions_follow_normal_login_redirect(self):
        authenticated = self.login_as(self.mona, client=Client())
        User.objects.filter(pk=self.mona.pk).update(is_active=False)
        for client in (Client(), authenticated):
            for url, module in ((self.material_url, "courses.views"), (self.submission_url, "assignments.views")):
                with self.subTest(url=url), patch(f"{module}.read_verified") as read:
                    response = client.get(url)
                    self.assertRedirects(
                        response, f"{reverse('accounts:login')}?{REDIRECT_FIELD_NAME}={url}",
                        fetch_redirect_response=False,
                    )
                    read.assert_not_called()

    def test_endpoints_refuse_inactive_user_even_if_backend_authenticates_them(self):
        with self.settings(AUTHENTICATION_BACKENDS=["django.contrib.auth.backends.AllowAllUsersModelBackend"]):
            self.login_as(self.admin)
            User.objects.filter(pk=self.admin.pk).update(is_active=False)
            for url, module in ((self.material_url, "courses.views"), (self.submission_url, "assignments.views")):
                with self.subTest(url=url), patch(f"{module}.read_verified") as read:
                    self.assertEqual(self.client.get(url).status_code, 404)
                    read.assert_not_called()
                    self.assertTrue(self.events("access_denied").filter(user=self.admin, path=url).exists())
