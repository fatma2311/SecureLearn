"""Lecture 3 - Input Validation and Defensive Programming (TC-01 .. TC-04)."""
from unittest import mock

from django.urls import reverse

from accounts.models import User
from courses.models import Course

from .base import SecureLearnTestCase


class InputValidationTests(SecureLearnTestCase):

    def registration_data(self, **changes):
        data = {"username": "new.student", "first_name": "Nour", "last_name": "Ali",
                "email": "nour@example.test", "account_type": "student",
                "national_id": "30101010100012", "phone": "+201234567890",
                "password1": "Blue-Garden-2026", "password2": "Blue-Garden-2026"}
        data.update(changes)
        return data

    def test_tc01_username_allow_list(self):
        """TC-01: usernames with shell metacharacters or HTML are rejected; a valid one is accepted."""
        for bad_name in ["ali;rm -rf", "<b>x</b>", "a", "x" * 31, "admin' --"]:
            response = self.client.post(reverse("accounts:register"), self.registration_data(username=bad_name))
            self.assertEqual(response.status_code, 200)
            self.assertIn("username", response.context["form"].errors, bad_name)
            self.assertFalse(User.objects.filter(username=bad_name).exists())

        response = self.client.post(reverse("accounts:register"), self.registration_data())
        self.assertRedirects(response, reverse("accounts:login"))
        self.assertTrue(User.objects.filter(username="new.student", role="student").exists())

    def test_tc01b_role_cannot_be_chosen(self):
        """TC-01 (extra): account_type is an allow list; 'admin' is not accepted."""
        response = self.client.post(reverse("accounts:register"), self.registration_data(account_type="admin"))
        self.assertIn("account_type", response.context["form"].errors)
        self.assertFalse(User.objects.filter(username="new.student").exists())

    def test_tc02_grade_type_and_range(self):
        """TC-02: grade must be an integer within 0..max_points."""
        from assignments.models import Submission
        from security.files import store_upload
        from .base import pdf_upload
        submission = Submission.objects.create(assignment=self.assignment, student=self.mona,
                                               **store_upload(pdf_upload("work.pdf"), "submissions"))
        self.login_as(self.sara)
        url = reverse("assignments:grade", args=[submission.id])
        revision = self.client.get(url).context["revision"]
        for bad_grade in ["-5", "101", "abc", "1e3", ""]:
            response = self.client.post(url, {"grade": bad_grade, "feedback": "x", "revision": revision})
            self.assertEqual(response.status_code, 200, bad_grade)
            self.assertIn("grade", response.context["form"].errors, bad_grade)
        submission.refresh_from_db()
        self.assertIsNone(submission.grade)

        response = self.client.post(url, {"grade": "87", "feedback": "Good work", "revision": revision})
        self.assertEqual(response.status_code, 302)
        submission.refresh_from_db()
        self.assertEqual(submission.grade, 87)

    def test_tc03_server_validates_without_browser(self):
        """TC-03: a request that skips the HTML form (like curl) is validated the same way on the server."""
        self.login_as(self.sara)
        bad_requests = [
            {"code": "css404;drop", "title": "Valid title", "max_students": 10},
            {"code": "ABC123", "title": "<script>alert(1)</script>", "max_students": 10},
            {"code": "ABC123", "title": "Valid title", "max_students": 0},
            {"code": "ABC123", "title": "Valid title", "max_students": 301},
            {"code": "ABC123", "title": "Valid title", "max_students": "ten"},
        ]
        for data in bad_requests:
            response = self.client.post(reverse("courses:course_create"), data)
            self.assertEqual(response.status_code, 200, data)
            self.assertTrue(response.context["form"].errors, data)
        self.assertFalse(Course.objects.filter(code="ABC123").exists())
        self.assertTrue(self.events("invalid_input").exists())

    def test_tc04_secure_error_handling(self):
        """TC-04: errors show a generic page; no stack trace, SQL or file paths reach the user."""
        self.login_as(self.mona)
        response = self.client.get(reverse("courses:course_detail", args=[999999]))
        self.assertEqual(response.status_code, 404)
        self.assertContains(response, "The page was not found.", status_code=404)

        self.client.raise_request_exception = False
        with mock.patch("courses.views.search_courses", side_effect=RuntimeError("db password=secret at /srv/app")):
            response = self.client.get(reverse("courses:catalog"))
        self.assertEqual(response.status_code, 500)
        body = response.content.decode()
        self.assertIn("Something went wrong on our side.", body)
        for leak in ["Traceback", "RuntimeError", "secret", "/srv/app", "File \""]:
            self.assertNotIn(leak, body)
