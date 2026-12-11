"""Lecture 8 - Web Application Security and Injection Prevention (TC-26 .. TC-31)."""
import json
import os
from unittest import mock

from django.conf import settings
from django.db import connection
from django.test import Client, override_settings
from django.urls import reverse

from accounts.models import User
from courses.models import Course
from courses.views import search_courses
from security import files, malware

from .base import PASSWORD, SecureLearnTestCase, pdf_upload


class WebSecurityTests(SecureLearnTestCase):

    def test_tc26_sql_injection(self):
        """TC-26: SQL metacharacters are data, never SQL (ORM parameterized queries)."""
        for payload in ["' OR '1'='1", "'; DROP TABLE courses_course; --", "x' UNION SELECT password FROM accounts_user --"]:
            self.assertEqual(search_courses(payload).count(), 0, payload)
        self.assertEqual(search_courses("").count(), 2)                       # normal search still works
        self.assertEqual(Course.objects.count(), 2)                           # table not dropped

        self.login_as(self.mona)                                               # web search: allow list first
        response = self.client.get(reverse("courses:catalog"), {"q": "' OR '1'='1"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("q", response.context["form"].errors)

        anonymous = Client()                                                   # login form
        response = anonymous.post(reverse("accounts:login"), {"username": "admin1' --", "password": "x"})
        self.assertContains(response, "Invalid username or password")
        self.assertNotIn("_auth_user_id", anonymous.session)

        with connection.cursor() as cursor:                                    # all tables still exist
            cursor.execute("SELECT COUNT(*) FROM accounts_user")
            self.assertEqual(cursor.fetchone()[0], 5)

    def test_tc27_stored_xss(self):
        """TC-27: script in a course description is displayed as text, and CSP forbids inline scripts."""
        payload = "<script>alert(document.cookie)</script><img src=x onerror=alert(1)>"
        self.login_as(self.sara)
        self.client.post(reverse("courses:course_edit", args=[self.css404.id]),
                         {"code": "CSS404", "title": "Secure Programming", "description": payload,
                          "max_students": 50, "is_published": "on"})
        self.css404.refresh_from_db()
        self.assertEqual(self.css404.description, payload)                     # stored as typed...
        self.login_as(self.mona)
        response = self.client.get(reverse("courses:course_detail", args=[self.css404.id]))
        body = response.content.decode()
        self.assertNotIn("<script>alert(document.cookie)</script>", body)      # ...but never as HTML
        self.assertNotIn("<img src=x onerror", body)
        self.assertIn("&lt;script&gt;alert(document.cookie)&lt;/script&gt;", body)
        self.assertIn("script-src 'self'", response["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", response["Content-Security-Policy"])

    def test_tc28_csrf_protection(self):
        """TC-28: state-changing requests without the CSRF token are refused (forms and API)."""
        attacker = Client(enforce_csrf_checks=True)
        self.login_as(self.karim, client=attacker)
        response = attacker.post(reverse("courses:enroll", args=[self.css404.id]))
        self.assertEqual(response.status_code, 403)
        self.assertFalse(self.css404.enrollments.filter(student=self.karim).exists())
        self.assertTrue(self.events("csrf_failed").exists())

        response = attacker.patch("/api/profile/", data=json.dumps({"first_name": "Hacked"}),
                                  content_type="application/json")
        self.assertEqual(response.status_code, 403)
        self.karim.refresh_from_db()
        self.assertNotEqual(self.karim.first_name, "Hacked")

        self.assertEqual(attacker.get(reverse("courses:unenroll", args=[self.css404.id])).status_code, 405)

    def test_tc29_security_headers_and_https(self):
        """TC-29: CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy; HTTP redirects to HTTPS."""
        response = self.client.get(reverse("public:home"), secure=True)
        self.assertIn("default-src 'self'", response["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", response["Content-Security-Policy"])
        self.assertIn("object-src 'none'", response["Content-Security-Policy"])
        self.assertEqual(response["Strict-Transport-Security"], "max-age=31536000; includeSubDomains")
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertEqual(response["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response["Referrer-Policy"], "same-origin")
        # VULN-04 regression: static files must not allow every origin
        static_response = self.client.get("/static/css/style.css")
        self.assertNotIn("Access-Control-Allow-Origin", static_response.headers)
        # VULN-05 regression: private pages must not be cached by the browser
        self.login_as(self.mona)
        private = self.client.get(reverse("assignments:my_grades"))
        self.assertIn("no-store", private["Cache-Control"])
        self.assertIn("private", private["Cache-Control"])
        with override_settings(SECURE_SSL_REDIRECT=True):
            response = Client().get(reverse("public:home"))       # new client = middleware re-reads settings
            self.assertEqual(response.status_code, 301)
            self.assertTrue(response["Location"].startswith("https://"))

    def test_tc30_api_mass_assignment_and_rate_limit(self):
        """TC-30: read-only fields cannot be changed through the API; too many calls -> HTTP 429."""
        self.login_as(self.mona)
        response = self.client.patch("/api/profile/", content_type="application/json",
                                     data=json.dumps({"first_name": "Mona", "role": "admin",
                                                      "is_superuser": True, "is_staff": True, "username": "root"}))
        self.assertEqual(response.status_code, 200)
        self.mona.refresh_from_db()
        self.assertEqual(self.mona.role, User.ROLE_STUDENT)
        self.assertFalse(self.mona.is_superuser)
        self.assertEqual(self.mona.username, "mona")
        self.assertNotIn("password", response.json())

        self.assertEqual(Client().get("/api/courses/").status_code, 403)      # not logged in

        statuses = [self.client.get("/api/courses/").status_code for _ in range(61)]
        self.assertIn(429, statuses)
        self.assertEqual(statuses[0], 200)
        self.assertTrue(self.events("rate_limited").exists())

    def test_tc31_os_command_injection(self):
        """TC-31: the scanner command is an argument list without a shell and never contains the user's filename."""
        marker = "/tmp/securelearn_pwned"
        if os.path.exists(marker):
            os.remove(marker)
        with self.assertRaises(files.FileRejected):                              # ; | $ ` are not allowed
            files.store_upload(pdf_upload("a.pdf; touch /tmp/securelearn_pwned"), "materials")

        captured = {}
        real_run = malware.subprocess.run

        def spy(command, **kwargs):
            if command[0] == settings.CLAMSCAN_PATH:
                captured["command"], captured["kwargs"] = command, kwargs
            return real_run(command, **kwargs)

        with mock.patch.object(malware.subprocess, "run", side_effect=spy):
            stored = files.store_upload(pdf_upload("report (final).pdf"), "materials")
        if settings.CLAMSCAN_PATH:
            self.assertTrue(captured)
            self.assertIsInstance(captured["command"], list)
            self.assertFalse(captured["kwargs"].get("shell", False))
            self.assertIn("timeout", captured["kwargs"])
            self.assertTrue(all("report" not in part for part in captured["command"]))
        self.assertTrue(stored["stored_name"].endswith(".pdf"))
        self.assertFalse(os.path.exists(marker))
