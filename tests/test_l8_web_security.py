"""Lecture 8 - Web Application Security and Injection Prevention (TC-26 .. TC-31)."""
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from django.conf import settings
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client, override_settings
from django.urls import reverse

from accounts import mfa
from accounts.models import User
from assignments.models import Assignment, Submission
from courses.models import Course, Enrollment, Material
from courses.views import search_courses
from security import files, malware
from security.models import SecurityEvent

from .base import FIXTURE_NATIONAL_ID, PASSWORD, TEST_STORAGE, SecureLearnTestCase, pdf_upload


REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_SCANNER_DATABASE = str(REPO_ROOT / "security/clamav/eicar_test.ndb")


def clean_scan():
    summary = b"Known viruses: 1\nScanned files: 1\nInfected files: 0\n"
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=summary, stderr=b"")


@contextmanager
def mock_clamav(**behavior):
    """Stub only the scanner client. The separate PDF worker still runs."""
    run = mock.Mock(**behavior)
    client = SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired, DEVNULL=subprocess.DEVNULL)
    with mock.patch.object(malware, "subprocess", client):
        yield run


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
        self.assertFalse(self.mona.is_staff)                                  # M2-L8-13: was not checked
        self.assertEqual(self.mona.username, "mona")
        self.assertNotIn("password", response.json())

        self.assertEqual(Client().get("/api/courses/").status_code, 403)      # not logged in

        statuses = [self.client.get("/api/courses/").status_code for _ in range(61)]
        self.assertIn(429, statuses)
        self.assertEqual(statuses[0], 200)
        self.assertTrue(self.events("rate_limited").exists())

    def test_tc31_os_command_injection(self):
        """TC-31: the scanner command is an argument list without a shell and never contains the user's filename.
        M2-L8-26/27: the scanner path is forced on (no silent `if captured:` skip) and the marker file
        lives in a private temporary directory for this test run."""
        with tempfile.TemporaryDirectory(prefix="securelearn_tc31_") as tmp:
            marker = os.path.join(tmp, "pwned")
            with self.assertRaises(files.FileRejected):                          # ; | $ ` are not allowed
                files.store_upload(pdf_upload(f"a.pdf; touch {marker}"), "materials")

            with self.settings(MALWARE_SCAN_MODE="demo", CLAMSCAN_PATH=sys.executable,
                               CLAMSCAN_DATABASE=DEMO_SCANNER_DATABASE), \
                    mock_clamav(return_value=clean_scan()) as run:
                stored = files.store_upload(pdf_upload("report (final).pdf"), "materials")
            run.assert_called_once()
            command, kwargs = run.call_args.args[0], run.call_args.kwargs
            self.assertIsInstance(command, list)
            self.assertIs(kwargs.get("shell"), False)
            self.assertIn("timeout", kwargs)
            self.assertTrue(all("report" not in part for part in command))
            self.assertTrue(stored["stored_name"].endswith(".pdf"))
            self.assertFalse(os.path.exists(marker))


# ======================================================================================
# Member 2 additions (M2-W01 .. M2-W33). Each test name starts with the M2 test ID it covers.
# ======================================================================================
HTML_PAYLOAD = '<script>alert("m2")</script><img src=x onerror=alert(1)>'
HTML_ESCAPED = "&lt;script&gt;alert(&quot;m2&quot;)&lt;/script&gt;"
SECURITY_HEADERS = ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy")
SENSITIVE_API_FIELDS = ("password", "mfa_secret", "mfa_secret_encrypted", "national_id", "national_id_encrypted",
                        "phone", "phone_encrypted", "stored_name", "is_superuser", "is_staff",
                        "national_id_blind_index", "security_version")


class Member2WebSecurityTests(SecureLearnTestCase):

    def setUp(self):
        super().setUp()
        self.submission = Submission.objects.create(
            assignment=self.assignment, student=self.mona, stored_name="0" * 32 + ".pdf",
            original_name="answer.pdf", content_type="application/pdf", size_bytes=10, sha256="0" * 64)

    # ---- helpers -------------------------------------------------------------------------
    def csrf_client(self, user):
        """A client that enforces CSRF like a real browser, logged in as user."""
        client = Client(enforce_csrf_checks=True)
        return self.login_as(user, client=client)

    def csrf_token(self, client, page):
        """Load a page with a form so the client gets the CSRF cookie, return the token."""
        client.get(page, secure=True)
        return client.cookies["csrftoken"].value

    def post_with_token(self, client, url, data, token):
        """A same-origin HTTPS POST with a valid token (Django also checks the Referer on HTTPS)."""
        return client.post(url, {**data, "csrfmiddlewaretoken": token}, secure=True,
                           HTTP_REFERER="https://testserver/")

    def assert_headers(self, response, label):
        for header in SECURITY_HEADERS:
            self.assertIn(header, response.headers, f"{label}: missing {header}")

    def assert_api_has_no_sensitive_fields(self, data, label):
        text = json.dumps(data)
        for field in SENSITIVE_API_FIELDS:
            self.assertNotIn(f'"{field}"', text, f"{label}: exposes {field}")
        self.assertNotIn(str(TEST_STORAGE), text, f"{label}: exposes an internal path")
        self.assertNotIn("pbkdf2_sha256$", text, f"{label}: exposes a password hash")

    # ---- M2-W01/W02 SQL injection ----------------------------------------------------------
    def test_m2_w01_w02_sql_injection_api_and_admin_search(self):
        """M2-W01/W02 (M2-L8-01): SQL metacharacters are data in the API, the catalog and admin search."""
        users_before, courses_before = User.objects.count(), Course.objects.count()
        self.login_as(self.mona)
        for payload in ["' OR '1'='1", "'; DROP TABLE courses_course; --", "1); DELETE FROM courses_course"]:
            response = self.client.get("/api/courses/", {"q": payload})
            self.assertEqual(response.status_code, 400, payload)            # rejected by the allow list
            self.assertIn("q", response.json())
        # passes the allow list (letters, spaces, ' and -) -> reaches the ORM, but only as data
        response = self.client.get("/api/courses/", {"q": "x' UNION SELECT password FROM accounts_user --"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 0)
        self.assertNotIn("pbkdf2", response.content.decode())
        response = self.client.get("/api/courses/", {"q": "Secure"})       # normal search still works
        self.assertEqual([c["code"] for c in response.json()["results"]], ["CSS404"])
        response = self.client.get("/api/courses/", {"q": "O'Brien"})      # apostrophe allowed -> still data
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 0)

        self.login_as(self.admin)
        response = self.client.get(reverse("security:users"), {"q": "' OR '1'='1"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("q", response.context["form"].errors)
        response = self.client.get(reverse("security:users"), {"q": "x' OR 'a'='a"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(User.objects.count(), users_before)
        self.assertEqual(Course.objects.count(), courses_before)

    def test_m2_raw_sql_review(self):
        """Only reviewed fixed PostgreSQL locking operations use raw SQL."""
        pattern = re.compile(r"cursor\.execute|\.raw\(|RawSQL|\.extra\(")
        hits = []
        for app in ("accounts", "courses", "assignments", "security", "config"):
            for path in (REPO_ROOT / app).rglob("*.py"):
                if "migrations" not in path.parts:
                    hits.extend((path.relative_to(REPO_ROOT).as_posix(), line.strip())
                                for line in path.read_text(encoding="utf-8").splitlines()
                                if pattern.search(line))
        reconciliation = "security/management/commands/reconcile_private_files.py"
        self.assertCountEqual(hits, [
            ("accounts/lockout.py", 'cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])'),
            (reconciliation, "cursor.execute(lock)"),
        ])
        source = (REPO_ROOT / reconciliation).read_text(encoding="utf-8")
        self.assertIn('sql.Identifier(model._meta.db_table) for model in (Submission, Material)', source)
        self.assertIn('lock = sql.SQL("LOCK TABLE {} IN SHARE MODE NOWAIT").format(tables)', source)

    # ---- M2-W03..W05 XSS ------------------------------------------------------------------
    def test_m2_w03_stored_xss_everywhere(self):
        """M2-W03 (M2-L8-02): user-controlled text is escaped in every page that shows it.
        Values are written straight to the database to test OUTPUT encoding, even if input
        validation would normally block them."""
        Course.objects.filter(pk=self.css404.pk).update(title="Secure " + HTML_PAYLOAD)
        Assignment.objects.filter(pk=self.assignment.pk).update(instructions=HTML_PAYLOAD)
        User.objects.filter(pk=self.mona.pk).update(first_name=HTML_PAYLOAD)
        Submission.objects.filter(pk=self.submission.pk).update(grade=80, feedback=HTML_PAYLOAD,
                                                                original_name=HTML_PAYLOAD + ".pdf")
        Material.objects.filter(pk=self.material.pk).update(original_name=HTML_PAYLOAD + ".pdf")
        SecurityEvent.objects.create(event_type="invalid_input", category="security", severity="warning",
                                     username="x", path="/x", details=HTML_PAYLOAD)
        pages = [
            (self.mona, reverse("courses:catalog")),
            (self.mona, reverse("courses:student_dashboard")),
            (self.mona, reverse("courses:course_detail", args=[self.css404.id])),
            (self.mona, reverse("assignments:detail", args=[self.assignment.id])),
            (self.mona, reverse("assignments:my_grades")),
            (self.sara, reverse("courses:instructor_dashboard")),
            (self.sara, reverse("assignments:detail", args=[self.assignment.id])),
            (self.admin, reverse("security:users")),
            (self.admin, reverse("security:courses")),
            (self.admin, reverse("security:enrollments")),
            (self.admin, reverse("security:events")),
        ]
        for user, url in pages:
            with self.subTest(url=url, user=user.username):
                self.login_as(user)
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
                body = response.content.decode()
                self.assertNotIn("<script>alert(", body)
                self.assertNotIn("<img src=x onerror", body)
        self.login_as(self.admin)                                     # escaped text is still shown
        self.assertContains(self.client.get(reverse("security:events")), HTML_ESCAPED)

    def test_m2_w04_reflected_xss_and_safe_errors(self):
        """M2-W04 (M2-L8-03): request values are rejected or escaped; errors show no internals."""
        self.login_as(self.mona)
        reflected = [
            (reverse("courses:catalog"), {"q": HTML_PAYLOAD}),
            (reverse("courses:catalog"), {"page": HTML_PAYLOAD}),
            (reverse("accounts:login"), {"next": HTML_PAYLOAD}),
            ("/does-not-exist/" + "<script>alert(1)</script>/", {}),
        ]
        self.login_as(self.admin, client=(admin_client := Client()))
        for url, params in reflected:
            with self.subTest(url=url, params=params):
                response = self.client.get(url, params)
                body = response.content.decode()
                self.assertNotIn("<script>alert(", body)
                self.assertNotIn("Traceback", body)
        for url, params in [(reverse("security:users"), {"q": HTML_PAYLOAD}),
                            (reverse("security:events"), {"username": HTML_PAYLOAD}),
                            (reverse("security:enrollments"), {"course": HTML_PAYLOAD})]:
            with self.subTest(url=url):
                response = admin_client.get(url, params)
                self.assertEqual(response.status_code, 200)
                self.assertNotIn("<script>alert(", response.content.decode())
        response = Client().post(reverse("accounts:login"), {"username": HTML_PAYLOAD, "password": "x"})
        self.assertNotIn("<script>alert(", response.content.decode())

    def test_m2_w05_dom_xss_and_output_encoding_review(self):
        """M2-W05 (M2-L8-04/05): no HTML-injecting DOM API, no |safe, no autoescape off, no mark_safe,
        and no inline <script> in templates (the CSP would block it anyway)."""
        dom_sinks = re.compile(r"\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\(|document\.write\(|\beval\(")
        for path in (REPO_ROOT / "static").rglob("*.js"):
            code = re.sub(r"/\*.*?\*/|//[^\n]*", "", path.read_text(encoding="utf-8"), flags=re.S)
            self.assertIsNone(dom_sinks.search(code), path.name)
        for path in (REPO_ROOT / "templates").rglob("*.html"):
            text = path.read_text(encoding="utf-8")
            with self.subTest(template=str(path.relative_to(REPO_ROOT))):
                self.assertNotRegex(text, r"\|\s*safe\b")
                self.assertNotIn("{% autoescape off", text)
                self.assertNotRegex(text, r"<script(?![^>]*\bsrc=)")         # only external scripts
                self.assertNotRegex(text, r"\son[a-z]+\s*=")                  # no inline event handlers
        for app in ("accounts", "courses", "assignments", "security", "config"):
            for path in (REPO_ROOT / app).rglob("*.py"):
                self.assertNotIn("mark_safe", path.read_text(encoding="utf-8"), str(path))

    # ---- M2-W06..W10 CSRF and HTTP methods -------------------------------------------------
    def test_m2_w06_w09_csrf_on_sensitive_operations(self):
        """M2-W06..W09 (M2-L8-06): every sensitive POST without a valid token -> 403, nothing changes."""
        self.mona.mfa_enabled = True
        self.mona.save(update_fields=["mfa_enabled"])
        Course.objects.filter(pk=self.mth201.pk).update(max_students=5)
        csv_file = SimpleUploadedFile("bulk.csv", b"username,course_code\nkarim,MTH201\n", content_type="text/csv")
        cases = [
            (self.admin, reverse("security:user_action", args=[self.mona.id, "role"]), {"role": "admin"}),
            (self.admin, reverse("security:user_action", args=[self.mona.id, "deactivate"]), {}),
            (self.admin, reverse("security:user_action", args=[self.mona.id, "reset_mfa"]), {}),
            (self.admin, reverse("security:bulk_enroll"), {"file": csv_file}),
            (self.admin, reverse("security:enrollment_remove",
                                 args=[Enrollment.objects.get(student=self.mona).id]), {}),
            (self.sara, reverse("courses:course_delete", args=[self.css404.id]), {}),
            (self.sara, reverse("assignments:grade", args=[self.submission.id]), {"grade": 99, "feedback": "x"}),
            (self.sara, reverse("courses:material_upload", args=[self.css404.id]),
             {"title": "CSRF upload", "file": pdf_upload("csrf.pdf")}),
            (self.mona, reverse("assignments:submit", args=[self.assignment.id]), {"file": pdf_upload("s.pdf")}),
        ]
        for token in (None, "wrong-token-" + "x" * 52):
            for user, url, data in cases:
                with self.subTest(url=url, token=bool(token)):
                    client = self.csrf_client(user)
                    if token:
                        client.cookies["csrftoken"] = "y" * 64        # cookie and form token do not match
                        data = {**data, "csrfmiddlewaretoken": token}
                    response = client.post(url, data, secure=True)
                    self.assertEqual(response.status_code, 403)
        self.mona.refresh_from_db()
        self.submission.refresh_from_db()
        self.assertEqual(self.mona.role, User.ROLE_STUDENT)
        self.assertTrue(self.mona.is_active)
        self.assertTrue(self.mona.mfa_enabled)
        self.assertFalse(Enrollment.objects.filter(student=self.karim).exists())
        self.assertTrue(Enrollment.objects.filter(student=self.mona).exists())
        self.assertTrue(Course.objects.filter(pk=self.css404.pk).exists())
        self.assertIsNone(self.submission.grade)
        self.assertFalse(Material.objects.filter(title="CSRF upload").exists())
        self.assertGreaterEqual(self.events("csrf_failed").count(), len(cases) * 2)

    def test_m2_w06_valid_token_and_authorized_user_succeeds(self):
        """M2-L8-06: the same operation works with a valid token and the right role."""
        client = self.csrf_client(self.admin)
        token = self.csrf_token(client, reverse("security:users"))
        response = self.post_with_token(client, reverse("security:user_action", args=[self.karim.id, "deactivate"]),
                                        {}, token)
        self.assertEqual(response.status_code, 302)
        self.karim.refresh_from_db()
        self.assertFalse(self.karim.is_active)
        # a valid token is NOT authorization: a student with a valid token is still refused
        student = self.csrf_client(self.mona)
        token = self.csrf_token(student, reverse("courses:catalog"))
        response = self.post_with_token(student, reverse("security:user_action", args=[self.sara.id, "role"]),
                                        {"role": "student"}, token)
        self.assertEqual(response.status_code, 403)
        self.sara.refresh_from_db()
        self.assertEqual(self.sara.role, User.ROLE_INSTRUCTOR)

    def test_m2_w10_get_never_changes_state(self):
        """M2-W10 (M2-L8-07): state-changing endpoints refuse GET with 405 and change nothing."""
        enrollment = Enrollment.objects.get(student=self.mona)
        endpoints = [
            (self.admin, reverse("security:user_action", args=[self.karim.id, "deactivate"])),
            (self.admin, reverse("security:user_action", args=[self.karim.id, "reset_mfa"])),
            (self.admin, reverse("security:user_action", args=[self.karim.id, "role"]) + "?role=admin"),
            (self.admin, reverse("security:enrollment_remove", args=[enrollment.id])),
            (self.admin, reverse("security:bulk_enroll")),
            (self.sara, reverse("courses:course_delete", args=[self.css404.id])),
            (self.sara, reverse("courses:material_delete", args=[self.material.id])),
            (self.sara, reverse("assignments:delete", args=[self.assignment.id])),
            (self.karim, reverse("courses:enroll", args=[self.css404.id])),
            (self.mona, reverse("courses:unenroll", args=[self.css404.id])),
            (self.mona, reverse("assignments:submit", args=[self.assignment.id])),
            (self.mona, reverse("accounts:logout")),
        ]
        for user, url in endpoints:
            with self.subTest(url=url):
                self.login_as(user)
                self.assertEqual(self.client.get(url).status_code, 405)
        self.karim.refresh_from_db()
        self.assertTrue(self.karim.is_active)
        self.assertEqual(self.karim.role, User.ROLE_STUDENT)
        self.assertTrue(Enrollment.objects.filter(pk=enrollment.pk).exists())
        self.assertFalse(Enrollment.objects.filter(student=self.karim).exists())
        self.assertTrue(Course.objects.filter(pk=self.css404.pk).exists())
        self.assertTrue(Material.objects.filter(pk=self.material.pk).exists())
        self.assertTrue(Assignment.objects.filter(pk=self.assignment.pk).exists())
        self.assertIn("_auth_user_id", self.client.session)            # GET logout did not log out

    # ---- M2-W11..W14 headers, CSP, caching, CORS -----------------------------------------
    def test_m2_w11_w12_headers_on_all_response_types(self):
        """M2-W11/W12 (M2-L8-08/09): CSP and security headers on pages, API, errors and downloads."""
        csp_directives = ("default-src 'self'", "script-src 'self'", "object-src 'none'", "frame-ancestors 'none'",
                          "form-action 'self'", "base-uri 'self'")
        responses = {}
        self.login_as(self.mona)
        responses["student dashboard"] = self.client.get(reverse("courses:student_dashboard"), secure=True)
        responses["API"] = self.client.get("/api/courses/", secure=True)
        responses["403"] = self.client.get(reverse("security:admin_dashboard"), secure=True)
        responses["404"] = self.client.get("/no-such-page/", secure=True)
        responses["download"] = self.client.get(reverse("courses:material_download", args=[self.material.id]),
                                                secure=True)
        self.login_as(self.admin)
        responses["admin dashboard"] = self.client.get(reverse("security:admin_dashboard"), secure=True)
        expected_status = {"student dashboard": 200, "API": 200, "403": 403, "404": 404,
                           "download": 200, "admin dashboard": 200}
        for label, response in responses.items():
            with self.subTest(response=label):
                self.assertEqual(response.status_code, expected_status[label])
                self.assert_headers(response, label)
                self.assertEqual(response["Strict-Transport-Security"], "max-age=31536000; includeSubDomains")
                for directive in csp_directives:
                    self.assertIn(directive, response["Content-Security-Policy"])
                self.assertNotIn("unsafe-inline", response["Content-Security-Policy"])
                self.assertNotIn("unsafe-eval", response["Content-Security-Policy"])
        download = responses["download"]
        self.assertEqual(download["Content-Type"], "application/pdf")
        self.assertTrue(download["Content-Disposition"].startswith("attachment;"))
        self.assertIn("no-store", download["Cache-Control"])

        throttled = [self.client.get("/api/courses/", secure=True) for _ in range(61)][-1]   # HTTP 429
        self.assertEqual(throttled.status_code, 429)
        self.assert_headers(throttled, "429")
        self.assertIn("Retry-After", throttled.headers)

    def test_m2_w12_headers_on_413_response(self):
        """An oversized request is rejected before view handling or body parsing."""
        with mock.patch("django.http.HttpRequest.read", side_effect=AssertionError("body read")) as read:
            response = self.client.post(reverse("accounts:login"), data="x", content_type="application/json",
                                        CONTENT_LENGTH=str(2 * 1024 * 1024), secure=True)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response["Content-Type"], "text/plain")
        read.assert_not_called()
        self.assertTrue(self.events("request_too_large").exists())

    def test_m2_w12_early_413_has_security_headers(self):
        """M2-F03: both an ordinary body and an upload receive headers when rejected early."""
        for url, content_type, limit in (
            (reverse("accounts:login"), "application/json", settings.DATA_UPLOAD_MAX_MEMORY_SIZE),
            (reverse("courses:material_upload", args=[self.css404.pk]), "multipart/form-data; boundary=test",
             settings.MAX_REQUEST_BYTES),
        ):
            with self.subTest(url=url):
                response = self.client.post(url, b"x", content_type=content_type,
                                            CONTENT_LENGTH=str(limit + 1), secure=True)
                self.assertEqual(response.status_code, 413)
                self.assert_headers(response, "413")
                self.assertIn("no-store", response["Cache-Control"])
                self.assertIn("includeSubDomains", response["Strict-Transport-Security"])
                self.assertIn("frame-ancestors 'none'", response["Content-Security-Policy"])

    def test_m2_w13_sensitive_responses_not_cached(self):
        """M2-W13 (M2-L8-11): no-store on API data and on pages that exist before/after full login."""
        self.login_as(self.mona)
        for url in ("/api/profile/", "/api/my/grades/", reverse("accounts:profile")):
            with self.subTest(url=url):
                self.assertIn("no-store", self.client.get(url)["Cache-Control"])
        pending = Client()                                                      # password done, MFA pending
        self.sara.mfa_enabled = False
        self.sara.save(update_fields=["mfa_enabled"])
        response = pending.post(reverse("accounts:login"), {"username": "sara", "password": PASSWORD})
        self.assertRedirects(response, reverse("accounts:mfa_setup"), fetch_redirect_response=False)
        setup = pending.get(reverse("accounts:mfa_setup"))                        # page shows the MFA secret
        self.assertEqual(setup.status_code, 200)
        self.assertNotIn("_auth_user_id", pending.session)                      # not logged in yet

    def test_m2_w13_pending_mfa_setup_is_not_cached(self):
        """M2-F04: the pending-MFA page containing the setup secret is not cacheable."""
        self.sara.mfa_enabled = False
        self.sara.save(update_fields=["mfa_enabled"])
        pending = Client()
        pending.post(reverse("accounts:login"), {"username": "sara", "password": PASSWORD})
        setup = pending.get(reverse("accounts:mfa_setup"))
        self.assertEqual(setup.status_code, 200)
        self.assertIn("no-store", setup.get("Cache-Control", ""))

    @override_settings(WHITENOISE_USE_FINDERS=True, WHITENOISE_AUTOREFRESH=True)
    def test_m2_w14_cors_static_and_api(self):
        """M2-W14 (M2-L8-10): the static file really exists (200) AND has no CORS header; API and error
        responses never allow another origin. (TC-29 passed on a 404: without collectstatic the file
        was never served, so the header check proved nothing.)"""
        static_response = Client().get("/static/css/style.css", HTTP_ORIGIN="https://evil.example")
        self.assertEqual(static_response.status_code, 200)
        self.assertNotIn("Access-Control-Allow-Origin", static_response.headers)
        self.login_as(self.mona)
        for url in ("/api/profile/", "/api/courses/", "/api/admin/security-events/", "/api/no-such/"):
            with self.subTest(url=url):
                response = self.client.get(url, HTTP_ORIGIN="https://evil.example")
                self.assertNotIn("Access-Control-Allow-Origin", response.headers)
                self.assertNotIn("Access-Control-Allow-Credentials", response.headers)
        response = self.client.options("/api/profile/", HTTP_ORIGIN="https://evil.example",
                                       HTTP_ACCESS_CONTROL_REQUEST_METHOD="PATCH")
        self.assertNotIn("Access-Control-Allow-Origin", response.headers)

    # ---- M2-W15..W21, W32 API authorization and mass assignment ---------------------------
    def test_m2_w15_w18_api_authorization_matrix(self):
        """M2-W15..W18 (M2-L8-11/12): all 5 endpoints x anonymous/student/instructor/admin."""
        Submission.objects.filter(pk=self.submission.pk).update(grade=77)
        Submission.objects.create(assignment=self.assignment, student=self.karim, stored_name="1" * 32 + ".pdf",
                                  original_name="k.pdf", content_type="application/pdf", size_bytes=1,
                                  sha256="1" * 64, grade=55)
        matrix = {   # endpoint: (anonymous, student, instructor, admin)
            "/api/profile/": (403, 200, 200, 200),
            "/api/courses/": (403, 200, 200, 200),
            "/api/my/enrollments/": (403, 200, 403, 403),
            "/api/my/grades/": (403, 200, 403, 403),
            "/api/admin/security-events/": (403, 403, 403, 200),
        }
        users = (None, self.mona, self.sara, self.admin)
        for url, expected in matrix.items():
            for user, status in zip(users, expected):
                with self.subTest(url=url, user=user.username if user else "anonymous"):
                    cache.clear()
                    client = Client()
                    if user:
                        self.login_as(user, client=client)
                    response = client.get(url)
                    self.assertEqual(response.status_code, status)
                    self.assert_api_has_no_sensitive_fields(response.json(), url)
        # object level: each student sees only their own data
        self.login_as(self.mona)
        self.assertEqual(self.client.get("/api/profile/").json()["username"], "mona")
        self.assertEqual([g["grade"] for g in self.client.get("/api/my/grades/").json()["results"]], [77])
        self.assertEqual([e["course_code"] for e in self.client.get("/api/my/enrollments/").json()["results"]],
                         ["CSS404"])
        self.login_as(self.karim)
        self.assertEqual([g["grade"] for g in self.client.get("/api/my/grades/").json()["results"]], [55])
        self.assertEqual(self.client.get("/api/my/enrollments/").json()["results"], [])
        self.assertEqual(self.client.get("/api/profile/", {"username": "mona"}).json()["username"], "karim")
        self.assertTrue(self.events("access_denied").filter(details__startswith="API").exists())

    def test_m2_w19_w21_mass_assignment_all_sensitive_fields(self):
        """M2-W19..W21 (M2-L8-13): is_staff, is_active, MFA fields and password cannot be set via the API."""
        self.login_as(self.mona)
        old_hash = self.mona.password
        old_blind_index, old_version = self.mona.national_id_blind_index, self.mona.security_version
        payload = {"first_name": "Mona", "role": "admin", "is_superuser": True, "is_staff": True,
                   "username": "root", "is_active": False, "mfa_enabled": True, "password": "New-Password-2026",
                   "mfa_secret_encrypted": "AAAA", "mfa_last_counter": 999, "national_id_encrypted": "x",
                   "id": 999, "last_login": None, "national_id_blind_index": "invalid", "security_version": 999}
        response = self.client.patch("/api/profile/", data=json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.mona.refresh_from_db()
        self.assertEqual(self.mona.role, User.ROLE_STUDENT)
        self.assertEqual(self.mona.username, "mona")
        self.assertFalse(self.mona.is_superuser)
        self.assertFalse(self.mona.is_staff)
        self.assertTrue(self.mona.is_active)
        self.assertFalse(self.mona.mfa_enabled)
        self.assertEqual(self.mona.mfa_secret_encrypted, "")
        self.assertEqual(self.mona.mfa_last_counter, 0)
        self.assertEqual(self.mona.password, old_hash)
        self.assertEqual(self.mona.get_national_id(), FIXTURE_NATIONAL_ID)
        self.assertEqual((self.mona.national_id_blind_index, self.mona.security_version),
                         (old_blind_index, old_version))
        self.assertNotEqual(self.mona.pk, 999)
        self.assert_api_has_no_sensitive_fields(response.json(), "PATCH /api/profile/")

    # ---- M2-W22..W24, W31, W33 API validation and errors ----------------------------------
    def test_m2_w22_w31_api_errors_are_controlled(self):
        """M2-W22/W31 (M2-L8-14/16): invalid JSON, wrong types, bad values and wrong methods -> 4xx JSON."""
        self.login_as(self.mona)
        cases = [
            ("patch", "/api/profile/", "{not json", "application/json", 400),
            ("patch", "/api/profile/", json.dumps({"first_name": ["a"]}), "application/json", 400),
            ("patch", "/api/profile/", json.dumps({"first_name": "<b>x</b>"}), "application/json", 400),
            ("patch", "/api/profile/", json.dumps({"first_name": "a" * 51}), "application/json", 400),
            ("patch", "/api/profile/", json.dumps({"email": "not-an-email"}), "application/json", 400),
            ("patch", "/api/profile/", json.dumps({"email": "KARIM@example.test"}), "application/json", 400),
            ("patch", "/api/profile/", "first_name=x", "application/x-www-form-urlencoded", 415),
            ("put", "/api/profile/", json.dumps({"first_name": "Mona"}), "application/json", 405),
            ("delete", "/api/profile/", "", "application/json", 405),
            ("post", "/api/courses/", json.dumps({"code": "HAX101"}), "application/json", 405),
            ("delete", "/api/my/grades/", "", "application/json", 405),
        ]
        for method, url, body, content_type, status in cases:
            with self.subTest(method=method, body=body[:30]):
                response = getattr(self.client, method)(url, data=body, content_type=content_type)
                self.assertEqual(response.status_code, status)
                self.assertEqual(response["Content-Type"], "application/json")
                text = response.content.decode()
                for leak in ("Traceback", "File \"/", "SELECT ", "psycopg", str(REPO_ROOT)):
                    self.assertNotIn(leak, text)
        self.mona.refresh_from_db()
        self.assertEqual(self.mona.email, "mona@example.test")

    def test_m2_w23_security_events_category_filter(self):
        """M2-W23 (M2-L8-15): empty -> all, security/audit -> filtered, anything else -> 400."""
        SecurityEvent.objects.create(event_type="login_failed", category="security", severity="warning")
        SecurityEvent.objects.create(event_type="logout", category="audit", severity="info")
        self.login_as(self.admin)
        everything = self.client.get("/api/admin/security-events/").json()["count"]
        self.assertEqual(everything, SecurityEvent.objects.count())
        for category in ("security", "audit"):
            data = self.client.get("/api/admin/security-events/", {"category": category}).json()
            self.assertEqual(data["count"], SecurityEvent.objects.filter(category=category).count())
            self.assertTrue(all(event["category"] == category for event in data["results"]))
        for bad in ("SECURITY", "x", "security' OR '1'='1", "<script>"):
            with self.subTest(category=bad):
                response = self.client.get("/api/admin/security-events/", {"category": bad})
                self.assertEqual(response.status_code, 400)
                self.assertIn("category", response.json())

    def test_m2_w24_numeric_admin_filter(self):
        """M2-W24 (M2-L8-22): malformed course filters never cause HTTP 500."""
        self.login_as(self.admin)
        for value in ("²", "١٢", "-1", "abc", "9" * 50, "1 OR 1=1", "99999", str(self.css404.id)):
            with self.subTest(course=value):
                response = self.client.get(reverse("security:enrollments"), {"course": value})
                self.assertEqual(response.status_code, 200)
        response = self.client.get(reverse("security:enrollments"), {"course": str(self.mth201.id)})
        self.assertEqual(len(response.context["page"].object_list), 0)
        response = self.client.get(reverse("security:enrollments"), {"course": "²"})
        self.assertEqual(len(response.context["page"].object_list), 0)
        self.assertTrue(response.context["invalid_course_filter"])
        response = self.client.get(reverse("security:enrollments"), {"course": ""})
        self.assertEqual(len(response.context["page"].object_list), Enrollment.objects.count())

    def test_m2_w33_unexpected_error_is_generic(self):
        """M2-W33 (M2-L8-16): an unexpected exception gives a generic 500 without internal details."""
        client = Client(raise_request_exception=False)
        self.login_as(self.mona, client=client)
        boom = RuntimeError("db password=SuperSecret at /home/securelearn/.env")
        with mock.patch("courses.api.search_courses", side_effect=boom):
            response = client.get("/api/courses/", {"q": "Secure"})
        self.assertEqual(response.status_code, 500)
        body = response.content.decode()
        for leak in ("SuperSecret", "RuntimeError", "Traceback", ".env", "courses/api.py"):
            self.assertNotIn(leak, body)
        # the narrowed except clause no longer hides programming errors as "invalid search"
        with mock.patch("courses.api.SearchForm.is_valid", side_effect=TypeError("bug")):
            response = client.get("/api/courses/", {"q": "Secure"})
        self.assertEqual(response.status_code, 500)

    # ---- M2-W25..W27 rate limiting ----------------------------------------------------------
    def test_m2_w25_w26_rate_limit_window_and_isolation(self):
        """M2-W25/W26 (M2-L8-23): 60 requests OK, 61st -> 429 + event, other users unaffected,
        and requests are allowed again after the one-minute window."""
        start = time.time()
        with mock.patch("rest_framework.throttling.SimpleRateThrottle.timer", return_value=start):
            self.login_as(self.mona)
            statuses = [self.client.get("/api/courses/").status_code for _ in range(60)]
            self.assertEqual(statuses, [200] * 60)
            self.assertEqual(self.client.get("/api/courses/").status_code, 429)
            self.assertTrue(self.events("rate_limited").filter(username="mona").exists())
            other = self.login_as(self.karim, client=Client())
            self.assertEqual(other.get("/api/courses/").status_code, 200)       # separate counter
        with mock.patch("rest_framework.throttling.SimpleRateThrottle.timer", return_value=start + 61):
            self.assertEqual(self.client.get("/api/courses/").status_code, 200)

    def test_m2_w27_throttle_cache_is_per_process(self):
        """M2-W27 (M2-L8-24): documents the limitation. LocMemCache is per Gunicorn worker, so with
        3 workers a user can get up to 3 x 60 requests/minute. This test fails on purpose if the cache
        backend is changed, so the documentation is updated together with the change."""
        from django.conf import settings as django_settings
        self.assertEqual(django_settings.CACHES["default"]["BACKEND"],
                         "django.core.cache.backends.locmem.LocMemCache")

    # ---- M2-W28/W29 role change and MFA reset (shared finding with Member 4) --------------
    def test_m2_w28_role_change_invalidates_old_session(self):
        """M2-F01: promotion revokes a student session before it can use instructor permissions."""
        student_client = self.login_as(self.karim, client=Client())
        self.login_as(self.admin)
        self.client.post(reverse("security:user_action", args=[self.karim.id, "role"]), {"role": "instructor"})
        self.karim.refresh_from_db()
        self.assertEqual(self.karim.role, User.ROLE_INSTRUCTOR)
        self.assertFalse(self.karim.mfa_enabled)
        self.assertRedirects(student_client.get(reverse("courses:instructor_dashboard")),
                             reverse("accounts:login") + "?next=" + reverse("courses:instructor_dashboard"),
                             fetch_redirect_response=False)
        self.assertNotIn("_auth_user_id", student_client.session)

    def test_m2_w28_role_change_requires_mfa_after_new_login(self):
        """A fresh login for the promoted user requires MFA before privileged access."""
        student = self.login_as(self.karim, client=Client())
        self.login_as(self.admin)
        self.client.post(reverse("security:user_action", args=[self.karim.id, "role"]), {"role": "instructor"})
        self.assertEqual(student.get("/api/profile/").status_code, 403)
        response = student.post(reverse("accounts:login"), {"username": self.karim.username, "password": PASSWORD})
        self.assertRedirects(response, reverse("accounts:mfa_setup"), fetch_redirect_response=False)
        self.assertNotIn("_auth_user_id", student.session)
        self.assertEqual(student.get("/api/profile/").status_code, 403)

    def test_m2_w29_mfa_reset_ends_sessions(self):
        """M2-F02: resetting an enabled second factor revokes the existing session."""
        self.sara.set_mfa_secret(mfa.new_secret())
        self.sara.mfa_enabled = True
        self.sara.save(update_fields=["mfa_secret_encrypted", "mfa_enabled"])
        instructor_client = self.login_as(self.sara, client=Client())
        self.login_as(self.admin)
        self.client.post(reverse("security:user_action", args=[self.sara.id, "reset_mfa"]))
        self.sara.refresh_from_db()
        self.assertFalse(self.sara.mfa_enabled)
        self.assertEqual(self.sara.mfa_secret_encrypted, "")
        self.assertEqual(instructor_client.get(reverse("courses:instructor_dashboard")).status_code, 302)
        self.assertNotIn("_auth_user_id", instructor_client.session)

    # ---- M2-L8-20/21 role and object authorization ----------------------------------------
    def test_m2_role_and_object_authorization(self):
        """M2-L8-20: server-side role and object checks (hidden buttons are not security)."""
        Submission.objects.create(assignment=self.assignment, student=self.karim, stored_name="2" * 32 + ".pdf",
                                  original_name="k.pdf", content_type="application/pdf", size_bytes=1, sha256="2" * 64)
        karim_submission = Submission.objects.get(student=self.karim)
        checks = [
            (self.mona, "get", reverse("security:admin_dashboard"), 403),
            (self.sara, "get", reverse("security:users"), 403),
            (self.omar, "get", reverse("courses:course_edit", args=[self.css404.id]), 403),
            (self.omar, "get", reverse("assignments:grade", args=[self.submission.id]), 403),
            (self.omar, "post", reverse("courses:course_delete", args=[self.css404.id]), 403),
            (self.mona, "get", reverse("assignments:submission_download", args=[karim_submission.id]), 404),
            (self.karim, "get", reverse("courses:material_download", args=[self.material.id]), 404),
            (self.sara, "post", reverse("security:bulk_enroll"), 403),
            (self.mona, "post", reverse("security:bulk_enroll"), 403),
        ]
        for user, method, url, status in checks:
            with self.subTest(user=user.username, url=url):
                self.login_as(user)
                self.assertEqual(getattr(self.client, method)(url).status_code, status)
        self.assertTrue(Course.objects.filter(pk=self.css404.pk).exists())

        session_client = self.login_as(self.karim, client=Client())          # deactivated user
        User.objects.filter(pk=self.karim.pk).update(is_active=False)
        response = session_client.get(reverse("courses:student_dashboard"))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("accounts:login"), response["Location"])
        self.assertEqual(session_client.get("/api/profile/").status_code, 403)

    def test_m2_bulk_enrollment_admin_only(self):
        """M2-L8-21: bulk enrollment works for the admin with a valid CSV, and only for the admin."""
        csv_body = b"username,course_code\nkarim,MTH201\n"
        self.login_as(self.admin)
        response = self.client.post(reverse("security:bulk_enroll"),
                                    {"file": SimpleUploadedFile("b.csv", csv_body, content_type="text/csv")})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(Enrollment.objects.filter(student=self.karim, course=self.mth201).exists())

    # ---- M2-W30 command injection --------------------------------------------------------
    @override_settings(MALWARE_SCAN_MODE="demo", CLAMSCAN_PATH=sys.executable,
                       CLAMSCAN_DATABASE=DEMO_SCANNER_DATABASE, CLAMSCAN_TIMEOUT_SECONDS=15)
    def test_m2_w30_scanner_subprocess_is_called_safely(self):
        """Scanner parameters and private descriptor use are independent of the client filename."""
        def scan(command, **kwargs):
            (fd,) = kwargs["pass_fds"]
            self.assertEqual(command[-1], f"/proc/self/fd/{fd}")
            staged_path = Path(os.readlink(command[-1]))
            self.assertTrue(staged_path.is_relative_to(TEST_STORAGE / "tmp"))
            self.assertEqual(os.fstat(fd).st_mode & 0o777, 0o600)
            return clean_scan()

        with mock_clamav(side_effect=scan) as run:
            stored = files.store_upload(pdf_upload("report (final).pdf"), "materials")
        run.assert_called_once()
        command, kwargs = run.call_args.args[0], run.call_args.kwargs
        self.assertEqual(command, [
            sys.executable, "--infected", "--stdout", "--alert-exceeds-max=yes", "--max-scantime=0",
            f"--max-filesize={settings.MAX_UPLOAD_BYTES}", f"--database={settings.CLAMSCAN_DATABASE}",
            f"/proc/self/fd/{kwargs['pass_fds'][0]}",
        ])
        self.assertFalse(any("report" in part or "final" in part for part in command))
        self.assertIs(kwargs.get("shell"), False)
        self.assertEqual(kwargs.get("timeout"), 15)
        self.assertTrue(stored["stored_name"].endswith(".pdf"))

        for code in (1, 2):
            with self.subTest(clamscan_exit=code), mock_clamav(
                return_value=subprocess.CompletedProcess([], code, b"", b""),
            ):
                with self.assertRaises(files.FileRejected):
                    files.store_upload(pdf_upload("x.pdf"), "materials")
        with mock_clamav(side_effect=subprocess.TimeoutExpired("clamscan", 15)):
            with self.assertRaises(files.FileRejected):
                files.store_upload(pdf_upload("x.pdf"), "materials")

    def test_m2_w30_no_shell_anywhere(self):
        """Reject actual shell helpers and subprocess shell options in application calls."""
        forbidden = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
        for app in ("accounts", "courses", "assignments", "security", "config"):
            for path in (REPO_ROOT / app).rglob("*.py"):
                with self.subTest(file=str(path.relative_to(REPO_ROOT))):
                    tree = ast.parse(path.read_text(encoding="utf-8"))
                    for node in ast.walk(tree):
                        if not isinstance(node, ast.Call):
                            continue
                        name = ast.unparse(node.func)
                        self.assertNotIn(name, forbidden)
                        self.assertFalse(name.startswith("commands."))
                        if name.startswith("subprocess."):
                            for kwarg in node.keywords:
                                if kwarg.arg == "shell":
                                    self.assertIsInstance(kwarg.value, ast.Constant)
                                    self.assertIs(kwarg.value.value, False)
