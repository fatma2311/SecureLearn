"""
Shared setup for the security test suite.

Each test file covers one lecture; each test method name starts with its test case ID
(test_tc01_..., test_tc02_...) so results map directly to the Security Testing Report.

Run all tests:   python manage.py test tests -v 2
"""
import shutil
import tempfile
import time
from datetime import timedelta
from itertools import count
from pathlib import Path

from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils import timezone

from accounts.management.commands.seed_demo import demo_pdf
from accounts.models import NationalIDKeyBinding, User
from accounts.national_id import load_national_id_key, national_id_key_verifier_v1
from assignments.models import Assignment
from courses.models import Course, Enrollment, Material
from security.files import store_upload
from security.models import SecurityEvent

PASSWORD = "Correct-Horse-2026"
TEST_STORAGE = Path(tempfile.mkdtemp(prefix="securelearn_test_"))
FIXTURE_NATIONAL_ID = str(80_000_000_000_000)
FIXTURE_SEQUENCE = count(1)


def bind_test_national_id_key():
    # TransactionTestCase flushes the singleton row along with account data.
    NationalIDKeyBinding.objects.get_or_create(
        pk=1, defaults={"verifier": national_id_key_verifier_v1(load_national_id_key())},
    )


def make_user(username, role, password=PASSWORD, **extra):
    user = User(username=username, role=role, first_name=username.capitalize(), last_name="Test",
                email=f"{username}@example.test", **extra)
    user.set_password(password)
    national_id = FIXTURE_NATIONAL_ID if username == "mona" else str(int(FIXTURE_NATIONAL_ID) + next(FIXTURE_SEQUENCE))
    user.set_national_id(national_id)
    user.save()
    return user


def pdf_upload(name="notes.pdf", text="Test document"):
    return SimpleUploadedFile(name, demo_pdf(text), content_type="application/pdf")


@override_settings(SECURE_SSL_REDIRECT=False,
                   PRIVATE_STORAGE_ROOT=TEST_STORAGE,
                   FILE_UPLOAD_TEMP_DIR=TEST_STORAGE / "tmp")
class SecureLearnTestCase(TestCase):
    """Creates: 1 admin, 2 instructors, 2 students, 2 courses, 1 material, 1 assignment."""

    @classmethod
    def setUpTestData(cls):
        bind_test_national_id_key()
        cls.admin = make_user("admin1", User.ROLE_ADMIN)
        cls.sara = make_user("sara", User.ROLE_INSTRUCTOR)
        cls.omar = make_user("omar", User.ROLE_INSTRUCTOR)
        cls.mona = make_user("mona", User.ROLE_STUDENT)
        cls.karim = make_user("karim", User.ROLE_STUDENT)
        cls.css404 = Course.objects.create(code="CSS404", title="Secure Programming", instructor=cls.sara)
        cls.mth201 = Course.objects.create(code="MTH201", title="Discrete Mathematics", instructor=cls.omar)
        Enrollment.objects.create(student=cls.mona, course=cls.css404)
        cls.assignment = Assignment.objects.create(course=cls.css404, title="Lab 1", instructions="Do it.",
                                                   due_at=timezone.now() + timedelta(days=7),
                                                   max_points=100)

    def setUp(self):
        cache.clear()                          # API throttle counters live in the cache
        (TEST_STORAGE / "tmp").mkdir(mode=0o700, exist_ok=True)
        with self.settings(PRIVATE_STORAGE_ROOT=TEST_STORAGE):
            self.material = Material.objects.create(course=self.css404, title="Lecture 3",
                                                    uploaded_by=self.sara,
                                                    **store_upload(pdf_upload("lecture3.pdf"), "materials"))

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        shutil.rmtree(TEST_STORAGE / "materials", ignore_errors=True)
        shutil.rmtree(TEST_STORAGE / "submissions", ignore_errors=True)

    # ---- helpers -------------------------------------------------------
    def login_as(self, user, client=None):
        """Log in without the password/MFA steps (those are tested separately in test_l6)."""
        client = client or self.client
        client.force_login(user)
        session = client.session
        # Keep ordinary authorized sessions away from the strict future-time boundary.
        session["login_time"] = int(time.time()) - 1
        session.save()
        return client

    def events(self, event_type):
        return SecurityEvent.objects.filter(event_type=event_type)
