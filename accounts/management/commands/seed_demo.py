"""
python manage.py seed_demo --confirm-disposable-demo
Creates the FICTIONAL demonstration data listed in README.txt. All names, IDs and phone numbers
are invented (the assignment forbids real personal data).

Demo files are passed through the same store_upload() checks as real uploads, so the
seeded data is stored exactly like user data (random names, private folder, SHA-256).
"""
import json
import logging
import os
import secrets
from contextlib import ExitStack
from datetime import timedelta
from pathlib import Path

import pyotp
from django.conf import settings

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError
from django.utils import timezone

from accounts.identity import identity_conflict
from accounts.models import User
from accounts.national_id import NationalIDConfigurationError
from assignments.models import Assignment, Submission
from courses.models import Course, Enrollment, Material
from security.files import file_write, staged_upload
from security.private_storage import (
    open_private_file, private_storage_lock, storage_directory, unlink_file,
)

logger = logging.getLogger(__name__)

# Username, name, role, fictional identity fields, and whether to enable MFA.
DEMO_USERS = [
    ("admin.demo", "Hana", "Fathy", User.ROLE_ADMIN, "29001010100011", "+201000000001", True),
    ("dr.sara", "Sara", "Nabil", User.ROLE_INSTRUCTOR, "28505050100022", "+201000000002", True),
    ("dr.omar", "Omar", "Saleh", User.ROLE_INSTRUCTOR, "28212120100033", "+201000000003", True),
    ("student.mona", "Mona", "Adel", User.ROLE_STUDENT, "30303030100044", "+201000000004", False),
    ("student.karim", "Karim", "Hassan", User.ROLE_STUDENT, "30404040100055", "+201000000005", False),
    ("student.layla", "Layla", "Mostafa", User.ROLE_STUDENT, "30505050100066", "", False),
]

DEMO_CREDENTIALS_FILE = "credentials.json"


class DemoSeedFiles:
    """Keep staged files open through the database commit or rollback."""

    def __init__(self, stack):
        self.stack = stack
        self.uploads = []
        self.credential_directory = None
        self.credential_identity = None

    def write_credentials(self, credentials):
        directory = self.stack.enter_context(storage_directory("demo-credentials", create=True))
        try:
            fd = open_private_file(directory, DEMO_CREDENTIALS_FILE, os.O_WRONLY | os.O_EXCL, create=True)
        except FileExistsError:
            raise CommandError("The private demo credential file already exists. Use a fresh demo storage root.") from None
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            self.credential_directory = directory
            self.credential_identity = os.fstat(output.fileno())
            json.dump(credentials, output, indent=2)
            output.write("\n")

    def promote_upload(self, upload, section):
        staged = self.stack.enter_context(staged_upload(upload, section))
        self.uploads.append(staged)
        return staged.promote()

    def discard_promoted(self):
        for upload in reversed(self.uploads):
            upload.discard_promoted()
        if self.credential_identity is not None:
            try:
                unlink_file(self.credential_directory, DEMO_CREDENTIALS_FILE, expected=self.credential_identity)
            except OSError:
                logger.warning("Demo credential file cleanup failed. Inspect the protected file locally.")


def demo_pdf(text):
    """A tiny valid one-page PDF containing one line of text (no scripts, no embedded files)."""
    stream = f"BT /F1 18 Tf 72 720 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    pdf = b"%PDF-1.4\n"
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_position = len(pdf)
    pdf += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    for offset in offsets:
        pdf += f"{offset:010d} 00000 n \n".encode()
    pdf += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_position}\n%%EOF\n".encode()
    return pdf


class Command(BaseCommand):
    help = "Create fictional demo accounts, courses, materials, assignments and a graded submission."

    def add_arguments(self, parser):
        parser.add_argument(
            "--confirm-disposable-demo", action="store_true",
            help="Confirm that the database and private storage are dedicated disposable demo resources.",
        )

    def execute(self, *args, **options):
        # BaseCommand runs system checks before handle(), including private storage checks.
        if not settings.DEMO_TOOLS_ENABLED or settings.MALWARE_SCAN_MODE != "demo":
            raise CommandError("Demo seeding requires enabled demo tools and demo scanner mode.")
        if not options["confirm_disposable_demo"]:
            raise CommandError("Confirm disposable demo resources with --confirm-disposable-demo.")
        root = Path(settings.PRIVATE_STORAGE_ROOT)
        if not root.is_absolute() or ".." in root.parts or root.is_relative_to(settings.BASE_DIR):
            raise CommandError("Use an absolute demo private storage root outside the source checkout.")
        return super().execute(*args, **options)

    def handle(self, *args, **options):
        try:
            with private_storage_lock(), ExitStack() as stack:
                files = DemoSeedFiles(stack)
                with file_write(staged=files):
                    if User.objects.filter(username="admin.demo").exists():
                        self.stdout.write("Demo data already exists - nothing to do.")
                        return
                    credentials = self._generate_credentials()
                    files.write_credentials(credentials)
                    self._seed(credentials, files)
        except IntegrityError as error:
            conflict = identity_conflict(error)
            if conflict is None or conflict[0] != "national_id":
                raise
            raise CommandError("Demo seeding could not reserve a fictional national ID.") from None
        except NationalIDConfigurationError:
            raise CommandError("Demo seeding requires the national ID key bound to the database.") from None

        self.stdout.write(self.style.SUCCESS(
            "Demo data created. Read demo-credentials/credentials.json under PRIVATE_STORAGE_ROOT as the service account."
        ))

    @staticmethod
    def _generate_credentials():
        credentials = {}
        for username, _, _, _, _, _, enable_mfa in DEMO_USERS:
            entry = {"password": secrets.token_urlsafe(32)}
            if enable_mfa:
                entry["mfa_seed"] = pyotp.random_base32()
            credentials[username] = entry
        credentials["pending.instructor"] = {"password": secrets.token_urlsafe(32)}
        return credentials

    def _seed(self, credentials, files):
        users = {}
        for username, first, last, role, national_id, phone, enable_mfa in DEMO_USERS:
            user = User(username=username, first_name=first, last_name=last, role=role,
                        email=f"{username}@securelearn.local")
            user.set_password(credentials[username]["password"])
            user.set_national_id(national_id)
            user.set_phone(phone)
            if enable_mfa:
                user.set_mfa_secret(credentials[username]["mfa_seed"])
                user.mfa_enabled = True
            user.save()
            users[username] = user

        pending = User(username="pending.instructor", first_name="Tarek", last_name="Ibrahim",
                       role=User.ROLE_INSTRUCTOR, email="pending.instructor@securelearn.local", is_active=False)
        pending.set_password(credentials["pending.instructor"]["password"])
        pending.set_national_id("28808080100077")
        pending.save()

        css404 = Course.objects.create(code="CSS404", title="Secure Programming", instructor=users["dr.sara"],
                                       max_students=40,
                                       description="Input validation, memory safety, secure SDLC, authentication, "
                                                   "file handling, web security and malware prevention.")
        css301 = Course.objects.create(code="CSS301", title="Database Systems", instructor=users["dr.sara"],
                                       max_students=60, description="Relational design, SQL and transactions.")
        mth201 = Course.objects.create(code="MTH201", title="Discrete Mathematics", instructor=users["dr.omar"],
                                       max_students=2, description="Logic, sets, relations and graphs.")

        for student, course in [("student.mona", css404), ("student.mona", css301),
                                ("student.karim", css404), ("student.layla", mth201)]:
            Enrollment.objects.create(student=users[student], course=course)

        for course, title, filename in [(css404, "Lecture 3 - Input Validation", "lecture3.pdf"),
                                        (css404, "Lecture 7 - Secure File Handling", "lecture7.pdf"),
                                        (css301, "Lecture 1 - Relational Model", "db_lecture1.pdf")]:
            upload = SimpleUploadedFile(filename, demo_pdf(title), content_type="application/pdf")
            Material.objects.create(course=course, title=title, uploaded_by=course.instructor,
                                    **files.promote_upload(upload, "materials"))

        now = timezone.now()
        lab = Assignment.objects.create(course=css404, title="Input Validation Lab", max_points=50,
                                        due_at=now + timedelta(days=7),
                                        instructions="Write allow-list validators for the registration form.")
        Assignment.objects.create(course=css404, title="STRIDE Threat Model", max_points=100,
                                  due_at=now + timedelta(days=14),
                                  instructions="Model the threats of a small web application using STRIDE.")
        Assignment.objects.create(course=css301, title="ER Diagram", max_points=20, due_at=now + timedelta(days=10),
                                  instructions="Draw the ER diagram for a library system.")
        Assignment.objects.create(course=mth201, title="Problem Set 1", max_points=30, due_at=now + timedelta(days=5),
                                  instructions="Solve problems 1-10 from chapter 1.")

        upload = SimpleUploadedFile("mona_lab.pdf", demo_pdf("Mona - Input Validation Lab"),
                                    content_type="application/pdf")
        Submission.objects.create(assignment=lab, student=users["student.mona"], grade=45,
                                  feedback="Good allow lists. Add a byte-length check for names.",
                                  graded_by=users["dr.sara"], graded_at=now,
                                  **files.promote_upload(upload, "submissions"))
