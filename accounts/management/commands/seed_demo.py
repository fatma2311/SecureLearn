"""
python manage.py seed_demo
Creates the FICTIONAL demonstration data listed in README.txt. All names, IDs and phone numbers
are invented (the assignment forbids real personal data).

Demo files are passed through the same store_upload() checks as real uploads, so the
seeded data is stored exactly like user data (random names, private folder, SHA-256).
"""
from datetime import timedelta

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from accounts.models import User
from assignments.models import Assignment, Submission
from courses.models import Course, Enrollment, Material
from security.files import store_upload


# (username, first, last, role, fictional national ID, fictional phone, fixed demo MFA secret)
DEMO_USERS = [
    ("admin.demo", "Hana", "Fathy", User.ROLE_ADMIN, "29001010100011", "+201000000001",
     "BVV3UQHCAEQD6UFRGY5YMVDRN22W45O2"),
    ("dr.sara", "Sara", "Nabil", User.ROLE_INSTRUCTOR, "28505050100022", "+201000000002",
     "YUTEOSQHRMJYKRUD2WIF6GMOSQOS2LKE"),
    ("dr.omar", "Omar", "Saleh", User.ROLE_INSTRUCTOR, "28212120100033", "+201000000003",
     "YVXRLWKNLMXSHFNTKPK2WQG3G76W2I2Q"),
    ("student.mona", "Mona", "Adel", User.ROLE_STUDENT, "30303030100044", "+201000000004", ""),
    ("student.karim", "Karim", "Hassan", User.ROLE_STUDENT, "30404040100055", "+201000000005", ""),
    ("student.layla", "Layla", "Mostafa", User.ROLE_STUDENT, "30505050100066", "", ""),
]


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

    @transaction.atomic
    def handle(self, *args, **options):
        from django.conf import settings

        if not settings.DEMO_TOOLS_ENABLED:
            raise CommandError(
                "Demo tools are disabled. Set DEMO_TOOLS_ENABLED=True to enable."
            )
        if not settings.DEMO_PASSWORD:
            raise CommandError(
                "DEMO_PASSWORD must be set to enable demo account creation."
            )

        demo_password = settings.DEMO_PASSWORD
        if User.objects.filter(username="admin.demo").exists():
            self.stdout.write("Demo data already exists - nothing to do.")
            return

        users = {}
        for username, first, last, role, national_id, phone, mfa_secret in DEMO_USERS:
            user = User(username=username, first_name=first, last_name=last, role=role,
                        email=f"{username}@securelearn.local")
            user.set_password(demo_password)
            user.set_national_id(national_id)
            user.set_phone(phone)
            if mfa_secret:
                user.set_mfa_secret(mfa_secret)
                user.mfa_enabled = True
            user.save()
            users[username] = user

        pending = User(username="pending.instructor", first_name="Tarek", last_name="Ibrahim",
                       role=User.ROLE_INSTRUCTOR, email="pending.instructor@securelearn.local", is_active=False)
        pending.set_password(demo_password)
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
                                    **store_upload(upload, "materials"))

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
                                  **store_upload(upload, "submissions"))

        self.stdout.write(self.style.SUCCESS(
            "Demo data created successfully. Demo passwords are configured securely."
        ))
