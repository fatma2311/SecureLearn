"""M3-02 and M3-05 regressions with independent PostgreSQL writers."""
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from queue import Queue
from threading import Barrier, Event
from unittest.mock import patch

from django.contrib.messages import get_messages
from django.db import connection, connections
from django.test import Client, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import User
from assignments.forms import AssignmentForm, GradeForm
from assignments.models import Assignment, Submission
from courses.models import Course, Enrollment
from security.files import StagedUpload, read_verified, staged_upload, store_upload
from security.models import SecurityEvent

from .base import pdf_upload


class SubmissionFixtures:
    def setUp(self):
        super().setUp()
        storage = tempfile.TemporaryDirectory(prefix="securelearn-file-test-")
        self.addCleanup(storage.cleanup)
        self.root = Path(storage.name)
        temporary = self.root / "tmp"
        temporary.mkdir(mode=0o700)
        storage_settings = override_settings(
            PRIVATE_STORAGE_ROOT=self.root, FILE_UPLOAD_TEMP_DIR=temporary, SECURE_SSL_REDIRECT=False,
        )
        storage_settings.enable()
        self.addCleanup(storage_settings.disable)
        self.teacher = User.objects.create(username="write.teacher", role=User.ROLE_INSTRUCTOR)
        self.student = User.objects.create(username="write.student")
        self.course = Course.objects.create(code="WRT101", title="Writing course", instructor=self.teacher)
        Enrollment.objects.create(course=self.course, student=self.student)
        self.assignment = Assignment.objects.create(
            course=self.course, title="Writing assignment", instructions="Fictional instructions",
            due_at=timezone.now() + timedelta(days=1),
        )

    def client_for(self, user, **kwargs):
        client = Client(**kwargs)
        client.force_login(user)
        session = client.session
        session["login_time"] = int(time.time()) - 1
        session.save()
        return client

    def submit(self, client, name):
        return client.post(reverse("assignments:submit", args=[self.assignment.pk]),
                           {"file": pdf_upload(name, text=name)})

    def seed_submission(self, **extra):
        return Submission.objects.create(
            assignment=self.assignment, student=self.student,
            **store_upload(pdf_upload("original.pdf"), "submissions"), **extra,
        )

    def edit_maximum(self, client, maximum):
        return client.post(reverse("assignments:edit", args=[self.assignment.pk]), {
            "title": self.assignment.title, "instructions": self.assignment.instructions,
            "due_at": (timezone.now() + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M"),
            "max_points": maximum,
        })

    def assert_one_submission_file(self, expected_name):
        stored = Submission.objects.get(assignment=self.assignment)
        self.assertEqual(stored.original_name, expected_name)
        self.assertEqual({path.name for path in (self.root / "submissions").iterdir()}, {stored.stored_name})
        self.assertTrue(read_verified("submissions", stored.stored_name, stored.sha256).startswith(b"%PDF-"))
        self.assertEqual(list((self.root / "tmp").iterdir()), [])
        return stored


class SubmissionConcurrencyTests(SubmissionFixtures, TransactionTestCase):
    def backend_pid(self):
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_backend_pid()")
            return cursor.fetchone()[0]

    @contextmanager
    def contender(self, action):
        ready = Queue(maxsize=1)

        def worker():
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SET lock_timeout = '8s'")
                    cursor.execute("SET statement_timeout = '10s'")
                ready.put_nowait(self.backend_pid())
                return action()
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(worker)
            pid = ready.get(timeout=4)
            self.assertNotEqual(pid, self.backend_pid())
            yield pid, future

    def await_blocked(self, contender_pid):
        holder = self.backend_pid()
        deadline = time.monotonic() + 4
        pause = Event()
        while time.monotonic() < deadline:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_blocking_pids(%s)", [contender_pid])
                if holder in cursor.fetchone()[0]:
                    return
            pause.wait(0.01)
        self.fail("PostgreSQL did not observe the expected blocked writer")

    def competing_uploads(self):
        winner, loser = self.client_for(self.student), self.client_for(self.student)
        scans_done = Barrier(2, timeout=4)
        winner_locked = Event()
        promote = StagedUpload.promote
        contender_pid = None

        @contextmanager
        def pause_after_scan(file, folder):
            self.assertFalse(connection.in_atomic_block)
            with staged_upload(file, folder) as staged:
                scans_done.wait()
                if file.name == "loser.pdf":
                    self.assertTrue(winner_locked.wait(timeout=4))
                yield staged

        def wait_before_promote(staged):
            self.assertEqual(staged.metadata["original_name"], "winner.pdf")
            winner_locked.set()
            self.await_blocked(contender_pid)
            return promote(staged)

        with patch("assignments.views.staged_upload", pause_after_scan), patch.object(
            StagedUpload, "promote", wait_before_promote,
        ):
            with self.contender(lambda: self.submit(loser, "loser.pdf")) as (contender_pid, future):
                self.assertEqual(self.submit(winner, "winner.pdf").status_code, 302)
                rejected = future.result(timeout=10)
        self.assertTrue(any("changed during the upload" in str(message)
                            for message in get_messages(rejected.wsgi_request)))
        self.assert_one_submission_file("winner.pdf")

    def test_competing_first_submissions_leave_one_row_and_one_file(self):
        self.competing_uploads()

    def test_competing_replacements_leave_one_file(self):
        self.seed_submission()
        self.competing_uploads()

    def test_grade_wins_while_replacement_is_waiting(self):
        original = self.seed_submission()
        grader, uploader = self.client_for(self.teacher), self.client_for(self.student)
        url = reverse("assignments:grade", args=[original.pk])
        revision = grader.get(url).context["revision"]
        scan_ready, grade_locked = Event(), Event()
        contender_pid = None
        validate = GradeForm.is_valid

        @contextmanager
        def pause_after_scan(file, folder):
            with staged_upload(file, folder) as staged:
                scan_ready.set()
                self.assertTrue(grade_locked.wait(timeout=4))
                yield staged

        def pause_grade(form):
            grade_locked.set()
            self.await_blocked(contender_pid)
            return validate(form)

        with patch("assignments.views.staged_upload", pause_after_scan), patch.object(GradeForm, "is_valid", pause_grade):
            with self.contender(lambda: self.submit(uploader, "replacement.pdf")) as (contender_pid, future):
                self.assertTrue(scan_ready.wait(timeout=4))
                response = grader.post(url, {"grade": 80, "revision": revision})
                self.assertEqual(response.status_code, 302)
                rejected = future.result(timeout=10)
        self.assertTrue(any("already been graded" in str(message)
                            for message in get_messages(rejected.wsgi_request)))
        stored = self.assert_one_submission_file("original.pdf")
        self.assertEqual(stored.grade, 80)
        self.assertEqual(stored.submitted_at, original.submitted_at)
        self.assertEqual(stored.sha256, original.sha256)

    def test_replacement_wins_before_waiting_grade(self):
        original = self.seed_submission()
        grader, uploader = self.client_for(self.teacher), self.client_for(self.student)
        url = reverse("assignments:grade", args=[original.pk])
        revision = grader.get(url).context["revision"]
        upload_locked = Event()
        promote = StagedUpload.promote
        contender_pid = None

        def attempt_grade():
            self.assertTrue(upload_locked.wait(timeout=4))
            return grader.post(url, {"grade": 80, "revision": revision})

        def wait_before_promote(staged):
            upload_locked.set()
            self.await_blocked(contender_pid)
            return promote(staged)

        with patch.object(StagedUpload, "promote", wait_before_promote):
            with self.contender(attempt_grade) as (contender_pid, future):
                self.assertEqual(self.submit(uploader, "replacement.pdf").status_code, 302)
                rejected = future.result(timeout=10)
        self.assertContains(rejected, "invalid or out of date")
        self.assertIsNone(self.assert_one_submission_file("replacement.pdf").grade)

    def test_grading_and_maximum_edits_serialize_in_both_orders(self):
        for grade_first in (True, False):
            with self.subTest(grade_first=grade_first):
                if grade_first:
                    submission = self.seed_submission()
                else:
                    Submission.objects.filter(pk=submission.pk).update(grade=None, graded_at=None, graded_by=None)
                    submission.refresh_from_db()
                grader, editor = self.client_for(self.teacher), self.client_for(self.teacher)
                url = reverse("assignments:grade", args=[submission.pk])
                revision = grader.get(url).context["revision"]
                winner_locked = Event()
                primary_form = GradeForm if grade_first else AssignmentForm
                validate = primary_form.is_valid
                contender_pid = None

                def grade():
                    return grader.post(url, {"grade": 80, "revision": revision})

                def edit():
                    return self.edit_maximum(editor, 50)

                def loser():
                    self.assertTrue(winner_locked.wait(timeout=4))
                    return edit() if grade_first else grade()

                def wait_under_lock(form):
                    winner_locked.set()
                    self.await_blocked(contender_pid)
                    return validate(form)

                with patch.object(primary_form, "is_valid", wait_under_lock):
                    with self.contender(loser) as (contender_pid, future):
                        response = grade() if grade_first else edit()
                        self.assertEqual(response.status_code, 302)
                        rejected = future.result(timeout=10)
                field = "max_points" if grade_first else "grade"
                self.assertIn(field, rejected.context["form"].errors)
                submission.refresh_from_db()
                self.assignment.refresh_from_db()
                self.assertEqual((submission.grade, self.assignment.max_points),
                                 (80, 100) if grade_first else (None, 50))


class SubmissionRevalidationTests(SubmissionFixtures, TransactionTestCase):
    def test_deadline_enrollment_account_and_deleted_assignment_rechecked_after_scan(self):
        for change, status in (
            ("deadline", 302), ("enrollment", 403), ("inactive", 403), ("role", 403), ("deleted", 404),
        ):
            with self.subTest(change=change):
                uploader = self.client_for(self.student)
                scan_started = False

                @contextmanager
                def change_after_scan(file, folder):
                    nonlocal scan_started
                    scan_started = True
                    self.assertFalse(connection.in_atomic_block)
                    with staged_upload(file, folder) as staged:
                        if change == "deadline":
                            Assignment.objects.filter(pk=self.assignment.pk).update(due_at=timezone.now())
                        elif change == "enrollment":
                            Enrollment.objects.filter(course=self.course, student=self.student).delete()
                        elif change == "inactive":
                            User.objects.filter(pk=self.student.pk).update(is_active=False)
                        elif change == "role":
                            User.objects.filter(pk=self.student.pk).update(role=User.ROLE_INSTRUCTOR)
                        else:
                            Assignment.objects.filter(pk=self.assignment.pk).delete()
                        yield staged

                with patch("assignments.views.staged_upload", change_after_scan):
                    response = self.submit(uploader, "work.pdf")
                self.assertTrue(scan_started, "The account reached the post-scan revalidation path")
                self.assertEqual(response.status_code, status)
                self.assertFalse(Submission.objects.filter(assignment_id=self.assignment.pk).exists())
                self.assertFalse(SecurityEvent.objects.filter(event_type="file_uploaded").exists())
                self.assertEqual(list((self.root / "tmp").iterdir()), [])
                self.assertEqual(list(self.root.glob("submissions/*")), [])
                Assignment.objects.filter(pk=self.assignment.pk).update(
                    due_at=timezone.now() + timedelta(days=1),
                )
                Enrollment.objects.get_or_create(course=self.course, student=self.student)
                User.objects.filter(pk=self.student.pk).update(is_active=True, role=User.ROLE_STUDENT)

    def test_invalid_mismatched_and_stale_grade_tokens(self):
        original = self.seed_submission()
        second_student = User.objects.create(username="write.other")
        other = Submission.objects.create(
            assignment=self.assignment, student=second_student,
            **store_upload(pdf_upload("other.pdf"), "submissions"),
        )
        grader = self.client_for(self.teacher)
        url = reverse("assignments:grade", args=[original.pk])
        revision = grader.get(url).context["revision"]
        wrong = grader.get(reverse("assignments:grade", args=[other.pk])).context["revision"]
        for token in ("", revision + "bad", wrong):
            response = grader.post(url, {"grade": 80, "revision": token})
            self.assertContains(response, "invalid or out of date")
        self.assertEqual(grader.post(url, {"grade": 80, "revision": revision}).status_code, 302)
        self.assertContains(grader.post(url, {"grade": 60, "revision": revision}), "invalid or out of date")
        original.refresh_from_db()
        self.assertEqual(original.grade, 80)
        self.assertEqual(SecurityEvent.objects.filter(event_type="grade_saved").count(), 1)

    def test_maximum_reduction_below_existing_grade_is_rejected(self):
        self.seed_submission(grade=85)
        client = self.client_for(self.teacher)
        self.assertIn("max_points", self.edit_maximum(client, 50).context["form"].errors)
        self.assignment.refresh_from_db()
        self.assertEqual(self.assignment.max_points, 100)
        self.assertEqual(self.edit_maximum(client, 85).status_code, 302)
        self.assignment.refresh_from_db()
        self.assertEqual(self.assignment.max_points, 85)
