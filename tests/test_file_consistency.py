"""M3-03 regressions for private files and database commit boundaries."""
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from io import StringIO
from pathlib import Path
from threading import Event
from unittest.mock import patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, OperationalError, connection, connections, transaction
from django.test import TransactionTestCase
from django.urls import reverse
from django.utils import timezone
from psycopg.errors import ForeignKeyViolation

from assignments.models import Assignment, Submission
from courses.models import Course, Material
from security.files import private_storage_lock, read_verified, store_upload
from security.models import SecurityEvent

from .base import pdf_upload
from .test_submission_concurrency import SubmissionFixtures


class FileConsistencyTests(SubmissionFixtures, TransactionTestCase):
    def material(self):
        return Material.objects.create(
            course=self.course, title="Handout", uploaded_by=self.teacher,
            **store_upload(pdf_upload("handout.pdf"), "materials"),
        )

    def test_material_insert_failure_cleans_promoted_upload(self):
        client = self.client_for(self.teacher, raise_request_exception=False)
        with patch.object(Material.objects, "create", side_effect=IntegrityError("Fixture write failure")):
            response = client.post(reverse("courses:material_upload", args=[self.course.pk]), {
                "title": "Handout", "file": pdf_upload("handout.pdf"),
            })
        self.assertEqual(response.status_code, 500)
        self.assertFalse(Material.objects.exists())
        self.assertEqual(list(self.root.glob("materials/*")), [])
        self.assertEqual(list((self.root / "tmp").iterdir()), [])
        self.assertFalse(SecurityEvent.objects.filter(event_type="file_uploaded").exists())

    def test_replacement_save_failure_preserves_original_file_and_row(self):
        original = self.seed_submission()
        client = self.client_for(self.student, raise_request_exception=False)
        save = Submission.save

        def save_then_fail(instance, *args, **kwargs):
            save(instance, *args, **kwargs)
            raise IntegrityError("Fixture write failure")

        with patch.object(Submission, "save", autospec=True, side_effect=save_then_fail):
            response = self.submit(client, "replacement.pdf")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(self.assert_one_submission_file("original.pdf").stored_name, original.stored_name)
        self.assertFalse(SecurityEvent.objects.filter(event_type="file_uploaded").exists())

    def test_failed_promotion_preserves_original_file(self):
        self.seed_submission()
        client = self.client_for(self.student, raise_request_exception=False)
        with patch("security.files.os.link", side_effect=PermissionError("Fixture link failure")):
            response = self.submit(client, "replacement.pdf")
        self.assertEqual(response.status_code, 500)
        self.assert_one_submission_file("original.pdf")

    def test_promotion_collision_does_not_overwrite_an_existing_file(self):
        original = self.seed_submission()
        client = self.client_for(self.student, raise_request_exception=False)
        with patch("security.files.uuid.uuid4") as uuid:
            uuid.return_value.hex = Path(original.stored_name).stem
            response = self.submit(client, "replacement.pdf")
        self.assertEqual(response.status_code, 500)
        self.assert_one_submission_file("original.pdf")

    def test_commit_rejection_cleans_the_promoted_file(self):
        self.seed_submission()
        client = self.client_for(self.student, raise_request_exception=False)

        def reject_commit():
            raise IntegrityError("Fixture deferred constraint rejection") from ForeignKeyViolation()

        with patch.object(connection, "commit", side_effect=reject_commit):
            response = self.submit(client, "replacement.pdf")
        self.assertEqual(response.status_code, 500)
        self.assert_one_submission_file("original.pdf")

    def test_cleanup_runs_after_commit_and_failures_keep_successful_replacement(self):
        original = self.seed_submission()
        original_path = self.root / "submissions" / original.stored_name
        client = self.client_for(self.student)

        def fail_cleanup(folder, name):
            self.assertFalse(connection.in_atomic_block)
            self.assertNotEqual(Submission.objects.get(pk=original.pk).stored_name, name)
            self.assertTrue(original_path.is_file())
            raise PermissionError("Fixture cleanup failure")

        with patch("security.files.delete_stored", side_effect=fail_cleanup), self.assertLogs("security.files"):
            response = self.submit(client, "replacement.pdf")
        self.assertEqual(response.status_code, 302)
        stored = Submission.objects.get(pk=original.pk)
        self.assertEqual(stored.original_name, "replacement.pdf")
        self.assertTrue(read_verified("submissions", stored.stored_name, stored.sha256))
        self.assertTrue(original_path.is_file())
        self.assertTrue(SecurityEvent.objects.filter(event_type="file_uploaded").exists())

    def test_lost_commit_acknowledgement_never_unlinks_a_referenced_upload(self):
        original = self.seed_submission()
        client = self.client_for(self.student, raise_request_exception=False)
        commit = connection.commit

        def commit_then_lose_acknowledgement():
            commit()
            raise OperationalError("Fixture lost commit acknowledgement")

        with patch.object(connection, "commit", side_effect=commit_then_lose_acknowledgement):
            response = self.submit(client, "replacement.pdf")
        self.assertEqual(response.status_code, 500)
        stored = Submission.objects.get(pk=original.pk)
        self.assertEqual(stored.original_name, "replacement.pdf")
        self.assertTrue(read_verified("submissions", stored.stored_name, stored.sha256))
        self.assertTrue((self.root / "submissions" / original.stored_name).is_file())

    def test_deletions_keep_files_on_rollback_and_remove_them_after_commit(self):
        client = self.client_for(self.teacher, raise_request_exception=False)
        material = self.material()
        submission = self.seed_submission()
        material_path = self.root / "materials" / material.stored_name
        submission_path = self.root / "submissions" / submission.stored_name
        cases = (
            (Material, material.pk, reverse("courses:material_delete", args=[material.pk]), [material_path]),
            (Assignment, self.assignment.pk, reverse("assignments:delete", args=[self.assignment.pk]),
             [submission_path]),
            (Course, self.course.pk, reverse("courses:course_delete", args=[self.course.pk]),
             [material_path, submission_path]),
        )
        for model, pk, url, paths in cases:
            with self.subTest(model=model.__name__):
                delete = model.delete

                def delete_then_fail(instance, *args, **kwargs):
                    delete(instance, *args, **kwargs)
                    raise IntegrityError("Fixture delete failure")

                with patch.object(model, "delete", autospec=True, side_effect=delete_then_fail):
                    self.assertEqual(client.post(url).status_code, 500)
                self.assertTrue(model.objects.filter(pk=pk).exists())
                self.assertTrue(all(path.is_file() for path in paths))
        self.assertFalse(SecurityEvent.objects.filter(event_type__in=[
            "course_changed", "assignment_changed", "file_deleted",
        ]).exists())
        for model, pk, url, paths in cases[:2]:
            self.assertEqual(client.post(url).status_code, 302)
            self.assertFalse(model.objects.filter(pk=pk).exists())
            self.assertTrue(all(not path.exists() for path in paths))
        self.assignment = Assignment.objects.create(
            course=self.course, title="Cascade assignment", instructions="Fictional instructions",
            due_at=timezone.now() + timedelta(days=1),
        )
        material, submission = self.material(), self.seed_submission()
        self.assertEqual(client.post(reverse("courses:course_delete", args=[self.course.pk])).status_code, 302)
        self.assertFalse((self.root / "materials" / material.stored_name).exists())
        self.assertFalse((self.root / "submissions" / submission.stored_name).exists())
        self.assertFalse(Submission.objects.exists())
        self.assertFalse(Material.objects.exists())

    def test_reconciliation_preserves_references_and_requires_writer_exclusion(self):
        material = self.material()
        submission = self.seed_submission()
        referenced = self.root / "materials" / material.stored_name
        (self.root / "submissions" / submission.stored_name).unlink()
        orphan = self.root / "materials" / store_upload(pdf_upload("orphan.pdf"), "materials")["stored_name"]
        recent = self.root / "materials" / store_upload(pdf_upload("recent.pdf"), "materials")["stored_name"]
        stale = self.root / "tmp" / "tmpold_fixture.part"
        stale.touch(mode=0o600)
        stale.write_bytes(b"fictional staging residue")
        link = self.root / "tmp" / "tmplink_fixture.part"
        link.symlink_to(referenced)
        old = time.time() - 7200
        for path in (referenced, orphan, stale):
            os.utime(path, (old, old))

        output = StringIO()
        call_command("reconcile_private_files", stdout=output)
        self.assertIn("1 missing referenced files", output.getvalue())
        self.assertIn("Dry run", output.getvalue())
        self.assertIn("Skipped 1 unsafe storage entries", output.getvalue())
        self.assertNotIn(orphan.name, output.getvalue())
        self.assertTrue(orphan.exists() and stale.exists())
        with private_storage_lock():
            with self.assertRaisesMessage(CommandError, "writers are still active"):
                call_command("reconcile_private_files", apply=True)
        self.assertTrue(orphan.exists() and stale.exists())
        call_command("reconcile_private_files", apply=True, stdout=StringIO())
        self.assertFalse(orphan.exists() or stale.exists())
        self.assertTrue(referenced.exists() and recent.exists() and link.is_symlink())

    def test_reconciliation_refuses_live_database_writers(self):
        acquired, release = Event(), Event()

        def hold_write_lock():
            try:
                with transaction.atomic(), connection.cursor() as cursor:
                    cursor.execute("LOCK TABLE courses_material IN ROW EXCLUSIVE MODE")
                    acquired.set()
                    if not release.wait(timeout=8):
                        raise TimeoutError("Reconciliation test did not release PostgreSQL lock")
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(hold_write_lock)
            try:
                self.assertTrue(acquired.wait(timeout=4))
                with self.assertRaisesMessage(CommandError, "still being written"):
                    call_command("reconcile_private_files", apply=True)
            finally:
                release.set()
            future.result(timeout=10)
