"""M3-04 regression tests for seat allocation and enrollment locking."""
import time
from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from threading import Event
from unittest.mock import patch

from django.contrib.messages import get_messages
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection, connections, transaction
from django.test import Client, TransactionTestCase, override_settings
from django.urls import reverse

from accounts.models import User
from courses.enrollment import EnrollmentRejected, add_enrollments, courses_for_update
from courses.models import Course, Enrollment
from security.csv_import import parse_enrollment_csv

from .base import SecureLearnTestCase


def bulk_upload(rows):
    csv = "username,course_code\n" + "\n".join(rows) + "\n"
    return {"file": SimpleUploadedFile("enroll.csv", csv.encode(), content_type="text/csv")}


def edit_capacity(client, course, capacity):
    return client.post(reverse("courses:course_edit", args=[course.pk]), {
        "code": course.code, "title": course.title, "max_students": capacity, "is_published": "on",
    })


class EnrollmentCapacityTests(SecureLearnTestCase):
    def test_bulk_rejects_whole_batch_when_a_later_course_is_full(self):
        self.css404.max_students = 1
        self.css404.save(update_fields=["max_students"])
        self.login_as(self.admin)
        response = self.client.post(reverse("security:bulk_enroll"), bulk_upload([
            "karim,MTH201", "karim,CSS404",
        ]), follow=True)
        self.assertContains(response, "Course CSS404 is full.")
        self.assertFalse(Enrollment.objects.filter(student=self.karim).exists())
        self.assertFalse(self.events("bulk_enroll").exists())
        self.assertTrue(self.events("invalid_input").exists())

    def test_duplicates_are_no_ops_even_when_course_is_full(self):
        self.css404.max_students = 1
        self.css404.save(update_fields=["max_students"])
        self.login_as(self.admin)
        response = self.client.post(reverse("security:bulk_enroll"), bulk_upload([
            "mona,CSS404", "mona,CSS404", "karim,MTH201", "karim,MTH201",
        ]), follow=True)
        self.assertContains(response, "1 new enrollments created (3 duplicate rows skipped).")
        self.assertEqual(self.css404.enrollments.count(), 1)
        self.assertEqual(self.mth201.enrollments.count(), 1)
        self.login_as(self.mona)
        response = self.client.post(reverse("courses:enroll", args=[self.css404.pk]), follow=True)
        self.assertContains(response, "You are already enrolled.")
        self.assertFalse(self.events("enrollment_changed").exists())

    def test_bulk_staging_allows_unpublished_course_but_self_enrollment_does_not(self):
        self.mth201.is_published = False
        self.mth201.save(update_fields=["is_published"])
        self.login_as(self.karim)
        self.assertEqual(self.client.post(reverse("courses:enroll", args=[self.mth201.pk])).status_code, 404)
        self.login_as(self.admin)
        response = self.client.post(reverse("security:bulk_enroll"), bulk_upload(["karim,MTH201"]))
        self.assertRedirects(response, reverse("security:enrollments"))
        self.assertTrue(self.mth201.is_enrolled(self.karim))

    def test_bulk_revalidates_students_after_csv_lookup(self):
        self.login_as(self.admin)
        for changes in ({"is_active": False}, {"role": User.ROLE_INSTRUCTOR}):
            with self.subTest(changes=changes):
                User.objects.filter(pk=self.karim.pk).update(is_active=True, role=User.ROLE_STUDENT)

                def resolve_then_change(upload):
                    pairs = parse_enrollment_csv(upload)
                    User.objects.filter(pk=self.karim.pk).update(**changes)
                    return pairs

                with patch("security.views.parse_enrollment_csv", side_effect=resolve_then_change):
                    response = self.client.post(reverse("security:bulk_enroll"), bulk_upload([
                        "mona,MTH201", "karim,CSS404",
                    ]), follow=True)
                self.assertContains(response, "no longer eligible")
                self.assertFalse(self.mth201.is_enrolled(self.mona))
                self.assertFalse(self.css404.is_enrolled(self.karim))
        self.assertFalse(self.events("bulk_enroll").exists())

    def test_self_enrollment_revalidates_current_student_role(self):
        self.login_as(self.karim)
        original_add = add_enrollments

        def change_then_add(*args, **kwargs):
            User.objects.filter(pk=self.karim.pk).update(role=User.ROLE_INSTRUCTOR)
            return original_add(*args, **kwargs)

        with patch("courses.views.add_enrollments", side_effect=change_then_add):
            response = self.client.post(reverse("courses:enroll", args=[self.css404.pk]))
        self.assertIn("A student is no longer eligible for enrollment.",
                      list(map(str, get_messages(response.wsgi_request))))
        self.assertFalse(self.css404.is_enrolled(self.karim))

    def test_course_edit_preserves_object_authorization_and_denial_audit(self):
        self.login_as(self.omar)
        response = edit_capacity(self.client, self.css404, 1)
        self.assertEqual(response.status_code, 403)
        self.assertTrue(self.events("access_denied").exists())
        capacity = Course.objects.values_list("max_students", flat=True).get(pk=self.css404.pk)
        self.assertEqual(capacity, self.css404.max_students)

    def test_existing_overcapacity_allows_increase_and_removal_but_blocks_new_seats(self):
        extra = User.objects.create(username="capacity.extra")
        for student in (self.karim, extra):
            Enrollment.objects.create(student=student, course=self.css404)
        self.css404.max_students = 1
        self.css404.save(update_fields=["max_students"])
        self.login_as(self.sara)
        self.assertEqual(edit_capacity(self.client, self.css404, 2).status_code, 302)
        self.css404.refresh_from_db()
        self.assertEqual((self.css404.max_students, self.css404.enrollments.count()), (2, 3))
        response = edit_capacity(self.client, self.css404, 1)
        self.assertIn("max_students", response.context["form"].errors)
        candidate = User.objects.create(username="capacity.candidate")
        self.login_as(candidate)
        self.assertContains(self.client.post(reverse("courses:enroll", args=[self.css404.pk]), follow=True),
                            "This course is full.")
        self.login_as(self.karim)
        self.client.post(reverse("courses:unenroll", args=[self.css404.pk]))
        self.assertFalse(self.css404.is_enrolled(self.karim))
        self.login_as(self.admin)
        remaining = Enrollment.objects.get(course=self.css404, student=extra)
        self.client.post(reverse("security:enrollment_remove", args=[remaining.pk]))
        self.assertEqual(self.css404.enrollments.count(), 1)

    def test_only_unique_enrollment_violation_is_treated_as_duplicate(self):
        existing = Enrollment.objects.get(student=self.mona, course=self.css404)
        create = Enrollment.objects.create
        with patch.object(Enrollment.objects, "create", side_effect=lambda **kwargs: create(
            student_id=existing.student_id, course_id=existing.course_id,
        )):
            self.assertEqual(add_enrollments([(self.karim.pk, self.css404.pk)]), (0, 1))
        self.assertEqual(self.css404.enrollments.count(), 1)

    def test_unrelated_integrity_failures_roll_back_and_emit_no_success(self):
        create = Enrollment.objects.create
        existing = Enrollment.objects.get(student=self.mona, course=self.css404)
        self.client.raise_request_exception = False
        for values in ({"student_id": None}, {"pk": existing.pk}):
            with self.subTest(values=values):
                def create_then_fail(**kwargs):
                    if kwargs["course_id"] == self.css404.pk:
                        kwargs.update(values)
                    return create(**kwargs)

                with patch.object(Enrollment.objects, "create", side_effect=create_then_fail):
                    self.login_as(self.karim)
                    response = self.client.post(reverse("courses:enroll", args=[self.css404.pk]))
                    self.assertEqual(response.status_code, 500)
                    self.assertEqual(list(get_messages(response.wsgi_request)), [])
                    self.login_as(self.admin)
                    response = self.client.post(reverse("security:bulk_enroll"), bulk_upload([
                        "karim,MTH201", "karim,CSS404",
                    ]))
                    self.assertEqual(response.status_code, 500)
                    self.assertEqual(list(get_messages(response.wsgi_request)), [])
                self.assertFalse(Enrollment.objects.filter(student=self.karim).exists())
                self.assertFalse(self.events("enrollment_changed").exists())
                self.assertFalse(self.events("bulk_enroll").exists())


@override_settings(SECURE_SSL_REDIRECT=False)
class EnrollmentLockingTests(TransactionTestCase):
    def setUp(self):
        self.instructor = User.objects.create(username="locking.teacher", role=User.ROLE_INSTRUCTOR)
        self.first = User.objects.create(username="locking.first")
        self.second = User.objects.create(username="locking.second")
        self.third = User.objects.create(username="locking.third")
        self.course = Course.objects.create(
            code="LCK101", title="Locking course", instructor=self.instructor, max_students=2,
        )

    def run_with_blocked_contender(self, held_course, winner, contender):
        """Observe a real PostgreSQL lock wait before allowing the winner to commit."""
        ready = Queue(maxsize=1)
        poll = Event()

        def run_contender():
            worker_connection = connections["default"]
            try:
                with worker_connection.cursor() as cursor:
                    cursor.execute("SET lock_timeout = '8s'")
                    cursor.execute("SELECT pg_backend_pid()")
                    ready.put_nowait(cursor.fetchone()[0])
                return contender()
            finally:
                worker_connection.close()

        with ThreadPoolExecutor(max_workers=1) as pool:
            with transaction.atomic():
                courses_for_update().get(pk=held_course.pk)
                with connection.cursor() as cursor:
                    cursor.execute("SELECT pg_backend_pid()")
                    holder_pid = cursor.fetchone()[0]
                future = pool.submit(run_contender)
                contender_pid = ready.get(timeout=4)
                self.assertNotEqual(holder_pid, contender_pid)
                deadline = time.monotonic() + 4
                while True:
                    if future.done():
                        self.fail(f"Contender completed before the lock was released: {future.result()!r}")
                    with connection.cursor() as cursor:
                        cursor.execute("SELECT pg_blocking_pids(%s)", [contender_pid])
                        if holder_pid in cursor.fetchone()[0]:
                            break
                    if time.monotonic() >= deadline:
                        self.fail("Contender never blocked on the course lock")
                    poll.wait(0.01)
                winner_result = winner()
            return winner_result, future.result(timeout=10)

    def rejected_if_full(self, student, *, require_published=True):
        try:
            add_enrollments([(student.pk, self.course.pk)], require_published=require_published)
        except EnrollmentRejected as error:
            return str(error)
        return None

    def instructor_client(self):
        client = Client()
        client.force_login(self.instructor)
        session = client.session
        session["login_time"] = time.time()
        session.save()
        return client

    def test_two_self_enrollments_compete_for_the_last_seat(self):
        Enrollment.objects.create(student=self.first, course=self.course)
        result, rejection = self.run_with_blocked_contender(
            self.course,
            lambda: add_enrollments([(self.second.pk, self.course.pk)], require_published=True),
            lambda: self.rejected_if_full(self.third),
        )
        self.assertEqual(result, (1, 0))
        self.assertEqual(rejection, "This course is full.")
        self.assertEqual(set(self.course.enrollments.values_list("student_id", flat=True)),
                         {self.first.pk, self.second.pk})

    def test_bulk_and_self_enrollment_compete_for_the_last_seat(self):
        Enrollment.objects.create(student=self.first, course=self.course)
        result, rejection = self.run_with_blocked_contender(
            self.course,
            lambda: add_enrollments([(self.second.pk, self.course.pk)], require_published=True),
            lambda: self.rejected_if_full(self.third, require_published=False),
        )
        self.assertEqual(result, (1, 0))
        self.assertEqual(rejection, "Course LCK101 is full.")
        self.assertEqual(self.course.enrollments.count(), 2)

    def test_capacity_edit_wins_before_waiting_enrollment(self):
        Enrollment.objects.create(student=self.first, course=self.course)
        client = self.instructor_client()
        response, rejection = self.run_with_blocked_contender(
            self.course,
            lambda: edit_capacity(client, self.course, 1),
            lambda: self.rejected_if_full(self.second),
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(rejection, "This course is full.")
        self.course.refresh_from_db()
        self.assertEqual((self.course.max_students, self.course.enrollments.count()), (1, 1))

    def test_enrollment_wins_before_waiting_capacity_edit(self):
        Enrollment.objects.create(student=self.first, course=self.course)
        client = self.instructor_client()

        def attempt_edit():
            response = edit_capacity(client, self.course, 1)
            return response.status_code, tuple(response.context["form"].errors)

        result, response = self.run_with_blocked_contender(
            self.course,
            lambda: add_enrollments([(self.second.pk, self.course.pk)], require_published=True),
            attempt_edit,
        )
        self.assertEqual(result, (1, 0))
        self.assertEqual(response, (200, ("max_students",)))
        self.course.refresh_from_db()
        self.assertEqual((self.course.max_students, self.course.enrollments.count()), (2, 2))

    def test_overlapping_batches_lock_courses_then_students_in_pk_order(self):
        other = Course.objects.create(code="LCK102", title="Other locking course", instructor=self.instructor)
        locks = []

        def record_locks(execute, sql, params, many, context):
            if "FOR NO KEY UPDATE" in sql:
                locks.append(sql)
            return execute(sql, params, many, context)

        def first_batch():
            with connection.execute_wrapper(record_locks):
                return add_enrollments([(self.second.pk, other.pk), (self.first.pk, self.course.pk)])

        result, other_result = self.run_with_blocked_contender(
            self.course,
            first_batch,
            lambda: add_enrollments([(self.first.pk, other.pk), (self.second.pk, self.course.pk)]),
        )
        self.assertEqual((result, other_result), ((2, 0), (2, 0)))
        self.assertEqual(len(locks), 2)
        self.assertIn('ORDER BY "courses_course"."id" ASC FOR NO KEY UPDATE', locks[0])
        self.assertIn('ORDER BY "accounts_user"."id" ASC FOR NO KEY UPDATE', locks[1])
        self.assertEqual((self.course.enrollments.count(), other.enrollments.count()), (2, 2))
