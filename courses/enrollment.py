"""Enrollment writers lock courses first, then students, in primary-key order."""
from collections import defaultdict

from django.db import IntegrityError, transaction
from django.db.models import Count, Q

from accounts.models import User

from .models import Course, Enrollment


class EnrollmentRejected(Exception):
    """An enrollment or batch cannot be applied under the current course state."""


def courses_for_update():
    return Course.objects.select_for_update(no_key=True).order_by("pk")


def _students_for_update():
    return User.objects.only("is_active", "role").select_for_update(no_key=True).order_by("pk")


@transaction.atomic
def add_enrollments(pairs, *, require_published=False):
    """Add an entire batch of (student_id, course_id) pairs or reject it."""
    if not pairs:
        return 0, 0
    candidates = defaultdict(set)
    for student_id, course_id in pairs:
        candidates[course_id].add(student_id)
    courses = {course.pk: course for course in courses_for_update().filter(pk__in=candidates)}
    if require_published and any(
        course_id not in courses or not courses[course_id].is_published for course_id in candidates
    ):
        raise Course.DoesNotExist
    if len(courses) != len(candidates):
        raise EnrollmentRejected("A course is no longer available.")

    student_ids = {student_id for student_id, _ in pairs}
    students = {student.pk: student for student in _students_for_update().filter(pk__in=student_ids)}
    pair_filter = Q()
    for course_id, ids in candidates.items():
        pair_filter |= Q(course_id=course_id, student_id__in=ids)
    seen = set(Enrollment.objects.filter(pair_filter).values_list("student_id", "course_id"))
    counts = dict(
        Enrollment.objects.filter(course_id__in=courses).order_by()
        .values("course_id").annotate(total=Count("pk")).values_list("course_id", "total")
    )
    pending = []
    for pair in pairs:
        if pair in seen:
            continue
        student_id, course_id = pair
        student = students.get(student_id)
        if student is None or not student.is_active or not student.is_student:
            raise EnrollmentRejected("A student is no longer eligible for enrollment.")
        course = courses[course_id]
        count = counts.get(course_id, 0)
        if count >= course.max_students:
            message = "This course is full." if require_published else f"Course {course.code} is full."
            raise EnrollmentRejected(message)
        counts[course_id] = count + 1
        seen.add(pair)
        pending.append(pair)

    created = 0
    for student_id, course_id in pending:
        try:
            with transaction.atomic():
                Enrollment.objects.create(student_id=student_id, course_id=course_id)
        except IntegrityError as error:
            cause = error.__cause__
            if getattr(cause, "sqlstate", None) != "23505" or cause.diag.constraint_name != "unique_enrollment":
                raise
        else:
            created += 1
    return created, len(pairs) - created


@transaction.atomic
def remove_enrollment(course_id, student_id, *, enrollment_id=None):
    courses_for_update().get(pk=course_id)
    # A concurrent account deletion may have already removed the enrollment.
    if _students_for_update().filter(pk=student_id).first() is None:
        return False
    enrollments = Enrollment.objects.filter(course_id=course_id, student_id=student_id)
    if enrollment_id is not None:
        enrollments = enrollments.filter(pk=enrollment_id)
    deleted, _ = enrollments.delete()
    return bool(deleted)
