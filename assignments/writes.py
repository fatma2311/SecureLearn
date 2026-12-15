"""Write locks are ordered course, user, assignment, submission, then material."""
import hashlib
import json

from django.core import signing
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404

from accounts.models import User
from courses.enrollment import courses_for_update
from courses.models import Material

from .models import Assignment, Submission


class SubmissionRejected(Exception):
    """A submission can no longer be written to its original revision."""


def lock_actor_and_course(course_id, actor_id):
    course = get_object_or_404(courses_for_update(), pk=course_id)
    actor = get_object_or_404(User.objects.select_for_update(no_key=True).order_by("pk"), pk=actor_id)
    if not actor.is_active:
        raise PermissionDenied("inactive account attempted a course write")
    return course, actor


def lock_managed_course(course_id, actor_id):
    course, actor = lock_actor_and_course(course_id, actor_id)
    if not course.can_manage(actor):
        raise PermissionDenied(f"course {course_id} write by non-owner")
    return course, actor


def assignments_for_update():
    return Assignment.objects.select_for_update(no_key=True).order_by("pk")


def submissions_for_update():
    return Submission.objects.select_for_update(no_key=True).order_by("pk")


def materials_for_update():
    return Material.objects.select_for_update(no_key=True).order_by("pk")


def submission_revision(submission):
    if submission is None:
        return None
    return submission.pk, submission.stored_name, submission.sha256


def _grade_revision(submission):
    state = (
        submission_revision(submission), submission.grade, submission.feedback,
        submission.graded_by_id, submission.graded_at.isoformat() if submission.graded_at else None,
    )
    return hashlib.sha256(json.dumps(state).encode()).hexdigest()


def grade_token(submission):
    return signing.dumps(_grade_revision(submission), salt="assignments.grade")


def valid_grade_token(token, submission):
    try:
        return signing.loads(token, salt="assignments.grade") == _grade_revision(submission)
    except signing.BadSignature:
        return False
