"""
Assignment views: instructors create and grade, students submit files.
Same pattern as courses/views.py: role check, then object-level check, then the action.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from accounts.decorators import deny, role_required
from accounts.models import User
from courses.models import Course
from security.events import log_event
from security.private_storage import UnsafeStorage, logger as storage_logger
from security.files import (
    FileRejected, IntegrityFailure, delete_files_on_commit, file_write, private_storage_lock,
    read_verified, staged_upload,
)
from security.helpers import file_download_response, paginate

from .forms import AssignmentForm, GradeForm, SubmissionForm
from .models import Assignment, Submission
from .writes import (
    SubmissionRejected, assignments_for_update, grade_token, lock_actor_and_course,
    lock_managed_course, submission_revision, submissions_for_update, valid_grade_token,
)

STUDENT, INSTRUCTOR, ADMIN = User.ROLE_STUDENT, User.ROLE_INSTRUCTOR, User.ROLE_ADMIN


# ------------------------------------------------------------------ instructors
@role_required(INSTRUCTOR, ADMIN)
def assignment_create(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not course.can_manage(request.user):
        deny(request, f"assignment create in course {course_id} by non-owner")
    form = AssignmentForm(request.POST or None)
    if request.method == "POST":
        if form.is_valid():
            try:
                with transaction.atomic():
                    course, _ = lock_managed_course(course_id, request.user.pk)
                    assignment = form.save(commit=False)
                    assignment.course = course
                    assignment.save()
            except PermissionDenied as error:
                deny(request, str(error))
            log_event(request, "assignment_changed", f"created assignment {assignment.id} in {course.code}")
            messages.success(request, "Assignment created.")
            return redirect("assignments:detail", assignment_id=assignment.id)
        log_event(request, "invalid_input", "assignment form rejected: " + ",".join(form.errors.keys()))
    return render(request, "instructor/assignment_form.html", {"form": form, "course": course})


@role_required(INSTRUCTOR, ADMIN)
def assignment_edit(request, assignment_id):
    assignment = get_object_or_404(Assignment.objects.select_related("course"), pk=assignment_id)
    if not assignment.course.can_manage(request.user):
        deny(request, f"assignment edit {assignment_id} by non-owner")
    if request.method == "POST":
        saved = False
        try:
            with transaction.atomic():
                course, _ = lock_managed_course(assignment.course_id, request.user.pk)
                assignment = get_object_or_404(assignments_for_update(), pk=assignment_id, course=course)
                original_max = assignment.max_points
                form = AssignmentForm(request.POST, instance=assignment)
                if form.is_valid():
                    maximum = form.cleaned_data["max_points"]
                    if maximum < original_max and assignment.submissions.filter(grade__gt=maximum).exists():
                        form.add_error("max_points", "Maximum points cannot be lower than a recorded grade.")
                    else:
                        form.save(commit=False).save(update_fields=AssignmentForm.Meta.fields)
                        saved = True
        except PermissionDenied as error:
            deny(request, str(error))
        if saved:
            log_event(request, "assignment_changed", f"updated assignment {assignment.id}")
            messages.success(request, "Assignment updated.")
            return redirect("assignments:detail", assignment_id=assignment.id)
        log_event(request, "invalid_input", "assignment form rejected: " + ",".join(form.errors.keys()))
    else:
        form = AssignmentForm(instance=assignment)
    return render(request, "instructor/assignment_form.html", {"form": form, "course": assignment.course})


@require_POST
@role_required(INSTRUCTOR, ADMIN)
def assignment_delete(request, assignment_id):
    assignment = get_object_or_404(Assignment.objects.select_related("course"), pk=assignment_id)
    if not assignment.course.can_manage(request.user):
        deny(request, f"assignment delete {assignment_id} by non-owner")
    course_id = assignment.course_id
    try:
        with private_storage_lock(), file_write():
            course, _ = lock_managed_course(course_id, request.user.pk)
            assignment = get_object_or_404(assignments_for_update(), pk=assignment_id, course=course)
            references = [
                ("submissions", name)
                for name in submissions_for_update().filter(assignment=assignment).values_list("stored_name", flat=True)
            ]
            assignment.delete()
            delete_files_on_commit(references)
    except PermissionDenied as error:
        deny(request, str(error))
    log_event(request, "assignment_changed", f"deleted assignment {assignment_id}")
    messages.success(request, "Assignment deleted.")
    return redirect("courses:course_detail", course_id=course_id)


@role_required(INSTRUCTOR, ADMIN)
def grade_submission(request, submission_id):
    submission = get_object_or_404(
        Submission.objects.select_related("assignment", "assignment__course", "student"), pk=submission_id)
    if not submission.assignment.course.can_manage(request.user):
        deny(request, f"grading submission {submission_id} by non-owner")
    if request.method == "POST":
        token = request.POST.get("revision", "")
        saved = False
        try:
            with transaction.atomic():
                course, actor = lock_managed_course(submission.assignment.course_id, request.user.pk)
                assignment = get_object_or_404(assignments_for_update(), pk=submission.assignment_id, course=course)
                submission = get_object_or_404(submissions_for_update(), pk=submission_id, assignment=assignment)
                current_revision = valid_grade_token(token, submission)
                form = GradeForm(request.POST, instance=submission, max_points=assignment.max_points)
                if not current_revision:
                    form.add_error(None, "The grading form is invalid or out of date. Open the current submission.")
                elif form.is_valid():
                    graded = form.save(commit=False)
                    graded.graded_by = actor
                    graded.graded_at = timezone.now()
                    graded.save(update_fields=["grade", "feedback", "graded_by", "graded_at"])
                    saved = True
        except PermissionDenied as error:
            deny(request, str(error))
        if saved:
            log_event(request, "grade_saved", f"submission {submission_id} grade={graded.grade}")
            messages.success(request, "Grade saved.")
            return redirect("assignments:detail", assignment_id=submission.assignment_id)
        log_event(request, "invalid_input", "grade form rejected")
    else:
        token = grade_token(submission)
        form = GradeForm(instance=submission, max_points=submission.assignment.max_points)
    return render(request, "instructor/grade_form.html", {
        "form": form, "submission": submission, "revision": token,
    })


# ------------------------------------------------------------------ shared
@role_required(STUDENT, INSTRUCTOR, ADMIN)
def assignment_detail(request, assignment_id):
    assignment = get_object_or_404(Assignment.objects.select_related("course"), pk=assignment_id)
    course = assignment.course
    if not course.can_view_content(request.user):
        deny(request, f"view of assignment {assignment_id} without access")

    context = {"assignment": assignment, "course": course, "can_manage": course.can_manage(request.user)}
    if context["can_manage"]:
        context["submissions"] = assignment.submissions.select_related("student")
    else:
        context["my_submission"] = assignment.submissions.filter(student=request.user).first()
        context["form"] = SubmissionForm()
    return render(request, "student/assignment_detail.html", context)


@require_POST
@role_required(STUDENT)
def submit(request, assignment_id):
    assignment = get_object_or_404(Assignment.objects.select_related("course"), pk=assignment_id)
    if not assignment.course.can_view_content(request.user):
        deny(request, f"submission to assignment {assignment_id} without enrollment")
    if not assignment.is_open():
        messages.error(request, "The deadline has passed. Submissions are closed.")
        return redirect("assignments:detail", assignment_id=assignment.id)

    existing = assignment.submissions.filter(student=request.user).first()
    expected_revision = submission_revision(existing)
    if existing and existing.grade is not None:
        messages.error(request, "This submission has already been graded and cannot be replaced.")
        return redirect("assignments:detail", assignment_id=assignment.id)

    form = SubmissionForm(request.POST, request.FILES)
    if not form.is_valid():
        messages.error(request, "Please choose a file to upload.")
        return redirect("assignments:detail", assignment_id=assignment.id)
    try:
        with private_storage_lock(), staged_upload(form.cleaned_data["file"], "submissions") as staged:
            with file_write(staged):
                course, actor = lock_actor_and_course(assignment.course_id, request.user.pk)
                if not actor.is_student or not course.is_enrolled(actor):
                    raise PermissionDenied(f"submission to assignment {assignment_id} without enrollment")
                assignment = get_object_or_404(assignments_for_update(), pk=assignment_id, course=course)
                if not assignment.is_open():
                    raise SubmissionRejected("The deadline has passed. Submissions are closed.")
                current = submissions_for_update().filter(assignment=assignment, student=actor).first()
                if current is not None and current.grade is not None:
                    raise SubmissionRejected("This submission has already been graded and cannot be replaced.")
                if submission_revision(current) != expected_revision:
                    raise SubmissionRejected("Your submission changed during the upload. Reload and try again.")
                stored = staged.promote()
                if current is None:
                    Submission.objects.create(assignment=assignment, student=actor, **stored)
                else:
                    old_name = current.stored_name
                    for field, value in stored.items():
                        setattr(current, field, value)
                    current.save(update_fields=[*stored, "submitted_at"])
                    delete_files_on_commit([("submissions", old_name)])
    except UnsafeStorage as error:
        storage_logger.error("Private submission upload refused: %s", error)
        messages.error(request, "Private upload storage is unavailable.")
        return redirect("assignments:detail", assignment_id=assignment.id)
    except FileRejected as error:
        event = "malware_detected" if error.malware else "upload_rejected"
        log_event(request, event, f"{error} name={form.cleaned_data['file'].name[:80]}")
        messages.error(request, str(error))
        return redirect("assignments:detail", assignment_id=assignment.id)
    except PermissionDenied as error:
        deny(request, str(error))
    except SubmissionRejected as error:
        messages.error(request, str(error))
        return redirect("assignments:detail", assignment_id=assignment_id)
    except IntegrityError as error:
        cause = error.__cause__
        if getattr(cause, "sqlstate", None) != "23505" or cause.diag.constraint_name != "one_submission_per_student":
            raise
        messages.error(request, "Your submission changed during the upload. Reload and try again.")
        return redirect("assignments:detail", assignment_id=assignment_id)
    log_event(request, "file_uploaded", f"submission for assignment {assignment.id}: {stored['stored_name']}")
    messages.success(request, "Your work was submitted.")
    return redirect("assignments:detail", assignment_id=assignment.id)


@login_required
def submission_download(request, submission_id):
    user = request.user
    submission = Submission.objects.select_related("assignment__course").filter(pk=submission_id).first()
    if submission is None:
        raise Http404

    owns_submission = user.is_student and submission.student_id == user.pk
    if not user.is_active or not (owns_submission or submission.assignment.course.can_manage(user)):
        log_event(request, "access_denied", f"download of submission {submission_id} without access")
        raise Http404
    try:
        data = read_verified("submissions", submission.stored_name, submission.sha256)
    except IntegrityFailure:
        log_event(request, "integrity_failed", f"submission {submission_id} hash mismatch")
        messages.error(request, "This file failed an integrity check and cannot be downloaded.")
        return redirect("assignments:detail", assignment_id=submission.assignment_id)
    except (FileNotFoundError, UnsafeStorage) as error:
        if isinstance(error, UnsafeStorage):
            storage_logger.error("Private download refused: %s", error)
        messages.error(request, "The file is not available.")
        return redirect("assignments:detail", assignment_id=submission.assignment_id)
    log_event(request, "file_downloaded", f"submission {submission_id}")
    return file_download_response(data, submission.content_type, submission.original_name)


@role_required(STUDENT)
def my_grades(request):
    submissions = (
        Submission.objects.filter(student=request.user)
        .select_related("assignment__course").order_by("assignment__course__code", "-submitted_at", "-pk")
    )
    return render(request, "student/grades.html", {"page": paginate(request, submissions, 20)})
