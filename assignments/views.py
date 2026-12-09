"""
Assignment views: instructors create and grade, students submit files.
Same pattern as courses/views.py: role check, then object-level check, then the action.
"""
from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from accounts.decorators import deny, role_required
from accounts.models import User
from courses.models import Course
from security.events import log_event
from security.files import FileRejected, IntegrityFailure, delete_stored, read_verified, store_upload
from security.helpers import file_download_response

from .forms import AssignmentForm, GradeForm, SubmissionForm
from .models import Assignment, Submission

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
            assignment = form.save(commit=False)
            assignment.course = course
            assignment.save()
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
    form = AssignmentForm(request.POST or None, instance=assignment)
    if request.method == "POST":
        if form.is_valid():
            form.save()
            log_event(request, "assignment_changed", f"updated assignment {assignment.id}")
            messages.success(request, "Assignment updated.")
            return redirect("assignments:detail", assignment_id=assignment.id)
        log_event(request, "invalid_input", "assignment form rejected: " + ",".join(form.errors.keys()))
    return render(request, "instructor/assignment_form.html", {"form": form, "course": assignment.course})


@require_POST
@role_required(INSTRUCTOR, ADMIN)
def assignment_delete(request, assignment_id):
    assignment = get_object_or_404(Assignment.objects.select_related("course"), pk=assignment_id)
    if not assignment.course.can_manage(request.user):
        deny(request, f"assignment delete {assignment_id} by non-owner")
    for submission in assignment.submissions.all():
        delete_stored("submissions", submission.stored_name)
    course_id = assignment.course_id
    assignment.delete()
    log_event(request, "assignment_changed", f"deleted assignment {assignment_id}")
    messages.success(request, "Assignment deleted.")
    return redirect("courses:course_detail", course_id=course_id)


@role_required(INSTRUCTOR, ADMIN)
def grade_submission(request, submission_id):
    submission = get_object_or_404(
        Submission.objects.select_related("assignment", "assignment__course", "student"), pk=submission_id)
    if not submission.assignment.course.can_manage(request.user):
        deny(request, f"grading submission {submission_id} by non-owner")
    form = GradeForm(request.POST or None, instance=submission, max_points=submission.assignment.max_points)
    if request.method == "POST":
        if form.is_valid():
            graded = form.save(commit=False)
            graded.graded_by = request.user
            graded.graded_at = timezone.now()
            graded.save()
            log_event(request, "grade_saved", f"submission {submission_id} grade={graded.grade}")
            messages.success(request, "Grade saved.")
            return redirect("assignments:detail", assignment_id=submission.assignment_id)
        log_event(request, "invalid_input", "grade form rejected")
    return render(request, "instructor/grade_form.html", {"form": form, "submission": submission})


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
    if existing and existing.grade is not None:
        messages.error(request, "This submission has already been graded and cannot be replaced.")
        return redirect("assignments:detail", assignment_id=assignment.id)

    form = SubmissionForm(request.POST, request.FILES)
    if not form.is_valid():
        messages.error(request, "Please choose a file to upload.")
        return redirect("assignments:detail", assignment_id=assignment.id)
    try:
        stored = store_upload(form.cleaned_data["file"], "submissions")
    except FileRejected as error:
        event = "malware_detected" if error.malware else "upload_rejected"
        log_event(request, event, f"{error} name={form.cleaned_data['file'].name[:80]}")
        messages.error(request, str(error))
        return redirect("assignments:detail", assignment_id=assignment.id)

    if existing:                                   # replace the old file
        delete_stored("submissions", existing.stored_name)
        for field, value in stored.items():
            setattr(existing, field, value)
        existing.save()
    else:
        Submission.objects.create(assignment=assignment, student=request.user, **stored)
    log_event(request, "file_uploaded", f"submission for assignment {assignment.id}: {stored['stored_name']}")
    messages.success(request, "Your work was submitted.")
    return redirect("assignments:detail", assignment_id=assignment.id)


@role_required(STUDENT, INSTRUCTOR, ADMIN)
def submission_download(request, submission_id):
    submission = get_object_or_404(Submission.objects.select_related("assignment__course"), pk=submission_id)
    # A student may only download their OWN submission; the owner instructor/admin may download any.
    allowed = submission.student_id == request.user.id or submission.assignment.course.can_manage(request.user)
    if not allowed:
        deny(request, f"download of submission {submission_id} by another user")
    try:
        data = read_verified("submissions", submission.stored_name, submission.sha256)
    except IntegrityFailure:
        log_event(request, "integrity_failed", f"submission {submission_id} hash mismatch")
        messages.error(request, "This file failed an integrity check and cannot be downloaded.")
        return redirect("assignments:detail", assignment_id=submission.assignment_id)
    except FileNotFoundError:
        messages.error(request, "The file is not available.")
        return redirect("assignments:detail", assignment_id=submission.assignment_id)
    log_event(request, "file_downloaded", f"submission {submission_id}")
    return file_download_response(data, submission.content_type, submission.original_name)


@role_required(STUDENT)
def my_grades(request):
    submissions = (Submission.objects.filter(student=request.user)
                   .select_related("assignment", "assignment__course").order_by("assignment__course__code"))
    return render(request, "student/grades.html", {"submissions": submissions})
