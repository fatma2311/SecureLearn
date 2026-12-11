"""
Course views for students and instructors.

Every view starts with an access check:
  @role_required(...)            -> which ROLE may use the page (RBAC)
  course.can_manage / can_view   -> whether THIS user may touch THIS course (object level;
                                    stops users from changing an id in the URL, also called IDOR)
"""
from contextlib import nullcontext

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Exists, OuterRef, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from accounts.decorators import deny, role_required
from accounts.models import User
from assignments.models import Assignment, Submission
from assignments.writes import (
    assignments_for_update, lock_managed_course, materials_for_update, submissions_for_update,
)
from security.events import log_event
from security.private_storage import UnsafeStorage, logger as storage_logger
from security.files import (
    FileRejected, IntegrityFailure, delete_files_on_commit, file_write, private_storage_lock,
    read_verified, staged_upload,
)
from security.helpers import file_download_response, paginate

from .enrollment import EnrollmentRejected, add_enrollments, courses_for_update, remove_enrollment
from .forms import CourseForm, MaterialUploadForm, SearchForm
from .models import Course, Enrollment, Material
from .queries import course_related_count

STUDENT, INSTRUCTOR, ADMIN = User.ROLE_STUDENT, User.ROLE_INSTRUCTOR, User.ROLE_ADMIN


def search_courses(query):
    """
    Search published courses by code or title.
    The ORM turns this into a parameterized SQL query: the search text is sent to PostgreSQL
    as a separate value, never pasted into the SQL string (Lecture 8: SQL injection).
    """
    courses = Course.objects.filter(is_published=True).select_related("instructor")
    if query:
        courses = courses.filter(Q(code__icontains=query) | Q(title__icontains=query))
    return courses.annotate(student_count=course_related_count(Enrollment)).order_by("code")


# ------------------------------------------------------------------ students
@role_required(STUDENT)
def student_dashboard(request):
    enrollments = Enrollment.objects.filter(student=request.user)
    own_submissions = Submission.objects.filter(student=request.user, assignment_id=OuterRef("pk"))
    upcoming = (
        Assignment.objects.filter(course_id__in=enrollments.values("course_id"))
        .annotate(is_submitted=Exists(own_submissions))
        .select_related("course").order_by("due_at", "pk")[:10]
    )
    courses_page = paginate(request, enrollments.select_related("course").order_by("-enrolled_at", "-pk"), 15)
    return render(request, "student/dashboard.html", {"page": courses_page, "upcoming": upcoming})


@role_required(STUDENT, INSTRUCTOR, ADMIN)
def catalog(request):
    form = SearchForm(request.GET or None)
    query = ""
    if form.is_bound:
        if form.is_valid():
            query = form.cleaned_data["q"]
        else:
            log_event(request, "invalid_input", "rejected search text")
    courses = search_courses(query)
    if request.user.is_student:
        own_enrollment = Enrollment.objects.filter(student=request.user, course_id=OuterRef("pk"))
        courses = courses.annotate(is_enrolled=Exists(own_enrollment))
    page = paginate(request, courses, per_page=10)
    return render(request, "student/catalog.html", {"form": form, "page": page, "query": query})


@role_required(STUDENT, INSTRUCTOR, ADMIN)
def course_detail(request, course_id):
    course = get_object_or_404(Course.objects.select_related("instructor"), pk=course_id)
    if not course.is_published and not course.can_manage(request.user):
        deny(request, f"unpublished course {course_id}")
    can_view = course.can_view_content(request.user)
    context = {
        "course": course,
        "can_view": can_view,
        "can_manage": course.can_manage(request.user),
        "is_enrolled": request.user.is_student and course.is_enrolled(request.user),
        "materials": course.materials.all() if can_view else [],
        "assignments": course.assignments.all() if can_view else [],
    }
    return render(request, "student/course_detail.html", context)


@require_POST
@role_required(STUDENT)
def enroll(request, course_id):
    try:
        created, _ = add_enrollments([(request.user.pk, course_id)], require_published=True)
    except Course.DoesNotExist as error:
        raise Http404 from error
    except EnrollmentRejected as error:
        messages.error(request, str(error))
    else:
        if created:
            code = Course.objects.filter(pk=course_id).values_list("code", flat=True).first()
            label = code or f"course {course_id}"
            log_event(request, "enrollment_changed", f"enrolled in {label}")
            messages.success(request, f"You are now enrolled in {label}.")
        else:
            messages.info(request, "You are already enrolled.")
    return redirect("courses:course_detail", course_id=course_id)


@require_POST
@role_required(STUDENT)
def unenroll(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    try:
        deleted = remove_enrollment(course_id, request.user.pk)
    except Course.DoesNotExist as error:
        raise Http404 from error
    if deleted:
        log_event(request, "enrollment_changed", f"left {course.code}")
        messages.success(request, f"You left {course.code}.")
    return redirect("courses:student_dashboard")


@login_required
def material_download(request, material_id):
    user = request.user
    materials = Material.objects.select_related("course")
    if user.is_student:
        # Check publication and enrollment in the same database statement.
        enrollment = Enrollment.objects.filter(course_id=OuterRef("course_id"), student_id=user.pk)
        materials = materials.annotate(student_enrolled=Exists(enrollment))
    material = materials.filter(pk=material_id).first()
    if material is None:
        raise Http404

    course = material.course
    allowed = course.can_manage(user) or (user.is_student and course.is_published and material.student_enrolled)
    if not user.is_active or not allowed:
        log_event(request, "access_denied", f"download of material {material_id} without access")
        raise Http404
    try:
        data = read_verified("materials", material.stored_name, material.sha256)
    except IntegrityFailure:
        log_event(request, "integrity_failed", f"material {material_id} hash mismatch")
        messages.error(request, "This file failed an integrity check and cannot be downloaded.")
        return redirect("courses:course_detail", course_id=material.course_id)
    except (FileNotFoundError, UnsafeStorage) as error:
        if isinstance(error, UnsafeStorage):
            storage_logger.error("Private download refused: %s", error)
        messages.error(request, "The file is not available.")
        return redirect("courses:course_detail", course_id=material.course_id)
    log_event(request, "file_downloaded", f"material {material_id}")
    return file_download_response(data, material.content_type, material.original_name)


# ------------------------------------------------------------------ instructors
@role_required(INSTRUCTOR)
def instructor_dashboard(request):
    courses = Course.objects.filter(instructor=request.user).annotate(
        student_count=course_related_count(Enrollment),
        assignment_count=course_related_count(Assignment),
    ).order_by("code")
    to_grade = (
        Submission.objects.filter(assignment__course__instructor=request.user, grade__isnull=True)
        .select_related("assignment__course", "student").order_by("-submitted_at", "-pk")[:20]
    )
    return render(request, "instructor/dashboard.html", {"page": paginate(request, courses, 15), "to_grade": to_grade})


@role_required(INSTRUCTOR, ADMIN)
def course_create(request):
    if not request.user.is_instructor:
        deny(request, "only instructors create courses")
    form = CourseForm(request.POST or None)
    if request.method == "POST":
        if form.is_valid():
            course = form.save(commit=False)
            course.instructor = request.user          # owner comes from the session, not from the form
            course.save()
            log_event(request, "course_changed", f"created {course.code}")
            messages.success(request, "Course created.")
            return redirect("courses:course_detail", course_id=course.id)
        log_event(request, "invalid_input", "course form rejected: " + ",".join(form.errors.keys()))
    return render(request, "instructor/course_form.html", {"form": form, "title": "Create course"})


@role_required(INSTRUCTOR, ADMIN)
def course_edit(request, course_id):
    editing = request.method == "POST"
    with transaction.atomic() if editing else nullcontext():
        course = get_object_or_404(courses_for_update() if editing else Course, pk=course_id)
        authorized = course.can_manage(request.user)
        original_capacity = course.max_students
        form = CourseForm(request.POST if editing else None, instance=course)
        valid_submission = authorized and editing and form.is_valid()
        if valid_submission:
            # An already-overfull course may keep or increase its capacity.
            if form.cleaned_data["max_students"] < min(original_capacity, course.enrollments.count()):
                form.add_error("max_students", "Cannot be lower than the number of enrolled students.")
            else:
                form.save()
    if not authorized:
        deny(request, f"edit of course {course_id} by non-owner")
    if editing:
        if not form.errors:
            log_event(request, "course_changed", f"updated {course.code}")
            messages.success(request, "Course updated.")
            return redirect("courses:course_detail", course_id=course.id)
        if not valid_submission:
            log_event(request, "invalid_input", "course form rejected: " + ",".join(form.errors.keys()))
    return render(request, "instructor/course_form.html", {"form": form, "title": f"Edit {course.code}"})


@require_POST
@role_required(INSTRUCTOR, ADMIN)
def course_delete(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not course.can_manage(request.user):
        deny(request, f"delete of course {course_id} by non-owner")
    try:
        with private_storage_lock(), file_write():
            course, _ = lock_managed_course(course_id, request.user.pk)
            assignment_ids = list(assignments_for_update().filter(course=course).values_list("pk", flat=True))
            submissions = submissions_for_update().filter(assignment_id__in=assignment_ids)
            materials = materials_for_update().filter(course=course)
            references = [("submissions", name) for name in submissions.values_list("stored_name", flat=True)]
            references.extend(("materials", name) for name in materials.values_list("stored_name", flat=True))
            code = course.code
            course.delete()
            delete_files_on_commit(references)
    except PermissionDenied as error:
        deny(request, str(error))
    log_event(request, "course_changed", f"deleted {code}")
    messages.success(request, f"Course {code} deleted.")
    return redirect("accounts:dashboard")


@role_required(INSTRUCTOR, ADMIN)
def material_upload(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not course.can_manage(request.user):
        deny(request, f"upload to course {course_id} by non-owner")
    form = MaterialUploadForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        try:
            with private_storage_lock(), staged_upload(form.cleaned_data["file"], "materials") as staged:
                with file_write(staged):
                    course, actor = lock_managed_course(course_id, request.user.pk)
                    stored = staged.promote()
                    Material.objects.create(course=course, title=form.cleaned_data["title"],
                                            uploaded_by=actor, **stored)
        except UnsafeStorage as error:
            storage_logger.error("Private material upload refused: %s", error)
            form.add_error("file", "Private upload storage is unavailable.")
        except FileRejected as error:
            event = "malware_detected" if error.malware else "upload_rejected"
            log_event(request, event, f"{error} name={form.cleaned_data['file'].name[:80]}")
            form.add_error("file", str(error))
        except PermissionDenied as error:
            deny(request, str(error))
        else:
            log_event(request, "file_uploaded", f"material for {course.code}: {stored['stored_name']}")
            messages.success(request, "Material uploaded.")
            return redirect("courses:course_detail", course_id=course.id)
    return render(request, "instructor/material_form.html", {"form": form, "course": course})


@require_POST
@role_required(INSTRUCTOR, ADMIN)
def material_delete(request, material_id):
    material = get_object_or_404(Material.objects.select_related("course"), pk=material_id)
    if not material.course.can_manage(request.user):
        deny(request, f"delete of material {material_id} by non-owner")
    course_id = material.course_id
    try:
        with private_storage_lock(), file_write():
            course, _ = lock_managed_course(course_id, request.user.pk)
            material = get_object_or_404(materials_for_update(), pk=material_id, course=course)
            references = [("materials", material.stored_name)]
            material.delete()
            delete_files_on_commit(references)
    except PermissionDenied as error:
        deny(request, str(error))
    log_event(request, "file_deleted", f"material {material_id}")
    messages.success(request, "Material deleted.")
    return redirect("courses:course_detail", course_id=course_id)
