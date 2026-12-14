"""
Administrator pages (user, course and enrollment management, security monitoring) and the
generic error pages.

Every admin view uses @role_required(ADMIN): a student or instructor who types /manage/...
gets HTTP 403 and an "access_denied" event, even though they never see a link to it.
"""
from datetime import timedelta

from django.contrib import messages
from django.core.exceptions import RequestDataTooBig, TooManyFieldsSent, TooManyFilesSent
from django.db import transaction
from django.db.models import Count, F, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from accounts.decorators import role_required
from accounts.models import User
from courses.enrollment import EnrollmentRejected, add_enrollments, remove_enrollment
from courses.models import Course, Enrollment
from courses.queries import course_related_count

from .csv_import import CSVRejected, parse_enrollment_csv
from .events import log_event
from .forms import BulkEnrollForm, EventFilterForm, RoleForm, UserSearchForm
from .helpers import paginate
from .middleware import request_too_large
from .models import SecurityEvent
from .upload_handlers import CourseworkFileTooLarge
from .validators import parse_positive_ascii_int

ADMIN = User.ROLE_ADMIN


# ------------------------------------------------------------------ dashboard
@role_required(ADMIN)
def admin_dashboard(request):
    since = timezone.now() - timedelta(hours=24)
    last_24h = SecurityEvent.objects.filter(created_at__gte=since, category="security")
    user_counts = User.objects.aggregate(
        student=Count("pk", filter=Q(role=User.ROLE_STUDENT)),
        instructor=Count("pk", filter=Q(role=User.ROLE_INSTRUCTOR)),
        admin=Count("pk", filter=Q(role=User.ROLE_ADMIN)),
        pending_instructors=Count("pk", filter=Q(role=User.ROLE_INSTRUCTOR, is_active=False)),
    )
    context = {
        "user_counts": user_counts,
        "pending_instructors": user_counts["pending_instructors"],
        "course_count": Course.objects.count(),
        "enrollment_count": Enrollment.objects.count(),
        "events_by_type": last_24h.values("event_type").annotate(n=Count("id")).order_by("-n", "event_type")[:8],
        "critical_events": SecurityEvent.objects.filter(severity="critical").order_by("-created_at", "-pk")[:10],
    }
    return render(request, "adminpanel/dashboard.html", context)


# ------------------------------------------------------------------ users
@role_required(ADMIN)
def user_list(request):
    form = UserSearchForm(request.GET or None)
    users = User.objects.all().order_by("role", "username")
    if form.is_bound and form.is_valid():
        query, role, status = form.cleaned_data["q"], form.cleaned_data["role"], form.cleaned_data["status"]
        if query:
            users = users.filter(Q(username__icontains=query) | Q(first_name__icontains=query)
                                 | Q(last_name__icontains=query) | Q(email__icontains=query))
        if role:
            users = users.filter(role=role)
        if status == "active":
            users = users.filter(is_active=True)
        elif status == "pending":
            users = users.filter(is_active=False)
    elif form.is_bound:
        log_event(request, "invalid_input", "rejected user search")
    return render(request, "adminpanel/users.html",
                  {"form": form, "page": paginate(request, users, 15), "role_form": RoleForm()})


@require_POST
@role_required(ADMIN)
def user_action(request, user_id, action):
    """
    approve / deactivate / activate / role / reset_mfa. Admins cannot lock themselves out.

    Every one of these actions changes what the account is allowed to do, so it also raises
    security_version, which ends all existing sessions of the target (see User.get_session_auth_hash).
    The change and the version bump are saved together in one transaction, with the row locked.
    """
    if action not in ("approve", "activate", "deactivate", "role", "reset_mfa"):
        messages.error(request, "Unknown action.")
        return redirect("security:users")
    if action == "role":
        form = RoleForm(request.POST)
        if not form.is_valid():
            messages.error(request, "Invalid role.")
            return redirect("security:users")

    actor_id = request.user.pk
    if user_id == actor_id:
        messages.error(request, "You cannot change your own account here.")
        return redirect("security:users")

    with transaction.atomic():
        locked = {account.pk: account for account in User.objects.select_for_update()
                  .filter(pk__in=(actor_id, user_id)).order_by("pk")}
        actor = locked.get(actor_id)
        if (actor is None or not actor.is_active or not actor.is_admin_role
                or actor.security_version != request.user.security_version):
            log_event(request, "access_denied", "administrator security state changed")
            return error_403(request)
        target = locked.get(user_id)
        if target is None:
            raise Http404

        if action in ("approve", "activate"):
            target.is_active = True
            fields = ["is_active"]
            event, detail = ("account_approved" if action == "approve" else "account_status_changed",
                             f"account {target.pk} activated")
        elif action == "deactivate":
            target.is_active = False
            fields = ["is_active"]
            event, detail = "account_status_changed", f"account {target.pk} deactivated"
        elif action == "role":
            old_role = target.role
            target.role = form.cleaned_data["role"]
            fields = ["role"]
            if target.role != User.ROLE_ADMIN:                 # M4-RBAC-06: a demoted admin keeps no Django flags
                target.is_staff = target.is_superuser = False
                fields += ["is_staff", "is_superuser"]
            event, detail = "role_changed", f"account {target.pk}: {old_role} -> {target.role}"
        else:  # reset_mfa
            target.mfa_enabled = False
            target.mfa_secret_encrypted = ""
            target.mfa_last_counter = 0
            fields = ["mfa_enabled", "mfa_secret_encrypted", "mfa_last_counter"]
            event, detail = "mfa_reset", f"MFA reset for account {target.pk}"

        target.security_version = F("security_version") + 1     # ends the target's existing sessions
        target.save(update_fields=fields + ["security_version"])
        log_event(request, event, detail + "; existing sessions revoked")
    messages.success(request, f"Account {target.username} updated.")
    return redirect("security:users")


# ------------------------------------------------------------------ courses and enrollments
@role_required(ADMIN)
def course_list(request):
    courses = Course.objects.select_related("instructor").annotate(student_count=course_related_count(Enrollment)).order_by("code")
    return render(request, "adminpanel/courses.html", {"page": paginate(request, courses, 15)})


@role_required(ADMIN)
def enrollment_list(request):
    enrollments = Enrollment.objects.select_related("student", "course").order_by("-enrolled_at", "-pk")
    raw_course_id = request.GET.get("course", "")
    # Course uses BigAutoField, backed by a signed PostgreSQL bigint.
    course_id = parse_positive_ascii_int(raw_course_id, max_value=2**63 - 1)
    invalid_course_filter = bool(raw_course_id) and course_id is None
    if invalid_course_filter:
        enrollments = enrollments.none()
    elif course_id is not None:
        enrollments = enrollments.filter(course_id=course_id)
    return render(request, "adminpanel/enrollments.html", {
        "page": paginate(request, enrollments, 20),
        "courses": Course.objects.all(),
        "selected_course": str(course_id) if course_id is not None else "",
        "invalid_course_filter": invalid_course_filter,
        "bulk_form": BulkEnrollForm(),
    })


@require_POST
@role_required(ADMIN)
def enrollment_remove(request, enrollment_id):
    enrollment = get_object_or_404(Enrollment.objects.select_related("student", "course"), pk=enrollment_id)
    detail = f"removed student {enrollment.student_id} from course {enrollment.course_id}"
    try:
        deleted = remove_enrollment(enrollment.course_id, enrollment.student_id, enrollment_id=enrollment_id)
    except Course.DoesNotExist as error:
        raise Http404 from error
    if not deleted:
        raise Http404
    log_event(request, "enrollment_changed", detail)
    messages.success(request, "Enrollment removed.")
    return redirect("security:enrollments")


@require_POST
@role_required(ADMIN)
def bulk_enroll(request):
    form = BulkEnrollForm(request.POST, request.FILES)
    if not form.is_valid():
        messages.error(request, "Please choose a CSV file.")
        return redirect("security:enrollments")
    try:
        pairs = parse_enrollment_csv(form.cleaned_data["file"])
        created, duplicates = add_enrollments(pairs)
    except CSVRejected as error:
        log_event(request, "invalid_input", "bulk enrollment CSV rejected")
        for message in error.errors[:10]:
            messages.error(request, message)
        return redirect("security:enrollments")
    except EnrollmentRejected as error:
        log_event(request, "invalid_input", "bulk enrollment rejected")
        messages.error(request, str(error))
        return redirect("security:enrollments")
    log_event(request, "bulk_enroll", f"{created} enrollments from {len(pairs)} rows")
    messages.success(request, f"{created} new enrollments created ({duplicates} duplicate rows skipped).")
    return redirect("security:enrollments")


# ------------------------------------------------------------------ monitoring
@role_required(ADMIN)
def security_events(request):
    form = EventFilterForm(request.GET or None)
    events = SecurityEvent.objects.all()
    if form.is_bound and form.is_valid():
        for field in ("category", "event_type", "severity"):
            if form.cleaned_data[field]:
                events = events.filter(**{field: form.cleaned_data[field]})
        if form.cleaned_data["username"]:
            events = events.filter(username__iexact=form.cleaned_data["username"])
    return render(request, "adminpanel/events.html", {"form": form, "page": paginate(request, events.order_by("-created_at", "-pk"), 25)})


# ------------------------------------------------------------------ error pages (Lecture 3)
def error_400(request, exception=None):
    if isinstance(exception, (RequestDataTooBig, TooManyFieldsSent, TooManyFilesSent)):
        return request_too_large(request, file_limit=isinstance(exception, CourseworkFileTooLarge))
    return render(request, "errors/error.html", {"code": 400, "message": "The request could not be understood."},
                  status=400)


def error_403(request, exception=None):
    return render(request, "errors/error.html", {"code": 403, "message": "You do not have permission to do this."},
                  status=403)


def error_404(request, exception=None):
    return render(request, "errors/error.html", {"code": 404, "message": "The page was not found."}, status=404)


def error_500(request):
    return render(request, "errors/error.html", {"code": 500, "message": "Something went wrong on our side."},
                  status=500)


def csrf_failure(request, reason=""):
    """Called by Django when the CSRF token is missing or wrong (Lecture 8)."""
    log_event(request, "csrf_failed", "CSRF validation failed")
    return render(request, "errors/error.html",
                  {"code": 403, "message": "The form expired or came from another site. Please reload and try again."},
                  status=403)
