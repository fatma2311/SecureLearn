"""
SecurityEvent: one table for security events AND the audit trail of important actions.

category = "security"  -> something suspicious or protective happened (failed login, rejected upload ...)
category = "audit"     -> a normal but important action (course deleted, grade saved, role changed ...)
"""
from django.conf import settings
from django.db import models

# event_type -> (category, severity). log_event() refuses any type not listed here.
EVENT_TYPES = {
    # authentication (Lecture 6)
    "login_success": ("audit", "info"),
    "login_failed": ("security", "warning"),
    "login_blocked": ("security", "critical"),
    "login_attempt": ("security", "info"),       # M4-LOCK-01: password check reserved, result pending
    "login_password_ok": ("audit", "info"),      # M4-LOCK-01: reserved attempt had the right password
    "login_mfa_ok": ("audit", "info"),
    "logout": ("audit", "info"),
    "mfa_failed": ("security", "warning"),
    "mfa_enabled": ("audit", "info"),
    "mfa_disabled": ("audit", "warning"),
    "mfa_reset": ("audit", "warning"),
    "password_changed": ("audit", "info"),
    "registration": ("audit", "info"),
    "session_expired": ("security", "info"),
    # authorization and web attacks (Lectures 6 and 8)
    "access_denied": ("security", "warning"),
    "csrf_failed": ("security", "warning"),
    "rate_limited": ("security", "warning"),
    "request_too_large": ("security", "warning"),
    "invalid_request_framing": ("security", "warning"),
    "invalid_input": ("security", "info"),
    # files (Lectures 7 and 9)
    "upload_rejected": ("security", "warning"),
    "malware_detected": ("security", "critical"),
    "integrity_failed": ("security", "critical"),
    "file_uploaded": ("audit", "info"),
    "file_downloaded": ("audit", "info"),
    "file_deleted": ("audit", "info"),
    # administration and academic actions
    "account_approved": ("audit", "info"),
    "account_status_changed": ("audit", "warning"),
    "role_changed": ("audit", "warning"),
    "course_changed": ("audit", "info"),
    "assignment_changed": ("audit", "info"),
    "enrollment_changed": ("audit", "info"),
    "bulk_enroll": ("audit", "info"),
    "grade_saved": ("audit", "info"),
    "key_rotation": ("audit", "warning"),
}


class SecurityEvent(models.Model):
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    event_type = models.CharField(max_length=40, db_index=True)
    category = models.CharField(max_length=10, db_index=True)       # "security" or "audit"
    severity = models.CharField(max_length=10)                       # info / warning / critical
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    username = models.CharField(max_length=150, blank=True, db_index=True)   # kept even if user is deleted
    ip_address = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    path = models.CharField(max_length=255, blank=True)
    details = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M} {self.event_type} {self.username}"
