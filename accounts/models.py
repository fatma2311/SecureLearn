"""
Custom user model with a role field and encrypted sensitive fields (Lecture 6).

Passwords are NOT stored here by us: AbstractUser has a "password" field that holds the
PBKDF2 hash produced by user.set_password(). The plaintext password is never saved.
"""
from django.contrib.auth.models import AbstractUser, UserManager
from django.conf import settings
from django.db import models
from django.utils.crypto import salted_hmac

from security.crypto import DecryptionError, decrypt_text, encrypt_text
from security.events import log_event


class SecureLearnUserManager(UserManager):
    def create_superuser(self, username, email=None, password=None, **extra_fields):
        """`manage.py createsuperuser` creates an administrator role account."""
        extra_fields.setdefault("role", User.ROLE_ADMIN)
        if extra_fields["role"] != User.ROLE_ADMIN:          # M4-RBAC-06: no "student superuser"
            raise ValueError("A superuser must have the administrator role.")
        return super().create_superuser(username, email, password, **extra_fields)


class User(AbstractUser):
    ROLE_STUDENT = "student"
    ROLE_INSTRUCTOR = "instructor"
    ROLE_ADMIN = "admin"
    ROLE_CHOICES = [(ROLE_STUDENT, "Student"), (ROLE_INSTRUCTOR, "Instructor"), (ROLE_ADMIN, "Administrator")]

    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default=ROLE_STUDENT)

    # Sensitive personal data: stored only as AES-256-GCM ciphertext (see security/crypto.py)
    national_id_encrypted = models.TextField(blank=True)
    phone_encrypted = models.TextField(blank=True)

    # Multi-factor authentication (TOTP). The shared secret is encrypted too.
    mfa_enabled = models.BooleanField(default=False)
    mfa_secret_encrypted = models.TextField(blank=True)
    mfa_last_counter = models.BigIntegerField(default=0)   # last 30-second window used: blocks code reuse

    # Raised by every security-sensitive admin change (role, MFA reset, activation status).
    # It is part of the session hash below, so raising it ends every existing session of the user.
    security_version = models.PositiveIntegerField(default=0)

    objects = SecureLearnUserManager()

    class Meta(AbstractUser.Meta):
        constraints = [
            # M4-RBAC-05: "choices" is only checked by forms; the database now refuses any other role.
            models.CheckConstraint(condition=models.Q(role__in=["student", "instructor", "admin"]),
                                   name="valid_securelearn_user_role"),
            # M4-RBAC-06: Django's own privilege flags are allowed only on administrator accounts.
            models.CheckConstraint(condition=models.Q(is_staff=False, is_superuser=False) | models.Q(role="admin"),
                                   name="django_flags_only_for_admin_role"),
        ]

    # ---- session revocation (M4-RBAC-02, M4-RBAC-03, M4-SESSION-06) ----
    # Django saves get_session_auth_hash() in the session at login() and recomputes it on every
    # request; if the two differ the session is flushed and the user is logged out.
    # Django's default hashes only the password. We also mix in security_version, so a role change,
    # an MFA reset or a deactivation ends the old sessions, and the next login applies the
    # current rules (for example: mandatory MFA after a student is promoted to instructor).
    def _session_hash(self, secret=None):
        return salted_hmac("accounts.User.get_session_auth_hash",
                           f"{self.password}:{self.security_version}",
                           secret=secret, algorithm="sha256").hexdigest()

    def get_session_auth_hash(self):
        return self._session_hash()

    def get_session_auth_fallback_hash(self):
        for fallback_secret in settings.SECRET_KEY_FALLBACKS:
            yield self._session_hash(secret=fallback_secret)

    # ---- role helpers -------------------------------------------------
    @property
    def is_student(self):
        return self.role == self.ROLE_STUDENT

    @property
    def is_instructor(self):
        return self.role == self.ROLE_INSTRUCTOR

    @property
    def is_admin_role(self):
        return self.role == self.ROLE_ADMIN

    @property
    def mfa_required(self):
        """Instructors and administrators must use MFA; for students it is optional."""
        return self.role in (self.ROLE_INSTRUCTOR, self.ROLE_ADMIN)

    # ---- encrypted fields: always go through these helpers ---------------
    def set_national_id(self, value):
        self.national_id_encrypted = encrypt_text(value)

    def get_national_id(self):
        return decrypt_text(self.national_id_encrypted)

    def masked_national_id(self):
        """Show only the last 4 digits on screen (data minimisation)."""
        try:
            value = self.get_national_id()
        except DecryptionError:                  # M4-CRYPTO-06: never show ciphertext or an error page
            log_event(None, "integrity_failed", "national ID could not be decrypted", user=self)
            return "[unavailable]"
        return ("*" * 10 + value[-4:]) if value else ""

    def set_phone(self, value):
        self.phone_encrypted = encrypt_text(value)

    def get_phone(self):
        return decrypt_text(self.phone_encrypted)

    def set_mfa_secret(self, value):
        self.mfa_secret_encrypted = encrypt_text(value)

    def get_mfa_secret(self):
        return decrypt_text(self.mfa_secret_encrypted)
