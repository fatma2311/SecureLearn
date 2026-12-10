"""
Custom user model with a role field and encrypted sensitive fields (Lecture 6).

Passwords are NOT stored here by us: AbstractUser has a "password" field that holds the
PBKDF2 hash produced by user.set_password(). The plaintext password is never saved.
"""
from django.contrib.auth.models import AbstractUser, UserManager
from django.db import models
from django.db.models.functions import Upper

from security.crypto import decrypt_text, encrypt_text

from .identity import EMAIL_IDENTITY_CONSTRAINT, USERNAME_IDENTITY_CONSTRAINT


class SecureLearnUserManager(UserManager):
    def create_superuser(self, username, email=None, password=None, **extra_fields):
        """`manage.py createsuperuser` creates an administrator role account."""
        extra_fields.setdefault("role", User.ROLE_ADMIN)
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

    objects = SecureLearnUserManager()

    class Meta(AbstractUser.Meta):
        constraints = [
            models.UniqueConstraint(Upper("username"), name=USERNAME_IDENTITY_CONSTRAINT),
            models.UniqueConstraint(
                Upper("email"), condition=~models.Q(email=""), name=EMAIL_IDENTITY_CONSTRAINT,
            ),
        ]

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
        value = self.get_national_id()
        return ("*" * 10 + value[-4:]) if value else ""

    def set_phone(self, value):
        self.phone_encrypted = encrypt_text(value)

    def get_phone(self):
        return decrypt_text(self.phone_encrypted)

    def set_mfa_secret(self, value):
        self.mfa_secret_encrypted = encrypt_text(value)

    def get_mfa_secret(self):
        return decrypt_text(self.mfa_secret_encrypted)
