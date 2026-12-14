"""
Custom user model with a role field and encrypted sensitive fields (Lecture 6).

Passwords are NOT stored here by us: AbstractUser has a "password" field that holds the
PBKDF2 hash produced by user.set_password(). The plaintext password is never saved.
"""
from hmac import compare_digest

from django.contrib.auth.models import AbstractUser, UserManager
from asgiref.sync import sync_to_async
from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.db import models, router
from django.db.models.functions import Length, Upper
from django.db.models.lookups import Exact
from django.views.decorators.debug import sensitive_variables
from django.utils.crypto import salted_hmac

from security.crypto import DecryptionError, decrypt_text, encrypt_text
from security.events import log_event

from .identity import EMAIL_IDENTITY_CONSTRAINT, NATIONAL_ID_CONSTRAINT, USERNAME_IDENTITY_CONSTRAINT
from .national_id import (
    NationalIDConfigurationError, load_national_id_key, national_id_digest_v1, national_id_key_verifier_v1,
)


class SecureLearnUserManager(UserManager):
    def create_superuser(self, username, email=None, password=None, **extra_fields):
        """`manage.py createsuperuser` creates an administrator role account."""
        extra_fields.setdefault("role", User.ROLE_ADMIN)
        if extra_fields["role"] != User.ROLE_ADMIN:          # M4-RBAC-06: no "student superuser"
            raise ValueError("A superuser must have the administrator role.")
        return super().create_superuser(username, email, password, **extra_fields)


class NationalIDKeyBinding(models.Model):
    """The verifier binds ID writers to the key used to populate this database."""
    id = models.SmallIntegerField(primary_key=True, default=1, editable=False)
    verifier = models.BinaryField(max_length=32)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(id=1), name="accounts_national_id_key_singleton"),
        ]


class User(AbstractUser):
    ROLE_STUDENT = "student"
    ROLE_INSTRUCTOR = "instructor"
    ROLE_ADMIN = "admin"
    ROLE_CHOICES = [(ROLE_STUDENT, "Student"), (ROLE_INSTRUCTOR, "Instructor"), (ROLE_ADMIN, "Administrator")]

    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default=ROLE_STUDENT)

    # Recoverable sensitive values use randomized, versioned AES-256-GCM.
    national_id_encrypted = models.TextField(blank=True)
    national_id_blind_index = models.BinaryField(max_length=32, null=True, editable=False)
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
            models.UniqueConstraint(Upper("username"), name=USERNAME_IDENTITY_CONSTRAINT),
            models.UniqueConstraint(
                Upper("email"), condition=~models.Q(email=""), name=EMAIL_IDENTITY_CONSTRAINT,
            ),
            models.UniqueConstraint(fields=["national_id_blind_index"], name=NATIONAL_ID_CONSTRAINT),
            models.CheckConstraint(
                condition=(
                    models.Q(national_id_encrypted="", national_id_blind_index__isnull=True)
                    | (~models.Q(national_id_encrypted="")
                       & models.Q(national_id_blind_index__isnull=False)
                       & models.Q(Exact(Length("national_id_blind_index"), models.Value(32))))
                ),
                name="accounts_user_national_id_pair",
            ),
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


    @sensitive_variables()
    def check_password(self, raw_password):
        """Upgrade an old hash only while the verified credential is still current."""
        original = self.password
        current = True

        @sensitive_variables()
        def upgrade(value):
            nonlocal current
            replacement = make_password(value)
            current = type(self).objects.using(self._state.db).filter(
                pk=self.pk, password=original, security_version=self.security_version,
            ).update(password=replacement) == 1
            if current:
                self.password = replacement

        return check_password(raw_password, original, upgrade) and current

    async def acheck_password(self, raw_password):
        return await sync_to_async(self.check_password)(raw_password)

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
    @sensitive_variables()
    def set_national_id(self, value):
        if value == "":
            self.national_id_encrypted = ""
            self.national_id_blind_index = None
            return
        key = load_national_id_key()
        alias = router.db_for_write(type(self), instance=self)
        verifier = NationalIDKeyBinding.objects.using(alias).values_list("verifier", flat=True).first()
        if verifier is None or not compare_digest(verifier, national_id_key_verifier_v1(key)):
            raise NationalIDConfigurationError("The national ID key does not match this database.")
        digest = national_id_digest_v1(value, key)
        encrypted = encrypt_text(value)
        self.national_id_encrypted = encrypted
        self.national_id_blind_index = digest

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
