"""
Member 4 - M4-RBAC-05 / M4-RBAC-06: roles and Django privilege flags enforced by the DATABASE.

"choices" on a model field is only checked by forms, so code or SQL could store role="superadmin".
Django's is_staff / is_superuser flags are not used by SecureLearn (custom admin pages), so they
must never appear on a non-admin account, and createsuperuser must not accept another role.
(Identity uniqueness - username, e-mail, national ID - is Member 3's part.)
"""
from django.db import IntegrityError, transaction
from django.urls import reverse

from accounts.models import User

from .base import SecureLearnTestCase, make_user


class RoleConstraintTests(SecureLearnTestCase):

    def assert_db_refuses(self, **changes):
        with self.assertRaises(IntegrityError), transaction.atomic():
            User.objects.filter(pk=self.mona.pk).update(**changes)

    def test_m4_rbac05_unknown_role_refused_by_database(self):
        for bad in ["superadmin", "ADMIN", ""]:
            with self.subTest(role=bad):
                self.assert_db_refuses(role=bad)

    def test_m4_rbac06_django_flags_refused_on_non_admin(self):
        self.assert_db_refuses(is_superuser=True)
        self.assert_db_refuses(is_staff=True)

    def test_m4_rbac06_createsuperuser_rejects_other_roles(self):
        with self.assertRaises(ValueError):
            User.objects.create_superuser("root.student", "root@example.test", "Strong-Root-2026", role="student")
        root = User.objects.create_superuser("root.admin", "root2@example.test", "Strong-Root-2026")
        self.assertEqual(root.role, User.ROLE_ADMIN)

    def test_m4_rbac06_demoting_superuser_clears_django_flags(self):
        other_admin = make_user("admin2", User.ROLE_ADMIN, is_staff=True, is_superuser=True)
        self.login_as(self.admin)
        self.client.post(reverse("security:user_action", args=[other_admin.pk, "role"]), {"role": "student"})
        other_admin.refresh_from_db()
        self.assertEqual(other_admin.role, User.ROLE_STUDENT)
        self.assertFalse(other_admin.is_staff or other_admin.is_superuser)
