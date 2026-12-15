"""M3-01 regressions for independent writes to an account.

Before the fix, two independently loaded instances were enough to reproduce
lost updates. HTML saves, one-field PATCHes and empty PATCHes all wrote the
same 16 user columns, including unrelated account security state.
"""
import re
from contextlib import contextmanager
from unittest.mock import patch

from django.db import DatabaseError, connection
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import get_random_string

from accounts.api import ProfileSerializer
from accounts.forms import ProfileForm
from accounts.models import User

from .base import SecureLearnTestCase


@contextmanager
def user_update_columns():
    updates = []

    def record(execute, sql, params, many, context):
        prefix = 'UPDATE "accounts_user" SET '
        if sql.startswith(prefix):
            assignments = sql[len(prefix):].partition(" WHERE ")[0]
            updates.append(frozenset(re.findall(r'"([a-z_]+)"\s*=', assignments)))
        return execute(sql, params, many, context)

    with connection.execute_wrapper(record):
        yield updates


class ConcurrentProfileUpdateTests(SecureLearnTestCase):
    def profile_user(self):
        return User.objects.get(pk=self.mona.pk)

    def prepare_stale_profile(self, interface):
        user = self.profile_user()
        user.role = User.ROLE_ADMIN
        user.is_staff = user.is_superuser = user.mfa_enabled = True
        user.set_phone("+12025550101")
        user.set_mfa_secret(get_random_string(32))
        user.mfa_last_counter = 100
        user.save(update_fields=[
            "role", "is_staff", "is_superuser", "phone_encrypted",
            "mfa_enabled", "mfa_secret_encrypted", "mfa_last_counter",
        ])
        stale = self.profile_user()
        if interface == "html":
            profile = ProfileForm({
                "first_name": "نُور", "last_name": stale.last_name,
                "email": stale.email, "phone": stale.get_phone(),
            }, instance=stale)
        else:
            profile = ProfileSerializer(stale, data={"first_name": "نُور"}, partial=True)
        self.assertTrue(profile.is_valid(), tuple(profile.errors))
        return profile

    def assert_independent_changes_survive(self, interface):
        profile = self.prepare_stale_profile(interface)
        updated = self.profile_user()
        updated.role = User.ROLE_STUDENT
        updated.is_active = updated.is_staff = updated.is_superuser = False
        updated.set_unusable_password()
        updated.last_login = timezone.now()
        updated.mfa_enabled = False
        updated.set_mfa_secret("")
        updated.mfa_last_counter = 0
        updated.set_national_id("10000000000002")
        updated.set_phone("+12025550102")
        updated.last_name = "Salem"
        updated.email = "independent@example.test"
        independent_fields = (
            "role", "is_active", "is_staff", "is_superuser", "password", "last_login",
            "mfa_enabled", "mfa_secret_encrypted", "mfa_last_counter", "national_id_encrypted",
            "national_id_blind_index",
            "phone_encrypted", "last_name", "email",
        )
        updated.save(update_fields=independent_fields)
        updated.refresh_from_db()
        with user_update_columns() as updates:
            profile.save()
        self.assertEqual(updates, [{"first_name"}])
        stored = self.profile_user()
        self.assertEqual(stored.first_name, "نُور")
        for field in independent_fields:
            with self.subTest(field=field):
                self.assertTrue(getattr(stored, field) == getattr(updated, field))

    def test_stale_html_save_preserves_independent_account_updates(self):
        self.assert_independent_changes_survive("html")

    def test_stale_api_save_preserves_independent_account_updates(self):
        self.assert_independent_changes_survive("api")

    def test_empty_read_only_and_normalized_unchanged_patches_write_nothing(self):
        User.objects.filter(pk=self.mona.pk).update(first_name="José", last_name="")
        self.login_as(self.mona)
        url = reverse("api_profile")
        for data in (
            {},
            {"role": User.ROLE_ADMIN, "username": "other", "mfa_enabled": True, "is_staff": True},
            {"first_name": " Jose\u0301 ", "last_name": "", "email": f" {self.mona.email.upper()} "},
        ):
            with self.subTest(fields=tuple(data)), user_update_columns() as updates:
                response = self.client.patch(url, data, content_type="application/json")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(updates, [])
        user = self.profile_user()
        self.assertEqual((user.first_name, user.last_name), ("José", ""))
        self.assertEqual(user.username, self.mona.username)
        self.assertEqual(user.role, User.ROLE_STUDENT)
        self.assertFalse(user.mfa_enabled)
        self.assertFalse(user.is_staff)

    def test_html_preserves_legacy_values_and_skips_normalized_no_op(self):
        User.objects.filter(pk=self.mona.pk).update(first_name="José", last_name="林" * 51)
        self.login_as(self.mona)
        url = reverse("accounts:profile")
        with user_update_columns() as updates:
            response = self.client.post(url, {
                "first_name": " Jose\u0301 ", "last_name": "林" * 51,
                "email": f" {self.mona.email.upper()} ",
            })
            self.assertRedirects(response, url)
        self.assertEqual(updates, [])
        User.objects.filter(pk=self.mona.pk).update(email="", first_name="")
        with user_update_columns() as updates:
            response = self.client.post(url, {"first_name": "", "last_name": "أَمَل"})
            self.assertRedirects(response, url)
        self.assertEqual(updates, [{"last_name"}])
        user = self.profile_user()
        self.assertEqual((user.first_name, user.last_name, user.email), ("", "أَمَل", ""))

    def test_html_phone_changes_clear_and_preserve_ciphertext_selectively(self):
        old_phone = "+12025550101"
        new_phone = "+12025550102"
        user = self.profile_user()
        user.set_phone(old_phone)
        user.save(update_fields=["phone_encrypted"])
        original_ciphertext = user.phone_encrypted
        self.login_as(user)
        url = reverse("accounts:profile")
        for data, columns, plaintext in (
            ({"email": "phone-edit@example.test"}, [{"email"}], old_phone),
            ({"phone": f" {old_phone} "}, [], old_phone),
            ({"phone": new_phone}, [{"phone_encrypted"}], new_phone),
            ({"phone": ""}, [{"phone_encrypted"}], ""),
        ):
            with self.subTest(fields=tuple(data), columns=columns), user_update_columns() as updates:
                response = self.client.post(url, data)
                self.assertRedirects(response, url)
                self.assertEqual(updates, columns)
                stored = self.profile_user()
                self.assertTrue(stored.get_phone() == plaintext)
                if plaintext == old_phone:
                    self.assertTrue(stored.phone_encrypted == original_ciphertext)
                elif plaintext:
                    self.assertTrue(stored.phone_encrypted not in (original_ciphertext, plaintext))
                else:
                    self.assertFalse(stored.phone_encrypted)

    def test_commit_false_returns_updated_instance_without_saving(self):
        user = self.profile_user()
        phone = "+12025550102"
        form = ProfileForm({"first_name": "أَمَل", "phone": phone}, instance=user)
        self.assertTrue(form.is_valid(), tuple(form.errors))
        with user_update_columns() as updates:
            edited = form.save(commit=False)
        self.assertEqual(updates, [])
        self.assertIs(edited, user)
        self.assertEqual(edited.first_name, "أَمَل")
        self.assertTrue(edited.get_phone() == phone)
        self.assertEqual(self.profile_user().first_name, self.mona.first_name)
        self.assertFalse(self.profile_user().phone_encrypted)

    def test_repeated_save_preserves_later_independent_changes(self):
        user = self.profile_user()
        form = ProfileForm({"first_name": "أَمَل", "phone": "+12025550102"}, instance=user)
        with patch.object(user, "set_phone", wraps=user.set_phone) as encrypt:
            with user_update_columns() as updates:
                self.assertIs(form.save(), user)
            self.assertEqual(updates, [{"first_name", "phone_encrypted"}])
            independent = self.profile_user()
            independent.first_name = "Nour"
            independent.set_phone("+12025550103")
            independent.save(update_fields=["first_name", "phone_encrypted"])
            with user_update_columns() as updates:
                self.assertIs(form.save(), user)
            self.assertEqual(updates, [])
            encrypt.assert_called_once()
        stored = self.profile_user()
        self.assertEqual(stored.first_name, independent.first_name)
        self.assertTrue(stored.phone_encrypted == independent.phone_encrypted)

    def test_repeated_validation_and_deferred_save_encrypt_only_once(self):
        user = self.profile_user()
        phone = "+12025550102"
        form = ProfileForm({"first_name": "أَمَل", "phone": phone}, instance=user)
        with patch.object(user, "set_phone", wraps=user.set_phone) as encrypt:
            with user_update_columns() as updates:
                self.assertTrue(form.is_valid(), tuple(form.errors))
                self.assertTrue(form.is_valid(), tuple(form.errors))
                encrypt.assert_not_called()
                self.assertIs(form.save(commit=False), user)
                self.assertIs(form.save(commit=False), user)
            self.assertEqual(updates, [])
            self.assertEqual(self.profile_user().first_name, self.mona.first_name)
            self.assertFalse(self.profile_user().phone_encrypted)
            with user_update_columns() as updates:
                self.assertIs(form.save(), user)
                form.save_m2m()
            self.assertEqual(updates, [{"first_name", "phone_encrypted"}])
            encrypt.assert_called_once()
        stored = self.profile_user()
        self.assertEqual(stored.first_name, "أَمَل")
        self.assertTrue(stored.get_phone() == phone)

    def test_phone_encryption_failure_writes_nothing_and_allows_retry(self):
        user = self.profile_user()
        form = ProfileForm({"first_name": "أَمَل", "phone": "+12025550102"}, instance=user)
        with patch.object(user, "set_phone", side_effect=ValueError("Encryption unavailable")):
            with user_update_columns() as updates, self.assertRaises(ValueError):
                form.save()
        self.assertEqual(updates, [])
        self.assertEqual(self.profile_user().first_name, self.mona.first_name)
        self.assertFalse(self.profile_user().phone_encrypted)
        with user_update_columns() as updates:
            form.save()
        self.assertEqual(updates, [{"first_name", "phone_encrypted"}])

    def test_database_save_failure_allows_retry_without_reencrypting(self):
        user = self.profile_user()
        phone = "+12025550102"
        form = ProfileForm({"first_name": "أَمَل", "phone": phone}, instance=user)
        with patch.object(user, "set_phone", wraps=user.set_phone) as encrypt:
            with patch.object(user, "save", side_effect=DatabaseError("Save unavailable")) as save:
                with self.assertRaises(DatabaseError):
                    form.save()
                save.assert_called_once_with(update_fields=["first_name", "phone_encrypted"])
            self.assertEqual(self.profile_user().first_name, self.mona.first_name)
            self.assertFalse(self.profile_user().phone_encrypted)
            with user_update_columns() as updates:
                form.save()
                form.save()
            self.assertEqual(updates, [{"first_name", "phone_encrypted"}])
            encrypt.assert_called_once()
        stored = self.profile_user()
        self.assertEqual(stored.first_name, "أَمَل")
        self.assertTrue(stored.get_phone() == phone)

    def test_actual_same_field_edits_are_last_write_wins(self):
        form = ProfileForm({"first_name": "أَمَل"}, instance=self.profile_user())
        serializer = ProfileSerializer(self.profile_user(), data={"first_name": "نُور"}, partial=True)
        self.assertTrue(form.is_valid(), tuple(form.errors))
        self.assertTrue(serializer.is_valid(), tuple(serializer.errors))
        with user_update_columns() as updates:
            form.save()
            serializer.save()
        self.assertEqual(updates, [{"first_name"}, {"first_name"}])
        self.assertEqual(self.profile_user().first_name, "نُور")

    def test_authorization_csrf_and_validation_failures_write_nothing(self):
        html = reverse("accounts:profile")
        api = reverse("api_profile")
        with user_update_columns() as updates:
            self.assertEqual(self.client.post(html, {"first_name": "أَمَل"}).status_code, 302)
            self.assertEqual(self.client.patch(api, {"first_name": "أَمَل"},
                                               content_type="application/json").status_code, 403)
        self.assertEqual(updates, [])
        csrf_client = Client(enforce_csrf_checks=True)
        self.login_as(self.mona, client=csrf_client)
        with user_update_columns() as updates:
            self.assertEqual(csrf_client.post(html, {"first_name": "أَمَل"}).status_code, 403)
            self.assertEqual(csrf_client.patch(api, {"first_name": "أَمَل"},
                                               content_type="application/json").status_code, 403)
        self.assertEqual(updates, [])
        self.login_as(self.mona)
        with user_update_columns() as updates:
            response = self.client.post(html, {"email": "", "first_name": "أَمَل"})
            self.assertIn("email", response.context["form"].errors)
            response = self.client.patch(api, {"first_name": "林" * 34}, content_type="application/json")
            self.assertEqual(response.status_code, 400)
            self.assertIn("first_name", response.json())
        self.assertEqual(updates, [])
        self.assertEqual(self.profile_user().first_name, self.mona.first_name)
        self.assertEqual(self.profile_user().email, self.mona.email)
