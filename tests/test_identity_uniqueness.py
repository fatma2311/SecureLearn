"""M3-08 regressions for account identity constraints and write conflicts.

Before the migration, independently validated registrations could persist
case-variant usernames or the same normalized email. Concurrent profile
edits could also share an email, and exact username races raised an
unhandled database error at the registration boundary.
"""
from io import StringIO
from unittest.mock import patch

from django.core.management import call_command, get_commands
from django.core.management.base import CommandError
from django.db import IntegrityError, transaction
from django.urls import reverse
from django.utils.crypto import get_random_string

from accounts.api import ProfileSerializer
from accounts.forms import ProfileForm, RegistrationForm
from accounts.identity import EMAIL_IDENTITY_CONSTRAINT, USERNAME_IDENTITY_CONSTRAINT, identity_conflict
from accounts.models import User

from .base import SecureLearnTestCase


class IdentityUniquenessTests(SecureLearnTestCase):
    def registration_data(self, username, email):
        password = get_random_string(24) + "Az7!"
        return {
            "username": username, "email": email, "first_name": "Nour", "last_name": "Ali",
            "national_id": "10000000000001", "account_type": User.ROLE_STUDENT,
            "password1": password, "password2": password,
        }

    def assert_unique_violation(self, writer, constraints):
        with self.assertRaises(IntegrityError) as error, transaction.atomic():
            writer()
        cause = error.exception.__cause__
        self.assertEqual(cause.sqlstate, "23505")
        self.assertIn(cause.diag.constraint_name, constraints)
        return error.exception

    def test_exact_and_case_variant_username_conflicts(self):
        user = User.objects.create(username="Mixed.User")
        for name, constraints in (
            ("Mixed.User", {"accounts_user_username_key", USERNAME_IDENTITY_CONSTRAINT}),
            ("mixed.user", {USERNAME_IDENTITY_CONSTRAINT}),
        ):
            with self.subTest(name=name):
                self.assert_unique_violation(lambda: User.objects.create(username=name), constraints)
        self.assertEqual(User.objects.get(pk=user.pk).username, "Mixed.User")
        self.assertFalse(User.objects.filter(username="mixed.user").exists())

    def test_email_case_variants_conflict_but_empty_emails_can_repeat(self):
        first = User.objects.create(username="email-owner", email="Mixed@Example.TEST")
        second = User.objects.create(username="empty-one", email="")
        third = User.objects.create(username="empty-two", email="")
        User.objects.create(username="legacy-whitespace", email=" ")
        self.assertEqual(User.objects.filter(pk__in=[second.pk, third.pk], email="").count(), 2)
        self.assert_unique_violation(
            lambda: User.objects.filter(pk=second.pk).update(email="mixed@example.test"),
            {EMAIL_IDENTITY_CONSTRAINT},
        )
        self.assertEqual(User.objects.get(pk=first.pk).email, "Mixed@Example.TEST")
        self.assertEqual(User.objects.get(pk=second.pk).email, "")
        self.assert_unique_violation(
            lambda: User.objects.create(username="other-whitespace", email=" "),
            {EMAIL_IDENTITY_CONSTRAINT},
        )

    def test_unicode_identity_matches_postgresql_iexact(self):
        # The two sigma forms compare equally under UPPER on the local database.
        for field, original, variant, constraint in (
            ("username", "fixture-σ", "fixture-ς", USERNAME_IDENTITY_CONSTRAINT),
            ("email", "σ@example.test", "ς@example.test", EMAIL_IDENTITY_CONSTRAINT),
        ):
            with self.subTest(field=field):
                first = {"username": f"unicode-{field}-one", field: original}
                second = {"username": f"unicode-{field}-two", field: variant}
                user = User.objects.create(**first)
                self.assertTrue(User.objects.filter(pk=user.pk, **{f"{field}__iexact": variant}).exists())
                self.assert_unique_violation(lambda: User.objects.create(**second), {constraint})

    def test_registration_handles_prevalidated_conflicts_without_success(self):
        for field, first_name, second_name, second_email in (
            ("username", "same.name", "same.name", "second@example.test"),
            ("username", "Case.Name", "case.name", "second@example.test"),
            ("email", "email.first", "email.second", "FIRST@EXAMPLE.TEST"),
        ):
            with self.subTest(field=field, second_name=second_name), transaction.atomic():
                first = RegistrationForm(self.registration_data(first_name, "first@example.test"))
                second_data = self.registration_data(second_name, second_email)
                second_data["national_id"] = f"{21:014d}"
                self.assertTrue(first.is_valid(), tuple(first.errors))
                original_is_valid = RegistrationForm.is_valid

                def validate_then_save_first(form):
                    valid = original_is_valid(form)
                    if valid:
                        first.save()
                    return valid

                with patch.object(RegistrationForm, "is_valid", validate_then_save_first):
                    response = self.client.post(reverse("accounts:register"), second_data)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(set(response.context["form"].errors), {field})
                self.assertNotContains(response, "Account created.")
                self.assertFalse(self.events("registration").exists())
                self.assertEqual(User.objects.filter(username__iexact=first_name).count(), 1)
                self.assertEqual(User.objects.filter(email__iexact="first@example.test").count(), 1)
                if field == "email":
                    self.assertFalse(User.objects.filter(username=second_name).exists())
                transaction.set_rollback(True)

    def test_html_and_api_profile_conflicts_rollback_other_edits(self):
        self.login_as(self.mona)
        original_name, original_email, original_phone = (
            self.mona.first_name, self.mona.email, self.mona.phone_encrypted,
        )
        target = "profile-race@example.test"

        def validate_then_update_other(original_is_valid):
            def validate(writer, *args, **kwargs):
                valid = original_is_valid(writer, *args, **kwargs)
                if valid:
                    User.objects.filter(pk=self.karim.pk).update(email=target)
                return valid
            return validate

        with patch.object(ProfileForm, "is_valid", validate_then_update_other(ProfileForm.is_valid)):
            response = self.client.post(reverse("accounts:profile"), {
                "first_name": "Nour", "email": target, "phone": "+12025550102",
            })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.context["form"].errors), {"email"})
        self.assertNotContains(response, "Profile updated.")
        stored = User.objects.get(pk=self.mona.pk)
        self.assertEqual((stored.first_name, stored.email), (original_name, original_email))
        self.assertTrue(stored.phone_encrypted == original_phone)

        User.objects.filter(pk=self.karim.pk).update(email=self.karim.email)
        with patch.object(ProfileSerializer, "is_valid", validate_then_update_other(ProfileSerializer.is_valid)):
            response = self.client.patch(reverse("api_profile"), {
                "first_name": "أَمَل", "email": target,
            }, content_type="application/json")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(set(response.json()), {"email"})
        self.assertEqual(User.objects.filter(email__iexact=target).count(), 1)
        self.assertEqual(User.objects.get(email=target).pk, self.karim.pk)
        stored.refresh_from_db()
        self.assertEqual((stored.first_name, stored.email), (original_name, original_email))
        self.assertTrue(stored.phone_encrypted == original_phone)

    def test_self_exclusion_and_unchanged_or_omitted_email(self):
        self.login_as(self.mona)
        profile = reverse("accounts:profile")
        self.assertRedirects(self.client.post(profile, {"email": self.mona.email.upper()}), profile)
        url = reverse("api_profile")
        for data in ({"email": self.mona.email.upper()}, {}, {"last_name": "نُور"}):
            response = self.client.patch(url, data, content_type="application/json")
            self.assertEqual(response.status_code, 200)
        self.assertEqual(User.objects.get(pk=self.mona.pk).email, self.mona.email)

    def test_unrecognized_integrity_errors_propagate(self):
        def fail(*args, **kwargs):
            User.objects.create(pk=self.mona.pk, username="different.pk")

        cases = (
            (RegistrationForm, lambda: self.client.post(
                reverse("accounts:register"), self.registration_data("new.account", "new@example.test")
            )),
            (ProfileForm, lambda: self.client.post(reverse("accounts:profile"), {"first_name": "Nour"})),
            (ProfileSerializer, lambda: self.client.patch(
                reverse("api_profile"), {"first_name": "Nour"}, content_type="application/json"
            )),
        )
        for writer, request in cases:
            with self.subTest(writer=writer.__name__):
                if writer is ProfileForm:
                    self.login_as(self.mona)
                with patch.object(writer, "save", side_effect=fail), self.assertRaises(IntegrityError) as error:
                    request()
                self.assertEqual(error.exception.__cause__.diag.constraint_name, "accounts_user_pkey")
                self.assertIsNone(identity_conflict(error.exception))
                self.assertTrue(User.objects.filter(pk=self.mona.pk).exists())

    def test_createsuperuser_cli_reports_identity_conflicts(self):
        self.assertEqual(get_commands()["createsuperuser"], "accounts")
        with patch.dict("os.environ", {"DJANGO_SUPERUSER_PASSWORD": ""}):
            call_command("createsuperuser", username="Cli.Admin", email="CLI@Example.TEST",
                         interactive=False, stdout=StringIO())
            for username, email, field in (
                ("cli.admin", "another@example.test", "username"),
                ("different.admin", "cli@example.test", "email"),
            ):
                stdout = StringIO()
                with self.subTest(field=field):
                    with self.assertRaisesMessage(CommandError, f"{field}:"), transaction.atomic():
                        call_command("createsuperuser", username=username, email=email,
                                     interactive=False, stdout=stdout)
                    self.assertNotIn("created successfully", stdout.getvalue())
        admin = User.objects.get(username="Cli.Admin")
        self.assertEqual(admin.email, "CLI@example.test")
        self.assertTrue(admin.is_superuser)
        self.assertEqual(admin.role, User.ROLE_ADMIN)
