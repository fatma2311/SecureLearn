"""M3-10 regressions.

Before the fix, profile writes accepted names over registration's byte cap,
and the API accepted blank email only when no other account had a blank.
A 254-character email expanded to 255 during lowercasing and reached the
database, which rejected it with SQLSTATE 22001. Padded Arabic search worked
in the catalog but returned different results through the API.
"""
from django.core.exceptions import ValidationError
from django.test import Client, SimpleTestCase
from django.urls import reverse
from django.utils.crypto import get_random_string

from accounts.api import ProfileSerializer
from accounts.forms import ProfileForm, RegistrationForm
from accounts.models import User
from courses.models import Course
from security.validators import normalize_account_email, normalize_person_name

from .base import SecureLearnTestCase


def boundary_email(domain_first_letter):
    return "a" * 64 + "@" + domain_first_letter + "a" * 62 + "." + "b" * 63 + "." + "c" * 56 + ".test"


class TextValidatorTests(SimpleTestCase):
    def test_name_normalization_and_multilingual_marks(self):
        for raw, expected in (
            ("أَمَل", "أَمَل"), ("Jose\u0301", "José"), ("José", "José"),
            ("  Anne-Marie O'Neil  ", "Anne-Marie O'Neil"),
            ("e\u0301" * 50, "é" * 50),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_person_name(raw), expected)

    def test_reject_unattached_marks_and_invalid_separators(self):
        for raw in ("\u0301Jose", "Ali-\u0301Reza", "Ali  Reza", "Anne--Marie", "O''Neil", "Ali1", "\ud800"):
            with self.subTest(raw=raw), self.assertRaises(ValidationError):
                normalize_person_name(raw)

    def test_email_validates_the_normalized_value(self):
        self.assertEqual(normalize_account_email("  VALID@Example.TEST  "), "valid@example.test")
        valid = boundary_email("A")
        self.assertEqual(len(valid), 254)
        self.assertEqual(normalize_account_email(valid), valid.lower())
        with self.assertRaisesMessage(ValidationError, "maximum 254 characters"):
            normalize_account_email(boundary_email("İ"))
        with self.assertRaises(ValidationError) as error:
            normalize_account_email("name@İ" + "a" * 62 + ".test")
        self.assertEqual(error.exception.code, "invalid")


class TextValidationViewTests(SecureLearnTestCase):
    def registration_data(self, **changes):
        password = get_random_string(24) + "aZ7!"
        return {
            "username": "text.student", "first_name": "Nour", "last_name": "Ali",
            "email": "text.student@example.test", "account_type": "student",
            "national_id": "30101010100012", "password1": password, "password2": password,
            **changes,
        }

    def test_name_boundaries_are_shared_across_all_three_writers(self):
        for value, accepted in (
            ("A" * 49, True), ("A" * 50, True), ("A" * 51, False),
            ("林" * 33, True), ("林" * 33 + "A", True), ("林" * 33 + "AB", False),
        ):
            with self.subTest(characters=len(value), bytes=len(value.encode())):
                registration = RegistrationForm(self.registration_data(first_name=value, last_name=value))
                profile = ProfileForm(
                    {"first_name": value, "last_name": value, "email": self.mona.email},
                    instance=User.objects.get(pk=self.mona.pk),
                )
                api = ProfileSerializer(
                    self.mona, data={"first_name": value, "last_name": value}, partial=True
                )
                for writer in (registration, profile, api):
                    self.assertEqual(writer.is_valid(), accepted, writer.errors)
                    if not accepted:
                        self.assertEqual(set(writer.errors), {"first_name", "last_name"})

    def test_writers_persist_multilingual_and_nfc_names(self):
        response = self.client.post(
            reverse("accounts:register"), self.registration_data(first_name="أَمَل", last_name="Jose\u0301")
        )
        self.assertRedirects(response, reverse("accounts:login"))
        user = User.objects.get(username="text.student")
        self.assertEqual((user.first_name, user.last_name), ("أَمَل", "José"))
        self.login_as(user)
        response = self.client.post(reverse("accounts:profile"), {
            "first_name": "Ame\u0301lie", "last_name": user.last_name, "email": user.email,
        })
        self.assertRedirects(response, reverse("accounts:profile"))
        response = self.client.patch(reverse("api_profile"), {"last_name": "نُور"}, content_type="application/json")
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertEqual((user.first_name, user.last_name), ("Amélie", "نُور"))
        self.assertEqual(user.email, "text.student@example.test")

    def test_legacy_names_survive_unrelated_profile_updates(self):
        legacy_name = "林" * 51
        User.objects.filter(pk=self.mona.pk).update(first_name=legacy_name)
        self.mona.refresh_from_db()
        self.login_as(self.mona)
        url = reverse("accounts:profile")
        response = self.client.post(url, {"first_name": legacy_name, "email": "changed@example.test"})
        self.assertRedirects(response, url)
        response = self.client.post(url, {"email": "  Second@Example.TEST  "})
        self.assertRedirects(response, url)
        response = self.client.patch(reverse("api_profile"), {"last_name": "Nour"}, content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.mona.refresh_from_db()
        self.assertEqual(self.mona.first_name, legacy_name)
        self.assertEqual(self.mona.email, "second@example.test")
        self.assertEqual(self.mona.last_name, "Nour")

    def test_registration_requires_nonempty_names(self):
        for field in ("first_name", "last_name"):
            for case, value in (("omitted", None), ("blank", ""), ("whitespace", " \t ")):
                with self.subTest(field=field, case=case):
                    data = self.registration_data()
                    if case == "omitted":
                        del data[field]
                    else:
                        data[field] = value
                    form = RegistrationForm(data)
                    self.assertFalse(form.is_valid())
                    self.assertEqual(set(form.errors), {field})
                    self.assertEqual(form.errors.as_data()[field][0].code, "required")

    def test_profile_name_changes_and_legacy_blanks_follow_same_policy(self):
        self.login_as(self.mona)
        profile_url = reverse("accounts:profile")
        patch_url = reverse("api_profile")
        next_email = "profile.change@example.test"
        cases = (
            ("omitted existing name", "Nour", None, True, "Nour"),
            ("omitted legacy blank", "", None, True, ""),
            ("exact legacy blank", "", "", True, ""),
            ("clear existing name", "Nour", "", False, "Nour"),
            ("replace existing name with whitespace", "Nour", " \t ", False, "Nour"),
            ("replace legacy blank with whitespace", "", " \t ", False, ""),
            ("replace legacy blank with Arabic", "", "أَمَل", True, "أَمَل"),
        )
        for field in ("first_name", "last_name"):
            for interface in ("html", "api"):
                for case, original, submitted, accepted, expected in cases:
                    with self.subTest(field=field, interface=interface, case=case):
                        User.objects.filter(pk=self.mona.pk).update(
                            **{field: original, "email": self.mona.email}
                        )
                        data = {"email": next_email}
                        if submitted is not None:
                            data[field] = submitted
                        if interface == "html":
                            response = self.client.post(profile_url, data)
                            if accepted:
                                self.assertRedirects(response, profile_url)
                            else:
                                self.assertEqual(response.status_code, 200)
                                self.assertIn(field, response.context["form"].errors)
                        else:
                            response = self.client.patch(patch_url, data, content_type="application/json")
                            self.assertEqual(response.status_code, 200 if accepted else 400)
                            if not accepted:
                                self.assertIn(field, response.json())
                        stored = User.objects.get(pk=self.mona.pk)
                        self.assertEqual(getattr(stored, field), expected)
                        self.assertEqual(stored.email, next_email if accepted else self.mona.email)

    def test_email_expansion_and_invalid_normalized_syntax_are_rejected(self):
        self.login_as(self.mona)
        for email in (boundary_email("İ"), "name@İ" + "a" * 62 + ".test"):
            with self.subTest(length=len(email)):
                self.assertIn("email", RegistrationForm(self.registration_data(email=email)).errors)
                response = self.client.post(reverse("accounts:profile"), {
                    "email": email, "first_name": self.mona.first_name, "last_name": self.mona.last_name,
                })
                self.assertIn("email", response.context["form"].errors)
                response = self.client.patch(reverse("api_profile"), {"email": email}, content_type="application/json")
                self.assertEqual(response.status_code, 400)
                self.assertIn("email", response.json())
        self.assertEqual(User.objects.get(pk=self.mona.pk).email, self.mona.email)

    def test_email_blank_rejection_and_omission_are_independent_of_other_accounts(self):
        self.login_as(self.mona)
        url = reverse("api_profile")
        for other_email in ("other@example.test", ""):
            User.objects.filter(pk=self.karim.pk).update(email=other_email)
            for invalid in ("", "   ", None):
                with self.subTest(other_email=other_email, invalid=invalid):
                    response = self.client.patch(url, {"email": invalid}, content_type="application/json")
                    self.assertEqual(response.status_code, 400)
                    self.assertIn("email", response.json())
        self.assertEqual(User.objects.get(pk=self.mona.pk).email, self.mona.email)
        User.objects.filter(pk=self.mona.pk).update(email="")
        response = self.client.patch(url, {"first_name": "أَمَل"}, content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(User.objects.get(pk=self.mona.pk).email, "")

    def test_email_self_exclusion_and_duplicates_are_preserved(self):
        self.login_as(self.mona)
        url = reverse("api_profile")
        for email, status in (
            ("  " + self.mona.email.upper() + "  ", 200),
            (self.karim.email.upper(), 400),
        ):
            response = self.client.patch(url, {"email": email}, content_type="application/json")
            self.assertEqual(response.status_code, status)
        self.assertEqual(User.objects.get(pk=self.mona.pk).email, self.mona.email)

    def test_catalog_and_api_search_use_the_same_cleaned_query(self):
        visible = Course.objects.create(code="ARB101", title="أمن البرمجيات", instructor=self.sara)
        Course.objects.create(code="ARB102", title=visible.title, instructor=self.sara, is_published=False)
        long_title = "a" * 50
        Course.objects.create(code="TXT101", title=long_title, instructor=self.sara)
        self.login_as(self.mona)
        for query in ("أمن", "  أمن  ", "\tأمن\n", "  ", "sEcUrE", long_title, "أمن!", "a" * 51):
            with self.subTest(query=query):
                html = self.client.get(reverse("courses:catalog"), {"q": query})
                api = self.client.get(reverse("api_courses"), {"q": query})
                self.assertEqual(html.status_code, 200)
                if query in ("أمن!", "a" * 51):
                    self.assertIn("q", html.context["form"].errors)
                    self.assertIn(visible, html.context["page"].object_list)
                    self.assertEqual(api.status_code, 400)
                    self.assertIn("q", api.json())
                else:
                    self.assertEqual(api.status_code, 200)
                    html_codes = [course.code for course in html.context["page"]]
                    self.assertEqual(html_codes, [course["code"] for course in api.json()["results"]])
                    self.assertNotIn("ARB102", html_codes)
                    if "أمن" in query:
                        self.assertEqual(html_codes, ["ARB101"])

    def test_profile_authentication_csrf_and_read_only_fields(self):
        url = reverse("api_profile")
        response = self.client.patch(url, {"first_name": "أَمَل"}, content_type="application/json")
        self.assertEqual(response.status_code, 403)
        csrf_client = Client(enforce_csrf_checks=True)
        self.login_as(self.mona, client=csrf_client)
        response = csrf_client.patch(url, {"first_name": "أَمَل"}, content_type="application/json")
        self.assertEqual(response.status_code, 403)
        self.login_as(self.mona)
        response = self.client.patch(url, {
            "first_name": "أَمَل", "role": User.ROLE_ADMIN, "username": "other", "mfa_enabled": True,
        }, content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.mona.refresh_from_db()
        self.assertEqual((self.mona.first_name, self.mona.role, self.mona.username, self.mona.mfa_enabled),
                         ("أَمَل", User.ROLE_STUDENT, "mona", False))
