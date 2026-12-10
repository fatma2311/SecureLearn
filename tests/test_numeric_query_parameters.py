"""M3-09 regression coverage for shared pagination and enrollment filtering.

Before the fix, superscript digits raised ValueError and returned HTTP 500
in both views. A 4,301-digit ASCII course filter also returned HTTP 500 on
the baseline Python 3.12 configuration, while pagination fell back to page 1.
"""
from django.test import SimpleTestCase
from django.urls import reverse

from accounts.models import User
from courses.models import Course, Enrollment
from security.models import SecurityEvent
from security.validators import parse_positive_ascii_int, validate_page_number

from .base import SecureLearnTestCase


class NumericQueryValidatorTests(SimpleTestCase):
    def test_positive_ascii_integer_boundaries(self):
        maximum = 2**63 - 1
        cases = (("1", 1), ("002", 2), (str(maximum), maximum),
                 ("0", None), ("-1", None), ("+1", None), (" 1 ", None),
                 ("1.0", None), ("1a", None), ("", None), ("²", None),
                 ("٢", None), ("2٢", None), (str(maximum + 1), None),
                 ("0" * 19 + "1", None), ("9" * 4301, None))
        for value, expected in cases:
            with self.subTest(value=value[:24], length=len(value)):
                self.assertEqual(parse_positive_ascii_int(value, max_value=maximum), expected)

    def test_unexpected_types_are_invalid(self):
        for value in (None, 2, True, 2.0, b"2", ["2"], {"page": "2"}):
            with self.subTest(value=value):
                self.assertIsNone(parse_positive_ascii_int(value, max_value=10))
                self.assertEqual(validate_page_number(value, 3), 1)

    def test_pagination_clamps_only_valid_numbers(self):
        for value, last_page, expected in (
            ("1", 3, 1), ("3", 3, 3), ("4", 3, 3), ("999999", 3, 3),
            ("1000000", 3, 1), ("000002", 3, 2), ("2", 0, 1),
        ):
            with self.subTest(value=value, last_page=last_page):
                self.assertEqual(validate_page_number(value, last_page), expected)


class NumericQueryViewTests(SecureLearnTestCase):
    pagination_routes = (
        "courses:catalog", "security:users", "security:courses",
        "security:enrollments", "security:events",
    )

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        Course.objects.bulk_create(
            Course(code=f"NUM{number:03}", title="Pagination fixture", instructor=cls.sara)
            for number in range(16)
        )
        students = User.objects.bulk_create(
            User(username=f"numeric-student-{number}", role=User.ROLE_STUDENT)
            for number in range(20)
        )
        Enrollment.objects.bulk_create(
            Enrollment(student=student, course=cls.css404) for student in students
        )
        Enrollment.objects.create(student=cls.karim, course=cls.mth201)
        SecurityEvent.objects.bulk_create(
            SecurityEvent(event_type="invalid_input", category="security", severity="warning")
            for _ in range(26)
        )

    def test_all_pagination_callers_use_same_fallback_and_last_value(self):
        self.login_as(self.admin)
        for route in self.pagination_routes:
            for values, expected in (
                (["²"], 1), (["٢"], 1), (["1000000"], 1),
                (["²", "2"], 2), (["2", "²"], 1), (["999999"], 2),
            ):
                with self.subTest(route=route, values=values):
                    response = self.client.get(reverse(route), {"page": values})
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.context["page"].number, expected)
                    self.assertEqual(response.context["page"].paginator.num_pages, 2)

    def test_missing_empty_and_nonexistent_course_filters(self):
        self.login_as(self.admin)
        url = reverse("security:enrollments")
        for query, count in (({}, 22), ({"course": ""}, 22), ({"course": str(2**63 - 1)}, 0)):
            with self.subTest(query=query):
                response = self.client.get(url, {**query, "page": "2"})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.context["page"].paginator.count, count)
                self.assertEqual(response.context["page"].number, 2 if count else 1)
                self.assertNotContains(response, "Invalid course filter.")

    def test_nonempty_invalid_course_filters_show_error_and_no_results(self):
        self.login_as(self.admin)
        url = reverse("security:enrollments")
        for value in ("0", "-1", " ", "x", "²", "٢", str(2**63), "9" * 4301):
            with self.subTest(value=value[:24], length=len(value)):
                response = self.client.get(url, {"course": value})
                self.assertContains(response, "Invalid course filter.", status_code=200)
                self.assertEqual(response.context["page"].paginator.count, 0)
                self.assertEqual(response.context["selected_course"], "")

    def test_existing_course_filter_preserves_selection_and_pagination(self):
        self.login_as(self.admin)
        url = reverse("security:enrollments")
        raw_id = f"0{self.css404.pk}"
        response = self.client.get(url, {"course": ["²", raw_id]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["selected_course"], str(self.css404.pk))
        self.assertContains(response, f'<option value="{self.css404.pk}" selected>')
        self.assertEqual(response.context["page"].paginator.count, 21)
        self.assertEqual({row.course_id for row in response.context["page"]}, {self.css404.pk})
        self.assertContains(response, f'href="?course=%C2%B2&amp;course={raw_id}&amp;page=2"')
        response = self.client.get(url, {"course": ["²", raw_id], "page": "2"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["page"].number, 2)
        self.assertEqual([row.course_id for row in response.context["page"]], [self.css404.pk])
        response = self.client.get(url, {"course": [raw_id, "²"]})
        self.assertContains(response, "Invalid course filter.")
        self.assertEqual(response.context["page"].paginator.count, 0)

    def test_catalog_search_and_admin_authorization_are_preserved(self):
        title = "أمن البرمجيات"
        course = Course.objects.create(code="ARB101", title=title, instructor=self.sara)
        url = reverse("security:enrollments")
        self.assertEqual(self.client.get(url, {"course": "²"}).status_code, 302)
        self.login_as(self.mona)
        response = self.client.get(reverse("courses:catalog"), {"q": title, "page": "²"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(list(response.context["page"]), [course])
        for route in self.pagination_routes[1:]:
            with self.subTest(route=route):
                self.assertEqual(self.client.get(reverse(route), {"page": "²"}).status_code, 403)
