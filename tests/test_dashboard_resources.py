"""M3-13 regressions for bounded dashboard and catalog queries."""

import uuid
import warnings

from django.core.paginator import UnorderedObjectListWarning
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from accounts.models import User
from assignments.models import Assignment, Submission
from courses.models import Course, Enrollment

from .base import SecureLearnTestCase


class DashboardResourceTests(SecureLearnTestCase):
    def make_courses(self, prefix, count, instructor):
        return Course.objects.bulk_create([
            Course(code=f"{prefix}{number:03}", title=f"Fictional {prefix} course {number}", instructor=instructor)
            for number in range(count)
        ])

    def make_assignments(self, course, count):
        return Assignment.objects.bulk_create([
            Assignment(course=course, title=f"Exercise {number}", due_at=self.assignment.due_at)
            for number in range(count)
        ])

    def submission(self, assignment, student):
        return Submission(
            assignment=assignment, student=student, original_name="worksheet.pdf",
            stored_name=f"{uuid.uuid4().hex}.pdf", content_type="application/pdf", size_bytes=1, sha256="a" * 64,
        )

    def test_student_dashboard_pages_enrollment_and_uses_scoped_submission_status(self):
        courses = self.make_courses("STU", 16, self.sara)
        Enrollment.objects.bulk_create([Enrollment(course=course, student=self.mona) for course in courses])
        Enrollment.objects.filter(student=self.mona).update(enrolled_at=self.assignment.due_at)
        own = self.make_assignments(courses[0], 11)
        outside = self.make_assignments(self.mth201, 1)[0]
        Submission.objects.bulk_create([
            self.submission(self.assignment, self.mona), self.submission(own[0], self.karim),
        ])

        self.login_as(self.mona)
        url = reverse("courses:student_dashboard")
        with CaptureQueriesContext(connection) as captured:
            first = self.client.get(url)
            queries = [entry["sql"].upper() for entry in captured]
        second = self.client.get(url, {"page": 2})
        first_page, second_page = first.context["page"], second.context["page"]
        self.assertEqual(len(first_page), 15)
        self.assertEqual(len(second_page), 2)
        self.assertEqual({item.course_id for item in first_page}.intersection(
            item.course_id for item in second_page), set())
        self.assertContains(first, "?page=2")
        upcoming = list(first.context["upcoming"])
        self.assertEqual(len(upcoming), 10)
        self.assertNotIn(outside.pk, [assignment.pk for assignment in upcoming])
        self.assertTrue(upcoming[0].is_submitted)
        self.assertFalse(upcoming[1].is_submitted)
        self.assertTrue(any('FROM "ASSIGNMENTS_ASSIGNMENT"' in sql and "EXISTS" in sql and "LIMIT 10" in sql
                            for sql in queries))
        self.assertFalse(any(sql.startswith('SELECT "ASSIGNMENTS_SUBMISSION"."ASSIGNMENT_ID"')
                             for sql in queries))

    def test_catalog_marks_only_visible_enrollments_and_avoids_grouped_pagination_count(self):
        courses = self.make_courses("CAT", 12, self.sara)
        Enrollment.objects.bulk_create([
            Enrollment(course=courses[0], student=self.mona),
            Enrollment(course=courses[0], student=self.karim),
            Enrollment(course=courses[11], student=self.mona),
        ])
        Course.objects.filter(pk=courses[1].pk).update(is_published=False)
        self.login_as(self.mona)
        with CaptureQueriesContext(connection) as captured:
            response = self.client.get(reverse("courses:catalog"), {"q": "Fictional CAT"})
        page = response.context["page"]
        self.assertEqual(len(page), 10)
        self.assertEqual(page.paginator.count, 11)
        self.assertNotIn(courses[1].pk, [course.pk for course in page])
        self.assertEqual(page[0].student_count, 2)
        self.assertTrue(page[0].is_enrolled)
        self.assertFalse(page[1].is_enrolled)
        self.assertContains(response, "q=Fictional+CAT")
        queries = [entry["sql"].upper() for entry in captured]
        counts = [sql for sql in queries if sql.startswith("SELECT COUNT(*)") and 'FROM "COURSES_COURSE"' in sql]
        self.assertEqual(len(counts), 1)
        self.assertNotIn("GROUP BY", counts[0])
        self.assertNotIn("COURSES_ENROLLMENT", counts[0])
        self.assertFalse(any(sql.startswith('SELECT "COURSES_ENROLLMENT"."COURSE_ID"') for sql in queries))

    def test_instructor_dashboard_pages_own_courses_and_caps_grading_queue(self):
        self.make_courses("TEA", 16, self.sara)
        Enrollment.objects.create(course=self.css404, student=self.karim)
        own = self.make_assignments(self.css404, 22)
        outside = self.make_assignments(self.mth201, 1)[0]
        submissions = Submission.objects.bulk_create([
            self.submission(assignment, self.mona) for assignment in [*own, outside]
        ])
        Submission.objects.filter(pk__in=[item.pk for item in submissions]).update(
            submitted_at=self.assignment.due_at
        )
        self.login_as(self.sara)
        url = reverse("courses:instructor_dashboard")
        first = self.client.get(url)
        second = self.client.get(url, {"page": 2})
        page = first.context["page"]
        self.assertEqual(len(page), 15)
        self.assertEqual(len(second.context["page"]), 2)
        self.assertTrue(all(course.instructor_id == self.sara.pk for course in page))
        self.assertEqual(page[0].pk, self.css404.pk)
        self.assertEqual((page[0].student_count, page[0].assignment_count), (2, 23))
        self.assertEqual((page[1].student_count, page[1].assignment_count), (0, 0))
        self.assertEqual([row.pk for row in first.context["to_grade"]],
                         [row.pk for row in submissions[:-1]][::-1][:20])

    def test_grade_pages_keep_historical_download_links_and_hide_other_students(self):
        assignments = self.make_assignments(self.css404, 21)
        own = Submission.objects.bulk_create([self.submission(assignment, self.mona) for assignment in assignments])
        other = self.submission(self.assignment, self.karim)
        other.save()
        Submission.objects.filter(student=self.mona).update(submitted_at=self.assignment.due_at)
        Enrollment.objects.filter(student=self.mona).delete()
        Course.objects.filter(pk=self.css404.pk).update(is_published=False)
        self.login_as(self.mona)
        url = reverse("assignments:my_grades")
        first = self.client.get(url)
        second = self.client.get(url, {"page": 2})
        self.assertEqual([row.pk for row in first.context["page"]], [row.pk for row in own[:0:-1]])
        self.assertEqual([row.pk for row in second.context["page"]], [own[0].pk])
        self.assertContains(second, reverse("assignments:submission_download", args=[own[0].pk]))
        self.assertNotContains(first, reverse("assignments:submission_download", args=[other.pk]))

    def test_admin_course_pages_are_ordered_and_dashboard_counts_stay_correct(self):
        self.make_courses("ADM", 16, self.sara)
        User.objects.filter(pk=self.omar.pk).update(is_active=False)
        self.login_as(self.admin)
        url = reverse("security:courses")
        with warnings.catch_warnings():
            warnings.simplefilter("error", UnorderedObjectListWarning)
            first = self.client.get(url)
            second = self.client.get(url, {"page": 2})
        first_codes = [course.code for course in first.context["page"]]
        second_codes = [course.code for course in second.context["page"]]
        self.assertEqual((len(first_codes), len(second_codes)), (15, 3))
        self.assertEqual(first_codes + second_codes, sorted(first_codes + second_codes))
        response = self.client.get(reverse("security:admin_dashboard"))
        self.assertEqual(response.context["user_counts"]["student"], 2)
        self.assertEqual(response.context["user_counts"]["instructor"], 2)
        self.assertEqual(response.context["pending_instructors"], 1)
