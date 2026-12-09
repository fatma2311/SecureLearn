"""Assignments, student submissions, and grades (the grade lives on the submission)."""
from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from courses.models import Course
from security.validators import max_bytes_validator, validate_no_control_chars, validate_title


class Assignment(models.Model):
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="assignments")
    title = models.CharField(max_length=120, validators=[validate_title])
    instructions = models.TextField(max_length=4000, validators=[validate_no_control_chars,
                                                                 max_bytes_validator(8000)])
    due_at = models.DateTimeField()
    max_points = models.PositiveSmallIntegerField(
        default=100, validators=[MinValueValidator(1), MaxValueValidator(1000)])
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["due_at"]
        constraints = [
            models.CheckConstraint(condition=models.Q(max_points__gte=1) & models.Q(max_points__lte=1000),
                                   name="assignment_points_range"),
        ]

    def __str__(self):
        return f"{self.course.code}: {self.title}"

    def is_open(self):
        return timezone.now() <= self.due_at


class Submission(models.Model):
    assignment = models.ForeignKey(Assignment, on_delete=models.CASCADE, related_name="submissions")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="submissions")
    stored_name = models.CharField(max_length=40, unique=True)
    original_name = models.CharField(max_length=100)
    content_type = models.CharField(max_length=50)
    size_bytes = models.PositiveIntegerField()
    sha256 = models.CharField(max_length=64)
    submitted_at = models.DateTimeField(auto_now=True)

    # grading (filled in by the instructor)
    grade = models.PositiveSmallIntegerField(null=True, blank=True)
    feedback = models.TextField(max_length=2000, blank=True, validators=[validate_no_control_chars])
    graded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                  on_delete=models.SET_NULL, related_name="graded_submissions")
    graded_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-submitted_at"]
        constraints = [
            models.UniqueConstraint(fields=["assignment", "student"], name="one_submission_per_student"),
            models.CheckConstraint(condition=models.Q(grade__isnull=True) | models.Q(grade__lte=1000),
                                   name="submission_grade_range"),
        ]
