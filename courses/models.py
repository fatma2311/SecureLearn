"""
Courses, enrollments and course materials.

Database constraints repeat the most important rules (unique course code, one enrollment per
student and course, 1-300 seats), so even a bug in a form cannot store invalid data
(Lecture 3: defensive programming - validate at every layer).
"""
from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from security.validators import (max_bytes_validator, validate_course_code,
                                 validate_no_control_chars, validate_title)


class Course(models.Model):
    code = models.CharField(max_length=7, unique=True, validators=[validate_course_code])
    title = models.CharField(max_length=120, validators=[validate_title, max_bytes_validator(200)])
    description = models.TextField(max_length=2000, blank=True,
                                   validators=[validate_no_control_chars, max_bytes_validator(4000)])
    instructor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT,
                                   related_name="courses_taught")
    max_students = models.PositiveSmallIntegerField(
        default=50, validators=[MinValueValidator(1), MaxValueValidator(300)])
    is_published = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["code"]
        constraints = [
            models.CheckConstraint(condition=models.Q(max_students__gte=1) & models.Q(max_students__lte=300),
                                   name="course_max_students_range"),
        ]

    def __str__(self):
        return f"{self.code} - {self.title}"

    # ---- object-level permission helpers (Lecture 6: authorization) ----
    def is_enrolled(self, user):
        return self.enrollments.filter(student=user).exists()

    def can_manage(self, user):
        """Only the owning instructor or an administrator may change this course."""
        return user.is_admin_role or (user.is_instructor and self.instructor_id == user.id)

    def can_view_content(self, user):
        """Materials and assignments: owner, admin, or an enrolled student."""
        return self.can_manage(user) or (user.is_student and self.is_enrolled(user))

    def seats_left(self):
        return self.max_students - self.enrollments.count()


class Enrollment(models.Model):
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="enrollments")
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="enrollments")
    enrolled_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-enrolled_at"]
        constraints = [models.UniqueConstraint(fields=["student", "course"], name="unique_enrollment")]


class Material(models.Model):
    """A learning resource file. The file itself lives in private storage, not in the database."""
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="materials")
    title = models.CharField(max_length=120, validators=[validate_title])
    stored_name = models.CharField(max_length=40, unique=True)     # random UUID name on disk
    original_name = models.CharField(max_length=100)               # shown to users (escaped)
    content_type = models.CharField(max_length=50)
    size_bytes = models.PositiveIntegerField()
    sha256 = models.CharField(max_length=64)                       # integrity check at download
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-uploaded_at"]
