"""
Course API endpoints (Lecture 8: secure API design).

GET /api/courses/?q=...      any logged-in user: published courses (search validated by allow list)
GET /api/my/enrollments/     students only: their own enrollments
GET /api/my/grades/          students only: their own graded submissions

All are read-only, require login (session + CSRF), are rate limited, and only return
explicitly listed fields (no password hashes, no encrypted fields, no internal file names).
"""
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import generics, permissions, serializers
from rest_framework.exceptions import ValidationError

from assignments.models import Submission
from security.validators import validate_search

from .models import Course, Enrollment
from .views import search_courses


class IsStudent(permissions.BasePermission):
    message = "Only students can use this endpoint."

    def has_permission(self, request, view):
        return request.user.is_authenticated and request.user.is_student


class CourseSerializer(serializers.ModelSerializer):
    instructor = serializers.CharField(source="instructor.get_full_name")
    student_count = serializers.IntegerField()

    class Meta:
        model = Course
        fields = ["id", "code", "title", "description", "instructor", "max_students", "student_count"]


class EnrollmentSerializer(serializers.ModelSerializer):
    course_code = serializers.CharField(source="course.code")
    course_title = serializers.CharField(source="course.title")

    class Meta:
        model = Enrollment
        fields = ["course_code", "course_title", "enrolled_at"]


class GradeSerializer(serializers.ModelSerializer):
    course_code = serializers.CharField(source="assignment.course.code")
    assignment = serializers.CharField(source="assignment.title")
    max_points = serializers.IntegerField(source="assignment.max_points")

    class Meta:
        model = Submission
        fields = ["course_code", "assignment", "grade", "max_points", "feedback", "graded_at"]


class CourseListAPI(generics.ListAPIView):
    serializer_class = CourseSerializer

    def get_queryset(self):
        query = self.request.query_params.get("q", "")
        try:
            validate_search(query)       # same allow list as the website search
        except DjangoValidationError:    # only the validator's own error; real bugs still surface as 500
            raise ValidationError({"q": "Search may contain up to 50 letters, digits, spaces, . - ' only."})
        return search_courses(query)


class MyEnrollmentsAPI(generics.ListAPIView):
    serializer_class = EnrollmentSerializer
    permission_classes = [IsStudent]

    def get_queryset(self):
        return Enrollment.objects.filter(student=self.request.user).select_related("course")


class MyGradesAPI(generics.ListAPIView):
    serializer_class = GradeSerializer
    permission_classes = [IsStudent]

    def get_queryset(self):
        return (Submission.objects.filter(student=self.request.user, grade__isnull=False)
                .select_related("assignment", "assignment__course"))
