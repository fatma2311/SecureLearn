"""All REST API endpoints in one place (Lecture 5: a short, known list = a small attack surface)."""
from django.urls import path

from accounts.api import ProfileAPI
from courses.api import CourseListAPI, MyEnrollmentsAPI, MyGradesAPI
from security.api import SecurityEventsAPI

urlpatterns = [
    path("profile/", ProfileAPI.as_view(), name="api_profile"),
    path("courses/", CourseListAPI.as_view(), name="api_courses"),
    path("my/enrollments/", MyEnrollmentsAPI.as_view(), name="api_my_enrollments"),
    path("my/grades/", MyGradesAPI.as_view(), name="api_my_grades"),
    path("admin/security-events/", SecurityEventsAPI.as_view(), name="api_security_events"),
]
