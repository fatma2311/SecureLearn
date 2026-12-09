from django.urls import path

from . import views

app_name = "security"

urlpatterns = [
    path("", views.admin_dashboard, name="admin_dashboard"),
    path("users/", views.user_list, name="users"),
    path("users/<int:user_id>/<str:action>/", views.user_action, name="user_action"),
    path("courses/", views.course_list, name="courses"),
    path("enrollments/", views.enrollment_list, name="enrollments"),
    path("enrollments/<int:enrollment_id>/remove/", views.enrollment_remove, name="enrollment_remove"),
    path("enrollments/bulk/", views.bulk_enroll, name="bulk_enroll"),
    path("events/", views.security_events, name="events"),
]
