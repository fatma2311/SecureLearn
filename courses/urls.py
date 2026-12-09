from django.urls import path

from . import views

app_name = "courses"

urlpatterns = [
    path("", views.catalog, name="catalog"),
    path("student/", views.student_dashboard, name="student_dashboard"),
    path("instructor/", views.instructor_dashboard, name="instructor_dashboard"),
    path("new/", views.course_create, name="course_create"),
    path("<int:course_id>/", views.course_detail, name="course_detail"),
    path("<int:course_id>/edit/", views.course_edit, name="course_edit"),
    path("<int:course_id>/delete/", views.course_delete, name="course_delete"),
    path("<int:course_id>/enroll/", views.enroll, name="enroll"),
    path("<int:course_id>/unenroll/", views.unenroll, name="unenroll"),
    path("<int:course_id>/materials/new/", views.material_upload, name="material_upload"),
    path("materials/<int:material_id>/download/", views.material_download, name="material_download"),
    path("materials/<int:material_id>/delete/", views.material_delete, name="material_delete"),
]
