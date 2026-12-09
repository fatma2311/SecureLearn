from django.urls import path

from . import views

app_name = "assignments"

urlpatterns = [
    path("course/<int:course_id>/new/", views.assignment_create, name="create"),
    path("<int:assignment_id>/", views.assignment_detail, name="detail"),
    path("<int:assignment_id>/edit/", views.assignment_edit, name="edit"),
    path("<int:assignment_id>/delete/", views.assignment_delete, name="delete"),
    path("<int:assignment_id>/submit/", views.submit, name="submit"),
    path("submissions/<int:submission_id>/download/", views.submission_download, name="submission_download"),
    path("submissions/<int:submission_id>/grade/", views.grade_submission, name="grade"),
    path("grades/", views.my_grades, name="my_grades"),
]
