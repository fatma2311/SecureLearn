"""
Top-level URL map. Each app has its own urls.py; this file only connects them.
There is no Django /admin/ site: administration happens in our own role-checked pages.
"""
from django.urls import include, path
from django.views.generic import TemplateView

public_patterns = [
    path("", TemplateView.as_view(template_name="public/home.html"), name="home"),
    path("about/", TemplateView.as_view(template_name="public/about.html"), name="about"),
]

urlpatterns = [
    path("", include((public_patterns, "public"))),
    path("accounts/", include("accounts.urls")),
    path("courses/", include("courses.urls")),
    path("assignments/", include("assignments.urls")),
    path("manage/", include("security.urls")),          # administrator pages
    path("api/", include("config.api_urls")),
]

# Custom error pages: generic messages, no stack traces or internal paths (Lecture 3).
handler400 = "security.views.error_400"
handler403 = "security.views.error_403"
handler404 = "security.views.error_404"
handler500 = "security.views.error_500"
