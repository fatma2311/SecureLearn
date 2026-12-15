from django.contrib.auth import views as auth_views
from django.urls import path, reverse_lazy

from . import views

app_name = "accounts"

urlpatterns = [
    path("register/", views.register, name="register"),
    path("login/", views.login_view, name="login"),
    path("login/verify/", views.mfa_verify, name="mfa_verify"),
    path("mfa/setup/", views.mfa_setup, name="mfa_setup"),
    path("mfa/disable/", views.mfa_disable, name="mfa_disable"),
    path("logout/", views.logout_view, name="logout"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("profile/", views.profile, name="profile"),
    path("password/change/", views.SecurePasswordChangeView.as_view(), name="password_change"),
    # Password reset: Django's built-in views. Tokens are single-use, signed and time-limited;
    # the form gives the same answer whether or not the e-mail exists.
    path("password/reset/", auth_views.PasswordResetView.as_view(
        template_name="registration/reset_form.html",
        email_template_name="registration/reset_email.txt",
        subject_template_name="registration/reset_subject.txt",
        success_url=reverse_lazy("accounts:password_reset_done")), name="password_reset"),
    path("password/reset/sent/", auth_views.PasswordResetDoneView.as_view(
        template_name="registration/reset_done.html"), name="password_reset_done"),
    path("password/reset/<uidb64>/<token>/", views.SecurePasswordResetConfirmView.as_view(
        template_name="registration/reset_confirm.html",
        success_url=reverse_lazy("accounts:password_reset_complete")), name="password_reset_confirm"),
    path("password/reset/complete/", auth_views.PasswordResetCompleteView.as_view(
        template_name="registration/reset_complete.html"), name="password_reset_complete"),
]
