"""Administrator forms. Filters are validated with allow lists just like normal input (Lecture 3)."""
from django import forms
from django.core.validators import RegexValidator

from accounts.models import User

from . import validators as v
from .models import EVENT_TYPES


class UserSearchForm(forms.Form):
    q = forms.CharField(required=False, max_length=50, validators=[v.validate_search], label="Search")
    role = forms.ChoiceField(required=False, choices=[("", "All roles")] + User.ROLE_CHOICES)
    status = forms.ChoiceField(required=False, choices=[("", "Any status"), ("active", "Active"),
                                                        ("pending", "Inactive / pending")])


class RoleForm(forms.Form):
    role = forms.ChoiceField(choices=User.ROLE_CHOICES)


class EventFilterForm(forms.Form):
    category = forms.ChoiceField(required=False, choices=[("", "All"), ("security", "Security"), ("audit", "Audit")])
    event_type = forms.ChoiceField(required=False,
                                   choices=[("", "All types")] + [(name, name) for name in sorted(EVENT_TYPES)])
    severity = forms.ChoiceField(required=False, choices=[("", "Any"), ("info", "Info"),
                                                          ("warning", "Warning"), ("critical", "Critical")])
    username = forms.CharField(required=False, max_length=30,
                               validators=[RegexValidator(r"^[A-Za-z0-9_.]{0,30}$")])


class BulkEnrollForm(forms.Form):
    file = forms.FileField(label="CSV file (username,course_code)",
                           widget=forms.ClearableFileInput(attrs={"accept": ".csv"}))
