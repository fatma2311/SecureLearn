"""Course forms. Rules come from the model validators plus HTML attributes for the browser."""
from django import forms

from security import validators as v

from .models import Course


class CourseForm(forms.ModelForm):
    class Meta:
        model = Course
        # instructor is NOT a field: it is set from request.user in the view (no mass assignment)
        fields = ["code", "title", "description", "max_students", "is_published"]
        widgets = {
            "code": forms.TextInput(attrs={"pattern": v.COURSE_CODE_PATTERN.strip("^$"), "maxlength": 7}),
            "title": forms.TextInput(attrs={"maxlength": 120, "minlength": 3}),
            "description": forms.Textarea(attrs={"maxlength": 2000, "rows": 5}),
            "max_students": forms.NumberInput(attrs={"min": 1, "max": 300}),
        }


class MaterialUploadForm(forms.Form):
    title = forms.CharField(max_length=120, validators=[v.validate_title])
    file = forms.FileField(help_text="PDF, PNG or JPG, maximum 10 MB.",
                           widget=forms.ClearableFileInput(attrs={"accept": ".pdf,.png,.jpg,.jpeg",
                                                                 "data-max-bytes": 10 * 1024 * 1024}))


class SearchForm(forms.Form):
    q = forms.CharField(required=False, max_length=50, validators=[v.validate_search], label="Search")
