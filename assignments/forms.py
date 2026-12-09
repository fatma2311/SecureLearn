"""Assignment, submission and grading forms with type, format and range checks (Lectures 3 and 4)."""
from datetime import timedelta

from django import forms
from django.utils import timezone

from .models import Assignment, Submission


class AssignmentForm(forms.ModelForm):
    class Meta:
        model = Assignment
        fields = ["title", "instructions", "due_at", "max_points"]       # course is set by the view
        widgets = {
            "title": forms.TextInput(attrs={"maxlength": 120, "minlength": 3}),
            "instructions": forms.Textarea(attrs={"maxlength": 4000, "rows": 6}),
            "due_at": forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
            "max_points": forms.NumberInput(attrs={"min": 1, "max": 1000}),
        }

    def clean_due_at(self):
        """Range check for dates: not in the past, not more than one year ahead."""
        due_at = self.cleaned_data["due_at"]
        now = timezone.now()
        if due_at < now - timedelta(minutes=1):
            raise forms.ValidationError("The due date cannot be in the past.")
        if due_at > now + timedelta(days=365):
            raise forms.ValidationError("The due date must be within one year.")
        return due_at


class SubmissionForm(forms.Form):
    file = forms.FileField(help_text="PDF, PNG or JPG, maximum 10 MB.",
                           widget=forms.ClearableFileInput(attrs={"accept": ".pdf,.png,.jpg,.jpeg",
                                                                 "data-max-bytes": 10 * 1024 * 1024}))


class GradeForm(forms.ModelForm):
    class Meta:
        model = Submission
        fields = ["grade", "feedback"]
        widgets = {"feedback": forms.Textarea(attrs={"maxlength": 2000, "rows": 4})}

    def __init__(self, *args, max_points, **kwargs):
        super().__init__(*args, **kwargs)
        self.max_points = max_points
        self.fields["grade"].required = True
        self.fields["grade"].widget.attrs.update({"min": 0, "max": max_points})

    def clean_grade(self):
        """Integer range check 0..max_points BEFORE the value is stored (Lecture 4)."""
        grade = self.cleaned_data["grade"]
        if grade is None or not (0 <= grade <= self.max_points):
            raise forms.ValidationError(f"Grade must be between 0 and {self.max_points}.")
        return grade
