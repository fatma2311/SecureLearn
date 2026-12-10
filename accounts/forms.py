"""
Account forms. Server-side validation for every field (Lecture 3).
The HTML attributes (maxlength, pattern, required) added in widgets give the same rules in the
browser for a better user experience, but the server never relies on them.

The registration form is a plain Form, not a ModelForm: only the fields listed here can ever
reach the User model, so a forged POST with role=admin or is_superuser=1 has no effect
(Lecture 8: mass assignment prevention).
"""
from django import forms
from django.contrib.auth import password_validation

from security import validators as v

from .models import User


def text_input(pattern=None, maxlength=None, **extra):
    """Small helper: an <input> with client-side validation attributes."""
    attrs = dict(extra)
    if pattern:
        attrs["pattern"] = pattern.strip("^$")
    if maxlength:
        attrs["maxlength"] = maxlength
    return forms.TextInput(attrs=attrs)


class PersonNameField(forms.CharField):
    def clean(self, value):
        value = super().clean(value)
        if value:
            return v.normalize_person_name(value)
        return value


class RegistrationForm(forms.Form):
    ACCOUNT_TYPES = [(User.ROLE_STUDENT, "Student"), (User.ROLE_INSTRUCTOR, "Instructor (needs admin approval)")]

    username = forms.CharField(max_length=30, validators=[v.validate_username],
                               widget=text_input(v.USERNAME_PATTERN, 30, autocomplete="username"))
    first_name = PersonNameField()
    last_name = PersonNameField()
    email = forms.EmailField(max_length=254)
    account_type = forms.ChoiceField(choices=ACCOUNT_TYPES)      # allow list: admin is not a choice
    national_id = forms.CharField(label="National ID (fictional, 14 digits)", max_length=14,
                                  validators=[v.validate_national_id],
                                  widget=text_input(v.NATIONAL_ID_PATTERN, 14, inputmode="numeric"))
    phone = forms.CharField(required=False, max_length=16, validators=[v.validate_phone],
                            widget=text_input(v.PHONE_PATTERN, 16, inputmode="tel"))
    password1 = forms.CharField(label="Password", max_length=128, strip=False,
                                widget=forms.PasswordInput(attrs={"minlength": 12, "autocomplete": "new-password"}))
    password2 = forms.CharField(label="Repeat password", max_length=128, strip=False,
                                widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))

    def clean_username(self):
        username = self.cleaned_data["username"]
        if User.objects.filter(username__iexact=username).exists():
            raise forms.ValidationError("This username is already taken.")
        return username

    def clean_email(self):
        email = v.normalize_account_email(self.cleaned_data["email"])
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("An account with this e-mail already exists.")
        return email

    def clean(self):
        cleaned = super().clean()
        password1 = cleaned.get("password1")
        if password1 and password1 != cleaned.get("password2"):
            self.add_error("password2", "The two passwords do not match.")
        elif password1:
            # Run the password policy with the user's own details (blocks passwords like "mona2026mona").
            candidate = User(username=cleaned.get("username", ""), email=cleaned.get("email", ""),
                             first_name=cleaned.get("first_name", ""), last_name=cleaned.get("last_name", ""))
            try:
                password_validation.validate_password(password1, candidate)
            except forms.ValidationError as error:
                self.add_error("password1", error)
        return cleaned

    def save(self):
        data = self.cleaned_data
        user = User(
            username=data["username"],
            first_name=data["first_name"],
            last_name=data["last_name"],
            email=data["email"],
            role=data["account_type"],
            # Students can log in at once; instructor accounts wait for an administrator.
            is_active=(data["account_type"] == User.ROLE_STUDENT),
        )
        user.set_password(data["password1"])      # PBKDF2 hash with a new random salt
        user.set_national_id(data["national_id"])  # AES-256-GCM
        user.set_phone(data.get("phone", ""))
        user.save()
        return user


class LoginForm(forms.Form):
    # Login fields are only length-limited: a wrong username simply fails to log in.
    username = forms.CharField(max_length=150, widget=forms.TextInput(attrs={"autocomplete": "username"}))
    password = forms.CharField(max_length=128, strip=False,
                               widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}))


class MFACodeForm(forms.Form):
    code = forms.RegexField(regex=r"^[0-9]{6}$", max_length=6, label="6-digit code",
                            error_messages={"invalid": "Enter the 6 digits shown in your authenticator app."},
                            widget=text_input(r"^[0-9]{6}$", 6, inputmode="numeric", autocomplete="one-time-code"))


class PasswordConfirmForm(forms.Form):
    """Re-authentication before a sensitive action (Lecture 8: CSRF defence / re-auth)."""
    password = forms.CharField(label="Current password", max_length=128, strip=False, widget=forms.PasswordInput)


class ProfileForm(forms.ModelForm):
    first_name = forms.CharField(required=False, strip=False)
    last_name = forms.CharField(required=False, strip=False)
    phone = forms.CharField(required=False, max_length=16, validators=[v.validate_phone],
                            widget=text_input(v.PHONE_PATTERN, 16, inputmode="tel"))

    class Meta:
        model = User
        fields = ["first_name", "last_name", "email"]      # explicit allow list of editable fields

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["email"].required = True
        self.fields["phone"].initial = self.instance.get_phone()

    def _clean_name(self, field):
        value = self.cleaned_data[field]
        original = getattr(self.instance, field)
        if self.add_prefix(field) not in self.data or value == original:
            return original
        return v.normalize_person_name(value)

    def clean_first_name(self):
        return self._clean_name("first_name")

    def clean_last_name(self):
        return self._clean_name("last_name")

    def clean_email(self):
        email = v.normalize_account_email(self.cleaned_data["email"])
        if User.objects.filter(email__iexact=email).exclude(pk=self.instance.pk).exists():
            raise forms.ValidationError("An account with this e-mail already exists.")
        return email

    def save(self, commit=True):
        user = super().save(commit=False)
        user.set_phone(self.cleaned_data.get("phone", ""))
        if commit:
            user.save()
        return user
