"""
Extra password rule (Lecture 6: password policy - length AND complexity).
Django's built-in validators already check: minimum length 12, a list of 20,000 common
passwords, similarity to the username/e-mail, and all-numeric passwords.
"""
from django.core.exceptions import ValidationError


class LetterAndDigitValidator:
    def validate(self, password, user=None):
        has_letter = any(ch.isalpha() for ch in password)
        has_digit = any(ch.isdigit() for ch in password)
        if not (has_letter and has_digit):
            raise ValidationError("The password must contain at least one letter and one digit.",
                                  code="password_no_letter_digit")

    def get_help_text(self):
        return "Your password must contain at least one letter and one digit."
