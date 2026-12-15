"""
Shared input validation rules (Lecture 3: allow lists; Lecture 4: length/byte limits).

The idea from Lecture 3: "define what good data looks like and reject everything else".
Each rule below is an allow list: a regular expression of the ONLY characters and format
we accept. All patterns use fullmatch-style anchors (^...$) and fixed upper bounds, so a
long input cannot make the regex slow (Lecture 9: CPU exhaustion / ReDoS).

Free-text fields (descriptions, feedback) cannot use a strict character allow list, so for
them we limit length, reject control characters, and rely on output encoding when they
are displayed (Lecture 8).
"""
import re
import unicodedata

from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator, validate_email
from django.utils.deconstruct import deconstructible

# ---- allow-list patterns -------------------------------------------------
USERNAME_PATTERN = r"^[A-Za-z0-9_.]{3,30}$"
COURSE_CODE_PATTERN = r"^[A-Z]{2,4}[0-9]{3}$"                    # e.g. CSS404
TITLE_PATTERN = r"^[\w .,:;'()&/+#\-]{3,120}$"
PHONE_PATTERN = r"^\+?[0-9]{8,15}$"
NATIONAL_ID_PATTERN = r"^[0-9]{14}$"                             # fictional 14-digit ID
SEARCH_PATTERN = r"^[\w .\-']{0,50}$"

validate_username = RegexValidator(
    USERNAME_PATTERN, "Username: 3-30 characters, letters, digits, dot or underscore only.")
validate_course_code = RegexValidator(
    COURSE_CODE_PATTERN, "Course code: 2-4 capital letters followed by 3 digits, e.g. CSS404.")
validate_title = RegexValidator(
    TITLE_PATTERN, "Title: 3-120 characters; letters, digits, spaces and . , : ; ' ( ) & / + # - only.")
validate_phone = RegexValidator(PHONE_PATTERN, "Phone: 8-15 digits, optional leading +.")
validate_national_id = RegexValidator(NATIONAL_ID_PATTERN, "National ID: exactly 14 digits.")
validate_search = RegexValidator(
    SEARCH_PATTERN, "Search: up to 50 letters, digits, spaces, dots, hyphens or apostrophes.")

CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def validate_no_control_chars(value):
    """Reject invisible control characters (NUL bytes etc.) in free text. Newlines and tabs are allowed."""
    if CONTROL_CHARS.search(value):
        raise ValidationError("Text contains characters that are not allowed.")


@deconstructible
class MaxBytesValidator:
    """
    Lecture 4: check the ENCODED size in bytes, not the number of characters.
    One Arabic letter is 2 bytes in UTF-8, so 100 characters can be 200 bytes.
    (A class instead of a closure so Django migrations can store it.)
    """

    def __init__(self, limit):
        self.limit = limit

    def __call__(self, value):
        if len(value.encode("utf-8")) > self.limit:
            raise ValidationError(f"Text is too long (maximum {self.limit} bytes).")

    def __eq__(self, other):
        return isinstance(other, MaxBytesValidator) and other.limit == self.limit


def max_bytes_validator(limit):
    return MaxBytesValidator(limit)


def normalize_person_name(value):
    """Normalize a name and validate its length and letter/mark groups."""
    value = unicodedata.normalize("NFC", value.strip())
    if len(value) > 50:
        raise ValidationError("Name is too long (maximum 50 characters).", code="max_length")
    parts = re.split(r"[ '\-]", value)
    if len(parts) > 5 or any(
        not part or not part[0].isalpha()
        or any(unicodedata.category(char)[0] not in "LM" for char in part[1:])
        for part in parts
    ):
        raise ValidationError(
            "Use letters and attached marks, separated by single spaces, apostrophes or hyphens.",
            code="invalid",
        )
    if len(value.encode("utf-8")) > 100:
        raise ValidationError("Name is too long (maximum 100 UTF-8 bytes).", code="max_bytes")
    return value


def normalize_account_email(value):
    """Validate the address that will actually be written to the account."""
    value = value.strip().lower()
    if len(value) > 254:
        raise ValidationError("Email is too long (maximum 254 characters).", code="max_length")
    validate_email(value)
    return value


def parse_positive_ascii_int(raw_value, *, max_value):
    """Parse a positive query value within the range and digit count of max_value."""
    if not isinstance(raw_value, str) or not 0 < len(raw_value) <= len(str(max_value)):
        return None
    if not raw_value.isascii() or not raw_value.isdecimal():
        return None
    value = int(raw_value)
    return value if 1 <= value <= max_value else None


def validate_page_number(raw_value, last_page):
    """Accept up to six digits and clamp valid pages to the available range."""
    page = parse_positive_ascii_int(raw_value, max_value=999_999)
    return min(page or 1, max(last_page, 1))
