"""
Bulk enrollment from a CSV file (Lecture 9: secure parsing of untrusted data).

The file comes from outside, so we treat it as data only:
  - never eval()/exec() anything; Python's csv module only splits text into cells
  - size limit (100 KiB) and record limit (500) -> bounded memory and CPU
  - strict UTF-8 decoding: invalid bytes reject the file
  - exact header and exactly 2 cells per row (allow list for the structure)
  - each cell validated with the same regex rules as the forms
  - cells starting with = + - @ are rejected: spreadsheet programs would run them as formulas
    ("CSV injection") if someone later opens an export in Excel
  - all-or-nothing: if any row is wrong, nothing is imported
"""
import csv
import io
import re

from accounts.models import User
from courses.models import Course

from .validators import COURSE_CODE_PATTERN, USERNAME_PATTERN

MAX_CSV_BYTES = 100 * 1024
MAX_ROWS = 500
EXPECTED_HEADER = ["username", "course_code"]
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class CSVRejected(Exception):
    def __init__(self, errors):
        super().__init__("; ".join(errors))
        self.errors = errors


def _parse_rows(text):
    rows = []
    errors = []
    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        header = next(reader, None)
        if not header or [cell.strip().lower() for cell in header] != EXPECTED_HEADER:
            raise CSVRejected(["The first line must be exactly: username,course_code"])
        for line_number, row in enumerate(reader, start=2):
            if line_number > MAX_ROWS + 1:
                raise CSVRejected([f"Too many rows (maximum {MAX_ROWS})."])
            if len(row) != 2:
                errors.append(f"Row {line_number}: expected 2 values, found {len(row)}.")
            elif row[0].startswith(FORMULA_PREFIXES) or row[1].startswith(FORMULA_PREFIXES):
                errors.append(f"Row {line_number}: values may not start with = + - @ (formula).")
            else:
                username, course_code = row[0].strip(), row[1].strip()
                if re.fullmatch(USERNAME_PATTERN, username) and re.fullmatch(COURSE_CODE_PATTERN, course_code):
                    rows.append((line_number, username, course_code))
                else:
                    errors.append(f"Row {line_number}: invalid username or course code format.")
            if len(errors) >= 20:
                break
    except csv.Error:
        raise CSVRejected(["The file contains malformed CSV."]) from None
    if errors:
        raise CSVRejected(errors)
    if not rows:
        raise CSVRejected(["No enrollment rows supplied."])
    return rows


def parse_enrollment_csv(uploaded_file):
    """Resolve CSV rows to (student_id, course_id) pairs for the enrollment writer."""
    if not (uploaded_file.name or "").lower().endswith(".csv"):
        raise CSVRejected(["The file must be a .csv file."])
    if uploaded_file.size is not None and uploaded_file.size > MAX_CSV_BYTES:
        raise CSVRejected(["The CSV file is larger than 100 KiB."])
    raw = uploaded_file.read(MAX_CSV_BYTES + 1)
    if len(raw) > MAX_CSV_BYTES:
        raise CSVRejected(["The CSV file is larger than 100 KiB."])
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise CSVRejected(["The file is not valid UTF-8 text."]) from None
    rows = _parse_rows(text)
    students = User.objects.only("username").in_bulk({row[1] for row in rows}, field_name="username")
    courses = Course.objects.only("code").in_bulk({row[2] for row in rows}, field_name="code")
    errors = []
    pairs = []
    for line_number, username, course_code in rows:
        if username not in students or course_code not in courses:
            errors.append(f"Row {line_number}: unknown student or course.")
            if len(errors) >= 20:
                break
        else:
            pairs.append((students[username].pk, courses[course_code].pk))
    if errors:
        raise CSVRejected(errors)
    return pairs
