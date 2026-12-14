"""
Bulk enrollment from a CSV file (Lecture 9: secure parsing of untrusted data).

The file comes from outside, so we treat it as data only:
  - never eval()/exec() anything; Python's csv module only splits text into cells
  - size limit (100 KB) and row limit (500) -> bounded memory and CPU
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


def parse_enrollment_csv(uploaded_file):
    """Returns a list of (student, course) pairs, or raises CSVRejected with a list of errors."""
    if not (uploaded_file.name or "").lower().endswith(".csv"):
        raise CSVRejected(["The file must be a .csv file."])
    if uploaded_file.size > MAX_CSV_BYTES:
        raise CSVRejected(["The CSV file is larger than 100 KB."])

    raw = uploaded_file.read(MAX_CSV_BYTES + 1)            # bounded read
    if len(raw) > MAX_CSV_BYTES:
        raise CSVRejected(["The CSV file is larger than 100 KB."])
    try:
        text = raw.decode("utf-8-sig")                      # strict: bad bytes raise an error
    except UnicodeDecodeError:
        raise CSVRejected(["The file is not valid UTF-8 text."])

    rows = list(csv.reader(io.StringIO(text)))
    if not rows or [cell.strip().lower() for cell in rows[0]] != EXPECTED_HEADER:
        raise CSVRejected(["The first line must be exactly: username,course_code"])
    data_rows = rows[1:]
    if len(data_rows) > MAX_ROWS:
        raise CSVRejected([f"Too many rows (maximum {MAX_ROWS})."])

    errors = []
    pairs = []
    for line_number, row in enumerate(data_rows, start=2):
        if len(errors) >= 20:
            errors.append("... more errors not shown.")
            break
        if len(row) != 2:
            errors.append(f"Line {line_number}: expected 2 values, found {len(row)}.")
            continue
        username, course_code = row[0].strip(), row[1].strip()
        if row[0].startswith(FORMULA_PREFIXES) or row[1].startswith(FORMULA_PREFIXES):
            errors.append(f"Line {line_number}: values may not start with = + - @ (formula).")
            continue
        if not re.fullmatch(USERNAME_PATTERN, username) or not re.fullmatch(COURSE_CODE_PATTERN, course_code):
            errors.append(f"Line {line_number}: invalid username or course code format.")
            continue
        student = User.objects.filter(username=username, role=User.ROLE_STUDENT, is_active=True).first()
        course = Course.objects.filter(code=course_code).first()
        if student is None or course is None:
            errors.append(f"Line {line_number}: unknown active student or course.")
            continue
        pairs.append((student, course))

    if errors:
        raise CSVRejected(errors)
    return pairs
