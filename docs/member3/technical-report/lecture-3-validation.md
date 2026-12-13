# Lecture 3 — Input validation and defensive programming

## Numeric query parameters (M3-09)

The original digit-class check accepted some Unicode characters that integer conversion rejected. A very long course-filter value could also raise an exception during conversion. The pre-fix cases recorded in commit `782e8ba` produced HTTP 500 responses on catalog pagination or enrollment filtering. A query parameter should affect page selection or return a validation result without interrupting the request.

`parse_positive_ascii_int()` checks the input type, digit count, ASCII decimal membership, and numeric range before returning a usable value. Pagination accepts up to six digits, selects page one for invalid input, and clamps a valid oversized page number to the last available page. The administrator’s course filter uses the positive PostgreSQL `bigint` range. Missing or empty filters retain the authorized list, an unknown valid ID yields no matches, and a nonempty invalid filter yields an inline validation message and an empty result. The shared helper selects the page, the pagination template retains the query state, and the query readers apply the last supplied value for repeated parameters. [Validators](../../../security/validators.py) · [Pagination helper](../../../security/helpers.py) · [Pagination template](../../../templates/partials/pagination.html) · [Enrollment filter](../../../security/views.py) · [Regression tests](../../../tests/test_numeric_query_parameters.py)

The conversion boundary in `parse_positive_ascii_int()` is explicit.

```python
if not raw_value.isascii() or not raw_value.isdecimal():
    return None
value = int(raw_value)
return value if 1 <= value <= max_value else None
```

The tests exercise numeric boundaries, malformed input, page behavior, search and authorization, and the five pagination entry points then in scope. Later dashboard pagination uses the same helper. The ASCII rule applies to numeric query values. Multilingual text is handled according to its field policy.

## Names, email, and course search (M3-10)

Registration, HTML profile updates, and API profile updates previously applied different rules. Profiles could accept names outside registration limits, normalized email could exceed the stored width, the API’s blank-email behavior depended on other records, and padded multilingual search queries could behave differently across the HTML and API catalogs. Inconsistent rules allowed the choice of interface to change what a user could store or retrieve. [Regression tests](../../../tests/test_text_validation_consistency.py)

- **Names.** `normalize_person_name()` trims and applies NFC before checking 50 characters and 100 UTF-8 bytes. Letter groups can contain attached combining marks, including Arabic diacritics, and can be separated by a single space, apostrophe, or hyphen. Registration and explicit changes require a valid nonempty name. Omitted fields and exact legacy name resubmissions are preserved, including existing blanks. The existing rows required no migration or rewrite. [Shared validators](../../../security/validators.py) · [Registration and profile forms](../../../accounts/forms.py) · [Profile API](../../../accounts/api.py)
- **Email.** `normalize_account_email()` trims and lowercases before checking the resulting syntax and 254-character width. User-facing writes retain duplicate checks and profile self-exclusion. Explicitly empty, whitespace-only, or null API values produce field-level errors, while PATCH omission preserves the stored address. Database uniqueness and conflict translation close the race left by prechecks. Existing empty addresses remain valid stored legacy state. [Shared validators](../../../security/validators.py) · [Identity implementation](../../../accounts/identity.py) · [Database controls](database-and-transactions.md#case-insensitive-identity-uniqueness-m3-08)
- **Search.** The HTML and API catalogs reuse `SearchForm` and search with its cleaned value. HTML retains the form error and its catalog fallback, and the API exposes structured HTTP 400 errors for invalid input. Published-course visibility and existing authorization continue to constrain the results. [Search form](../../../courses/forms.py) · [Catalog](../../../courses/views.py) · [Course API](../../../courses/api.py)

Regression cases cover Arabic diacritics, canonical equivalents, unattached marks, character and byte boundaries, omission and explicit blanks, normalized email expansion, rejected writes preserving prior values, and protections for CSRF, ownership, and read-only fields. These rules are scoped to the reviewed fields. They do not establish a universal name, email, or Unicode policy for all future features.

## Bulk enrollment CSV (M3-11)

The prior importer could perform repeated identity queries and impose record limits after materializing input. The replacement bounds the actual read to 100 KiB plus one detection byte, decodes UTF-8 with optional BOM, and iterates a strict CSV reader with a 500-record limit. It rejects header-only files, invalid encoding or CSV syntax, the wrong column count, invalid cells, and formula-style prefixes. The accepted header specifies `username,course_code`. Error collection is bounded and messages avoid echoing untrusted cell contents. `parse_enrollment_csv()` resolves distinct usernames and course codes in batched lookups and passes identifiers to the transactional enrollment writer, which rechecks eligibility and capacity. [Parser](../../../security/csv_import.py) · [Admin entry point](../../../security/views.py) · [CSV tests](../../../tests/test_enrollment_csv.py)

Commit `982a337` records two lookup queries for 500 repeated valid records, compared with 1,000 before. This is a parser lookup count for that fixture. It excludes route processing and enrollment writes. CSV remains a bounded administrative import, and its 100 KiB file cap sits within the general HTTP request limit.

## National ID registration (M3-18)

Registration requires 14 ASCII digits and does not render the rejected ID back into the form. Duplicate claims return generic field feedback once PostgreSQL rejects the write. The uniqueness check operates on a dedicated keyed blind index while AES-GCM retains randomized ciphertext. The Lecture 3 browser run verified required fields, format validation, successful registration, and duplicate rejection against the disposable database. Database and concurrency guarantees are covered by separate automated tests. [Database design](database-and-transactions.md#national-id-uniqueness-m3-18) · [Browser acceptance](../security-testing/browser-acceptance.md)
