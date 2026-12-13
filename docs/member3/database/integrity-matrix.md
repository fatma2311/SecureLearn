# Integrity and constraint matrix

## Database enforcement

| Rule | PostgreSQL enforcement |
|---|---|
| Row identity and references | Primary keys, 17 deferred foreign keys, and column nullability. See the [physical appendix](physical-schema.md). |
| Exact username uniqueness | `accounts_user_username_key` on `username`. |
| Case-insensitive username uniqueness | Unique expression index `accounts_user_username_ci_uniq` on `UPPER(username)`. |
| Case-insensitive email uniqueness | Unique partial expression index `accounts_user_email_ci_uniq` on `UPPER(email)` for `email <> ''`. Multiple empty strings are allowed. The column is non-null. |
| National ID uniqueness | `accounts_user_national_id_uniq` rejects duplicate populated binary blind indexes across all roles and statuses. PostgreSQL permits multiple NULLs for ID-less accounts. |
| National ID field pairing | `accounts_user_national_id_pair` requires either empty ciphertext and NULL blind index, or nonempty ciphertext and a non-NULL 32-byte blind index. |
| Key-binding row shape | `accounts_national_id_key_singleton` restricts its primary key to 1. PostgreSQL permits at most one row. The migration creates the expected row and Django rejects ID writes if it is missing or does not match. |
| Course code and capacity setting | Unique course code and `course_max_students_range` requiring 1–300 seats. The Django-generated nonnegative check also exists. |
| Enrollment identity | `unique_enrollment` on `(student_id, course_id)`. |
| Assignment scale | `assignment_points_range` requires 1–1000 maximum points. The Django-generated nonnegative check also exists. |
| Submission identity | `one_submission_per_student` on `(assignment_id, student_id)`. |
| Submission grade | A non-null grade is 0–1000, enforced by the generated nonnegative check and `submission_grade_range`. SQL `NULL` represents ungraded. |
| File metadata | Each of the Material and Submission tables enforces its own unique `stored_name` and a nonnegative `size_bytes`. PostgreSQL enforces declared character widths. |
| Django infrastructure uniqueness | Unique group name, permission `(content_type_id, codename)`, content type `(app_label, model)`, and both FK columns together in each authorization junction. |

Both expression indexes were valid and unique in the inspected database. They use PostgreSQL case conversion under the database collation and do not trim values. The reviewed `public` schema has no RLS-enabled tables or custom triggers.

## Application enforcement

| Rule | Application implementation |
|---|---|
| Account identity | Registration and changed profile emails apply trim/lowercase and validate the final value. Login retains exact username lookup. Duplicate prechecks support feedback, and database conflicts are handled after rollback. |
| Supplied national IDs | Public registration requires 14 ASCII digits after trimming, including leading zeros. Django writes randomized AES-256-GCM ciphertext and a dedicated, domain-separated HMAC-SHA-256 blind index together. The app compares the derived key verifier before an ID-bearing write. Trusted CLI and service accounts can remain ID-less. PostgreSQL cannot independently verify that a digest corresponds to the encrypted ID. The constraint does not establish identity ownership. |
| Names and text | Registration and new or changed profile names use NFC, a 50-character limit, and a 100-byte UTF-8 limit, with legacy-profile compatibility. Course title’s 200-byte limit is a Django validator. PostgreSQL character widths and text storage do not enforce these UTF-8 byte limits. |
| Roles and access | Role choices, account eligibility, publication, current enrollment, and object authorization are enforced by Django. Django group and permission relations do not define the SecureLearn role. |
| Enrollment capacity | Cooperating writers lock affected courses before student rows, recheck eligibility and capacity, and reject new allocations that exceed the limit. Administrative enrollment can stage unpublished courses. |
| Submission and grading | The application locks course, account, assignment, then submission as needed. It checks eligibility, deadlines, and submission revisions, rejects student replacement after grading, and enforces grades against the current assignment maximum. Signed grading revisions and selective writes preserve the current file metadata. Grade, grading actor, and grading time are independently nullable in SQL. |
| File bytes and metadata | Filename rules, bounded content validation, malware scanning, and SHA-256 verification run in the application. File bytes remain in separate private storage. There is no shared File table or database-to-filesystem FK. Names are unique within each table, and the storage directory identifies their namespace. |
| File access | Student material access requires current enrollment and a published course. Students can access their own submissions after unenrollment or unpublishing. Instructors are limited to courses they manage, and authorized administrators retain access. |
| Account secrets and audit | Encoded password hashes, versioned authenticated encryption, MFA verification, event type/severity mapping, audit sanitization, and log retention are application or deployment controls. PostgreSQL stores their resulting values. |

## Relationship cardinality and deletion

Each parent may have zero or many children. Each child has exactly one parent per required FK and zero or one per nullable FK. The Enrollment junction is many-to-many between users and courses, with the student role checked in the application. Submission links an assignment to a student and does not reference an enrollment row.

| Child foreign key | Parent | Optional | Django deletion |
|---|---|---|---|
| `courses_course.instructor_id` | User | No | `PROTECT` |
| `courses_enrollment.course_id`, `student_id` | Course, User | No | `CASCADE` |
| `courses_material.course_id` | Course | No | `CASCADE` |
| `courses_material.uploaded_by_id` | User | Yes | `SET_NULL` |
| `assignments_assignment.course_id` | Course | No | `CASCADE` |
| `assignments_submission.assignment_id`, `student_id` | Assignment, User | No | `CASCADE` |
| `assignments_submission.graded_by_id` | User | Yes | `SET_NULL` |
| `security_securityevent.user_id` | User | Yes | `SET_NULL` |
| All six authorization junction FKs and `auth_permission.content_type_id` | Framework or User parent as listed in the [physical appendix](physical-schema.md) | No | `CASCADE` |

The SQL constraints use deferred `NO ACTION`. Django performs its deletion behavior through its ORM. For managed coursework deletion or replacement, filesystem cleanup is coordinated separately with database commit.
