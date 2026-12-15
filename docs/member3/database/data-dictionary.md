# Data dictionary

The physical columns below were read from PostgreSQL. The Django default column records relevant model behavior and does not imply a SQL default. FK entries identify their physical targets. Nullable columns can be omitted as NULL; a non-null character or text column can still contain an empty string.

## `accounts_nationalidkeybinding`

An application-controlled singleton that binds national ID writes to the dedicated blind-index key. It contains no account reference. The verifier is derived from a separate HMAC purpose string and should be treated as sensitive metadata.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `smallint` | No | PK; CHECK permits only 1 | 1 | Fixed singleton key. PostgreSQL permits at most one row. |
| `verifier` | `bytea` | No | — | — | Application-generated 32-byte verifier. The application validates it when writing an ID. |

## `accounts_user`

Application identity, roles, credentials, profile, and MFA state.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `password` | `character varying(128)` | No | — | — | Django encoded password hash or unusable-password marker |
| `last_login` | `timestamp with time zone` | Yes | — | — | Most recent recorded authentication time |
| `is_superuser` | `boolean` | No | — | False | Django superuser flag |
| `username` | `character varying(150)` | No | — | — | Account identifier or retained audit identity |
| `first_name` | `character varying(150)` | No | — | Empty string on omission | Given name |
| `last_name` | `character varying(150)` | No | — | Empty string on omission | Family name |
| `email` | `character varying(254)` | No | — | Empty string on omission | Account email. Empty string allowed in storage. |
| `is_staff` | `boolean` | No | — | False | Django staff flag |
| `is_active` | `boolean` | No | — | True | Account activation flag |
| `date_joined` | `timestamp with time zone` | No | — | Current time | Account creation/join time |
| `role` | `character varying(20)` | No | — | student | SecureLearn role |
| `national_id_encrypted` | `text` | No | — | Empty string on omission | Randomized, versioned AES-256-GCM ciphertext for the supplied national ID |
| `phone_encrypted` | `text` | No | — | Empty string on omission | Versioned AES-256-GCM phone number |
| `mfa_enabled` | `boolean` | No | — | False | TOTP enabled flag |
| `mfa_secret_encrypted` | `text` | No | — | Empty string on omission | Versioned AES-256-GCM TOTP shared secret |
| `mfa_last_counter` | `bigint` | No | — | 0 | Last accepted TOTP time-step counter |
| `national_id_blind_index` | `bytea` | Yes | Unique when populated; paired with ciphertext by CHECK | NULL | Full keyed digest of the canonical supplied ID. Nullable for an ID-less account. |

## `accounts_user_groups`

Django user-to-group junction.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `user_id` | `bigint` | No | FK → `accounts_user.id` | — | Referenced accounts_user row |
| `group_id` | `integer` | No | FK → `auth_group.id` | — | Referenced auth_group row |

## `accounts_user_user_permissions`

Django direct user-to-permission junction.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `user_id` | `bigint` | No | FK → `accounts_user.id` | — | Referenced accounts_user row |
| `permission_id` | `integer` | No | FK → `auth_permission.id` | — | Referenced auth_permission row |

## `assignments_assignment`

Course assignment and grading scale.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `title` | `character varying(120)` | No | — | — | Display title |
| `instructions` | `text` | No | — | — | Assignment instructions |
| `due_at` | `timestamp with time zone` | No | — | — | Submission deadline |
| `max_points` | `smallint` | No | — | 100 | Assignment maximum grade |
| `created_at` | `timestamp with time zone` | No | — | On creation | Creation time |
| `course_id` | `bigint` | No | FK → `courses_course.id` | — | Referenced courses_course row |

## `assignments_submission`

One current submission per assignment–student pair, including grade and file metadata.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `stored_name` | `character varying(40)` | No | — | — | Private storage filename within the resource directory |
| `original_name` | `character varying(100)` | No | — | — | Original display filename |
| `content_type` | `character varying(50)` | No | — | — | Content type inferred from accepted file format |
| `size_bytes` | `integer` | No | — | — | Accepted file byte count |
| `sha256` | `character varying(64)` | No | — | — | Hexadecimal digest of accepted bytes |
| `submitted_at` | `timestamp with time zone` | No | — | On model save when the field is included | Current submission revision time |
| `grade` | `smallint` | Yes | — | — | Recorded grade. NULL indicates ungraded. |
| `feedback` | `text` | No | — | Empty string on omission | Grading feedback |
| `graded_at` | `timestamp with time zone` | Yes | — | — | Time grading completed |
| `assignment_id` | `bigint` | No | FK → `assignments_assignment.id` | — | Referenced assignments_assignment row |
| `graded_by_id` | `bigint` | Yes | FK → `accounts_user.id` | — | Referenced accounts_user row |
| `student_id` | `bigint` | No | FK → `accounts_user.id` | — | Referenced accounts_user row |

## `auth_group`

Django permission group, separate from the SecureLearn application role.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `integer` | No | PK, identity by default | — | Surrogate identifier |
| `name` | `character varying(150)` | No | — | — | Group name, permission label, or migration name according to its table |

## `auth_group_permissions`

Django group-to-permission junction.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `group_id` | `integer` | No | FK → `auth_group.id` | — | Referenced auth_group row |
| `permission_id` | `integer` | No | FK → `auth_permission.id` | — | Referenced auth_permission row |

## `auth_permission`

Django action permission for one content type.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `integer` | No | PK, identity by default | — | Surrogate identifier |
| `name` | `character varying(255)` | No | — | — | Group name, permission label, or migration name according to its table |
| `content_type_id` | `integer` | No | FK → `django_content_type.id` | — | Referenced django_content_type row |
| `codename` | `character varying(100)` | No | — | — | Permission action identifier |

## `courses_course`

Course catalog entry, ownership, publication, and capacity.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `code` | `character varying(7)` | No | — | — | Course code |
| `title` | `character varying(120)` | No | — | — | Display title |
| `description` | `text` | No | — | Empty string on omission | Course description |
| `max_students` | `smallint` | No | — | 50 | Course capacity setting |
| `is_published` | `boolean` | No | — | True | Course publication flag |
| `created_at` | `timestamp with time zone` | No | — | On creation | Creation time |
| `updated_at` | `timestamp with time zone` | No | — | On model save | Last model update time |
| `instructor_id` | `bigint` | No | FK → `accounts_user.id` | — | Referenced accounts_user row |

## `courses_enrollment`

Student-to-course junction.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `enrolled_at` | `timestamp with time zone` | No | — | On creation | Enrollment creation time |
| `course_id` | `bigint` | No | FK → `courses_course.id` | — | Referenced courses_course row |
| `student_id` | `bigint` | No | FK → `accounts_user.id` | — | Referenced accounts_user row |

## `courses_material`

Course resource metadata for a private file.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `title` | `character varying(120)` | No | — | — | Display title |
| `stored_name` | `character varying(40)` | No | — | — | Private storage filename within the resource directory |
| `original_name` | `character varying(100)` | No | — | — | Original display filename |
| `content_type` | `character varying(50)` | No | — | — | Content type inferred from accepted file format |
| `size_bytes` | `integer` | No | — | — | Accepted file byte count |
| `sha256` | `character varying(64)` | No | — | — | Hexadecimal digest of accepted bytes |
| `uploaded_at` | `timestamp with time zone` | No | — | On creation | Material upload time |
| `course_id` | `bigint` | No | FK → `courses_course.id` | — | Referenced courses_course row |
| `uploaded_by_id` | `bigint` | Yes | FK → `accounts_user.id` | — | Referenced accounts_user row |

## `django_content_type`

Django registry of app/model types.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `integer` | No | PK, identity by default | — | Surrogate identifier |
| `app_label` | `character varying(100)` | No | — | — | Django app label |
| `model` | `character varying(100)` | No | — | — | Django model identifier |

## `django_migrations`

Django applied-migration ledger.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `app` | `character varying(255)` | No | — | — | Django migration app label |
| `name` | `character varying(255)` | No | — | — | Group name, permission label, or migration name according to its table |
| `applied` | `timestamp with time zone` | No | — | Current time | Migration application time |

## `django_session`

Django database-backed session state.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `session_key` | `character varying(40)` | No | PK | — | Opaque session identifier |
| `session_data` | `text` | No | — | — | Signed, encoded session state |
| `expire_date` | `timestamp with time zone` | No | — | — | Session expiry time |

## `security_securityevent`

Restricted security and operational audit event.

| Column | PostgreSQL type | Nullable | Key or SQL default | Django default | Meaning |
|---|---|---|---|---|---|
| `id` | `bigint` | No | PK, identity by default | — | Surrogate identifier |
| `created_at` | `timestamp with time zone` | No | — | On creation | Creation time |
| `event_type` | `character varying(40)` | No | — | — | Application event identifier |
| `category` | `character varying(10)` | No | — | — | Audit or security category |
| `severity` | `character varying(10)` | No | — | — | Application event severity |
| `username` | `character varying(150)` | No | — | Empty string on omission | Account identifier or retained audit identity |
| `ip_address` | `inet` | Yes | — | — | Validated server-reported peer IP |
| `path` | `character varying(255)` | No | — | Empty string on omission | Sanitized route with sensitive parameters removed |
| `details` | `character varying(500)` | No | — | Empty string on omission | Bounded, vetted audit details |
| `user_id` | `bigint` | Yes | FK → `accounts_user.id` | — | Referenced accounts_user row |
