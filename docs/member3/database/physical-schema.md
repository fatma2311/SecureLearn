# Physical schema appendix

The `public` schema contains seven domain tables, one application key-binding table, and eight Django infrastructure tables. This appendix lists every table, key relationship, and index. The data dictionary lists every column, and the schema-only export preserves the complete PostgreSQL DDL.

## Tables and foreign keys

All foreign keys are `DEFERRABLE INITIALLY DEFERRED` and have the PostgreSQL default `NO ACTION` deletion rule. Django deletion behavior is described in the integrity matrix.

| Table | Scope | Primary key | Foreign keys |
|---|---|---|---|
| `accounts_nationalidkeybinding` | Application singleton | `id` | — |
| `accounts_user` | Application | `id` | — |
| `accounts_user_groups` | Django | `id` | `user_id` → `accounts_user.id`, `group_id` → `auth_group.id` |
| `accounts_user_user_permissions` | Django | `id` | `user_id` → `accounts_user.id`, `permission_id` → `auth_permission.id` |
| `assignments_assignment` | Application | `id` | `course_id` → `courses_course.id` |
| `assignments_submission` | Application | `id` | `assignment_id` → `assignments_assignment.id`, `graded_by_id` → `accounts_user.id` (optional), `student_id` → `accounts_user.id` |
| `auth_group` | Django | `id` | — |
| `auth_group_permissions` | Django | `id` | `group_id` → `auth_group.id`, `permission_id` → `auth_permission.id` |
| `auth_permission` | Django | `id` | `content_type_id` → `django_content_type.id` |
| `courses_course` | Application | `id` | `instructor_id` → `accounts_user.id` |
| `courses_enrollment` | Application | `id` | `course_id` → `courses_course.id`, `student_id` → `accounts_user.id` |
| `courses_material` | Application | `id` | `course_id` → `courses_course.id`, `uploaded_by_id` → `accounts_user.id` (optional) |
| `django_content_type` | Django | `id` | — |
| `django_migrations` | Django | `id` | — |
| `django_session` | Django | `session_key` | — |
| `security_securityevent` | Application | `id` | `user_id` → `accounts_user.id` (optional) |

## Index inventory

All listed indexes are B-tree indexes. The column/expression and predicate are shown as reported by PostgreSQL.

| Table | Index | Unique | Key and predicate |
|---|---|---|---|
| `accounts_user` | `accounts_user_email_ci_uniq` | Yes | `(upper((email)::text)) WHERE (NOT ((email)::text = ''::text))` |
| `accounts_nationalidkeybinding` | `accounts_nationalidkeybinding_pkey` | Yes | `(id)` |
| `accounts_user` | `accounts_user_national_id_uniq` | Yes | `(national_id_blind_index)`; NULLs remain distinct |
| `accounts_user` | `accounts_user_pkey` | Yes | `(id)` |
| `accounts_user` | `accounts_user_username_6088629e_like` | No | `(username varchar_pattern_ops)` |
| `accounts_user` | `accounts_user_username_ci_uniq` | Yes | `(upper((username)::text))` |
| `accounts_user` | `accounts_user_username_key` | Yes | `(username)` |
| `accounts_user_groups` | `accounts_user_groups_group_id_bd11a704` | No | `(group_id)` |
| `accounts_user_groups` | `accounts_user_groups_pkey` | Yes | `(id)` |
| `accounts_user_groups` | `accounts_user_groups_user_id_52b62117` | No | `(user_id)` |
| `accounts_user_groups` | `accounts_user_groups_user_id_group_id_59c0b32f_uniq` | Yes | `(user_id, group_id)` |
| `accounts_user_user_permissions` | `accounts_user_user_permi_user_id_permission_id_2ab516c2_uniq` | Yes | `(user_id, permission_id)` |
| `accounts_user_user_permissions` | `accounts_user_user_permissions_permission_id_113bb443` | No | `(permission_id)` |
| `accounts_user_user_permissions` | `accounts_user_user_permissions_pkey` | Yes | `(id)` |
| `accounts_user_user_permissions` | `accounts_user_user_permissions_user_id_e4f0a161` | No | `(user_id)` |
| `assignments_assignment` | `assignments_assignment_course_id_95e644ec` | No | `(course_id)` |
| `assignments_assignment` | `assignments_assignment_pkey` | Yes | `(id)` |
| `assignments_submission` | `assignments_submission_assignment_id_5322e0a4` | No | `(assignment_id)` |
| `assignments_submission` | `assignments_submission_graded_by_id_65592a0b` | No | `(graded_by_id)` |
| `assignments_submission` | `assignments_submission_pkey` | Yes | `(id)` |
| `assignments_submission` | `assignments_submission_stored_name_807ab130_like` | No | `(stored_name varchar_pattern_ops)` |
| `assignments_submission` | `assignments_submission_stored_name_key` | Yes | `(stored_name)` |
| `assignments_submission` | `assignments_submission_student_id_dd7e2963` | No | `(student_id)` |
| `assignments_submission` | `one_submission_per_student` | Yes | `(assignment_id, student_id)` |
| `auth_group` | `auth_group_name_a6ea08ec_like` | No | `(name varchar_pattern_ops)` |
| `auth_group` | `auth_group_name_key` | Yes | `(name)` |
| `auth_group` | `auth_group_pkey` | Yes | `(id)` |
| `auth_group_permissions` | `auth_group_permissions_group_id_b120cbf9` | No | `(group_id)` |
| `auth_group_permissions` | `auth_group_permissions_group_id_permission_id_0cd325b0_uniq` | Yes | `(group_id, permission_id)` |
| `auth_group_permissions` | `auth_group_permissions_permission_id_84c5c92e` | No | `(permission_id)` |
| `auth_group_permissions` | `auth_group_permissions_pkey` | Yes | `(id)` |
| `auth_permission` | `auth_permission_content_type_id_2f476e4b` | No | `(content_type_id)` |
| `auth_permission` | `auth_permission_content_type_id_codename_01ab375a_uniq` | Yes | `(content_type_id, codename)` |
| `auth_permission` | `auth_permission_pkey` | Yes | `(id)` |
| `courses_course` | `courses_course_code_13a4c6fd_like` | No | `(code varchar_pattern_ops)` |
| `courses_course` | `courses_course_code_key` | Yes | `(code)` |
| `courses_course` | `courses_course_instructor_id_5b0643dc` | No | `(instructor_id)` |
| `courses_course` | `courses_course_pkey` | Yes | `(id)` |
| `courses_enrollment` | `courses_enrollment_course_id_2631503e` | No | `(course_id)` |
| `courses_enrollment` | `courses_enrollment_pkey` | Yes | `(id)` |
| `courses_enrollment` | `courses_enrollment_student_id_aebf8536` | No | `(student_id)` |
| `courses_enrollment` | `unique_enrollment` | Yes | `(student_id, course_id)` |
| `courses_material` | `courses_material_course_id_8e8a778e` | No | `(course_id)` |
| `courses_material` | `courses_material_pkey` | Yes | `(id)` |
| `courses_material` | `courses_material_stored_name_fb0cee88_like` | No | `(stored_name varchar_pattern_ops)` |
| `courses_material` | `courses_material_stored_name_key` | Yes | `(stored_name)` |
| `courses_material` | `courses_material_uploaded_by_id_b9f38819` | No | `(uploaded_by_id)` |
| `django_content_type` | `django_content_type_app_label_model_76bd3d3b_uniq` | Yes | `(app_label, model)` |
| `django_content_type` | `django_content_type_pkey` | Yes | `(id)` |
| `django_migrations` | `django_migrations_pkey` | Yes | `(id)` |
| `django_session` | `django_session_expire_date_a5c62663` | No | `(expire_date)` |
| `django_session` | `django_session_pkey` | Yes | `(session_key)` |
| `django_session` | `django_session_session_key_c0390e0f_like` | No | `(session_key varchar_pattern_ops)` |
| `security_securityevent` | `security_securityevent_category_ab703fc9` | No | `(category)` |
| `security_securityevent` | `security_securityevent_category_ab703fc9_like` | No | `(category varchar_pattern_ops)` |
| `security_securityevent` | `security_securityevent_created_at_d5af96fc` | No | `(created_at)` |
| `security_securityevent` | `security_securityevent_event_type_07933ae0` | No | `(event_type)` |
| `security_securityevent` | `security_securityevent_event_type_07933ae0_like` | No | `(event_type varchar_pattern_ops)` |
| `security_securityevent` | `security_securityevent_ip_address_0df4d7b4` | No | `(ip_address)` |
| `security_securityevent` | `security_securityevent_pkey` | Yes | `(id)` |
| `security_securityevent` | `security_securityevent_user_id_1ff27a5a` | No | `(user_id)` |
| `security_securityevent` | `security_securityevent_username_3f0e2f80` | No | `(username)` |
| `security_securityevent` | `security_securityevent_username_3f0e2f80_like` | No | `(username varchar_pattern_ops)` |
