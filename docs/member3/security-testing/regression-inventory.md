# Automated regression inventory

The first 179 methods below are indexed to the historical local run at `aee200a3`. The Phase B supplement identifies the 12 added methods in the 191-method run at `28eef1d`. The M3-18 supplement identifies 11 additions in the current 202-method run. Together they account for all 202 passed methods, including 32 baseline and 170 additional methods. Each row is one automated test method. Scenario references identify coverage groups. Some baseline tests preserve controls beyond the 17 findings. “Baseline” means the method identifier exists at `930a6ec`. The separate C class was excluded. Transcript line numbers refer to the [sanitized test transcript](evidence/django-application-tests.txt).

## `tests/test_concurrent_profile_updates.py`

Implementation references — [accounts/forms.py](../../../accounts/forms.py) · [accounts/api.py](../../../accounts/api.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`ConcurrentProfileUpdateTests.test_actual_same_field_edits_are_last_write_wins`](../../../tests/test_concurrent_profile_updates.py#L257) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 11 |
| [`ConcurrentProfileUpdateTests.test_authorization_csrf_and_validation_failures_write_nothing`](../../../tests/test_concurrent_profile_updates.py#L268) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 12 |
| [`ConcurrentProfileUpdateTests.test_commit_false_returns_updated_instance_without_saving`](../../../tests/test_concurrent_profile_updates.py#L168) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 13 |
| [`ConcurrentProfileUpdateTests.test_database_save_failure_allows_retry_without_reencrypting`](../../../tests/test_concurrent_profile_updates.py#L237) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 14 |
| [`ConcurrentProfileUpdateTests.test_empty_read_only_and_normalized_unchanged_patches_write_nothing`](../../../tests/test_concurrent_profile_updates.py#L101) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 15 |
| [`ConcurrentProfileUpdateTests.test_html_phone_changes_clear_and_preserve_ciphertext_selectively`](../../../tests/test_concurrent_profile_updates.py#L140) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 16 |
| [`ConcurrentProfileUpdateTests.test_html_preserves_legacy_values_and_skips_normalized_no_op`](../../../tests/test_concurrent_profile_updates.py#L121) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 17 |
| [`ConcurrentProfileUpdateTests.test_phone_encryption_failure_writes_nothing_and_allows_retry`](../../../tests/test_concurrent_profile_updates.py#L224) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 18 |
| [`ConcurrentProfileUpdateTests.test_repeated_save_preserves_later_independent_changes`](../../../tests/test_concurrent_profile_updates.py#L182) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 19 |
| [`ConcurrentProfileUpdateTests.test_repeated_validation_and_deferred_save_encrypt_only_once`](../../../tests/test_concurrent_profile_updates.py#L201) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 20 |
| [`ConcurrentProfileUpdateTests.test_stale_api_save_preserves_independent_account_updates`](../../../tests/test_concurrent_profile_updates.py#L98) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 21 |
| [`ConcurrentProfileUpdateTests.test_stale_html_save_preserves_independent_account_updates`](../../../tests/test_concurrent_profile_updates.py#L95) | [M3-ST-01](test-cases.md#m3-st-01) | Additional | 22 |

## `tests/test_dashboard_resources.py`

Implementation references — [courses/queries.py](../../../courses/queries.py) · [courses/views.py](../../../courses/views.py) · [assignments/views.py](../../../assignments/views.py) · [security/views.py](../../../security/views.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`DashboardResourceTests.test_admin_course_pages_are_ordered_and_dashboard_counts_stay_correct`](../../../tests/test_dashboard_resources.py#L137) | [M3-ST-13](test-cases.md#m3-st-13) | Additional | 23 |
| [`DashboardResourceTests.test_catalog_marks_only_visible_enrollments_and_avoids_grouped_pagination_count`](../../../tests/test_dashboard_resources.py#L69) | [M3-ST-13](test-cases.md#m3-st-13) | Additional | 24 |
| [`DashboardResourceTests.test_grade_pages_keep_historical_download_links_and_hide_other_students`](../../../tests/test_dashboard_resources.py#L120) | [M3-ST-13](test-cases.md#m3-st-13) | Additional | 25 |
| [`DashboardResourceTests.test_instructor_dashboard_pages_own_courses_and_caps_grading_queue`](../../../tests/test_dashboard_resources.py#L95) | [M3-ST-13](test-cases.md#m3-st-13) | Additional | 26 |
| [`DashboardResourceTests.test_student_dashboard_pages_enrollment_and_uses_scoped_submission_status`](../../../tests/test_dashboard_resources.py#L37) | [M3-ST-13](test-cases.md#m3-st-13) | Additional | 27 |

## `tests/test_enrollment_capacity.py`

Implementation references — [courses/enrollment.py](../../../courses/enrollment.py) · [courses/views.py](../../../courses/views.py) · [security/views.py](../../../security/views.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`EnrollmentCapacityTests.test_bulk_rejects_whole_batch_when_a_later_course_is_full`](../../../tests/test_enrollment_capacity.py#L34) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 28 |
| [`EnrollmentCapacityTests.test_bulk_revalidates_students_after_csv_lookup`](../../../tests/test_enrollment_capacity.py#L71) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 29 |
| [`EnrollmentCapacityTests.test_bulk_staging_allows_unpublished_course_but_self_enrollment_does_not`](../../../tests/test_enrollment_capacity.py#L61) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 30 |
| [`EnrollmentCapacityTests.test_course_edit_preserves_object_authorization_and_denial_audit`](../../../tests/test_enrollment_capacity.py#L105) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 31 |
| [`EnrollmentCapacityTests.test_duplicates_are_no_ops_even_when_course_is_full`](../../../tests/test_enrollment_capacity.py#L46) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 32 |
| [`EnrollmentCapacityTests.test_existing_overcapacity_allows_increase_and_removal_but_blocks_new_seats`](../../../tests/test_enrollment_capacity.py#L113) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 33 |
| [`EnrollmentCapacityTests.test_only_unique_enrollment_violation_is_treated_as_duplicate`](../../../tests/test_enrollment_capacity.py#L137) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 34 |
| [`EnrollmentCapacityTests.test_self_enrollment_revalidates_current_student_role`](../../../tests/test_enrollment_capacity.py#L91) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 35 |
| [`EnrollmentCapacityTests.test_unrelated_integrity_failures_roll_back_and_emit_no_success`](../../../tests/test_enrollment_capacity.py#L146) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 36 |
| [`EnrollmentLockingTests.test_bulk_and_self_enrollment_compete_for_the_last_seat`](../../../tests/test_enrollment_capacity.py#L250) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 133 |
| [`EnrollmentLockingTests.test_capacity_edit_wins_before_waiting_enrollment`](../../../tests/test_enrollment_capacity.py#L261) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 134 |
| [`EnrollmentLockingTests.test_enrollment_wins_before_waiting_capacity_edit`](../../../tests/test_enrollment_capacity.py#L274) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 135 |
| [`EnrollmentLockingTests.test_overlapping_batches_lock_courses_then_students_in_pk_order`](../../../tests/test_enrollment_capacity.py#L292) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 136 |
| [`EnrollmentLockingTests.test_two_self_enrollments_compete_for_the_last_seat`](../../../tests/test_enrollment_capacity.py#L238) | [M3-ST-04](test-cases.md#m3-st-04) | Additional | 137 |

## `tests/test_enrollment_csv.py`

Implementation references — [security/csv_import.py](../../../security/csv_import.py) · [security/views.py](../../../security/views.py) · [courses/enrollment.py](../../../courses/enrollment.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`EnrollmentCSVTests.test_actual_byte_limit_including_underreported_size`](../../../tests/test_enrollment_csv.py#L23) | [M3-ST-11](test-cases.md#m3-st-11) | Additional | 37 |
| [`EnrollmentCSVTests.test_invalid_csv_records_rejection_without_success_or_partial_writes`](../../../tests/test_enrollment_csv.py#L89) | [M3-ST-11](test-cases.md#m3-st-11) | Additional | 38 |
| [`EnrollmentCSVTests.test_reading_stops_at_first_record_over_limit`](../../../tests/test_enrollment_csv.py#L45) | [M3-ST-11](test-cases.md#m3-st-11) | Additional | 39 |
| [`EnrollmentCSVTests.test_record_limit_and_batched_lookups`](../../../tests/test_enrollment_csv.py#L37) | [M3-ST-11](test-cases.md#m3-st-11) | Additional | 40 |
| [`EnrollmentCSVTests.test_strict_syntax_encoding_and_structural_errors`](../../../tests/test_enrollment_csv.py#L56) | [M3-ST-11](test-cases.md#m3-st-11) | Additional | 41 |
| [`EnrollmentCSVTests.test_unresolved_identifiers_are_batched_and_not_echoed`](../../../tests/test_enrollment_csv.py#L81) | [M3-ST-11](test-cases.md#m3-st-11) | Additional | 42 |
| [`EnrollmentCSVTests.test_upload_authorization_csrf_and_extension`](../../../tests/test_enrollment_csv.py#L100) | [M3-ST-11](test-cases.md#m3-st-11) | Additional | 43 |
| [`EnrollmentCSVTests.test_valid_bom_crlf_and_quoted_columns`](../../../tests/test_enrollment_csv.py#L77) | [M3-ST-11](test-cases.md#m3-st-11) | Additional | 44 |

## `tests/test_file_access_policy.py`

Implementation references — [courses/views.py](../../../courses/views.py) · [assignments/views.py](../../../assignments/views.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`FileAccessPolicyTests.test_anonymous_and_deactivated_sessions_follow_normal_login_redirect`](../../../tests/test_file_access_policy.py#L121) | [M3-ST-15](test-cases.md#m3-st-15) | Additional | 45 |
| [`FileAccessPolicyTests.test_changed_role_does_not_bypass_instructor_course_scope`](../../../tests/test_file_access_policy.py#L91) | [M3-ST-15](test-cases.md#m3-st-15) | Additional | 46 |
| [`FileAccessPolicyTests.test_endpoints_refuse_inactive_user_even_if_backend_authenticates_them`](../../../tests/test_file_access_policy.py#L134) | [M3-ST-15](test-cases.md#m3-st-15) | Additional | 47 |
| [`FileAccessPolicyTests.test_missing_and_denied_responses_are_identical_without_storage_access`](../../../tests/test_file_access_policy.py#L99) | [M3-ST-15](test-cases.md#m3-st-15) | Additional | 48 |
| [`FileAccessPolicyTests.test_staff_access_is_independent_of_publication_and_enrollment`](../../../tests/test_file_access_policy.py#L72) | [M3-ST-15](test-cases.md#m3-st-15) | Additional | 49 |
| [`FileAccessPolicyTests.test_student_material_requires_current_enrollment_and_publication`](../../../tests/test_file_access_policy.py#L35) | [M3-ST-15](test-cases.md#m3-st-15) | Additional | 50 |
| [`FileAccessPolicyTests.test_students_keep_only_their_own_historical_downloads`](../../../tests/test_file_access_policy.py#L52) | [M3-ST-15](test-cases.md#m3-st-15) | Additional | 51 |

## `tests/test_file_consistency.py`

Implementation references — [security/files.py](../../../security/files.py) · [assignments/views.py](../../../assignments/views.py) · [courses/views.py](../../../courses/views.py) · [security/management/commands/reconcile_private_files.py](../../../security/management/commands/reconcile_private_files.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`FileConsistencyTests.test_cleanup_runs_after_commit_and_failures_keep_successful_replacement`](../../../tests/test_file_consistency.py#L91) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 138 |
| [`FileConsistencyTests.test_commit_rejection_cleans_the_promoted_file`](../../../tests/test_file_consistency.py#L79) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 139 |
| [`FileConsistencyTests.test_deletions_keep_files_on_rollback_and_remove_them_after_commit`](../../../tests/test_file_consistency.py#L128) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 140 |
| [`FileConsistencyTests.test_failed_promotion_preserves_original_file`](../../../tests/test_file_consistency.py#L62) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 141 |
| [`FileConsistencyTests.test_lost_commit_acknowledgement_never_unlinks_a_referenced_upload`](../../../tests/test_file_consistency.py#L111) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 142 |
| [`FileConsistencyTests.test_material_insert_failure_cleans_promoted_upload`](../../../tests/test_file_consistency.py#L35) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 143 |
| [`FileConsistencyTests.test_promotion_collision_does_not_overwrite_an_existing_file`](../../../tests/test_file_consistency.py#L70) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 144 |
| [`FileConsistencyTests.test_reconciliation_preserves_references_and_requires_writer_exclusion`](../../../tests/test_file_consistency.py#L171) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 145 |
| [`FileConsistencyTests.test_reconciliation_refuses_live_database_writers`](../../../tests/test_file_consistency.py#L202) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 146 |
| [`FileConsistencyTests.test_replacement_save_failure_preserves_original_file_and_row`](../../../tests/test_file_consistency.py#L47) | [M3-ST-03](test-cases.md#m3-st-03) | Additional | 147 |

## `tests/test_file_content_validation.py`

Implementation references — [security/files.py](../../../security/files.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`FileContentValidationTests.test_animated_png_is_rejected`](../../../tests/test_file_content_validation.py#L99) | [M3-ST-07A](test-cases.md#m3-st-07a) | Additional | 52 |
| [`FileContentValidationTests.test_grayscale_uses_its_smaller_raster_budget`](../../../tests/test_file_content_validation.py#L112) | [M3-ST-07A](test-cases.md#m3-st-07a) | Additional | 53 |
| [`FileContentValidationTests.test_interlaced_png_accepts_split_idat_and_final_chunk_padding`](../../../tests/test_file_content_validation.py#L87) | [M3-ST-07A](test-cases.md#m3-st-07a) | Additional | 54 |
| [`FileContentValidationTests.test_png_checks_complete_zlib_stream_and_exact_scanline_length`](../../../tests/test_file_content_validation.py#L59) | [M3-ST-07A](test-cases.md#m3-st-07a) | Additional | 55 |
| [`FileContentValidationTests.test_raster_budget_is_inclusive_and_rejects_oversize_before_decode`](../../../tests/test_file_content_validation.py#L105) | [M3-ST-07A](test-cases.md#m3-st-07a) | Additional | 56 |
| [`FileContentValidationTests.test_still_png_and_jpeg_use_validated_mime`](../../../tests/test_file_content_validation.py#L33) | [M3-ST-07A](test-cases.md#m3-st-07a) | Additional | 57 |
| [`FileContentValidationTests.test_truncated_and_corrupt_images_leave_no_material_or_staged_file`](../../../tests/test_file_content_validation.py#L41) | [M3-ST-07A](test-cases.md#m3-st-07a) | Additional | 58 |

## `tests/test_identity_uniqueness.py`

Implementation references — [accounts/identity.py](../../../accounts/identity.py) · [accounts/views.py](../../../accounts/views.py) · [accounts/api.py](../../../accounts/api.py) · [accounts/management/commands/createsuperuser.py](../../../accounts/management/commands/createsuperuser.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`IdentityUniquenessTests.test_createsuperuser_cli_reports_identity_conflicts`](../../../tests/test_identity_uniqueness.py#L185) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 59 |
| [`IdentityUniquenessTests.test_email_case_variants_conflict_but_empty_emails_can_repeat`](../../../tests/test_identity_uniqueness.py#L53) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 60 |
| [`IdentityUniquenessTests.test_exact_and_case_variant_username_conflicts`](../../../tests/test_identity_uniqueness.py#L42) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 61 |
| [`IdentityUniquenessTests.test_html_and_api_profile_conflicts_rollback_other_edits`](../../../tests/test_identity_uniqueness.py#L113) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 62 |
| [`IdentityUniquenessTests.test_registration_handles_prevalidated_conflicts_without_success`](../../../tests/test_identity_uniqueness.py#L83) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 63 |
| [`IdentityUniquenessTests.test_self_exclusion_and_unchanged_or_omitted_email`](../../../tests/test_identity_uniqueness.py#L152) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 64 |
| [`IdentityUniquenessTests.test_unicode_identity_matches_postgresql_iexact`](../../../tests/test_identity_uniqueness.py#L70) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 65 |
| [`IdentityUniquenessTests.test_unrecognized_integrity_errors_propagate`](../../../tests/test_identity_uniqueness.py#L162) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 66 |

## `tests/test_identity_uniqueness_migration.py`

Implementation references — [accounts/migrations/0002_identity_uniqueness.py](../../../accounts/migrations/0002_identity_uniqueness.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`IdentityMigrationTests.test_duplicate_preflight_aborts_without_rewriting_or_disclosing_accounts`](../../../tests/test_identity_uniqueness_migration.py#L38) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 148 |
| [`IdentityMigrationTests.test_forward_and_reverse_keep_account_data_and_warn_about_whitespace`](../../../tests/test_identity_uniqueness_migration.py#L58) | [M3-ST-08](test-cases.md#m3-st-08) | Additional | 149 |

## `tests/test_l3_input_validation.py`

Implementation references — [accounts/forms.py](../../../accounts/forms.py) · [assignments/forms.py](../../../assignments/forms.py) · [assignments/views.py](../../../assignments/views.py) · [security/views.py](../../../security/views.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`InputValidationTests.test_tc01_username_allow_list`](../../../tests/test_l3_input_validation.py#L22) | Existing suite coverage | Baseline | 67 |
| [`InputValidationTests.test_tc01b_role_cannot_be_chosen`](../../../tests/test_l3_input_validation.py#L34) | Existing suite coverage | Baseline | 68 |
| [`InputValidationTests.test_tc02_grade_type_and_range`](../../../tests/test_l3_input_validation.py#L40) | [M3-ST-05](test-cases.md#m3-st-05) | Baseline | 69 |
| [`InputValidationTests.test_tc03_server_validates_without_browser`](../../../tests/test_l3_input_validation.py#L62) | Existing suite coverage | Baseline | 70 |
| [`InputValidationTests.test_tc04_secure_error_handling`](../../../tests/test_l3_input_validation.py#L79) | Existing suite coverage | Baseline | 71 |

## `tests/test_l4_memory_safety.py`

Implementation references — [security/validators.py](../../../security/validators.py) · [security/files.py](../../../security/files.py) · [security/helpers.py](../../../security/helpers.py) · [courses/models.py](../../../courses/models.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`AppMemorySafetyTests.test_tc05_byte_length_limit`](../../../tests/test_l4_memory_safety.py#L38) | Existing suite coverage (course-title byte limit) | Baseline | 72 |
| [`AppMemorySafetyTests.test_tc06_index_boundary_pagination`](../../../tests/test_l4_memory_safety.py#L57) | [M3-ST-09](test-cases.md#m3-st-09) | Baseline | 73 |
| [`AppMemorySafetyTests.test_tc07_image_dimension_limit`](../../../tests/test_l4_memory_safety.py#L69) | [M3-ST-07A](test-cases.md#m3-st-07a) | Baseline | 74 |

## `tests/test_l6_authentication.py`

Implementation references — [accounts/views.py](../../../accounts/views.py) · [accounts/decorators.py](../../../accounts/decorators.py) · [accounts/lockout.py](../../../accounts/lockout.py) · [security/crypto.py](../../../security/crypto.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`AuthenticationTests.test_tc15_password_hashing_and_salting`](../../../tests/test_l6_authentication.py#L26) | Existing suite coverage | Baseline | 75 |
| [`AuthenticationTests.test_tc16_password_policy`](../../../tests/test_l6_authentication.py#L40) | Existing suite coverage | Baseline | 76 |
| [`AuthenticationTests.test_tc17_brute_force_lockout`](../../../tests/test_l6_authentication.py#L49) | Existing suite coverage | Baseline | 77 |
| [`AuthenticationTests.test_tc17b_ip_limit_against_credential_stuffing`](../../../tests/test_l6_authentication.py#L60) | Existing suite coverage | Baseline | 78 |
| [`AuthenticationTests.test_tc18_mfa_totp`](../../../tests/test_l6_authentication.py#L67) | Existing suite coverage | Baseline | 79 |
| [`AuthenticationTests.test_tc18b_staff_without_mfa_must_set_it_up`](../../../tests/test_l6_authentication.py#L93) | Existing suite coverage | Baseline | 80 |
| [`AuthenticationTests.test_tc19_session_security`](../../../tests/test_l6_authentication.py#L100) | Existing suite coverage | Baseline | 81 |
| [`AuthenticationTests.test_tc20_role_based_and_object_access`](../../../tests/test_l6_authentication.py#L129) | Existing suite coverage (course and administrative authorization) | Baseline | 82 |
| [`AuthenticationTests.test_tc21_field_encryption_and_key_rotation`](../../../tests/test_l6_authentication.py#L147) | Existing suite coverage | Baseline | 83 |

## `tests/test_l7_file_handling.py`

Implementation references — [security/files.py](../../../security/files.py) · [security/private_storage.py](../../../security/private_storage.py) · [courses/views.py](../../../courses/views.py) · [assignments/views.py](../../../assignments/views.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`FileHandlingTests.test_tc22_content_must_match_extension`](../../../tests/test_l7_file_handling.py#L23) | [M3-ST-07B](test-cases.md#m3-st-07b) (baseline PDF and upload-type checks) | Baseline | 84 |
| [`FileHandlingTests.test_tc23_path_traversal`](../../../tests/test_l7_file_handling.py#L41) | [M3-ST-14](test-cases.md#m3-st-14) | Baseline | 85 |
| [`FileHandlingTests.test_tc24_download_requires_authorization`](../../../tests/test_l7_file_handling.py#L69) | [M3-ST-15](test-cases.md#m3-st-15) | Baseline | 86 |
| [`FileHandlingTests.test_tc25_safe_naming_permissions_and_storage`](../../../tests/test_l7_file_handling.py#L84) | [M3-ST-14](test-cases.md#m3-st-14) | Baseline | 87 |

## `tests/test_l8_web_security.py`

Implementation references — [config/settings.py](../../../config/settings.py) · [accounts/api.py](../../../accounts/api.py) · [courses/views.py](../../../courses/views.py) · [security/malware.py](../../../security/malware.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`WebSecurityTests.test_tc26_sql_injection`](../../../tests/test_l8_web_security.py#L21) | Existing suite coverage | Baseline | 88 |
| [`WebSecurityTests.test_tc27_stored_xss`](../../../tests/test_l8_web_security.py#L42) | Existing suite coverage | Baseline | 89 |
| [`WebSecurityTests.test_tc28_csrf_protection`](../../../tests/test_l8_web_security.py#L60) | Existing suite coverage | Baseline | 90 |
| [`WebSecurityTests.test_tc29_security_headers_and_https`](../../../tests/test_l8_web_security.py#L77) | Existing suite coverage | Baseline | 91 |
| [`WebSecurityTests.test_tc30_api_mass_assignment_and_rate_limit`](../../../tests/test_l8_web_security.py#L100) | [M3-ST-01](test-cases.md#m3-st-01) · [M3-ST-16](test-cases.md#m3-st-16) | Baseline | 92 |
| [`WebSecurityTests.test_tc31_os_command_injection`](../../../tests/test_l8_web_security.py#L120) | [M3-ST-06](test-cases.md#m3-st-06) | Baseline | 93 |

## `tests/test_l9_resources.py`

Implementation references — [security/malware.py](../../../security/malware.py) · [security/middleware.py](../../../security/middleware.py) · [security/files.py](../../../security/files.py) · [security/csv_import.py](../../../security/csv_import.py) · [config/settings.py](../../../config/settings.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`ResourceTests.test_tc32_malware_upload_blocked`](../../../tests/test_l9_resources.py#L29) | [M3-ST-06](test-cases.md#m3-st-06) | Baseline | 94 |
| [`ResourceTests.test_tc33_request_size_limits`](../../../tests/test_l9_resources.py#L50) | [M3-ST-12](test-cases.md#m3-st-12) | Baseline | 95 |
| [`ResourceTests.test_tc34_integrity_verification`](../../../tests/test_l9_resources.py#L71) | Existing suite coverage (download digest verification) | Baseline | 96 |
| [`ResourceTests.test_tc35_secure_csv_parsing`](../../../tests/test_l9_resources.py#L83) | [M3-ST-11](test-cases.md#m3-st-11) | Baseline | 97 |
| [`ResourceTests.test_tc36_database_statement_timeout`](../../../tests/test_l9_resources.py#L110) | Existing suite coverage | Baseline | 98 |

## `tests/test_malware_scanner.py`

Implementation references — [security/malware.py](../../../security/malware.py) · [security/checks.py](../../../security/checks.py) · [security/files.py](../../../security/files.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`ScannerUploadFailureTests.test_scanner_failures_leave_no_record_file_or_success_event`](../../../tests/test_malware_scanner.py#L136) | [M3-ST-06](test-cases.md#m3-st-06) | Additional | 99 |
| [`ScannerPolicyTests.test_demo_builtin_is_explicit_and_does_not_hide_a_broken_configuration`](../../../tests/test_malware_scanner.py#L81) | [M3-ST-06](test-cases.md#m3-st-06) | Additional | 150 |
| [`ScannerPolicyTests.test_production_health_probe_uses_official_database_and_closes_its_descriptor`](../../../tests/test_malware_scanner.py#L88) | [M3-ST-06](test-cases.md#m3-st-06) | Additional | 151 |
| [`ScannerPolicyTests.test_production_refuses_stale_future_and_malformed_daily_headers`](../../../tests/test_malware_scanner.py#L50) | [M3-ST-06](test-cases.md#m3-st-06) | Additional | 152 |
| [`ScannerPolicyTests.test_production_requires_explicit_executable_and_official_database_layout`](../../../tests/test_malware_scanner.py#L58) | [M3-ST-06](test-cases.md#m3-st-06) | Additional | 153 |
| [`ScannerPolicyTests.test_scan_only_accepts_a_complete_clean_report`](../../../tests/test_malware_scanner.py#L113) | [M3-ST-06](test-cases.md#m3-st-06) | Additional | 154 |
| [`ScannerPolicyTests.test_unhealthy_production_scanner_fails_deployment_health_check`](../../../tests/test_malware_scanner.py#L106) | [M3-ST-06](test-cases.md#m3-st-06) | Additional | 155 |
| [`ScannerPolicyTests.test_worker_budget_includes_pdf_and_scanner_time`](../../../tests/test_malware_scanner.py#L130) | [M3-ST-06](test-cases.md#m3-st-06) | Additional | 156 |

## `tests/test_numeric_query_parameters.py`

Implementation references — [security/validators.py](../../../security/validators.py) · [security/helpers.py](../../../security/helpers.py) · [security/views.py](../../../security/views.py) · [templates/partials/pagination.html](../../../templates/partials/pagination.html).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`NumericQueryViewTests.test_all_pagination_callers_use_same_fallback_and_last_value`](../../../tests/test_numeric_query_parameters.py#L71) | [M3-ST-09](test-cases.md#m3-st-09) | Additional | 100 |
| [`NumericQueryViewTests.test_catalog_search_and_admin_authorization_are_preserved`](../../../tests/test_numeric_query_parameters.py#L124) | [M3-ST-09](test-cases.md#m3-st-09) | Additional | 101 |
| [`NumericQueryViewTests.test_existing_course_filter_preserves_selection_and_pagination`](../../../tests/test_numeric_query_parameters.py#L105) | [M3-ST-09](test-cases.md#m3-st-09) | Additional | 102 |
| [`NumericQueryViewTests.test_missing_empty_and_nonexistent_course_filters`](../../../tests/test_numeric_query_parameters.py#L84) | [M3-ST-09](test-cases.md#m3-st-09) | Additional | 103 |
| [`NumericQueryViewTests.test_nonempty_invalid_course_filters_show_error_and_no_results`](../../../tests/test_numeric_query_parameters.py#L95) | [M3-ST-09](test-cases.md#m3-st-09) | Additional | 104 |
| [`NumericQueryValidatorTests.test_pagination_clamps_only_valid_numbers`](../../../tests/test_numeric_query_parameters.py#L36) | [M3-ST-09](test-cases.md#m3-st-09) | Additional | 157 |
| [`NumericQueryValidatorTests.test_positive_ascii_integer_boundaries`](../../../tests/test_numeric_query_parameters.py#L19) | [M3-ST-09](test-cases.md#m3-st-09) | Additional | 158 |
| [`NumericQueryValidatorTests.test_unexpected_types_are_invalid`](../../../tests/test_numeric_query_parameters.py#L30) | [M3-ST-09](test-cases.md#m3-st-09) | Additional | 159 |

## `tests/test_pdf_validation.py`

Implementation references — [security/pdf_validation.py](../../../security/pdf_validation.py) · [security/files.py](../../../security/files.py) · [requirements.txt](../../../requirements.txt).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`PdfUploadTests.test_encrypted_files_are_rejected_even_with_empty_password`](../../../tests/test_pdf_validation.py#L82) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 105 |
| [`PdfUploadTests.test_parsed_active_content_name_is_blocked`](../../../tests/test_pdf_validation.py#L78) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 106 |
| [`PdfUploadTests.test_structural_errors_fail_before_malware_scanning_or_promotion`](../../../tests/test_pdf_validation.py#L61) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 107 |
| [`PdfUploadTests.test_valid_pdfs_are_stored_with_validated_mime_and_verified_digest`](../../../tests/test_pdf_validation.py#L54) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 108 |
| [`PdfUploadTests.test_worker_failures_show_safe_errors_without_retaining_upload`](../../../tests/test_pdf_validation.py#L88) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 109 |
| [`PdfWorkerTests.test_missing_staged_file_is_a_service_failure`](../../../tests/test_pdf_validation.py#L150) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 160 |
| [`PdfWorkerTests.test_structural_resource_budget_fails_closed`](../../../tests/test_pdf_validation.py#L179) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 161 |
| [`PdfWorkerTests.test_time_limited_child_is_killed_and_reaped`](../../../tests/test_pdf_validation.py#L155) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 162 |
| [`PdfWorkerTests.test_worker_applies_limits_before_parsing`](../../../tests/test_pdf_validation.py#L112) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 163 |
| [`PdfWorkerTests.test_worker_rejects_unknown_exit_and_cannot_inherit_application_environment`](../../../tests/test_pdf_validation.py#L136) | [M3-ST-07B](test-cases.md#m3-st-07b) | Additional | 164 |

## `tests/test_private_storage_safety.py`

Implementation references — [security/private_storage.py](../../../security/private_storage.py) · [security/upload_handlers.py](../../../security/upload_handlers.py) · [security/checks.py](../../../security/checks.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`StorageFilesystemTests.test_directory_replacement_during_promotion_cannot_redirect_the_upload`](../../../tests/test_private_storage_safety.py#L142) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 165 |
| [`StorageFilesystemTests.test_files_must_be_owned_private_regular_and_unaliased`](../../../tests/test_private_storage_safety.py#L109) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 166 |
| [`StorageFilesystemTests.test_private_storage_cannot_overlap_public_file_roots`](../../../tests/test_private_storage_safety.py#L56) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 167 |
| [`StorageFilesystemTests.test_spool_file_is_private_and_closed_after_interruption`](../../../tests/test_private_storage_safety.py#L158) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 168 |
| [`StorageFilesystemTests.test_symlinked_root_ancestor_temp_and_target_directories_are_refused`](../../../tests/test_private_storage_safety.py#L87) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 169 |
| [`StorageFilesystemTests.test_unsafe_modes_are_reported_without_changing_permissions`](../../../tests/test_private_storage_safety.py#L42) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 170 |
| [`StorageFilesystemTests.test_wrong_owner_and_missing_platform_guarantees_fail_closed`](../../../tests/test_private_storage_safety.py#L67) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 171 |
| [`StorageRequestTests.test_large_upload_handler_never_spools_into_a_symlink`](../../../tests/test_private_storage_safety.py#L172) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 172 |
| [`StorageRequestTests.test_reconciliation_never_removes_a_replaced_candidate`](../../../tests/test_private_storage_safety.py#L208) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 173 |
| [`StorageRequestTests.test_reconciliation_refuses_unsafe_directories_in_both_modes`](../../../tests/test_private_storage_safety.py#L194) | [M3-ST-14](test-cases.md#m3-st-14) | Additional | 174 |

## `tests/test_request_limits.py`

Implementation references — [security/middleware.py](../../../security/middleware.py) · [security/upload_handlers.py](../../../security/upload_handlers.py) · [config/settings.py](../../../config/settings.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`RequestLimitTests.test_declared_limits_apply_before_downstream_processing_or_reads`](../../../tests/test_request_limits.py#L28) | [M3-ST-12](test-cases.md#m3-st-12) | Additional | 110 |
| [`RequestLimitTests.test_exact_json_boundary_succeeds_and_one_extra_byte_does_not_update`](../../../tests/test_request_limits.py#L68) | [M3-ST-12](test-cases.md#m3-st-12) | Additional | 111 |
| [`RequestLimitTests.test_in_limit_upload_still_requires_csrf_and_closes_spool`](../../../tests/test_request_limits.py#L114) | [M3-ST-12](test-cases.md#m3-st-12) | Additional | 112 |
| [`RequestLimitTests.test_material_upload_accepts_a_valid_exact_limit_file`](../../../tests/test_request_limits.py#L83) | [M3-ST-12](test-cases.md#m3-st-12) | Additional | 113 |
| [`RequestLimitTests.test_over_limit_file_and_malformed_multipart_clean_up_spools`](../../../tests/test_request_limits.py#L95) | [M3-ST-12](test-cases.md#m3-st-12) | Additional | 114 |
| [`RequestLimitTests.test_unusable_framing_rejected_without_body_parsing`](../../../tests/test_request_limits.py#L46) | [M3-ST-12](test-cases.md#m3-st-12) | Additional | 115 |

## `tests/test_secure_logging.py`

Implementation references — [security/events.py](../../../security/events.py) · [config/secure_logging.py](../../../config/secure_logging.py) · [accounts/mail.py](../../../accounts/mail.py) · [deploy/securelearn.logrotate](../../../deploy/securelearn.logrotate).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`AuditLogTests.test_audit_sink_only_sees_committed_rows_and_file_failure_keeps_audit`](../../../tests/test_secure_logging.py#L162) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 116 |
| [`AuditLogTests.test_failed_audit_write_preserves_rejection_and_enclosing_transaction`](../../../tests/test_secure_logging.py#L143) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 117 |
| [`AuditLogTests.test_password_reset_links_go_to_private_outbox`](../../../tests/test_secure_logging.py#L185) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 118 |
| [`AuditLogTests.test_rejected_file_name_is_excluded_from_audit_details`](../../../tests/test_secure_logging.py#L176) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 119 |
| [`AuditLogTests.test_rejection_burst_bounds_database_writes_and_reports_suppression`](../../../tests/test_secure_logging.py#L129) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 120 |
| [`AuditLogTests.test_token_routes_and_control_characters_are_safe_in_database_audit`](../../../tests/test_secure_logging.py#L103) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 121 |
| [`AuditLogTests.test_unknown_login_input_is_keyed_and_still_counts_toward_lockout`](../../../tests/test_secure_logging.py#L117) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 122 |
| [`StructuredLogTests.test_formatter_serializes_only_bounded_metadata_and_no_lookup_tokens`](../../../tests/test_secure_logging.py#L30) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 175 |
| [`StructuredLogTests.test_gunicorn_only_builds_numeric_access_atoms`](../../../tests/test_secure_logging.py#L52) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 176 |
| [`StructuredLogTests.test_gunicorn_rejection_budget_has_fixed_keys`](../../../tests/test_secure_logging.py#L87) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 177 |
| [`StructuredLogTests.test_rotation_reopens_private_file_and_failure_notice_is_bounded`](../../../tests/test_secure_logging.py#L58) | [M3-ST-16](test-cases.md#m3-st-16) | Additional | 178 |

## `tests/test_submission_concurrency.py`

Implementation references — [assignments/views.py](../../../assignments/views.py) · [assignments/writes.py](../../../assignments/writes.py) · [security/files.py](../../../security/files.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`SubmissionConcurrencyTests.test_competing_first_submissions_leave_one_row_and_one_file`](../../../tests/test_submission_concurrency.py#L154) | [M3-ST-02](test-cases.md#m3-st-02) | Additional | 179 |
| [`SubmissionConcurrencyTests.test_competing_replacements_leave_one_file`](../../../tests/test_submission_concurrency.py#L157) | [M3-ST-02](test-cases.md#m3-st-02) | Additional | 180 |
| [`SubmissionConcurrencyTests.test_grade_wins_while_replacement_is_waiting`](../../../tests/test_submission_concurrency.py#L161) | [M3-ST-02](test-cases.md#m3-st-02) · [M3-ST-05](test-cases.md#m3-st-05) | Additional | 181 |
| [`SubmissionConcurrencyTests.test_grading_and_maximum_edits_serialize_in_both_orders`](../../../tests/test_submission_concurrency.py#L220) | [M3-ST-05](test-cases.md#m3-st-05) | Additional | 182 |
| [`SubmissionConcurrencyTests.test_replacement_wins_before_waiting_grade`](../../../tests/test_submission_concurrency.py#L195) | [M3-ST-02](test-cases.md#m3-st-02) · [M3-ST-05](test-cases.md#m3-st-05) | Additional | 183 |
| [`SubmissionRevalidationTests.test_deadline_enrollment_account_and_deleted_assignment_rechecked_after_scan`](../../../tests/test_submission_concurrency.py#L265) | [M3-ST-02](test-cases.md#m3-st-02) | Additional | 184 |
| [`SubmissionRevalidationTests.test_invalid_mismatched_and_stale_grade_tokens`](../../../tests/test_submission_concurrency.py#L300) | [M3-ST-05](test-cases.md#m3-st-05) | Additional | 185 |
| [`SubmissionRevalidationTests.test_maximum_reduction_below_existing_grade_is_rejected`](../../../tests/test_submission_concurrency.py#L320) | [M3-ST-05](test-cases.md#m3-st-05) | Additional | 186 |

## `tests/test_text_validation_consistency.py`

Implementation references — [security/validators.py](../../../security/validators.py) · [accounts/forms.py](../../../accounts/forms.py) · [accounts/api.py](../../../accounts/api.py) · [courses/forms.py](../../../courses/forms.py) · [courses/api.py](../../../courses/api.py).

| Automated method | Coverage case | Origin | Transcript line |
|---|---|---|---:|
| [`TextValidationViewTests.test_catalog_and_api_search_use_the_same_cleaned_query`](../../../tests/test_text_validation_consistency.py#L213) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 123 |
| [`TextValidationViewTests.test_email_blank_rejection_and_omission_are_independent_of_other_accounts`](../../../tests/test_text_validation_consistency.py#L186) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 124 |
| [`TextValidationViewTests.test_email_expansion_and_invalid_normalized_syntax_are_rejected`](../../../tests/test_text_validation_consistency.py#L172) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 125 |
| [`TextValidationViewTests.test_email_self_exclusion_and_duplicates_are_preserved`](../../../tests/test_text_validation_consistency.py#L202) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 126 |
| [`TextValidationViewTests.test_legacy_names_survive_unrelated_profile_updates`](../../../tests/test_text_validation_consistency.py#L101) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 127 |
| [`TextValidationViewTests.test_name_boundaries_are_shared_across_all_three_writers`](../../../tests/test_text_validation_consistency.py#L64) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 128 |
| [`TextValidationViewTests.test_profile_authentication_csrf_and_read_only_fields`](../../../tests/test_text_validation_consistency.py#L237) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 129 |
| [`TextValidationViewTests.test_profile_name_changes_and_legacy_blanks_follow_same_policy`](../../../tests/test_text_validation_consistency.py#L132) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 130 |
| [`TextValidationViewTests.test_registration_requires_nonempty_names`](../../../tests/test_text_validation_consistency.py#L118) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 131 |
| [`TextValidationViewTests.test_writers_persist_multilingual_and_nfc_names`](../../../tests/test_text_validation_consistency.py#L83) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 132 |
| [`TextValidatorTests.test_email_validates_the_normalized_value`](../../../tests/test_text_validation_consistency.py#L42) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 187 |
| [`TextValidatorTests.test_name_normalization_and_multilingual_marks`](../../../tests/test_text_validation_consistency.py#L28) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 188 |
| [`TextValidatorTests.test_reject_unattached_marks_and_invalid_separators`](../../../tests/test_text_validation_consistency.py#L37) | [M3-ST-10](test-cases.md#m3-st-10) | Additional | 189 |

## Phase B regression supplement

The line numbers in this table resolve against the cumulative section of the [Phase B record](evidence/phase-b-verification.txt).

| Automated method | Case | Origin | Cumulative evidence line |
|---|---|---|---:|
| [`DemoGateTests.test_denied_settings_and_confirmation_leave_database_and_storage_untouched`](../../../tests/test_demo_isolation.py#L31) | [M3-ST-18](test-cases.md#m3-st-18) | Additional | 200 |
| [`DemoGateTests.test_checkout_storage_is_rejected_before_checks_or_locking`](../../../tests/test_demo_isolation.py#L53) | [M3-ST-18](test-cases.md#m3-st-18) | Additional | 199 |
| [`DemoSeedTests.test_generated_credentials_are_unique_and_use_existing_storage_contracts`](../../../tests/test_demo_isolation.py#L79) | [M3-ST-19](test-cases.md#m3-st-19) | Additional | 204 |
| [`DemoSeedTests.test_seeded_admin_uses_normal_login_and_mfa`](../../../tests/test_demo_isolation.py#L102) | [M3-ST-19](test-cases.md#m3-st-19) | Additional | 206 |
| [`DemoSeedTests.test_bundle_permissions_and_exclusion_from_downloads_and_reconciliation`](../../../tests/test_demo_isolation.py#L113) | [M3-ST-19](test-cases.md#m3-st-19) | Additional | 201 |
| [`DemoSeedTests.test_repeat_seed_keeps_existing_accounts_and_bundle`](../../../tests/test_demo_isolation.py#L124) | [M3-ST-19](test-cases.md#m3-st-19) | Additional | 205 |
| [`DemoSeedTests.test_existing_bundle_blocks_seed_without_overwrite`](../../../tests/test_demo_isolation.py#L132) | [M3-ST-19](test-cases.md#m3-st-19) | Additional | 203 |
| [`DemoSeedTests.test_confirmed_rollback_removes_bundle_and_promoted_demo_files`](../../../tests/test_demo_isolation.py#L142) | [M3-ST-19](test-cases.md#m3-st-19) | Additional | 202 |
| [`DemoSeedTests.test_uncertain_commit_retains_bundle_and_referenced_files`](../../../tests/test_demo_isolation.py#L155) | [M3-ST-19](test-cases.md#m3-st-19) | Additional | 207 |
| [`DeploymentConfigurationTests.test_deploy_command_fails_on_demo_configuration_without_leaking_values`](../../../tests/test_demo_isolation.py#L174) | [M3-ST-20](test-cases.md#m3-st-20) | Additional | 208 |
| [`DeploymentConfigurationTests.test_deployment_rejects_malformed_duplicate_and_placeholder_encryption_keys`](../../../tests/test_demo_isolation.py#L187) | [M3-ST-20](test-cases.md#m3-st-20) | Additional | 209 |
| [`DeploymentConfigurationTests.test_valid_deployment_rotation_list_preserves_existing_ciphertext`](../../../tests/test_demo_isolation.py#L197) | [M3-ST-20](test-cases.md#m3-st-20) | Additional | 210 |

## M3-18 regression supplement

The complete passing method inventory is in the [202-method record](evidence/m3-18-verification.txt). Browser scenarios are indexed separately in [Browser acceptance](browser-acceptance.md).

| Added automated method | Evidence line |
|---|---:|
| [`tests.test_national_id_uniqueness.NationalIDTests.test_aes_rotation_preserves_index_and_duplicate_detection`](../../../tests/test_national_id_uniqueness.py#L122) | 104 |
| [`tests.test_national_id_uniqueness.NationalIDTests.test_blank_cli_accounts_and_database_pair_constraint`](../../../tests/test_national_id_uniqueness.py#L67) | 105 |
| [`tests.test_national_id_uniqueness.NationalIDTests.test_canonicalization_preserves_leading_zeroes_and_existing_outer_trimming`](../../../tests/test_national_id_uniqueness.py#L92) | 106 |
| [`tests.test_national_id_uniqueness.NationalIDTests.test_duplicate_registration_is_role_and_status_independent`](../../../tests/test_national_id_uniqueness.py#L80) | 107 |
| [`tests.test_national_id_uniqueness.NationalIDTests.test_key_validation_rejects_missing_malformed_and_reused_keys`](../../../tests/test_national_id_uniqueness.py#L103) | 108 |
| [`tests.test_national_id_uniqueness.NationalIDTests.test_randomized_ciphertexts_and_equal_blind_indexes`](../../../tests/test_national_id_uniqueness.py#L56) | 109 |
| [`tests.test_national_id_uniqueness.NationalIDTests.test_wrong_key_or_missing_binding_fails_closed`](../../../tests/test_national_id_uniqueness.py#L112) | 110 |
| [`tests.test_demo_isolation.DemoSeedTests.test_national_id_conflict_rolls_back_demo_without_disclosing_the_id`](../../../tests/test_demo_isolation.py#L157) | 150 |
| [`tests.test_national_id_uniqueness.NationalIDConcurrencyTests.test_two_overlapping_registrations_commit_at_most_one_account`](../../../tests/test_national_id_uniqueness.py#L141) | 181 |
| [`tests.test_national_id_uniqueness.NationalIDMigrationTests.test_backfill_and_reverse_preserve_ciphertext_and_idless_accounts`](../../../tests/test_national_id_uniqueness.py#L175) | 182 |
| [`tests.test_national_id_uniqueness.NationalIDMigrationTests.test_duplicate_and_bad_ciphertext_abort_atomically_with_counts_only`](../../../tests/test_national_id_uniqueness.py#L188) | 183 |
