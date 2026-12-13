# Security test case matrix

The original groups and Phase B supplement describe automated verification scenarios keyed to existing application tests, plus one pending Member 2 case. Original results cite the [179-method historical transcript](evidence/django-application-tests.txt). M3-18 and M3-19 have separate follow-up cases. The [Playwright browser matrix](browser-acceptance.md) has its own 25-case total. Before status is sourced in the [historical traceability matrix](before-after-and-commits.md).

Among the 17 original locally verified groups, nine cover Lecture 3, seven cover Lecture 4 application controls, and nine cover Lecture 7. Some groups cover multiple lectures. The pending C coordination case is outside those counts.

## M3-ST-01

**Prevent unrelated account fields from being overwritten**

- **Related control** — L3 / database, M3-01.
- **Preconditions** — Fictional account and an independently changed profile or security field.
- **Procedure** — Run selective-write tests for stale instances, no-op updates, ciphertext preservation, and bound form retries.
- **Expected result** — Only changed, permitted columns are written. Omitted or unchanged values survive, and a failed write does not become a completed save.
- **Observed result and status** — Passed in the historical 179-method run. All 12 linked method outcomes were `ok`. Transcript lines 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22.
- **Before/after and evidence** — Before: Recorded runtime observation; raw SQL unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [concurrent profile updates](../../../tests/test_concurrent_profile_updates.py). Remediation `a6d30f4`.
- **Limitations** — Same-field edits still use last-write-wins.

## M3-ST-02

**Serialize concurrent submissions and revalidate eligibility**

- **Related control** — L3 / L7 / database, M3-02.
- **Preconditions** — Fictional course enrollment and assignment, disposable uploads, independent PostgreSQL connections.
- **Procedure** — Run first-submission and replacement contention and post-scan revalidation tests.
- **Expected result** — The validated revision wins once. Stale replacements and changes in authorization or deadline are rejected without persisting a conflicting file.
- **Observed result and status** — Passed in the historical 179-method run. All 5 linked method outcomes were `ok`. Transcript lines 179, 180, 181, 183, 184.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [submission concurrency](../../../tests/test_submission_concurrency.py). Remediation `c584d82`.
- **Limitations** — Covers cooperating writers and the tested interleavings.

## M3-ST-03

**Keep file bytes and database references consistent during failures**

- **Related control** — L7 / database, M3-03.
- **Preconditions** — Fictional records with private files, controlled commit and filesystem failures.
- **Procedure** — Run persistence, promotion, commit, deletion, and reconciliation fault tests.
- **Expected result** — Known rollbacks clean new files, uncertain commits preserve possible references, and deferred cleanup follows successful commit.
- **Observed result and status** — Passed in the historical 179-method run. All 10 linked method outcomes were `ok`. Transcript lines 138, 139, 140, 141, 142, 143, 144, 145, 146, 147.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [file consistency](../../../tests/test_file_consistency.py). Remediation `c584d82`.
- **Limitations** — Cleanup failure and ambiguous commits can require reconciliation.

## M3-ST-04

**Preserve course capacity and bulk atomicity**

- **Related control** — L3 / database, M3-04.
- **Preconditions** — Eligible fictional students, a capacity-limited course, and independent PostgreSQL connections.
- **Procedure** — Run last-seat contention, bulk rejection, duplicate, and concurrent capacity-edit tests.
- **Expected result** — At most the allowed new seats are allocated. A rejected batch has no partial inserts. Repeated pairs are harmless.
- **Observed result and status** — Passed in the historical 179-method run. All 14 linked method outcomes were `ok`. Transcript lines 28, 29, 30, 31, 32, 33, 34, 35, 36, 133, 134, 135, 136, 137.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [enrollment capacity](../../../tests/test_enrollment_capacity.py). Remediation `982a337`.
- **Limitations** — Direct database writes must follow the same protocol.

## M3-ST-05

**Bind grading to the current submission and assignment maximum**

- **Related control** — L3 / database, M3-05.
- **Preconditions** — Fictional assignment and submission with grading revision, independent PostgreSQL connections.
- **Procedure** — Run revision validation and grading/maximum contention tests with both supported orderings.
- **Expected result** — Invalid or stale revisions are rejected. Grading preserves file metadata, and edits cannot lower the maximum below recorded scores.
- **Observed result and status** — Passed in the historical 179-method run. All 5 linked method outcomes were `ok`. Transcript lines 181, 182, 183, 185, 186.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [submission concurrency](../../../tests/test_submission_concurrency.py). Remediation `c584d82`.
- **Limitations** — Historical out-of-range grades still require explicit resolution.

## M3-ST-06

**Keep production scanner failures distinct from the demo scan policy**

- **Related control** — L7 / resource, M3-06.
- **Preconditions** — Demo-only signatures, benign scanner fixture, and simulated production policy failures.
- **Procedure** — Run scanner policy and upload-failure tests and the existing benign scanner regression.
- **Expected result** — Demo detects the harmless fixture. Incomplete scans and invalid production settings fail closed, with no successful upload event or retained file.
- **Observed result and status** — Passed in the historical 179-method run. All 9 linked method outcomes were `ok`. Transcript lines 94, 99, 150, 151, 152, 153, 154, 155, 156.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [malware scanner](../../../tests/test_malware_scanner.py) · [l9 resources](../../../tests/test_l9_resources.py). Remediation `576f7d6`.
- **Limitations** — Official FreshClam deployment and real workload were not exercised.

## M3-ST-07A

**Bound and verify full still-image decoding**

- **Related control** — L4 / L7, M3-07.
- **Preconditions** — Benign PNG/JPEG fixtures and images at decoded-budget and structural boundaries.
- **Procedure** — Run format, corruption, incomplete PNG, animation rejection, and raster-limit tests.
- **Expected result** — Valid still images retain validated MIME types. Incomplete, corrupted, animated, or over-budget images are refused.
- **Observed result and status** — Passed in the historical 179-method run. All 7 linked method outcomes were `ok`. Transcript lines 52, 53, 54, 55, 56, 57, 58.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [file content validation](../../../tests/test_file_content_validation.py). Remediation `f81f760`.
- **Limitations** — Raster allowance excludes decoder overhead and concurrency.

## M3-ST-07B

**Apply bounded structural PDF validation**

- **Related control** — L4 / L7, M3-07.
- **Preconditions** — Benign PDF fixtures, invalid structural variants, and controlled worker faults.
- **Procedure** — Run strict parser, encrypted-document, active-content, timeout, and cleanup regression methods.
- **Expected result** — Valid documents retain MIME and digest. Invalid, unsupported, or timed-out inputs fail closed, and the child is reaped.
- **Observed result and status** — Passed in the historical 179-method run. All 10 linked method outcomes were `ok`. Transcript lines 105, 106, 107, 108, 109, 160, 161, 162, 163, 164.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [pdf validation](../../../tests/test_pdf_validation.py). Remediation `f81f760`.
- **Limitations** — Structural validation alone does not establish safe behavior in every viewer.

## M3-ST-08

**Prevent duplicate case-insensitive identities while preserving account data**

- **Related control** — L3 / database, M3-08.
- **Preconditions** — Fictional profile and registration fixtures and existing isolated migration target.
- **Procedure** — Run identity conflict tests, then the migration fixture cases that reverse, fail preflight, and restore the schema.
- **Expected result** — Recognized conflicts produce bounded feedback, duplicates abort migration without data loss, and legacy empty emails remain valid.
- **Observed result and status** — Passed in the historical 179-method run. All 10 linked method outcomes were `ok`. Transcript lines 59, 60, 61, 62, 63, 64, 65, 66, 148, 149.
- **Before/after and evidence** — Before: Recorded conflict observation; raw output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [identity uniqueness](../../../tests/test_identity_uniqueness.py) · [identity uniqueness migration](../../../tests/test_identity_uniqueness_migration.py). Remediation `9535603`.
- **Limitations** — Verify target collation and account-write window at deployment.

## M3-ST-09

**Return predictable results for invalid numeric parameters**

- **Related control** — L3 / L4, M3-09.
- **Preconditions** — Authorized catalog and admin list fixtures with rows for pagination.
- **Procedure** — Run the numeric validator, page, repeated query key, and enrollment filter regression methods.
- **Expected result** — Invalid page input falls back to page one, valid high pages clamp, and invalid nonempty filters show an error without returning rows.
- **Observed result and status** — Passed in the historical 179-method run. All 8 linked method outcomes were `ok`. Transcript lines 100, 101, 102, 103, 104, 157, 158, 159.
- **Before/after and evidence** — Before: Recorded HTTP 500; raw responses unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [numeric query parameters](../../../tests/test_numeric_query_parameters.py). Remediation `782e8ba`.
- **Limitations** — Inputs follow the scoped ASCII-only number policy.

## M3-ST-10

**Align names, email, and course search across application interfaces**

- **Related control** — L3, M3-10.
- **Preconditions** — Fictional existing and new accounts with multilingual and legacy field cases, and public catalog data.
- **Procedure** — Run shared text validation, partial update, authorization, and HTML/API search regressions.
- **Expected result** — New values follow normalized limits, legacy omissions are preserved, and invalid search receives the correct interface response.
- **Observed result and status** — Passed in the historical 179-method run. All 13 linked method outcomes were `ok`. Transcript lines 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 187, 188, 189.
- **Before/after and evidence** — Before: Recorded validation inconsistencies; raw responses unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [text validation consistency](../../../tests/test_text_validation_consistency.py). Remediation `0037e02`.
- **Limitations** — Policies apply to the tested fields and interfaces.

## M3-ST-11

**Reject invalid CSV safely and bound parsing and lookup work**

- **Related control** — L3 / L4, M3-11.
- **Preconditions** — Authorized bulk-import fixtures with fictional users and courses.
- **Procedure** — Run CSV size, encoding, row-shape, row-limit, and batched query assertions.
- **Expected result** — Malformed or oversized input is rejected, clean batches use bounded lookups, and the tests preserve the administrative access boundary.
- **Observed result and status** — Passed in the historical 179-method run. All 8 linked method outcomes were `ok`. Transcript lines 37, 38, 39, 40, 41, 42, 43, 44.
- **Before/after and evidence** — Before: Recorded query comparison; raw before query log unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [enrollment csv](../../../tests/test_enrollment_csv.py). Remediation `982a337`.
- **Limitations** — The historical 1,000-to-two comparison covers lookups on one 500-row fixture.

## M3-ST-12

**Enforce request and upload limits before unbounded parsing**

- **Related control** — L4 / L7, M3-12.
- **Preconditions** — Fictional authenticated requests, disposable spool, production-style size settings.
- **Procedure** — Run declared-size, exact-limit, framing, multipart cleanup and CSRF tests.
- **Expected result** — Valid exact-boundary requests work. Malformed or oversized input is rejected and partial spools are closed.
- **Observed result and status** — Passed in the historical 179-method run. All 6 linked method outcomes were `ok`. Transcript lines 110, 111, 112, 113, 114, 115.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [request limits](../../../tests/test_request_limits.py). Remediation `e13b9ae`.
- **Limitations** — Actual proxy ingestion and timeouts still require deployment verification.

## M3-ST-13

**Bound dashboard collections and maintain stable authorization scope**

- **Related control** — L4 / database, M3-13.
- **Preconditions** — Fictional multi-course and grade fixtures with enough rows to cross page boundaries.
- **Procedure** — Run page size, queue cap, query shape, order, and cross-user visibility tests.
- **Expected result** — Lists are ordered and bounded, with per-user data scope and historical links preserved.
- **Observed result and status** — Passed in the historical 179-method run. All 5 linked method outcomes were `ok`. Transcript lines 23, 24, 25, 26, 27.
- **Before/after and evidence** — Before: Recorded pagination warning and prior query shape; raw output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [dashboard resources](../../../tests/test_dashboard_resources.py). Remediation `515c8c4`.
- **Limitations** — Offset cost and aggregate load were not benchmarked.

## M3-ST-14

**Constrain storage paths and refuse unsafe file identities**

- **Related control** — L7, M3-14.
- **Preconditions** — Disposable filesystem with known ownership, permissions, and replaced path fixtures.
- **Procedure** — Run private-root, symlink, inode, spool, and reconciliation regression methods.
- **Expected result** — Unsafe paths and entries are refused. Uploads stay on the validated inode, and cleanup preserves references.
- **Observed result and status** — Passed in the historical 179-method run. All 10 linked method outcomes were `ok`. Transcript lines 165, 166, 167, 168, 169, 170, 171, 172, 173, 174.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [private storage safety](../../../tests/test_private_storage_safety.py). Remediation `ee2f57b`.
- **Limitations** — Assumes supported Linux filesystem and cooperating writers.

## M3-ST-15

**Apply file authorization before opening private storage**

- **Related control** — L7, M3-15.
- **Preconditions** — Fictional student, instructor, admin, anonymous, and inactive contexts; retained private records.
- **Procedure** — Run the material and submission access matrix with unauthorized and missing IDs and instrumented storage reads.
- **Expected result** — The expected role and record owner may download. Denied authenticated records return the same 404 as missing records, before storage access.
- **Observed result and status** — Passed in the historical 179-method run. All 7 linked method outcomes were `ok`. Transcript lines 45, 46, 47, 48, 49, 50, 51.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [file access policy](../../../tests/test_file_access_policy.py). Remediation `4f1b5b4`.
- **Limitations** — Already-authorized in-flight access is outside this check.

## M3-ST-16

**Retain security audit value while bounding and sanitizing logging**

- **Related control** — L3 / L4 / L7, M3-16.
- **Preconditions** — Disposable log targets, fictional authentication events, and controlled sink failures.
- **Procedure** — Run metadata, redaction, audit transaction, suppression, rotation, and private outbox tests.
- **Expected result** — Allowed events are persisted or reported according to policy, sensitive values are excluded, and repeated rejection logging is bounded.
- **Observed result and status** — Passed in the historical 179-method run. All 11 linked method outcomes were `ok`. Transcript lines 116, 117, 118, 119, 120, 121, 122, 175, 176, 177, 178.
- **Before/after and evidence** — Before: Pre-fix source delta only; raw historical output unavailable. After: local regression suite passed. Details in the [finding matrix](before-after-and-commits.md#finding-beforeafter-and-commit-traceability). Current assertions and test procedures are in [secure logging](../../../tests/test_secure_logging.py). Remediation `615c39e`.
- **Limitations** — System-wide retention, scheduler execution, and load across workers are pending.

## M3-ST-17

**Verify EOF/read-error handling and exact record counts in the corrected C exercise**

- **Related control** — L4 / C coordination, M3-17.
- **Preconditions** — Member 2-owned build and controlled I/O and record fixtures.
- **Procedure** — Member 2 to exercise clean EOF and controlled failure paths and verify exact record parsing in the corrected binary.
- **Expected result** — Read errors are distinguishable from EOF, extra fields are rejected, and the educational variant remains intact.
- **Observed result and status** — Unavailable. Pending Member 2 verification.
- **Before/after and evidence** — Open issues identified by [source review](../../../c_exercise/parser_secure.c). No Member 3 remediation commit or after transcript.
- **Limitations** — No executable result in this application run. Pending Member 2 verification.

## M3-ST-18

**Demo isolation gate.** Attempt seeding with each denied opt-in combination, missing operator confirmation, or a checkout-local storage root. Expect refusal before database access and storage operations. Both focused and cumulative runs passed the checks for no command system-check or storage-lock calls and no private root created by a rejected invocation. [Phase B inventory](regression-inventory.md#phase-b-regression-supplement) · [Execution evidence](evidence/phase-b-verification.txt)

## M3-ST-19

**Generated credentials and protected delivery.** Use a disposable PostgreSQL database and a private storage root outside the checkout. Expect unique generated credentials, existing password hashing and MFA behavior, an exclusive owner-only bundle outside ordinary download and reconciliation, and safe rollback. Local tests passed these checks, including preservation after uncertain commit. Generated credentials are excluded from evidence. [Phase B inventory](regression-inventory.md#phase-b-regression-supplement)

## M3-ST-20

**Production configuration pre-start validation.** Invoke the deployment check with unsafe demo settings, placeholders, and invalid encryption configuration. Expect a failure without value disclosure. Use a valid rotation list to confirm that previously encrypted material still decrypts. All local Phase B assertions passed. Actual production startup enforcement remains unverified. [Phase B inventory](regression-inventory.md#phase-b-regression-supplement)

## M3-ST-21

**National ID uniqueness (M3-18).** Submit a canonical fictional ID twice across independent clients and roles. Exercise dedicated key misconfiguration, randomized ciphertext, AES rotation, and a migration containing duplicate or invalid legacy values. Expect a single account for the supplied ID, generic duplicate feedback, and rollback with aggregate reporting on invalid migration data. The 11 added methods passed in the 202-method run. The browser duplicate case separately passed. [Verification](evidence/m3-18-verification.txt) · [Browser acceptance](browser-acceptance.md)

## M3-ST-22

**Oversized request response delivery (M3-19).** Submit benign multipart fixtures just above the file and body limits against the disposable direct Gunicorn listener. Expect admission rejection and a browser-visible error. The per-file case displayed HTTP 413. For a request above 11 MiB, Chrome aborted without receiving a usable final response even though Gunicorn wrote 413. No upload was accepted. **Browser status: FAIL.** Reverse-proxy verification remains pending. [Diagnostic](evidence/m3-19-diagnostic.txt)
