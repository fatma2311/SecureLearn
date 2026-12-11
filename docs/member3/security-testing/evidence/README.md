# Evidence index

This folder is the sanitized evidence component for `07_Security_Testing_Evidence`. The source snapshot is `aee200a3f2c7330472a7b95d0101e141ea6de0d7` on `member-3-validation-files`. Evidence contains operational counts, source references, test identifiers, and statuses. No credentials, encryption keys, reset links, personal data, private settings, or application rows are included.

| Evidence ID | Artifact | Provenance and availability |
|---|---|---|
| M3-E01 | [Django application transcript](django-application-tests.txt) | Fresh local Django run against pre-existing `test_securelearn_member3`. Retains all 179 method identifiers, outcomes, and the test summary. The three C methods appear only in discovery totals and were excluded from execution. |
| M3-E02 | [Configuration and consistency checks](checks.txt) | Fresh database identity/migration checks, Django checks, offline dependency checks, and whitespace verification. Retains a sanitized summary of the unsuccessful first launcher attempt. |
| M3-E03 | [Evidence checksums](SHA256SUMS.txt) | SHA-256 digests of the two text artifacts as prepared for review. Verify relative to this evidence directory after transfer. |
| M3-E04 | [Historical observations and commits](../before-after-and-commits.md) | Available from commit messages and committed source comparisons. Raw historical request output, SQL logs, and pre-fix contention traces were not available. Current fixture results appear in M3-E01. |
| M3-E05 | [Method-level cross-reference](../regression-inventory.md) | Derived from test source and M3-E01. Maps every executed application method to its implementation source and grouped case where applicable. |

The transcript was filtered before it entered the repository. The capture retained allowlisted Django runner and migration lines and the observed test identifiers and statuses. For multi-line test entries the framework’s test description was dropped and its status was joined to the method identifier. Filesystem paths, environment variables, credentials, sensitive fixtures, and raw error traces are omitted. The reported runtime and statuses are from the actual successful run. The offline dependency check compares installed version metadata and verifies dependency consistency. It does not reverify installed wheel contents or query a vulnerability service.

The earlier 179-pass result had no retained raw transcript in the accessible repository. This package supplies a fresh local transcript for the named snapshot. A standalone original audit report, historical screen captures, hosted CI results, production scanner measurements, deployed load measurements, and M3-17 runtime evidence are still unavailable here. [Integration handoff](../integration-and-handoff.md)
