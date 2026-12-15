# Member 3 commit register

This register records the local changes between project baseline `930a6ec161ac2b7dbf205c2d03ee22246945236e` and review snapshot `b247b5bbb16d267a817ca27918545c5a9626310c`. Subjects are the exact Git commit descriptions. Finding mappings were reconciled against the [security-testing traceability matrix](../security-testing/before-after-and-commits.md).

## Remediation commits

| Exact commit hash | Commit description | Findings |
|---|---|---|
| `782e8baa0f763cb0a132620ad8860d51db5aaa6e` | Fix numeric query validation for pagination and enrollment filters | M3-09 |
| `0037e023846f55a63f983628cc18b503606347db` | Align name, email, and course search validation | M3-10 |
| `a6d30f4fb9837ac17f93c4d417d0be83a54e1de0` | Persist only changed profile fields | M3-01 |
| `953560395562eb62c553174336fbede4415c8f6d` | Enforce case-insensitive account identity uniqueness | M3-08 |
| `982a3375bd46093ee88a3ff4fa3003e8dd5148f6` | Enforce enrollment capacity and harden CSV imports | M3-04, M3-11 |
| `c584d82f43dcf47f606c2cf8e1baf2f942bc924f` | Ensure submission, grading, and private file consistency | M3-02, M3-03, M3-05 |
| `f81f7607c9ecbdbb0e17589cc2c0078df232f2ac` | Harden image and PDF upload content validation | M3-07 |
| `ee2f57b0ceb7ac1bc54fb79ecbd47811571eee1d` | Harden private storage and file lifecycle safety | M3-14 |
| `4f1b5b47822c1c29d2fea1fdf33759f37cd04d9a` | Enforce consistent private file access policies | M3-15 |
| `576f7d671ab2580edb654ae11545b500142ceebf` | Separate demo and production malware scanning | M3-06 |
| `e13b9aefcf86a08b368fa4c6ff5dcd67f80fc47a` | Enforce request and upload size boundaries | M3-12 |
| `515c8c4e8e2576f560c6ce647c3e0087566aef1f` | Bound dashboard queries and resource consumption | M3-13 |
| `615c39e439a0d35a40c94f55546fd45d3a3d36a9` | Harden security logging and audit resource handling | M3-16 |

`M3-17` has no Member 3 remediation commit. It remains pending Member 2 verification.

## Original database, technical report, and evidence commits

| Exact commit hash | Commit description | Deliverable |
|---|---|---|
| `fe6ecba8a9e52a95f81e7d2860e51a25efbb0fd3` | Document database schema and Chen entity relationship diagram | [Database schema and Chen ERD](../database/README.md) |
| `aee200a3f2c7330472a7b95d0101e141ea6de0d7` | Document Member 3 secure programming implementation | [Technical report sections](../technical-report/README.md) |
| `c42e9067836ce16f1d22d539ce7316ff73a0a520` | Document security testing and verified regression evidence | [Security testing report and evidence](../security-testing/README.md) |

## Follow-up commits

| Exact commit hash | Commit description | Scope |
|---|---|---|
| `35c4c752537b5c283e51373fd934a1eb33d9339c` | Document Member 3 individual contributions and integration handoff | Contribution record and handoff |
| `17914850eedee906d73039502f4c49b8d39b203a` | Update setup instructions and Member 3 integration guidance | README setup and integration guidance |
| `b6145a78e1c072b450bc884d4159eab0c9534563` | Correct CI compatibility for database locks and storage tests | Phase A — database lock composition and umask-independent permissions fixture |
| `28eef1db1f1f933098c9344f9a18d84a4ad6a9c4` | Isolate demo seeding and validate production configuration | Phase B — demo isolation, protected credential handoff, and production deployment checks |
| `71b66504397ea8e1eb42e0d1350ab8a602d3df82` | Finalize Member 3 documentation and integration handoff | Synchronized the technical report, results, contribution register, and handoff. |
| `3bab7d0f5d8189cddb2e5d6dca0293e77f3cfdca` | Record Member 3 local security scans and acceptance review | Local scanner evidence and acceptance documentation |
| `b247b5bbb16d267a817ca27918545c5a9626310c` | Enforce privacy-preserving national ID uniqueness | M3-18 — dedicated HMAC, PostgreSQL uniqueness, atomic migration and regressions |

The branch contains 23 commits beyond the project baseline. Phase A and Phase B are follow-ups to the original 17-finding review. M3-19 has a diagnostic record and no remediation commit. [Verification evidence](../security-testing/evidence/README.md)
