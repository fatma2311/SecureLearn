# Methodology and isolated environment

## Execution scope

The historical run used the application and tests at `aee200a3`. The 191-method Phase B run used the changes subsequently committed as `28eef1d`. The latest isolated result covers the M3-18 implementation subsequently committed as `b247b5b`. Verification combined validator and parser tests, Django request tests using fictional accounts, database assertions, bounded PostgreSQL contention, and controlled fault injection. Existing tests supplied inputs and assertions. Test results establish observed behavior for those fixtures and the tested configuration. They do not certify unrestricted inputs, arbitrary writer behavior, production capacity, or hosted deployment security.

| Component | Verified configuration |
|---|---|
| Runtime | Linux on Ubuntu 24.04.5 LTS, Python 3.12.3, Django 6.1.4 |
| Database | PostgreSQL 16.16, existing `test_securelearn_member3`; dedicated restricted role verified by a catalog query |
| Isolation | The connection database and explicit Django test target were set to the same isolated name. A preflight asserted the live database name, role privileges, and no pending migrations. The test runner reused the target with `keepdb`, and routed the maintenance-cursor existence check through that same database. |
| Files and logs | Disposable private root and spool with mode `0700`; temporary fixture files and logs used disposable directories. A process-local signing key and versioned encryption key were generated and excluded from evidence. |
| Scanner | Local ClamAV 1.5.4 with the repository’s benign EICAR-only demo signatures. The suite also exercises the built-in demo path and uses fixtures or mocks for production policy and scanner failures. |
| Test selection | The historical launch selected 179 of 182 methods. The cumulative launch discovered 194, excluded the three `CExerciseTests` methods, and passed the remaining 191 under `manage.py`, serial execution, `keepdb`, and umask `077`. |
| Concurrency and failures | Independent PostgreSQL connections with bounded waits, plus controlled scanner, parser, storage, and database failure scenarios. Migrations reverse and reapply on the isolated target in the migration regression class. |

The historical disposable wrapper’s initial launch used an invalid key-version prefix and a `077` umask that masked a deliberately permissive test fixture. That attempt failed during setup and fixture verification. The complete run used a numeric key version and a `022` process umask with explicitly protected disposable directories. The application code and test assertions were unchanged. [Execution notes and evidence](evidence/README.md)

## Results and interpretation

| Check | Observed result |
|---|---|
| Historical Phase B Django application suite | 191 passes in 101.035 seconds, comprising 32 baseline tests and 159 added methods. [Cumulative record](evidence/phase-b-verification.txt) |
| Latest Django application suite | 202 passes in 106.683 seconds, including 11 M3-18 additions. [Verification](evidence/m3-18-verification.txt) |
| Playwright acceptance | 13/13 Lecture 3 and 11/12 extended cases. 12/12 disposable database and storage postconditions. [Browser scope](browser-acceptance.md) |
| Prior local runs | 179 historical passes, 22 Phase A targeted passes, and 49 Phase B focused passes. [Evidence index](evidence/README.md) |
| Django system checks | No issues reported in the isolated configuration. This checks local demo scanner settings. [Check transcript](evidence/checks.txt) |
| Migration checks | No model changes detected by `makemigrations --check --dry-run`. No unapplied migrations on the verified target before or after the suite. [Check transcript](evidence/checks.txt) |
| Dependency consistency | `pip check` reported no broken requirements. All 17 applicable lock pins matched installed versions. No package was installed. This is an offline consistency check. [Check transcript](evidence/checks.txt) |
| Whitespace | Tracked and staged Git checks and explicit checks of the new report and evidence files are recorded in the package. [Check transcript](evidence/checks.txt) |

The initial baseline and current method counts were independently enumerated from the repository. The historical observations in the report are attributed to commit messages or differencing of committed source. Historical vulnerable revisions were neither booted nor exercised. The application run does not supply a historical runtime transcript, hosted CI evidence, or production evidence. The later local Semgrep, Bandit, and online pip-audit run at `71b6650` has a separate [scan record](evidence/local-security-scans.txt) with coverage and manual dispositions. [Historical evidence distinctions](before-after-and-commits.md)

Phase A kept the deployment umask restrictive by setting the deliberately readable fixture's mode explicitly. Phase B exercised denied seeding, protected credential delivery, known rollback and ambiguous commit behavior, and deployment check errors with fixtures. Cumulative Django system checks, migration consistency checks, and offline checks of all 17 lock pins passed. The documentation synchronization reuses the verified run. [Cumulative evidence](evidence/phase-b-verification.txt)

The post-M3-18 browser runs used installed Chrome driven by Playwright on loopback port 8445 and PostgreSQL 16 in a separate disposable cluster. Assertions distinguish browser-side form checks, server responses, and post-run database and filesystem observations. The browser captures do not establish internal locking, HMAC correctness, rollback behavior, or resource allocation. HTTP and HTTPS controls for M3-19 used harmless fixtures and a minimal WSGI response to separate Gunicorn teardown from Django logic. [Diagnostic](evidence/m3-19-diagnostic.txt)
