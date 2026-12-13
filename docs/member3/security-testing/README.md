# SecureLearn Member 3 security testing report

Current implementation snapshot `28eef1db1f1f933098c9344f9a18d84a4ad6a9c4` on `member-3-validation-files`. The package covers Lectures 3, 4, and 7 and related PostgreSQL, scanner, and audit controls.

The latest isolated application run passed **191 Django methods in 101.035 seconds**, comprising 32 baseline methods and 159 added regressions. Three standalone C methods were excluded. The 179-pass historical run, the 22 targeted Phase A passes, and the 49 focused Phase B passes remain separate evidence. No manual application scenario or historical vulnerability reproduction was performed. M3-17 awaits Member 2. The three configured security scan commands passed locally at `71b6650`. The supplemental Bandit run reported seven manually reviewed low-severity entries. Hosted CI and production enforcement remain unverified. [Scan evidence](evidence/local-security-scans.txt) [Cumulative results and checks](evidence/phase-b-verification.txt)

| Deliverable | Intended use |
|---|---|
| [Methodology and results](methodology.md) | Execution scope, environment, checks, and interpretation |
| [Security test case matrix](test-cases.md) | Scenario-level test designs and observed local outcomes |
| [Finding and commit traceability](before-after-and-commits.md) | Historical observations, current assurance, and remediation commits |
| [Automated regression inventory](regression-inventory.md) | All application method IDs and their source and scenario mappings |
| [Evidence index](evidence/README.md) | Sanitized transcripts, provenance, and availability assessment |
| [Integration and handoff](integration-and-handoff.md) | Outstanding verification and ownership for the consolidated report |

Use the Markdown sections for `04_Security_Testing_Report.pdf` and the [evidence directory](evidence/README.md) for the Member 3 portion of `07_Security_Testing_Evidence`. Design details and database definitions are referenced in the [technical report](../technical-report/README.md) and [database documentation](../database/README.md).
