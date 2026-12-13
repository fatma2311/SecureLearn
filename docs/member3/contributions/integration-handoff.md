# Repository coordination and integration handoff

## Completed on the Member 3 branch

- Recorded 23 local commits, including 13 original remediation commits, Phase A and Phase B, and the M3-18 implementation. The [commit register](commit-register.md) maps those changes to findings and deliverables.
- Prepared the database schema and Chen ERD, technical report sections, and regression evidence for the consolidated submission. The [evidence index](../security-testing/evidence/README.md) identifies fresh local results and historical sources.
- Updated the shared application configuration, workflow provisioning, and deployment guidance where the assigned controls required changes. The [deployment section](../technical-report/deployment-and-contributions.md) records the dependencies and limitations of those contributions.

## Coordination pending

| Collaborators | Outstanding integration work |
|---|---|
| Member 1 with Member 3 | Review middleware and shared settings, CI storage provisioning, ingress limits, Gunicorn, scanner and proxy capacity, and log rotation. Run hosted CI and verify browser-visible 413 delivery through the intended reverse proxy. Test oversized streaming and Expect requests, bounded spooling, and no upstream acceptance. Verify bulk enrollment and audit behavior after integration. |
| Member 2 with Member 3 | Verify `M3-17` in the corrected C exercise, including EOF versus read error and strict record field counting. Preserve the educational variant. Align any shared test and ingress guidance with the application’s file and CSV limits. Member 3’s Django result excludes the C exercise. |
| Member 4 with Members 1 and 3 | Confirm accounts migration ordering through M3-18, target collation, authorized duplicate preflight remediation, account-write freeze, and blind-index key provisioning, rekey and recovery. Coordinate authentication writes, AES rotation, audit retention and production mail. |
| Deployment owner with Member 3 | Validate official signature provisioning, production scanner and worker budgets, filesystem assumptions, and coordinated restore and reconciliation. |

The [security-testing handoff](../security-testing/integration-and-handoff.md) details the required evidence for closing these items. The current record covers the local branch. The configured scans passed locally, with seven low-severity Bandit results reviewed separately. Merged integration, hosted CI, and production checks remain pending. No team approval is recorded.

## Evidence boundaries

Git and the documentation support attribution to changes on the Member 3 branch. The existing platform, wider authentication implementation, CI infrastructure, and C exercise are shared or separately owned. The contribution record covers implementation, testing, and documentation that can be traced to the branch. Historical observations are cited through commit messages and source comparisons where original logs are unavailable. The local test transcript establishes the observed application run. Timesheets and contribution percentages are outside this evidence record. [Historical traceability](../security-testing/before-after-and-commits.md)

## Release decisions and ownership

- **Member 1:** Reproduce the configured scans in the hosted workflow against the integration candidate. Verify the production launcher refuses to start when `manage.py check --deploy` fails. Confirm CI provisioning and approve the proposed policy for disposable fixtures before publication.
- **Member 2:** Verify M3-17 in the standalone C exercise and contribute its evidence separately.
- **Member 4:** Confirm deployment key formats and rotation retention, migration sequencing and collation, and the retirement or isolation of older seeded demo accounts. Phase B leaves the live authentication and key-rotation paths intact.

Public publication remains **NO-GO**. The proposal permits documented synthetic credentials only in disposable tests and CI. Historical fixture-bearing commits remain preserved. [Local scan evidence](../security-testing/evidence/local-security-scans.txt) A later commit cannot remove their contents. [Release evidence boundaries](../security-testing/evidence/README.md)

## Independent submission package

Deliver the Member 3 database materials, technical report, security testing report, evidence, and contribution record as a private submission for assessment. Keep the reviewed implementation commit `b247b5b` in the handoff so repository-relative source references can be resolved against the supplied or referenced checkout. This package does not include integrated or production verification.

| Submission area | Contents |
|---|---|
| `02_Database` | Schema-only SQL, Chen ERD source and renders, data dictionary, constraints, and recovery guidance. [Database index](../database/README.md) |
| `03_Technical_Report` | Member 3 sections for validation, database integrity, memory and resource protection, and private files. [Technical report](../technical-report/README.md) |
| `04_Security_Testing_Report` | Methodology, case matrix, regression inventory, before/after traceability, and scanner conclusions. [Security testing report](../security-testing/README.md) |
| `06_Group_Contributions` | Member 3 attribution, exact commit register, and integration responsibilities. [Contributions](README.md) |
| `07_Security_Testing_Evidence` | Sanitized application and scanner records, evidence index, and SHA-256 manifest. [Evidence index](../security-testing/evidence/README.md) |

Include the reviewed setup guidance from `README.txt`. Keep repository-relative references intact in the editable sources or resolve them against the named checkout when preparing the PDFs. Use an explicit allowlist during packaging. Exclude Git metadata, raw tool output, live database exports, local environment files, TLS material, private storage, generated demo credentials, caches, and virtual environments. The package is separate from a public release.

### Browser evidence and release boundary

The verified totals are 202 passing Django methods and 24/25 browser cases. All 12 disposable-state checks passed. M3-19 remains FAIL in the browser and requires Member 1's proxy verification. The previous ZIP remains the verified earlier private submission snapshot. The refreshed schema, report sources and consolidated private browser evidence are ready for review, with no ZIP regeneration or team approval claimed. [Browser scope](../security-testing/browser-acceptance.md)
