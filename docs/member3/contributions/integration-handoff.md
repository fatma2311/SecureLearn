# Repository coordination and integration handoff

## Completed on the Member 3 branch

- Recorded 20 local commits, including 13 original remediation commits and the later Phase A and Phase B implementation commits. The [commit register](commit-register.md) maps those changes to findings and deliverables.
- Prepared the database schema and Chen ERD, technical report sections, and regression evidence for the consolidated submission. The [evidence index](../security-testing/evidence/README.md) identifies fresh local results and historical sources.
- Updated the shared application configuration, workflow provisioning, and deployment guidance where the assigned controls required changes. The [deployment section](../technical-report/deployment-and-contributions.md) records the dependencies and limitations of those contributions.

## Coordination pending

| Collaborators | Outstanding integration work |
|---|---|
| Member 1 with Member 3 | Review middleware and shared settings, CI storage provisioning, ingress limits, Gunicorn, scanner and proxy capacity, and log rotation. Run hosted CI against the selected integration candidate and retain its result. Verify bulk enrollment and audit behavior after integration. |
| Member 2 with Member 3 | Verify `M3-17` in the corrected C exercise, including EOF versus read error and strict record field counting. Preserve the educational variant. Align any shared test and ingress guidance with the application’s file and CSV limits. Member 3’s Django result excludes the C exercise. |
| Member 4 with Members 1 and 3 | Confirm account migration order and target collation, duplicate preflight and the account-write window, authentication-related write behavior, encryption-key rotation, audit retention and production mail. |
| Deployment owner with Member 3 | Validate official signature provisioning, production scanner and worker budgets, filesystem assumptions, and coordinated restore and reconciliation. |

The [security-testing handoff](../security-testing/integration-and-handoff.md) details the required evidence for closing these items. The current record covers the local branch. Merged integration, actual Semgrep execution, hosted CI, and production checks remain pending. No team approval is recorded.

## Evidence boundaries

Git and the documentation support attribution to changes on the Member 3 branch. The existing platform, wider authentication implementation, CI infrastructure, and C exercise are shared or separately owned. The contribution record covers implementation, testing, and documentation that can be traced to the branch. Historical observations are cited through commit messages and source comparisons where original logs are unavailable. The local test transcript establishes the observed application run. Timesheets and contribution percentages are outside this evidence record. [Historical traceability](../security-testing/before-after-and-commits.md)

## Release decisions and ownership

- **Member 1:** Run the configured Semgrep command and hosted workflow against the integration candidate. Verify the production launcher refuses to start when `manage.py check --deploy` fails. Confirm CI provisioning and approve the proposed policy for disposable fixtures before publication.
- **Member 2:** Verify M3-17 in the standalone C exercise and contribute its evidence separately.
- **Member 4:** Confirm deployment key formats and rotation retention, migration sequencing and collation, and the retirement or isolation of older seeded demo accounts. Phase B leaves the live authentication and key-rotation paths intact.

Public publication remains **NO-GO**. The proposal permits documented synthetic credentials only in disposable tests and CI. Historical fixture-bearing commits remain preserved. A later commit cannot remove their contents. [Release evidence boundaries](../security-testing/evidence/README.md)
