# Integration verification and Member 3 handoff

| Pending check | Owner and verification required |
|---|---|
| Hosted CI and integrated application run | Member 1 with Member 3. Run the hosted workflow on the merged candidate and retain the run identifier, job status, sanitized outputs, and the tested source commit. Repeat application and migration checks after integrating shared settings and account changes. |
| Proxy, worker, and resource acceptance | Member 1 with Member 3. Verify actual body limits, timeout and multipart policies, spool ownership/cleanup, bounded request handling across replicas, and memory/CPU/latency budgets for representative uploads and downloads. Include the official scanner database in load verification. |
| Production malware scanning | Deployment owner with Member 3. Provision the official signature database, verify freshness and health checks, and test operational failure alerting and rejection with an approved harmless probe. Keep production antivirus and hosted deployment results separate from demo scan evidence. |
| Storage and recovery rehearsal | Member 1 with Member 3. Verify owner and permissions, descriptor and hard-link support, same-filesystem staging, shared locking semantics, and coordinated backup and restore. Start with a reconciliation dry run. Confirm file integrity and permitted downloads on a disposable restore. |
| Account migration and audit integration | Member 4 with Members 1 and 3. Verify target collation, duplicate preflight and deployment window, migration ordering, concurrent writers and key rotation, lockout retention, and production mail. Review account-side stale write risk and access policy assumptions after integration. |
| C exercise M3-17 | Member 2. Review EOF versus read-error handling and exact field-count validation, then verify the corrected educational build in isolation and preserve the intentionally vulnerable teaching variant. No application suite result closes M3-17. |
| Independent assurance | Record any separately approved advisory assessment and deployed security testing in the consolidated report with scope, date, commit, and retained outputs. The local advisory check and static results are recorded separately. No penetration test or production capacity measurement was run. [Local scan evidence](evidence/local-security-scans.txt) |

## Submission package

1. Use the [test case matrix](test-cases.md) for scenario summaries in `04_Security_Testing_Report.pdf`. Retain stable `M3-ST-*` identifiers and refer to the [regression inventory](regression-inventory.md) for individual automated methods.
2. Include the [before/after traceability](before-after-and-commits.md), record the 202-method application run, the preserved 191- and 179-method historical runs, and the separate Playwright results, and preserve the distinction between Git-recorded observations, source comparisons, and newly captured outcomes.
3. Copy the sanitized [evidence set](evidence/README.md) into the Member 3 portion of `07_Security_Testing_Evidence` with its checksums. Do not attach the raw temporary logs, database contents, deployment secrets, or file fixtures.
4. Add integrated and hosted results only after the checks run against the named candidate. Leave M3-17 pending until Member 2 provides verification. Member 3 owns the application controls and this evidence package. Shared authentication, infrastructure, and native exercise ownership stay with the listed members.

## Phase A and Phase B handoff

Members 1, 2, and 4 share the outstanding verification and release responsibilities recorded in the [coordination handoff](../contributions/integration-handoff.md). Keep the 22 Phase A targeted outcomes, 49 Phase B focused outcomes, and 191 cumulative outcomes separate in the consolidated evidence. The proposed fixture policy awaits team approval. Public release remains **NO-GO**, and M3-17 remains pending Member 2.

## Outstanding release checks after M3-18 and M3-19

- Member 1 verifies hosted CI and the actual reverse proxy. Require Chrome and Expect clients to receive a final 413 for oversized requests. Confirm exact route and file boundaries, constrained spooling and upload time, validated request framing, and no accepted upload or residual spool.
- Member 2 verifies M3-17 separately in the corrected C exercise.
- Member 4 confirms the final accounts migration graph, authorized legacy duplicate resolution, and blind-index key provisioning, rotation and restore alongside the AES key lifecycle.

The 24/25 browser result includes the L4-02 failure. The private screenshot companion and historical automated records remain separate. [Browser acceptance](browser-acceptance.md)
