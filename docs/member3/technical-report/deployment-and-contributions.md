# Deployment, integration, and Member 3 contributions

## Security reporting and audit durability (M3-16)

Logging unbounded request or exception details can retain sensitive values and increase work during rejections. SecureLearn separates database audit events from operational JSON logs. `log_event()` bounds audit text, replaces raw request paths with sanitized route values, and provides keyed identifiers for unknown submitted usernames so lockout can count failures without retaining the submitted text. Audit rows retain controlled account, route, and client information and require restricted access. `SecurityJSONFormatter` and `MetadataGunicornLogger` allow-list bounded output. Operational records omit request URLs, headers, raw exception text, and reset links. The local reset mail backend writes to a private outbox. [Audit code](../../../security/events.py) · [Logging configuration](../../../config/secure_logging.py) · [Local mail](../../../accounts/mail.py)

Audit persistence uses an atomic block and sends the success copy to the operational sink only after commit. A sink failure yields a bounded diagnostic. Audit database failures for login/MFA failure events propagate because lockout depends on them. Workers budget oversized-request and rate-limit events separately per event type and report suppression. Login and MFA events needed for lockout remain unsampled. Gunicorn also budgets repeated HTTP 413/429 access records. `PrivateWatchedFileHandler` reopens the service-owned file after an external rotation. [Audit regressions](../../../tests/test_secure_logging.py) · [Rotation policy](../../../deploy/securelearn.logrotate) · [Gunicorn configuration](../../../gunicorn.conf.py)

Per-worker logging budgets do not set a distributed ingress budget. Operators must monitor sink failures and storage use, configure external rotation and retention, and retain database audit history for at least the active lockout window. The local mail outbox belongs outside log collection. Production mail requires an approved non-console backend and separate scrutiny of transport and retention.

## Deployment requirements and remaining limits

| Area | Requirement before production use |
|---|---|
| Request ingress | Keep Gunicorn behind a private proxy or load balancer. Enforce actual bytes during intake, with an 11 MiB cap for coursework and 1 MiB elsewhere. Normalize and validate framing, bound the private proxy spool, and configure finite client and overall upload deadlines. |
| Worker capacity | Budget the default three synchronous workers and 30-second timeout against up to 5 seconds for PDF validation and 15 seconds for ClamAV, plus I/O and application work. Measure latency, resident memory, CPU, and spool usage for concurrent uploads and downloads with official signatures loaded. Scope capacity planning across replicas and rolling deployments. |
| Malware scanning | Configure a supported ClamAV installation with FreshClam-managed official signatures, monitor freshness and time, and verify scanner health during deployment. Demo scanning belongs in tests and controlled demonstrations. |
| Private storage | Use service-owned mode `0700` directories outside public paths, with Linux filesystem semantics, verified descriptors and `/proc/self/fd`. Provision staging and final directories on the same filesystem with support for hard-link promotion. On WSL use its Linux filesystem. Run `manage.py check` before starting workers. Run reconciliation in dry-run mode first and stop uncoordinated writers before applying cleanup. |
| Database | Plan the account-write window and verify collation and duplicate preflight before migration. Use the migration graph for deployment. Back up PostgreSQL and the matching private files and retain historical encryption keys separately. Rehearse restoration and reconciliation on a disposable target. |
| Logging | Provision the private log directory, install and schedule the rotation policy, restrict active and rotated logs, set database audit retention, and verify operational alerting and mail delivery. |

Page-number navigation still uses database counts and offsets. Same-field profile changes retain last-write-wins, and access revocation for an already-authorized in-flight request remains outside the reviewed controls. The file/database consistency model supports recovery after ambiguous or failed cleanup, while direct database and filesystem writers remain an integration risk. [Deployment README](../../../README.txt) · [Database runbook](../database/operations.md)

## Cross-member integration

| Owner | Coordination for integration |
|---|---|
| Member 1 | Review shared Django settings and middleware order, CI storage provisioning, Gunicorn and proxy limits, log rotation, deployment verification, and the administrative bulk-enrollment error and audit behavior. Run integrated CI after the relevant changes are combined. |
| Member 2 | Verify the pending C parser EOF/error and exact-field issues and retain the intentional educational variant. Align any shared multipart, ingress, or testing guidance with the route-specific CSV and coursework boundaries. Member 3’s Django memory protections do not rely on the C executable. |
| Member 4 | Confirm sequencing and collation through the national ID migration, account-write freeze, authorized legacy claim resolution, and blind-index key provisioning and recovery. Align legacy blank-email recovery, password change and reset persistence, field-key rotation, authentication audit retention and failure policy, and production mail delivery. Review password-change and reset paths for writes that could overwrite unrelated profile columns. |

## Member 3 contributions

Member 3 traced 17 findings and resolved 16 through 13 original remediation commits. Phase A and Phase B are subsequent implementation follow-ups. The work aligned query, text, and CSV validation, reduced unintended writes, added database identity constraints, and coordinated concurrent enrollment, submission, grading, and file operations. It also strengthened content validation, private storage, authorized downloads, malware scanner configuration, request and dashboard resource controls, and security logging. The database documentation and Chen ERD were delivered in `fe6ecba`, a separate documentation commit. M3-18 adds 11 further methods to the Phase B baseline, yielding 202 passing application methods and 170 added regressions. M3-19 remains a documented direct-Gunicorn response-delivery limitation. M3-17 remains a Member 2 verification item, and integrated deployment and production readiness require the checks listed above. [Finding-by-finding evidence](traceability-and-verification.md) · [Database documentation](../database/README.md)

## Demo and production isolation

Phase B requires demo tool opt-in, demo scanner mode, and explicit confirmation of disposable resources before seeding. Credential generation is per account. A verified private directory outside the checkout holds the exclusive mode-`0600` handoff, outside download and reconciliation paths. Known rollbacks clean up newly written files, while ambiguous commits retain protected files for operator review. [Demo procedure](../database/sample-data.md)

Production launchers must require a successful `python manage.py check --deploy` before starting Gunicorn. The deploy-only checks reject unsafe demo settings, known signing and database placeholders, and invalid encryption configuration. Local checks and regressions verified rejection. Member 1 owns launcher integration and Member 4 must confirm target key settings and treatment of older demo accounts. [Integration handoff](../contributions/integration-handoff.md)

Member 1 owns reverse-proxy integration and hosted CI. Verify a usable browser-visible 413 for oversized multipart streaming and Expect requests, with route-specific body caps, bounded private spooling, and no upstream upload acceptance. Retain the existing Django caps. [M3-19 diagnostic](../security-testing/evidence/m3-19-diagnostic.txt) · [Integration handoff](../contributions/integration-handoff.md)
