# Database migration and recovery runbook

## Export and migration provenance

The included `schema.sql` was generated from the isolated PostgreSQL 16.16 test database using `pg_dump --schema-only --schema=public --no-owner --no-privileges --no-comments --no-security-labels`. Use it as a DDL reference. Django migrations remain the reproducible deployment path and create the matching Django migration records. A schema-only export does not populate those records, restore file bytes, or provision access permissions. The export includes `CREATE SCHEMA public`. Use migrations for a fresh application database and avoid loading this reference export over an existing schema.

The application migration graph has these dependencies.

- `auth.0012` precedes `accounts.0001`.
- `accounts.0001` precedes `accounts.0002_identity_uniqueness` and is the swappable user dependency for `courses.0001`, `assignments.0001`, and `security.0001`.
- `courses.0001` precedes `courses.0002_title_byte_limit` and `assignments.0001`.
- Django manages the supporting auth, content-types, and sessions migrations.

Review `manage.py migrate --plan` and `manage.py check` against the confirmed target with the intended deployment settings. Take a recoverable backup before applying migrations.

`accounts.0002_identity_uniqueness` runs atomically. It acquires an account-table `SHARE ROW EXCLUSIVE` lock before checking case-insensitive duplicates and building the indexes. It reports counts for duplicates and padded or whitespace-only identities. Duplicate identities abort the migration. Resolve conflicts through an approved account remediation process, then retry. The migration does not rewrite account data. Reversal drops the two expression indexes and preserves account rows.

Allow a controlled account-write window for the lock, preflight, and index builds. Coordinate any session-specific timeout changes with the database operator, taking the application’s configured five-second statement timeout into account. Rehearse forward and reverse procedures on a disposable restore before production use.

## Backup and restore

- Back up PostgreSQL, the corresponding `materials` and `submissions` files, and the configuration needed to resolve storage paths. Quiesce application and other writers or use a coordinated snapshot to align database rows and files. If the installation uses the private demo mail outbox, handle it under its own retention policy.
- Store versioned encryption keys separately under the organization’s secrets and backup controls. Restrict access to database dumps, private files, session records, and audit rows, even when selected fields are encrypted.
- Restore into an isolated instance first. For a normal backup, use its paired PostgreSQL restore tool and restore the matching storage snapshot. Provision the database owner, application rights, and storage ownership explicitly. The staged schema export omits ownership, grants, and all row data.
- Match the restored schema to its migration history, review the migration plan, and apply only outstanding migrations. Verify application checks, decryption of authorized fictional or approved test records, authorized file retrieval, and reconciliation dry-run output before making the service available.

## Encryption-key recovery

Field ciphertext carries a key version. Load the matching historical versions through `FIELD_ENCRYPTION_KEYS` before restoring read access, with the active version first. A configured key for each ciphertext version is necessary to decrypt its fields. A database backup alone cannot recover those values if the corresponding keys are lost.

Use the approved key-generation and rotation workflow. Rehearse rotation on a disposable restore, verify retained ciphertext can be decrypted with its expected key versions, and retain old keys until all needed data and recoverable backups are accounted for. Do not place keys in SQL exports, logs, or documentation. Coordinate same-column account writes during rotation.

## Private-file reconciliation

Run the dry run first after restoring, after interrupted operations, or when investigating consistency.

```bash
python manage.py reconcile_private_files
```

It reports aggregate counts for missing referenced files, eligible unreferenced files, stale staging files, and unsafe entries. Missing files require investigation or restore. Unsafe entries require an operator review of ownership, mode, type, and hard links, including a possible two-link inode after a publication interruption.

Stop uncoordinated storage and database writers and take a recoverable backup before destructive maintenance. If the identified candidates are approved for removal, run the command with `--apply` and an explicitly reviewed `--min-age` in seconds. Applying requires an exclusive storage lock and PostgreSQL reference-table locks. The flag does not prove other writers have stopped. Run a second dry run and investigate remaining discrepancies. The command does not reconstruct missing private files.

## Member 4 coordination

- Confirm the integrated accounts migration leaf and order before deployment.
- Verify expression-index behavior under the target PostgreSQL collation. Agree on duplicate remediation, legacy empty-email recovery, and the account-write window.
- Review account deletion and audit retention, and agree on key-backup ownership, recovery, and same-column account writes during key rotation.
