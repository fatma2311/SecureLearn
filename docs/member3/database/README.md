# SecureLearn database documentation

| Provenance | Verified value |
|---|---|
| Branch | `member-3-validation-files` |
| Source commit | `615c39e439a0d35a40c94f55546fd45d3a3d36a9` |
| PostgreSQL and export client | PostgreSQL 16.16 and pg_dump 16.16 on Ubuntu |
| Inspected database | Isolated `test_securelearn_member3`, `public` schema |
| Database locale | `LC_COLLATE=C.UTF-8` and `LC_CTYPE=C.UTF-8` |
| Verification scope | Read-only system catalog and applied migration metadata, plus the Django models, migrations, and application rules at the source commit |
| Inventory | 7 domain tables, 8 Django infrastructure tables, 95 columns, 17 foreign keys, 61 indexes |

## Document map

- The logical ERD uses Chen notation for the seven application entities. Primary keys are underlined, foreign keys are marked, and `(min,max)` labels show each entity’s participation. [Editable Draw.io](logical-erd.drawio) · [SVG](logical-erd.svg) · [High-resolution PNG](logical-erd.png).
- [Physical schema appendix](physical-schema.md) inventories all 15 tables, primary keys, foreign keys, and indexes.
- [Data dictionary](data-dictionary.md) lists PostgreSQL types, nullability, physical keys, and application defaults.
- [Integrity and constraint matrix](integrity-matrix.md) identifies which layer enforces each rule and documents deletion behavior.
- [Schema-only PostgreSQL export](schema.sql) is a snapshot of the inspected `public` schema.
- [Fictional seed procedure](sample-data.md) describes a compatible demonstration dataset.
- [Migration and recovery runbook](operations.md) covers deployment, backup, restore, key recovery, and private-file reconciliation.

The source README references a separate `02_Database/` package. Its ERD and SQL files were unavailable in the source checkout. This staging set was derived from the implemented schema. It includes no application rows, live identifiers, key material, credentials, grants, or role definitions. The test suite was not rerun for documentation generation.

Member 4’s outstanding migration, collation, account lifecycle, and key management coordination is recorded in the [runbook](operations.md#member-4-coordination).

## Consistency with the current implementation

Through `28eef1db1f1f933098c9344f9a18d84a4ad6a9c4`, the only change to migration source after the schema export is the Phase A composition of the existing PostgreSQL lock statement. Model declarations, migration operations, and the represented schema are unchanged. Phase B adds no database table or field. The protected demo credential bundle is filesystem-only and does not introduce an ERD entity. The schema-only export, ERD, and catalog provenance above remain the original artifacts. [Phase A evidence](../security-testing/evidence/phase-a-verification.txt) · [Phase B migration checks](../security-testing/evidence/phase-b-verification.txt)
