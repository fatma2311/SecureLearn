# SecureLearn database documentation

| Provenance | Verified value |
|---|---|
| Branch | `member-3-validation-files` |
| Source commit | `b247b5bbb16d267a817ca27918545c5a9626310c` |
| PostgreSQL and export client | PostgreSQL 16.16 and pg_dump 16.16 on Ubuntu |
| Inspected database | Isolated `securelearn_m3_browser` on a private PostgreSQL cluster, `public` schema |
| Database locale | `LC_COLLATE=C.UTF-8` and `LC_CTYPE=C.UTF-8` |
| Verification scope | Read-only system catalog and applied migration metadata, plus the Django models, migrations, and application rules at the source commit |
| Inventory | 7 domain tables, 1 application key-binding table, 8 Django infrastructure tables, 98 columns, 17 foreign keys, 63 indexes |

## Document map

- The logical ERD uses Chen notation for the seven domain entities and the key-binding singleton. The singleton has no foreign-key relationship to User. Primary keys are underlined, foreign keys are marked, and `(min,max)` labels show each entity’s participation. [Editable Draw.io](logical-erd.drawio) · [SVG](logical-erd.svg) · [High-resolution PNG](logical-erd.png).
- [Physical schema appendix](physical-schema.md) inventories all 16 tables, primary keys, foreign keys, and indexes.
- [Data dictionary](data-dictionary.md) lists PostgreSQL types, nullability, physical keys, and application defaults.
- [Integrity and constraint matrix](integrity-matrix.md) identifies which layer enforces each rule and documents deletion behavior.
- [Schema-only PostgreSQL export](schema.sql) is a snapshot of the inspected `public` schema.
- [Fictional seed procedure](sample-data.md) describes a compatible demonstration dataset.
- [Migration and recovery runbook](operations.md) covers deployment, backup, restore, key recovery, and private-file reconciliation.

The source README references a separate `02_Database/` package. Its ERD and SQL files were unavailable in the source checkout. This staging set was derived from the implemented schema. It includes no application rows, live identifiers, key material, credentials, grants, or role definitions. The test suite was not rerun for documentation generation.

Member 4’s outstanding migration, collation, account lifecycle, and key management coordination is recorded in the [runbook](operations.md#member-4-coordination).

## Consistency with the current implementation

The catalog and export were verified after 22 applied migrations, including `accounts.0003_national_id_uniqueness`. The diagram, data dictionary, integrity matrix and export reflect its nullable binary blind index, its unique and pairing constraints, and the key-binding singleton. Phase B creates a protected filesystem credential bundle. It has no database entity. The old database documents remain retrievable at `fe6ecba`, and the verified earlier submission ZIP is preserved. [M3-18 evidence](../security-testing/evidence/m3-18-verification.txt)
