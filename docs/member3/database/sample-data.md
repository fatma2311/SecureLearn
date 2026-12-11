# Fictional sample data

Use the existing `seed_demo` management command on a fresh, disposable PostgreSQL database and an empty private-storage root. This procedure avoids packaging password hashes, encrypted values, reset links, TOTP seeds, audit data, or user records in this documentation.

1. Configure the application to use a disposable database and its dedicated role. Independently verify the target database name before running write commands. Provision its separate private root and `tmp` directory with service-account ownership and mode `0700`.
2. Supply a development-only encryption key through the local secret configuration. Explicitly select the documented demo scanning mode and verify the scanner and storage setup.
3. From that configured environment, run the following commands.

   ```bash
   python manage.py check
   python manage.py migrate
   python manage.py seed_demo
   ```

4. Verify through the application that the fictional accounts can see their expected course catalog. Check a material download and the seeded submission as an authorized account. Review private-file consistency with the dry-run reconciliation command.

The seed command creates fictional users, courses, enrollments, PDF materials, assignments, and a graded submission. It hashes the demonstration password and encrypts protected fields with the local key. Its console output includes demonstration login information. Keep that output out of shared logs and documentation evidence. An existing demo administrator causes the command to return early, so a fresh database and storage root are the reliable starting point.

If seeding fails after a file is published, the transaction can roll back while a file remains on disk. Follow the [private-file reconciliation procedure](operations.md#private-file-reconciliation) before a retry. The procedure above was checked against the command source. It was not executed while generating these documents.
