# Fictional sample data

Use a fresh disposable PostgreSQL database and an empty private storage root. Never promote a seeded database to production.

1. Verify the database target and role. Provision a service-owned, mode-`0700` private root outside the source checkout and its mode-`0700` `tmp` directory.
2. Supply a development-only encryption key. Set `MALWARE_SCAN_MODE=demo` and `DEMO_TOOLS_ENABLED=True`.
3. From that verified environment, run the following commands. The flag confirms that both resources are dedicated and disposable.

   ```bash
   python manage.py check
   python manage.py migrate
   python manage.py seed_demo --confirm-disposable-demo
   ```

4. As the service account, read `demo-credentials/credentials.json` under `PRIVATE_STORAGE_ROOT`. The directory is mode `0700` and the file is mode `0600`. Each account has a generated password and each MFA-enabled account has its own generated TOTP seed. The command prints only the relative handoff location on success. Keep the file and its contents out of shell transcripts, Git, logs, screenshots, submitted backups, and evidence. Remove it after the demonstration or transfer its contents to approved private storage first.
5. Verify access to the fictional catalog, an authorized material download, and the seeded submission. Use a local authenticator for MFA.

The seed command creates fictional accounts, courses, enrollments, PDF materials, assignments, and a graded submission. Password hashing, field encryption, and upload validation use the existing application controls. Ordinary downloads and file reconciliation exclude the credential directory. An existing demo administrator causes a no-op. An existing credential file prevents overwrite.

Known rollback removes the newly written credential file and promoted uploads. If the commit outcome is uncertain or the process is interrupted, inspect the database and protected storage before retrying. Use the [private-file reconciliation procedure](operations.md#private-file-reconciliation) for coursework files and review the credential file separately. Production enforcement requires a successful `python manage.py check --deploy` before startup.
