SecureLearn - A Secure Role-Based Learning Management System
CSS404 Secure Programming - Course Project - Group XX
===========================================================================

SecureLearn is a browser-based learning platform. Students enroll in courses, download learning
materials, submit assignments and see their grades. Instructors manage their own courses,
materials and assignments and grade submissions. Administrators manage accounts, courses and
enrollments and watch the security monitor. The project demonstrates the secure programming
techniques of Lectures 3-9. ALL DATA IN THIS PROJECT IS FICTIONAL.

Tested with: Ubuntu 24.04 (also inside WSL2 on Windows), Python 3.12/3.13, PostgreSQL 16,
Django 6.1.4, Google Chrome / Firefox.

---------------------------------------------------------------------------
1. DEMONSTRATION ACCOUNTS (fictional)

---------------------------------------------------------------------------
Generate the demo accounts only on a disposable installation as described in section 2.6.
The command generates a separate password for each account and a separate TOTP seed for
each MFA-enabled account. Read the private credential file locally as the service account.

  Username            Role                MFA
  admin.demo          Administrator       enabled
  dr.sara             Instructor          enabled
  dr.omar             Instructor          enabled
  student.mona        Student             off
  student.karim       Student             off
  student.layla       Student             off
  pending.instructor  Inactive instructor off

Use the generated TOTP seeds in a local authenticator. For a controlled demonstration,
the optional demo_totp command still requires DEMO_TOOLS_ENABLED=True. Keep its output
out of logs, screenshots, and evidence. Keep older seeded databases isolated or retire
them through the team's approved procedure.

Demo data includes CSS404 Secure Programming, CSS301 Database Systems, and MTH201
Discrete Mathematics. It provides PDF materials, assignments, and a graded submission.


---------------------------------------------------------------------------
2. INSTALLATION (Ubuntu / WSL2)
---------------------------------------------------------------------------
Windows users: install WSL2 first (PowerShell as administrator:  wsl --install -d Ubuntu-24.04)
and run every command below inside Ubuntu. Linux is needed for the file-permission and
least-privilege features of Lecture 7.

2.1 System packages
    sudo apt update
    sudo apt install -y python3 python3-venv python3-pip postgresql clamav build-essential valgrind openssl
    Have the scanner operator provision and maintain official signatures with FreshClam
    for production. The demo mode below uses the repository's benign test signature
    and does not require an official database download.

2.2 Dedicated service account (Lecture 7: least privilege - the app never runs as root)
    sudo adduser --system --group --home /home/securelearn securelearn
    For the packaged submission, copy a clean 01_Source_Code/SecureLearn tree. For a Git
    checkout, use a clean copy at the same destination. Exclude existing .env files,
    virtual environments, TLS keys, logs, and private storage from the source copy.
    sudo cp -r 01_Source_Code/SecureLearn /home/securelearn/  # adjust the source path for Git
    sudo chown -R securelearn:securelearn /home/securelearn/SecureLearn
    sudo -H -u securelearn -s    # open a shell as that user; continue there
    cd /home/securelearn/SecureLearn

2.3 Python environment (dependencies are verified by SHA-256 hash - Lecture 9)
    Use Python 3.12 for this setup and PostgreSQL 16 for the database. The retained
    application run used Python 3.12.3 and PostgreSQL 16.16. As the service account:
      python3.12 -m venv .venv
      source .venv/bin/activate
      python -m pip install --only-binary=:all: --require-hashes -r requirements.txt
      python -m pip check
    requirements.in lists direct dependencies. The committed requirements.txt locks
    the resolved dependencies with SHA-256 hashes. The command requires compatible
    wheels. Report an unavailable wheel before changing the lock or install policy.

2.4 PostgreSQL database with a least-privilege role
    Use a separate administrator shell for this section. Start PostgreSQL 16 and
    confirm it is accepting connections:
      sudo service postgresql start
      pg_isready -h localhost -p 5432
    For a new database, have the database administrator run:
      sudo -u postgres psql
      CREATE ROLE securelearn_app LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS;
      \password securelearn_app
      CREATE DATABASE securelearn OWNER securelearn_app;
      REVOKE ALL ON DATABASE securelearn FROM PUBLIC;
      \q
    Enter the password only at the interactive prompt and in the protected application
    configuration. For an existing database, confirm its role and ownership before
    making changes. The role above owns the application database so it can apply
    migrations. Tests use a separate, pre-created database and role (section 4).

2.5 Configuration (.env)
    Return to the service-account shell at the repository root. Set the absolute
    PRIVATE_STORAGE_ROOT in .env if using a location other than the example path.
    test -e .env || install -m 600 .env.example .env
    chmod 600 .env
    Set DB_NAME, DB_USER, DB_PASSWORD, DB_HOST and DB_PORT for the application database.
    Set DJANGO_ALLOWED_HOSTS for the intended hostnames. Keep DJANGO_DEBUG=False and
    USE_HTTPS_REDIRECT=True for the HTTPS startup described here. Keep .env out of Git,
    shell history, issue reports and screenshots. Generate the secret values in a
    private terminal and save them in the protected configuration:
      python3 -c "import secrets; print(secrets.token_urlsafe(50))"                           # DJANGO_SECRET_KEY
      python3 -c "import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"  # FIELD_ENCRYPTION_KEYS=1:<key>
    Use a numeric version prefix for FIELD_ENCRYPTION_KEYS. Preserve historical keys
    needed for existing ciphertext and backups. Provision NATIONAL_ID_BLIND_INDEX_KEY
    through the same protected configuration using a separate URL-safe base64
    encoding of 32 cryptographically random bytes. Keep the encoded value out of
    logs, shell history and screenshots. Leave DEMO_TOOLS_ENABLED=False unless
    an isolated demo requires it. The process environment takes precedence over .env
    for Django. Set SECURELEARN_LOG_DIR in the service environment (section 3.4).

    Production malware scanning (the default)
      MALWARE_SCAN_MODE=production
      CLAMSCAN_PATH=/usr/bin/clamscan
      CLAMSCAN_DATABASE=/var/lib/clamav
    Use a supported ClamAV release and a database directory with official main and daily
    CVD or CLD files. Keep FreshClam updates running under their own account and grant the
    Django account read access. The app requires daily archives to be at most seven days
    old, and ClamAV loads only official signatures. The pre-start Django check runs a benign
    health probe. Uploads fail closed if a scanner or its database becomes unavailable.

    Classroom and CI demonstrations only
      MALWARE_SCAN_MODE=demo
      CLAMSCAN_PATH=/usr/bin/clamscan
      CLAMSCAN_DATABASE=/home/securelearn/SecureLearn/security/clamav/eicar_test.ndb
    Alternatively, leave both ClamAV settings empty in demo mode to use the built-in
    EICAR signature check. These demonstrations detect only the benign test fixture.
    Update existing local demo environments explicitly when moving to this branch.

    Before starting Django, provision PRIVATE_STORAGE_ROOT and its tmp subdirectory as
    the account that runs Django (mode 0700). For the default path, from this repository:
      mkdir -m 700 private_storage
      mkdir -m 700 private_storage/tmp
    Run these only for missing directories. For an existing installation, inspect ownership
    and permissions while writers are stopped. Resolve any unsafe entries before resuming.
    The application does not change existing ownership or modes. Managed directories must
    be service-owned and mode 0700. Managed files must be service-owned regular files with
    mode 0600 and one link. Use an absolute path with trusted, non-symlinked parents, on one
    Linux filesystem supporting flock, hard links, directory descriptors and /proc/self/fd.
    On WSL2, use the Linux filesystem under /home and keep private storage outside all
    web-served directories. Stop any uncoordinated storage writers before reconciliation.
    GitHub Actions provisions its own root under RUNNER_TEMP and exports PRIVATE_STORAGE_ROOT
    before Django checks and tests. Coordinate changes to this workflow with Member 1.

2.6 Database tables, static files, demo data
    As the service account, verify the target name and role before applying migrations.
    For the example database configuration:
      psql -h localhost -p 5432 -U securelearn_app -d securelearn -c 'SELECT current_database(), current_user;'
      python manage.py check
      python manage.py migrate --plan
    Use Django migrations to build tables and record migration history. For an upgrade,
    take a recoverable backup first. accounts.0002_identity_uniqueness takes an
    account-write lock while checking and indexing UPPER(username) and UPPER(email)
    for nonempty emails. Confirm PostgreSQL collation and migration order with Member 4.
    Plan a write window for the scan and index creation, allowing for the five-second
    statement timeout. Resolve case-insensitive duplicates through approved account
    remediation before retrying. The migration reports aggregate counts rather than
    identity values, flags padded or whitespace-only identities for review, and aborts
    on duplicates. Exactly empty emails remain outside the unique email index.
    accounts.0003_national_id_uniqueness takes an account-table lock and backfills
    blind indexes without changing stored ciphertext. Stop and drain old application
    writers before the migration and keep them stopped until the new code is running.
    Verify that every instance has the same dedicated key for this database.
    The migration aborts atomically with aggregate counts if it finds duplicates,
    unreadable ciphertext or invalid IDs. Resolve legacy conflicts only through
    authorized account review. Trusted CLI administrators and service accounts can
    remain ID-less. Public registration requires a valid national ID.
      python manage.py migrate
      python manage.py collectstatic --noinput

    Keep the blind-index key in protected recovery storage alongside the key
    inventory for each database backup. Restore the matching blind-index key and
    required AES keys before enabling account writes. The database stores a key
    verifier so registration fails closed if a writer has the wrong blind-index key.
    AES key rotation leaves the blind index and its key unchanged. To rotate a
    blind-index key, use a reviewed offline maintenance procedure. Stop and drain
    all writers, verify the existing data and take a recoverable backup, rebuild
    all digests from the authenticated ciphertext under the new key, and switch
    the database verifier and uniqueness enforcement in the same transaction.
    Verify coverage and uniqueness before restarting writers with the new key.
    No online or automatic blind-index rekey command is provided. A rollback
    must restore the old indexes and verifier with their matching key before
    reopening registration. Coordinate key retention and recovery with Member 4.
    Keep Django debug output and SQL parameter logging off for live traffic.
    Verify that database and telemetry error logging omit statement parameters
    and duplicate-key details that could contain protected field values.
    For classroom demonstrations, use a fresh, separate disposable database and a
    service-owned private storage root outside the source checkout. Set
    MALWARE_SCAN_MODE=demo and DEMO_TOOLS_ENABLED=True. After verifying both targets:
      python manage.py seed_demo --confirm-disposable-demo
    The command publishes only the protected credential-file location to the console.
    Read demo-credentials/credentials.json under PRIVATE_STORAGE_ROOT as the service
    account. The directory is mode 0700 and the file is mode 0600. Keep the file out
    of backups for submission, logs, Git, screenshots, and evidence. Remove it after
    the local demonstration or after transferring credentials to approved private storage.
    An existing demo administrator causes a no-op. After an interrupted seed, verify
    the database and private storage before retrying. See docs/member3/database/sample-data.md.

2.7 HTTPS certificate for localhost (self-signed; local development only)
    mkdir -p certs
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -keyout certs/localhost.key -out certs/localhost.crt
    chmod 600 certs/localhost.key
    Optional: use mkcert with a locally trusted development CA. Set its output paths to
    certs/localhost.key and certs/localhost.crt for the bundled Gunicorn configuration.
    Protect the key, keep it out of Git, and use a trusted deployment certificate outside
    localhost.

---------------------------------------------------------------------------
3. RUNNING
---------------------------------------------------------------------------
    As the Django service account, run the pre-start checks:
      python manage.py check
      python manage.py check --deploy   # for production
    Use the bundled Gunicorn configuration for deployment. Gunicorn checks the
    configuration and migration state before opening listeners, and verifies that
    the configured blind-index key matches this database. Production mode is the
    default and requires TLS enforcement, secure cookies, DEBUG disabled, a
    production scanner, and valid production keys and database configuration.

    To run a disposable local demo explicitly:
      SECURELEARN_DEPLOYMENT_MODE=demo gunicorn -c gunicorn.conf.py config.wsgi
    Open https://localhost:8443/ after verifying the local certificate. Gunicorn
    binds to 127.0.0.1:8443 by default. Run from the repository root with .venv
    active for the configured relative certificate and key paths.

gunicorn.conf.py sets HTTPS, 3 workers, a 30 s worker timeout, header limits and umask 077.
ClamAV has a 15 s subprocess deadline, including database loading. PDF validation may
take up to 5 s, leaving the nominal remainder for request and database work. Measure
cold scans on the deployment host and coordinate changes to worker budgets, scanner
settings, and the CI demo mode with Member 1.
Django's development server (`python manage.py runserver`) does NOT support HTTPS; with it you
must set USE_HTTPS_REDIRECT=False and log in will not work because cookies are Secure-only.
Use Gunicorn.

3.1 Private file downloads

    Active account         Course materials                       Assignment submissions
    Student                Published course with current          Own submissions, including after
                           enrollment                             unenrollment or unpublishing
    Instructor             Courses they manage                     Courses they manage
    Administrator          All courses                             All courses

    Downloads require authentication. Missing file records and records outside the
    account's access both return HTTP 404. Denials are recorded internally. A student
    can find links to their retained submissions on My grades.

3.2 Request body limits

    Multipart material uploads and assignment submissions have an 11 MiB request limit
    and a 10 MiB decoded file limit. Other routes and media types, including the bulk CSV
    request, have a 1 MiB body limit. The CSV parser still limits the file to 100 KiB and
    500 records. Django allows one multipart file and 200 fields and keeps non-file
    form data within its 1 MiB budget. Large uploads use the verified private spool.

    Django generates HTTP 413 for a size-limit violation. With direct synchronous
    Gunicorn (M3-19), a request above 11 MiB can still be streaming when Gunicorn
    closes the connection after an early rejection. Chrome then reports
    ERR_CONNECTION_ABORTED, including in a plaintext WSGI control. The application
    still rejects the request before reading the body, and no upload is retained.
    Keep the application limits in place. The Phase 2D loopback Nginx deployment
    returned a readable HTTPS 413 to Chrome for a streaming multipart upload.
    A separate Expect: 100-continue request received the final 413 before sending
    its body. Repeat these checks on the intended production ingress. The earlier
    direct-Gunicorn diagnosis is preserved in
    docs/member3/security-testing/evidence/m3-19-diagnostic.txt.
    Send a valid decimal Content-Length for requests with a body. The WSGI application
    returns HTTP 411 for unnormalized chunked requests and HTTP 400 for malformed or
    conflicting framing. Bodyless requests can omit Content-Length.

3.3 Reverse proxy and resource budgets

    Keep Gunicorn on a private listener behind the TLS proxy. The loopback reference
    in deploy/securelearn-nginx.conf.example is an unprivileged example. Provision a
    service-owned 0700 directory, plus 0700 body and proxy subdirectories. Place
    localhost.crt and localhost.key in that directory and set the key mode to 0600.
    Substitute the directory for @RUN_DIR@ in the example and validate it with
    nginx -t. Launch Gunicorn with SECURELEARN_PROXY_SOCKET set in the service
    process environment to the absolute gunicorn.sock path in that directory.
    In this mode the protected Unix socket is the only Gunicorn listener and
    Nginx terminates TLS on 127.0.0.1:8446. Run both as the dedicated service account
    for this example. A production service with separate OS identities needs its
    own reviewed private socket access policy.

    Nginx replaces forwarding information with its own TLS scheme and validated
    connection address. It drops inbound generic forwarding headers. The app
    accepts the dedicated client-IP header only on the configured Unix transport.
    Keep the proxy listener and trusted host setup aligned with Django's allowed hosts.

    The edge uses an 11 MiB cap for the coursework upload routes and 1 MiB
    elsewhere. Django also enforces the 1 MiB limit for non-coursework request types
    on those routes, and the 10 MiB per-file limit. The reference buffers requests
    before forwarding, with a 64 KiB in-memory threshold and at most four concurrent
    admitted requests. Provision private spool disk for up to 44 MiB of request
    bodies plus overhead. Configure separate end-to-end deadlines and admission
    controls at production ingress. The reference's header and body timers bound
    inactivity, and its 35 s upstream read timeout accommodates the 30 s Gunicorn
    worker budget. Verify HTTPS, CSRF, client-IP handling, and browser-visible
    rejection on the actual deployment proxy.

    The default three synchronous Gunicorn workers can process at most three requests
    at once per instance. Size admission and queues across all instances, including
    during rolling deployments. Reserve memory and CPU for Django, the database,
    and the largest measured mix of concurrent uploads and downloads.

    An upload has a 10 MiB file limit. A request spool and a validation-stage copy
    can coexist, so reserve space for both and for proxy buffers. Image decoding
    permits a 32 MiB raster plus decoder overhead. Each PDF subprocess has a 256 MiB
    address-space cap, not a measured resident memory footprint. Validation completes
    before ClamAV starts for the same upload. ClamAV loads the official signature
    database for each scan and can dominate peak memory across concurrent workers.
    Keep these subprocesses within the application's deployment resource budgets.

    Downloads verify up to 10 MiB in memory before serving the same bytes. Three
    simultaneous downloads therefore allow roughly 30 MiB of payload buffers per
    instance, plus application and proxy overhead. Measure peak memory, CPU,
    spool usage, and latency with the official database before increasing concurrency.
    Coordinate worker counts and proxy admission limits with Member 1.

3.4 Logging and retention

    Application and Gunicorn logs are newline-delimited JSON. They contain event
    metadata, operational source, status, or timing, and exclude raw request and
    exception text, access-log URLs, headers, credentials, and reset links.
    The database remains the restricted audit record, including the verified actor,
    client IP, sanitized route, and vetted details. Unknown submitted login names
    are keyed identifiers so lockout can count them without storing the input.

    Store logs in a service-owned directory with mode 0700 (SECURELEARN_LOG_DIR,
    default logs/). Create the directory as the service account. Set SECURELEARN_LOG_DIR
    in the service environment before Gunicorn starts so Django and Gunicorn use the
    same directory. Log files must be service-owned, single-link regular files with
    mode 0600. Install deploy/securelearn.logrotate with paths and ownership
    adjusted to the deployment. Run logrotate on a schedule that meets the disk
    budget. The example checks daily and at 10 MiB when invoked and retains seven
    rotations. Rename and create new mode-0600 files; the handlers reopen on the
    next record. Restrict access to active and rotated logs. Set a separate retention
    policy for database audit rows and preserve at least the configured login-lockout
    window. Monitor storage and log_sink_failed or persisted=false records.

    Each worker logs the first 20 oversized-request and first 20 rate-limit event
    rows per minute, with a suppression count when the next window receives an event.
    Gunicorn access records for 413 and 429 have a separate equivalent budget.
    Login and MFA failures are unsampled because lockout depends on those records.
    Enforce additional request budgets at the proxy across workers and instances.

    Local password-reset messages go to PRIVATE_STORAGE_ROOT/mail-outbox as private
    .eml files. Read them as the service account and clear expired messages separately.
    Keep that outbox outside log collection. Coordinate CI, proxy and logrotate with
    Member 1, and authentication auditing, retention and production mail delivery
    with Member 4. Production mail delivery must use an approved non-console backend.

3.5 Private-file reconciliation

    Run the default read-only reconciliation after an interrupted upload or restore:
      python manage.py reconcile_private_files
    Review missing references, old staged files, unreferenced files, and unsafe entries.
    Recover missing files from a matching backup when possible. Before using --apply,
    confirm the database and storage target, stop uncoordinated writers, take a recoverable
    backup, review candidates, and choose a minimum age in seconds. The command takes
    an exclusive storage lock and reference-table locks for --apply. Re-run the dry run
    afterward. See docs/member3/database/operations.md.

---------------------------------------------------------------------------
4. TESTS AND SECURITY TOOLS
---------------------------------------------------------------------------
4.1 Isolated Member 3 Django application tests

    Have the database administrator apply the procedure in section 2.4 to a dedicated
    test role and a separate database named test_securelearn_member3. Grant test database
    ownership to that role, revoke PUBLIC access, and keep NOCREATEDB and NOCREATEROLE.
    If the target already exists, verify its owner and confirm its data is disposable.
    The suite can change the schema and clear data in this database.

    Create a mode-0600 test configuration file with DB_NAME=test_securelearn_member3,
    DB_USER, DB_PASSWORD, DB_HOST, DB_PORT, and a test-only NATIONAL_ID_BLIND_INDEX_KEY
    for the isolated database. Keep the test-only key stable when using --keepdb. Set
    SECURELEARN_TEST_ENV to its absolute path. The launcher creates private temporary
    directories and generates a signing key and encryption key in memory for the run.
    Run in Bash from the repository root with .venv active and ClamAV installed:

      export SECURELEARN_TEST_ENV="$HOME/.securelearn-test.env"
      (
        set -e
        work=$(mktemp -d /tmp/securelearn-tests.XXXXXXXX)
        mkdir -m 700 "$work/storage" "$work/storage/tmp" "$work/logs" "$work/tmp"
        export PRIVATE_STORAGE_ROOT="$work/storage" SECURELEARN_LOG_DIR="$work/logs"
        export TMPDIR="$work/tmp" MALWARE_SCAN_MODE=demo CLAMSCAN_PATH=/usr/bin/clamscan
        export CLAMSCAN_DATABASE="$PWD/security/clamav/eicar_test.ndb"
        printf 'Disposable test directory: %s\n' "$work"
        python -B - <<'PY'
import base64
import os
from pathlib import Path
import secrets

from dotenv import dotenv_values

name = "test_securelearn_member3"
keys = ("DB_NAME", "DB_USER", "DB_PASSWORD", "DB_HOST", "DB_PORT")
config = dotenv_values(os.environ["SECURELEARN_TEST_ENV"], interpolate=False)
if config.get("DB_NAME") != name or any(not config.get(key) for key in (*keys, "NATIONAL_ID_BLIND_INDEX_KEY")):
    raise SystemExit("Supply the isolated database settings and its dedicated blind-index key.")
os.environ.update({key: config[key] for key in keys})
os.environ.update(
    DJANGO_SETTINGS_MODULE="config.settings", DJANGO_DEBUG="False",
    DJANGO_ALLOWED_HOSTS="localhost,127.0.0.1,testserver", DEMO_TOOLS_ENABLED="False",
    DJANGO_SECRET_KEY=secrets.token_urlsafe(64),
    FIELD_ENCRYPTION_KEYS="1:" + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
    NATIONAL_ID_BLIND_INDEX_KEY=config["NATIONAL_ID_BLIND_INDEX_KEY"],
)
# Phase A sets the intended fixture mode explicitly and preserves the restrictive umask.
os.umask(0o077)
import django
from django.conf import settings

settings.DATABASES["default"]["TEST"] = {"NAME": name}
django.setup()
from django.db import connection
from django.test.runner import DiscoverRunner

with connection.cursor() as cursor:
    cursor.execute("""SELECT current_database(), current_user = %s,
                      pg_get_userbyid(datdba) = current_user,
                      NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
                      AND NOT rolreplication AND NOT rolbypassrls
                      FROM pg_database, pg_roles
                      WHERE datname = current_database() AND rolname = current_user""",
                   [config["DB_USER"]])
    if cursor.fetchone() != (name, True, True, True):
        raise SystemExit("The verified restricted role must own the isolated test database.")
connection.close()

labels = [f"tests.{path.stem}" for path in sorted(Path("tests").glob("test_*.py"))
          if path.stem != "test_l4_memory_safety"]
labels.append("tests.test_l4_memory_safety.AppMemorySafetyTests")
runner = DiscoverRunner(verbosity=2, interactive=False, keepdb=True, parallel=0)
raise SystemExit(bool(runner.run_tests(labels)))
PY
      )

    The explicit TEST.NAME and keepdb reuse the pre-created test target. Django may use
    its normal maintenance connection to check that the database exists. The explicit
    class label includes the Lecture 4 application tests and excludes the three
    standalone C tests. The latest retained run recorded 202 application passes
    (32 baseline and 170 added regressions) on an existing isolated setup.
    See docs/member3/security-testing/methodology.md and
    docs/member3/security-testing/evidence/m3-18-verification.txt. Keep new output
    separate from that evidence. Review and remove disposable files when no longer needed.

4.2 Standalone C exercise and security tools
    cd c_exercise && make && ./run_tests.sh   # Lecture 4 C exercise (see c_exercise/README.md)
    bandit -r accounts courses assignments security config -x "*/migrations/*"   # SAST
    semgrep scan --config security/semgrep_rules.yml --metrics off .            # SAST (project rules)
    semgrep scan --config p/django --config p/python .                          # SAST (public rules, needs internet)
    pip-audit -r requirements.txt --require-hashes                              # SCA
    OWASP ZAP 2.16 against https://127.0.0.1:8443/ (see 04_Security_Testing_Report.pdf)   # DAST
    python3 security/demos/tempfile_demo.py   # Lecture 7 temp-file / symlink demo
.github/workflows/security.yml defines the hosted checks for pushes and pull requests.
It provisions isolated PostgreSQL databases, runner-only test keys and private storage,
then checks migrations and collects assets. The two Django invocations together run all
methods, with the standalone C harness wrapper selected in its own step. CI uses the
versions in requirements-security.txt, in a separate environment from application
dependencies. The local Phase 2D suite passed 325 methods (312 application, 13 C tests
and tool checks) and a separate run of the standalone C harness. The CI-equivalent local
rehearsal verified PostgreSQL provisioning, migrations, static files and disjoint test
selection. Record hosted outcomes after an integrated run.

Useful management commands:
    python manage.py generate_key        new AES-256 key
    python manage.py rotate_keys         re-encrypt all encrypted fields with the first key in .env
    python manage.py demo_totp <user>    current MFA code (demo machines only)
    python manage.py createsuperuser     create an extra administrator account

---------------------------------------------------------------------------
5. MEMBER 3 DATABASE AND SECURITY DOCUMENTATION
---------------------------------------------------------------------------
    docs/member3/database/README.md           Schema, constraints, Chen ERD and runbook
    docs/member3/technical-report/README.md   Implementation and design
    docs/member3/security-testing/README.md   Test methods and sanitized evidence
    docs/member3/contributions/README.md      Attribution and integration handoff

    The schema-only reference export is docs/member3/database/schema.sql. It contains
    no application data and does not supply Django migration history. Use migrations
    for installation. Section 2.6 covers optional fictional demo data. The database
    directory includes editable Draw.io source and SVG and PNG exports of the Chen ERD.

5.1 Integration handoff for Member 1

    This README was checked against repository configuration and retained local evidence.
    Fresh installation, hosted CI, and production verification remain pending. Reconcile
    the final source packaging path, Python version, and compatible wheel availability.
    In hosted CI, preserve the private storage provisioning step before Django checks and
    verify the configured Semgrep and hosted workflow results. Phase A corrected the
    private-permissions fixture under umask 077. The local 202-method run excluded
    the C exercise. M3-17 awaits Member 2 verification.

    Verify route-specific proxy limits, framing, TLS, bounded spooling and deadlines,
    then reproduce M3-19 with a streaming Chrome upload and an Expect: 100-continue
    client. Require a final 413 at the edge and no upstream write or retained spool.
    Coordinate official signatures, worker budgets, and logrotate scheduling.
    With Member 4, verify the identity migration window, collation, historical AES
    key retention, blind-index key recovery, and production mail settings. New
    database writers must follow the application's concurrency protocol. Review filesystem behavior and rehearse
    restoration on the intended host. Production capacity and integrated behavior require
    verification on that deployment.

    Pending team approval: permit documented synthetic credentials only in isolated,
    disposable tests and CI. Prohibit their reuse in seeded demos or production. Existing
    history retains older fixtures. A tip change does not remove those copies.

---------------------------------------------------------------------------
6. PROJECT STRUCTURE
---------------------------------------------------------------------------
    config/         settings (all security settings are commented), URLs, WSGI, API URL list
    accounts/       user model, registration, login + MFA, lockout, roles, profile, profile API
    courses/        courses, enrollments, materials (upload/download), course API
    assignments/    assignments, submissions, grading
    security/       event log, encryption, secure file handling, validators, middleware,
                    admin pages, CSV import, Semgrep rules, ClamAV test signature, demos
    templates/      HTML templates (auto-escaped)       static/  CSS + one JS file (no inline JS)
    tests/          security test suite, one file per lecture
    c_exercise/     Lecture 4 C/C++ memory-safety exercise
    .github/        CI pipeline (Lecture 5 DevSecOps)

---------------------------------------------------------------------------
7. GROUP MEMBERS (fill in before submission)
---------------------------------------------------------------------------
    Member 1 (Project leader) - [ Fatma Mohamed Soliman] - [2301166]
    Member 2                  - [Noor Mohamed Elmansy] -   [2301271]
    Member 3                  - [Nada Wesam Alhalwany] -   [2301270]     
    Member 4                  - [Ola Zaher Mohamed]    -   [2301153]
    Member 5                  - [Ahmed Mohamed ElSayd] -   [2301035] 
    Member 6                  - [Abdelrahman Adel Abdrabo] - [2301139] 
