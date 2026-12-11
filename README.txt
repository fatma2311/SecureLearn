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
Password for every account:  SecureLearn#2026

  Username            Role           MFA (TOTP)   MFA setup key (type into an authenticator app)
  admin.demo          Administrator  required     BVV3UQHCAEQD6UFRGY5YMVDRN22W45O2
  dr.sara             Instructor     required     YUTEOSQHRMJYKRUD2WIF6GMOSQOS2LKE
  dr.omar             Instructor     required     YVXRLWKNLMXSHFNTKPK2WQG3G76W2I2Q
  student.mona        Student        off          -
  student.karim       Student        off          -
  student.layla       Student        off          -
  pending.instructor  Instructor     -            (inactive: waits for admin approval)

MFA codes: add the setup key to Google/Microsoft Authenticator ("enter a setup key", time based),
or on the demo machine run:   python manage.py demo_totp dr.sara
(demo_totp only works when DEMO_TOOLS_ENABLED=True in .env)

Demo data: CSS404 Secure Programming and CSS301 Database Systems (dr.sara), MTH201 Discrete
Mathematics (dr.omar, only 2 seats); 3 PDF materials; 4 assignments; student.mona has a graded
submission.

---------------------------------------------------------------------------
2. INSTALLATION (Ubuntu / WSL2)
---------------------------------------------------------------------------
Windows users: install WSL2 first (PowerShell as administrator:  wsl --install -d Ubuntu-24.04)
and run every command below inside Ubuntu. Linux is needed for the file-permission and
least-privilege features of Lecture 7.

2.1 System packages
    sudo apt update
    sudo apt install -y python3 python3-venv python3-pip postgresql clamav build-essential valgrind openssl
    sudo freshclam            # downloads the official ClamAV virus signatures (needs internet)

2.2 Dedicated service account (Lecture 7: least privilege - the app never runs as root)
    sudo adduser --system --group --home /home/securelearn securelearn
    sudo cp -r 01_Source_Code/SecureLearn /home/securelearn/
    sudo chown -R securelearn:securelearn /home/securelearn/SecureLearn
    sudo -u securelearn -s       # open a shell as that user; continue there
    cd /home/securelearn/SecureLearn

2.3 Python environment (dependencies are verified by SHA-256 hash - Lecture 9)
    python3 -m venv .venv
    source .venv/bin/activate
    pip install --require-hashes -r requirements.txt

2.4 PostgreSQL database with a least-privilege role (run as your normal sudo user)
    sudo -u postgres psql
      CREATE ROLE securelearn_app LOGIN PASSWORD 'choose-a-strong-password' NOSUPERUSER NOCREATEROLE CREATEDB;
      CREATE DATABASE securelearn OWNER securelearn_app;
      REVOKE ALL ON DATABASE securelearn FROM PUBLIC;
      \q
    (CREATEDB is only needed so `manage.py test` can create its temporary test database.
     Alternatively restore the schema and data from 02_Database/ - see section 5.)

2.5 Configuration (.env)
    cp .env.example .env
    chmod 600 .env
    Fill in .env. Generate the secret values with:
      python3 -c "import secrets; print(secrets.token_urlsafe(50))"                           # DJANGO_SECRET_KEY
      python3 -c "import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"  # FIELD_ENCRYPTION_KEYS=1:<key>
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
    python manage.py migrate
    python manage.py collectstatic --noinput
    python manage.py seed_demo

2.7 HTTPS certificate for localhost (self-signed; the browser warns once)
    mkdir -p certs
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -keyout certs/localhost.key -out certs/localhost.crt
    chmod 600 certs/localhost.key
    (Optional: `mkcert localhost 127.0.0.1` creates a certificate your browser trusts.)

---------------------------------------------------------------------------
3. RUNNING
---------------------------------------------------------------------------
    As the Django service account, run the required pre-start check and resolve any errors:
      python manage.py check

    gunicorn -c gunicorn.conf.py config.wsgi
    Open  https://localhost:8443/   (accept the self-signed certificate warning once)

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

    With production settings, limit violations return HTTP 413.
    Send a valid decimal Content-Length for requests with a body. The WSGI application
    returns HTTP 411 for unnormalized chunked requests and HTTP 400 for malformed or
    conflicting framing. Bodyless requests can omit Content-Length.

    In production, keep Gunicorn on a private listener behind a proxy or load balancer.
    Configure the proxy to enforce actual body size during intake, with an 11 MiB
    ceiling and a 1 MiB default outside the two coursework upload routes. Enable bounded
    request buffering and provision private proxy spool capacity. Forward a validated
    Content-Length with no Transfer-Encoding, or reject the request at the edge.
    Set finite client header and body read timeouts plus an overall upload deadline;
    an inactivity timeout alone does not bound a slow upload. Give the upstream response
    timeout enough time for the 30 s Gunicorn worker budget, including the 15 s ClamAV
    and up to 5 s PDF deadlines. Tune buffering, timeout and concurrency settings under
    realistic upload load and coordinate shared middleware and proxy settings with Member 1.

3.3 Concurrency and capacity

    The student and instructor course dashboards display 15 rows per page. The student
    assignment preview shows at most 10 rows and the grading queue at most 20.
    My grades shows 20 submissions per page, including historical download links.
    Page-number navigation still uses database counts and offsets. Monitor query latency
    as the catalog, enrollments, and grade history grow.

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
    default logs/). Export this variable in the service environment before Gunicorn
    starts. Install deploy/securelearn.logrotate with paths and ownership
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

---------------------------------------------------------------------------
4. TESTS AND SECURITY TOOLS
---------------------------------------------------------------------------
    python manage.py test tests -v 2          # 35 automated tests (TC-01 ... TC-36), ~30 s
    cd c_exercise && make && ./run_tests.sh   # Lecture 4 C exercise (see c_exercise/README.md)
    bandit -r accounts courses assignments security config -x "*/migrations/*"   # SAST
    semgrep scan --config security/semgrep_rules.yml --metrics off .            # SAST (project rules)
    semgrep scan --config p/django --config p/python .                          # SAST (public rules, needs internet)
    pip-audit -r requirements.txt --require-hashes                              # SCA
    OWASP ZAP 2.16 against https://127.0.0.1:8443/ (see 04_Security_Testing_Report.pdf)   # DAST
    python3 security/demos/tempfile_demo.py   # Lecture 7 temp-file / symlink demo
The same checks run automatically on every push in .github/workflows/security.yml.

Useful management commands:
    python manage.py generate_key        new AES-256 key
    python manage.py rotate_keys         re-encrypt all encrypted fields with the first key in .env
    python manage.py demo_totp <user>    current MFA code (demo machines only)
    python manage.py createsuperuser     create an extra administrator account

---------------------------------------------------------------------------
5. DATABASE FILES (02_Database)
---------------------------------------------------------------------------
    schema.sql       structure only (tables, keys, constraints, indexes)
    sample_data.sql  fictional demo data (passwords are PBKDF2 hashes, personal fields are AES-GCM
                     ciphertext - they can only be read with the encryption key used when the dump
                     was made, so prefer `python manage.py seed_demo` on a new installation)
    ERD.png          entity-relationship diagram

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
    Member 1 (Project leader) - [Name] - [Student ID]
    Member 2                  - [Name] - [Student ID]
    Member 3                  - [Name] - [Student ID]
    Member 4                  - [Name] - [Student ID]
