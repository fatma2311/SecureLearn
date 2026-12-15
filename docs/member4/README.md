# Member 4 — Authentication, MFA, Sessions, RBAC, Cryptography (Lecture 6)

Branch: `member-4-auth-crypto` (based on `930a6ec`). Every fix follows the same cycle:
failing test first (evidence `*_before.txt`), fix, same test passes (`*_after.txt`),
full suite green, then one commit. Final full suite: **93 tests, OK**.
Evidence folder (kept outside the repository): `~/SecureLearn-Member4-Evidence/`.

## 1. Findings fixed (code + tests)

| Finding | Problem | Fix | Tests |
|---|---|---|---|
| M4-RBAC-02/03, SESSION-06 | Role change, MFA reset or deactivation did not end existing sessions | `User.security_version` mixed into the session hash; bumped atomically in `user_action` (row lock); pending MFA login re-checked | `test_m4_session_revocation.py` |
| M4-MFA-01, TEST-01 | Same TOTP code accepted twice by concurrent requests | Compare-and-set `UPDATE` on `mfa_last_counter` | `test_m4_mfa_replay.py` (2 threads) |
| M4-MFA-02/07, TEST-02 | Setup secret could be reused by another account; MFA pages cacheable | Secret bound to user + expiry; `never_cache` | `test_m4_mfa_setup_state.py` |
| M4-MFA-06 | Disable-MFA page ignored the lockout (password guessing) | Lockout checked before the password; counter cleared; other sessions revoked | `test_m4_mfa_disable.py` |
| M4-LOCK-01 | 10 parallel guesses = 10 password checks (limit 5) | Atomic attempt reservation under a PostgreSQL advisory lock (per IP, released before PBKDF2) | `test_m4_lockout.py` (10 threads) |
| M4-LOCK-03 | Lockout window never really tested | Back-dated events: 4/5 failures, expiry, mixture, IP limit | `test_m4_lockout.py` |
| M4-LOCK-02 | Guessing spread over many IPs was unlimited | Account-wide limit, 30 failures / 15 min from all IPs (temporary, see §3) | `test_m4_distributed_lockout.py` |
| M4-LOCK-04/05 | Trusted IP / shared state | Tests: spoofed `X-Forwarded-For` ignored; lockout survives a per-worker cache reset | `test_m4_distributed_lockout.py` |
| M4-SESSION-01..05, TEST-03 | Only settings were tested; broken `login_time` gave HTTP 500, future value never expired; expired API call got an HTML redirect | Middleware: invalid/future `login_time` ends the session; API gets DRF JSON 403 | `test_m4_sessions.py` (11) |
| M4-RBAC-05/06 | Any role text and Django superuser flags on students were accepted by the DB | Two `CheckConstraint`s (migration `accounts.0003`); `create_superuser` refuses other roles; demotion clears flags | `test_m4_role_constraints.py` |
| M4-CRYPTO-04/05 | Duplicate/malformed/short keys silently accepted; old key could become "current" | Strict `load_keys()`; first key must be the highest version; system check `securelearn.E001`; no key material in errors | `test_m4_crypto_config.py` |
| M4-CRYPTO-06 | Damaged ciphertext crashed pages | `DecryptionError`; profile shows `[unavailable]`; damaged MFA secret blocks login without disabling MFA; value kept; `integrity_failed` event | `test_m4_crypto_config.py` |
| M4-KEY-01..04, TEST-04 | Rotation could overwrite concurrent edits, had no verification, only national ID tested | Per-account `select_for_update`, batches, idempotent re-runs, `--verify`, verification stage that refuses "remove old key" on any problem | `test_m4_key_rotation.py` (incl. concurrent writer) |
| M4-MFA-08/TEST-05, TEST-06 | TC-18 used `000000` (randomly valid); TC-21 left a file open | Code chosen outside all valid windows; `io.StringIO` | `test_l6_authentication.py` |

## 2. Verified (tests added, no bug found)

M4-AUTH-03 (same answer for unknown user / wrong password / inactive), M4-MFA-03 (pending login
expires), M4-MFA-04 (no access between password and code), M4-RBAC-07 (approval, deactivation,
no self-deactivation, reactivation needs a fresh login), M4-CRYPTO-01 (all 3 fields ciphertext in
PostgreSQL), M4-CRYPTO-02 (500 unique nonces) — `test_m4_verification.py`.
Already covered by original tests: M4-AUTH-04 (TC-16), M4-AUTH-05 (TC-15), M4-RBAC-01 (TC-20).
Manual checks (evidence `final/M4-KEY-05_TLS-01.txt`): M4-KEY-05 — `.env` is `600`, not tracked and
git-ignored, no key/`.env`/`.venv` files tracked; M4-TLS-01 — self-signed certificate
`CN=localhost`, SAN `DNS:localhost, IP:127.0.0.1`, valid to Dec 2027, private key `600`.

## 3. Decisions and trade-offs

- **M4-LOCK-02 policy.** 5 per username+IP, 20 per IP, and 30 per account from all IPs in 15
  minutes. The account limit is higher than the per-IP limit and is never permanent, so an
  attacker can delay a real user for at most 15 minutes but cannot keep guessing. All counters are
  in PostgreSQL, shared by every Gunicorn worker.
- **M4-CRYPTO-03 (AAD) — evaluated, not changed.** AES-GCM already detects tampering. Without
  AAD, someone with database write access could copy a valid ciphertext from one field/account to
  another. Binding a context (field name, format version; the user id does not exist before the
  first save) needs a new ciphertext format, a migration of existing values, changes to rotation
  and to Member 3's national-ID code. The guide advises against a rushed format change, so this is
  recorded as future hardening.
- **M4-LOG-01..04** are implemented on Member 3's branch (`security/events.py`,
  `config/secure_logging.py`, `tests/test_secure_logging.py`); not duplicated here.
- **API throttling cache (M4-LOCK-05, shared).** DRF throttles use `LocMemCache` (per worker) —
  Member 1/2 decision. Authentication limits do not depend on it (database-backed, tested).

## 4. Member 3 and Member 4 integration

- Both published accounts migration chains retain their original names. The empty
  `0004_merge_identity_and_security` migration depends on both leaves. Review legacy
  role and staff flag inconsistencies and identity conflicts before upgrading. Existing
  records require authorized resolution if a constraint rejects them.
- Account writes preserve both identity and role constraints. Password changes and resets
  update the password and session version conditionally. A stale write cannot restore fields
  changed by administrative actions.
- Login and MFA attempt reservations serialize by account and trusted server IP. The
  existing structured audit pipeline records reservation and completion without raw
  credential input in operational logs.
- AES rotation updates ciphertext while retaining the national ID blind index and its
  database key binding. A blind-index key change remains a separate maintenance operation.

## 5. Not done (open)

M4-RBAC-04 (step-up re-authentication for admin actions, P1 hardening) and the reviews
M4-AUTH-01/06, M4-MFA-05, M4-CRYPTO-07. M4-AUTH-02 (identity uniqueness) and M4-TLS-02 (demo
seeding isolation) are done on Member 3's branch.
