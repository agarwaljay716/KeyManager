# Security Architecture & Policy — KeyManager v1.1.0

This document describes the security architecture, implemented controls, and
known limitations of KeyManager v1.1.0. For threats and trust boundaries see
[`THREAT_MODEL.md`](THREAT_MODEL.md); for review findings and audit results see
[`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md).

## 1. Cryptographic Design

### 1.1 Key Derivation (Argon2id)

- **Algorithm**: `argon2id`, version `0x13` (19)
- **Default parameters**: `memory_kib = 65536` (64 MiB), `iterations = 3`,
  `parallelism = 1`, output `32 bytes` (256-bit key)
- **Salt**: 32 random bytes from the OS CSPRNG (`rand::rngs::OsRng`) for each
  vault creation, password change, restored vault, and v2 backup export
- **Validation**: untrusted vault/backup KDF headers are rejected before
  derivation unless they satisfy:
  - algorithm exactly `argon2id`, version `19`
  - `memory_kib` in `19456..=1048576` (19 MiB floor / 1 GiB ceiling)
  - `iterations` in `2..=20`
  - `parallelism` in `1..=16`
  - salt length exactly `32` bytes
- `derive_key_bytes(secret, salt, kdf)` is shared by password derivation and
  v2 backup key wrapping. Silent KDF downgrade and resource-exhaustion headers
  are rejected.

### 1.2 Authenticated Encryption (AES-256-GCM)

- **Cipher**: AES-256-GCM (`aes-gcm` crate), 96-bit nonce, 128-bit tag
- **Nonce**: fresh random 12 bytes from `OsRng` for every encryption operation
  (vault verifier, credential add/update/favorite toggle, master-password
  rotation, restored entries, backup payload)
- **Ciphertext validation**: nonce length must be exactly 12 bytes and
  ciphertext at least 16 bytes (tag) before decryption is attempted
- **Associated Authenticated Data (AAD)**:
  - Vault verifier: `km:v1:verifier`
  - Credential rows: `km:v1:cred:<entry_uuid>` (moving a row to another ID
    fails authentication)
  - Backup format v2: `km:v2:backup:<vault_uuid>:<entry_count>:<exported_at>`
  - Legacy backup format v1 (verification/restore only): `km:v1:backup`
- Any modification to ciphertext, nonce, tag, or AAD fails authentication and
  returns no plaintext. Failed authentication maps to a generic error without
  oracle details.

### 1.3 Randomness and Password Generator

- All salts, nonces, UUIDs, and generated passwords use `OsRng`.
- Password generation length is restricted to `8..=128` characters. At least
  one character set must be enabled. Every enabled character set is guaranteed
  to appear at least once. Characters are selected with rejection sampling to
  avoid modulo bias and shuffled with an unbiased Fisher–Yates pass.
- Ambiguous characters (`0 O 1 l I |`) can be excluded on request.
- Strength/entropy output is a heuristic estimate, not a guarantee.

## 2. Key Lifecycle and Memory Hygiene

- `VaultKey` derives `Zeroize` + `ZeroizeOnDrop`; the key exists only in Rust
  memory, is never serialized to JSON, logged, returned to JavaScript, or
  persisted to disk.
- Locking drops the key immediately (`lock()`), and unlocking replaces it.
- `CredentialPayload` derives `Zeroize`/`ZeroizeOnDrop`; `CredentialView`,
  `CredentialInput`, and `GeneratedPasswordResult` implement best-effort `Drop`
  zeroization for plaintext string fields.
- Passwords received by Tauri commands (`initialize_vault`, `unlock_vault`,
  `change_master_password`, backup verify/restore, password strength, generated
  clipboard copy) are wrapped in `Zeroizing`.
- Decrypted credential plaintext buffers and serialized plaintext JSON buffers
  are wrapped in `Zeroizing` where practical.
- Credential clipboard copy decrypts only the requested field of a single row
  rather than decrypting the whole vault.

**Limits**: Rust allocator behavior, copies made inside libraries, panic
unwinding/abort, WebView2/JavaScript memory, and OS paging/hibernation mean
zeroization is best-effort, not a formal guarantee. While unlocked, decrypted
credential data is displayed in WebView2 and held in frontend state until lock.

## 3. Data at Rest (SQLite)

- Database path: `%APPDATA%\com.keymanager.desktop\keymanager_vault.db`.
- SQLite settings: WAL journal mode, `synchronous = FULL`, foreign keys on,
  `busy_timeout = 5000`.
- Multi-statement updates and restore operations run inside transactions.
- Schema stores:
  - `vault_meta`: format version, vault UUID, KDF algorithm/version/params,
    salt, encrypted verifier nonce/ciphertext, timestamps
  - `credentials`: entry UUID, nonce, ciphertext, created/updated timestamps
  - `app_preferences`: preferences JSON and updated timestamp
- Credential plaintext (site name, URL, username, email, password, category,
  notes, favorite flag) is encrypted in `credentials.ciphertext`; plaintext
  values are not stored in database columns.
- Corrupted database files and malformed SQLite pages map to a generic
  `STORAGE_ERROR` (e.g. “Vault database file is corrupted or is not a valid
  KeyManager vault.”) rather than panics or raw SQLite details.
- Corrupt preferences JSON falls back to safe defaults instead of blocking
  startup.

**Not protected at rest**: database metadata is not encrypted — vault UUID, KDF
parameters and salt, encrypted verifier size, entry count, credential UUIDs,
timestamps, ciphertext lengths, preferences (theme, lock timeouts, clipboard
timeout, lock toggles), and SQLite/WAL pages containing old ciphertext. SQLite
WAL/SHM sidecar files exist while open and may contain prior ciphertext pages.
An attacker who can write arbitrary `-wal` files alongside the database is
outside the threat model except that the bundled SQLite library is kept patched
(see dependency audit below).

## 4. Backup Format & Validation (`.kmbak`)

### 4.1 Format v2 (default export)

Each export:

1. Serializes a `BackupPayloadBundle` containing the vault UUID and all
   credential records.
2. Generates a fresh 32-byte random backup salt and fresh 12-byte payload
   nonce.
3. Derives a v2 backup key with Argon2id from the in-memory vault key bytes and
   the backup salt using default KDF parameters.
4. Encrypts the bundle with AES-256-GCM and AAD
   `km:v2:backup:<vault_id>:<entry_count>:<exported_at>`.
5. Records vault KDF parameters and vault salt (`vault_kdf`,
   `vault_salt_b64`) so verification/restore can re-derive the vault key from
   the master password and then the backup key.
6. Writes through a temporary file in the destination directory with
   `create_new`, `write_all`, `sync_all`, and atomic replacement
   (`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` on
   Windows; `fs::rename` elsewhere). Temporary files are removed on failure and
   existing destination files are left unchanged on failure.

Verification/restore:

- Rejects non-regular files and files larger than **64 MiB** using metadata
  before reading, plus a defensive `take(MAX + 1)` read cap.
- Parses JSON, requires `app == "KeyManager"`, validates backup format version,
  vault UUID, non-empty timestamp (`<= 64` chars), entry count `<= 100,000`,
  Base64 fields, salt length 32, nonce length 12, ciphertext `>= 16` bytes, and
  KDF parameter bounds for both backup and vault KDF metadata.
- Re-derives the vault key from the supplied master password, vault salt, and
  vault KDF parameters; re-derives the backup key from that key, backup salt,
  and backup KDF parameters; decrypts and authenticates with AAD. Wrong
  password, modified ciphertext/nonce/tag, modified salt/KDF, modified vault
  ID/count/export timestamp all fail authentication and return a generic
  `BACKUP_ERROR`.
- After decryption, validates bundle metadata against the outer header (vault
  UUID, entry count), unique valid UUID entry IDs, timestamp bounds, and all
  credential field constraints (site name required/length, URL length/scheme/
  control characters, username/email/password/category/notes length limits).
- Verification does not modify the vault. Restore authenticates and validates
  the complete backup **before** checking/writing the database; if an existing
  vault is present, explicit `overwrite_confirmed = true` is required. Restore
  replaces the vault in one SQLite transaction with a **fresh independent vault
  salt**, fresh verifier nonce, new verifier, and fresh per-record nonces, then
  updates in-memory key/state only after commit.

### 4.2 Legacy v1 Backups (verification/restore only)

v1 backups encrypt the payload with a key derived directly from the master
password and the stored backup salt using AES-256-GCM with static AAD
`km:v1:backup`. v1.1.0 still verifies/restores these using the same structural
and bundle validation checks. Restoring a v1 backup re-keys the local vault
with a fresh salt/verifier/nonces and writes current vault format metadata.
v1 backups do not carry v2's vault-metadata AAD binding or key layering.

**Not protected**: an attacker who knows the backup password (or can guess it
offline) can always create a valid backup; backups do not hide entry count,
vault UUID, KDF parameters, salt, nonce, ciphertext length, or export timestamp.
v2 binds vault ID, entry count, and export timestamp into AAD; `app` and format
version are checked before/at dispatch, and KDF/salt tampering causes key
mismatch.

## 5. Unlock, Auto-Lock, and Session Events

- **Unlock**: empty password rejected as validation (not counted as failed
  attempt). Correct password requires successful AES-GCM verifier decryption
  and exact verifier plaintext `KEYMANAGER_VAULT_V1_VERIFIED:<vault_id>`.
- **Progressive in-memory delay**: after 3 failed unlock attempts
  (`INVALID_MASTER_PASSWORD`), subsequent `unlock_vault` calls sleep before
  verification with steps `[250, 500, 1000, 2000]` ms (clamped at 2 s).
  Successful unlock resets the counter. The counter is held in memory and is
  reset by restarting the application or process. It is a UI/process-level
  speed bump on top of Argon2id, not a persistent lockout or offline defense.
- **Master password change**: requires unlocked state; verifies current
  password against verifier; rejects new password shorter than 8 chars,
  mismatched confirmation, or identical to current password; derives a new key
  with fresh salt and default KDF parameters; re-encrypts all records with
  fresh nonces; updates metadata and records in one transaction; replaces
  in-memory key only after commit. Failed attempts leave the vault unchanged.
- **Auto-lock**: background thread polls every 5 seconds; locks if unlocked
  and `last_activity.elapsed() >= auto_lock_minutes` (1/5/10/15/30; validated).
  User activity updates the timestamp via throttled frontend `touch_activity`
  calls; backend calls also touch activity. On lock, clipboard guard is cleared
  if it matches and `vault-locked` (`inactivity`) is emitted.
- **Windows session lock/suspend**: a background thread creates a hidden
  top-level window and handles `WM_WTSSESSION_CHANGE` with `WTS_SESSION_LOCK`
  and `WM_POWERBROADCAST` with `PBT_APMSUSPEND`. Depending on preferences
  (`lock_on_system_lock`, `lock_on_suspend`) and unlock state, it locks the
  vault and emits `vault-locked` with `system_lock`/`suspend`; it always runs
  guarded clipboard clearing. `WTSRegisterSessionNotification` is best-effort;
  power notifications can be delayed or omitted by Windows during sleep.
- **Exit**: `CloseRequested` locks if `lock_on_exit` is enabled and always runs
  guarded clipboard clearing.
- **Frontend session hygiene**: lock/boot events clear credential arrays,
  security report, selection, reveal state, modal/delete state, search,
  category, and clipboard countdown; a session epoch counter causes late async
  responses to be discarded; onboard/modal/settings/backup password fields are
  cleared after attempts and on close.

## 6. Clipboard Security

- Frontend clipboard plugin permissions were removed from
  `capabilities/default.json`; only Rust commands copy/clear.
- Copying a credential field (`password`, `username`, `email`) decrypts only
  that field from one row. Copying generated text is limited to 4096 bytes and
  rejects empty input.
- Each copy increments a generation counter and stores the SHA-256 of the
  copied value in `ClipboardGuard`.
- A timed background thread sleeps for the validated clipboard timeout
  (5–300 s, default 30 s) and calls `clear_clipboard_if_guarded` with its
  generation.
- Clearing:
  1. Peeks the active guard matching the requested generation (or any active
     guard for lock/timeout events); without a guard, does nothing.
  2. Reads the system clipboard. If the read fails, leaves the guard intact and
     never overwrites unknown content.
  3. If the clipboard text hash differs from the guard, drops only that
     generation's guard and does not touch the clipboard (user replaced it).
  4. If it matches, attempts to write `""`; on write failure keeps the guard for
     a later retry.
  5. On successful clear, consumes the guard only if generation still matches
     and emits `clipboard-cleared` so the UI countdown stops.
- Clear is attempted on manual lock, inactivity lock, Windows session lock,
  suspend, exit, timeout, and via `clear_clipboard_now`.
- **Best-effort only**: Windows Clipboard History (`Win+V`), cloud clipboard
  sync, clipboard managers, remote-desktop clipboard redirection, screen
  readers, and malicious same-user processes may capture secrets before
  clearing. KeyManager never overwrites unrelated clipboard content by design.

## 7. Frontend, Capabilities, and Network Hardening

- **CSP** (`tauri.conf.json`):
  `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'`
- **Capabilities** (`capabilities/default.json`): only `core:default`,
  `dialog:allow-open`, and `dialog:allow-save` for the `main` window. Direct
  clipboard, filesystem, shell, opener, and HTTP plugin permissions are not
  granted to the webview. (Rust commands use the clipboard/opener plugins
  internally.)
- **External URLs**: `normalize_external_url` rejects empty/overlong (>2048
  bytes) input, whitespace/control characters, explicit web schemes missing
  `://` (e.g. `http:example.com`), non-http/https schemes, missing hosts, and
  embedded credentials; then `open_external_url` opens the normalized URL via
  the OS default browser. Credential inputs and restored backups also reject
  `javascript:`, `data:`, `file:`, `vbscript:` URLs and control characters.
- **No network**: no runtime HTTP client crate; CSP `connect-src 'none'`; no
  remote assets in `index.html`; no telemetry/analytics.
- **UI data rendering**: React text escaping is used for credential values.
- **Security Center audit**: local heuristic only. It uses in-memory SHA-256
  digests to group reused passwords, does not log or display plaintext
  passwords in findings, performs no online/breach checks, cannot know if a
  password was compromised elsewhere, and never labels an entry “compromised”.
  Score is based on length/variety heuristics, reuse, and missing fields; it is
  not a guarantee of account security.

## 8. Dependency and Supply-Chain Security

Last local audit performed for v1.1.0 (Windows ARM64 host, 2026-12-31):

- `npm audit`: **0 vulnerabilities**.
- `cargo audit` (cargo-audit 0.23.0, RustSec advisory DB): **0 vulnerabilities**
  after upgrading `rusqlite` `0.32.1 → 0.44.0` and `libsqlite3-sys`
  `0.30.1 → 0.41.0`, which resolves medium-severity
  **RUSTSEC-2026-0459 / CVE-2026-119375** (SQLite < 3.54.0 uninitialized
  page-cache memory exposure when opening a crafted database + WAL pair).
- `cargo audit` reports **4 allowed warnings** (unmaintained, not
  vulnerabilities; no fixed upgrade available at audit time):
  - `chrono 0.4.46` (direct dependency, RUSTSEC-2026-0543)
  - `zbus_names 4.3.5` (transitive Linux Tauri dependency, RUSTSEC-2026-0371)
  - `zvariant 5.15.2` (transitive Linux Tauri dependency, RUSTSEC-2026-0370)
  - `zvariant_derive 5.15.1` (transitive Linux Tauri dependency,
    RUSTSEC-2026-0372)
- `cargo tree -e normal -i reqwest` and `-i hyper` return no matches.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, Rust tests,
  frontend typecheck/build, and frontend tests pass; see
  [`TEST_REPORT.md`](TEST_REPORT.md) and [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md).
- CI uses `npm ci`, committed lockfiles, pinned Node 24 and Rust stable, but
  GitHub Actions are referenced by tags (e.g. `@v4`) rather than commit SHAs;
  SHA pinning is recommended follow-up work.

## 9. Known Security Limitations and Residual Risks

1. **No independent audit or penetration test**: v1.1.0 has an internal
   engineering review and automated testing only.
2. **Unsigned installer**: no Authenticode code signing certificate; SmartScreen
   may warn. Verify `SHA256SUMS.txt` before running. No built-in auto-updater.
3. **Master password recovery impossible**: no backdoor/reset. A weak master
   password can be brute-forced offline from a stolen vault or backup; use a
   long, unique passphrase. KeyManager enforces only a minimum length of 8.
4. **In-memory throttling only**: unlock delay counter resets on restart; not a
   persistent/global rate limit. Change-password current-password verification
   and backup verification are not rate-limited beyond Argon2id.
5. **Clipboard limitations** as described in Section 6.
6. **Process memory / WebView2**: decrypted data exists in Rust and WebView2
   memory while unlocked; zeroization is best-effort and JS memory cannot be
   guaranteed cleared. Same-user malware, debuggers, keyloggers, screen
   capture, and OS-level attackers are out of scope.
7. **Metadata leakage**: SQLite metadata/preferences/timestamps/ciphertext
   lengths and v2 backup outer metadata are not confidential; WAL may retain
   old ciphertext pages. Database and backup files are not hidden from someone
   with filesystem access as the user.
8. **Legacy v1 backups**: accepted for recovery but lack v2 AAD binding and key
   layering; v1.0.0 cannot read v2 backups. Re-export important legacy backups
   in v2 after upgrading.
9. **Windows integration testing**: automated tests do not exercise a live
   Windows x64 GUI session, real `WM_WTSSESSION_CHANGE`/`PBT_APMSUSPEND`
   delivery, clipboard locking by other apps, or interactive NSIS
   install/uninstall. Smoke-test these on a physical Windows 10/11 x64 host.
10. **Unmaintained dependency warnings**: `chrono` and Linux-only Tauri
    transitive crates carry RustSec “unmaintained” warnings with no fixed
    upgrade at audit time; they are not known vulnerabilities but should be
    tracked/replaced.
11. **No hardware-backed secrets**: no TPM/DPAPI/Credential Manager key wrap,
    no MFA, no hardware key support.
12. **No secure erase**: deleting a credential deletes ciphertext rows in
    SQLite but does not guarantee physical media erasure; WAL pages and backups
    may retain prior ciphertext until overwritten/vacuumed.

## 10. Secure Usage Recommendations

- Use a long, unique master passphrase (not reused anywhere) and never share
  it.
- Export regular v2 `.kmbak` backups to separate offline media; test restore
  into a fresh environment before relying on a backup. Keep backups encrypted
  and physically protected.
- Verify the installer SHA-256 checksum before running; treat unsigned
  SmartScreen warnings accordingly.
- Keep Windows and WebView2 updated; use a trusted, non-compromised machine.
- Disable Windows Clipboard History / cloud clipboard sync if you do not want
  the OS retaining copied secrets.
- Lock the vault (`Ctrl+L` or manual lock) when leaving the device; rely on
  Windows session lock as an additional layer.
- Do not store your only copy of the master password inside the vault or in a
  plaintext file.

## 11. Reporting Security Issues

Please report suspected vulnerabilities privately to the project maintainer
through the repository's GitHub security advisory/issue channel. Do not include
real vault files, master passwords, or live credentials in reports. Include the
version, reproduction steps, and impact where possible.
