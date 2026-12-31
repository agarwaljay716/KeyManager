# Threat Model — KeyManager v1.1.0

This document describes the assets KeyManager protects, the trust boundaries it
assumes, the threats considered in the v1.1.0 hardening work, and the residual
risks that remain. It is an engineering threat model, not a third-party
security certification.

## 1. System Overview and Assets

KeyManager is a local-only Windows desktop password manager:

- **Frontend**: React + TypeScript rendered in a Tauri 2 WebView2 window.
- **Backend**: Rust process (`keymanager_lib`) exposing explicitly registered
  Tauri commands. SQLite and all cryptography run in Rust.
- **Storage**: a local SQLite database at
  `%APPDATA%\com.keymanager.desktop\keymanager_vault.db` (plus SQLite WAL/SHM
  sidecar files while open) and user-chosen exported `.kmbak` backup files.
- **Trusted external interfaces**: the Windows clipboard (write/read for
  guarded clearing), the default web browser (launched only for validated
  `http://`/`https://` URLs), Windows session/power notifications, and the
  native file open/save dialogs.

### Protected assets

1. **Credential plaintext** — passwords, usernames, email addresses, URLs,
   notes, site names, and categories.
2. **Master password** — the user secret used to derive the vault encryption
   key. It is never stored, hashed on disk, or logged.
3. **Derived encryption keys** — the 256-bit vault key and per-export backup
   keys.
4. **Vault/backup availability and integrity** — the user must not be locked out
   or silently given corrupted or tampered data.
5. **Clipboard contents** — copied secrets remain exposed until cleared or
   overwritten.

## 2. Trust Boundaries and Data Flows

```
User input / OS dialogs
        │
        ▼
┌───────────────────────────┐       Tauri IPC (registered commands only)
│ WebView2 (React frontend) │ ◄──────────────────────────────────────────┐
└───────────────────────────┘                                          │
        │ styles/scripts bundled locally; CSP blocks external connects    │
        ▼                                                                │
┌───────────────────────────────────────────────────────────────────────┴─┐
│ Rust backend (AppState, Mutex<VaultManager>)                            │
│  • Argon2id key derivation          • AES-256-GCM encryption/decryption │
│  • SQLite (WAL, FULL sync, tx)      • Backup validation/atomic restore  │
│  • Clipboard guard + timers         • Session/power listener (Windows)  │
└───────────────┬───────────────────────────────┬─────────────────────────┘
                │                               │
                ▼                               ▼
     %APPDATA%\...\keymanager_vault.db    User-selected .kmbak file
                │                               │
                └────────── OS clipboard / default browser (http/https)
```

Trust boundaries:

- **WebView ↔ Rust IPC**: The frontend is treated as potentially compromised by
  a rendering/XSS bug or malicious pasted content. The backend re-validates all
  inputs, checks unlock state for vault operations, and never relies on the UI
  to enforce lock state. Tauri capabilities limit the frontend to app commands,
  core events/window operations, and native open/save dialogs (no direct
  clipboard, filesystem, shell, or HTTP plugin access).
- **Rust ↔ disk**: The vault file and any `.kmbak` file are treated as
  untrusted input. KDF parameters, sizes, identifiers, counts, fields, and
  ciphertext tags are validated before use.
- **Process ↔ OS**: Windows, WebView2, the logged-in user session, and the
  user's OS account are trusted. A process running as the same user (including
  malware or a debugger) can read that user's memory and files; KeyManager does
  not defend against a compromised OS or administrator-level attacker.

## 3. Threats and Mitigations

| Threat | Examples | v1.1.0 mitigations | Residual risk |
| --- | --- | --- | --- |
| Offline vault theft | Stolen laptop, copied `keymanager_vault.db` | Argon2id (64 MiB, 3 iterations, 1 lane, 32-byte random salt) derives a 256-bit key; AES-256-GCM with fresh 96-bit nonce per write; unique AAD per row (`km:v1:cred:<uuid>`); verifier authenticated with separate AAD; no plaintext credential columns. | Weak/reused master passwords remain guessable offline. SQLite metadata, ciphertext lengths, row count, timestamps, and preferences are not encrypted. WAL files can retain old ciphertext pages. |
| Backup theft or tampering | Modified `.kmbak`, wrong password, oversized/malformed JSON, swapped metadata | Backup v2 uses a fresh random backup salt and nonce per export, derives `backup_key` from the in-memory vault key with Argon2id, and binds vault UUID, entry count, and export timestamp into AES-GCM AAD (`km:v2:backup:<vault_id>:<entry_count>:<exported_at>`). Vault KDF salt/parameters are stored for password-based verification. Structural limits (64 MiB file, 100,000 entries), strict UUID/timestamp/Base64/tag checks, field validation, and authenticated metadata checks run before restore. Restore is transactional and only after full authentication; failed restores leave the existing vault intact. Legacy v1 backups are verified with their original format/AAD. | Legacy v1 backups do not have the v2 AAD binding and key layering; a malicious writer who knows the backup password can always create a valid backup. Backup passwords are not separately rate-limited beyond Argon2id and in-memory app delays. |
| Backup overwrite / destructive restore | Restoring over a live vault by mistake or via a crafted file | Existing vault requires explicit `overwriteConfirmed=true`; backend re-checks; restore writes through a single SQLite transaction after authentication; backup export writes temp file + `sync_all` + atomic replace (`MoveFileExW` with replace/write-through on Windows) and cleans up temp files on failure. | OS/disk failure or power loss during SQLite commit relies on SQLite WAL/durability guarantees. |
| Malicious URL launch | `javascript:`, `data:`, `file:`, `ftp:`, embedded credentials, control characters, malformed `http:example.com` | Frontend only calls a dedicated command; backend validates with the `url` crate, requires `http://` or `https://`, a host, rejects whitespace/control characters, embedded credentials, malformed scheme forms, and overlong URLs (2048 bytes). | The browser itself handles the visited site; KeyManager cannot protect against a malicious website. |
| Credential data injection into UI | Script in site name/URL/notes, `javascript:` stored URLs | React escapes rendered text; CSP blocks remote/inline scripts (`script-src 'self'`, `connect-src 'none'`, `object-src 'none'`, etc.); backend rejects unsafe URL schemes and control characters on write and backup restore; external launch is separately validated. | A future frontend bug introducing `dangerouslySetInnerHTML` or a new capability would weaken this boundary. |
| Clipboard snooping / stale secrets | Other apps reading clipboard, clipboard managers, Windows Clipboard History, stale clear timer clearing new content | Clipboard commands are Rust-only (no webview clipboard permission). Each copy stores generation + SHA-256 of the copied text. Timed/lock clears read the clipboard and only clear if it still matches the exact hash and generation; if it differs, KeyManager never overwrites user content. Failed clipboard read/write keeps the guard for retry. Clear is triggered on timeout, manual lock, inactivity lock, Windows session lock, suspend, and exit. Generated passwords are capped at 4096 bytes; secrets are wrapped in zeroizing buffers where practical. | Windows Clipboard History (`Win+V`), cloud clipboard sync, clipboard managers, accessibility tools, and other same-user processes can capture secrets before clearing. If the clipboard cannot be read/written at lock time, a secret may remain; the app does not force-overwrite unknown content. |
| Session lock / suspend bypass | User walks away with vault unlocked | Windows hidden top-level listener handles `WM_WTSSESSION_CHANGE`/`WTS_SESSION_LOCK` and `WM_POWERBROADCAST`/`PBT_APMSUSPEND`; locks based on preferences and emits `vault-locked`; always runs guarded clipboard clear; in-app inactivity auto-lock watcher (5 s polling) uses last-activity timestamp updated by user input/backend calls; manual `Ctrl+L` lock. | In-memory auto-lock is not a substitute for OS lock. `PBT_APMSUSPEND` delivery is best-effort; modern standby/fast startup can behave differently. If the OS session is already compromised, sessions can be accessed. |
| Race conditions and stale UI data | Lock while list/security/copy promise is in flight; stale async generator results; double-submitted delete/save/restore | Session epoch counter discards stale async results after lock/unlock; lock wipes credential arrays, selection, modal/delete state, search, category, clipboard countdown, and security report; delete/save/restore/verify use busy guards; modal and onboarding close/reset effects clear sensitive fields; backend credential copy holds the vault mutex across decrypt/register/write. | Frontend JavaScript memory cannot be guaranteed to be zeroized by the JS engine; decrypted values may persist in garbage-collected memory until process exit. |
| Master password attacks | Online/local brute force via repeated unlock attempts | Argon2id work factor is primary defense; additional progressive in-memory delay after 3 failed unlock attempts (250 ms, 500 ms, 1 s, then 2 s steps) before checking; counter resets on success or app restart; change-password requires current password and rejects reuse of the same password. | Rate limiting is in-memory and resets when the app/process restarts; an attacker with the DB file can brute force offline without touching the app. No persistent lockout (avoids permanent DoS). |
| Backup/disk corruption | Truncated/corrupt DB, malformed backup JSON, duplicate entry IDs, invalid fields | SQLite WAL, `synchronous=FULL`, foreign keys, busy timeout; transaction boundaries; corrupt-database errors map to a graceful `STORAGE_ERROR` instead of panics/raw details; backup bundle validation rejects bad counts, duplicate IDs, non-UUID IDs, vault mismatch, invalid/missing fields, oversized files/entries; restore checks authentication before touching existing data. | Explicitly corrupted database files cannot be unlocked; recovery requires a valid `.kmbak` backup. Partial media failure can still lose data; users must keep independent backups. |
| Malicious dependency / supply chain | Vulnerable crates, npm packages, CI compromise | Minimal dependency set; lockfiles (`Cargo.lock`, `package-lock.json`) committed; `npm ci` and audits; RustSec `cargo audit`; Clippy/fmt/tests in CI; unused JS Tauri plugin packages and unused `hex` crate removed; `rusqlite` upgraded to remove a known SQLite advisory. | No software supply chain is perfectly secure. CI actions are not pinned to commit SHAs; development dependencies have broader trust; no SBOM/signing/attestation yet. |
| Network exfiltration | Telemetry, external fetch, remote update | No HTTP client crates (`reqwest`/`hyper` absent from normal dependency tree), CSP `connect-src 'none'`, no external fonts/scripts/images in `index.html`, no runtime network calls. | Future code changes could add networking; CSP and code review are the guardrails. |

## 4. Out of Scope / Assumptions

- **Compromised endpoint**: kernel malware, keyloggers, screen capture, debuggers,
  memory scrapers, malicious accessibility tools, or an attacker with the user's
  Windows account or admin rights.
- **Weak master password**: if the user chooses a guessable password, offline
  guessing of the vault or backups may succeed. KeyManager enforces a minimum
  length of 8 characters and displays strength guidance, but does not enforce a
  high-entropy passphrase.
- **Physical coercion**: rubber-hose attacks and coercion to reveal the master
  password or unlocked session.
- **WebView2 / OS vulnerabilities**: unpatched browser engine or OS flaws that
  allow cross-origin, IPC, or memory compromise.
- **Backup storage**: backups are assumed to be stored separately from the
  device and protected from unauthorized replacement. A backup is only as safe
  as its master password and its storage medium.
- **Windows-specific behavior verification**: automated tests exercise the Rust
  logic and mocked frontend/backend integration; the Windows session/power
  notification path and interactive installer/uninstaller are built on Windows
  x64 CI and must be smoke-tested on a physical Windows 10/11 x64 host for
  release confidence. See `TEST_REPORT.md` for what was actually executed.

## 5. Security Objectives Assessment

- **Confidentiality at rest**: Met for credential payloads and backups under a
  strong master password; not claimed for SQLite metadata (counts, IDs, KDF
  parameters, timestamps, ciphertext sizes) or process memory while unlocked.
- **Integrity**: Met via AES-GCM tags, AAD binding, strict validation, and
  transactional SQLite restore; corruption is detected and fail-closed.
- **Availability**: Local vault persists across restarts and uninstall by
  default; encrypted backups and legacy v1 restore support provide recovery.
  Forgetting the master password is intentionally unrecoverable.
- **Authentication**: Unlock requires deriving the key and authenticating the
  verifier; change-password verifies the current password. There is no remote
  authentication, MFA, or hardware-backed key store.
- **Non-repudiation / audit logging**: Not provided; KeyManager intentionally
  keeps no plaintext access logs and sends no telemetry.

## 6. Prioritized Follow-Up Work

1. Independent third-party security review and penetration test, including
   Windows clipboard/session-lock behavior and WebView2 IPC boundary testing.
2. Authenticode code signing and signed, reproducible/attested releases (pin
   GitHub Actions by commit SHA, generate SBOM/provenance).
3. Fuzz testing for backup parsing (`serde` + Base64 + bundle validation) and URL
   normalization.
4. Optional OS-backed protection (DPAPI/TPM/Credential Manager-wrapped vault key
   or hardware-backed key) and explicit key-lifetime hardening for WebView2.
5. Persistent or global unlock throttling policy decision, with clear
   usability/DoS tradeoffs.
6. Replace unmaintained direct `chrono` dependency with a maintained time
   formatting approach, and track Linux-only Tauri transitive warnings.
