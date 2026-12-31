# KeyManager v1.1.0

<p align="center">
  <img src="branding/keymanager-wordmark.png" alt="KeyManager — Digital Vault" width="520" />
</p>

**KeyManager** is a secure, 100% offline Windows desktop password manager built with **Tauri 2**, **Rust**, **SQLite**, **React**, **TypeScript**, and **Tailwind CSS**. It stores credentials only on the local device in an authenticated encrypted SQLite vault and never sends vault data, telemetry, or analytics anywhere.

## What's New in v1.1.0 (Security Hardening)

- **Authenticated Backup Format v2**: each export uses a fresh independent random backup salt, fresh AES-256-GCM nonce, and AES-GCM AAD binding the vault UUID, entry count, and export timestamp. Vault KDF metadata is stored so verification/restore can re-derive the key from the master password. Legacy v1 `.kmbak` backups remain verifiable/restorable. Export is atomic (temp file + sync + replace).
- **Strict Backup Validation & Atomic Restore**: 64 MiB file limit, 100,000 entry limit, strict JSON/app/format/UUID/timestamp/Base64/ciphertext/tag checks, per-entry UUID/duplicate/field validation, explicit overwrite confirmation, and transactional restore that only modifies data after successful authentication.
- **Unlock Hardening**: Argon2id KDF parameter validation floors/ceilings, progressive in-memory delay after repeated failed unlocks, and password-change checks (current password verification, fresh salt/nonces, rejection of unchanged password).
- **Zeroization & Secret Lifetime**: `VaultKey` and plaintext payload structs zeroize on drop; plaintext serialization buffers use `Zeroizing`; command password arguments use `Zeroizing`; generated-passwords and clipboard values are bounded/zeroized; credential clipboard copy decrypts only the requested row.
- **Clipboard Clearing on Lock/Suspend**: guarded SHA-256 + generation matching before clearing; clear is attempted on timeout, manual lock, inactivity lock, Windows session lock, suspend, and exit; unrelated clipboard content is never overwritten; guards survive transient clipboard read/write failures for retry.
- **Windows Session Lock & Suspend Events**: hidden top-level window handles `WM_WTSSESSION_CHANGE`/`WTS_SESSION_LOCK` and `WM_POWERBROADCAST`/`PBT_APMSUSPEND`, locks according to preferences, and always runs guarded clipboard clearing.
- **Least-Privilege Capabilities & Strict CSP**: frontend clipboard permission removed; only `core:default` plus native open/save dialog permissions are granted; no filesystem/shell/HTTP plugin access. CSP blocks external connections, objects, frames, and non-self scripts.
- **Strict URL Validation**: `open_external_url` accepts only `http://` or `https://` URLs with a host, rejecting embedded credentials, control/whitespace characters, overlong URLs, and malformed scheme forms.
- **Frontend Hardening & UX**: session epoch prevents stale async responses repopulating the UI after lock; modal/onboarding inputs are wiped on close/lock; password fields are cleared after failed/successful attempts; double-submit guards on destructive/backup/settings actions; improved labels, focus, ARIA attributes, loading states, and explicit disclosure of Security Center score limitations.
- **Tests & CI**: expanded Rust suite (25 tests) + Vitest/Testing Library frontend integration suite (20 tests); CI runs `npm ci`, npm audit, TypeScript/Vite build, Vitest, cargo audit, rustfmt, Clippy (`-D warnings`), Rust tests, Tauri NSIS build, SHA-256 checksum generation, and version-tag release publishing.
- **Dependency Fix**: upgraded `rusqlite` 0.32 â†’ 0.44 (`libsqlite3-sys` 0.30.1 â†’ 0.41.0) to resolve RustSec advisory `RUSTSEC-2026-0459` / CVE-2026-119375.

See [`CHANGELOG.md`](CHANGELOG.md), [`SECURITY.md`](SECURITY.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), and [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md) for details and limitations.

## Core Capabilities

- **Completely Offline**: zero cloud storage, zero synchronization, zero telemetry, zero analytics, and no runtime HTTP client crate (`reqwest`/`hyper` absent from the dependency tree).
- **Strong Cryptography (Rust-Only)**:
  - **Argon2id** (`v0x13`, 64 MiB memory, 3 iterations, 1 lane, 32-byte CSPRNG salt) derives a 256-bit `VaultKey` kept only in Rust memory and zeroized on lock/drop.
  - **AES-256-GCM** encrypts every credential record and backup payload with a fresh 96-bit `OsRng` nonce and AAD (row UUID for credentials; vault UUID/entry count/export timestamp for v2 backups).
  - **SQLite Vault (`keymanager_vault.db`)**: stores versioned KDF metadata, encrypted verifier token, preferences, and encrypted credential blobsâ€”no plaintext usernames, URLs, notes, site names, or passwords in database columns. Uses WAL mode, `synchronous=FULL`, foreign keys, transactions, and a busy timeout.
- **Credential Management**: add, edit, delete, search (`Ctrl+K`), category filter, alphabetical sort, favorites, recently added, reveal/hide password, guarded copy buttons, and validated external URL launch. Keyboard shortcuts: `Ctrl+N` new entry, `Ctrl+L` lock vault, `Ctrl+G` password generator.
- **Cryptographic Password Generator**: length 8â€“128, character-class toggles, ambiguous-character exclusion (`0 O 1 l I |`), unbiased rejection sampling over `OsRng`, guaranteed inclusion of every enabled character class, and strength/entropy feedback.
- **Security Center**: local audit for weak, empty, reused, and duplicate passwords plus missing usernames/URLs. The score is a heuristic local estimate based on password length/variety, reuse within the vault, and missing fields; it performs no online breach checks, never labels a password â€œcompromisedâ€, groups reuse using in-memory SHA-256 digests, and never displays plaintext passwords in findings.
- **Encrypted Backup & Restore (`.kmbak`)**: backup format v2 with fresh per-export salt/nonce, AAD-authenticated metadata, pre-restore authentication, overwrite confirmation, atomic export, transactional restore, and read support for legacy v1 backups.
- **Automatic Locking & Clipboard Security**: manual lock (`Ctrl+L`), inactivity timeout (1/5/10/15/30 min), lock on exit, lock on Windows session lock (`WM_WTSSESSION_CHANGE`), lock on suspend (`WM_POWERBROADCAST`), and best-effort SHA-256/generation-guarded clipboard auto-clear (default 30 s).
- **Accessibility & Themes**: dark and light themes; labeled form fields, ARIA dialogs/status/alert regions, keyboard-dismissable modals, visible loading states, and disabled states while async actions run.

## Technology Stack

- **Desktop Shell & Backend**: Tauri 2, Rust (`argon2`, `aes-gcm`, `rand`, `zeroize`, `rusqlite` with bundled SQLite, `sha2`, `base64`, `url`, `uuid`, `chrono`, `windows-sys`)
- **Frontend**: React 19, TypeScript, Vite 6, Tailwind CSS 4, Lucide Icons
- **Testing**: Rust unit/security tests (`cargo test`), Vitest, jsdom, Testing Library, `@testing-library/user-event`

## Storage Location

On Windows, KeyManager stores its local encrypted vault at:

`%APPDATA%\com.keymanager.desktop\keymanager_vault.db`

Uninstalling KeyManager preserves the vault file by default unless the user explicitly selects deletion of application data during uninstallation.

## Install, Verify, and Build

- Download the Windows x64 installer (`KeyManager_1.1.0_x64-setup.exe`) and `SHA256SUMS.txt` from the GitHub Release, verify the SHA-256 checksum, then run the installer. See [`INSTALLATION.md`](INSTALLATION.md).
- The installer is **not code-signed** (no Authenticode certificate is available); Windows SmartScreen may show â€œUnknown Publisherâ€. Verify the SHA-256 hash before running.
- To build and test locally or reproduce the GitHub Actions release, see [`BUILD_INSTRUCTIONS.md`](BUILD_INSTRUCTIONS.md).

## Security and Documentation

- [`SECURITY.md`](SECURITY.md) â€” architecture, cryptographic design, clipboard/lock behavior, backup format, dependency audits, and limitations.
- [`THREAT_MODEL.md`](THREAT_MODEL.md) â€” assets, trust boundaries, threats/mitigations, out-of-scope assumptions, and follow-up work.
- [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md) â€” internal engineering security review, the vulnerability fixed in v1.1.0, audit results, and residual risks (not an independent third-party audit).
- [`TEST_REPORT.md`](TEST_REPORT.md) â€” exact test commands, environments, results, and what was not executed.
- [`CHANGELOG.md`](CHANGELOG.md) â€” release history and upgrade notes.

## Known Limitations

1. **Master password recovery is impossible**: forgetting the master password cannot be bypassed; recover only from a valid `.kmbak` backup and its master password.
2. **Clipboard clearing is best-effort**: Windows Clipboard History (`Win+V`), cloud clipboard sync, or third-party clipboard managers may retain copied secrets outside KeyManager's control. Clearing may fail if the clipboard is locked by another process.
3. **Frontend memory**: while unlocked, decrypted credential views exist in WebView2/JavaScript memory; KeyManager drops/clears references on lock, but JavaScript garbage collection does not guarantee zeroization.
4. **SQLite metadata is not encrypted**: vault UUID, KDF parameters/salt, verifier ciphertext/nonce, credential count, timestamps, ciphertext sizes, and preferences are visible to anyone who can read the database file; WAL files may retain previous ciphertext pages.
5. **In-memory rate limiting only**: progressive unlock delays reset on app restart and are not a defense against offline guessing of a copied database file; use a strong, unique master passphrase.
6. **Backup format compatibility**: v1.1.0 reads legacy v1 backups, but v1.0.0 cannot read v2 backups exported by v1.1.0. Keep an older client available only if you need legacy compatibility; upgrade all clients before relying on new backups.
7. **Unsigned installer / no Auto-update**: no Authenticode certificate, no built-in automatic updater, and no independent security audit.
8. **Windows-specific behavior**: session lock/suspend and installer behavior should be smoke-tested on a physical Windows 10/11 x64 host; automated CI runs Windows x64 tests/builds but cannot exercise interactive Windows session events.

