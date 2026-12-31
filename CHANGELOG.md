# Changelog

All notable changes to KeyManager are documented here. Versions follow
[Semantic Versioning](https://semver.org/).

## [1.1.0] — Security Hardening & Production Readiness

### Security
- **Authenticated backup format v2**: each export generates a fresh 32-byte
  random backup salt and fresh AES-256-GCM nonce, derives a per-export backup
  key from the vault key with Argon2id, and binds vault UUID, entry count, and
  export timestamp into AAD (`km:v2:backup:<vault_id>:<entry_count>:<exported_at>`).
  Vault KDF metadata is stored so verification/restore can re-derive the vault
  key from the master password. Legacy v1 backups remain verifiable/restorable.
- **Backup validation and atomic operations**: 64 MiB file / 100,000 entry
  limits, strict app/version/UUID/timestamp/Base64/tag/KDF checks, duplicate and
  field validation, full authentication before modifying the vault, explicit
  overwrite confirmation enforced in Rust, atomic export via temp file + sync +
  replace, and transactional restore that re-keys with a fresh independent salt,
  verifier, and per-record nonces.
- **Unlock hardening**: progressive in-memory delay after repeated failed unlock
  attempts (counter resets on success/restart); empty passwords treated as
  validation without consuming a failed attempt.
- **Master password change**: rejects a new password identical to the current
  password; keeps verification, fresh salt/nonces, and transactional re-keying.
- **Secret lifetime / zeroization**: `Drop` zeroization for plaintext credential
  DTOs and generated-password results; `Zeroizing` command password parameters
  and decrypted/serialized plaintext buffers; generated clipboard-copy output
  limited to 4096 bytes; targeted single-row/field decryption for clipboard copy.
- **Clipboard guard**: combines SHA-256 match with generation matching; only
  clears when the clipboard still contains the copied value, preserves the guard
  on transient failures for retry, and never overwrites unrelated content. Clear
  is attempted on timeout, manual/inactivity lock, Windows session lock,
  suspend, exit, and explicit clear.
- **Windows session/power handling**: hidden top-level listener for
  `WM_WTSSESSION_CHANGE` (`WTS_SESSION_LOCK`) and `WM_POWERBROADCAST`
  (`PBT_APMSUSPEND`) locks according to preferences and always runs guarded
  clipboard clearing.
- **Strict URL validation**: `url`-crate-based `normalize_external_url` accepts
  only `http://`/`https://` with a host, rejecting credentials, control/whitespace
  characters, overlong URLs, and malformed forms like `http:example.com`.
- **Least-privilege Tauri configuration**: removed webview clipboard permission
  and unused JS plugin packages; capabilities limited to `core:default`,
  `dialog:allow-open`, and `dialog:allow-save`; strict CSP with
  `connect-src 'none'`, `object-src 'none'`, `frame-ancestors 'none'`.
- **Frontend async safety**: session epoch discards stale async responses after
  lock; modal open guard and submit guards prevent late results/double submits;
  backup passwords are cleared in `finally`, overwrite confirmation resets;
  sensitive fields wipe on close/lock.
- **Accessibility and honest messaging**: improved labels/ARIA/loading/focus
  states; Security Center explicitly documents that its score is a local
  heuristic and does not perform online breach checks.
- **Dependency vulnerability fixed**: upgraded `rusqlite 0.32 → 0.44`
  (`libsqlite3-sys 0.30.1 → 0.41.0`), resolving RustSec advisory
  **RUSTSEC-2026-0459 / CVE-2026-119375** (medium severity, SQLite < 3.54.0
  uninitialized page-cache memory exposure). Removed unused `hex` crate.

### Added
- Frontend test suite with Vitest, jsdom, Testing Library, and user-event
  (20 tests across `src/test/App.test.tsx` and `src/test/Components.test.tsx`).
- Expanded Rust unit/security suite to 25 tests covering KDF bounds, AES-GCM
  nonce/tag/AAD tamper cases, Argon2id salts, backup v2/v1 flows, backup bundle
  validation, master-password change, clipboard guard, URL normalization,
  corruption handling, preferences, generator, and progressive unlock delay.
- CI workflow now runs `npm ci`, npm audit, TypeScript/Vite build, Vitest,
  RustSec `cargo audit`, `cargo fmt --check`, Clippy with `-D warnings`, Rust
  tests, Windows x64 NSIS build, `SHA256SUMS.txt` generation, artifact upload,
  and version-tag GitHub Release publishing.
- Documentation: new `THREAT_MODEL.md`; updated `README.md`, `SECURITY.md`,
  `SECURITY_AUDIT_REPORT.md`, `TEST_REPORT.md`, `INSTALLATION.md`,
  `BUILD_INSTRUCTIONS.md`, and this changelog.

### Changed
- Version bumped to `1.1.0` across package metadata, Tauri config, Rust crate,
  window title, docs, and installer filename (`KeyManager_1.1.0_x64-setup.exe`).
- SQLite configuration consolidated (WAL, `synchronous=FULL`, foreign keys,
  busy timeout) with corruption mapped to a graceful `STORAGE_ERROR`.
- Release artifacts now include `SHA256SUMS.txt` alongside the unsigned NSIS
  installer. No code signing is claimed.

### Compatibility
- Vault database format remains compatible with v1.0.0 vaults.
- v1.1.0 reads legacy v1 backups and writes v2 backups; v1.0.0 cannot restore
  v2 backups. Re-export old backups after upgrading if you want v2 protection.

## [1.0.0] — Initial Production Release

### Added
- Complete offline Windows desktop password manager built on Tauri 2, Rust, SQLite, React, TypeScript, Vite, and Tailwind CSS.
- First-launch Welcome and Master Password initialization workflow with real-time strength & entropy evaluation and explicit non-recoverability confirmation.
- Argon2id (`64 MiB`, `3` iterations, `1` lane, 32-byte CSPRNG salt) key derivation and AES-256-GCM authenticated encryption with per-record 96-bit nonces and AAD binding.
- Zero-plaintext SQLite vault schema (`vault_meta`, `credentials`, `app_preferences`) with WAL journaling and atomic transactions.
- Full credential management: Dashboard, All Passwords, Favorites, Categories, Recently Added, Password Details, Add/Edit modals, Search (`Ctrl+K`), alphabetical sorting, external browser launcher (`http://`/`https://`).
- Cryptographic Password Generator (`Ctrl+G`) using `OsRng` with rejection sampling, character toggles, and ambiguous character exclusion.
- Local Security Center detecting weak, empty, reused, and duplicate passwords plus missing usernames/URLs.
- Versioned encrypted `.kmbak` Backup & Restore with pre-restore cryptographic authentication and overwrite confirmation.
- Automatic vault locking (1/5/10/15/30 min inactivity, exit, Windows session lock `WM_WTSSESSION_CHANGE`, and suspend `WM_POWERBROADCAST`) plus manual lock (`Ctrl+L`).
- Best-effort guarded clipboard auto-clearing (default 30s, SHA-256 match verification).
- Complete Dark Charcoal and Light Clean themes.
- NSIS Windows x64 installer (`KeyManager_1.0.0_x64-setup.exe`) preserving user vault data on uninstall by default.
