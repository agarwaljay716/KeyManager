# Internal Security Review Report — KeyManager v1.1.0

**Review type**: Internal engineering security hardening review, code inspection,
automated tests, and dependency audits. **This is not an independent
third-party audit or penetration test.**

**Date**: 2026-12-31

**Scope**: `src-tauri/src/` Rust backend, `src/` React/TypeScript frontend,
`src-tauri/tauri.conf.json`, `src-tauri/capabilities/default.json`,
`src-tauri/Cargo.toml` / `Cargo.lock`, `package.json` / `package-lock.json`,
`.github/workflows/build.yml`.

## 1. Summary

The v1.1.0 hardening work reviewed every backend command, cryptographic
primitive wrapper, backup path, credential lifecycle, clipboard path, Tauri
capability, CSP setting, and major frontend async state transition. Findings
were fixed in source and covered by automated tests where practical.

No known unresolved **Critical** or **High** severity issue remains in the
reviewed scope. Residual risks and limitations are listed in Section 5 and in
[`SECURITY.md`](SECURITY.md) / [`THREAT_MODEL.md`](THREAT_MODEL.md).

## 2. Vulnerabilities and Weaknesses Fixed in v1.1.0

| # | Area | v1.0.0 weakness | v1.1.0 remediation | Verification |
| --- | --- | --- | --- | --- |
| 1 | Dependency / SQLite | Lockfile pinned `libsqlite3-sys 0.30.1` (bundled SQLite < 3.54.0), affected by **RUSTSEC-2026-0459 / CVE-2026-119375** (medium, uninitialized page-cache memory exposure when opening a crafted DB+WAL pair, CVSS 6.8). | Upgraded `rusqlite 0.32 → 0.44` and `libsqlite3-sys 0.30.1 → 0.41.0`. Re-ran `cargo audit`: no vulnerabilities. | `cargo audit`; clean Clippy/test build against new rusqlite. |
| 2 | Backup v2 authenticity and key separation | v1 backups used a password-derived key directly, static AAD `km:v1:backup`, and did not cryptographically bind vault ID, entry count, or export time; metadata was only structurally checked. Export did not atomically replace destination. | Backup format v2: fresh random per-export backup salt + nonce, Argon2id-wrapped backup key derived from the in-memory vault key, AES-GCM AAD `km:v2:backup:<vault_id>:<entry_count>:<exported_at>`. Vault KDF salt/params are embedded for password-based verification/restore. Atomic export via temp file + `sync_all` + replace. Legacy v1 stays verifiable but new exports are v2. | `test_backup_v2_fresh_salt_nonce_metadata_binding_and_restore_flow` (fresh salt/nonce, tamper each bound field, restore fresh salt), `test_legacy_v1_backup_can_still_be_verified`, `test_encrypted_backup_verify_restore_and_corrupt_protection`. |
| 3 | Backup parsing / DoS / restore integrity | No explicit file-size or entry-count cap; incomplete metadata/ID/field validation; restore path validation could be strengthened. | File regular-file and 64 MiB size checks before read plus bounded read; 100,000 entry cap; strict app/format/version/UUID/timestamp/Base64/tag/KDF validation; duplicate ID and per-field validation; full authentication before touching existing vault; transactional restore with a fresh independent vault salt, verifier, and per-record nonces; explicit overwrite confirmation enforced backend-side. | `test_backup_bundle_validation_rejects_malformed_entries`, tamper matrix in backup tests, `test_encrypted_backup_verify_restore_and_corrupt_protection`. |
| 4 | Unlock brute-force throttling | Unlimited rapid unlock attempts at the app layer (only Argon2id work factor). | Progressive in-memory delay after 3 failed unlock attempts (`250/500/1000/2000` ms steps), reset on successful unlock; empty input is validation-only. | `test_unlock_progressive_delay_counter_and_reset`, `test_vault_initialization_and_unlock_validation`. |
| 5 | Master password change | Did not reject changing to the same master password; control flow/tests hardened. | Rejects new password identical to current, validates confirmation and minimum length, verifies current password, re-keys with fresh salt/nonces in a transaction, and only swaps the in-memory key after commit. Failed attempts preserve vault. | `test_change_master_password_failures_preserve_vault_and_success_rekeys`. |
| 6 | Secret lifetime / zeroization | Plaintext credential DTOs and command password arguments were ordinary `String`s; generated password result not explicitly zeroized. | `VaultKey`, `CredentialPayload` zeroize on drop; `Drop` implementations zeroize plaintext string fields in `CredentialView`, `CredentialInput`, `GeneratedPasswordResult`; `Zeroizing` wrappers for command password inputs, decrypted plaintext buffers, encrypted/decrypted serialization buffers; clipboard copy decrypts only the requested field of one row; generated clipboard text capped at 4096 bytes. | Code review + `cargo clippy -D warnings`; zeroization is best-effort (see limitations). |
| 7 | Clipboard clearing and stale timers | Clear logic did not combine generation and SHA-256 matching with retry-preserving guard semantics; no clear on suspend/session-lock integration beyond previous paths. | `ClipboardGuard` stores SHA-256 of copied value and generation; clear only if read clipboard still matches, never overwrites unrelated user content, keeps guard on transient read/write failure, clears only matching generation on successful clear, emits `clipboard-cleared`. Triggered on timeout, manual lock, inactivity lock, Windows session lock, suspend, exit, and explicit clear. | `test_clipboard_guard_sha256_and_generation_matching`, `test_clipboard_guard_peek_and_generation_semantics`; interactive OS behavior not fully automatable. |
| 8 | Tauri least privilege / attack surface | Webview had clipboard plugin permission and unused plugin dependencies (`fs`, `opener`, `clipboard-manager` npm packages) were installed; capability set broader than needed. | Removed unused frontend plugin packages; capabilities limited to `core:default`, `dialog:allow-open`, `dialog:allow-save`; no direct webview clipboard/filesystem/shell/opener/HTTP permission. Rust still uses clipboard/opener internally. Added strict CSP (`default-src 'self'`, `script-src 'self'`, `connect-src 'none'`, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'none'`), no remote assets. | `capabilities/default.json`, `tauri.conf.json`, npm audit/build, dependency lists. |
| 9 | External URL validation | Scheme prefix checks could be bypassed by parser normalization or unusual forms; no single strict parser-based validator. | `normalize_external_url` uses `url::Url`, accepts only explicit/added `http://`/`https://`, rejects missing `://` forms (e.g. `http:example.com`), non-http(s) schemes, embedded credentials, whitespace/control characters, missing host, and >2048 bytes. Credential and backup validation additionally reject unsafe stored URL schemes/control characters. | `test_external_url_normalization`, `test_credential_input_validation_rejects_invalid_fields`. |
| 10 | Frontend async races / double submit / secret inputs | Stale list/security/copy promises could repopulate UI after lock; async generate/save in modal could apply after close/lock; double-submit on destructive/backup/settings actions; backup passwords not consistently cleared after attempts. | Session epoch discards stale results and lock wipes UI state; modal `openRef` guards late results + submit guard; App delete guard; backup verify/restore clears password in `finally`, resets overwrite confirmation, clears busy state; settings/onboarding clear password fields appropriately; double-submit guards. | Vitest/Testing Library suite (20 tests) covering lock/race, modal/generator, backup confirm/clear, settings validation, security-center limitations; `tsc -b` + Vite build. |
| 11 | Accessibility / honest security messaging | Form labels/ARIA/loading states incomplete; Security Center score could be mistaken for a guarantee or breach check. | Added labels, `role="dialog"`, `aria-modal`, alert/status regions, focus and disabled states, keyboard dismiss; explicit limitations block (`data-testid="security-score-limitations"`) stating local heuristic scope and no breach check; findings avoid claiming “compromised”. | Frontend tests including limitation rendering. |
| 12 | SQLite corruption handling / durability | Raw SQLite errors could surface; corruption path not explicitly tested; WAL/sync settings not locked in one place. | Open path configures WAL, `synchronous = FULL`, foreign keys, 5 s busy timeout; SQLite corruption/not-a-database errors map to generic `STORAGE_ERROR`; corrupt preferences fall back to defaults; transactions cover multi-statement writes. | `test_corrupted_database_file_handled_gracefully`, `test_preferences_validation_persistence_and_corruption_fallback`, vault lifecycle tests. |

## 3. Controls Verified

| Area | Control | Status | Evidence |
| --- | --- | --- | --- |
| Offline isolation | No runtime HTTP client crates | Verified | `cargo tree -e normal -i reqwest` and `-i hyper` return no matches; CSP `connect-src 'none'`; no remote assets. |
| Key derivation | Argon2id (`64 MiB`, `t=3`, `p=1`, 32-byte `OsRng` salt); strict floor/ceiling validation | Verified | `crypto.rs::derive_key_bytes`, `validate_kdf_params`; `test_derive_and_kdf_validation_boundaries`, `test_invalid_kdf_params_rejected`, `test_argon2id_distinct_salts_produce_distinct_keys`. |
| Encryption | AES-256-GCM, fresh 12-byte nonce, AAD; nonce/tag/ciphertext validation | Verified | `crypto.rs`; `test_aes_gcm_unique_nonces_and_tamper_rejection`, `test_aes_gcm_rejects_invalid_nonce_truncation_and_tag_tamper`, `test_credential_aad_binds_identifier_and_corrupted_rows_fail_safely`. |
| Key lifecycle | `VaultKey` zeroized, never serialized/sent to JS | Verified by inspection | `crypto.rs`, `vault.rs`, `lib.rs`; no command returns the key. |
| Backend authorization | Vault operations require unlocked state; mutex serializes access | Verified | `vault.rs::require_unlocked`; lifecycle tests reject locked access. |
| Plaintext at rest | No plaintext credential values in DB columns | Verified | Schema + `test_vault_lifecycle_crud_lock_and_no_plaintext_on_disk` raw DB byte scan. |
| Backup integrity | Authenticate/validate before restore; overwrite confirmation | Verified | `tests.rs` backup suite; v2 tamper matrix. |
| Clipboard guard | SHA-256 + generation matching before clear | Verified | `tests.rs` clipboard tests. |
| URL launch | Parser-based strict http/https validation | Verified | `test_external_url_normalization`. |
| Password generator | CSPRNG rejection sampling, length bounds, guaranteed classes | Verified | `test_password_generator_validation_and_charset_guarantees`, `test_password_generator_and_preferences`. |
| Least privilege | Capabilities limited to core IPC/events + open/save dialogs | Verified | `capabilities/default.json`; `gen/schemas/capabilities.json`. |
| npm dependencies | `npm audit` | Verified | 0 vulnerabilities (full dependency tree). |
| Rust dependencies | `cargo audit` (cargo-audit 0.23.0, 1720 advisories) | Verified with warnings | 0 vulnerabilities; 4 allowed “unmaintained” warnings (Section 4). |

## 4. Dependency Audit Results (2026-12-31)

**npm**: `npm audit` → **0 vulnerabilities**. `npm ci` / lockfile verified by CI.

**Rust**: `cargo-audit 0.23.0` scanning `src-tauri/Cargo.lock` (509 crates):

- **0 vulnerabilities** after upgrading `rusqlite` / `libsqlite3-sys` (fixes
  `RUSTSEC-2026-0459`, CVE-2026-119375).
- **4 warnings** (unmaintained, no fixed upgrade available in the advisory DB at
  audit time; not classified as vulnerabilities):
  - `chrono 0.4.46` — `RUSTSEC-2026-0543` (direct dependency, used for timestamps)
  - `zbus_names 4.3.5` — `RUSTSEC-2026-0371` (Linux Tauri transitive)
  - `zvariant 5.15.2` — `RUSTSEC-2026-0370` (Linux Tauri transitive)
  - `zvariant_derive 5.15.1` — `RUSTSEC-2026-0372` (Linux Tauri transitive)

Follow-up: replace direct `chrono` usage with a maintained time-formatting
approach in a future release; monitor Linux transitive Tauri dependencies.

## 5. Residual Risks and Accepted Limitations

1. **No independent audit / penetration test** — internal review and automated
   tests only.
2. **Unsigned Windows installer** — no Authenticode certificate; SmartScreen
   warnings are expected. Users must verify `SHA256SUMS.txt`.
3. **Clipboard exposure is inherent to the Windows clipboard** — Clipboard
   History (`Win+V`), cloud clipboard sync, clipboard managers, RDP clipboard
   redirection, screen readers, and same-user malware may capture secrets before
   clearing. Clearing is best-effort and intentionally never overwrites
   unrelated clipboard content.
4. **Memory zeroization is best-effort** — Rust allocator copies, library
   internals, OS paging/hibernation, and WebView2/JavaScript memory (which
   cannot be reliably zeroized) remain. Decrypted values exist in frontend
   memory while unlocked.
5. **SQLite metadata leakage** — KDF params/salt, vault UUID, verifier size,
   credential count/IDs/timestamps, ciphertext lengths, preferences, and WAL
   pages with prior ciphertext are not encrypted; an attacker with file access
   can observe them.
6. **Offline guessing** — weak/reused master passwords can be brute-forced from
   a copied vault/backup. In-memory progressive delay resets on restart and is
   not an offline defense. Minimum length is 8; long unique passphrases are
   recommended.
7. **Backup format transition** — v1.1.0 reads legacy v1 backups but exports v2;
   v1.0.0 cannot restore v2 backups. Legacy v1 lacks v2 metadata AAD binding.
8. **Windows session/power integration** — hidden-window listeners were compiled
   and reviewed and the build/tests run on Windows x64 CI, but live GUI
   `WM_WTSSESSION_CHANGE` / `PBT_APMSUSPEND` delivery, Windows clipboard
   locking, and interactive NSIS install/uninstall were not exercised in this
   environment. Smoke-test on a physical Windows 10/11 x64 host.
9. **No code signing, auto-update, MFA, hardware key storage, TPM/DPAPI key
   wrapping, SBOM, or reproducible/attested builds**. CI actions are referenced
   by tags, not pinned commit SHAs.
10. **No secure erase** — deleting a credential removes DB rows but may leave
    old ciphertext in WAL pages, free pages, media, or backups.

## 6. Prioritized Improvement Roadmap

1. Independent third-party security review and Windows-focused penetration test
   (WebView2 IPC boundary, clipboard/session-lock behavior, backup parser).
2. Authenticode code signing, GitHub Actions pinned by SHA, SBOM/provenance and
   reproducible builds.
3. Fuzz testing for backup JSON/Base64/bundle parsing and URL normalization.
4. Optional OS-backed key protection (DPAPI/TPM/Credential Manager) or hardware
   key support, with clear UX and recovery implications.
5. Persistent/global rate-limit design decision with usability/DoS tradeoffs.
6. Replace direct `chrono`; track/remove unmaintained transitive Linux crates.
7. Automated Windows GUI smoke tests (e.g., WinAppDriver/WebView2 automation)
   for installer, session lock/suspend, and clipboard behavior.
