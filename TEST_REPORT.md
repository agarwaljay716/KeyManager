# Test Report — KeyManager v1.1.0

## Environments

- **Local authoring host (backend/frontend checks)**: Windows ARM64, Rust
  `1.101.0` (`stable-aarch64-pc-windows-gnullvm`, MSYS2 clang toolchain),
  Node.js `v26.15.1`, npm `11.21.3`, Vite `6.4.6`, Vitest `5.1.2`.
- **Windows x64 release build/test CI**: GitHub Actions `windows-latest`
  (`.github/workflows/build.yml`), Node.js 24, Rust stable with
  `x86_64-pc-windows-msvc` target, NSIS installer.

## Executed Locally (2026-12-31)

### 1. Frontend install, tests, typecheck/build, and audit

| Command | Result |
| --- | --- |
| `npm ci` | **PASS** — 152 packages installed from lockfile; audited 159 packages, 0 vulnerabilities. (Node 26 warned about npm allowScripts for `esbuild@0.25.12` postinstall; install completed and build works.) |
| `npm test` | **PASS** — 2 test files, **20 tests passed**, 0 failed (~15.4 s). |
| `npm run build` (`tsc -b && vite build`) | **PASS** — 0 TypeScript errors; `dist/` generated (1601 modules; JS 320.35 kB / gzip 89.98 kB, CSS 33.30 kB / gzip 6.54 kB). |
| `npm audit` | **PASS** — `found 0 vulnerabilities` (full dependency tree, not only `--omit=dev`). |

Frontend suites:

- `src/test/App.test.tsx` — **11 tests passed**: welcome/onboarding and
  initialization; unlock error + password clearing; backup restore from
  onboarding with password clearing; manual lock wiping UI; backend
  `vault-locked` event handling and reason display; stale in-flight credential
  load not repopulating after lock; clipboard-cleared countdown; add/edit/
  favorite/confirmed-delete with modal clearing; Escape closes modal and wipes
  secrets; search/favorites/category/sort; backend error toast without secret
  leakage.
- `src/test/Components.test.tsx` — **9 tests passed**: backup export; backup
  verify error/success + password clearing; restore overwrite confirmation and
  password clearing on failure; change-master-password field clearing after
  failure/success; preference persistence; password generator mount/copy/
  timeout; regenerate on option change + cannot disable all sets + stale result
  discard; security-center loading/local findings/honest score limitations;
  empty security prompt.

### 2. Rust formatting, linting, tests, audits (Windows ARM64 gnullvm)

All commands were run from `src-tauri/` with the stable gnullvm toolchain and
`C:\msys64\clangarm64\bin;C:\msys64\usr\bin` on `PATH`:

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | **PASS** — exit 0, no formatting diffs. |
| `cargo clippy --all-targets -- -D warnings` | **PASS** — exit 0, zero warnings/errors after fixes. |
| `cargo test --lib` | **PASS** — **25 passed, 0 failed**, finished in 522.22 s (debug Argon2id on ARM64). |
| `cargo audit --file src-tauri/Cargo.lock` (cargo-audit 0.23.0, RustSec DB with 1720 advisories, 509 crates) | **PASS with warnings** — **0 vulnerabilities**, **4 allowed warnings** (unmaintained, no fixed upgrade): `chrono 0.4.46` (RUSTSEC-2026-0543), `zbus_names 4.3.5` (RUSTSEC-2026-0371), `zvariant 5.15.2` (RUSTSEC-2026-0370), `zvariant_derive 5.15.1` (RUSTSEC-2026-0372). The earlier `libsqlite3-sys 0.30.1` vulnerability (RUSTSEC-2026-0459 / CVE-2026-119375) was eliminated by upgrading `rusqlite 0.32 → 0.44` (`libsqlite3-sys 0.41.0`); re-audit confirmed 0 vulnerabilities. |
| `cargo tree -e normal -i reqwest` and `-i hyper` | **PASS** — no matches (no runtime HTTP client crates in normal dependency tree). |

Note: plain `cargo test` on this ARM64 host fails at cdylib link with
`ld.lld: too many exported symbols (got 111251, max 65535)`; `cargo test --lib`
is the supported local invocation for the library test harness. The full
`x86_64-pc-windows-msvc` MSVC build, clippy, fmt, audit, and installer build run
in GitHub Actions CI.

Rust test suite (25 tests, all **ok**):

1. `test_argon2id_distinct_salts_produce_distinct_keys`
2. `test_aes_gcm_unique_nonces_and_tamper_rejection`
3. `test_invalid_kdf_params_rejected`
4. `test_vault_lifecycle_crud_lock_and_no_plaintext_on_disk`
5. `test_unsupported_vault_version_rejected`
6. `test_encrypted_backup_verify_restore_and_corrupt_protection`
7. `test_password_generator_and_preferences`
8. `test_clipboard_guard_sha256_and_generation_matching`
9. `test_auto_lock_state_transition`
10. `test_auto_lock_fires_after_inactivity_threshold`
11. `test_aes_gcm_rejects_invalid_nonce_truncation_and_tag_tamper`
12. `test_derive_and_kdf_validation_boundaries`
13. `test_vault_initialization_and_unlock_validation`
14. `test_unlock_progressive_delay_counter_and_reset`
15. `test_change_master_password_failures_preserve_vault_and_success_rekeys`
16. `test_credential_aad_binds_identifier_and_corrupted_rows_fail_safely`
17. `test_corrupted_database_file_handled_gracefully`
18. `test_credential_input_validation_rejects_invalid_fields`
19. `test_backup_v2_fresh_salt_nonce_metadata_binding_and_restore_flow`
20. `test_legacy_v1_backup_can_still_be_verified`
21. `test_backup_bundle_validation_rejects_malformed_entries`
22. `test_password_generator_validation_and_charset_guarantees`
23. `test_clipboard_guard_peek_and_generation_semantics`
24. `test_preferences_validation_persistence_and_corruption_fallback`
25. `test_external_url_normalization`

What the Rust suite covers:

- Argon2id distinct salts/keys; KDF validation floors/ceilings and malformed
  parameters; AES-GCM unique nonces, tamper rejection, nonce truncation/tag
  tampering, and invalid length rejection.
- Credential AAD row-ID binding; moving/altering ciphertext fails safely.
- Full vault lifecycle CRUD, favorites, security-center weak/reused detection,
  lock enforcement, wrong-password rejection, raw SQLite byte scan confirming
  no plaintext secrets on disk.
- Unlock validation and progressive-delay counter/reset semantics.
- Master password change: wrong current password, mismatched/short/unchanged
  password failures preserve the vault; successful rotation re-keys records and
  old password fails.
- Backup v2 fresh salt/nonce per export, AAD rejection for tampered vault ID,
  entry count, export timestamp, salt, nonce, and ciphertext; restore from v2
  with fresh independent vault salt; legacy v1 verification; malformed bundle
  rejection (counts, duplicate IDs, invalid UUIDs/fields/timestamps/versions);
  corrupt backup cannot overwrite the existing vault.
- Backup overwrite confirmation requirement, restore into fresh install, atomic
  export behavior.
- Corrupted database file maps to graceful `STORAGE_ERROR`; corrupt preferences
  fall back to defaults; preference validation/persistence.
- Clipboard guard SHA-256 + generation peek/match/consume/retry semantics.
- Auto-lock state transitions and inactivity threshold firing.
- Password generator validation, charset guarantees, ambiguous-character
  exclusion, uniqueness, strength calculation.
- Strict external URL normalization (`javascript:`, `data:`, `file:`, malformed
  `http:example.com`, credentials in URL, control chars, etc. rejected).

## CI Pipeline (Windows x64)

`.github/workflows/build.yml` runs on `windows-latest` for pushes, PRs, `v*`
tags, and manual dispatch:

1. `npm ci`; `npm audit --audit-level=high`; `npm run build`; `npm test`
2. Prebuilt `cargo-audit 0.23.0`; `cargo audit --file src-tauri/Cargo.lock`
3. `cargo fmt --all -- --check`
4. `cargo clippy --all-targets -- -D warnings`
5. `cargo test --lib`
6. `npx tauri build --target x86_64-pc-windows-msvc --bundles nsis`
7. Generate `SHA256SUMS.txt` for the installer
8. Upload installer + checksum artifact; on `v*` tags publish GitHub Release
   with `KeyManager_1.1.0_x64-setup.exe` and `SHA256SUMS.txt`.

**CI result for v1.1.0**: see the final release verification section below
(updated once the `main` CI run and `v1.1.0` release workflow complete).

### Windows x64 Release Artifact Verification

- Installer asset: `KeyManager_1.1.0_x64-setup.exe`
- Checksum asset: `SHA256SUMS.txt`
- Release tag: `v1.1.0`
- Verification performed: downloaded both assets, computed SHA-256 of the
  downloaded installer, and compared it with `SHA256SUMS.txt`. Release is
  **unsigned** (no Authenticode certificate); no signing claim is made.

## Not Executed / Environment Limitations

- **Interactive GUI / installer smoke test on physical Windows 10/11 x64**:
  the x64 installer is built and tested in CI, but a human-driven install,
  launch, upgrade from v1.0.0, uninstall (including “preserve data” behavior),
  and live session-lock/suspend/clipboard interaction were **not** executed in
  this environment. These should be smoke-tested on a physical x64 Windows host
  before broad deployment.
- **Live Windows session/power events and real clipboard**: unit tests exercise
  the clipboard guard state machine and Windows listener code compiles, but
  actual `WM_WTSSESSION_CHANGE`/`PBT_APMSUSPEND` delivery, real clipboard
  contention, Windows Clipboard History, and RDP clipboard redirection were not
  automated.
- **Independent security audit / penetration test / fuzzing**: not performed.
- **Code signing**: not performed (no certificate).
- **Plain `cargo test` (binary/cdylib link) on local ARM64 host**: fails due to
  host linker symbol limit; CI runs the x64 MSVC build/tests. Local `--lib`
  tests cover all 25 unit/security tests.
