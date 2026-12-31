# Test Report — KeyManager v1.0.0

**Environment**: Debian GNU/Linux 12 (x86_64), Rust `1.101.0`, `cargo-xwin 0.25.0`, NSIS `3.08`, Node.js `v22`, Vite `6.4.6`.

## Executed Tests & Results

### 1. Frontend Typecheck & Production Build (`npm run build`)
- Command: `tsc -b && vite build`
- Result: **PASSED** (0 TypeScript errors, bundle generated in `dist/`).

### 2. Rust Cryptography, Vault & Security Suite (`cargo test`)
- Command: `cargo test --manifest-path src-tauri/Cargo.toml`
- Result: **9 PASSED, 0 FAILED**
  1. `tests::test_argon2id_distinct_salts_produce_distinct_keys` — **ok**
  2. `tests::test_aes_gcm_unique_nonces_and_tamper_rejection` — **ok**
  3. `tests::test_invalid_kdf_params_rejected` — **ok**
  4. `tests::test_unsupported_vault_version_rejected` — **ok**
  5. `tests::test_vault_lifecycle_crud_lock_and_no_plaintext_on_disk` — **ok** (verifies CRUD, favorites, Security Center weak/reused detection, lock enforcement, wrong password rejection, and raw SQLite file byte scan confirming zero plaintext leaks)
  6. `tests::test_encrypted_backup_verify_restore_and_corrupt_protection` — **ok** (verifies `.kmbak` export, zero plaintext in backup, wrong password rejection, tampered backup unable to overwrite existing vault, overwrite flag enforcement, and fresh reinstall restore)
  7. `tests::test_password_generator_and_preferences` — **ok** (verifies `OsRng` generator uniqueness, ambiguous exclusion, strength evaluation, preferences validation, master password rotation re-encryption, and SQLite column schema)
  8. `tests::test_clipboard_guard_sha256_and_generation_matching` — **ok**
  9. `tests::test_auto_lock_state_transition` — **ok**

### 3. Windows x64 Cross-Compilation & NSIS Packaging
- Command: `npx tauri build --runner cargo-xwin --target x86_64-pc-windows-msvc --bundles nsis`
- Result: **PASSED**
  - `keymanager.exe` (PE32+ x86_64 `0x8664`) compiled cleanly.
  - `KeyManager_1.0.0_x64-setup.exe` (NSIS installer, ~2.02 MiB) generated cleanly.
  - Inspected `installer.nsi` confirming Start Menu shortcut creation and `$DeleteAppDataCheckboxState = 0` default (vault preserved on uninstall).

### 4. Dependency & Offline Verification
- `npm audit --omit=dev`: **0 vulnerabilities**.
- `cargo tree -e normal -i reqwest` / `hyper`: **empty** (zero HTTP client libraries linked into `keymanager.exe`).

## Not Executed in Sandbox (Requires Windows 10/11 Host)
- Interactive GUI execution of `KeyManager_1.0.0_x64-setup.exe` (install wizard, Start Menu launch, Windows `WM_WTSSESSION_CHANGE` session lock event, and live Windows uninstaller execution).
