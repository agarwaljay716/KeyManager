# Internal Security Review Report — KeyManager v1.0.0

**Review Type**: Internal engineering security review & static/automated verification (not an independent third-party audit).  
**Scope**: `src-tauri/src/` Rust backend, `src/` React frontend, `tauri.conf.json`, `capabilities/default.json`, `Cargo.lock`, `package-lock.json`.

## Summary of Controls Verified

| Area | Control | Status | Evidence |
| --- | --- | --- | --- |
| Offline Isolation | Zero runtime HTTP client crates | Verified | `cargo tree -e normal -i reqwest` & `hyper` returned empty; CSP sets `connect-src 'none'` |
| Key Derivation | Argon2id (`64 MiB`, `t=3`, `p=1`, 32B `OsRng` salt) | Verified | `crypto.rs::derive_key`, `validate_kdf_params` rejects weak/DoS parameters |
| Encryption | AES-256-GCM with fresh 12B `OsRng` nonce + AAD | Verified | `crypto.rs::encrypt_aes_gcm`, unit test confirms unique nonces & tamper rejection |
| Key Lifecycle | `VaultKey` derives `Zeroize, ZeroizeOnDrop`; never sent to JS | Verified | `crypto.rs`, `vault.rs::lock`, `lib.rs` commands never serialize `VaultKey` |
| Backend Authz | Every credential/backup command checks `require_unlocked()` | Verified | `vault.rs`, unit test confirms locked vault rejects list/add |
| Plaintext At Rest | No plaintext credential columns or secrets in SQLite | Verified | `vault.rs` schema (`id, nonce, ciphertext, created_at, updated_at`); raw DB byte scan test |
| Backup Integrity | AES-256-GCM verification before vault modification | Verified | `vault.rs::read_and_authenticate_backup`; corrupt backup test preserves existing vault |
| Clipboard Guard | SHA-256 match check before clearing after timeout | Verified | `lib.rs::clear_clipboard_if_guarded`, `tests::test_clipboard_guard_sha256_and_generation_matching` |
| External URLs | Rejects `javascript:`, `data:`, `file:` schemes | Verified | `lib.rs::open_external_url` & `vault.rs::validate_credential_input` |
| Dependency Audit | `npm audit --omit=dev` | Verified | `0 vulnerabilities` |

## Findings & Accepted Residual Risks

- **No Critical or High Findings Remaining**.
- **Residual Risk 1 (Code Signing)**: Build environment lacks an Authenticode certificate; installer `.exe` is unsigned.
- **Residual Risk 2 (OS Clipboard History)**: Windows Clipboard History (`Win+V`) is managed by the OS; KeyManager documents best-effort clearing.
- **Residual Risk 3 (Windows Runtime Verification)**: Automated unit/integration tests and cross-compilation succeeded on Debian Linux (`cargo-xwin` + `makensis`); interactive GUI launch and NSIS install/uninstall execution on a physical Windows 10/11 host remain pending Windows target testing.
