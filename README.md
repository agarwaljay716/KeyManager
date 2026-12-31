# KeyManager v1.0.0

**KeyManager** is a secure, 100% offline Windows desktop password manager built with **Tauri 2**, **Rust**, **SQLite**, **React**, **TypeScript**, and **Tailwind CSS**.

## Core Capabilities

- **Completely Offline**: Zero cloud storage, zero synchronization servers, zero telemetry, zero analytics, and zero runtime HTTP client dependencies.
- **Strong Cryptography (Rust-Only)**:
  - **Argon2id** (`v0x13`, 64 MiB memory, 3 iterations, 1 lane, 32-byte random CSPRNG salt per vault) derives a 256-bit encryption key (`VaultKey`) kept strictly in Rust memory and zeroized on lock/drop.
  - **AES-256-GCM** encrypts every credential record and backup payload using a fresh 96-bit CSPRNG nonce (`OsRng`) per write with Associated Authenticated Data (AAD).
  - **SQLite Vault (`keymanager_vault.db`)**: Stores only versioned KDF metadata, encrypted verifier token, and encrypted credential blobs—zero plaintext usernames, URLs, notes, or passwords exist in database columns.
- **Credential Management**: Add, edit, delete, search (`Ctrl+K`), filter by category, sort alphabetically, star favorites, recently added view, reveal/hide passwords, guarded copy, and validated external URL launching (`http://` / `https://` only).
- **Cryptographic Password Generator (`Ctrl+G`)**: Configurable length (8–128), character class toggles, ambiguous character exclusion (`0 O 1 l I |`), unbiased rejection sampling over `OsRng`, entropy & strength estimation.
- **Security Center**: 100% local audit for weak, empty, reused, and duplicate passwords plus missing usernames/URLs.
- **Encrypted Backup & Restore (`.kmbak`)**: Versioned encrypted backups preserving KDF metadata, authenticated via AES-256-GCM before restoration, with explicit overwrite protection.
- **Automatic Vault Locking & Clipboard Security**: Manual lock (`Ctrl+L`), inactivity timeout (1/5/10/15/30 min), lock on exit, native Windows session lock (`WM_WTSSESSION_CHANGE`) and suspend (`WM_POWERBROADCAST`) hooks, plus best-effort SHA-256-matched clipboard auto-clear (default 30s).
- **Dark & Light Themes**: Deep charcoal dark theme with subtle sapphire blue accents and a crisp high-contrast light theme.

## Technology Stack

- **Desktop Shell & Backend**: Tauri 2, Rust (`argon2`, `aes-gcm`, `rand`, `zeroize`, `rusqlite` bundled SQLite, `windows-sys`)
- **Frontend**: React 19, TypeScript, Vite 6, Tailwind CSS 4, Lucide Icons

## Storage Location

On Windows, KeyManager stores its local encrypted vault at:
`%APPDATA%\com.keymanager.desktop\keymanager_vault.db`

Uninstalling KeyManager preserves your vault file by default unless you explicitly opt to delete application data during uninstallation.

## Installation (Windows 10/11 x64)

1. Download `KeyManager_1.0.0_x64-setup.exe` from the [v1.0.0 GitHub Release](https://github.com/agarwaljay716/KeyManager/releases/tag/v1.0.0).
2. (Recommended) Verify the SHA-256 checksum:
   ```powershell
   Get-FileHash .\KeyManager_1.0.0_x64-setup.exe -Algorithm SHA256
   ```
   Compare the output to the `SHA256SUMS.txt` value published with the release.
3. Run the installer and follow the NSIS setup prompts.
4. Launch **KeyManager** from the Start Menu.

**Note:** The installer is unsigned (no Authenticode certificate). Windows SmartScreen may show an "Unknown publisher" warning; verify the checksum before running.

## Build from source

See [`BUILD_INSTRUCTIONS.md`](BUILD_INSTRUCTIONS.md).

## Security

See [`SECURITY.md`](SECURITY.md) and [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md) for architecture, cryptography, limitations, and the internal security review. This project has not undergone an independent third-party security audit.
