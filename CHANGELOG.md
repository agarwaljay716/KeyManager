# Changelog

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
