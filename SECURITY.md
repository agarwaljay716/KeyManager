# Security Architecture & Policy — KeyManager v1.0.0

## Cryptographic Design

### 1. Key Derivation (Argon2id)
- **Algorithm**: `argon2id` (Version `0x13` / `19`)
- **Default Parameters**:
  - Memory: `65536 KiB` (64 MiB)
  - Iterations: `3`
  - Parallelism: `1`
  - Salt: `32 bytes` generated per vault via `rand::rngs::OsRng`
  - Output Key: `256-bit` (`32 bytes`)
- **Parameter Validation**: Before deriving keys from any vault or `.kmbak` backup file, KeyManager enforces strict security floors (`memory_kib >= 19456`, `iterations >= 2`, `parallelism >= 1`) and DoS ceilings (`memory_kib <= 1048576`, `iterations <= 20`, `parallelism <= 16`). Silent parameter downgrades are rejected.

### 2. Authenticated Encryption (AES-256-GCM)
- **Cipher**: `AES-256-GCM` (`aes-gcm` crate)
- **Nonces**: Fresh `12-byte` (`96-bit`) random nonce generated via `OsRng` for every encryption operation (vault verifier, credential create/update, favorite toggle, master password rotation, and backup export).
- **Associated Authenticated Data (AAD)**:
  - Vault verifier: `km:v1:verifier`
  - Credential rows: `km:v1:cred:<uuid>` (prevents row swapping across IDs)
  - Encrypted backups: `km:v1:backup`
- **Tamper Resistance**: Any modification to ciphertext, nonce, authentication tag, or AAD fails GCM authentication and returns zero plaintext.

### 3. Key Lifecycle & Memory Hygiene
- The derived `VaultKey` is wrapped in `Zeroize` + `ZeroizeOnDrop` inside Rust `AppState`.
- Keys are never returned to React/JavaScript, never serialized to JSON, never logged, and never persisted to disk.
- Locking the vault (manually, via inactivity timeout, exit, Windows session lock, or suspend) drops and zeroizes `VaultKey` in Rust and clears decrypted state in React.
- Every backend Tauri command touching credentials independently checks `require_unlocked()` in Rust.

### 4. Hardening & Isolation
- **Content Security Policy (CSP)**: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'`
- **Capabilities**: Minimal Tauri 2 permissions (`core:default`, `dialog:allow-open`, `dialog:allow-save`, `clipboard-manager:allow-read-text`, `clipboard-manager:allow-write-text`). No arbitrary shell execution or arbitrary filesystem access.
- **URL Launching**: `open_external_url` strictly rejects non-`http://` / `https://` schemes (blocking `file:`, `javascript:`, `data:`, etc.).

## Known Security Limitations

1. **Master Password Recovery**: There is no password reset or hidden recovery key bypass. Forgetting the master password renders the vault unrecoverable unless you hold a valid `.kmbak` backup and know its passphrase.
2. **Clipboard Clearing is Best-Effort**: KeyManager computes a SHA-256 hash of copied secrets and clears the system clipboard after the configured timeout *only if* the current clipboard text still matches that hash. However, OS-level features such as **Windows Clipboard History (`Win+V`)** or third-party clipboard managers may retain copied items outside KeyManager's control.
3. **Frontend Memory Lifetime**: While the vault is unlocked, decrypted credential views are held in WebView2 JavaScript memory for display and cleared on lock.
4. **Code Signing**: The distributed `.exe` installer is unsigned unless signed with a valid code-signing certificate prior to distribution. Windows SmartScreen may display an "Unknown Publisher" prompt for unsigned installers.
