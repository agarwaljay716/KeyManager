# Installation Guide — KeyManager v1.1.0 (Windows x64)

## System Requirements

- **OS**: Windows 10 (64-bit, version 1809 or later) or Windows 11 (64-bit)
- **Architecture**: x64 (`x86_64`)
- **WebView2**: Microsoft Edge WebView2 Runtime (pre-installed on Windows 11
  and modern Windows 10; downloaded by the Tauri/NSIS bootstrapper if missing)
- **Internet**: Not required for everyday operation. KeyManager works 100%
  offline; the internet is only needed to download the installer/updates.

## Installing KeyManager

1. Download the installer `KeyManager_1.1.0_x64-setup.exe` and
   `SHA256SUMS.txt` from the same GitHub Release.
2. Verify the installer SHA-256 hash matches `SHA256SUMS.txt`:
   ```powershell
   Get-FileHash .\KeyManager_1.1.0_x64-setup.exe -Algorithm SHA256
   Get-Content .\SHA256SUMS.txt
   ```
   The hash (case-insensitive) must equal the value in `SHA256SUMS.txt`.
3. Run `KeyManager_1.1.0_x64-setup.exe`.
   - **Code signing**: the installer is **not code-signed** (no Authenticode
     certificate is available). Windows SmartScreen may show “Windows protected
     your PC” / “Unknown Publisher”. Click **More info → Run anyway** only
     after verifying the SHA-256 checksum.
4. Choose Current User or All Users installation mode when prompted.
5. Launch **KeyManager** from the Start Menu or Desktop shortcut.

The installer is produced and tested by the repository’s GitHub Actions
workflow on `windows-latest`; it is an unsigned NSIS installer. Automating an
interactive install/uninstall on a physical Windows 10/11 x64 host remains a
recommended release smoke test.

## Upgrading from v1.0.0

- Install v1.1.0 over v1.0.0 normally. The database schema and vault format are
  compatible; existing credentials and preferences are preserved.
- **Backup compatibility**: v1.1.0 exports the new authenticated backup format
  v2 and can still verify/restore legacy v1 backups. **v1.0.0 cannot read v2
  backups.** Keep backups you may need for older installations until all
  installations are upgraded, then export fresh v2 backups.

## First-Time Setup

1. On first launch, read the offline storage notice and click
   **Create Master Password**.
2. Enter a strong passphrase (at least 8 characters; a long unique passphrase of
   14+ characters is recommended) and confirm it.
3. Check the confirmation box acknowledging that forgetting your master
   password cannot be bypassed without a valid `.kmbak` backup and its password.
4. Your vault is created locally at
   `%APPDATA%\com.keymanager.desktop\keymanager_vault.db`.

## Backup & Reinstall

- Export regular encrypted `.kmbak` backups via
  **Backup & Restore → Export .kmbak Backup**, verify the backup can be
  restored, and store copies on separate offline media.
- Backups are encrypted with your master password and v2 format binds metadata
  into AES-GCM authentication. There is **no password recovery**.
- Uninstalling KeyManager via **Settings → Apps** removes the application
  binaries and shortcuts while **preserving your
  `%APPDATA%\com.keymanager.desktop\` vault database** by default (unless you
  explicitly select “Delete app data”).
- After reinstalling, either unlock your preserved local vault or restore from a
  `.kmbak` file from the Welcome/Unlock screen.

## Troubleshooting

- **“Incorrect master password”**: Master passwords are case-sensitive. Check
  Caps Lock and keyboard layout. After three failed attempts the app applies a
  short progressive delay (up to 2 seconds in memory); restarting the app resets
  that delay.
- **WebView2 missing**: If offline on an older Windows 10 build without Edge
  WebView2, install the Microsoft WebView2 Evergreen Standalone Installer first.
- **Clipboard History**: Disable Windows Clipboard History
  (`Settings → System → Clipboard → Clipboard history`) and cloud clipboard sync
  if you do not want Windows itself caching copied secrets. KeyManager’s
  clipboard clearing is best-effort.
- **Corrupted vault file**: If KeyManager reports the database is corrupted or
  not a valid vault, restore from a valid `.kmbak` backup. Keep regular backups.
