# Installation Guide — KeyManager v1.0.0 (Windows x64)

## System Requirements

- **OS**: Windows 10 (64-bit, version 1809 or later) or Windows 11 (64-bit)
- **WebView2**: Microsoft Edge WebView2 Runtime (pre-installed on Windows 11 and modern Windows 10; downloaded automatically by the Tauri/NSIS bootstrapper if missing)
- **Internet**: Not required for everyday operation. KeyManager works 100% offline.

## Installing KeyManager

1. Verify the installer integrity against `SHA256SUMS.txt`:
   ```powershell
   Get-FileHash .\KeyManager_1.0.0_x64-setup.exe -Algorithm SHA256
   ```
2. Run `KeyManager_1.0.0_x64-setup.exe`.
   - *Note*: If no Authenticode certificate was applied, Windows SmartScreen may show "Windows protected your PC". Click **More info** → **Run anyway** only after verifying the SHA-256 checksum.
3. Choose Current User or All Users installation mode when prompted.
4. Launch **KeyManager** from the Start Menu or Desktop shortcut.

## First-Time Setup

1. On first launch, read the offline storage notice and click **Create Master Password**.
2. Enter a strong passphrase (at least 8 characters; 14+ recommended) and confirm it.
3. Check the confirmation box acknowledging that forgetting your master password cannot be bypassed without an encrypted `.kmbak` backup.
4. Your vault is created locally at `%APPDATA%\com.keymanager.desktop\keymanager_vault.db`.

## Backup & Reinstall

- Export regular encrypted `.kmbak` backups via **Backup & Restore → Export .kmbak Backup** and store them on external/offline media.
- Uninstalling KeyManager via **Settings → Apps** removes the application binaries and shortcuts while **preserving your `%APPDATA%\com.keymanager.desktop\` vault database** by default (unless you explicitly select "Delete app data").
- After reinstalling, you can either unlock your preserved local vault or restore from a `.kmbak` file directly from the Welcome/Unlock screen.

## Troubleshooting

- **"Incorrect master password"**: Master passwords are case-sensitive. Check Caps Lock and keyboard layout.
- **WebView2 missing**: If offline on an older Windows 10 build without Edge WebView2, install the Microsoft WebView2 Evergreen Standalone Installer first.
- **Clipboard History**: Disable Windows Clipboard History (`Settings → System → Clipboard → Clipboard history`) if you do not want Windows itself caching copied secrets.
