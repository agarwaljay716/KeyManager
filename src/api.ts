import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AppPreferences,
  BackupVerificationResult,
  CredentialInput,
  CredentialView,
  GeneratedPasswordResult,
  KeyManagerBackendError,
  PasswordGeneratorOptions,
  PasswordStrength,
  SecurityReport,
  VaultStatus,
} from "./types";

export function formatError(err: unknown): string {
  if (typeof err === "string") return err;
  if (err && typeof err === "object") {
    const e = err as KeyManagerBackendError;
    if (e.message) return e.message;
  }
  return "An unexpected error occurred.";
}

export const api = {
  getVaultStatus: () => invoke<VaultStatus>("get_vault_status"),

  initializeVault: (masterPassword: string, confirmPassword: string) =>
    invoke<VaultStatus>("initialize_vault", {
      masterPassword,
      confirmPassword,
    }),

  unlockVault: (masterPassword: string) =>
    invoke<VaultStatus>("unlock_vault", { masterPassword }),

  lockVault: () => invoke<VaultStatus>("lock_vault"),

  touchActivity: () => invoke<void>("touch_activity"),

  changeMasterPassword: (
    currentPassword: string,
    newPassword: string,
    confirmNewPassword: string
  ) =>
    invoke<void>("change_master_password", {
      currentPassword,
      newPassword,
      confirmNewPassword,
    }),

  listCredentials: () => invoke<CredentialView[]>("list_credentials"),

  addCredential: (input: CredentialInput) =>
    invoke<CredentialView>("add_credential", { input }),

  updateCredential: (id: string, input: CredentialInput) =>
    invoke<CredentialView>("update_credential", { id, input }),

  toggleFavorite: (id: string) =>
    invoke<CredentialView>("toggle_favorite", { id }),

  deleteCredential: (id: string) => invoke<void>("delete_credential", { id }),

  generatePassword: (options: PasswordGeneratorOptions) =>
    invoke<GeneratedPasswordResult>("generate_password_cmd", { options }),

  evaluatePasswordStrength: (password: string) =>
    invoke<PasswordStrength>("evaluate_password_strength_cmd", { password }),

  analyzeSecurity: () => invoke<SecurityReport>("analyze_security"),

  exportEncryptedBackup: (destPath: string) =>
    invoke<BackupVerificationResult>("export_encrypted_backup", { destPath }),

  verifyEncryptedBackup: (backupPath: string, backupMasterPassword: string) =>
    invoke<BackupVerificationResult>("verify_encrypted_backup", {
      backupPath,
      backupMasterPassword,
    }),

  restoreEncryptedBackup: (
    backupPath: string,
    backupMasterPassword: string,
    overwriteConfirmed: boolean
  ) =>
    invoke<VaultStatus>("restore_encrypted_backup", {
      backupPath,
      backupMasterPassword,
      overwriteConfirmed,
    }),

  getPreferences: () => invoke<AppPreferences>("get_preferences"),

  updatePreferences: (preferences: AppPreferences) =>
    invoke<AppPreferences>("update_preferences", { preferences }),

  copySensitiveToClipboard: (
    entryId: string,
    field: "password" | "username" | "email"
  ) => invoke<number>("copy_sensitive_to_clipboard", { entryId, field }),

  copyGeneratedToClipboard: (value: string) =>
    invoke<number>("copy_generated_to_clipboard", { value }),

  clearClipboardNow: () => invoke<void>("clear_clipboard_now"),

  openExternalUrl: (url: string) => invoke<void>("open_external_url", { url }),

  pickBackupSavePath: async (): Promise<string | null> => {
    const res = await save({
      title: "Export Encrypted KeyManager Backup",
      defaultPath: `KeyManager_Backup_${new Date().toISOString().slice(0, 10)}.kmbak`,
      filters: [{ name: "KeyManager Encrypted Backup", extensions: ["kmbak"] }],
    });
    return res ?? null;
  },

  pickBackupOpenPath: async (): Promise<string | null> => {
    const res = await open({
      title: "Select Encrypted KeyManager Backup",
      multiple: false,
      directory: false,
      filters: [{ name: "KeyManager Encrypted Backup", extensions: ["kmbak"] }],
    });
    if (typeof res === "string") return res;
    return null;
  },
};
