import type {
  AppPreferences,
  BackupVerificationResult,
  CredentialView,
  VaultStatus,
} from "../types";

export const defaultKdf = {
  algorithm: "Argon2id",
  version: 19,
  memory_kib: 65536,
  iterations: 3,
  parallelism: 1,
};

export const defaultPreferences: AppPreferences = {
  theme: "dark",
  auto_lock_minutes: 5,
  clipboard_timeout_seconds: 30,
  lock_on_exit: true,
  lock_on_system_lock: true,
  lock_on_suspend: true,
};

export const lockedStatus = (overrides: Partial<VaultStatus> = {}): VaultStatus => ({
  initialized: true,
  unlocked: false,
  vault_path: "C:\\Users\\test\\AppData\\Roaming\\com.keymanager.desktop\\keymanager_vault.db",
  entry_count: 0,
  format_version: 1,
  kdf_params: defaultKdf,
  app_version: "1.1.0",
  ...overrides,
});

export const unlockedStatus = (overrides: Partial<VaultStatus> = {}): VaultStatus => ({
  ...lockedStatus(),
  unlocked: true,
  ...overrides,
});

export const uninitializedStatus = (): VaultStatus => ({
  ...lockedStatus(),
  initialized: false,
  format_version: null,
  kdf_params: null,
});

export const makeCredential = (
  overrides: Partial<CredentialView> = {}
): CredentialView => ({
  id: "id-1",
  site_name: "GitHub",
  url: "https://github.com",
  username: "octocat",
  email: "octo@example.com",
  password: "SuperSecret#123",
  category: "Work",
  notes: "personal note",
  favorite: false,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  ...overrides,
});

export const backupResult = (
  overrides: Partial<BackupVerificationResult> = {}
): BackupVerificationResult => ({
  valid: true,
  format_version: 2,
  vault_id: "11111111-1111-4111-8111-111111111111",
  exported_at: "2026-01-01T00:00:00Z",
  entry_count: 2,
  kdf: defaultKdf,
  ...overrides,
});

type Listener = (event: { payload: unknown }) => void;

export interface MockBackendOptions {
  status?: VaultStatus;
  preferences?: AppPreferences;
  credentials?: CredentialView[];
}

/**
 * In-memory fake of the Tauri command surface used by App tests.
 * Each test can override individual command handlers via `overrides`.
 */
export class MockBackend {
  status: VaultStatus;
  preferences: AppPreferences;
  credentials: CredentialView[];
  listeners = new Map<string, Set<Listener>>();
  calls: Array<{ cmd: string; args: Record<string, unknown> | undefined }> = [];
  overrides: Record<string, (args: Record<string, unknown> | undefined) => unknown | Promise<unknown>> = {};

  constructor(options: MockBackendOptions = {}) {
    this.status = options.status ?? unlockedStatus();
    this.preferences = options.preferences ?? { ...defaultPreferences };
    this.credentials = options.credentials ?? [];
  }

  emit(event: string, payload?: unknown) {
    const set = this.listeners.get(event);
    if (!set) return;
    for (const cb of [...set]) {
      cb({ payload });
    }
  }

  listenerCount(event: string) {
    return this.listeners.get(event)?.size ?? 0;
  }

  async invoke(cmd: string, args?: Record<string, unknown>): Promise<unknown> {
    this.calls.push({ cmd, args });
    if (this.overrides[cmd]) {
      return await this.overrides[cmd](args);
    }
    switch (cmd) {
      case "get_vault_status":
        return { ...this.status };
      case "get_preferences":
        return { ...this.preferences };
      case "initialize_vault":
        this.status = { ...unlockedStatus(), initialized: true };
        return { ...this.status };
      case "unlock_vault":
        this.status = { ...this.status, unlocked: true };
        return { ...this.status };
      case "lock_vault":
        this.status = { ...this.status, unlocked: false };
        // Backend emits vault-locked for manual lock too; callers also handle return value.
        queueMicrotask(() => this.emit("vault-locked", "manual"));
        return { ...this.status };
      case "touch_activity":
        return undefined;
      case "list_credentials":
        return this.credentials.map((c) => ({ ...c }));
      case "analyze_security":
        return {
          total_credentials: this.credentials.length,
          weak_count: 0,
          reused_count: 0,
          duplicate_count: 0,
          empty_password_count: 0,
          missing_username_count: 0,
          missing_url_count: 0,
          attention_count: 0,
          security_score: 100,
          findings: [],
        };
      case "add_credential": {
        const input = args?.input as Record<string, unknown>;
        const created = makeCredential({
          id: `id-${this.credentials.length + 1}`,
          ...(input as Partial<CredentialView>),
        });
        this.credentials = [...this.credentials, created];
        this.status = { ...this.status, entry_count: this.credentials.length };
        return { ...created };
      }
      case "update_credential": {
        const id = args?.id as string;
        const input = args?.input as Record<string, unknown>;
        const existing = this.credentials.find((c) => c.id === id);
        if (!existing) throw { code: "VALIDATION_ERROR", message: "Credential entry not found." };
        const updated = { ...existing, ...(input as Partial<CredentialView>), id };
        this.credentials = this.credentials.map((c) => (c.id === id ? updated : c));
        return { ...updated };
      }
      case "toggle_favorite": {
        const id = args?.id as string;
        const existing = this.credentials.find((c) => c.id === id);
        if (!existing) throw { code: "VALIDATION_ERROR", message: "Credential entry not found." };
        const updated = { ...existing, favorite: !existing.favorite };
        this.credentials = this.credentials.map((c) => (c.id === id ? updated : c));
        return { ...updated };
      }
      case "delete_credential": {
        const id = args?.id as string;
        this.credentials = this.credentials.filter((c) => c.id !== id);
        this.status = { ...this.status, entry_count: this.credentials.length };
        return undefined;
      }
      case "generate_password_cmd": {
        const options = args?.options as { length?: number } | undefined;
        const length = options?.length ?? 20;
        const password = "Ab3$".repeat(Math.ceil(length / 4)).slice(0, length);
        return {
          password,
          strength: { score: 4, label: "Very Strong", entropy_bits: 120, feedback: [] },
        };
      }
      case "evaluate_password_strength_cmd":
        return { score: 3, label: "Strong", entropy_bits: 80, feedback: [] };
      case "copy_sensitive_to_clipboard":
      case "copy_generated_to_clipboard":
        return 30;
      case "clear_clipboard_now":
        this.emit("clipboard-cleared", true);
        return undefined;
      case "export_encrypted_backup":
        return backupResult({ entry_count: this.credentials.length });
      case "verify_encrypted_backup":
        return backupResult({ entry_count: 2 });
      case "restore_encrypted_backup": {
        this.status = { ...this.status, unlocked: true, initialized: true, entry_count: 2 };
        this.credentials = [
          makeCredential({ id: "restored-1", site_name: "RestoredSite" }),
          makeCredential({ id: "restored-2", site_name: "RestoredMail" }),
        ];
        return { ...this.status };
      }
      case "change_master_password":
        return undefined;
      case "update_preferences": {
        this.preferences = args?.preferences as AppPreferences;
        return { ...this.preferences };
      }
      case "open_external_url":
        return undefined;
      default:
        throw new Error(`Unhandled mock command: ${cmd}`);
    }
  }
}

export interface MockDialogResults {
  open?: string | string[] | null;
  save?: string | null;
}

export const mockDialog: MockDialogResults = {};
