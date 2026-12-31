export interface KdfParams {
  algorithm: string;
  version: number;
  memory_kib: number;
  iterations: number;
  parallelism: number;
}

export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  vault_path: string;
  entry_count: number;
  format_version: number | null;
  kdf_params: KdfParams | null;
  app_version: string;
}

export interface CredentialView {
  id: string;
  site_name: string;
  url: string;
  username: string;
  email: string;
  password: string;
  category: string;
  notes: string;
  favorite: boolean;
  created_at: string;
  updated_at: string;
}

export interface CredentialInput {
  site_name: string;
  url: string;
  username: string;
  email: string;
  password: string;
  category: string;
  notes: string;
  favorite: boolean;
}

export interface AppPreferences {
  theme: "dark" | "light";
  auto_lock_minutes: 1 | 5 | 10 | 15 | 30;
  clipboard_timeout_seconds: number;
  lock_on_exit: boolean;
  lock_on_system_lock: boolean;
  lock_on_suspend: boolean;
}

export interface PasswordGeneratorOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  exclude_ambiguous: boolean;
}

export interface PasswordStrength {
  score: number;
  label: string;
  entropy_bits: number;
  feedback: string[];
}

export interface GeneratedPasswordResult {
  password: string;
  strength: PasswordStrength;
}

export interface SecurityFinding {
  entry_id: string;
  site_name: string;
  category: string;
  issues: string[];
  severity: "high" | "medium" | "low";
}

export interface SecurityReport {
  total_credentials: number;
  weak_count: number;
  reused_count: number;
  duplicate_count: number;
  empty_password_count: number;
  missing_username_count: number;
  missing_url_count: number;
  attention_count: number;
  security_score: number;
  findings: SecurityFinding[];
}

export interface BackupVerificationResult {
  valid: boolean;
  format_version: number;
  vault_id: string;
  exported_at: string;
  entry_count: number;
  kdf: KdfParams;
}

export type NavSection =
  | "dashboard"
  | "all"
  | "favorites"
  | "categories"
  | "recent"
  | "generator"
  | "security"
  | "backup"
  | "settings";

export interface ToastMessage {
  id: string;
  type: "success" | "error" | "info";
  text: string;
}

export interface KeyManagerBackendError {
  code?: string;
  message?: string;
}
