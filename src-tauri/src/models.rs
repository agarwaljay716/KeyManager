use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn zeroize_string(value: &mut String) {
    value.zeroize();
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub version: u32,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub unlocked: bool,
    pub vault_path: String,
    pub entry_count: usize,
    pub format_version: Option<u32>,
    pub kdf_params: Option<KdfParams>,
    pub app_version: String,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredentialPayload {
    pub site_name: String,
    pub url: String,
    pub username: String,
    pub email: String,
    pub password: String,
    pub category: String,
    pub notes: String,
    pub favorite: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialView {
    pub id: String,
    pub site_name: String,
    pub url: String,
    pub username: String,
    pub email: String,
    pub password: String,
    pub category: String,
    pub notes: String,
    pub favorite: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl Drop for CredentialView {
    fn drop(&mut self) {
        // Best-effort zeroization of plaintext copies returned to the frontend.
        zeroize_string(&mut self.url);
        zeroize_string(&mut self.username);
        zeroize_string(&mut self.email);
        zeroize_string(&mut self.password);
        zeroize_string(&mut self.notes);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialInput {
    pub site_name: String,
    pub url: String,
    pub username: String,
    pub email: String,
    pub password: String,
    pub category: String,
    pub notes: String,
    pub favorite: bool,
}

impl Drop for CredentialInput {
    fn drop(&mut self) {
        zeroize_string(&mut self.site_name);
        zeroize_string(&mut self.url);
        zeroize_string(&mut self.username);
        zeroize_string(&mut self.email);
        zeroize_string(&mut self.password);
        zeroize_string(&mut self.category);
        zeroize_string(&mut self.notes);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPreferences {
    pub theme: String,
    pub auto_lock_minutes: u32,
    pub clipboard_timeout_seconds: u32,
    pub lock_on_exit: bool,
    pub lock_on_system_lock: bool,
    pub lock_on_suspend: bool,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            theme: "dark".to_string(),
            auto_lock_minutes: 5,
            clipboard_timeout_seconds: 30,
            lock_on_exit: true,
            lock_on_system_lock: true,
            lock_on_suspend: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordGeneratorOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordStrength {
    pub score: u8,
    pub label: String,
    pub entropy_bits: f64,
    pub feedback: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedPasswordResult {
    pub password: String,
    pub strength: PasswordStrength,
}

impl Drop for GeneratedPasswordResult {
    fn drop(&mut self) {
        zeroize_string(&mut self.password);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub entry_id: String,
    pub site_name: String,
    pub category: String,
    pub issues: Vec<String>,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub total_credentials: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub duplicate_count: usize,
    pub empty_password_count: usize,
    pub missing_username_count: usize,
    pub missing_url_count: usize,
    pub attention_count: usize,
    pub security_score: u8,
    pub findings: Vec<SecurityFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupFile {
    /// 1 = legacy v1 backup (key derived directly from master password + `salt_b64`),
    /// 2 = current backup format (independent random backup salt + vault KDF metadata).
    pub format_version: u32,
    pub app: String,
    pub vault_id: String,
    pub exported_at: String,
    pub entry_count: usize,
    /// KDF parameters applied to the backup encryption key (v2) or master password (v1).
    pub kdf: KdfParams,
    /// Fresh random salt generated for this backup file.
    pub salt_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_kdf: Option<KdfParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_salt_b64: Option<String>,
    pub payload_nonce_b64: String,
    pub payload_ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupVerificationResult {
    pub valid: bool,
    pub format_version: u32,
    pub vault_id: String,
    pub exported_at: String,
    pub entry_count: usize,
    pub kdf: KdfParams,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct BackupPayloadBundle {
    pub vault_id: String,
    pub entries: Vec<BackupCredentialRecord>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct BackupCredentialRecord {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub payload: CredentialPayload,
}
