use crate::crypto::{
    decrypt_aes_gcm, default_kdf_params, derive_key, encrypt_aes_gcm, generate_salt, sha256_bytes,
    validate_kdf_params, VaultKey, NONCE_LEN, SALT_LEN, VAULT_FORMAT_VERSION,
};
use crate::error::KeyManagerError;
use crate::models::{
    AppPreferences, BackupCredentialRecord, BackupPayloadBundle, BackupVerificationResult,
    CredentialInput, CredentialPayload, CredentialView, EncryptedBackupFile, KdfParams,
    SecurityReport, VaultStatus,
};
use crate::security_center::analyze_credentials;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

const VERIFIER_AAD: &[u8] = b"km:v1:verifier";
const BACKUP_AAD: &[u8] = b"km:v1:backup";
const VERIFIER_MAGIC: &str = "KEYMANAGER_VAULT_V1_VERIFIED";

#[derive(Clone)]
pub struct ClipboardGuard {
    pub expected_sha256: [u8; 32],
    pub generation: u64,
}

struct VaultMetaRow {
    format_version: u32,
    vault_id: String,
    kdf: KdfParams,
    salt: Vec<u8>,
    verifier_nonce: Vec<u8>,
    verifier_ciphertext: Vec<u8>,
}

pub struct VaultManager {
    db_path: PathBuf,
    unlocked_key: Option<VaultKey>,
    vault_id: Option<String>,
    last_activity: Instant,
    preferences: AppPreferences,
    clipboard_guard: Option<ClipboardGuard>,
    clipboard_generation: u64,
}

impl VaultManager {
    pub fn open_at(db_path: PathBuf) -> Result<Self, KeyManagerError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let conn = open_sqlite(&db_path)?;
        ensure_schema(&conn)?;
        let preferences = load_preferences(&conn).unwrap_or_default();

        Ok(Self {
            db_path,
            unlocked_key: None,
            vault_id: None,
            last_activity: Instant::now(),
            preferences,
            clipboard_guard: None,
            clipboard_generation: 0,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked_key.is_some()
    }

    pub fn preferences(&self) -> AppPreferences {
        self.preferences.clone()
    }

    pub fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn should_auto_lock(&self) -> bool {
        if !self.is_unlocked() {
            return false;
        }
        let mins = self.preferences.auto_lock_minutes;
        if mins == 0 {
            return false;
        }
        self.last_activity.elapsed() >= Duration::from_secs((mins as u64) * 60)
    }

    pub fn lock(&mut self) {
        // Drops VaultKey, triggering ZeroizeOnDrop.
        self.unlocked_key = None;
        self.vault_id = None;
    }

    pub fn register_clipboard_copy(&mut self, value: &str) -> u64 {
        self.clipboard_generation = self.clipboard_generation.wrapping_add(1);
        let gen = self.clipboard_generation;
        self.clipboard_guard = Some(ClipboardGuard {
            expected_sha256: sha256_bytes(value.as_bytes()),
            generation: gen,
        });
        gen
    }

    pub fn take_clipboard_guard_if_matches(
        &mut self,
        generation: Option<u64>,
    ) -> Option<ClipboardGuard> {
        let guard = self.clipboard_guard.as_ref()?;
        if let Some(expected_gen) = generation {
            if guard.generation != expected_gen {
                return None;
            }
        }
        self.clipboard_guard.take()
    }

    fn require_unlocked_with_conn(&mut self) -> Result<(&VaultKey, Connection), KeyManagerError> {
        if self.unlocked_key.is_none() {
            return Err(KeyManagerError::locked());
        }
        self.touch_activity();
        let conn = open_sqlite(&self.db_path)?;
        let key = self
            .unlocked_key
            .as_ref()
            .ok_or_else(KeyManagerError::locked)?;
        Ok((key, conn))
    }

    fn require_unlocked(&mut self) -> Result<&VaultKey, KeyManagerError> {
        if self.unlocked_key.is_none() {
            return Err(KeyManagerError::locked());
        }
        self.touch_activity();
        self.unlocked_key
            .as_ref()
            .ok_or_else(KeyManagerError::locked)
    }

    pub fn status(&self) -> Result<VaultStatus, KeyManagerError> {
        let conn = open_sqlite(&self.db_path)?;
        let meta = read_vault_meta(&conn)?;
        let entry_count: usize = conn
            .query_row("SELECT COUNT(*) FROM credentials", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(0)
            .max(0) as usize;

        Ok(VaultStatus {
            initialized: meta.is_some(),
            unlocked: self.is_unlocked(),
            vault_path: self.db_path.display().to_string(),
            entry_count,
            format_version: meta.as_ref().map(|m| m.format_version),
            kdf_params: meta.map(|m| m.kdf),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
        })
    }

    pub fn initialize_vault(
        &mut self,
        master_password: &str,
        confirm_password: &str,
    ) -> Result<VaultStatus, KeyManagerError> {
        if master_password.len() < 8 {
            return Err(KeyManagerError::validation(
                "Master password must be at least 8 characters long.",
            ));
        }
        if master_password != confirm_password {
            return Err(KeyManagerError::validation(
                "Master password and confirmation do not match.",
            ));
        }

        let mut conn = open_sqlite(&self.db_path)?;
        if read_vault_meta(&conn)?.is_some() {
            return Err(KeyManagerError::validation(
                "Vault is already initialized. Unlock with your master password or restore from backup.",
            ));
        }

        let kdf = default_kdf_params();
        let salt = generate_salt();
        let key = derive_key(master_password, &salt, &kdf)?;
        let vault_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();

        let verifier_plain = format!("{}:{}", VERIFIER_MAGIC, vault_id);
        let (verifier_nonce, verifier_ciphertext) =
            encrypt_aes_gcm(&key, verifier_plain.as_bytes(), VERIFIER_AAD)?;

        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO vault_meta (
                id, format_version, vault_id, kdf_algorithm, kdf_version,
                kdf_memory_kib, kdf_iterations, kdf_parallelism, salt,
                verifier_nonce, verifier_ciphertext, created_at, updated_at
            ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                VAULT_FORMAT_VERSION,
                &vault_id,
                &kdf.algorithm,
                kdf.version,
                kdf.memory_kib,
                kdf.iterations,
                kdf.parallelism,
                salt.as_slice(),
                verifier_nonce.as_slice(),
                verifier_ciphertext.as_slice(),
                &now,
                &now
            ],
        )?;
        tx.commit()?;

        self.unlocked_key = Some(key);
        self.vault_id = Some(vault_id);
        self.touch_activity();

        self.status()
    }

    pub fn unlock_vault(&mut self, master_password: &str) -> Result<VaultStatus, KeyManagerError> {
        if master_password.is_empty() {
            return Err(KeyManagerError::validation(
                "Enter your master password to unlock the vault.",
            ));
        }

        let conn = open_sqlite(&self.db_path)?;
        let meta = read_vault_meta(&conn)?
            .ok_or_else(|| KeyManagerError::validation("No vault has been initialized yet."))?;

        validate_vault_meta(&meta)?;

        let key = derive_key(master_password, &meta.salt, &meta.kdf)?;
        let decrypted = decrypt_aes_gcm(
            &key,
            &meta.verifier_nonce,
            &meta.verifier_ciphertext,
            VERIFIER_AAD,
        )?;

        let expected = format!("{}:{}", VERIFIER_MAGIC, meta.vault_id);
        let actual = std::str::from_utf8(&decrypted)
            .map_err(|_| KeyManagerError::invalid_password())?;
        if actual != expected {
            return Err(KeyManagerError::invalid_password());
        }

        self.unlocked_key = Some(key);
        self.vault_id = Some(meta.vault_id);
        self.touch_activity();

        self.status()
    }

    pub fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
        confirm_new_password: &str,
    ) -> Result<(), KeyManagerError> {
        if self.unlocked_key.is_none() {
            return Err(KeyManagerError::locked());
        }
        if new_password.len() < 8 {
            return Err(KeyManagerError::validation(
                "New master password must be at least 8 characters long.",
            ));
        }
        if new_password != confirm_new_password {
            return Err(KeyManagerError::validation(
                "New master password and confirmation do not match.",
            ));
        }

        let mut conn = open_sqlite(&self.db_path)?;
        let meta = read_vault_meta(&conn)?
            .ok_or_else(|| KeyManagerError::validation("Vault is not initialized."))?;
        validate_vault_meta(&meta)?;

        // Independently verify current master password before re-keying.
        let current_key = derive_key(current_password, &meta.salt, &meta.kdf)?;
        let verifier_plain = decrypt_aes_gcm(
            &current_key,
            &meta.verifier_nonce,
            &meta.verifier_ciphertext,
            VERIFIER_AAD,
        )?;
        let expected = format!("{}:{}", VERIFIER_MAGIC, meta.vault_id);
        if std::str::from_utf8(&verifier_plain).ok() != Some(expected.as_str()) {
            return Err(KeyManagerError::invalid_password());
        }

        // Decrypt all records using current key.
        let records = read_all_encrypted_rows(&conn)?;
        let mut decrypted_records = Vec::with_capacity(records.len());
        for (id, nonce, ciphertext, created_at, updated_at) in records {
            let aad = credential_aad(&id);
            let plain = decrypt_aes_gcm(&current_key, &nonce, &ciphertext, &aad)?;
            let payload: CredentialPayload = serde_json::from_slice(&plain)
                .map_err(|_| KeyManagerError::crypto("Corrupted credential payload."))?;
            decrypted_records.push((id, payload, created_at, updated_at));
        }

        // Derive new key with fresh random salt & default strong Argon2id params.
        let new_kdf = default_kdf_params();
        let new_salt = generate_salt();
        let new_key = derive_key(new_password, &new_salt, &new_kdf)?;
        let (new_verifier_nonce, new_verifier_ct) =
            encrypt_aes_gcm(&new_key, expected.as_bytes(), VERIFIER_AAD)?;

        let now = Utc::now().to_rfc3339();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE vault_meta SET
                format_version = ?1, kdf_algorithm = ?2, kdf_version = ?3,
                kdf_memory_kib = ?4, kdf_iterations = ?5, kdf_parallelism = ?6,
                salt = ?7, verifier_nonce = ?8, verifier_ciphertext = ?9, updated_at = ?10
             WHERE id = 1",
            params![
                VAULT_FORMAT_VERSION,
                &new_kdf.algorithm,
                new_kdf.version,
                new_kdf.memory_kib,
                new_kdf.iterations,
                new_kdf.parallelism,
                new_salt.as_slice(),
                new_verifier_nonce.as_slice(),
                new_verifier_ct.as_slice(),
                &now
            ],
        )?;

        for (id, payload, _, _) in &decrypted_records {
            let aad = credential_aad(id);
            let plain_bytes = Zeroizing::new(
                serde_json::to_vec(payload)
                    .map_err(|_| KeyManagerError::crypto("Serialization error."))?,
            );
            let (nonce, ciphertext) = encrypt_aes_gcm(&new_key, &plain_bytes, &aad)?;
            tx.execute(
                "UPDATE credentials SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
                params![nonce.as_slice(), ciphertext.as_slice(), id],
            )?;
        }

        tx.commit()?;
        self.unlocked_key = Some(new_key);
        self.touch_activity();
        Ok(())
    }

    pub fn list_credentials(&mut self) -> Result<Vec<CredentialView>, KeyManagerError> {
        let (key, conn) = self.require_unlocked_with_conn()?;
        let rows = read_all_encrypted_rows(&conn)?;

        let mut views = Vec::with_capacity(rows.len());
        for (id, nonce, ciphertext, created_at, updated_at) in rows {
            let aad = credential_aad(&id);
            let plain = decrypt_aes_gcm(key, &nonce, &ciphertext, &aad)?;
            let payload: CredentialPayload = serde_json::from_slice(&plain)
                .map_err(|_| KeyManagerError::crypto("Failed to parse decrypted credential."))?;

            views.push(CredentialView {
                id,
                site_name: payload.site_name.clone(),
                url: payload.url.clone(),
                username: payload.username.clone(),
                email: payload.email.clone(),
                password: payload.password.clone(),
                category: payload.category.clone(),
                notes: payload.notes.clone(),
                favorite: payload.favorite,
                created_at,
                updated_at,
            });
        }

        views.sort_by(|a, b| {
            a.site_name
                .to_ascii_lowercase()
                .cmp(&b.site_name.to_ascii_lowercase())
        });

        Ok(views)
    }

    pub fn add_credential(
        &mut self,
        input: CredentialInput,
    ) -> Result<CredentialView, KeyManagerError> {
        validate_credential_input(&input)?;
        let key = self.require_unlocked()?;

        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let payload = payload_from_input(input);
        let aad = credential_aad(&id);
        let plain_bytes = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|_| KeyManagerError::crypto("Failed to serialize credential."))?,
        );
        let (nonce, ciphertext) = encrypt_aes_gcm(key, &plain_bytes, &aad)?;

        let mut conn = open_sqlite(&self.db_path)?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO credentials (id, nonce, ciphertext, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&id, nonce.as_slice(), ciphertext.as_slice(), &now, &now],
        )?;
        tx.commit()?;

        Ok(CredentialView {
            id,
            site_name: payload.site_name.clone(),
            url: payload.url.clone(),
            username: payload.username.clone(),
            email: payload.email.clone(),
            password: payload.password.clone(),
            category: payload.category.clone(),
            notes: payload.notes.clone(),
            favorite: payload.favorite,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn update_credential(
        &mut self,
        id: &str,
        input: CredentialInput,
    ) -> Result<CredentialView, KeyManagerError> {
        validate_credential_input(&input)?;
        let (key, mut conn) = self.require_unlocked_with_conn()?;
        let existing_created: Option<String> = conn
            .query_row(
                "SELECT created_at FROM credentials WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;

        let created_at = existing_created
            .ok_or_else(|| KeyManagerError::validation("Credential entry not found."))?;
        let updated_at = Utc::now().to_rfc3339();

        let payload = payload_from_input(input);
        let aad = credential_aad(id);
        let plain_bytes = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|_| KeyManagerError::crypto("Failed to serialize credential."))?,
        );
        let (nonce, ciphertext) = encrypt_aes_gcm(key, &plain_bytes, &aad)?;

        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE credentials SET nonce = ?1, ciphertext = ?2, updated_at = ?3 WHERE id = ?4",
            params![nonce.as_slice(), ciphertext.as_slice(), &updated_at, id],
        )?;
        tx.commit()?;

        Ok(CredentialView {
            id: id.to_string(),
            site_name: payload.site_name.clone(),
            url: payload.url.clone(),
            username: payload.username.clone(),
            email: payload.email.clone(),
            password: payload.password.clone(),
            category: payload.category.clone(),
            notes: payload.notes.clone(),
            favorite: payload.favorite,
            created_at,
            updated_at,
        })
    }

    pub fn toggle_favorite(&mut self, id: &str) -> Result<CredentialView, KeyManagerError> {
        let (key, mut conn) = self.require_unlocked_with_conn()?;

        let row: Option<(Vec<u8>, Vec<u8>, String)> = conn
            .query_row(
                "SELECT nonce, ciphertext, created_at FROM credentials WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let (nonce, ciphertext, created_at) =
            row.ok_or_else(|| KeyManagerError::validation("Credential entry not found."))?;

        let aad = credential_aad(id);
        let plain = decrypt_aes_gcm(key, &nonce, &ciphertext, &aad)?;
        let mut payload: CredentialPayload = serde_json::from_slice(&plain)
            .map_err(|_| KeyManagerError::crypto("Corrupted credential payload."))?;

        payload.favorite = !payload.favorite;
        let updated_at = Utc::now().to_rfc3339();
        let plain_bytes = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|_| KeyManagerError::crypto("Failed to serialize credential."))?,
        );
        let (new_nonce, new_ct) = encrypt_aes_gcm(key, &plain_bytes, &aad)?;

        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE credentials SET nonce = ?1, ciphertext = ?2, updated_at = ?3 WHERE id = ?4",
            params![new_nonce.as_slice(), new_ct.as_slice(), &updated_at, id],
        )?;
        tx.commit()?;

        Ok(CredentialView {
            id: id.to_string(),
            site_name: payload.site_name.clone(),
            url: payload.url.clone(),
            username: payload.username.clone(),
            email: payload.email.clone(),
            password: payload.password.clone(),
            category: payload.category.clone(),
            notes: payload.notes.clone(),
            favorite: payload.favorite,
            created_at,
            updated_at,
        })
    }

    pub fn delete_credential(&mut self, id: &str) -> Result<(), KeyManagerError> {
        self.require_unlocked()?;
        let mut conn = open_sqlite(&self.db_path)?;
        let tx = conn.transaction()?;
        let affected = tx.execute("DELETE FROM credentials WHERE id = ?1", params![id])?;
        if affected == 0 {
            return Err(KeyManagerError::validation("Credential entry not found."));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn analyze_security(&mut self) -> Result<SecurityReport, KeyManagerError> {
        let credentials = self.list_credentials()?;
        Ok(analyze_credentials(&credentials))
    }

    pub fn export_encrypted_backup(&mut self, dest_path: &Path) -> Result<BackupVerificationResult, KeyManagerError> {
        let (key, conn) = self.require_unlocked_with_conn()?;
        let meta = read_vault_meta(&conn)?
            .ok_or_else(|| KeyManagerError::backup("Vault is not initialized."))?;
        validate_vault_meta(&meta)?;

        let rows = read_all_encrypted_rows(&conn)?;
        let mut entries = Vec::with_capacity(rows.len());
        for (id, nonce, ciphertext, created_at, updated_at) in rows {
            let aad = credential_aad(&id);
            let plain = decrypt_aes_gcm(key, &nonce, &ciphertext, &aad)?;
            let payload: CredentialPayload = serde_json::from_slice(&plain)
                .map_err(|_| KeyManagerError::crypto("Corrupted credential payload."))?;
            entries.push(BackupCredentialRecord {
                id,
                created_at,
                updated_at,
                payload,
            });
        }

        let bundle = BackupPayloadBundle {
            vault_id: meta.vault_id.clone(),
            entries,
        };
        let bundle_bytes = Zeroizing::new(
            serde_json::to_vec(&bundle)
                .map_err(|_| KeyManagerError::backup("Failed to serialize backup payload."))?,
        );
        let (payload_nonce, payload_ciphertext) =
            encrypt_aes_gcm(key, &bundle_bytes, BACKUP_AAD)?;

        let exported_at = Utc::now().to_rfc3339();
        let entry_count = bundle.entries.len();

        let backup = EncryptedBackupFile {
            format_version: VAULT_FORMAT_VERSION,
            app: "KeyManager".to_string(),
            vault_id: meta.vault_id.clone(),
            exported_at: exported_at.clone(),
            entry_count,
            kdf: meta.kdf.clone(),
            salt_b64: B64.encode(&meta.salt),
            payload_nonce_b64: B64.encode(payload_nonce),
            payload_ciphertext_b64: B64.encode(&payload_ciphertext),
        };

        let json = serde_json::to_string_pretty(&backup)
            .map_err(|_| KeyManagerError::backup("Failed to encode backup file."))?;
        atomic_write_file(dest_path, json.as_bytes())?;

        Ok(BackupVerificationResult {
            valid: true,
            format_version: backup.format_version,
            vault_id: backup.vault_id,
            exported_at,
            entry_count,
            kdf: backup.kdf,
        })
    }

    pub fn verify_encrypted_backup(
        &self,
        backup_path: &Path,
        backup_master_password: &str,
    ) -> Result<BackupVerificationResult, KeyManagerError> {
        let (backup, bundle) = read_and_authenticate_backup(backup_path, backup_master_password)?;
        Ok(BackupVerificationResult {
            valid: true,
            format_version: backup.format_version,
            vault_id: backup.vault_id,
            exported_at: backup.exported_at,
            entry_count: bundle.entries.len(),
            kdf: backup.kdf,
        })
    }

    pub fn restore_encrypted_backup(
        &mut self,
        backup_path: &Path,
        backup_master_password: &str,
        overwrite_confirmed: bool,
    ) -> Result<VaultStatus, KeyManagerError> {
        // Authenticate and validate the backup BEFORE modifying anything on disk!
        let (backup, bundle) = read_and_authenticate_backup(backup_path, backup_master_password)?;

        let mut conn = open_sqlite(&self.db_path)?;
        let existing = read_vault_meta(&conn)?;
        if existing.is_some() && !overwrite_confirmed {
            return Err(KeyManagerError::backup(
                "An existing vault was found. Explicit overwrite confirmation is required before restoring.",
            ));
        }

        // Re-derive fresh salt + verifier + fresh per-record nonces for the restored vault.
        let kdf = default_kdf_params();
        let new_salt = generate_salt();
        let new_key = derive_key(backup_master_password, &new_salt, &kdf)?;
        let verifier_plain = format!("{}:{}", VERIFIER_MAGIC, bundle.vault_id);
        let (verifier_nonce, verifier_ct) =
            encrypt_aes_gcm(&new_key, verifier_plain.as_bytes(), VERIFIER_AAD)?;

        let now = Utc::now().to_rfc3339();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM credentials", [])?;
        tx.execute("DELETE FROM vault_meta", [])?;

        tx.execute(
            "INSERT INTO vault_meta (
                id, format_version, vault_id, kdf_algorithm, kdf_version,
                kdf_memory_kib, kdf_iterations, kdf_parallelism, salt,
                verifier_nonce, verifier_ciphertext, created_at, updated_at
            ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                backup.format_version,
                &bundle.vault_id,
                &kdf.algorithm,
                kdf.version,
                kdf.memory_kib,
                kdf.iterations,
                kdf.parallelism,
                new_salt.as_slice(),
                verifier_nonce.as_slice(),
                verifier_ct.as_slice(),
                &now,
                &now
            ],
        )?;

        for rec in &bundle.entries {
            let aad = credential_aad(&rec.id);
            let plain_bytes = Zeroizing::new(
                serde_json::to_vec(&rec.payload)
                    .map_err(|_| KeyManagerError::backup("Failed to serialize restored entry."))?,
            );
            let (nonce, ciphertext) = encrypt_aes_gcm(&new_key, &plain_bytes, &aad)?;
            tx.execute(
                "INSERT INTO credentials (id, nonce, ciphertext, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    &rec.id,
                    nonce.as_slice(),
                    ciphertext.as_slice(),
                    &rec.created_at,
                    &rec.updated_at
                ],
            )?;
        }

        tx.commit()?;

        self.unlocked_key = Some(new_key);
        self.vault_id = Some(bundle.vault_id);
        self.touch_activity();

        self.status()
    }

    pub fn update_preferences(
        &mut self,
        prefs: AppPreferences,
    ) -> Result<AppPreferences, KeyManagerError> {
        let valid_timeouts = [1u32, 5, 10, 15, 30];
        if !valid_timeouts.contains(&prefs.auto_lock_minutes) {
            return Err(KeyManagerError::validation(
                "Auto-lock timeout must be 1, 5, 10, 15, or 30 minutes.",
            ));
        }
        if prefs.clipboard_timeout_seconds < 5 || prefs.clipboard_timeout_seconds > 300 {
            return Err(KeyManagerError::validation(
                "Clipboard clear timeout must be between 5 and 300 seconds.",
            ));
        }
        if prefs.theme != "dark" && prefs.theme != "light" {
            return Err(KeyManagerError::validation(
                "Theme must be 'dark' or 'light'.",
            ));
        }

        let mut conn = open_sqlite(&self.db_path)?;
        let json = serde_json::to_string(&prefs)
            .map_err(|_| KeyManagerError::storage("Failed to serialize preferences."))?;
        let now = Utc::now().to_rfc3339();

        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO app_preferences (id, preferences_json, updated_at)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET preferences_json = excluded.preferences_json, updated_at = excluded.updated_at",
            params![&json, &now],
        )?;
        tx.commit()?;

        self.preferences = prefs.clone();
        Ok(prefs)
    }
}

fn open_sqlite(path: &Path) -> Result<Connection, KeyManagerError> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(conn)
}

fn ensure_schema(conn: &Connection) -> Result<(), KeyManagerError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS vault_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            format_version INTEGER NOT NULL,
            vault_id TEXT NOT NULL,
            kdf_algorithm TEXT NOT NULL,
            kdf_version INTEGER NOT NULL,
            kdf_memory_kib INTEGER NOT NULL,
            kdf_iterations INTEGER NOT NULL,
            kdf_parallelism INTEGER NOT NULL,
            salt BLOB NOT NULL,
            verifier_nonce BLOB NOT NULL,
            verifier_ciphertext BLOB NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS credentials (
            id TEXT PRIMARY KEY,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS app_preferences (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            preferences_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );",
    )?;
    Ok(())
}

fn load_preferences(conn: &Connection) -> Result<AppPreferences, KeyManagerError> {
    let json: Option<String> = conn
        .query_row(
            "SELECT preferences_json FROM app_preferences WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    match json {
        Some(s) => serde_json::from_str(&s)
            .map_err(|_| KeyManagerError::storage("Invalid preferences record.")),
        None => Ok(AppPreferences::default()),
    }
}

fn read_vault_meta(conn: &Connection) -> Result<Option<VaultMetaRow>, KeyManagerError> {
    conn.query_row(
        "SELECT format_version, vault_id, kdf_algorithm, kdf_version,
                kdf_memory_kib, kdf_iterations, kdf_parallelism,
                salt, verifier_nonce, verifier_ciphertext
         FROM vault_meta WHERE id = 1",
        [],
        |r| {
            Ok(VaultMetaRow {
                format_version: r.get(0)?,
                vault_id: r.get(1)?,
                kdf: KdfParams {
                    algorithm: r.get(2)?,
                    version: r.get(3)?,
                    memory_kib: r.get(4)?,
                    iterations: r.get(5)?,
                    parallelism: r.get(6)?,
                },
                salt: r.get(7)?,
                verifier_nonce: r.get(8)?,
                verifier_ciphertext: r.get(9)?,
            })
        },
    )
    .optional()
    .map_err(KeyManagerError::from)
}

fn validate_vault_meta(meta: &VaultMetaRow) -> Result<(), KeyManagerError> {
    if meta.format_version != VAULT_FORMAT_VERSION {
        return Err(KeyManagerError::crypto(format!(
            "Unsupported vault format version: {}.",
            meta.format_version
        )));
    }
    validate_kdf_params(&meta.kdf, meta.salt.len())?;
    if meta.verifier_nonce.len() != NONCE_LEN {
        return Err(KeyManagerError::crypto("Invalid verifier nonce in vault."));
    }
    Ok(())
}

fn read_all_encrypted_rows(
    conn: &Connection,
) -> Result<Vec<(String, Vec<u8>, Vec<u8>, String, String)>, KeyManagerError> {
    let mut stmt = conn.prepare(
        "SELECT id, nonce, ciphertext, created_at, updated_at FROM credentials",
    )?;
    let iter = stmt.query_map([], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
    })?;
    let mut out = Vec::new();
    for item in iter {
        out.push(item?);
    }
    Ok(out)
}

fn read_and_authenticate_backup(
    backup_path: &Path,
    backup_master_password: &str,
) -> Result<(EncryptedBackupFile, BackupPayloadBundle), KeyManagerError> {
    if backup_master_password.is_empty() {
        return Err(KeyManagerError::validation(
            "Master password is required to verify and decrypt the backup.",
        ));
    }

    let raw = fs::read_to_string(backup_path)
        .map_err(|_| KeyManagerError::backup("Unable to read backup file."))?;
    if raw.len() > 64 * 1024 * 1024 {
        return Err(KeyManagerError::backup("Backup file exceeds maximum supported size."));
    }

    let backup: EncryptedBackupFile = serde_json::from_str(&raw)
        .map_err(|_| KeyManagerError::backup("Backup file is corrupted or invalid JSON."))?;

    if backup.app != "KeyManager" {
        return Err(KeyManagerError::backup("Unrecognized backup origin."));
    }
    if backup.format_version != VAULT_FORMAT_VERSION {
        return Err(KeyManagerError::backup(format!(
            "Unsupported backup format version: {}.",
            backup.format_version
        )));
    }

    let salt = B64
        .decode(&backup.salt_b64)
        .map_err(|_| KeyManagerError::backup("Invalid salt encoding in backup."))?;
    let nonce = B64
        .decode(&backup.payload_nonce_b64)
        .map_err(|_| KeyManagerError::backup("Invalid nonce encoding in backup."))?;
    let ciphertext = B64
        .decode(&backup.payload_ciphertext_b64)
        .map_err(|_| KeyManagerError::backup("Invalid ciphertext encoding in backup."))?;

    if salt.len() != SALT_LEN {
        return Err(KeyManagerError::backup("Invalid backup salt length."));
    }
    if nonce.len() != NONCE_LEN {
        return Err(KeyManagerError::backup("Invalid backup nonce length."));
    }
    validate_kdf_params(&backup.kdf, salt.len())?;

    let key = derive_key(backup_master_password, &salt, &backup.kdf)?;
    let plain = decrypt_aes_gcm(&key, &nonce, &ciphertext, BACKUP_AAD)?;

    let bundle: BackupPayloadBundle = serde_json::from_slice(&plain)
        .map_err(|_| KeyManagerError::backup("Decrypted backup payload is malformed."))?;

    if bundle.vault_id != backup.vault_id || bundle.entries.len() != backup.entry_count {
        return Err(KeyManagerError::backup(
            "Backup metadata does not match authenticated payload.",
        ));
    }

    Ok((backup, bundle))
}

fn credential_aad(id: &str) -> Vec<u8> {
    format!("km:v1:cred:{}", id).into_bytes()
}

fn validate_credential_input(input: &CredentialInput) -> Result<(), KeyManagerError> {
    let site = input.site_name.trim();
    if site.is_empty() {
        return Err(KeyManagerError::validation(
            "Site or application name is required.",
        ));
    }
    if site.len() > 200 {
        return Err(KeyManagerError::validation(
            "Site or application name must be 200 characters or fewer.",
        ));
    }
    if input.url.len() > 2048 {
        return Err(KeyManagerError::validation("URL is too long."));
    }
    let trimmed_url = input.url.trim();
    if !trimmed_url.is_empty() {
        let lower = trimmed_url.to_ascii_lowercase();
        if lower.starts_with("javascript:") || lower.starts_with("data:") || lower.starts_with("file:") {
            return Err(KeyManagerError::validation(
                "Unsafe URL scheme is not allowed.",
            ));
        }
    }
    if input.username.len() > 300 || input.email.len() > 320 {
        return Err(KeyManagerError::validation("Username or email is too long."));
    }
    if input.password.len() > 4096 {
        return Err(KeyManagerError::validation("Password exceeds maximum length."));
    }
    if input.notes.len() > 16384 {
        return Err(KeyManagerError::validation("Notes exceed maximum length."));
    }
    Ok(())
}

fn payload_from_input(input: CredentialInput) -> CredentialPayload {
    let category = if input.category.trim().is_empty() {
        "General".to_string()
    } else {
        input.category.trim().to_string()
    };

    CredentialPayload {
        site_name: input.site_name.trim().to_string(),
        url: input.url.trim().to_string(),
        username: input.username.trim().to_string(),
        email: input.email.trim().to_string(),
        password: input.password,
        category,
        notes: input.notes,
        favorite: input.favorite,
    }
}

fn atomic_write_file(dest: &Path, data: &[u8]) -> Result<(), KeyManagerError> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.{}.tmp",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup"),
        Uuid::new_v4()
    );
    let tmp_path = dest.with_file_name(tmp_name);
    fs::write(&tmp_path, data)?;
    fs::rename(&tmp_path, dest)?;
    Ok(())
}
