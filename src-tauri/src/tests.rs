use crate::crypto::{
    decrypt_aes_gcm, default_kdf_params, derive_key, encrypt_aes_gcm, evaluate_password_strength,
    generate_password, generate_salt, validate_kdf_params, VAULT_FORMAT_VERSION,
};
use crate::models::{
    AppPreferences, CredentialInput, EncryptedBackupFile, KdfParams, PasswordGeneratorOptions,
};
use crate::vault::VaultManager;
use rusqlite::{params, Connection};
use std::collections::HashSet;
use std::fs;
use tempfile::TempDir;

fn sample_input(site: &str, pw: &str) -> CredentialInput {
    CredentialInput {
        site_name: site.to_string(),
        url: format!("https://{}.example.com", site.to_lowercase()),
        username: format!("user_{}", site.to_lowercase()),
        email: format!("{}@example.com", site.to_lowercase()),
        password: pw.to_string(),
        category: "Work".to_string(),
        notes: "Confidential test note".to_string(),
        favorite: false,
    }
}

#[test]
fn test_argon2id_distinct_salts_produce_distinct_keys() {
    let kdf = default_kdf_params();
    let salt_a = generate_salt();
    let salt_b = generate_salt();
    assert_ne!(salt_a, salt_b);

    let key_a = derive_key("CorrectHorseBatteryStaple!99", &salt_a, &kdf).unwrap();
    let key_b = derive_key("CorrectHorseBatteryStaple!99", &salt_b, &kdf).unwrap();
    assert_ne!(key_a.as_bytes(), key_b.as_bytes());
}

#[test]
fn test_aes_gcm_unique_nonces_and_tamper_rejection() {
    let kdf = default_kdf_params();
    let salt = generate_salt();
    let key = derive_key("StrongMasterPassphrase#2026", &salt, &kdf).unwrap();

    let (nonce1, mut ct1) = encrypt_aes_gcm(&key, b"secret-one", b"km:v1:test").unwrap();
    let (nonce2, _ct2) = encrypt_aes_gcm(&key, b"secret-one", b"km:v1:test").unwrap();
    assert_ne!(nonce1, nonce2, "AES-GCM must never reuse nonces");

    // Valid decryption succeeds
    let pt = decrypt_aes_gcm(&key, &nonce1, &ct1, b"km:v1:test").unwrap();
    assert_eq!(pt.as_slice(), b"secret-one");

    // Modified ciphertext rejected
    ct1[0] ^= 0xFF;
    assert!(decrypt_aes_gcm(&key, &nonce1, &ct1, b"km:v1:test").is_err());

    // Modified AAD rejected
    ct1[0] ^= 0xFF;
    assert!(decrypt_aes_gcm(&key, &nonce1, &ct1, b"km:v1:wrong").is_err());

    // Modified nonce rejected
    let mut bad_nonce = nonce1;
    bad_nonce[0] ^= 0x01;
    assert!(decrypt_aes_gcm(&key, &bad_nonce, &ct1, b"km:v1:test").is_err());
}

#[test]
fn test_invalid_kdf_params_rejected() {
    let salt = generate_salt();
    let bad_alg = KdfParams {
        algorithm: "pbkdf2".to_string(),
        version: 19,
        memory_kib: 65536,
        iterations: 3,
        parallelism: 1,
    };
    assert!(validate_kdf_params(&bad_alg, salt.len()).is_err());

    let downgraded_mem = KdfParams {
        algorithm: "argon2id".to_string(),
        version: 19,
        memory_kib: 1024, // below 19456 KiB floor
        iterations: 3,
        parallelism: 1,
    };
    assert!(validate_kdf_params(&downgraded_mem, salt.len()).is_err());

    let dos_mem = KdfParams {
        algorithm: "argon2id".to_string(),
        version: 19,
        memory_kib: 8_000_000, // above 1 GiB cap
        iterations: 3,
        parallelism: 1,
    };
    assert!(validate_kdf_params(&dos_mem, salt.len()).is_err());
}

#[test]
fn test_vault_lifecycle_crud_lock_and_no_plaintext_on_disk() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("vault.db");
    let mut vm = VaultManager::open_at(db_path.clone()).unwrap();

    // Uninitialized status
    let s0 = vm.status().unwrap();
    assert!(!s0.initialized);
    assert!(!s0.unlocked);

    // Locked vault rejects operations
    assert!(vm.list_credentials().is_err());
    assert!(vm.add_credential(sample_input("GitHub", "S3cur3!Pass#88")).is_err());

    // Mismatched master password rejected
    assert!(vm.initialize_vault("MyMasterPass!123", "DifferentPass!123").is_err());

    // Initialize vault
    let s1 = vm
        .initialize_vault("MyMasterPass!123", "MyMasterPass!123")
        .unwrap();
    assert!(s1.initialized);
    assert!(s1.unlocked);

    // Add entries
    let added = vm
        .add_credential(sample_input("GitHub", "Unique!GitHub#Pass2026"))
        .unwrap();
    let added2 = vm
        .add_credential(sample_input("ProtonMail", "Weak123"))
        .unwrap();
    let added3 = vm
        .add_credential(sample_input("AWS", "Weak123"))
        .unwrap();

    // List & toggle favorite & update
    let list = vm.list_credentials().unwrap();
    assert_eq!(list.len(), 3);
    let fav = vm.toggle_favorite(&added.id).unwrap();
    assert!(fav.favorite);

    let mut updated_input = sample_input("GitHub Enterprise", "NewStrong!Pass#2026");
    updated_input.favorite = true;
    let upd = vm.update_credential(&added.id, updated_input).unwrap();
    assert_eq!(upd.site_name, "GitHub Enterprise");

    // Security Center detects weak + reused passwords locally
    let report = vm.analyze_security().unwrap();
    assert_eq!(report.total_credentials, 3);
    assert_eq!(report.reused_count, 2);
    assert_eq!(report.duplicate_count, 1);
    assert!(report.weak_count >= 2);

    // Inspect raw SQLite file bytes to ensure NO plaintext credentials or master password exist on disk!
    // Force WAL checkpoint first so main DB file contains all pages.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    }
    let raw_bytes = fs::read(&db_path).unwrap();
    let raw_lossy = String::from_utf8_lossy(&raw_bytes);
    assert!(!raw_lossy.contains("MyMasterPass!123"));
    assert!(!raw_lossy.contains("NewStrong!Pass#2026"));
    assert!(!raw_lossy.contains("GitHub Enterprise"));
    assert!(!raw_lossy.contains("Confidential test note"));
    assert!(!raw_lossy.contains("user_github"));

    // Lock vault -> operations rejected, wrong password rejected, right password unlocks
    vm.lock();
    assert!(!vm.is_unlocked());
    assert!(vm.list_credentials().is_err());
    assert!(vm.unlock_vault("WrongMasterPass!123").is_err());
    assert!(!vm.is_unlocked());

    vm.unlock_vault("MyMasterPass!123").unwrap();
    assert!(vm.is_unlocked());

    // Delete entry
    vm.delete_credential(&added2.id).unwrap();
    vm.delete_credential(&added3.id).unwrap();
    assert_eq!(vm.list_credentials().unwrap().len(), 1);
}

#[test]
fn test_unsupported_vault_version_rejected() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("vault.db");
    let mut vm = VaultManager::open_at(db_path.clone()).unwrap();
    vm.initialize_vault("MasterVault#999", "MasterVault#999").unwrap();
    vm.lock();

    // Tamper format_version in SQLite to 99
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute("UPDATE vault_meta SET format_version = 99 WHERE id = 1", [])
            .unwrap();
    }

    assert!(vm.unlock_vault("MasterVault#999").is_err());
}

#[test]
fn test_encrypted_backup_verify_restore_and_corrupt_protection() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("vault.db");
    let backup_path = dir.path().join("vault_backup.kmbak");

    let mut vm = VaultManager::open_at(db_path.clone()).unwrap();
    vm.initialize_vault("BackupMaster#2026", "BackupMaster#2026")
        .unwrap();
    vm.add_credential(sample_input("BankOfTest", "Ultra$ecretBank99!"))
        .unwrap();

    let exported = vm.export_encrypted_backup(&backup_path).unwrap();
    assert_eq!(exported.entry_count, 1);
    assert_eq!(exported.format_version, VAULT_FORMAT_VERSION);

    // Backup file must not contain plaintext credentials or master password
    let backup_text = fs::read_to_string(&backup_path).unwrap();
    assert!(!backup_text.contains("BackupMaster#2026"));
    assert!(!backup_text.contains("Ultra$ecretBank99!"));
    assert!(!backup_text.contains("BankOfTest"));

    // Verification with wrong password fails; right password passes
    assert!(vm
        .verify_encrypted_backup(&backup_path, "WrongBackupPass")
        .is_err());
    let verified = vm
        .verify_encrypted_backup(&backup_path, "BackupMaster#2026")
        .unwrap();
    assert!(verified.valid);
    assert_eq!(verified.entry_count, 1);

    // Corrupted backup cannot overwrite existing vault!
    let corrupt_path = dir.path().join("corrupt.kmbak");
    let mut parsed: EncryptedBackupFile = serde_json::from_str(&backup_text).unwrap();
    parsed.payload_ciphertext_b64 = "AAAA".to_string();
    fs::write(&corrupt_path, serde_json::to_string(&parsed).unwrap()).unwrap();

    assert!(vm
        .restore_encrypted_backup(&corrupt_path, "BackupMaster#2026", true)
        .is_err());
    // Existing vault entry still intact!
    assert_eq!(vm.list_credentials().unwrap().len(), 1);

    // Overwrite flag required when vault exists
    assert!(vm
        .restore_encrypted_backup(&backup_path, "BackupMaster#2026", false)
        .is_err());

    // Restore into a fresh vault (simulating reinstall)
    let fresh_db = dir.path().join("reinstalled_vault.db");
    let mut vm2 = VaultManager::open_at(fresh_db).unwrap();
    let restored_status = vm2
        .restore_encrypted_backup(&backup_path, "BackupMaster#2026", false)
        .unwrap();
    assert!(restored_status.initialized);
    assert!(restored_status.unlocked);
    let restored_entries = vm2.list_credentials().unwrap();
    assert_eq!(restored_entries.len(), 1);
    assert_eq!(restored_entries[0].site_name, "BankOfTest");
    assert_eq!(restored_entries[0].password, "Ultra$ecretBank99!");
}

#[test]
fn test_password_generator_and_preferences() {
    let opts = PasswordGeneratorOptions {
        length: 24,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
        exclude_ambiguous: true,
    };
    let mut seen = HashSet::new();
    for _ in 0..10 {
        let res = generate_password(&opts).unwrap();
        assert_eq!(res.password.chars().count(), 24);
        assert!(res.strength.score >= 3);
        for amb in ['0', 'O', '1', 'l', 'I', '|'] {
            assert!(!res.password.contains(amb));
        }
        seen.insert(res.password);
    }
    assert_eq!(seen.len(), 10);

    let weak = evaluate_password_strength("password123");
    assert!(weak.score <= 2);

    let dir = TempDir::new().unwrap();
    let mut vm = VaultManager::open_at(dir.path().join("prefs.db")).unwrap();
    let updated = vm
        .update_preferences(AppPreferences {
            theme: "light".to_string(),
            auto_lock_minutes: 15,
            clipboard_timeout_seconds: 45,
            lock_on_exit: true,
            lock_on_system_lock: true,
            lock_on_suspend: false,
        })
        .unwrap();
    assert_eq!(updated.theme, "light");
    assert_eq!(updated.auto_lock_minutes, 15);

    // Invalid timeout rejected
    assert!(vm
        .update_preferences(AppPreferences {
            auto_lock_minutes: 99,
            ..Default::default()
        })
        .is_err());

    // Change master password re-keys cleanly
    vm.initialize_vault("OldMaster#123", "OldMaster#123").unwrap();
    vm.add_credential(sample_input("Linear", "LinearSecret#456"))
        .unwrap();
    vm.change_master_password("OldMaster#123", "NewMaster#789", "NewMaster#789")
        .unwrap();
    vm.lock();
    assert!(vm.unlock_vault("OldMaster#123").is_err());
    vm.unlock_vault("NewMaster#789").unwrap();
    assert_eq!(vm.list_credentials().unwrap()[0].password, "LinearSecret#456");

    // Verify KDF table schema has no plaintext credential columns
    let conn = Connection::open(dir.path().join("prefs.db")).unwrap();
    let mut stmt = conn.prepare("PRAGMA table_info(credentials)").unwrap();
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get(1))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(
        cols,
        vec!["id", "nonce", "ciphertext", "created_at", "updated_at"]
    );
    let _ = params![1];
}

#[test]
fn test_clipboard_guard_sha256_and_generation_matching() {
    let dir = TempDir::new().unwrap();
    let mut vm = VaultManager::open_at(dir.path().join("clip.db")).unwrap();

    let g1 = vm.register_clipboard_copy("SecretValue#1");
    let g2 = vm.register_clipboard_copy("SecretValue#2");
    assert_ne!(g1, g2);

    // Stale generation timer must NOT clear newer clipboard guard
    assert!(vm.take_clipboard_guard_if_matches(Some(g1)).is_none());

    // Matching generation returns SHA-256 of SecretValue#2
    let guard = vm.take_clipboard_guard_if_matches(Some(g2)).unwrap();
    assert_eq!(
        guard.expected_sha256,
        crate::crypto::sha256_bytes(b"SecretValue#2")
    );
    // Consumed guard is gone
    assert!(vm.take_clipboard_guard_if_matches(Some(g2)).is_none());
}

#[test]
fn test_auto_lock_state_transition() {
    let dir = TempDir::new().unwrap();
    let mut vm = VaultManager::open_at(dir.path().join("autolock.db")).unwrap();
    vm.initialize_vault("AutoLock#2026", "AutoLock#2026").unwrap();
    assert!(vm.is_unlocked());
    // Just touched activity, should not auto-lock immediately with 5 min default
    assert!(!vm.should_auto_lock());
    vm.lock();
    assert!(!vm.is_unlocked());
    assert!(!vm.should_auto_lock());
}
