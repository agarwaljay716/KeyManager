use crate::crypto::{
    decrypt_aes_gcm, default_kdf_params, derive_key, derive_key_bytes, encrypt_aes_gcm,
    evaluate_password_strength, generate_password, generate_salt, validate_kdf_params,
    BACKUP_FORMAT_VERSION, VAULT_FORMAT_VERSION,
};
use crate::models::{
    AppPreferences, BackupCredentialRecord, BackupPayloadBundle, CredentialInput,
    CredentialPayload, EncryptedBackupFile, KdfParams, PasswordGeneratorOptions,
};
use crate::vault::{validate_backup_bundle, VaultManager};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rusqlite::{params, Connection};
use std::collections::HashSet;
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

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
    assert!(vm
        .add_credential(sample_input("GitHub", "S3cur3!Pass#88"))
        .is_err());

    // Mismatched master password rejected
    assert!(vm
        .initialize_vault("MyMasterPass!123", "DifferentPass!123")
        .is_err());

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
    let added3 = vm.add_credential(sample_input("AWS", "Weak123")).unwrap();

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
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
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
    vm.initialize_vault("MasterVault#999", "MasterVault#999")
        .unwrap();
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
    assert_eq!(exported.format_version, BACKUP_FORMAT_VERSION);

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
        seen.insert(res.password.clone());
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
    vm.initialize_vault("OldMaster#123", "OldMaster#123")
        .unwrap();
    vm.add_credential(sample_input("Linear", "LinearSecret#456"))
        .unwrap();
    vm.change_master_password("OldMaster#123", "NewMaster#789", "NewMaster#789")
        .unwrap();
    vm.lock();
    assert!(vm.unlock_vault("OldMaster#123").is_err());
    vm.unlock_vault("NewMaster#789").unwrap();
    assert_eq!(
        vm.list_credentials().unwrap()[0].password,
        "LinearSecret#456"
    );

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
    vm.initialize_vault("AutoLock#2026", "AutoLock#2026")
        .unwrap();
    assert!(vm.is_unlocked());
    // Just touched activity, should not auto-lock immediately with 5 min default
    assert!(!vm.should_auto_lock());
    vm.lock();
    assert!(!vm.is_unlocked());
    assert!(!vm.should_auto_lock());
}

#[test]
fn test_auto_lock_fires_after_inactivity_threshold() {
    let dir = TempDir::new().unwrap();
    let mut vm = VaultManager::open_at(dir.path().join("autolock2.db")).unwrap();
    vm.initialize_vault("AutoLock#2026", "AutoLock#2026")
        .unwrap();
    vm.set_last_activity_elapsed_for_test(std::time::Duration::from_secs(6 * 60));
    assert!(vm.should_auto_lock());
    vm.lock();
    assert!(!vm.should_auto_lock());
    assert!(!vm.is_unlocked());
}

#[test]
fn test_aes_gcm_rejects_invalid_nonce_truncation_and_tag_tamper() {
    let kdf = default_kdf_params();
    let salt = generate_salt();
    let key = derive_key("BoundaryTest#2026", &salt, &kdf).unwrap();
    let (nonce, ciphertext) = encrypt_aes_gcm(&key, b"top-secret", b"km:aad").unwrap();

    // Invalid nonce lengths
    assert!(decrypt_aes_gcm(&key, &[], &ciphertext, b"km:aad").is_err());
    assert!(decrypt_aes_gcm(&key, &nonce[..11], &ciphertext, b"km:aad").is_err());
    let mut too_long_nonce = nonce.to_vec();
    too_long_nonce.push(0);
    assert!(decrypt_aes_gcm(&key, &too_long_nonce, &ciphertext, b"km:aad").is_err());

    // Truncated / missing tag ciphertext
    assert!(decrypt_aes_gcm(&key, &nonce, &[], b"km:aad").is_err());
    assert!(decrypt_aes_gcm(&key, &nonce, &ciphertext[..15], b"km:aad").is_err());
    assert!(decrypt_aes_gcm(&key, &nonce, &ciphertext[..ciphertext.len() - 1], b"km:aad").is_err());

    // Modified authentication tag (last byte) rejected while unmodified still works
    let mut bad_tag = ciphertext.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x01;
    assert!(decrypt_aes_gcm(&key, &nonce, &bad_tag, b"km:aad").is_err());
    assert_eq!(
        decrypt_aes_gcm(&key, &nonce, &ciphertext, b"km:aad")
            .unwrap()
            .as_slice(),
        b"top-secret"
    );

    // Wrong key and wrong AAD rejected
    let wrong_key = derive_key("DifferentMaster#2026", &salt, &kdf).unwrap();
    assert!(decrypt_aes_gcm(&wrong_key, &nonce, &ciphertext, b"km:aad").is_err());
    assert!(decrypt_aes_gcm(&key, &nonce, &ciphertext, b"km:other").is_err());
}

#[test]
fn test_derive_and_kdf_validation_boundaries() {
    let salt = generate_salt();
    let kdf = default_kdf_params();

    // Bad salt lengths rejected before Argon2 derivation
    assert!(derive_key("StrongPass#2026", &[], &kdf).is_err());
    assert!(derive_key("StrongPass#2026", &salt[..31], &kdf).is_err());
    assert!(derive_key("", &salt, &kdf).is_err());
    assert!(derive_key_bytes(&[], &salt, &kdf).is_err());

    let bad_version = KdfParams {
        version: 16,
        ..default_kdf_params()
    };
    assert!(validate_kdf_params(&bad_version, salt.len()).is_err());

    let low_iterations = KdfParams {
        iterations: 1,
        ..default_kdf_params()
    };
    assert!(validate_kdf_params(&low_iterations, salt.len()).is_err());

    let high_iterations = KdfParams {
        iterations: 21,
        ..default_kdf_params()
    };
    assert!(validate_kdf_params(&high_iterations, salt.len()).is_err());

    let zero_lanes = KdfParams {
        parallelism: 0,
        ..default_kdf_params()
    };
    assert!(validate_kdf_params(&zero_lanes, salt.len()).is_err());

    let many_lanes = KdfParams {
        parallelism: 17,
        ..default_kdf_params()
    };
    assert!(validate_kdf_params(&many_lanes, salt.len()).is_err());
}

#[test]
fn test_vault_initialization_and_unlock_validation() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("validate.db");
    let mut vm = VaultManager::open_at(db_path).unwrap();

    assert!(vm.initialize_vault("", "").is_err());
    assert!(vm.initialize_vault("short", "short").is_err());
    assert!(vm
        .initialize_vault("LongEnough#123", "LongEnough#123")
        .is_ok());
    // Second initialization is rejected without overwriting the vault
    assert!(vm
        .initialize_vault("AnotherPass#456", "AnotherPass#456")
        .is_err());
    vm.lock();

    // Empty password is rejected as validation, not counted as a wrong-password attempt
    assert!(vm.unlock_vault("").is_err());
    assert_eq!(vm.failed_unlock_attempts(), 0);
    assert!(!vm.is_unlocked());
}

#[test]
fn test_unlock_progressive_delay_counter_and_reset() {
    let dir = TempDir::new().unwrap();
    let mut vm = VaultManager::open_at(dir.path().join("throttle.db")).unwrap();
    vm.initialize_vault("ThrottleMaster#2026", "ThrottleMaster#2026")
        .unwrap();
    vm.lock();

    for i in 1..=3 {
        assert!(vm.unlock_vault("WrongPassword#1").is_err());
        assert_eq!(vm.failed_unlock_attempts(), i);
        assert!(!vm.is_unlocked());
    }
    // 4th failed attempt incurs a 250ms delay and still rejects
    assert!(vm.unlock_vault("WrongPassword#1").is_err());
    assert_eq!(vm.failed_unlock_attempts(), 4);

    // Correct password succeeds (after pending delay), resets counter, unlocks
    vm.unlock_vault("ThrottleMaster#2026").unwrap();
    assert!(vm.is_unlocked());
    assert_eq!(vm.failed_unlock_attempts(), 0);
}

#[test]
fn test_change_master_password_failures_preserve_vault_and_success_rekeys() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("rekey.db");
    let mut vm = VaultManager::open_at(db_path.clone()).unwrap();
    vm.initialize_vault("OldMaster#123", "OldMaster#123")
        .unwrap();
    let added = vm
        .add_credential(sample_input("RekeySite", "RekeySecret#789"))
        .unwrap();

    let (old_salt, old_nonce): (Vec<u8>, Vec<u8>) = {
        let conn = Connection::open(&db_path).unwrap();
        let salt: Vec<u8> = conn
            .query_row("SELECT salt FROM vault_meta WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        let nonce: Vec<u8> = conn
            .query_row(
                "SELECT nonce FROM credentials WHERE id = ?1",
                params![&added.id],
                |r| r.get(0),
            )
            .unwrap();
        (salt, nonce)
    };

    // Failure modes must not corrupt or re-key the vault
    assert!(vm
        .change_master_password("WrongCurrent#1", "NewMaster#456", "NewMaster#456")
        .is_err());
    assert!(vm
        .change_master_password("OldMaster#123", "short", "short")
        .is_err());
    assert!(vm
        .change_master_password("OldMaster#123", "NewMaster#456", "Mismatch#456")
        .is_err());
    assert!(vm
        .change_master_password("OldMaster#123", "OldMaster#123", "OldMaster#123")
        .is_err());
    assert_eq!(
        vm.list_credentials().unwrap()[0].password,
        "RekeySecret#789"
    );

    // Vault still unlocks with the original password after failed attempts
    vm.lock();
    vm.unlock_vault("OldMaster#123").unwrap();
    assert_eq!(vm.list_credentials().unwrap().len(), 1);

    // Successful change re-keys with a fresh salt and fresh nonce
    vm.change_master_password("OldMaster#123", "NewMaster#456", "NewMaster#456")
        .unwrap();
    let (new_salt, new_nonce): (Vec<u8>, Vec<u8>) = {
        let conn = Connection::open(&db_path).unwrap();
        let salt: Vec<u8> = conn
            .query_row("SELECT salt FROM vault_meta WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        let nonce: Vec<u8> = conn
            .query_row(
                "SELECT nonce FROM credentials WHERE id = ?1",
                params![&added.id],
                |r| r.get(0),
            )
            .unwrap();
        (salt, nonce)
    };
    assert_ne!(
        old_salt, new_salt,
        "password change must generate a fresh salt"
    );
    assert_ne!(
        old_nonce, new_nonce,
        "password change must generate fresh nonces"
    );
    assert_eq!(
        vm.list_credentials().unwrap()[0].password,
        "RekeySecret#789"
    );

    vm.lock();
    assert!(vm.unlock_vault("OldMaster#123").is_err());
    vm.unlock_vault("NewMaster#456").unwrap();
    let entries = vm.list_credentials().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].site_name, "RekeySite");
}

#[test]
fn test_credential_aad_binds_identifier_and_corrupted_rows_fail_safely() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("aad.db");
    let mut vm = VaultManager::open_at(db_path.clone()).unwrap();
    vm.initialize_vault("AadMaster#2026", "AadMaster#2026")
        .unwrap();
    let added = vm
        .add_credential(sample_input("AadSite", "AadSecret#2026"))
        .unwrap();

    // Copying a single field works for valid ids and rejects unknown/invalid fields
    assert_eq!(
        vm.credential_field_for_clipboard(&added.id, "password")
            .unwrap()
            .as_str(),
        "AadSecret#2026"
    );
    assert!(vm
        .credential_field_for_clipboard(&added.id, "notes")
        .is_err());
    assert!(vm
        .credential_field_for_clipboard("not-a-real-id", "password")
        .is_err());

    // Move the ciphertext to a different identifier: AAD binding must make it fail
    let other_id = Uuid::new_v4().to_string();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE credentials SET id = ?1 WHERE id = ?2",
            params![&other_id, &added.id],
        )
        .unwrap();
    }
    assert!(vm.list_credentials().is_err());
    assert!(vm
        .credential_field_for_clipboard(&other_id, "password")
        .is_err());

    // Corrupt ciphertext bytes for an existing identifier
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE credentials SET id = ?1, ciphertext = X'00010203' WHERE id = ?2",
            params![&added.id, &other_id],
        )
        .unwrap();
    }
    assert!(vm.list_credentials().is_err());
    assert!(vm
        .credential_field_for_clipboard(&added.id, "password")
        .is_err());

    // Malformed nonce length in DB row
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE credentials SET nonce = X'0102' WHERE id = ?1",
            params![&added.id],
        )
        .unwrap();
    }
    assert!(vm
        .credential_field_for_clipboard(&added.id, "password")
        .is_err());
}

#[test]
fn test_corrupted_database_file_handled_gracefully() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("corrupt.db");
    fs::write(&db_path, b"this is definitely not a sqlite database file").unwrap();
    let err = match VaultManager::open_at(db_path) {
        Ok(_) => panic!("corrupted database must not open successfully"),
        Err(e) => e,
    };
    assert_eq!(err.code, "STORAGE_ERROR");
    let lower = err.message.to_ascii_lowercase();
    assert!(lower.contains("corrupt") || lower.contains("not a valid"));
}

#[test]
fn test_credential_input_validation_rejects_invalid_fields() {
    let dir = TempDir::new().unwrap();
    let mut vm = VaultManager::open_at(dir.path().join("input.db")).unwrap();
    vm.initialize_vault("InputMaster#2026", "InputMaster#2026")
        .unwrap();

    let mut bad = sample_input("ValidSite", "ValidSecret#1");
    bad.site_name = "   ".to_string();
    assert!(vm.add_credential(bad).is_err());

    let mut bad = sample_input("ValidSite", "ValidSecret#1");
    bad.site_name = "x".repeat(201);
    assert!(vm.add_credential(bad).is_err());

    let mut bad = sample_input("ValidSite", "ValidSecret#1");
    bad.url = "javascript:alert(1)".to_string();
    assert!(vm.add_credential(bad).is_err());

    let mut bad = sample_input("ValidSite", "ValidSecret#1");
    bad.url = "https://example.com/\nmalicious".to_string();
    assert!(vm.add_credential(bad).is_err());

    let mut bad = sample_input("ValidSite", "ValidSecret#1");
    bad.url = format!("https://example.com/{}", "a".repeat(2049));
    assert!(vm.add_credential(bad).is_err());

    let mut bad = sample_input("ValidSite", "ValidSecret#1");
    bad.password = "p".repeat(4097);
    assert!(vm.add_credential(bad).is_err());

    let mut bad = sample_input("ValidSite", "ValidSecret#1");
    bad.notes = "n".repeat(16385);
    assert!(vm.add_credential(bad).is_err());

    let mut bad = sample_input("ValidSite", "ValidSecret#1");
    bad.category = "c".repeat(101);
    assert!(vm.add_credential(bad).is_err());

    // Unknown ids are rejected without side effects
    assert!(vm.delete_credential("missing-id").is_err());
    assert!(vm.toggle_favorite("missing-id").is_err());
    assert!(vm
        .update_credential("missing-id", sample_input("X", "Y"))
        .is_err());

    let ok = vm
        .add_credential(sample_input("ValidSite", "ValidSecret#1"))
        .unwrap();
    assert_eq!(vm.list_credentials().unwrap().len(), 1);
    assert!(!ok.id.is_empty());
}

#[test]
fn test_backup_v2_fresh_salt_nonce_metadata_binding_and_restore_flow() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("vault.db");
    let backup_a = dir.path().join("a.kmbak");
    let backup_b = dir.path().join("b.kmbak");

    let mut vm = VaultManager::open_at(db_path).unwrap();
    vm.initialize_vault("BackupV2#2026", "BackupV2#2026")
        .unwrap();
    vm.add_credential(sample_input("Bank", "BankSecret#1"))
        .unwrap();
    vm.add_credential(sample_input("Mail", "MailSecret#2"))
        .unwrap();

    let res_a = vm.export_encrypted_backup(&backup_a).unwrap();
    let res_b = vm.export_encrypted_backup(&backup_b).unwrap();
    assert_eq!(res_b.format_version, BACKUP_FORMAT_VERSION);
    assert_eq!(res_a.format_version, BACKUP_FORMAT_VERSION);
    assert_eq!(res_a.entry_count, 2);
    let text_a = fs::read_to_string(&backup_a).unwrap();
    let text_b = fs::read_to_string(&backup_b).unwrap();
    assert!(!text_a.contains("BankSecret#1"));
    assert!(!text_a.contains("BackupV2#2026"));
    assert!(!text_a.contains("Bank"));
    let parsed_a: EncryptedBackupFile = serde_json::from_str(&text_a).unwrap();
    let parsed_b: EncryptedBackupFile = serde_json::from_str(&text_b).unwrap();
    assert_eq!(parsed_a.format_version, BACKUP_FORMAT_VERSION);
    assert!(parsed_a.vault_kdf.is_some());
    assert!(parsed_a.vault_salt_b64.is_some());
    assert_ne!(
        parsed_a.salt_b64, parsed_b.salt_b64,
        "each export must use a fresh backup salt"
    );
    assert_ne!(
        parsed_a.payload_nonce_b64, parsed_b.payload_nonce_b64,
        "each export must use a fresh nonce"
    );
    assert_ne!(
        parsed_a.salt_b64,
        parsed_a.vault_salt_b64.clone().unwrap(),
        "backup salt must be independent from the vault salt"
    );

    // Correct password verifies; wrong password fails with a generic backup error
    let verified = vm
        .verify_encrypted_backup(&backup_a, "BackupV2#2026")
        .unwrap();
    assert!(verified.valid);
    assert_eq!(verified.entry_count, 2);
    let wrong = vm
        .verify_encrypted_backup(&backup_a, "WrongBackupPass#1")
        .unwrap_err();
    assert_eq!(wrong.code, "BACKUP_ERROR");

    // Tampering with any authenticated metadata or payload field must fail verification
    type BackupMutator = Box<dyn Fn(&mut EncryptedBackupFile)>;
    let tamper_cases: Vec<(&str, BackupMutator)> = vec![
        (
            "vault_id",
            Box::new(|b| b.vault_id = Uuid::new_v4().to_string()),
        ),
        ("entry_count", Box::new(|b| b.entry_count = 1)),
        (
            "exported_at",
            Box::new(|b| b.exported_at = "2027-01-01T00:00:00Z".to_string()),
        ),
        (
            "salt",
            Box::new(|b| b.salt_b64 = B64.encode(generate_salt())),
        ),
        (
            "nonce",
            Box::new(|b| {
                let mut n = B64.decode(&b.payload_nonce_b64).unwrap();
                n[0] ^= 0xFF;
                b.payload_nonce_b64 = B64.encode(n);
            }),
        ),
        (
            "ciphertext",
            Box::new(|b| {
                let mut c = B64.decode(&b.payload_ciphertext_b64).unwrap();
                let last = c.len() - 1;
                c[last] ^= 0x01;
                b.payload_ciphertext_b64 = B64.encode(c);
            }),
        ),
        (
            "vault_salt",
            Box::new(|b| b.vault_salt_b64 = Some(B64.encode(generate_salt()))),
        ),
        ("kdf", Box::new(|b| b.kdf.memory_kib = 32_768)),
        ("app", Box::new(|b| b.app = "OtherApp".to_string())),
    ];
    for (name, mutate) in tamper_cases {
        let mut parsed = parsed_a.clone();
        mutate(&mut parsed);
        let path = dir.path().join(format!("tamper_{}.kmbak", name));
        fs::write(&path, serde_json::to_string(&parsed).unwrap()).unwrap();
        assert!(
            vm.verify_encrypted_backup(&path, "BackupV2#2026").is_err(),
            "tampered {} must be rejected",
            name
        );
        let fresh_db = dir.path().join(format!("fresh_{}.db", name));
        let mut fresh = VaultManager::open_at(fresh_db).unwrap();
        assert!(
            fresh
                .restore_encrypted_backup(&path, "BackupV2#2026", false)
                .is_err(),
            "tampered {} must not restore",
            name
        );
        assert!(!fresh.status().unwrap().initialized);
    }

    // Malformed JSON and unsupported format version
    let malformed = dir.path().join("malformed.kmbak");
    fs::write(&malformed, b"{ not json").unwrap();
    assert!(vm
        .verify_encrypted_backup(&malformed, "BackupV2#2026")
        .is_err());
    let unsupported = dir.path().join("unsupported.kmbak");
    let mut parsed_unsupported = parsed_a.clone();
    parsed_unsupported.format_version = 99;
    fs::write(
        &unsupported,
        serde_json::to_string(&parsed_unsupported).unwrap(),
    )
    .unwrap();
    assert!(vm
        .verify_encrypted_backup(&unsupported, "BackupV2#2026")
        .is_err());

    // Oversized file is rejected before being parsed
    let oversized = dir.path().join("oversized.kmbak");
    {
        let file = fs::File::create(&oversized).unwrap();
        file.set_len(64 * 1024 * 1024 + 1).unwrap();
    }
    let err = vm
        .verify_encrypted_backup(&oversized, "BackupV2#2026")
        .unwrap_err();
    assert!(err.message.to_lowercase().contains("size"));

    // Failed restore never partially modifies the existing vault
    assert!(vm
        .restore_encrypted_backup(&backup_a, "WrongBackupPass#1", true)
        .is_err());
    assert_eq!(vm.list_credentials().unwrap().len(), 2);

    // Overwrite requires explicit confirmation when a vault already exists
    assert!(vm
        .restore_encrypted_backup(&backup_a, "BackupV2#2026", false)
        .is_err());
    let status = vm
        .restore_encrypted_backup(&backup_a, "BackupV2#2026", true)
        .unwrap();
    assert!(status.initialized && status.unlocked);
    assert_eq!(status.format_version, Some(VAULT_FORMAT_VERSION));
    assert_eq!(vm.list_credentials().unwrap().len(), 2);

    // Restore into a fresh vault, then lock and unlock with the backup password
    let fresh_db = dir.path().join("fresh_restore.db");
    let mut fresh = VaultManager::open_at(fresh_db).unwrap();
    // Wrong password on an uninitialized vault leaves it uninitialized
    assert!(fresh
        .restore_encrypted_backup(&backup_a, "WrongBackupPass#1", false)
        .is_err());
    assert!(!fresh.status().unwrap().initialized);
    let restored = fresh
        .restore_encrypted_backup(&backup_a, "BackupV2#2026", false)
        .unwrap();
    assert_eq!(restored.format_version, Some(VAULT_FORMAT_VERSION));
    let entries = fresh.list_credentials().unwrap();
    assert_eq!(entries.len(), 2);
    fresh.lock();
    fresh.unlock_vault("BackupV2#2026").unwrap();
    assert_eq!(fresh.list_credentials().unwrap().len(), 2);
}

#[test]
fn test_legacy_v1_backup_can_still_be_verified() {
    let dir = TempDir::new().unwrap();
    let password = "LegacyBackup#2026";
    let kdf = default_kdf_params();
    let salt = generate_salt();
    let vault_id = Uuid::new_v4().to_string();
    let key = derive_key(password, &salt, &kdf).unwrap();

    let bundle = BackupPayloadBundle {
        vault_id: vault_id.clone(),
        entries: vec![BackupCredentialRecord {
            id: Uuid::new_v4().to_string(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            payload: CredentialPayload {
                site_name: "LegacySite".to_string(),
                url: "https://legacy.example.com".to_string(),
                username: "legacy".to_string(),
                email: "legacy@example.com".to_string(),
                password: "LegacySecret#1".to_string(),
                category: "General".to_string(),
                notes: "legacy note".to_string(),
                favorite: false,
            },
        }],
    };
    let bundle_bytes = serde_json::to_vec(&bundle).unwrap();
    let (nonce, ciphertext) = encrypt_aes_gcm(&key, &bundle_bytes, b"km:v1:backup").unwrap();
    let legacy = EncryptedBackupFile {
        format_version: 1,
        app: "KeyManager".to_string(),
        vault_id,
        exported_at: "2026-01-01T00:00:00Z".to_string(),
        entry_count: 1,
        kdf,
        salt_b64: B64.encode(salt),
        vault_kdf: None,
        vault_salt_b64: None,
        payload_nonce_b64: B64.encode(nonce),
        payload_ciphertext_b64: B64.encode(ciphertext),
    };
    let path = dir.path().join("legacy.kmbak");
    fs::write(&path, serde_json::to_string(&legacy).unwrap()).unwrap();

    let mut vm = VaultManager::open_at(dir.path().join("legacy_restore.db")).unwrap();
    let verified = vm.verify_encrypted_backup(&path, password).unwrap();
    assert_eq!(verified.format_version, 1);
    assert_eq!(verified.entry_count, 1);
    vm.restore_encrypted_backup(&path, password, false).unwrap();
    assert_eq!(vm.list_credentials().unwrap()[0].password, "LegacySecret#1");
}

#[test]
fn test_backup_bundle_validation_rejects_malformed_entries() {
    let vault_id = Uuid::new_v4().to_string();
    let entry_id = Uuid::new_v4().to_string();
    let payload = CredentialPayload {
        site_name: "Site".to_string(),
        url: "https://example.com".to_string(),
        username: "user".to_string(),
        email: "user@example.com".to_string(),
        password: "Secret#1".to_string(),
        category: "General".to_string(),
        notes: "".to_string(),
        favorite: false,
    };
    let valid_entry = BackupCredentialRecord {
        id: entry_id.clone(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        payload: payload.clone(),
    };
    let backup = EncryptedBackupFile {
        format_version: BACKUP_FORMAT_VERSION,
        app: "KeyManager".to_string(),
        vault_id: vault_id.clone(),
        exported_at: "2026-01-01T00:00:00Z".to_string(),
        entry_count: 1,
        kdf: default_kdf_params(),
        salt_b64: B64.encode(generate_salt()),
        vault_kdf: Some(default_kdf_params()),
        vault_salt_b64: Some(B64.encode(generate_salt())),
        payload_nonce_b64: B64.encode([0u8; 12]),
        payload_ciphertext_b64: B64.encode([0u8; 32]),
    };

    let valid_bundle = BackupPayloadBundle {
        vault_id: vault_id.clone(),
        entries: vec![valid_entry.clone()],
    };
    assert!(validate_backup_bundle(&valid_bundle, &backup).is_ok());

    // Entry count mismatch
    let mismatched = BackupPayloadBundle {
        vault_id: vault_id.clone(),
        entries: vec![valid_entry.clone(), valid_entry.clone()],
    };
    assert!(validate_backup_bundle(&mismatched, &backup).is_err());

    // Duplicate identifiers
    let duplicate = BackupPayloadBundle {
        vault_id: vault_id.clone(),
        entries: vec![valid_entry.clone(), valid_entry.clone()],
    };
    let mut backup_two = backup.clone();
    backup_two.entry_count = 2;
    assert!(validate_backup_bundle(&duplicate, &backup_two).is_err());

    // Invalid identifier (not a UUID)
    let mut bad_id_entry = valid_entry.clone();
    bad_id_entry.id = "not-a-uuid".to_string();
    let bad_id_bundle = BackupPayloadBundle {
        vault_id: vault_id.clone(),
        entries: vec![bad_id_entry],
    };
    assert!(validate_backup_bundle(&bad_id_bundle, &backup).is_err());

    // Vault id mismatch between header and authenticated payload
    let wrong_vault = BackupPayloadBundle {
        vault_id: Uuid::new_v4().to_string(),
        entries: vec![valid_entry.clone()],
    };
    assert!(validate_backup_bundle(&wrong_vault, &backup).is_err());

    // Malformed payload fields
    let mut bad_payload = payload.clone();
    bad_payload.site_name = "   ".to_string();
    let bad_site = BackupPayloadBundle {
        vault_id: vault_id.clone(),
        entries: vec![BackupCredentialRecord {
            payload: bad_payload,
            ..valid_entry.clone()
        }],
    };
    assert!(validate_backup_bundle(&bad_site, &backup).is_err());

    let mut bad_url = payload;
    bad_url.url = "javascript:alert(1)".to_string();
    let bad_url_bundle = BackupPayloadBundle {
        vault_id,
        entries: vec![BackupCredentialRecord {
            payload: bad_url,
            ..valid_entry
        }],
    };
    assert!(validate_backup_bundle(&bad_url_bundle, &backup).is_err());
}

#[test]
fn test_password_generator_validation_and_charset_guarantees() {
    let base = PasswordGeneratorOptions {
        length: 7,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
        exclude_ambiguous: false,
    };
    assert!(generate_password(&base).is_err());
    assert!(generate_password(&PasswordGeneratorOptions {
        length: 129,
        ..base.clone()
    })
    .is_err());
    assert!(generate_password(&PasswordGeneratorOptions {
        length: 16,
        uppercase: false,
        lowercase: false,
        numbers: false,
        symbols: false,
        exclude_ambiguous: false,
    })
    .is_err());

    // Every enabled character set is represented at least once.
    for _ in 0..20 {
        let res = generate_password(&PasswordGeneratorOptions {
            length: 8,
            uppercase: true,
            lowercase: true,
            numbers: true,
            symbols: true,
            exclude_ambiguous: true,
        })
        .unwrap();
        let pw = &res.password;
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
        for amb in ['0', 'O', '1', 'l', 'I', '|'] {
            assert!(!pw.contains(amb));
        }
    }

    // Single-charset generation only uses that charset.
    let digits_only = generate_password(&PasswordGeneratorOptions {
        length: 16,
        uppercase: false,
        lowercase: false,
        numbers: true,
        symbols: false,
        exclude_ambiguous: false,
    })
    .unwrap();
    assert!(digits_only.password.chars().all(|c| c.is_ascii_digit()));

    // Strength estimator edge cases
    assert_eq!(evaluate_password_strength("").score, 0);
    assert_eq!(
        evaluate_password_strength("aB3$aB3$aB3$aB3$aB3$aB3$").score,
        4
    );
    assert!(evaluate_password_strength("password").score <= 2);
}

#[test]
fn test_clipboard_guard_peek_and_generation_semantics() {
    let dir = TempDir::new().unwrap();
    let mut vm = VaultManager::open_at(dir.path().join("clip2.db")).unwrap();
    let g1 = vm.register_clipboard_copy("first-secret");
    let g2 = vm.register_clipboard_copy("second-secret");

    // A stale timer for g1 must neither see nor clear the newer g2 guard
    assert!(vm.peek_clipboard_guard_if_matches(Some(g1)).is_none());
    assert!(!vm.clear_clipboard_guard_if_matches(Some(g1)));
    let peeked = vm.peek_clipboard_guard_if_matches(Some(g2)).unwrap();
    assert_eq!(
        peeked.expected_sha256,
        crate::crypto::sha256_bytes(b"second-secret")
    );
    // Peek does not consume
    assert!(vm.peek_clipboard_guard_if_matches(Some(g2)).is_some());
    // Consuming with matching generation works once
    assert!(vm.clear_clipboard_guard_if_matches(Some(g2)));
    assert!(vm.peek_clipboard_guard_if_matches(None).is_none());
}

#[test]
fn test_preferences_validation_persistence_and_corruption_fallback() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("prefs2.db");
    let mut vm = VaultManager::open_at(db_path.clone()).unwrap();
    assert!(vm
        .update_preferences(AppPreferences {
            theme: "neon".to_string(),
            ..Default::default()
        })
        .is_err());
    assert!(vm
        .update_preferences(AppPreferences {
            clipboard_timeout_seconds: 4,
            ..Default::default()
        })
        .is_err());
    assert!(vm
        .update_preferences(AppPreferences {
            clipboard_timeout_seconds: 301,
            ..Default::default()
        })
        .is_err());

    let saved = AppPreferences {
        theme: "light".to_string(),
        auto_lock_minutes: 30,
        clipboard_timeout_seconds: 120,
        lock_on_exit: false,
        lock_on_system_lock: true,
        lock_on_suspend: false,
    };
    vm.update_preferences(saved.clone()).unwrap();
    drop(vm);

    // Persisted preferences reload on next launch
    let vm2 = VaultManager::open_at(db_path.clone()).unwrap();
    assert_eq!(vm2.preferences().theme, "light");
    assert_eq!(vm2.preferences().auto_lock_minutes, 30);
    assert_eq!(vm2.preferences().clipboard_timeout_seconds, 120);
    assert!(!vm2.preferences().lock_on_exit);
    assert!(!vm2.preferences().lock_on_suspend);
    drop(vm2);

    // Corrupted preferences JSON falls back to safe defaults instead of bricking startup
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE app_preferences SET preferences_json = '{broken' WHERE id = 1",
            [],
        )
        .unwrap();
    }
    let vm3 = VaultManager::open_at(db_path).unwrap();
    assert_eq!(vm3.preferences().theme, "dark");
    assert_eq!(vm3.preferences().auto_lock_minutes, 5);
}

#[test]
fn test_external_url_normalization() {
    use crate::normalize_external_url;
    assert_eq!(
        normalize_external_url("example.com").unwrap(),
        "https://example.com/"
    );
    assert_eq!(
        normalize_external_url("  http://example.com/path?q=1  ").unwrap(),
        "http://example.com/path?q=1"
    );
    for bad in [
        "",
        "   ",
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///C:/Windows/System32/calc.exe",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
        "https://example.com/\nfoo",
        "http:example.com",
        "https://",
        "not a url",
    ] {
        assert!(
            normalize_external_url(bad).is_err(),
            "URL should be rejected: {:?}",
            bad
        );
    }
    let long = format!("https://example.com/{}", "a".repeat(2100));
    assert!(normalize_external_url(&long).is_err());
}
