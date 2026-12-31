use crate::error::KeyManagerError;
use crate::models::{
    GeneratedPasswordResult, KdfParams, PasswordGeneratorOptions, PasswordStrength,
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_FORMAT_VERSION: u32 = 1;
/// Backup container format: v2 adds an independent random backup salt and
/// authenticated metadata (vault id + entry count) bound into AES-GCM AAD.
pub const BACKUP_FORMAT_VERSION: u32 = 2;
pub const LEGACY_BACKUP_FORMAT_VERSION: u32 = 1;
pub const KDF_ALGORITHM_ARGON2ID: &str = "argon2id";
pub const ARGON2_VERSION_13: u32 = 19;

// Documented strong Argon2id parameters: 64 MiB memory, 3 iterations, 1 lane.
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 1;

// Security floor & DoS bounds for validating untrusted vault/backup KDF headers.
pub const MIN_ARGON2_MEMORY_KIB: u32 = 19_456; // 19 MiB OWASP minimum floor
pub const MAX_ARGON2_MEMORY_KIB: u32 = 1_048_576; // 1 GiB upper bound
pub const MIN_ARGON2_ITERATIONS: u32 = 2;
pub const MAX_ARGON2_ITERATIONS: u32 = 20;
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

/// 256-bit vault encryption key kept strictly in Rust memory and zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; KEY_LEN]);

impl VaultKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

pub fn default_kdf_params() -> KdfParams {
    KdfParams {
        algorithm: KDF_ALGORITHM_ARGON2ID.to_string(),
        version: ARGON2_VERSION_13,
        memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
        iterations: DEFAULT_ARGON2_ITERATIONS,
        parallelism: DEFAULT_ARGON2_PARALLELISM,
    }
}

pub fn validate_kdf_params(params: &KdfParams, salt_len: usize) -> Result<(), KeyManagerError> {
    if params.algorithm != KDF_ALGORITHM_ARGON2ID {
        return Err(KeyManagerError::crypto(
            "Unsupported KDF algorithm; only Argon2id is permitted.",
        ));
    }
    if params.version != ARGON2_VERSION_13 {
        return Err(KeyManagerError::crypto(
            "Unsupported Argon2 version; expected v0x13 (19).",
        ));
    }
    if params.memory_kib < MIN_ARGON2_MEMORY_KIB || params.memory_kib > MAX_ARGON2_MEMORY_KIB {
        return Err(KeyManagerError::crypto(
            "Invalid Argon2id memory parameter: rejected by security policy.",
        ));
    }
    if params.iterations < MIN_ARGON2_ITERATIONS || params.iterations > MAX_ARGON2_ITERATIONS {
        return Err(KeyManagerError::crypto(
            "Invalid Argon2id iteration parameter: rejected by security policy.",
        ));
    }
    if params.parallelism < MIN_ARGON2_PARALLELISM || params.parallelism > MAX_ARGON2_PARALLELISM {
        return Err(KeyManagerError::crypto(
            "Invalid Argon2id parallelism parameter: rejected by security policy.",
        ));
    }
    if salt_len != SALT_LEN {
        return Err(KeyManagerError::crypto(
            "Invalid salt length: expected 32 bytes.",
        ));
    }
    Ok(())
}

pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn derive_key(
    master_password: &str,
    salt: &[u8],
    kdf: &KdfParams,
) -> Result<VaultKey, KeyManagerError> {
    if master_password.is_empty() {
        return Err(KeyManagerError::validation(
            "Master password cannot be empty.",
        ));
    }
    derive_key_bytes(master_password.as_bytes(), salt, kdf)
}

/// Derives a 256-bit key from arbitrary secret bytes using Argon2id.
/// Used both for master-password derivation and for binding backup encryption
/// keys to an independent random backup salt.
pub fn derive_key_bytes(
    secret: &[u8],
    salt: &[u8],
    kdf: &KdfParams,
) -> Result<VaultKey, KeyManagerError> {
    if secret.is_empty() {
        return Err(KeyManagerError::validation(
            "Derivation input cannot be empty.",
        ));
    }
    validate_kdf_params(kdf, salt.len())?;

    let argon_params = Params::new(
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| KeyManagerError::crypto("Invalid Argon2id configuration."))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut derived = [0u8; KEY_LEN];
    let res = argon2.hash_password_into(secret, salt, &mut derived);
    if res.is_err() {
        derived.zeroize();
        return Err(KeyManagerError::crypto("Key derivation failed."));
    }

    let key = VaultKey::from_bytes(derived);
    derived.zeroize();
    Ok(key)
}

pub fn encrypt_aes_gcm(
    key: &VaultKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), KeyManagerError> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| KeyManagerError::crypto("Cipher initialization failed."))?;

    let nonce_bytes = generate_nonce();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| KeyManagerError::crypto("Encryption failed."))?;

    Ok((nonce_bytes, ciphertext))
}

pub fn decrypt_aes_gcm(
    key: &VaultKey,
    nonce_bytes: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyManagerError> {
    if nonce_bytes.len() != NONCE_LEN {
        return Err(KeyManagerError::crypto("Invalid AES-GCM nonce length."));
    }
    if ciphertext.len() < 16 {
        return Err(KeyManagerError::crypto(
            "Ciphertext is truncated or missing authentication tag.",
        ));
    }

    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| KeyManagerError::crypto("Cipher initialization failed."))?;

    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| KeyManagerError::invalid_password())?;

    Ok(Zeroizing::new(plaintext))
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&out);
    buf
}

/// Unbiased uniform index in `0..upper` using rejection sampling on OsRng.
fn random_index(upper: usize) -> usize {
    assert!(upper > 0 && upper <= u32::MAX as usize);
    let bound = upper as u32;
    let threshold = u32::MAX - (u32::MAX % bound);
    loop {
        let r = OsRng.next_u32();
        if r < threshold {
            return (r % bound) as usize;
        }
    }
}

pub fn generate_password(
    opts: &PasswordGeneratorOptions,
) -> Result<GeneratedPasswordResult, KeyManagerError> {
    if opts.length < 8 || opts.length > 128 {
        return Err(KeyManagerError::validation(
            "Password length must be between 8 and 128 characters.",
        ));
    }

    let mut upper_chars: Vec<char> = ('A'..='Z').collect();
    let mut lower_chars: Vec<char> = ('a'..='z').collect();
    let mut number_chars: Vec<char> = ('0'..='9').collect();
    let mut symbol_chars: Vec<char> = "!@#$%^&*()-_=+[]{};:,.?/~".chars().collect();

    if opts.exclude_ambiguous {
        let ambiguous = ['0', 'O', '1', 'l', 'I', '|'];
        upper_chars.retain(|c| !ambiguous.contains(c));
        lower_chars.retain(|c| !ambiguous.contains(c));
        number_chars.retain(|c| !ambiguous.contains(c));
        symbol_chars.retain(|c| !ambiguous.contains(c));
    }

    let mut active_sets: Vec<Vec<char>> = Vec::new();
    if opts.uppercase {
        active_sets.push(upper_chars);
    }
    if opts.lowercase {
        active_sets.push(lower_chars);
    }
    if opts.numbers {
        active_sets.push(number_chars);
    }
    if opts.symbols {
        active_sets.push(symbol_chars);
    }

    if active_sets.is_empty() {
        return Err(KeyManagerError::validation(
            "Select at least one character set (uppercase, lowercase, numbers, or symbols).",
        ));
    }

    let combined: Vec<char> = active_sets.iter().flat_map(|s| s.iter().copied()).collect();
    let mut chars: Vec<char> = Vec::with_capacity(opts.length);

    // Guarantee at least one character from each enabled set.
    for set in &active_sets {
        if chars.len() < opts.length {
            let idx = random_index(set.len());
            chars.push(set[idx]);
        }
    }

    while chars.len() < opts.length {
        let idx = random_index(combined.len());
        chars.push(combined[idx]);
    }

    // Unbiased Fisher-Yates shuffle using OsRng.
    for i in (1..chars.len()).rev() {
        let j = random_index(i + 1);
        chars.swap(i, j);
    }

    let password: String = chars.iter().collect();
    chars.zeroize();
    let strength = evaluate_password_strength(&password);

    Ok(GeneratedPasswordResult { password, strength })
}

pub fn evaluate_password_strength(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            score: 0,
            label: "Empty".to_string(),
            entropy_bits: 0.0,
            feedback: vec!["Password cannot be empty.".to_string()],
        };
    }

    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_ascii_alphanumeric());

    let mut pool_size = 0usize;
    if has_lower {
        pool_size += 26;
    }
    if has_upper {
        pool_size += 26;
    }
    if has_digit {
        pool_size += 10;
    }
    if has_symbol {
        pool_size += 32;
    }
    if pool_size == 0 {
        pool_size = 26;
    }

    let unique_chars: HashSet<char> = password.chars().collect();
    let length = password.chars().count();
    let mut entropy_bits = (length as f64) * (pool_size as f64).log2();

    // Penalize low character diversity or trivial repetition.
    if unique_chars.len() <= 3 && length > 3 {
        entropy_bits *= 0.35;
    } else if (unique_chars.len() as f64) < (length as f64) * 0.5 {
        entropy_bits *= 0.75;
    }

    let lower_pw = password.to_ascii_lowercase();
    let common_patterns = [
        "password", "123456", "qwerty", "admin", "letmein", "welcome", "passw0rd",
    ];
    let mut feedback = Vec::new();
    let contains_common = common_patterns.iter().any(|p| lower_pw.contains(p));
    if contains_common {
        entropy_bits = entropy_bits.min(28.0);
        feedback.push("Avoid common dictionary words or keyboard sequences.".to_string());
    }

    if length < 12 {
        feedback.push("Use at least 12–16 characters for strong protection.".to_string());
    }
    if !has_upper || !has_lower {
        feedback.push("Mix uppercase and lowercase letters.".to_string());
    }
    if !has_digit {
        feedback.push("Include numeric digits.".to_string());
    }
    if !has_symbol {
        feedback.push("Include special symbols.".to_string());
    }

    let score = if entropy_bits < 32.0 || length < 8 {
        1
    } else if entropy_bits < 52.0 {
        2
    } else if entropy_bits < 75.0 {
        3
    } else {
        4
    };

    let label = match score {
        0 => "Empty",
        1 => "Weak",
        2 => "Fair",
        3 => "Strong",
        _ => "Very Strong",
    }
    .to_string();

    PasswordStrength {
        score,
        label,
        entropy_bits: (entropy_bits * 10.0).round() / 10.0,
        feedback,
    }
}
