use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone, Serialize)]
pub struct KeyManagerError {
    pub code: String,
    pub message: String,
}

impl KeyManagerError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn locked() -> Self {
        Self::new(
            "VAULT_LOCKED",
            "Vault is locked. Unlock with your master password to continue.",
        )
    }

    pub fn invalid_password() -> Self {
        Self::new(
            "INVALID_MASTER_PASSWORD",
            "Incorrect master password or corrupted vault authentication tag.",
        )
    }

    pub fn validation(msg: impl Into<String>) -> Self {
        Self::new("VALIDATION_ERROR", msg)
    }

    pub fn crypto(msg: impl Into<String>) -> Self {
        Self::new("CRYPTO_ERROR", msg)
    }

    pub fn storage(msg: impl Into<String>) -> Self {
        Self::new("STORAGE_ERROR", msg)
    }

    pub fn backup(msg: impl Into<String>) -> Self {
        Self::new("BACKUP_ERROR", msg)
    }
}

impl fmt::Display for KeyManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for KeyManagerError {}

impl From<rusqlite::Error> for KeyManagerError {
    fn from(_err: rusqlite::Error) -> Self {
        // Never leak raw SQLite internals or potential row fragments
        Self::storage("Encrypted vault database operation failed.")
    }
}

impl From<std::io::Error> for KeyManagerError {
    fn from(_err: std::io::Error) -> Self {
        Self::storage("Filesystem operation failed.")
    }
}
