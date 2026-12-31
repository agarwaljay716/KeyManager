pub mod crypto;
pub mod error;
pub mod models;
pub mod security_center;
pub mod vault;
pub mod win_lock;

#[cfg(test)]
mod tests;

use crate::crypto::{evaluate_password_strength, generate_password, sha256_bytes};
use crate::error::KeyManagerError;
use crate::models::{
    AppPreferences, BackupVerificationResult, CredentialInput, CredentialView,
    GeneratedPasswordResult, PasswordGeneratorOptions, PasswordStrength, SecurityReport,
    VaultStatus,
};
use crate::vault::VaultManager;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_opener::OpenerExt;

pub struct AppState {
    pub vault: Mutex<VaultManager>,
}

fn clear_clipboard_if_guarded(app: &AppHandle, generation: Option<u64>) {
    if let Some(state) = app.try_state::<AppState>() {
        let guard_opt = {
            if let Ok(mut vm) = state.vault.lock() {
                vm.take_clipboard_guard_if_matches(generation)
            } else {
                None
            }
        };

        if let Some(guard) = guard_opt {
            if let Ok(current) = app.clipboard().read_text() {
                if sha256_bytes(current.as_bytes()) == guard.expected_sha256 {
                    let _ = app.clipboard().write_text("");
                    let _ = app.emit("clipboard-cleared", true);
                }
            }
        }
    }
}

fn schedule_clipboard_clear(app: AppHandle, generation: u64, timeout_secs: u32) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(timeout_secs as u64));
        clear_clipboard_if_guarded(&app, Some(generation));
    });
}

#[tauri::command]
fn get_vault_status(state: State<AppState>) -> Result<VaultStatus, KeyManagerError> {
    let vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.status()
}

#[tauri::command]
fn initialize_vault(
    state: State<AppState>,
    master_password: String,
    confirm_password: String,
) -> Result<VaultStatus, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.initialize_vault(&master_password, &confirm_password)
}

#[tauri::command]
fn unlock_vault(
    state: State<AppState>,
    master_password: String,
) -> Result<VaultStatus, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.unlock_vault(&master_password)
}

#[tauri::command]
fn lock_vault(app: AppHandle, state: State<AppState>) -> Result<VaultStatus, KeyManagerError> {
    let status = {
        let mut vm = state
            .vault
            .lock()
            .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
        vm.lock();
        vm.status()?
    };
    clear_clipboard_if_guarded(&app, None);
    let _ = app.emit("vault-locked", "manual");
    Ok(status)
}

#[tauri::command]
fn touch_activity(state: State<AppState>) -> Result<(), KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    if vm.is_unlocked() {
        vm.touch_activity();
    }
    Ok(())
}

#[tauri::command]
fn change_master_password(
    state: State<AppState>,
    current_password: String,
    new_password: String,
    confirm_new_password: String,
) -> Result<(), KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.change_master_password(&current_password, &new_password, &confirm_new_password)
}

#[tauri::command]
fn list_credentials(state: State<AppState>) -> Result<Vec<CredentialView>, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.list_credentials()
}

#[tauri::command]
fn add_credential(
    state: State<AppState>,
    input: CredentialInput,
) -> Result<CredentialView, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.add_credential(input)
}

#[tauri::command]
fn update_credential(
    state: State<AppState>,
    id: String,
    input: CredentialInput,
) -> Result<CredentialView, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.update_credential(&id, input)
}

#[tauri::command]
fn toggle_favorite(
    state: State<AppState>,
    id: String,
) -> Result<CredentialView, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.toggle_favorite(&id)
}

#[tauri::command]
fn delete_credential(state: State<AppState>, id: String) -> Result<(), KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.delete_credential(&id)
}

#[tauri::command]
fn generate_password_cmd(
    options: PasswordGeneratorOptions,
) -> Result<GeneratedPasswordResult, KeyManagerError> {
    generate_password(&options)
}

#[tauri::command]
fn evaluate_password_strength_cmd(password: String) -> PasswordStrength {
    evaluate_password_strength(&password)
}

#[tauri::command]
fn analyze_security(state: State<AppState>) -> Result<SecurityReport, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.analyze_security()
}

#[tauri::command]
fn export_encrypted_backup(
    state: State<AppState>,
    dest_path: String,
) -> Result<BackupVerificationResult, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.export_encrypted_backup(&PathBuf::from(dest_path))
}

#[tauri::command]
fn verify_encrypted_backup(
    state: State<AppState>,
    backup_path: String,
    backup_master_password: String,
) -> Result<BackupVerificationResult, KeyManagerError> {
    let vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.verify_encrypted_backup(&PathBuf::from(backup_path), &backup_master_password)
}

#[tauri::command]
fn restore_encrypted_backup(
    state: State<AppState>,
    backup_path: String,
    backup_master_password: String,
    overwrite_confirmed: bool,
) -> Result<VaultStatus, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.restore_encrypted_backup(
        &PathBuf::from(backup_path),
        &backup_master_password,
        overwrite_confirmed,
    )
}

#[tauri::command]
fn get_preferences(state: State<AppState>) -> Result<AppPreferences, KeyManagerError> {
    let vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    Ok(vm.preferences())
}

#[tauri::command]
fn update_preferences(
    state: State<AppState>,
    preferences: AppPreferences,
) -> Result<AppPreferences, KeyManagerError> {
    let mut vm = state
        .vault
        .lock()
        .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
    vm.update_preferences(preferences)
}

#[tauri::command]
fn copy_sensitive_to_clipboard(
    app: AppHandle,
    state: State<AppState>,
    entry_id: String,
    field: String,
) -> Result<u32, KeyManagerError> {
    let (value, timeout_secs, generation) = {
        let mut vm = state
            .vault
            .lock()
            .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
        let entries = vm.list_credentials()?;
        let entry = entries
            .into_iter()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| KeyManagerError::validation("Credential entry not found."))?;

        let value = match field.as_str() {
            "password" => entry.password,
            "username" => entry.username,
            "email" => entry.email,
            _ => return Err(KeyManagerError::validation("Invalid copy field.")),
        };
        if value.is_empty() {
            return Err(KeyManagerError::validation("Selected field is empty."));
        }
        let timeout_secs = vm.preferences().clipboard_timeout_seconds;
        let generation = vm.register_clipboard_copy(&value);
        (value, timeout_secs, generation)
    };

    app.clipboard()
        .write_text(&value)
        .map_err(|_| KeyManagerError::storage("Unable to access system clipboard."))?;

    schedule_clipboard_clear(app, generation, timeout_secs);
    Ok(timeout_secs)
}

#[tauri::command]
fn copy_generated_to_clipboard(
    app: AppHandle,
    state: State<AppState>,
    value: String,
) -> Result<u32, KeyManagerError> {
    if value.is_empty() {
        return Err(KeyManagerError::validation("Nothing to copy."));
    }
    let (timeout_secs, generation) = {
        let mut vm = state
            .vault
            .lock()
            .map_err(|_| KeyManagerError::storage("Vault state lock poisoned."))?;
        let timeout_secs = vm.preferences().clipboard_timeout_seconds;
        let generation = vm.register_clipboard_copy(&value);
        (timeout_secs, generation)
    };

    app.clipboard()
        .write_text(&value)
        .map_err(|_| KeyManagerError::storage("Unable to access system clipboard."))?;

    schedule_clipboard_clear(app, generation, timeout_secs);
    Ok(timeout_secs)
}

#[tauri::command]
fn clear_clipboard_now(app: AppHandle) -> Result<(), KeyManagerError> {
    clear_clipboard_if_guarded(&app, None);
    Ok(())
}

#[tauri::command]
fn open_external_url(app: AppHandle, url: String) -> Result<(), KeyManagerError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(KeyManagerError::validation("URL is empty."));
    }

    let normalized = if trimmed.contains("://") {
        let lower = trimmed.to_ascii_lowercase();
        if !lower.starts_with("https://") && !lower.starts_with("http://") {
            return Err(KeyManagerError::validation(
                "Only http:// and https:// URLs can be opened externally.",
            ));
        }
        trimmed.to_string()
    } else {
        format!("https://{}", trimmed)
    };

    app.opener()
        .open_url(&normalized, None::<&str>)
        .map_err(|_| KeyManagerError::validation("Failed to open URL in default browser."))?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let db_path = data_dir.join("keymanager_vault.db");
            let vm = VaultManager::open_at(db_path)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

            app.manage(AppState {
                vault: Mutex::new(vm),
            });

            // Background inactivity auto-lock watcher
            let inactivity_handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(5));
                if let Some(state) = inactivity_handle.try_state::<AppState>() {
                    let locked_now = {
                        if let Ok(mut vm) = state.vault.lock() {
                            if vm.should_auto_lock() {
                                vm.lock();
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if locked_now {
                        clear_clipboard_if_guarded(&inactivity_handle, None);
                        let _ = inactivity_handle.emit("vault-locked", "inactivity");
                    }
                }
            });

            // Windows session lock & suspend watcher
            win_lock::start_windows_session_listener(app.handle().clone());

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { .. } = event {
                let app = window.app_handle();
                if let Some(state) = app.try_state::<AppState>() {
                    if let Ok(mut vm) = state.vault.lock() {
                        if vm.preferences().lock_on_exit && vm.is_unlocked() {
                            vm.lock();
                        }
                    }
                }
                clear_clipboard_if_guarded(app, None);
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_vault_status,
            initialize_vault,
            unlock_vault,
            lock_vault,
            touch_activity,
            change_master_password,
            list_credentials,
            add_credential,
            update_credential,
            toggle_favorite,
            delete_credential,
            generate_password_cmd,
            evaluate_password_strength_cmd,
            analyze_security,
            export_encrypted_backup,
            verify_encrypted_backup,
            restore_encrypted_backup,
            get_preferences,
            update_preferences,
            copy_sensitive_to_clipboard,
            copy_generated_to_clipboard,
            clear_clipboard_now,
            open_external_url
        ])
        .build(tauri::generate_context!())
        .expect("error while building KeyManager application");

    app.run(|app_handle, event| {
        if let RunEvent::ExitRequested { .. } = event {
            if let Some(state) = app_handle.try_state::<AppState>() {
                if let Ok(mut vm) = state.vault.lock() {
                    vm.lock();
                }
            }
            clear_clipboard_if_guarded(app_handle, None);
        }
    });
}
