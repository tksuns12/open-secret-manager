// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Local keyfile second-factor unlock (ADR-0007 Track A) for the desktop shell.
//!
//! Security boundaries:
//! - Keyfile paths stay exclusively in Rust memory on the owning [`VaultSlot`];
//!   the WebView only receives sanitized basenames (`currentFileName`,
//!   `newFileName`) and never receives full filesystem paths or keyfile bytes.
//! - Keyfile bytes are streamed directly from disk by `osm-vault-core` inside
//!   `spawn_blocking` using non-symlink regular-file checks (`1 B..=1 MiB`) and
//!   zeroized immediately after SHA-256 digesting.
//! - Policy A: enabling or rotating local keyfile 2FA immediately disables and
//!   purges biometric / Windows Hello unlock (`biometric-unlock.json` + OS
//!   keystore wrapping key) for the slot.
//! - Staged keyfile references are cleared on lock, vault slot switch, and
//!   after any successful unlock, rotation, removal, or credential re-auth.

use std::path::{Path, PathBuf};

use osm_vault_core::Vault;
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::{workspaces::VaultSlot, AppState, CommandError};

const GENERATED_KEYFILE_NAME: &str = "Open Secret Manager.key";

/// Keyfile path staged exclusively in Rust RAM for the owning [`VaultSlot`].
#[derive(Clone, Debug)]
pub(crate) struct PendingVaultKeyfile {
    pub(crate) path: PathBuf,
    pub(crate) file_name: String,
}

/// Non-secret local keyfile 2FA status reported to the desktop WebView.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyfileStatus {
    /// Whether this device's active vault currently requires a local keyfile.
    pub enabled: bool,
    /// Sanitized basename of the staged current keyfile (for unlock, re-auth,
    /// rotation, or removal). Never a full path.
    pub current_file_name: Option<String>,
    /// Sanitized basename of the staged new/replacement keyfile (for enabling
    /// or rotating keyfile 2FA). Never a full path.
    pub new_file_name: Option<String>,
}

fn sanitized_basename(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}

fn locked() -> CommandError {
    CommandError {
        code: "locked",
        message: "vault is locked".into(),
    }
}

fn vault_missing() -> CommandError {
    CommandError {
        code: "vault_missing",
        message: "vault has not been configured".into(),
    }
}

pub(crate) async fn status_of_slot(slot: &VaultSlot) -> KeyfileStatus {
    let enabled = slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(Vault::keyfile_required);
    let current_file_name = slot
        .pending_keyfile
        .lock()
        .await
        .as_ref()
        .map(|pending| pending.file_name.clone());
    let new_file_name = slot
        .pending_new_keyfile
        .lock()
        .await
        .as_ref()
        .map(|pending| pending.file_name.clone());
    KeyfileStatus {
        enabled,
        current_file_name,
        new_file_name,
    }
}

pub(crate) async fn pending_current_path(slot: &VaultSlot) -> Option<PathBuf> {
    slot.pending_keyfile
        .lock()
        .await
        .as_ref()
        .map(|pending| pending.path.clone())
}

pub(crate) async fn clear_pending_in_slot(slot: &VaultSlot) {
    slot.pending_keyfile.lock().await.take();
    slot.pending_new_keyfile.lock().await.take();
}

pub(crate) async fn clear_current_in_slot(slot: &VaultSlot) {
    slot.pending_keyfile.lock().await.take();
}

pub(crate) async fn stage_current_keyfile_in_slot(
    slot: &VaultSlot,
    path: &Path,
) -> Result<KeyfileStatus, CommandError> {
    if slot.vault.lock().await.is_none() {
        return Err(vault_missing());
    }
    osm_vault_core::validate_keyfile_path(path)?;
    let file_name = sanitized_basename(path);
    *slot.pending_keyfile.lock().await = Some(PendingVaultKeyfile {
        path: path.to_path_buf(),
        file_name,
    });
    Ok(status_of_slot(slot).await)
}

pub(crate) async fn stage_new_keyfile_in_slot(
    slot: &VaultSlot,
    path: &Path,
) -> Result<KeyfileStatus, CommandError> {
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(Vault::is_unlocked)
    {
        return Err(locked());
    }
    osm_vault_core::validate_keyfile_path(path)?;
    let file_name = sanitized_basename(path);
    *slot.pending_new_keyfile.lock().await = Some(PendingVaultKeyfile {
        path: path.to_path_buf(),
        file_name,
    });
    Ok(status_of_slot(slot).await)
}

pub(crate) async fn generate_new_keyfile_in_slot(
    slot: &VaultSlot,
    path: &Path,
) -> Result<KeyfileStatus, CommandError> {
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(Vault::is_unlocked)
    {
        return Err(locked());
    }
    let path_owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), CommandError> {
        Vault::generate_keyfile(&path_owned).map_err(|error| match error {
            osm_vault_core::Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
                CommandError {
                    code: "exists",
                    message: "a file of that name is already there, and an existing file is never replaced: choose another name".into(),
                }
            }
            error => error.into(),
        })
    })
    .await
    .map_err(|error| CommandError {
        code: "storage",
        message: error.to_string(),
    })??;
    stage_new_keyfile_in_slot(slot, path).await
}

pub(crate) async fn enable_keyfile_in_slot(
    slot: &VaultSlot,
    current_password: Zeroizing<String>,
) -> Result<KeyfileStatus, CommandError> {
    let new_path = slot
        .pending_new_keyfile
        .lock()
        .await
        .as_ref()
        .map(|pending| pending.path.clone())
        .ok_or_else(|| CommandError {
            code: "invalid_keyfile",
            message: "choose or generate a key file first".into(),
        })?;
    {
        let mut vault = slot.vault.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || -> Result<(), CommandError> {
            let inner = vault
                .as_mut()
                .filter(|vault| vault.is_unlocked())
                .ok_or_else(locked)?;
            inner.enable_keyfile(&current_password, &new_path)?;
            Ok(())
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??;
    }
    // Policy A: biometric unlock cannot coexist with local keyfile 2FA.
    slot.biometric.disable(&slot.path);
    clear_pending_in_slot(slot).await;
    Ok(status_of_slot(slot).await)
}

pub(crate) async fn rotate_keyfile_in_slot(
    slot: &VaultSlot,
    current_password: Zeroizing<String>,
) -> Result<KeyfileStatus, CommandError> {
    let current_path = pending_current_path(slot)
        .await
        .ok_or_else(|| CommandError {
            code: "keyfile_required",
            message: "choose the current key file first".into(),
        })?;
    let new_path = slot
        .pending_new_keyfile
        .lock()
        .await
        .as_ref()
        .map(|pending| pending.path.clone())
        .ok_or_else(|| CommandError {
            code: "invalid_keyfile",
            message: "choose or generate a replacement key file first".into(),
        })?;
    {
        let mut vault = slot.vault.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || -> Result<(), CommandError> {
            let inner = vault
                .as_mut()
                .filter(|vault| vault.is_unlocked())
                .ok_or_else(locked)?;
            inner.rotate_keyfile(&current_password, &current_path, &new_path)?;
            Ok(())
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??;
    }
    slot.biometric.disable(&slot.path);
    clear_pending_in_slot(slot).await;
    Ok(status_of_slot(slot).await)
}

pub(crate) async fn remove_keyfile_in_slot(
    slot: &VaultSlot,
    current_password: Zeroizing<String>,
) -> Result<KeyfileStatus, CommandError> {
    let current_path = pending_current_path(slot)
        .await
        .ok_or_else(|| CommandError {
            code: "keyfile_required",
            message: "choose the current key file first".into(),
        })?;
    {
        let mut vault = slot.vault.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || -> Result<(), CommandError> {
            let inner = vault
                .as_mut()
                .filter(|vault| vault.is_unlocked())
                .ok_or_else(locked)?;
            inner.remove_keyfile(&current_password, &current_path)?;
            Ok(())
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??;
    }
    slot.biometric.disable(&slot.path);
    clear_pending_in_slot(slot).await;
    Ok(status_of_slot(slot).await)
}

async fn pick_keyfile_path<R: Runtime>(app: &AppHandle<R>, title: &str) -> Option<PathBuf> {
    let mut ask = app.dialog().file().set_title(title);
    if let Some(window) = app.get_webview_window("main") {
        ask = ask.set_parent(&window);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    ask.pick_file(move |path| {
        let _ = sender.send(path);
    });
    receiver.await.ok().flatten()?.into_path().ok()
}

async fn save_keyfile_path<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    let mut ask = app
        .dialog()
        .file()
        .set_title("Save new vault key file")
        .set_file_name(GENERATED_KEYFILE_NAME);
    if let Some(window) = app.get_webview_window("main") {
        ask = ask.set_parent(&window);
    }
    if let Some(documents) = dirs::document_dir() {
        ask = ask.set_directory(documents);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    ask.save_file(move |path| {
        let _ = sender.send(path);
    });
    receiver.await.ok().flatten()?.into_path().ok()
}

/// Reports whether the active vault requires a local keyfile and the basenames
/// of any keyfiles currently staged in Rust memory.
#[tauri::command]
pub async fn keyfile_status(
    state: tauri::State<'_, AppState>,
) -> Result<KeyfileStatus, CommandError> {
    Ok(status_of_slot(&state.active_slot()).await)
}

/// Opens a native file dialog to stage this device's current vault keyfile path
/// in Rust memory (for unlocking, password change, export re-auth, rotation, or
/// removal). Returns `None` if the owner closed the dialog.
#[tauri::command]
pub async fn choose_vault_keyfile<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<KeyfileStatus>, CommandError> {
    let slot = state.active_slot();
    if slot.vault.lock().await.is_none() {
        return Err(vault_missing());
    }
    let Some(path) = pick_keyfile_path(&app, "Choose vault key file").await else {
        return Ok(None);
    };
    stage_current_keyfile_in_slot(&slot, &path).await.map(Some)
}

/// Clears any staged current vault keyfile path from Rust memory.
#[tauri::command]
pub async fn clear_vault_keyfile(
    state: tauri::State<'_, AppState>,
) -> Result<KeyfileStatus, CommandError> {
    let slot = state.active_slot();
    clear_current_in_slot(&slot).await;
    Ok(status_of_slot(&slot).await)
}

/// Opens a native file dialog to stage an existing file (`1 B..=1 MiB`) as the
/// new or replacement keyfile for enabling or rotating keyfile 2FA.
#[tauri::command]
pub async fn choose_new_vault_keyfile<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<KeyfileStatus>, CommandError> {
    let slot = state.active_slot();
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(Vault::is_unlocked)
    {
        return Err(locked());
    }
    let Some(path) = pick_keyfile_path(&app, "Choose new vault key file").await else {
        return Ok(None);
    };
    stage_new_keyfile_in_slot(&slot, &path).await.map(Some)
}

/// Opens a native save dialog, generates a fresh 64-byte CSPRNG keyfile with
/// `0600` permissions (refusing to overwrite an existing file), and stages it
/// for enabling or rotating keyfile 2FA.
#[tauri::command]
pub async fn generate_vault_keyfile<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<KeyfileStatus>, CommandError> {
    let slot = state.active_slot();
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(Vault::is_unlocked)
    {
        return Err(locked());
    }
    let Some(path) = save_keyfile_path(&app).await else {
        return Ok(None);
    };
    generate_new_keyfile_in_slot(&slot, &path).await.map(Some)
}

/// Clears any staged new/replacement keyfile path from Rust memory.
#[tauri::command]
pub async fn clear_new_vault_keyfile(
    state: tauri::State<'_, AppState>,
) -> Result<KeyfileStatus, CommandError> {
    let slot = state.active_slot();
    slot.pending_new_keyfile.lock().await.take();
    Ok(status_of_slot(&slot).await)
}

/// Enables local keyfile 2FA on the active unlocked vault using the staged new
/// keyfile, immediately disabling and purging any biometric unlock record.
#[tauri::command]
pub async fn enable_vault_keyfile<R: Runtime>(
    current_password: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<KeyfileStatus, CommandError> {
    let slot = state.active_slot();
    let status = enable_keyfile_in_slot(&slot, Zeroizing::new(current_password)).await?;
    crate::workspaces::emit_workspaces_changed(&app);
    Ok(status)
}

/// Rotates local keyfile 2FA from the staged current keyfile to the staged new
/// keyfile on the active unlocked vault.
#[tauri::command]
pub async fn rotate_vault_keyfile<R: Runtime>(
    current_password: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<KeyfileStatus, CommandError> {
    let slot = state.active_slot();
    let status = rotate_keyfile_in_slot(&slot, Zeroizing::new(current_password)).await?;
    crate::workspaces::emit_workspaces_changed(&app);
    Ok(status)
}

/// Removes local keyfile 2FA on the active unlocked vault using the current
/// password and staged current keyfile, restoring password-only unlock.
#[tauri::command]
pub async fn remove_vault_keyfile<R: Runtime>(
    current_password: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<KeyfileStatus, CommandError> {
    let slot = state.active_slot();
    let status = remove_keyfile_in_slot(&slot, Zeroizing::new(current_password)).await?;
    crate::workspaces::emit_workspaces_changed(&app);
    Ok(status)
}
