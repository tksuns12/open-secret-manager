// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Exporting the unlocked vault as either an encrypted KeePass `.kdbx` v4.0
//! database or an unencrypted FIDO CXF 1.0 JSON file.
//!
//! For both formats, the owner must confirm this device's current vault
//! password before the save dialog opens, and the serialized output is written
//! directly to disk from native code (`0600`, `create_new`) without ever
//! crossing into the WebView. Only the chosen path and non-secret item counts
//! are returned to the window.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use osm_vault_core::{
    CxfExportOptions, KdbxCipher, KdbxExportOptions, KdbxExportSummary, MAX_KEYFILE_BYTES,
};
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::{backup, workspaces::VaultSlot, AppState, CommandError};

const FILTER_KIND: &str = "FIDO Credential Exchange (JSON)";
const EXTENSION: &str = "json";
const KDBX_FILTER_KIND: &str = "KeePass Database (KDBX 4)";
const KDBX_EXTENSION: &str = "kdbx";

/// Optional KeePass keyfile staged exclusively in Rust RAM for `.kdbx` export.
#[derive(Clone)]
pub(crate) struct PendingKdbxExportKeyfile {
    pub(crate) bytes: Zeroizing<Vec<u8>>,
}

/// Non-secret summary returned to the desktop window after an encrypted KDBX export.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedKdbx {
    pub(crate) path: String,
    pub(crate) items: usize,
    pub(crate) logins: usize,
    pub(crate) notes: usize,
    pub(crate) cards: usize,
    pub(crate) identities: usize,
    pub(crate) attachments: usize,
    pub(crate) skipped_attachments: usize,
    pub(crate) skipped_passkeys: usize,
    pub(crate) skipped_ssh_keys: usize,
}

/// Non-secret summary returned to the desktop window after a FIDO CXF export.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedCxf {
    pub(crate) path: String,
    pub(crate) items: usize,
    pub(crate) logins: usize,
    pub(crate) notes: usize,
    pub(crate) cards: usize,
    pub(crate) identities: usize,
    pub(crate) passkeys: usize,
    pub(crate) skipped_passkeys: usize,
}

fn locked() -> CommandError {
    CommandError {
        code: "locked",
        message: "vault is locked".into(),
    }
}

async fn verify_unlocked_password_slot(
    slot: &VaultSlot,
    password: Zeroizing<String>,
) -> Result<(), CommandError> {
    let pending_keyfile = crate::keyfile::pending_current_path(slot).await;
    let vault = slot.vault.clone().lock_owned().await;
    tokio::task::spawn_blocking(move || -> Result<(), CommandError> {
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        vault.verify_credentials(&password, pending_keyfile.as_deref())?;
        Ok(())
    })
    .await
    .map_err(|error| CommandError {
        code: "storage",
        message: error.to_string(),
    })?
}

async fn choose_save_path<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    let mut ask = app
        .dialog()
        .file()
        .add_filter(FILTER_KIND, &[EXTENSION])
        .set_title("Export vault (unencrypted FIDO CXF)")
        .set_file_name(format!(
            "Open Secret Manager {}.cxf.{EXTENSION}",
            backup::today()
        ));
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

/// Verifies this device's current password, opens the native save dialog, and
/// exports live vault items as FIDO CXF 1.0 JSON directly from Rust.
/// Returns `None` if the owner closed the save dialog.
#[tauri::command]
pub async fn export_fido_cxf<R: Runtime>(
    current_password: String,
    include_passkeys: bool,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<ExportedCxf>, CommandError> {
    let slot = state.active_slot();
    let current_password = Zeroizing::new(current_password);
    // Do not ask where to save if the vault is locked or the password is wrong.
    verify_unlocked_password_slot(&slot, Zeroizing::new((*current_password).clone())).await?;
    let Some(path) = choose_save_path(&app).await else {
        return Ok(None);
    };
    write_slot(&slot, current_password, &path, include_passkeys)
        .await
        .map(Some)
}

/// Verifies `current_password` and writes a FIDO CXF 1.0 JSON export directly
/// to `path`, refusing to overwrite an existing file.
#[cfg(test)]
pub(crate) async fn write(
    state: &AppState,
    current_password: Zeroizing<String>,
    path: &Path,
    include_passkeys: bool,
) -> Result<ExportedCxf, CommandError> {
    write_slot(
        &state.active_slot(),
        current_password,
        path,
        include_passkeys,
    )
    .await
}

pub(crate) async fn write_slot(
    slot: &VaultSlot,
    current_password: Zeroizing<String>,
    path: &Path,
    include_passkeys: bool,
) -> Result<ExportedCxf, CommandError> {
    let pending_keyfile = crate::keyfile::pending_current_path(slot).await;
    let vault = slot.vault.clone().lock_owned().await;
    let path_owned = path.to_path_buf();
    let summary = tokio::task::spawn_blocking(move || -> Result<osm_vault_core::CxfExportSummary, CommandError> {
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        vault
            .export_fido_cxf_with_keyfile(
                &current_password,
                pending_keyfile.as_deref(),
                &path_owned,
                CxfExportOptions { include_passkeys },
            )
            .map_err(|error| match error {
                osm_vault_core::Error::Io(io)
                    if io.kind() == std::io::ErrorKind::AlreadyExists =>
                {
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
    crate::keyfile::clear_current_in_slot(slot).await;
    Ok(ExportedCxf {
        path: path.to_string_lossy().into_owned(),
        items: summary.items,
        logins: summary.logins,
        notes: summary.notes,
        cards: summary.cards,
        identities: summary.identities,
        passkeys: summary.passkeys,
        skipped_passkeys: summary.skipped_passkeys,
    })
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

fn parse_kdbx_cipher(cipher: Option<&str>) -> Result<KdbxCipher, CommandError> {
    match cipher.unwrap_or("chacha20").trim() {
        "" | "chacha20" => Ok(KdbxCipher::ChaCha20),
        "aes256" => Ok(KdbxCipher::Aes256Cbc),
        _ => Err(CommandError {
            code: "invalid_setting",
            message: "unsupported KDBX cipher; choose chacha20 or aes256".into(),
        }),
    }
}

async fn choose_kdbx_save_path<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    let mut ask = app
        .dialog()
        .file()
        .add_filter(KDBX_FILTER_KIND, &[KDBX_EXTENSION])
        .set_title("Export vault (encrypted KeePass .kdbx)")
        .set_file_name(format!(
            "Open Secret Manager {}.{KDBX_EXTENSION}",
            backup::today()
        ));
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

pub(crate) async fn stage_kdbx_export_keyfile_in_slot(
    slot: &VaultSlot,
    path: &Path,
) -> Result<String, CommandError> {
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(|vault| vault.is_unlocked())
    {
        return Err(locked());
    }
    let max_bytes = MAX_KEYFILE_BYTES as u64;
    let file = std::fs::File::open(path).map_err(|error| CommandError {
        code: "invalid_item",
        message: format!("the key file cannot be read: {error}"),
    })?;
    let meta = file.metadata().map_err(|error| CommandError {
        code: "invalid_item",
        message: format!("the key file cannot be read: {error}"),
    })?;
    if !meta.is_file() {
        return Err(CommandError {
            code: "invalid_item",
            message: "the chosen key file is not a regular file".into(),
        });
    }
    if meta.len() > max_bytes {
        return Err(CommandError {
            code: "invalid_item",
            message: "the key file exceeds the 1 MiB limit".into(),
        });
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| CommandError {
            code: "invalid_item",
            message: format!("the key file cannot be read: {error}"),
        })?;
    if bytes.is_empty() {
        return Err(CommandError {
            code: "invalid_item",
            message: "the key file is empty".into(),
        });
    }
    if bytes.len() as u64 > max_bytes {
        return Err(CommandError {
            code: "invalid_item",
            message: "the key file exceeds the 1 MiB limit".into(),
        });
    }
    let file_name = sanitized_basename(path);
    *slot.pending_kdbx_export_keyfile.lock().await = Some(PendingKdbxExportKeyfile { bytes });
    Ok(file_name)
}

#[cfg(test)]
pub(crate) async fn stage_kdbx_export_keyfile(
    state: &AppState,
    path: &Path,
) -> Result<String, CommandError> {
    stage_kdbx_export_keyfile_in_slot(&state.active_slot(), path).await
}

/// Opens a native file dialog to stage an optional KeePass key file (`<= 1 MiB`)
/// in Rust RAM for the next encrypted `.kdbx` export.
#[tauri::command]
pub async fn choose_kdbx_export_keyfile<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<String>, CommandError> {
    let slot = state.active_slot();
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(|vault| vault.is_unlocked())
    {
        return Err(locked());
    }
    let mut ask = app
        .dialog()
        .file()
        .set_title("Choose a KeePass key file for export (optional)");
    if let Some(window) = app.get_webview_window("main") {
        ask = ask.set_parent(&window);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    ask.pick_file(move |path| {
        let _ = sender.send(path);
    });
    let Some(path) = receiver
        .await
        .ok()
        .flatten()
        .and_then(|path| path.into_path().ok())
    else {
        return Ok(None);
    };
    stage_kdbx_export_keyfile_in_slot(&slot, &path)
        .await
        .map(Some)
}

/// Clears any optional KeePass key file staged for `.kdbx` export.
#[tauri::command]
pub async fn clear_kdbx_export_keyfile(
    state: tauri::State<'_, AppState>,
) -> Result<(), CommandError> {
    state
        .active_slot()
        .pending_kdbx_export_keyfile
        .lock()
        .await
        .take();
    Ok(())
}

/// Verifies this device's current password, opens the native save dialog, and
/// writes an encrypted KeePass `.kdbx` v4.0 archive directly from Rust.
/// Returns `None` if the owner closed the save dialog.
#[tauri::command]
pub async fn export_kdbx<R: Runtime>(
    current_password: String,
    export_password: String,
    cipher: Option<String>,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<ExportedKdbx>, CommandError> {
    let (slot, vault_name) = state.active_slot_with_name();
    let cipher = parse_kdbx_cipher(cipher.as_deref())?;
    let current_password = Zeroizing::new(current_password);
    let export_password = Zeroizing::new(export_password);
    let has_keyfile = slot.pending_kdbx_export_keyfile.lock().await.is_some();
    if export_password.is_empty() && !has_keyfile {
        return Err(CommandError {
            code: "invalid_item",
            message: "enter a KeePass database password or choose a key file".into(),
        });
    }
    verify_unlocked_password_slot(&slot, Zeroizing::new((*current_password).clone())).await?;
    let Some(path) = choose_kdbx_save_path(&app).await else {
        return Ok(None);
    };
    let options = KdbxExportOptions {
        cipher,
        database_name: vault_name,
        ..KdbxExportOptions::default()
    };
    let exported =
        write_kdbx_slot(&slot, current_password, export_password, &path, options).await?;
    slot.pending_kdbx_export_keyfile.lock().await.take();
    Ok(Some(exported))
}

#[cfg(test)]
pub(crate) async fn write_kdbx(
    state: &AppState,
    current_password: Zeroizing<String>,
    export_password: Zeroizing<String>,
    path: &Path,
    options: KdbxExportOptions,
) -> Result<ExportedKdbx, CommandError> {
    let slot = state.active_slot();
    let exported = write_kdbx_slot(&slot, current_password, export_password, path, options).await?;
    slot.pending_kdbx_export_keyfile.lock().await.take();
    Ok(exported)
}

pub(crate) async fn write_kdbx_slot(
    slot: &VaultSlot,
    current_password: Zeroizing<String>,
    export_password: Zeroizing<String>,
    path: &Path,
    options: KdbxExportOptions,
) -> Result<ExportedKdbx, CommandError> {
    let keyfile_bytes = slot
        .pending_kdbx_export_keyfile
        .lock()
        .await
        .as_ref()
        .map(|pending| pending.bytes.clone());
    if export_password.is_empty() && keyfile_bytes.is_none() {
        return Err(CommandError {
            code: "invalid_item",
            message: "enter a KeePass database password or choose a key file".into(),
        });
    }
    let pending_keyfile = crate::keyfile::pending_current_path(slot).await;
    let vault = slot.vault.clone().lock_owned().await;
    let path_owned = path.to_path_buf();
    let summary = tokio::task::spawn_blocking(
        move || -> Result<KdbxExportSummary, CommandError> {
            let vault = vault
                .as_ref()
                .filter(|vault| vault.is_unlocked())
                .ok_or_else(locked)?;
            vault
                .export_kdbx_with_keyfile(
                    &current_password,
                    pending_keyfile.as_deref(),
                    &path_owned,
                    &export_password,
                    keyfile_bytes.as_deref().map(Vec::as_slice),
                    &options,
                )
                .map_err(|error| match error {
                    osm_vault_core::Error::Io(io)
                        if io.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        CommandError {
                            code: "exists",
                            message: "a file of that name is already there, and an existing file is never replaced: choose another name".into(),
                        }
                    }
                    error => error.into(),
                })
        },
    )
    .await
    .map_err(|error| CommandError {
        code: "storage",
        message: error.to_string(),
    })??;
    crate::keyfile::clear_current_in_slot(slot).await;
    Ok(ExportedKdbx {
        path: path.to_string_lossy().into_owned(),
        items: summary.items,
        logins: summary.logins,
        notes: summary.notes,
        cards: summary.cards,
        identities: summary.identities,
        attachments: summary.attachments,
        skipped_attachments: summary.skipped_attachments,
        skipped_passkeys: summary.skipped_passkeys,
        skipped_ssh_keys: summary.skipped_ssh_keys,
    })
}
