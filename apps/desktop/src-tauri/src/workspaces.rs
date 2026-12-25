// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Multi-vault workspace management for the desktop shell (ADR-0005).
//!
//! Each registered slot (`"default"` or random 16-hex-char ID, max 8 per device)
//! owns a completely independent [`VaultSlot`]: its own `Vault`, `Network`
//! (Raft control plane, TLS transport identity, `MemberEndpoint`, relay client),
//! rollback `Checkpoint`, `BiometricUnlock` record, attachment store, backup
//! selection, import preview, and pending editor attachments.
//!
//! Lock ordering:
//! - `AppState.workspaces` (`std::sync::RwLock`) is held only briefly to clone
//!   `Arc<VaultSlot>` handles or mutate `VaultRegistry` — NEVER across `.await`.
//! - When locking two slots simultaneously (for cross-vault Copy / Move),
//!   `slot.vault` mutexes are always acquired in canonical lexicographical order
//!   of `slot_id`, making cross-vault deadlock impossible.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use osm_vault_core::{Vault, VaultRegistry, VaultSlotMeta, DEFAULT_SLOT_ID};
use osm_vault_peer::Keystore;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Runtime};
use tokio::sync::Mutex;

use crate::{
    archive, attachments, biometric, network, rows_seen, AppState, CommandError, HealthBudget,
};

/// Runtime state for one cryptographically isolated vault slot.
pub(crate) struct VaultSlot {
    pub(crate) slot_id: String,
    pub(crate) vault: Arc<Mutex<Option<Vault>>>,
    /// A copy of a vault put away earlier that the owner has opened.
    pub(crate) archive: Mutex<Option<archive::Opened>>,
    pub(crate) path: PathBuf,
    pub(crate) network: network::Network,
    /// The backup the owner picked to restore into this slot, until restored.
    pub(crate) chosen_backup: std::sync::Mutex<Option<PathBuf>>,
    /// Files picked in this slot's item editor under opaque tokens until saved or discarded.
    pub(crate) pending_attachments: attachments::PendingAttachments,
    /// What an export the owner chose would add, until confirmed or dropped.
    pub(crate) import: Mutex<Option<osm_vault_core::ImportPreview>>,
    /// Encrypted `.kdbx` file (and optional keyfile) staged in Rust RAM awaiting
    /// decryption into [`Self::import`]; cleared immediately on lock or cancel.
    pub(crate) pending_kdbx: Mutex<Option<crate::import::PendingKdbx>>,
    /// Optional KeePass keyfile staged in Rust RAM for the next `.kdbx` export;
    /// cleared on lock, vault switch, explicit removal, or after a successful export.
    pub(crate) pending_kdbx_export_keyfile: Mutex<Option<crate::export::PendingKdbxExportKeyfile>>,
    /// Current local vault keyfile path staged exclusively in Rust RAM for
    /// unlock, credential re-auth, rotation, or removal (ADR-0007 Track A).
    pub(crate) pending_keyfile: Mutex<Option<crate::keyfile::PendingVaultKeyfile>>,
    /// Replacement or newly generated local vault keyfile path staged
    /// exclusively in Rust RAM for enabling or rotating keyfile 2FA.
    pub(crate) pending_new_keyfile: Mutex<Option<crate::keyfile::PendingVaultKeyfile>>,
    /// What this computer last saw this slot's vault file hold.
    pub(crate) rows_seen: rows_seen::Checkpoint,
    /// Rate limit and session cache for `password_health` on this slot.
    pub(crate) health_budget: std::sync::Mutex<HealthBudget>,
    /// Opt-in biometric / Windows Hello unlock for this slot.
    pub(crate) biometric: biometric::BiometricUnlock,
    /// Monotonic token cancelling pending debounced auto-backup snapshots on lock/re-schedule.
    pub(crate) auto_backup_generation: std::sync::atomic::AtomicU64,
    /// Serializes automatic local backup writes on this slot.
    pub(crate) auto_backup_lock: Mutex<()>,
    /// Last scrubbed P2P/relay diagnostics summary produced in Rust RAM for this
    /// slot; cleared on lock or vault switch so clipboard copy never accepts
    /// arbitrary WebView text.
    pub(crate) last_diagnostics_summary: std::sync::Mutex<Option<String>>,
}

impl VaultSlot {
    pub(crate) fn open(
        slot_id: String,
        path: PathBuf,
        keystore: Arc<dyn Keystore>,
        rows_seen_store: Arc<dyn rows_seen::RowsSeen>,
        biometric: biometric::BiometricUnlock,
    ) -> Result<Self, CommandError> {
        network::finish_interrupted_recovery(&path);
        let network = network::Network::open(&path, keystore)?;
        let vault = Vault::open(&path).ok();
        Ok(Self {
            slot_id,
            vault: Arc::new(Mutex::new(vault)),
            archive: Mutex::new(None),
            path,
            network,
            chosen_backup: std::sync::Mutex::new(None),
            pending_attachments: attachments::PendingAttachments::default(),
            import: Mutex::new(None),
            pending_kdbx: Mutex::new(None),
            pending_kdbx_export_keyfile: Mutex::new(None),
            pending_keyfile: Mutex::new(None),
            pending_new_keyfile: Mutex::new(None),
            rows_seen: rows_seen::Checkpoint::new(rows_seen_store),
            health_budget: std::sync::Mutex::new(HealthBudget::default()),
            biometric,
            auto_backup_generation: std::sync::atomic::AtomicU64::new(0),
            auto_backup_lock: Mutex::new(()),
            last_diagnostics_summary: std::sync::Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn from_parts(
        slot_id: String,
        vault: Option<Vault>,
        path: PathBuf,
        network: network::Network,
        rows_seen: rows_seen::Checkpoint,
        biometric: biometric::BiometricUnlock,
    ) -> Self {
        Self {
            slot_id,
            vault: Arc::new(Mutex::new(vault)),
            archive: Mutex::new(None),
            path,
            network,
            chosen_backup: std::sync::Mutex::new(None),
            pending_attachments: attachments::PendingAttachments::default(),
            import: Mutex::new(None),
            pending_kdbx: Mutex::new(None),
            pending_kdbx_export_keyfile: Mutex::new(None),
            pending_keyfile: Mutex::new(None),
            pending_new_keyfile: Mutex::new(None),
            rows_seen,
            health_budget: std::sync::Mutex::new(HealthBudget::default()),
            biometric,
            auto_backup_generation: std::sync::atomic::AtomicU64::new(0),
            auto_backup_lock: Mutex::new(()),
            last_diagnostics_summary: std::sync::Mutex::new(None),
        }
    }

    /// Locks this slot's vault, archive, import preview, staged editor
    /// attachments, health cache, and in-flight pairing. Returns `true` if the
    /// vault or an archive was open.
    pub(crate) async fn lock_state(&self) -> bool {
        self.auto_backup_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut budget) = self.health_budget.lock() {
            budget.clear_cache();
        }
        if let Ok(mut summary) = self.last_diagnostics_summary.lock() {
            *summary = None;
        }
        self.pending_attachments.clear();
        let was_open = {
            let mut vault = self.vault.lock().await;
            let unlocked = vault.as_ref().is_some_and(Vault::is_unlocked);
            if let Some(vault) = vault.as_mut() {
                if unlocked {
                    self.rows_seen.keep_up(vault);
                }
                vault.lock();
            }
            let archive = self.archive.lock().await.take();
            self.import.lock().await.take();
            self.pending_kdbx.lock().await.take();
            self.pending_kdbx_export_keyfile.lock().await.take();
            self.pending_keyfile.lock().await.take();
            self.pending_new_keyfile.lock().await.take();
            unlocked || archive.is_some()
        };
        // Drop `vault`/`archive`/`import` locks before cancelling pairing so we
        // never invert lock order with `start_invite` (`invite -> vault`).
        self.network.cancel_pairing().await;
        was_open
    }

    pub(crate) async fn summary(&self, meta: &VaultSlotMeta, active: bool) -> VaultSlotSummary {
        let (status, item_count, keyfile_required) = {
            let vault = self.vault.lock().await;
            match vault.as_ref() {
                None => ("missing", None, false),
                Some(v) if v.is_unlocked() => {
                    ("unlocked", v.live_item_count().ok(), v.keyfile_required())
                }
                Some(v) => ("locked", None, v.keyfile_required()),
            }
        };
        VaultSlotSummary {
            slot_id: meta.slot_id.clone(),
            name: meta.name.clone(),
            badge_color: meta.badge_color.clone(),
            order: meta.order,
            status,
            active,
            item_count,
            keyfile_required,
            sync: self.network.status_snapshot(),
        }
    }
}

/// Collection of all configured vault slots and the active UI workspace.
pub(crate) struct Workspaces {
    pub(crate) registry: VaultRegistry,
    pub(crate) active_slot_id: String,
    pub(crate) slots: HashMap<String, Arc<VaultSlot>>,
}

impl Workspaces {
    pub(crate) fn load(
        data_dir: &Path,
        keystore: Arc<dyn Keystore>,
        rows_seen_store: Arc<dyn rows_seen::RowsSeen>,
        biometric: &biometric::BiometricUnlock,
    ) -> Result<Self, CommandError> {
        let registry = VaultRegistry::load(data_dir)?;
        let mut slots = HashMap::with_capacity(registry.slots().len());
        for meta in registry.slots() {
            let path = registry.vault_path(&meta.slot_id)?;
            let slot = VaultSlot::open(
                meta.slot_id.clone(),
                path,
                keystore.clone(),
                rows_seen_store.clone(),
                biometric.clone(),
            )?;
            slots.insert(meta.slot_id.clone(), Arc::new(slot));
        }
        let active_slot_id = registry.default_or_first_slot_id().to_owned();
        Ok(Self {
            registry,
            active_slot_id,
            slots,
        })
    }

    #[cfg(test)]
    pub(crate) fn single_for_test(slot: Arc<VaultSlot>) -> Self {
        let data_dir = slot.path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let registry = VaultRegistry::load(&data_dir).unwrap_or_else(|_| {
            VaultRegistry::load(std::env::temp_dir().join("osm-test-fallback"))
                .expect("fallback registry")
        });
        let active_slot_id = slot.slot_id.clone();
        let mut slots = HashMap::new();
        slots.insert(active_slot_id.clone(), slot);
        Self {
            registry,
            active_slot_id,
            slots,
        }
    }

    pub(crate) fn active(&self) -> Arc<VaultSlot> {
        self.slots
            .get(&self.active_slot_id)
            .or_else(|| self.slots.values().next())
            .expect("at least one vault slot is always registered")
            .clone()
    }

    pub(crate) fn get(&self, slot_id: &str) -> Result<Arc<VaultSlot>, CommandError> {
        self.slots
            .get(slot_id)
            .cloned()
            .ok_or_else(|| CommandError {
                code: "not_found",
                message: "vault slot not found".into(),
            })
    }

    pub(crate) fn ordered(&self) -> Vec<(VaultSlotMeta, Arc<VaultSlot>)> {
        self.registry
            .slots()
            .iter()
            .filter_map(|meta| {
                self.slots
                    .get(&meta.slot_id)
                    .map(|s| (meta.clone(), s.clone()))
            })
            .collect()
    }
}

/// Non-secret summary of one vault slot for the sidebar switcher and modals.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSlotSummary {
    pub slot_id: String,
    pub name: String,
    pub badge_color: String,
    pub order: u32,
    /// `"missing"`, `"locked"`, or `"unlocked"`.
    pub status: &'static str,
    pub active: bool,
    /// Live item count while unlocked; `None` while locked or missing.
    pub item_count: Option<usize>,
    /// Whether this device's vault requires a local keyfile in addition to the
    /// master password (ADR-0007 Track A).
    pub keyfile_required: bool,
    pub sync: network::SyncStatus,
}

/// Outcome of copying or moving an item directly between two unlocked vaults in Rust.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferItemResult {
    pub dest_slot_id: String,
    pub dest_item_id: String,
    pub moved: bool,
}

pub(crate) async fn slot_summaries(state: &AppState) -> Vec<VaultSlotSummary> {
    let active_id = state.active_slot_id();
    let ordered = state.all_slots();
    let mut out = Vec::with_capacity(ordered.len());
    for (meta, slot) in ordered {
        out.push(slot.summary(&meta, meta.slot_id == active_id).await);
    }
    out
}

pub(crate) fn emit_workspaces_changed<R: Runtime>(app: &AppHandle<R>) {
    crate::tray::schedule_sync_lock_menu(app);
    let _ = app.emit("workspaces-changed", ());
}

/// Lists all configured vault slots on this device in display order.
#[tauri::command]
pub async fn list_vault_slots(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<VaultSlotSummary>, CommandError> {
    Ok(slot_summaries(&state).await)
}

/// Switches the active workspace in the main window without locking any other vault.
#[tauri::command]
pub async fn select_vault_slot<R: Runtime>(
    slot_id: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Vec<VaultSlotSummary>, CommandError> {
    let (previous, selected) = {
        let mut ws = state.workspaces.write().unwrap_or_else(|e| e.into_inner());
        let prev = ws.active();
        let slot = ws.get(&slot_id)?;
        ws.active_slot_id = slot_id;
        (prev, slot)
    };
    if !Arc::ptr_eq(&previous, &selected) {
        previous.pending_kdbx_export_keyfile.lock().await.take();
        previous.pending_keyfile.lock().await.take();
        previous.pending_new_keyfile.lock().await.take();
        if let Ok(mut summary) = previous.last_diagnostics_summary.lock() {
            *summary = None;
        }
    }
    emit_workspaces_changed(&app);
    let _ = app.emit("vault-changed", ());
    let _ = app.emit("sync-status", selected.network.status_snapshot());
    Ok(slot_summaries(&state).await)
}

/// Registers a brand-new isolated vault slot (max 8 per device) and switches
/// the window to it so the owner can create, join, or restore into it.
#[tauri::command]
pub async fn create_vault_slot<R: Runtime>(
    name: String,
    badge_color: Option<String>,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<VaultSlotSummary, CommandError> {
    let (meta, new_slot) = {
        let mut ws = state.workspaces.write().unwrap_or_else(|e| e.into_inner());
        let meta = ws.registry.create_slot(&name, badge_color.as_deref())?;
        let path = ws.registry.vault_path(&meta.slot_id)?;
        let slot = match VaultSlot::open(
            meta.slot_id.clone(),
            path,
            state.keystore.clone(),
            state.rows_seen_store.clone(),
            state.biometric_template.clone(),
        ) {
            Ok(slot) => Arc::new(slot),
            Err(err) => {
                let _ = ws.registry.remove_slot(&meta.slot_id);
                return Err(err);
            }
        };
        ws.slots.insert(meta.slot_id.clone(), slot.clone());
        ws.active_slot_id = meta.slot_id.clone();
        (meta, slot)
    };
    network::start_slot(&app, new_slot.clone());
    emit_workspaces_changed(&app);
    let _ = app.emit("vault-changed", ());
    let _ = app.emit("sync-status", new_slot.network.status_snapshot());
    Ok(new_slot.summary(&meta, true).await)
}

/// Renames a vault slot and optionally changes its semantic badge color.
#[tauri::command]
pub async fn rename_vault_slot<R: Runtime>(
    slot_id: String,
    name: String,
    badge_color: Option<String>,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<VaultSlotSummary, CommandError> {
    let (meta, slot, active) = {
        let mut ws = state.workspaces.write().unwrap_or_else(|e| e.into_inner());
        let meta = ws
            .registry
            .update_slot(&slot_id, &name, badge_color.as_deref())?;
        let slot = ws.get(&slot_id)?;
        let active = ws.active_slot_id == slot_id;
        (meta, slot, active)
    };
    emit_workspaces_changed(&app);
    Ok(slot.summary(&meta, active).await)
}

/// Removes a local vault slot (refusing to remove the last remaining slot).
/// When `keep_archive` is `true` and the slot has a vault file on disk, its
/// vault files are preserved in an archive folder under `<data_dir>`.
#[tauri::command]
pub async fn remove_vault_slot<R: Runtime>(
    slot_id: String,
    keep_archive: bool,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Vec<VaultSlotSummary>, CommandError> {
    let (slot, was_active, new_active) = {
        let mut ws = state.workspaces.write().unwrap_or_else(|e| e.into_inner());
        if ws.registry.slots().len() <= 1 || ws.slots.len() <= 1 {
            return Err(CommandError {
                code: "invalid_item",
                message: "cannot remove the last remaining vault".into(),
            });
        }
        // Validate slot presence before mutating `vaults.json`.
        let _ = ws.get(&slot_id)?;
        let was_active = ws.active_slot_id == slot_id;
        // Persist `vaults.json` first; `VaultRegistry::remove_slot` rolls back
        // its own in-memory list if saving fails, leaving `ws.slots` and
        // `ws.active_slot_id` untouched on error.
        ws.registry.remove_slot(&slot_id)?;
        let slot = ws.slots.remove(&slot_id).ok_or_else(|| CommandError {
            code: "not_found",
            message: "vault slot not found".into(),
        })?;
        if was_active {
            ws.active_slot_id = ws.registry.default_or_first_slot_id().to_owned();
        }
        let new_active = ws.active();
        (slot, was_active, new_active)
    };

    // The slot is now atomically detached from `Workspaces`; tear down all
    // runtime handles and close the SQLite vault before archiving or deleting
    // its on-disk files.
    state.ssh_agent.clear_slot(&slot_id);
    slot.lock_state().await;
    slot.network.shutdown().await;
    let archive_parent = if keep_archive {
        let archive_slot = state
            .slot(&new_active.slot_id)
            .unwrap_or_else(|_| state.active_slot());
        Some(
            archive_slot
                .path
                .parent()
                .unwrap_or(state.data_dir())
                .to_path_buf(),
        )
    } else {
        None
    };
    {
        let mut vault = slot.vault.lock().await;
        if let Some(inner) = vault.as_mut() {
            inner.lock();
        }
        *vault = None;
        slot.biometric.disable(&slot.path);

        if let Some(archive_parent) = archive_parent.as_deref() {
            if slot.path.symlink_metadata().is_ok() {
                let _ = network::archive_slot_into(&slot.path, archive_parent);
            }
        }
        if slot_id == DEFAULT_SLOT_ID {
            // Never remove `<data_dir>` itself: it owns `vaults.json`, `settings.json`,
            // `browser-link`, `archives`, and `vaults/`.
            let _ = network::remove_slot_files(&slot.path);
        } else if let Some(slot_dir) = slot.path.parent() {
            if std::fs::symlink_metadata(slot_dir)
                .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
            {
                let _ = std::fs::remove_dir_all(slot_dir);
            }
        }
    }
    state.ssh_agent.clear_slot(&slot_id);

    emit_workspaces_changed(&app);
    if was_active {
        let current_active = state
            .slot(&new_active.slot_id)
            .unwrap_or_else(|_| state.active_slot());
        let _ = app.emit("vault-changed", ());
        let _ = app.emit("sync-status", current_active.network.status_snapshot());
    }
    Ok(slot_summaries(&state).await)
}

/// Locks a single vault slot without locking other simultaneously unlocked vaults.
#[tauri::command]
pub async fn lock_vault_slot<R: Runtime>(
    slot_id: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Vec<VaultSlotSummary>, CommandError> {
    let slot = state.slot(&slot_id)?;
    state.ssh_agent.clear_slot(&slot_id);
    crate::clear_last_secret_on_main_thread(&app);
    slot.lock_state().await;
    emit_workspaces_changed(&app);
    if state.active_slot_id() == slot_id {
        let _ = app.emit("vault-locked", ());
    }
    Ok(slot_summaries(&state).await)
}

/// Locks and zeroizes every unlocked vault slot simultaneously.
#[tauri::command]
pub async fn lock_all_vaults<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Vec<VaultSlotSummary>, CommandError> {
    crate::lock_everything_with_app(&app).await;
    emit_workspaces_changed(&app);
    let _ = app.emit("vault-locked", ());
    Ok(slot_summaries(&state).await)
}

/// Copies or moves an item directly between two unlocked vault slots in Rust.
/// Zero plaintext secrets cross the WebView bridge; ADR-0004 attachments are
/// re-encrypted under the destination vault's `vault_id` and fresh `K_att`.
#[tauri::command]
pub async fn copy_or_move_item_to_vault<R: Runtime>(
    source_slot_id: String,
    dest_slot_id: String,
    item_id: String,
    expected_revision: String,
    move_item: bool,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<TransferItemResult, CommandError> {
    if source_slot_id == dest_slot_id {
        return Err(CommandError {
            code: "invalid_item",
            message: "choose a different destination vault".into(),
        });
    }
    let src_slot = state.slot(&source_slot_id)?;
    let dst_slot = state.slot(&dest_slot_id)?;

    // Acquire both vault mutexes in canonical `slot_id` order to make deadlock
    // impossible even under concurrent opposite-direction transfers.
    let created = if source_slot_id < dest_slot_id {
        let mut src_guard = src_slot.vault.lock().await;
        let mut dst_guard = dst_slot.vault.lock().await;
        transfer_locked(
            src_guard.as_mut(),
            dst_guard.as_mut(),
            &item_id,
            &expected_revision,
            move_item,
            &src_slot,
            &dst_slot,
        )?
    } else {
        let mut dst_guard = dst_slot.vault.lock().await;
        let mut src_guard = src_slot.vault.lock().await;
        transfer_locked(
            src_guard.as_mut(),
            dst_guard.as_mut(),
            &item_id,
            &expected_revision,
            move_item,
            &src_slot,
            &dst_slot,
        )?
    };

    if let Ok(mut budget) = dst_slot.health_budget.lock() {
        budget.clear_cache();
    }
    network::schedule_sync_slot(&app, &dst_slot);
    if move_item {
        if let Ok(mut budget) = src_slot.health_budget.lock() {
            budget.clear_cache();
        }
        network::schedule_sync_slot(&app, &src_slot);
    }
    emit_workspaces_changed(&app);
    let _ = app.emit("vault-changed", ());
    Ok(TransferItemResult {
        dest_slot_id,
        dest_item_id: created.item_id,
        moved: move_item,
    })
}

fn transfer_locked(
    src: Option<&mut Vault>,
    dst: Option<&mut Vault>,
    item_id: &str,
    expected_revision: &str,
    move_item: bool,
    src_slot: &VaultSlot,
    dst_slot: &VaultSlot,
) -> Result<osm_vault_core::RevisionInfo, CommandError> {
    let src = src
        .filter(|v| v.is_unlocked())
        .ok_or_else(|| CommandError {
            code: "locked",
            message: "unlock the source vault first".into(),
        })?;
    let dst = dst
        .filter(|v| v.is_unlocked())
        .ok_or_else(|| CommandError {
            code: "locked",
            message: "unlock the destination vault first".into(),
        })?;
    let info = if move_item {
        src.move_item_to(item_id, expected_revision, dst)?
    } else {
        src.copy_item_to(item_id, dst)?
    };
    dst_slot.rows_seen.keep_up(dst);
    if move_item {
        src_slot.rows_seen.keep_up(src);
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tauri::Manager as _;

    fn multi_slot_app_with_biometric(
        dir: &Path,
        biometric: biometric::BiometricUnlock,
    ) -> tauri::App<tauri::test::MockRuntime> {
        let keystore: Arc<dyn Keystore> = Arc::new(osm_vault_peer::NoKeystore);
        let rows_seen_store: Arc<dyn rows_seen::RowsSeen> =
            Arc::new(rows_seen::MemoryRowsSeen::default());
        let workspaces =
            Workspaces::load(dir, keystore.clone(), rows_seen_store.clone(), &biometric).unwrap();
        let anchor = dir.join(osm_vault_core::VAULT_FILE_NAME);
        tauri::test::mock_builder()
            .manage(crate::idle::IdleLock::default())
            .manage(AppState {
                browser: crate::browser::Browser::open(&anchor),
                ssh_agent: crate::ssh_agent::SshAgent::open(dir),
                data_dir: dir.to_path_buf(),
                keystore,
                rows_seen_store,
                biometric_template: biometric,
                workspaces: std::sync::RwLock::new(workspaces),
            })
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap()
    }

    fn multi_slot_app(dir: &Path) -> tauri::App<tauri::test::MockRuntime> {
        multi_slot_app_with_biometric(dir, biometric::BiometricUnlock::disabled_for_tests())
    }

    #[tokio::test]
    async fn multi_vault_slots_unlock_simultaneously_lock_independently_and_transfer_with_attachments(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let app = multi_slot_app(dir.path());
        let handle = app.handle().clone();
        let state = app.state::<AppState>();

        let initial = list_vault_slots(state.clone()).await.unwrap();
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].slot_id, DEFAULT_SLOT_ID);
        assert_eq!(initial[0].name, "Personal");
        assert_eq!(initial[0].status, "missing");

        // Create vault in default slot with a login + attachment.
        crate::create_vault(
            "personal-password-123".into(),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();

        let src_files = tempfile::tempdir().unwrap();
        let key_file = src_files.path().join("recovery.txt");
        std::fs::write(&key_file, b"recovery-code-alpha-9999\n").unwrap();

        let mut login = osm_vault_core::Item::new("Personal GitHub");
        login.username = "me@personal.test".into();
        login.password = "personal-gh-secret".into();
        login.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        login.url = "https://github.com".into();
        let copy_id = login.id.clone();

        let mut note = osm_vault_core::Item::new("Move Me");
        note.kind = osm_vault_core::ItemKind::SecureNote;
        note.notes = "belongs in work".into();
        let move_id = note.id.clone();

        let (copy_rev, move_rev, orig_att_id, personal_vault_id) = {
            let slot = state.active_slot();
            let mut guard = slot.vault.lock().await;
            let v = guard.as_mut().unwrap();
            let info1 = v.put(login).unwrap();
            let (desc, info1_att) = v
                .attach_file(
                    &copy_id,
                    &info1.revision,
                    &key_file,
                    None,
                    Some("text/plain"),
                )
                .unwrap();
            let info2 = v.put(note).unwrap();
            (
                info1_att.revision,
                info2.revision,
                desc.id.clone(),
                v.vault_id(),
            )
        };

        // Add a second isolated vault slot ("Work") while Personal stays unlocked.
        let work = create_vault_slot(
            "Work".into(),
            Some("emerald".into()),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert_eq!(work.name, "Work");
        assert_eq!(work.badge_color, "emerald");
        assert_eq!(work.status, "missing");
        assert!(work.active);

        crate::create_vault("work-password-456".into(), state.clone(), handle.clone())
            .await
            .unwrap();
        let work_vault_id = {
            let slot = state.slot(&work.slot_id).unwrap();
            let guard = slot.vault.lock().await;
            guard.as_ref().unwrap().vault_id()
        };
        assert_ne!(personal_vault_id, work_vault_id);

        // Both slots are unlocked simultaneously.
        let both = list_vault_slots(state.clone()).await.unwrap();
        assert_eq!(both.len(), 2);
        assert_eq!(both[0].status, "unlocked");
        assert_eq!(both[0].item_count, Some(2));
        assert_eq!(both[1].status, "unlocked");
        assert_eq!(both[1].item_count, Some(0));

        // Rename & recolor Work slot.
        let renamed = rename_vault_slot(
            work.slot_id.clone(),
            "Work Vault".into(),
            Some("amber".into()),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert_eq!(renamed.name, "Work Vault");
        assert_eq!(renamed.badge_color, "amber");

        // Zero-plaintext Copy (with attachment) from Personal -> Work Vault.
        let copied = copy_or_move_item_to_vault(
            DEFAULT_SLOT_ID.into(),
            work.slot_id.clone(),
            copy_id.clone(),
            copy_rev,
            false,
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert!(!copied.moved);
        assert_ne!(copied.dest_item_id, copy_id);

        // Zero-plaintext Move from Personal -> Work Vault.
        let moved = copy_or_move_item_to_vault(
            DEFAULT_SLOT_ID.into(),
            work.slot_id.clone(),
            move_id.clone(),
            move_rev,
            true,
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert!(moved.moved);

        // Verify destination holds secrets + re-encrypted attachment; source kept copy & deleted moved.
        {
            let work_slot = state.slot(&work.slot_id).unwrap();
            let guard = work_slot.vault.lock().await;
            let wv = guard.as_ref().unwrap();
            let copied_item = wv.get(&copied.dest_item_id).unwrap().item;
            assert_eq!(copied_item.password, "personal-gh-secret");
            assert_eq!(copied_item.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
            assert_eq!(copied_item.attachments.len(), 1);
            assert_ne!(copied_item.attachments[0].id, orig_att_id);
            let att_text = wv
                .read_attachment_text(&copied.dest_item_id, &copied_item.attachments[0].id)
                .unwrap();
            assert_eq!(att_text.as_str(), "recovery-code-alpha-9999\n");

            let moved_item = wv.get(&moved.dest_item_id).unwrap().item;
            assert_eq!(moved_item.title, "Move Me");
            assert_eq!(moved_item.notes, "belongs in work");
        }
        {
            let personal_slot = state.slot(DEFAULT_SLOT_ID).unwrap();
            let guard = personal_slot.vault.lock().await;
            let pv = guard.as_ref().unwrap();
            assert!(pv.get(&copy_id).is_ok());
            assert!(pv.get(&move_id).is_err());
        }

        // Lock Personal only: Work stays unlocked.
        let after_lock_one = lock_vault_slot(DEFAULT_SLOT_ID.into(), state.clone(), handle.clone())
            .await
            .unwrap();
        assert_eq!(after_lock_one[0].status, "locked");
        assert_eq!(after_lock_one[1].status, "unlocked");

        // Switch to Personal, unlock it, then Lock All locks both simultaneously.
        select_vault_slot(DEFAULT_SLOT_ID.into(), state.clone(), handle.clone())
            .await
            .unwrap();
        crate::unlock_vault(
            "personal-password-123".into(),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        let after_lock_all = lock_all_vaults(state.clone(), handle.clone())
            .await
            .unwrap();
        assert_eq!(after_lock_all[0].status, "locked");
        assert_eq!(after_lock_all[1].status, "locked");

        // Remove Work slot with archive enabled; last remaining slot cannot be removed.
        let remaining =
            remove_vault_slot(work.slot_id.clone(), true, state.clone(), handle.clone())
                .await
                .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].slot_id, DEFAULT_SLOT_ID);
        assert!(!dir.path().join("vaults").join(&work.slot_id).exists());
        assert!(!archive::list_archives(state.clone())
            .await
            .unwrap()
            .is_empty());

        let last_err =
            remove_vault_slot(DEFAULT_SLOT_ID.into(), false, state.clone(), handle.clone())
                .await
                .unwrap_err();
        assert_eq!(last_err.code, "invalid_item");

        network::close_all(&handle).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_remove_vault_slot_on_last_two_slots_preserves_surviving_slot() {
        let dir = tempfile::tempdir().unwrap();
        let bio_store = Arc::new(biometric::tests::MemoryBiometricStore::default());
        let bio_auth = Arc::new(biometric::tests::FakeBiometricAuth::new(
            osm_desktop_session::BiometricKind::TouchId,
            osm_desktop_session::BiometricOutcome::Verified {
                domain_state: Some(b"touch-id-v1".to_vec()),
            },
        ));
        let biometric = biometric::BiometricUnlock::with_backends(bio_store.clone(), bio_auth);
        let app = multi_slot_app_with_biometric(dir.path(), biometric);
        let handle = app.handle().clone();
        let state = app.state::<AppState>();

        // Configure Personal (default) slot with a secret item and biometric unlock.
        crate::create_vault("personal-pass-1234".into(), state.clone(), handle.clone())
            .await
            .unwrap();
        let personal_item_id = {
            let slot = state.slot(DEFAULT_SLOT_ID).unwrap();
            let mut guard = slot.vault.lock().await;
            let mut item = osm_vault_core::Item::new("Personal Secret");
            item.password = "personal-only-secret".into();
            guard.as_mut().unwrap().put(item).unwrap().item_id
        };
        let personal_bio =
            biometric::enable_biometric_unlock("personal-pass-1234".into(), state.clone())
                .await
                .unwrap();
        assert!(personal_bio.enabled);

        // Create and configure Work slot with a secret item and biometric unlock.
        let work = create_vault_slot(
            "Work".into(),
            Some("emerald".into()),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        crate::create_vault("work-pass-5678".into(), state.clone(), handle.clone())
            .await
            .unwrap();
        let work_item_id = {
            let slot = state.slot(&work.slot_id).unwrap();
            let mut guard = slot.vault.lock().await;
            let mut item = osm_vault_core::Item::new("Work Secret");
            item.password = "work-only-secret".into();
            guard.as_mut().unwrap().put(item).unwrap().item_id
        };
        let work_bio = biometric::enable_biometric_unlock("work-pass-5678".into(), state.clone())
            .await
            .unwrap();
        assert!(work_bio.enabled);
        assert_eq!(bio_store.len(), 2);

        // Fire two concurrent `remove_vault_slot` calls targeting the last two slots.
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let b1 = barrier.clone();
        let h1 = handle.clone();
        let task_default = tokio::spawn(async move {
            b1.wait().await;
            let s = h1.state::<AppState>();
            remove_vault_slot(DEFAULT_SLOT_ID.into(), false, s, h1.clone()).await
        });
        let b2 = barrier.clone();
        let h2 = handle.clone();
        let work_id_for_task = work.slot_id.clone();
        let task_work = tokio::spawn(async move {
            b2.wait().await;
            let s = h2.state::<AppState>();
            remove_vault_slot(work_id_for_task, false, s, h2.clone()).await
        });

        let (res_default, res_work) = tokio::join!(task_default, task_work);
        let res_default = res_default.unwrap();
        let res_work = res_work.unwrap();

        let (survivor_id, expected_item_id, expected_password) = match (res_default, res_work) {
            (Ok(remaining), Err(err)) => {
                assert_eq!(err.code, "invalid_item");
                assert_eq!(remaining.len(), 1);
                assert_eq!(remaining[0].slot_id, work.slot_id);
                (work.slot_id.clone(), work_item_id, "work-only-secret")
            }
            (Err(err), Ok(remaining)) => {
                assert_eq!(err.code, "invalid_item");
                assert_eq!(remaining.len(), 1);
                assert_eq!(remaining[0].slot_id, DEFAULT_SLOT_ID);
                (
                    DEFAULT_SLOT_ID.to_owned(),
                    personal_item_id,
                    "personal-only-secret",
                )
            }
            (Ok(_), Ok(_)) => panic!("both concurrent removals of the last two slots succeeded"),
            (Err(e1), Err(e2)) => {
                panic!("both concurrent removals failed unexpectedly: {e1:?}, {e2:?}")
            }
        };

        // The surviving slot must remain registered on disk, unlocked, readable, and active.
        let summaries = list_vault_slots(state.clone()).await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].slot_id, survivor_id);
        assert_eq!(summaries[0].status, "unlocked");
        assert_eq!(summaries[0].item_count, Some(1));
        assert!(summaries[0].active);

        let persisted = VaultRegistry::load(dir.path()).unwrap();
        assert_eq!(persisted.slots().len(), 1);
        assert_eq!(persisted.slots()[0].slot_id, survivor_id);

        let survivor_slot = state.slot(&survivor_id).unwrap();
        {
            let guard = survivor_slot.vault.lock().await;
            let vault = guard
                .as_ref()
                .expect("surviving slot vault handle must remain intact");
            assert!(vault.is_unlocked());
            let stored = vault.get(&expected_item_id).unwrap().item;
            assert_eq!(stored.password, expected_password);
        }
        assert!(
            Vault::open(&survivor_slot.path).is_ok(),
            "surviving slot vault file must remain openable on disk"
        );

        // The removed slot's biometric entry is gone, while the surviving slot's
        // biometric registration remains completely intact and functional.
        assert_eq!(bio_store.len(), 1);
        let bio_status = biometric::biometric_unlock_status(state.clone())
            .await
            .unwrap();
        assert!(bio_status.enabled);
        lock_vault_slot(survivor_id.clone(), state.clone(), handle.clone())
            .await
            .unwrap();
        biometric::unlock_with_biometrics(state.clone(), handle.clone())
            .await
            .unwrap();
        {
            let guard = survivor_slot.vault.lock().await;
            assert!(guard.as_ref().is_some_and(Vault::is_unlocked));
        }

        network::close_all(&handle).await;
    }

    #[tokio::test]
    async fn remove_vault_slot_detaches_atomically_before_teardown_and_rejects_in_flight_races() {
        let dir = tempfile::tempdir().unwrap();
        let app = multi_slot_app(dir.path());
        let handle = app.handle().clone();
        let state = app.state::<AppState>();

        crate::create_vault("personal-pass-1234".into(), state.clone(), handle.clone())
            .await
            .unwrap();
        let work = create_vault_slot(
            "Work".into(),
            Some("amber".into()),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        crate::create_vault("work-pass-5678".into(), state.clone(), handle.clone())
            .await
            .unwrap();

        // Hold the Work slot's vault mutex so `remove_vault_slot(work)` pauses inside
        // async teardown right after atomically detaching the slot from `Workspaces`.
        let work_slot = state.slot(&work.slot_id).unwrap();
        let held_vault_guard = work_slot.vault.lock().await;

        let h_remove = handle.clone();
        let work_id = work.slot_id.clone();
        let remove_task = tokio::spawn(async move {
            let s = h_remove.state::<AppState>();
            remove_vault_slot(work_id, false, s, h_remove.clone()).await
        });

        // Wait until `remove_vault_slot` has detached `work` and is waiting on `work_slot.vault`.
        for _ in 0..100 {
            if state.slot(&work.slot_id).is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(state.slot(&work.slot_id).is_err());

        // While teardown of `work` is still in flight, concurrent operations targeting
        // `work` must fail with `not_found`, and removing the last surviving slot must
        // fail immediately without touching `DEFAULT_SLOT_ID`.
        let sel_err = select_vault_slot(work.slot_id.clone(), state.clone(), handle.clone())
            .await
            .unwrap_err();
        assert_eq!(sel_err.code, "not_found");

        let ren_err = rename_vault_slot(
            work.slot_id.clone(),
            "Renamed".into(),
            None,
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(ren_err.code, "not_found");

        let last_err =
            remove_vault_slot(DEFAULT_SLOT_ID.into(), false, state.clone(), handle.clone())
                .await
                .unwrap_err();
        assert_eq!(last_err.code, "invalid_item");

        // Release the vault lock so `remove_vault_slot(work)` finishes teardown cleanly.
        drop(held_vault_guard);
        let remaining = remove_task.await.unwrap().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].slot_id, DEFAULT_SLOT_ID);
        assert_eq!(remaining[0].status, "unlocked");
        assert!(!dir.path().join("vaults").join(&work.slot_id).exists());

        network::close_all(&handle).await;
    }
}
