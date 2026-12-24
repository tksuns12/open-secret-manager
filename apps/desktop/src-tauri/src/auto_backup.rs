// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in per-vault automatic local encrypted `.osmbackup` (v5) snapshots with
//! bounded rotation (#95).
//!
//! Security & durability invariants:
//! - Disabled by default (`enabled == false`). Nothing is written unless the
//!   owner explicitly picks a destination folder in the native OS folder picker
//!   and enables automatic backups for that vault slot.
//! - Destination paths stay strictly inside Rust; WebView JS only sees a
//!   display-safe folder label.
//! - Fail-closed destination hygiene: symlinks, non-directories, and missing /
//!   unmounted paths are refused before touching any files.
//! - Atomic write & verify-before-rotate: each snapshot is streamed into a
//!   hidden `0600` temp file inside the destination folder (`export_backup_v5`
//!   with `fsync`), cryptographically verified with `Vault::check_backup`, and
//!   only then atomically renamed to `osm-auto-<vault_id_8>-<timestamp>.osmbackup`.
//! - Strict prefix isolation: rotation ONLY deletes regular (non-symlink) files
//!   matching `osm-auto-<vault_id_8>-<YYYYMMDD-HHMMSS>[-NN].osmbackup` for THAT
//!   vault, never touching other vaults' snapshots, manual backups, or
//!   unrelated files — and NEVER runs if the new snapshot failed write or check.

use std::{
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};

use crate::{backup, network, workspaces::VaultSlot, AppState, CommandError};

/// Default number of managed snapshots kept per vault.
pub const DEFAULT_KEEP_COUNT: u16 = 5;
/// Minimum snapshots kept (always preserves at least the latest verified copy).
pub const MIN_KEEP_COUNT: u16 = 1;
/// Maximum snapshots kept per vault.
pub const MAX_KEEP_COUNT: u16 = 50;

const CONFIG_FILE_NAME: &str = "auto-backup.json";
const MANAGED_PREFIX: &str = "osm-auto-";
const MANAGED_SUFFIX: &str = ".osmbackup";
const DAY_SECS: u64 = 86_400;
const WEEK_SECS: u64 = 7 * DAY_SECS;
/// Debounce delay after a local vault mutation when schedule is `OnChange`.
const ON_CHANGE_DEBOUNCE: Duration = Duration::from_secs(30);
/// Interval between periodic checks while the app remains open and unlocked.
const PERIODIC_POLL_INTERVAL: Duration = Duration::from_secs(15 * 60);

fn default_keep_count() -> u16 {
    DEFAULT_KEEP_COUNT
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoBackupSchedule {
    /// Debounced snapshot after vault changes while unlocked.
    #[default]
    OnChange,
    /// Periodic snapshot once every 24 hours while unlocked.
    Daily,
    /// Periodic snapshot once every 7 days while unlocked.
    Weekly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoBackupConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub schedule: AutoBackupSchedule,
    #[serde(default = "default_keep_count")]
    pub keep_count: u16,
    #[serde(default)]
    pub last_snapshot_at: Option<u64>,
    #[serde(default)]
    pub last_snapshot_name: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
}

impl Default for AutoBackupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            folder: None,
            schedule: AutoBackupSchedule::OnChange,
            keep_count: DEFAULT_KEEP_COUNT,
            last_snapshot_at: None,
            last_snapshot_name: None,
            last_error: None,
        }
    }
}

/// Non-secret status returned to Settings; full filesystem paths stay in Rust.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoBackupStatus {
    pub enabled: bool,
    pub has_folder: bool,
    pub folder_label: Option<String>,
    pub schedule: AutoBackupSchedule,
    pub keep_count: u16,
    pub recovery_enabled: bool,
    pub last_snapshot_at: Option<u64>,
    pub last_snapshot_name: Option<String>,
    pub last_error: Option<String>,
    pub snapshot_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotOutcome {
    pub(crate) filename: String,
    pub(crate) items: usize,
    pub(crate) revisions: usize,
    pub(crate) attachments: usize,
    pub(crate) pruned: usize,
}

fn locked() -> CommandError {
    CommandError {
        code: "locked",
        message: "vault is locked".into(),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn config_path(vault_path: &Path) -> PathBuf {
    vault_path.with_file_name(CONFIG_FILE_NAME)
}

pub(crate) fn read_config(vault_path: &Path) -> AutoBackupConfig {
    let Ok(bytes) = std::fs::read(config_path(vault_path)) else {
        return AutoBackupConfig::default();
    };
    let Ok(mut cfg) = serde_json::from_slice::<AutoBackupConfig>(&bytes) else {
        return AutoBackupConfig::default();
    };
    if !(MIN_KEEP_COUNT..=MAX_KEEP_COUNT).contains(&cfg.keep_count) {
        cfg.keep_count = DEFAULT_KEEP_COUNT;
    }
    if cfg.folder.as_deref().is_some_and(|p| p.trim().is_empty()) {
        cfg.folder = None;
    }
    if cfg.folder.is_none() {
        cfg.enabled = false;
    }
    cfg
}

fn write_config(vault_path: &Path, cfg: &AutoBackupConfig) -> Result<(), CommandError> {
    let path = config_path(vault_path);
    serde_json::to_vec_pretty(cfg)
        .map_err(std::io::Error::from)
        .and_then(|bytes| crate::atomic_write(&path, &bytes))
        .map_err(|error| CommandError {
            code: "storage",
            message: format!("could not save auto-backup settings: {error}"),
        })
}

fn display_folder_label(folder: &str) -> String {
    let path = Path::new(folder);
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or(folder);
    label
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect::<String>()
}

/// Validates that `folder` exists, is NOT a symbolic link, and is a directory.
/// Fails closed if the path is missing, unmounted, a symlink, or a regular file.
pub(crate) fn validate_destination_folder(folder: &Path) -> Result<(), CommandError> {
    let meta = std::fs::symlink_metadata(folder).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            CommandError {
                code: "auto_backup_unavailable",
                message: "auto-backup folder is missing or its drive is not mounted".into(),
            }
        } else {
            CommandError {
                code: "auto_backup_unavailable",
                message: format!("auto-backup folder could not be accessed: {err}"),
            }
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(CommandError {
            code: "invalid_destination",
            message: "auto-backup destination cannot be a symbolic link".into(),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(CommandError {
            code: "invalid_destination",
            message: "auto-backup destination must be a folder".into(),
        });
    }
    Ok(())
}

/// Formats UTC `YYYYMMDD-HHMMSS` from Unix seconds (Howard Hinnant civil date).
fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / DAY_SECS) as i64;
    let rem = unix_secs % DAY_SECS;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// First 8 lowercase hex chars of a vault ID, used to isolate per-vault backups.
pub(crate) fn vault_id_prefix_8(vault_id: &[u8]) -> String {
    network::hex(&vault_id[..4.min(vault_id.len())])
}

/// Strictly parses a managed auto-backup filename belonging to `expected_vault_id_8`:
/// `osm-auto-<vault_id_8>-<YYYYMMDD-HHMMSS>[-(NN)].osmbackup`.
///
/// Returns `Some((timestamp, sequence))` for chronological sorting, or `None`
/// for any other vault's snapshots, manual backups, temp files, or unrelated files.
pub(crate) fn parse_managed_snapshot_name(
    name: &str,
    expected_vault_id_8: &str,
) -> Option<(String, u8)> {
    if expected_vault_id_8.len() != 8
        || !expected_vault_id_8
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let rest = name.strip_prefix(MANAGED_PREFIX)?;
    let rest = rest.strip_prefix(expected_vault_id_8)?;
    let rest = rest.strip_prefix('-')?;
    let stem = rest.strip_suffix(MANAGED_SUFFIX)?;

    let (ts, seq) = match stem.len() {
        15 => (stem, 0u8),
        18 => {
            let (ts, tail) = stem.split_at(15);
            let digits = tail.strip_prefix('-')?;
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let seq = digits.parse::<u8>().ok()?;
            if seq == 0 {
                return None;
            }
            (ts, seq)
        }
        _ => return None,
    };

    let bytes = ts.as_bytes();
    if bytes.len() != 15
        || bytes[8] != b'-'
        || !bytes[..8].iter().all(|b| b.is_ascii_digit())
        || !bytes[9..].iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((ts.to_owned(), seq))
}

fn list_managed_snapshots(folder: &Path, vault_id_8: &str) -> Vec<((String, u8), PathBuf)> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        // Never follow or delete symlinks, directories, or special files.
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(key) = parse_managed_snapshot_name(&name, vault_id_8) {
            found.push((key, entry.path()));
        }
    }
    // Newest first.
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found
}

/// Deletes only the oldest managed regular files for `vault_id_8` beyond `keep_count`.
/// Guaranteed to preserve at least `MIN_KEEP_COUNT` (1) newest verified snapshot.
fn rotate_managed_snapshots(folder: &Path, vault_id_8: &str, keep_count: u16) -> usize {
    let keep = usize::from(keep_count.clamp(MIN_KEEP_COUNT, MAX_KEEP_COUNT));
    let snapshots = list_managed_snapshots(folder, vault_id_8);
    let mut removed = 0usize;
    for (_, path) in snapshots.into_iter().skip(keep) {
        // Re-check symlink_metadata right before unlinking so a symlink swapped
        // into place is never followed or deleted unintentionally.
        let is_regular = std::fs::symlink_metadata(&path)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file());
        if is_regular && std::fs::remove_file(&path).is_ok() {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

fn pick_unique_snapshot_path(
    folder: &Path,
    vault_id_8: &str,
    timestamp: &str,
) -> Result<(String, PathBuf), CommandError> {
    let base_name = format!("{MANAGED_PREFIX}{vault_id_8}-{timestamp}{MANAGED_SUFFIX}");
    let base_path = folder.join(&base_name);
    if std::fs::symlink_metadata(&base_path).is_err() {
        return Ok((base_name, base_path));
    }
    for seq in 1u8..=99 {
        let name = format!("{MANAGED_PREFIX}{vault_id_8}-{timestamp}-{seq:02}{MANAGED_SUFFIX}");
        let path = folder.join(&name);
        if std::fs::symlink_metadata(&path).is_err() {
            return Ok((name, path));
        }
    }
    Err(CommandError {
        code: "exists",
        message: "too many automatic snapshots in the same second".into(),
    })
}

fn random_temp_path(folder: &Path) -> Result<PathBuf, CommandError> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|err| CommandError {
        code: "storage",
        message: format!("could not allocate temporary backup name: {err}"),
    })?;
    let hex = network::hex(&nonce);
    Ok(folder.join(format!(".osm-auto-tmp-{hex}.part")))
}

/// Performs one full atomic, verified `.osmbackup` v5 snapshot and rotation for `slot`.
///
/// Order of operations:
/// 1. Validate destination folder fail-closed (no symlink, must exist & be dir).
/// 2. Stream encrypted v5 backup into a private `0600` temp file with `fsync`.
/// 3. Cryptographically verify the temp file via `Vault::check_backup`.
/// 4. Atomically rename temp file to `osm-auto-<vault_id_8>-<timestamp>.osmbackup`.
/// 5. ONLY after verified rename succeeds, rotate excess older snapshots of THAT vault.
/// 6. Update local `backups.json` and synced `osm-backups` timestamp.
pub(crate) async fn write_verified_snapshot_in_slot(
    slot: &VaultSlot,
    folder: &Path,
    keep_count: u16,
    now_secs: u64,
) -> Result<SnapshotOutcome, CommandError> {
    let _guard = slot.auto_backup_lock.lock().await;
    validate_destination_folder(folder)?;

    let mut vault_guard = slot.vault.lock().await;
    let vault = vault_guard
        .as_mut()
        .filter(|v| v.is_unlocked())
        .ok_or_else(locked)?;
    if !vault.recovery_enabled() {
        return Err(osm_vault_core::Error::RecoveryNotEnabled.into());
    }

    let vault_id = vault.vault_id();
    let vault_id_8 = vault_id_prefix_8(&vault_id);
    let tmp_path = random_temp_path(folder)?;

    // Step 1: stream encrypted v5 backup to hidden 0600 temp file (+ fsync).
    if let Err(err) = vault.export_backup_v5(&tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    // Step 2: full cryptographic verification BEFORE atomic rename or rotation.
    let check = match vault.check_backup(&tmp_path) {
        Ok(check) => check,
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err.into());
        }
    };

    // Step 3: re-verify folder hygiene and atomically move into managed filename.
    if let Err(err) = validate_destination_folder(folder) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    let timestamp = format_utc_timestamp(now_secs);
    let (filename, final_path) = match pick_unique_snapshot_path(folder, &vault_id_8, &timestamp) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
    };
    if let Err(err) = std::fs::rename(&tmp_path, &final_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CommandError {
            code: "storage",
            message: format!("could not finalize automatic backup: {err}"),
        });
    }
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(folder) {
        let _ = dir.sync_all();
    }

    // Step 4: rotate ONLY after verified rename succeeded.
    let pruned = rotate_managed_snapshots(folder, &vault_id_8, keep_count);

    // Step 5: record local backup time and update synced `osm-backups` note.
    let _ = backup::note_backup(&slot.path, &vault_id, now_secs);
    let _ = vault.note_backup();
    slot.rows_seen.keep_up(vault);

    Ok(SnapshotOutcome {
        filename,
        items: check.items,
        revisions: check.revisions,
        attachments: check.attachments,
        pruned,
    })
}

fn is_due(cfg: &AutoBackupConfig, now_secs: u64, on_change_trigger: bool) -> bool {
    if !cfg.enabled || cfg.folder.is_none() {
        return false;
    }
    match cfg.schedule {
        AutoBackupSchedule::OnChange => on_change_trigger || cfg.last_snapshot_at.is_none(),
        AutoBackupSchedule::Daily => cfg
            .last_snapshot_at
            .is_none_or(|last| now_secs.saturating_sub(last) >= DAY_SECS),
        AutoBackupSchedule::Weekly => cfg
            .last_snapshot_at
            .is_none_or(|last| now_secs.saturating_sub(last) >= WEEK_SECS),
    }
}

async fn run_if_due<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
    on_change_trigger: bool,
) {
    let cfg = read_config(&slot.path);
    let now_secs = unix_now();
    if !is_due(&cfg, now_secs, on_change_trigger) {
        return;
    }
    let Some(folder_str) = cfg.folder.clone() else {
        return;
    };
    let folder = PathBuf::from(&folder_str);
    match write_verified_snapshot_in_slot(slot, &folder, cfg.keep_count, now_secs).await {
        Ok(outcome) => {
            let mut updated = read_config(&slot.path);
            updated.last_snapshot_at = Some(now_secs);
            updated.last_snapshot_name = Some(outcome.filename);
            updated.last_error = None;
            let _ = write_config(&slot.path, &updated);
            network::schedule_sync_slot_only(app, slot);
        }
        Err(err) if err.code == "locked" => {
            // Vault locked before snapshot ran; leave last_error untouched.
        }
        Err(err) => {
            let mut updated = read_config(&slot.path);
            updated.last_error = Some(err.message);
            let _ = write_config(&slot.path, &updated);
        }
    }
}

/// Schedules a debounced automatic backup after a vault mutation on `slot`.
/// A newer mutation resets the debounce window; locking cancels any pending run.
pub(crate) fn schedule_on_change<R: Runtime>(app: &AppHandle<R>, slot: &Arc<VaultSlot>) {
    let cfg = read_config(&slot.path);
    if !cfg.enabled || cfg.folder.is_none() || cfg.schedule != AutoBackupSchedule::OnChange {
        return;
    }
    let generation = slot.auto_backup_generation.fetch_add(1, Ordering::SeqCst) + 1;
    let app = app.clone();
    let slot = slot.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(ON_CHANGE_DEBOUNCE).await;
        if slot.auto_backup_generation.load(Ordering::SeqCst) == generation {
            run_if_due(&app, &slot, true).await;
        }
    });
}

/// Checks whether an unlocked slot has a due automatic backup immediately after unlock.
pub(crate) fn check_due_on_unlock<R: Runtime>(app: &AppHandle<R>, slot: &Arc<VaultSlot>) {
    let cfg = read_config(&slot.path);
    if !is_due(&cfg, unix_now(), false) {
        return;
    }
    let generation = slot.auto_backup_generation.fetch_add(1, Ordering::SeqCst) + 1;
    let app = app.clone();
    let slot = slot.clone();
    tauri::async_runtime::spawn(async move {
        // Short yield so unlock completes smoothly before writing a snapshot.
        tokio::time::sleep(Duration::from_secs(2)).await;
        if slot.auto_backup_generation.load(Ordering::SeqCst) == generation {
            run_if_due(&app, &slot, false).await;
        }
    });
}

/// Starts a quiet periodic loop checking unlocked slots for due `Daily`/`Weekly` backups.
pub(crate) fn start_periodic_loop<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(PERIODIC_POLL_INTERVAL).await;
            let slots = app.state::<AppState>().all_slots();
            for (_, slot) in slots {
                let is_unlocked = slot
                    .vault
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(osm_vault_core::Vault::is_unlocked);
                if is_unlocked {
                    run_if_due(&app, &slot, false).await;
                }
            }
        }
    });
}

async fn build_status_for_slot(slot: &VaultSlot) -> AutoBackupStatus {
    let cfg = read_config(&slot.path);
    let (recovery_enabled, vault_id_8) = {
        let vault = slot.vault.lock().await;
        match vault.as_ref().filter(|v| v.is_unlocked()) {
            Some(v) => (v.recovery_enabled(), Some(vault_id_prefix_8(&v.vault_id()))),
            None => (false, None),
        }
    };
    let snapshot_count = match (cfg.folder.as_deref(), vault_id_8.as_deref()) {
        (Some(folder), Some(id8)) => {
            let path = Path::new(folder);
            if validate_destination_folder(path).is_ok() {
                list_managed_snapshots(path, id8).len()
            } else {
                0
            }
        }
        _ => 0,
    };
    AutoBackupStatus {
        enabled: cfg.enabled,
        has_folder: cfg.folder.is_some(),
        folder_label: cfg.folder.as_deref().map(display_folder_label),
        schedule: cfg.schedule,
        keep_count: cfg.keep_count,
        recovery_enabled,
        last_snapshot_at: cfg.last_snapshot_at,
        last_snapshot_name: cfg.last_snapshot_name,
        last_error: cfg.last_error,
        snapshot_count,
    }
}

fn folder_dialog<R: Runtime>(app: &AppHandle<R>) -> FileDialogBuilder<R> {
    let mut dialog = app.dialog().file();
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    dialog
}

async fn chosen_folder(
    show: impl FnOnce(Box<dyn FnOnce(Option<tauri_plugin_dialog::FilePath>) + Send>),
) -> Option<PathBuf> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    show(Box::new(move |path| {
        let _ = sender.send(path);
    }));
    receiver.await.ok().flatten()?.into_path().ok()
}

/// Returns the active vault slot's automatic local backup configuration and status.
#[tauri::command]
pub async fn auto_backup_status(
    state: tauri::State<'_, AppState>,
) -> Result<AutoBackupStatus, CommandError> {
    let slot = state.active_slot();
    Ok(build_status_for_slot(&slot).await)
}

/// Opens a native OS folder picker so the owner selects a local destination
/// folder for the active vault's automatic encrypted backups. Path stays in Rust.
#[tauri::command]
pub async fn choose_auto_backup_folder<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<AutoBackupStatus>, CommandError> {
    let slot = state.active_slot();
    {
        let vault = slot.vault.lock().await;
        if !vault
            .as_ref()
            .is_some_and(osm_vault_core::Vault::is_unlocked)
        {
            return Err(locked());
        }
    }
    let mut ask = folder_dialog(&app).set_title("Choose automatic backup folder");
    if let Some(documents) = dirs::document_dir() {
        ask = ask.set_directory(documents);
    }
    let Some(folder) = chosen_folder(|done| ask.pick_folder(done)).await else {
        return Ok(None);
    };
    validate_destination_folder(&folder)?;
    let mut cfg = read_config(&slot.path);
    cfg.folder = Some(folder.to_string_lossy().into_owned());
    cfg.last_error = None;
    write_config(&slot.path, &cfg)?;
    Ok(Some(build_status_for_slot(&slot).await))
}

/// Updates the active vault slot's automatic local backup settings.
#[tauri::command]
pub async fn configure_auto_backup(
    enabled: bool,
    schedule: AutoBackupSchedule,
    keep_count: u16,
    state: tauri::State<'_, AppState>,
) -> Result<AutoBackupStatus, CommandError> {
    if !(MIN_KEEP_COUNT..=MAX_KEEP_COUNT).contains(&keep_count) {
        return Err(CommandError {
            code: "invalid_setting",
            message: format!(
                "keep between {MIN_KEEP_COUNT} and {MAX_KEEP_COUNT} automatic backups"
            ),
        });
    }
    let slot = state.active_slot();
    let recovery_enabled = {
        let vault = slot.vault.lock().await;
        let vault = vault
            .as_ref()
            .filter(|v| v.is_unlocked())
            .ok_or_else(locked)?;
        vault.recovery_enabled()
    };
    let mut cfg = read_config(&slot.path);
    if enabled {
        if !recovery_enabled {
            return Err(osm_vault_core::Error::RecoveryNotEnabled.into());
        }
        let Some(folder) = cfg.folder.as_deref() else {
            return Err(CommandError {
                code: "invalid_setting",
                message: "choose a backup folder before enabling automatic backups".into(),
            });
        };
        validate_destination_folder(Path::new(folder))?;
    }
    cfg.enabled = enabled;
    cfg.schedule = schedule;
    cfg.keep_count = keep_count;
    cfg.last_error = None;
    write_config(&slot.path, &cfg)?;
    if !enabled {
        slot.auto_backup_generation.fetch_add(1, Ordering::SeqCst);
    }
    Ok(build_status_for_slot(&slot).await)
}

/// Disables automatic backups and clears the saved folder for the active slot
/// without deleting any existing backup files on disk.
#[tauri::command]
pub async fn clear_auto_backup_folder(
    state: tauri::State<'_, AppState>,
) -> Result<AutoBackupStatus, CommandError> {
    let slot = state.active_slot();
    {
        let vault = slot.vault.lock().await;
        if !vault
            .as_ref()
            .is_some_and(osm_vault_core::Vault::is_unlocked)
        {
            return Err(locked());
        }
    }
    let mut cfg = read_config(&slot.path);
    cfg.enabled = false;
    cfg.folder = None;
    cfg.last_error = None;
    write_config(&slot.path, &cfg)?;
    slot.auto_backup_generation.fetch_add(1, Ordering::SeqCst);
    Ok(build_status_for_slot(&slot).await)
}

/// Immediately writes and verifies one encrypted v5 snapshot into the active
/// vault's configured folder, rotates excess managed snapshots, and syncs `osm-backups`.
#[tauri::command]
pub async fn run_auto_backup_now<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<AutoBackupStatus, CommandError> {
    let slot = state.active_slot();
    let cfg = read_config(&slot.path);
    let Some(folder_str) = cfg.folder.clone() else {
        return Err(CommandError {
            code: "invalid_setting",
            message: "choose a backup folder first".into(),
        });
    };
    let folder = PathBuf::from(&folder_str);
    let now_secs = unix_now();
    match write_verified_snapshot_in_slot(&slot, &folder, cfg.keep_count, now_secs).await {
        Ok(outcome) => {
            let mut updated = read_config(&slot.path);
            updated.last_snapshot_at = Some(now_secs);
            updated.last_snapshot_name = Some(outcome.filename);
            updated.last_error = None;
            write_config(&slot.path, &updated)?;
            network::schedule_sync_slot_only(&app, &slot);
            Ok(build_status_for_slot(&slot).await)
        }
        Err(err) => {
            let mut updated = read_config(&slot.path);
            updated.last_error = Some(err.message.clone());
            let _ = write_config(&slot.path, &updated);
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use osm_vault_core::{Item, Vault};

    fn make_slot(dir: &Path, pass: &str) -> (VaultSlot, String) {
        let vault_path = dir.join("vault.sqlite3");
        let (mut vault, recovery) = Vault::create(&vault_path, pass).unwrap();
        let mut item = Item::new("GitHub");
        item.username = "dev@example.com".into();
        item.password = "s3cr3t-pass!".into();
        vault.put(item).unwrap();
        let slot = VaultSlot::from_parts(
            osm_vault_core::DEFAULT_SLOT_ID.to_owned(),
            Some(vault),
            vault_path.clone(),
            network::Network::open(&vault_path, Arc::new(osm_vault_peer::NoKeystore)).unwrap(),
            crate::rows_seen::Checkpoint::new(
                Arc::new(crate::rows_seen::MemoryRowsSeen::default()),
            ),
            crate::biometric::BiometricUnlock::disabled_for_tests(),
        );
        (slot, recovery.to_string())
    }

    #[test]
    fn managed_filename_parser_strictly_isolates_vault_prefix() {
        assert_eq!(
            parse_managed_snapshot_name("osm-auto-a1b2c3d4-20261224-123045.osmbackup", "a1b2c3d4"),
            Some(("20261224-123045".into(), 0))
        );
        assert_eq!(
            parse_managed_snapshot_name(
                "osm-auto-a1b2c3d4-20261224-123045-02.osmbackup",
                "a1b2c3d4"
            ),
            Some(("20261224-123045".into(), 2))
        );
        // Another vault's managed backup must never match.
        assert_eq!(
            parse_managed_snapshot_name("osm-auto-deadbeef-20261224-123045.osmbackup", "a1b2c3d4"),
            None
        );
        // Manual backups, temp files, uppercase/malformed prefixes, extra suffixes rejected.
        for other in [
            "Open Secret Manager backup 2026-12-24.osmbackup",
            ".osm-auto-tmp-1234567890abcdef.part",
            "osm-auto-a1b2c3d4-20261224-123045-00.osmbackup",
            "osm-auto-a1b2c3d4-20261224-123045.osmbackup.bak",
            "osm-auto-A1B2C3D4-20261224-123045.osmbackup",
            "notes.txt",
        ] {
            assert_eq!(parse_managed_snapshot_name(other, "a1b2c3d4"), None);
        }
    }

    #[tokio::test]
    async fn snapshot_writes_verified_v5_rotates_only_own_prefix_and_preserves_other_files() {
        let vault_a_dir = tempfile::tempdir().unwrap();
        let vault_b_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();

        let (slot_a, recovery_a) = make_slot(vault_a_dir.path(), "vault-a-pass-1234");
        let (slot_b, _recovery_b) = make_slot(vault_b_dir.path(), "vault-b-pass-1234");

        // Pre-populate unrelated file and manual backup in the same folder.
        let manual = backup_dir
            .path()
            .join("Open Secret Manager backup 2026-12-24.osmbackup");
        let unrelated = backup_dir.path().join("family-photos.txt");
        std::fs::write(&manual, b"manual-backup-bytes").unwrap();
        std::fs::write(&unrelated, b"do-not-touch").unwrap();

        // Take 1 snapshot of vault B first (different vault_id_8).
        let snap_b = write_verified_snapshot_in_slot(&slot_b, backup_dir.path(), 2, 1_766_570_000)
            .await
            .unwrap();
        assert!(backup_dir.path().join(&snap_b.filename).exists());

        // Take 4 snapshots of vault A with keep_count = 2 -> only oldest 2 of vault A pruned.
        let mut names_a = Vec::new();
        for offset in 0u64..4 {
            let outcome = write_verified_snapshot_in_slot(
                &slot_a,
                backup_dir.path(),
                2,
                1_766_570_100 + offset * 60,
            )
            .await
            .unwrap();
            assert_eq!(outcome.items, 1);
            assert!(outcome.filename.starts_with("osm-auto-"));
            assert!(outcome.filename.ends_with(".osmbackup"));
            if offset >= 2 {
                assert_eq!(outcome.pruned, 1);
            } else {
                assert_eq!(outcome.pruned, 0);
            }
            names_a.push(outcome.filename);
        }

        // Oldest 2 of vault A were rotated out; newest 2 remain and verify cryptographically as v5.
        assert!(!backup_dir.path().join(&names_a[0]).exists());
        assert!(!backup_dir.path().join(&names_a[1]).exists());
        for kept in &names_a[2..] {
            let path = backup_dir.path().join(kept);
            assert!(path.exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            let rk = osm_vault_core::RecoveryKey::parse(&recovery_a).unwrap();
            let verified = Vault::verify_backup_file(&path, &rk).unwrap();
            assert_eq!(verified.format_version, 5);
            assert_eq!(verified.check.items, 1);
        }

        // Vault B's snapshot, manual backup, and unrelated file are 100% untouched.
        assert!(backup_dir.path().join(&snap_b.filename).exists());
        assert_eq!(std::fs::read(&manual).unwrap(), b"manual-backup-bytes");
        assert_eq!(std::fs::read(&unrelated).unwrap(), b"do-not-touch");

        // Both local backups.json and synced osm-backups note were updated.
        {
            let guard = slot_a.vault.lock().await;
            let v = guard.as_ref().unwrap();
            assert!(v.last_backup().unwrap().is_some());
        }
    }

    #[tokio::test]
    async fn fails_closed_on_symlink_unmounted_or_locked_and_preserves_last_valid_backup() {
        let vault_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let (slot, _) = make_slot(vault_dir.path(), "vault-fail-closed-1234");

        // Write 1 valid snapshot first.
        let good = write_verified_snapshot_in_slot(&slot, backup_dir.path(), 1, 1_766_580_000)
            .await
            .unwrap();
        let good_path = backup_dir.path().join(&good.filename);
        assert!(good_path.exists());

        // Missing / unmounted folder fails closed.
        let missing = backup_dir.path().join("unmounted-usb-drive");
        let err = write_verified_snapshot_in_slot(&slot, &missing, 1, 1_766_580_100)
            .await
            .unwrap_err();
        assert_eq!(err.code, "auto_backup_unavailable");

        // Regular file as destination fails closed.
        let not_a_dir = backup_dir.path().join("regular-file");
        std::fs::write(&not_a_dir, b"x").unwrap();
        let err = write_verified_snapshot_in_slot(&slot, &not_a_dir, 1, 1_766_580_100)
            .await
            .unwrap_err();
        assert_eq!(err.code, "invalid_destination");

        // Symlink destination fails closed (Unix).
        #[cfg(unix)]
        {
            let link_dir = vault_dir.path().join("symlink-dest");
            std::os::unix::fs::symlink(backup_dir.path(), &link_dir).unwrap();
            let err = write_verified_snapshot_in_slot(&slot, &link_dir, 1, 1_766_580_100)
                .await
                .unwrap_err();
            assert_eq!(err.code, "invalid_destination");
        }

        // Locked vault fails closed AND never deletes the last valid backup.
        slot.lock_state().await;
        let err = write_verified_snapshot_in_slot(&slot, backup_dir.path(), 1, 1_766_580_200)
            .await
            .unwrap_err();
        assert_eq!(err.code, "locked");
        assert!(good_path.exists());
    }

    #[test]
    fn config_defaults_off_and_clamps_corrupt_values_safely() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.sqlite3");

        let default_cfg = read_config(&vault_path);
        assert!(!default_cfg.enabled);
        assert_eq!(default_cfg.keep_count, DEFAULT_KEEP_COUNT);
        assert_eq!(default_cfg.schedule, AutoBackupSchedule::OnChange);
        assert!(default_cfg.folder.is_none());

        // Out-of-range keepCount or enabled without folder fails safe to defaults.
        std::fs::write(
            dir.path().join(CONFIG_FILE_NAME),
            br#"{"enabled": true, "keepCount": 999}"#,
        )
        .unwrap();
        let sanitized = read_config(&vault_path);
        assert!(!sanitized.enabled);
        assert_eq!(sanitized.keep_count, DEFAULT_KEEP_COUNT);
    }
}
