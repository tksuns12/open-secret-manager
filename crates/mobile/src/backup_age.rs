// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Backup reminder state for mobile vaults, matching Desktop's `backup.rs` rules:
//!
//! - Stores a small non-secret `backups.json` beside `vault.sqlite3` recording
//!   the vault ID, when this phone first saw the vault (`since`), and when this
//!   phone last saved an `.osmbackup` archive (`last_backup`).
//! - Merges that local timestamp with cross-device `osm-backups` notes synced
//!   through the vault (`Vault::last_backup()`), taking whichever is later.
//! - Reminds after 1 whole day when no device has backed up the vault yet, and
//!   after 30 whole days since the latest backup once one exists.
//! - Never marks a backup due while recovery is disabled on this phone (a phone
//!   without the recovery wrapper cannot write an `.osmbackup` archive).

use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use crate::BackupAge;

pub(crate) const RECORD_FILE: &str = "backups.json";
pub(crate) const DAY: u64 = 86_400;
pub(crate) const FIRST_REMIND_AFTER_DAYS: u64 = 1;
pub(crate) const REMIND_AFTER_DAYS: u64 = 30;
const MAX_RECORD_BYTES: u64 = 4_096;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq)]
struct BackupRecord {
    vault: String,
    since: u64,
    last_backup: Option<u64>,
}

fn hex_id(vault_id: &[u8; 32]) -> String {
    vault_id.iter().map(|b| format!("{b:02x}")).collect()
}

fn record_path(dir: &Path) -> PathBuf {
    dir.join(RECORD_FILE)
}

fn read_record(dir: &Path, vault_hex: &str) -> Option<BackupRecord> {
    let path = record_path(dir);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_RECORD_BYTES {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let obj = value.as_object()?;
    let vault = obj.get("vault")?.as_str()?;
    if vault != vault_hex {
        return None;
    }
    let since = obj.get("since")?.as_u64()?;
    let last_backup = match obj.get("last_backup") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(v.as_u64()?),
    };
    Some(BackupRecord {
        vault: vault.to_owned(),
        since,
        last_backup,
    })
}

fn write_record(dir: &Path, record: &BackupRecord) -> std::io::Result<()> {
    let path = record_path(dir);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to follow symlink for backups.json",
            ));
        }
    }
    let json = serde_json::json!({
        "vault": record.vault,
        "since": record.since,
        "last_backup": record.last_backup,
    });
    let payload = serde_json::to_vec_pretty(&json).map_err(std::io::Error::other)?;
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("{RECORD_FILE}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Records that this phone saved a verified `.osmbackup` archive for `vault_id` at `at`.
pub(crate) fn note_local_backup(dir: &Path, vault_id: &[u8; 32], at: u64) -> std::io::Result<()> {
    let id = hex_id(vault_id);
    let since = read_record(dir, &id).map_or(at, |record| record.since);
    write_record(
        dir,
        &BackupRecord {
            vault: id,
            since,
            last_backup: Some(at),
        },
    )
}

/// Computes backup age and reminder status for `vault_id` at `at`, merging
/// local `backups.json` with any synced `osm-backups` note (`noted`).
pub(crate) fn backup_age_with(
    dir: &Path,
    vault_id: &[u8; 32],
    recovery: bool,
    noted: Option<(u64, Option<String>)>,
    at: u64,
) -> BackupAge {
    let id = hex_id(vault_id);
    let record = read_record(dir, &id).unwrap_or_else(|| {
        let record = BackupRecord {
            vault: id,
            since: at,
            last_backup: None,
        };
        let _ = write_record(dir, &record);
        record
    });
    // This phone's own backup or the vault's synced `osm-backups` note, whichever is later.
    let last = match (record.last_backup, noted) {
        (Some(own), Some((other, _))) if own >= other => Some((own, None)),
        (_, Some(noted)) => Some(noted),
        (own, None) => own.map(|own| (own, None)),
    };
    let days = last
        .as_ref()
        .map(|(last_at, _)| at.saturating_sub(*last_at) / DAY);
    let counted =
        at.saturating_sub(last.as_ref().map_or(record.since, |(last_at, _)| *last_at)) / DAY;
    let after = if last.is_some() {
        REMIND_AFTER_DAYS
    } else {
        FIRST_REMIND_AFTER_DAYS
    };
    BackupAge {
        days,
        due: recovery && counted >= after,
        device: last.and_then(|(_, device)| device),
    }
}

#[cfg(test)]
#[path = "backup_age_tests.rs"]
mod tests;
