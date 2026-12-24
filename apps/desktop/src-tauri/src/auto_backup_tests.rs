// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Unit tests for opt-in automatic local encrypted backups with rotation (#95).

use std::{path::Path, sync::Arc};

use osm_vault_core::{Item, Vault};

use crate::{
    auto_backup::{
        parse_managed_snapshot_name, read_config, write_verified_snapshot_in_slot,
        AutoBackupSchedule, DEFAULT_KEEP_COUNT,
    },
    network,
    workspaces::VaultSlot,
};

fn random_test_password() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS CSPRNG");
    network::hex(&bytes)
}

fn make_slot(dir: &Path) -> (VaultSlot, String) {
    let vault_path = dir.join("vault.sqlite3");
    let pass = random_test_password();
    let (mut vault, recovery) = Vault::create(&vault_path, &pass).unwrap();
    let mut item = Item::new("GitHub");
    item.username = "dev@example.com".into();
    item.password = random_test_password();
    vault.put(item).unwrap();
    let slot = VaultSlot::from_parts(
        osm_vault_core::DEFAULT_SLOT_ID.to_owned(),
        Some(vault),
        vault_path.clone(),
        network::Network::open(&vault_path, Arc::new(osm_vault_peer::NoKeystore)).unwrap(),
        crate::rows_seen::Checkpoint::new(Arc::new(crate::rows_seen::MemoryRowsSeen::default())),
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
        parse_managed_snapshot_name("osm-auto-a1b2c3d4-20261224-123045-02.osmbackup", "a1b2c3d4"),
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

    let (slot_a, recovery_a) = make_slot(vault_a_dir.path());
    let (slot_b, _recovery_b) = make_slot(vault_b_dir.path());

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
    let (slot, _) = make_slot(vault_dir.path());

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
        dir.path().join("auto-backup.json"),
        br#"{"enabled": true, "keepCount": 999}"#,
    )
    .unwrap();
    let sanitized = read_config(&vault_path);
    assert!(!sanitized.enabled);
    assert_eq!(sanitized.keep_count, DEFAULT_KEEP_COUNT);
}
