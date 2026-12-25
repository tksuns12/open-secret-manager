// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Integration tests for mobile backup reminders (`backup_age`) and in-app
//! conflict inspection / resolution (`conflict_versions`, `resolve_entry`).

use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use osm_mobile::{
    default_password_options, generate_password, Device, MobileError, PasswordOptions,
};
use osm_vault_core::{Item, ItemKind, PendingDevice, Vault};

const DAY: u64 = 86_400;

fn random_password() -> String {
    generate_password(default_password_options()).unwrap()
}

fn random_secret_token() -> String {
    generate_password(PasswordOptions {
        length: 24,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: false,
        avoid_look_alike: true,
    })
    .unwrap()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_id(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn short_hex(bytes: &[u8; 16]) -> String {
    bytes[..4].iter().map(|b| format!("{b:02x}")).collect()
}

fn copy_of_frozen_vault() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("device");
    std::fs::create_dir_all(&folder).unwrap();
    let frozen = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vault-core/fixtures/format-7/vault.sqlite3");
    std::fs::copy(frozen, folder.join("vault.sqlite3")).unwrap();
    (dir, folder)
}

/// Joins a second device into `primary`'s vault and mutually authorizes both
/// devices, mirroring real P2P enrollment without needing sockets.
fn join_peer(primary: &mut Vault, peer_path: &std::path::Path, peer_pw: &str) -> Vault {
    let pending = PendingDevice::generate();
    let material = primary.enrollment_material().unwrap();
    let mut peer = Vault::join(peer_path, peer_pw, pending, material).unwrap();
    primary
        .authorize_device(peer.device_id().unwrap(), peer.device_public_key().unwrap())
        .unwrap();
    // Sync all existing revisions from primary into peer so both start converged.
    for rev in primary.encrypted_revisions().unwrap() {
        let _ = peer.apply_encrypted_revision(rev).unwrap();
    }
    peer
}

#[test]
fn backup_age_tracks_unbacked_local_and_synced_osm_backups_and_guards_lock() {
    let dir = tempfile::tempdir().unwrap();

    // No vault yet.
    let empty_dir = dir.path().join("empty");
    let empty = Device::open_listening_on(empty_dir, 0).unwrap();
    assert!(matches!(empty.backup_age(), Err(MobileError::NoVault)));

    // Create two devices sharing one vault so we can exchange `osm-backups`.
    let phone_dir = dir.path().join("phone");
    let peer_dir = dir.path().join("peer");
    std::fs::create_dir_all(&phone_dir).unwrap();
    std::fs::create_dir_all(&peer_dir).unwrap();

    let pw_phone = random_password();
    let pw_peer = random_password();
    let (mut phone_core, recovery_key) =
        Vault::create(phone_dir.join("vault.sqlite3"), &pw_phone).unwrap();
    let vault_id = phone_core.vault_id();
    let mut peer_core = join_peer(&mut phone_core, &peer_dir.join("vault.sqlite3"), &pw_peer);
    let peer_short = short_hex(&peer_core.device_id().unwrap());
    // Enable recovery on peer as well so it can note a backup.
    peer_core.enable_recovery(&recovery_key).unwrap();
    drop(phone_core);

    let device = Device::open_listening_on(phone_dir.clone(), 0).unwrap();
    assert!(matches!(device.backup_age(), Err(MobileError::Locked)));

    device.unlock(pw_phone.clone()).unwrap();
    let first = device.backup_age().unwrap();
    assert_eq!(first.days, None);
    assert!(!first.due);
    assert_eq!(first.device, None);

    // Backdate `since` in `backups.json` by 1 day -> unbacked reminder becomes due.
    let record_path = phone_dir.join("backups.json");
    let now = now_secs();
    std::fs::write(
        &record_path,
        serde_json::to_vec(&serde_json::json!({
            "vault": hex_id(&vault_id),
            "since": now.saturating_sub(DAY + 60),
            "last_backup": null
        }))
        .unwrap(),
    )
    .unwrap();
    let unbacked_due = device.backup_age().unwrap();
    assert_eq!(unbacked_due.days, None);
    assert!(unbacked_due.due);
    assert_eq!(unbacked_due.device, None);

    // Export a verified backup from the phone -> clears reminder immediately.
    let backup_file = dir.path().join("phone-backup.osmbackup");
    device
        .export_backup_to_file(backup_file.to_string_lossy().into_owned())
        .unwrap();
    let after_export = device.backup_age().unwrap();
    assert_eq!(after_export.days, Some(0));
    assert!(!after_export.due);
    assert_eq!(after_export.device, None);

    // Backdate local record by 31 days and have the peer device note a fresh
    // cross-device `osm-backups` revision, then deliver it into the phone's vault.
    device.lock();
    drop(device);
    std::fs::write(
        &record_path,
        serde_json::to_vec(&serde_json::json!({
            "vault": hex_id(&vault_id),
            "since": now.saturating_sub(60 * DAY),
            "last_backup": now.saturating_sub(31 * DAY)
        }))
        .unwrap(),
    )
    .unwrap();

    let note_rev = peer_core.note_backup().unwrap();
    let peer_bundle = peer_core.revisions_by_id(&[note_rev.revision]).unwrap();
    let mut phone_reopen = Vault::open(phone_dir.join("vault.sqlite3")).unwrap();
    phone_reopen.unlock(&pw_phone).unwrap();
    for signed in peer_bundle {
        let _ = phone_reopen.apply_encrypted_revision(signed).unwrap();
    }
    drop(phone_reopen);

    let device_after_sync = Device::open_listening_on(phone_dir, 0).unwrap();
    device_after_sync.unlock(pw_phone).unwrap();
    let synced_age = device_after_sync.backup_age().unwrap();
    assert_eq!(synced_age.days, Some(0));
    assert!(!synced_age.due);
    assert_eq!(synced_age.device.as_deref(), Some(peer_short.as_str()));

    // Verify recovery-disabled joined phone never sets `due = true` even after 10 days unbacked.
    let clean_a_dir = dir.path().join("clean-a");
    let clean_b_dir = dir.path().join("clean-b");
    std::fs::create_dir_all(&clean_a_dir).unwrap();
    std::fs::create_dir_all(&clean_b_dir).unwrap();
    let pw_a = random_password();
    let pw_b = random_password();
    let (mut clean_a, _) = Vault::create(clean_a_dir.join("vault.sqlite3"), &pw_a).unwrap();
    let clean_b = join_peer(&mut clean_a, &clean_b_dir.join("vault.sqlite3"), &pw_b);
    let clean_vid = clean_b.vault_id();
    assert!(!clean_b.recovery_enabled());
    drop(clean_b);
    drop(clean_a);
    std::fs::write(
        clean_b_dir.join("backups.json"),
        serde_json::to_vec(&serde_json::json!({
            "vault": hex_id(&clean_vid),
            "since": now.saturating_sub(10 * DAY),
            "last_backup": null
        }))
        .unwrap(),
    )
    .unwrap();
    let clean_dev = Device::open_listening_on(clean_b_dir, 0).unwrap();
    clean_dev.unlock(pw_b).unwrap();
    let clean_age = clean_dev.backup_age().unwrap();
    assert_eq!(clean_age.days, None);
    assert!(!clean_age.due);
}

#[test]
fn conflict_versions_exposes_only_non_secret_metadata_and_resolve_entry_settles_fork() {
    let dir = tempfile::tempdir().unwrap();
    let dev_a_dir = dir.path().join("dev-a");
    let dev_b_dir = dir.path().join("dev-b");
    std::fs::create_dir_all(&dev_a_dir).unwrap();
    std::fs::create_dir_all(&dev_b_dir).unwrap();

    let pw_a = random_password();
    let pw_b = random_password();
    let secret_base = random_secret_token();
    let secret_a = random_secret_token();
    let secret_b = random_secret_token();
    let custom_secret_a = random_secret_token();
    let custom_secret_b = random_secret_token();
    let totp_a = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let totp_b = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U";

    let (mut vault_a, _) = Vault::create(dev_a_dir.join("vault.sqlite3"), &pw_a).unwrap();
    let mut base = Item::default();
    base.title = "Cloud Console".into();
    base.kind = ItemKind::Login;
    base.username = "ops@example.test".into();
    base.password = secret_base;
    base.url = "https://console.example.test".into();
    base.extra_urls = vec!["https://sso.example.test".into()];
    base.notes = "initial note".into();
    base.tags = vec!["infra".into()];
    let item_id = base.id.clone();
    let base_rev = vault_a.put(base.clone()).unwrap().revision;

    let mut vault_b = join_peer(&mut vault_a, &dev_b_dir.join("vault.sqlite3"), &pw_b);
    let dev_a_short = short_hex(&vault_a.device_id().unwrap());
    let dev_b_short = short_hex(&vault_b.device_id().unwrap());

    // Edit on device A (including an attachment and secret changes).
    let mut item_a = base.clone();
    item_a.title = "Cloud Console (Phone)".into();
    item_a.username = "phone-ops@example.test".into();
    item_a.password = secret_a.clone();
    item_a.totp_secret = Some(totp_a.into());
    item_a.notes = "edited on phone".into();
    item_a
        .custom_fields
        .insert("Recovery PIN".into(), custom_secret_a.clone());
    let rev_a1 = vault_a.update(item_a, &base_rev).unwrap().revision;
    let att_file = dir.path().join("recovery-codes.txt");
    let att_secret_text = format!("secret-attachment-{}", random_secret_token());
    std::fs::write(&att_file, &att_secret_text).unwrap();
    vault_a
        .attach_file(
            &item_id,
            &rev_a1,
            &att_file,
            Some("recovery-codes.txt"),
            Some("text/plain"),
        )
        .unwrap();

    // Concurrent edit on device B.
    base.title = "Cloud Console (Laptop)".into();
    base.username = "laptop-ops@example.test".into();
    base.url = "https://admin.example.test".into();
    base.extra_urls = vec!["https://auth.example.test".into()];
    base.password = secret_b.clone();
    base.totp_secret = Some(totp_b.into());
    base.notes = "edited on laptop".into();
    base.tags = vec!["infra".into(), "prod".into()];
    base.custom_fields
        .insert("Recovery PIN".into(), custom_secret_b.clone());
    let rev_b = vault_b.update(base, &base_rev).unwrap().revision;

    // Deliver B's conflicting revision to A.
    let b_revs = vault_b.revisions_by_id(&[rev_b]).unwrap();
    for signed in b_revs {
        let _ = vault_a.apply_encrypted_revision(signed).unwrap();
    }
    drop(vault_a);
    drop(vault_b);

    let device = Device::open_listening_on(dev_a_dir, 0).unwrap();
    assert!(matches!(
        device.conflict_versions(item_id.clone()),
        Err(MobileError::Locked)
    ));
    device.unlock(pw_a).unwrap();

    let listed = device.items().unwrap();
    let summary = listed.iter().find(|i| i.id == item_id).unwrap();
    assert!(summary.conflict);

    let versions = device.conflict_versions(item_id.clone()).unwrap();
    assert_eq!(versions.len(), 2);

    // Zero secret leakage across all fields and Debug output!
    let debug_dump = format!("{versions:?}");
    for secret in [
        secret_a.as_str(),
        secret_b.as_str(),
        custom_secret_a.as_str(),
        custom_secret_b.as_str(),
        totp_a,
        totp_b,
        att_secret_text.as_str(),
    ] {
        assert!(
            !debug_dump.contains(secret),
            "conflict summary leaked secret into Debug output"
        );
    }

    let ver_a = versions.iter().find(|v| v.this_device).unwrap();
    let ver_b = versions.iter().find(|v| !v.this_device).unwrap();
    assert_eq!(ver_a.device, dev_a_short);
    assert_eq!(ver_b.device, dev_b_short);
    assert!(ver_a.saved_at.is_some());
    assert!(ver_b.saved_at.is_some());
    assert_eq!(ver_a.title, "Cloud Console (Phone)");
    assert_eq!(ver_b.title, "Cloud Console (Laptop)");
    assert_eq!(ver_a.attachments.len(), 1);
    assert_eq!(ver_a.attachments[0].filename, "recovery-codes.txt");
    assert_eq!(
        ver_a.attachments[0].plaintext_size,
        att_secret_text.len() as u64
    );
    assert!(ver_b.attachments.is_empty());
    for expected_field in [
        "title",
        "username",
        "password",
        "website",
        "one-time code",
        "notes",
        "other fields",
        "tags",
        "attachments",
    ] {
        assert!(
            ver_a.differs.iter().any(|f| f == expected_field),
            "missing differing field {expected_field} in {:?}",
            ver_a.differs
        );
    }

    let heads: Vec<String> = versions.iter().map(|v| v.revision.clone()).collect();

    // Keeping a revision outside the reviewed heads is rejected.
    assert!(matches!(
        device.resolve_entry(item_id.clone(), "not-a-head".into(), heads.clone()),
        Err(MobileError::InvalidItem { .. })
    ));

    // Stale head set (e.g. a superseded revision or unknown head) is rejected with ChangedElsewhere.
    assert!(matches!(
        device.resolve_entry(
            item_id.clone(),
            ver_b.revision.clone(),
            vec![ver_b.revision.clone(), base_rev],
        ),
        Err(MobileError::ChangedElsewhere)
    ));

    // Keeping device B's version settles the conflict cleanly.
    device
        .resolve_entry(item_id.clone(), ver_b.revision.clone(), heads)
        .unwrap();

    let resolved = device.item(item_id.clone()).unwrap();
    assert!(!resolved.conflict);
    assert_eq!(resolved.title, "Cloud Console (Laptop)");
    assert_eq!(resolved.username, "laptop-ops@example.test");
    assert_eq!(resolved.url, "https://admin.example.test");
    assert_eq!(resolved.extra_urls, vec!["https://auth.example.test"]);
    assert_eq!(device.password(item_id).unwrap(), secret_b);
}

#[test]
fn resolve_entry_can_keep_deletion_in_edit_vs_delete_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let dev_a_dir = dir.path().join("dev-a");
    let dev_b_dir = dir.path().join("dev-b");
    std::fs::create_dir_all(&dev_a_dir).unwrap();
    std::fs::create_dir_all(&dev_b_dir).unwrap();

    let pw_a = random_password();
    let pw_b = random_password();
    let (mut vault_a, _) = Vault::create(dev_a_dir.join("vault.sqlite3"), &pw_a).unwrap();
    let mut item = Item::default();
    item.title = "Temporary Note".into();
    item.kind = ItemKind::SecureNote;
    item.notes = "original".into();
    let item_id = item.id.clone();
    let base_rev = vault_a.put(item.clone()).unwrap().revision;

    let mut vault_b = join_peer(&mut vault_a, &dev_b_dir.join("vault.sqlite3"), &pw_b);

    // Device A edits while Device B deletes.
    item.notes = "edited on phone".into();
    vault_a.update(item, &base_rev).unwrap();
    let del_rev = vault_b.delete(&item_id, &base_rev).unwrap().revision;
    for signed in vault_b.revisions_by_id(&[del_rev]).unwrap() {
        let _ = vault_a.apply_encrypted_revision(signed).unwrap();
    }
    drop(vault_a);
    drop(vault_b);

    let device = Device::open_listening_on(dev_a_dir, 0).unwrap();
    device.unlock(pw_a).unwrap();

    let versions = device.conflict_versions(item_id.clone()).unwrap();
    assert_eq!(versions.len(), 2);
    let deleted_head = versions.iter().find(|v| v.deleted).unwrap();
    let live_head = versions.iter().find(|v| !v.deleted).unwrap();
    assert_eq!(live_head.notes, "edited on phone");

    let heads: Vec<String> = versions.iter().map(|v| v.revision.clone()).collect();
    device
        .resolve_entry(item_id.clone(), deleted_head.revision.clone(), heads)
        .unwrap();

    assert!(matches!(
        device.item(item_id.clone()),
        Err(MobileError::NotFound)
    ));
    assert!(device
        .deleted_items()
        .unwrap()
        .iter()
        .any(|d| d.id == item_id));
}

#[test]
fn conflict_versions_and_resolve_work_on_frozen_format_7_vault() {
    let (_dir, folder) = copy_of_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    device
        .unlock("fixture password, not a secret".into())
        .unwrap();

    let conflicted = device
        .items()
        .unwrap()
        .into_iter()
        .find(|i| i.conflict)
        .expect("frozen format-7 vault contains a conflicted item");
    let versions = device.conflict_versions(conflicted.id.clone()).unwrap();
    assert!(versions.len() >= 2);
    let heads: Vec<String> = versions.iter().map(|v| v.revision.clone()).collect();
    let keep = versions.iter().find(|v| !v.deleted).unwrap();
    device
        .resolve_entry(conflicted.id.clone(), keep.revision.clone(), heads)
        .unwrap();
    assert!(!device.item(conflicted.id).unwrap().conflict);
}
