// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! An earlier copy of the vault's file put in its place, found at the next
//! unlock from what this computer kept, outside the file, of what the file
//! held: through the real commands on the mock runtime, with the keystore
//! in memory and outliving each run of the app, as the system's does.

use std::{path::Path, sync::Arc};

use tauri::Manager;

use crate::{
    backup, lock_vault, network,
    network_tests::{put, shell_keeping, titles, until_devices, PASSWORD},
    rows_seen::{self, MemoryRowsSeen, RowsSeen},
    unlock_vault, AppState,
};

/// One run of the app on `dir`, keeping its counts in `rows`: `run` is given
/// the app's handle, and the app is stopped after it, locked or not.
async fn run_app<F, T>(dir: &Path, rows: &Arc<MemoryRowsSeen>, run: F) -> T
where
    F: AsyncFnOnce(&tauri::AppHandle<tauri::test::MockRuntime>) -> T,
{
    let app = shell_keeping(dir, rows.clone());
    let handle = app.handle().clone();
    let result = run(&handle).await;
    network::close_all(&handle).await;
    drop(handle);
    drop(app);
    result
}

async fn unlock(app: &tauri::AppHandle<tauri::test::MockRuntime>) {
    unlock_vault(PASSWORD.into(), app.state(), app.clone())
        .await
        .unwrap();
}

async fn lock(app: &tauri::AppHandle<tauri::test::MockRuntime>) {
    lock_vault(app.state(), app.clone()).await.unwrap();
}

async fn told(app: &tauri::AppHandle<tauri::test::MockRuntime>) -> bool {
    crate::rows_changed(app.state()).await.unwrap()
}

async fn sealed_rows(app: &tauri::AppHandle<tauri::test::MockRuntime>) -> u64 {
    let state = app.state::<AppState>();
    let vault = state.active_slot().vault.clone().lock_owned().await;
    vault.as_ref().unwrap().sealed_rows().unwrap()
}

/// The vault and a copy of its file, kept once a first run made a vault
/// with one item and locked it.
async fn a_vault_and_its_copy(dir: &Path, copy: &Path, rows: &Arc<MemoryRowsSeen>) {
    run_app(dir, rows, async |app| {
        crate::create_vault(PASSWORD.into(), app.state(), app.clone())
            .await
            .unwrap();
        put(app, "Kept").await;
        lock(app).await;
    })
    .await;
    std::fs::copy(dir.join("vault.sqlite3"), copy).unwrap();
}

#[test]
fn an_earlier_copy_of_the_file_put_back_is_said_until_the_owner_confirms_it() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;

        // Later runs add two items: one kept up with after it was written,
        // as every write of the owner's is, and one at the lock.
        let seen = run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!told(app).await);
            put(app, "Later").await;
            rows_seen::keep_up(app).await;
            put(app, "Later still").await;
            let seen = sealed_rows(app).await;
            lock(app).await;
            seen
        })
        .await;

        // The copy put back: its own seal holds, but it holds less than this
        // computer saw. That is said at each unlock until the owner confirms.
        std::fs::copy(&copy, dir.join("vault.sqlite3")).unwrap();
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(sealed_rows(app).await < seen);
            assert!(told(app).await);
            assert_eq!(titles(app).await, ["Kept"]);
            lock(app).await;
            unlock(app).await;
            assert!(told(app).await);
            crate::confirm_rows_changed(app.state()).await.unwrap();
            assert!(!told(app).await);
            lock(app).await;
        })
        .await;

        // Confirmed, the file is taken as it is.
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!told(app).await);
        })
        .await;
    });
}

#[test]
fn an_app_stopped_before_it_kept_up_with_its_writes_says_nothing() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;
        // Written, then stopped while unlocked: what was kept is behind.
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            put(app, "Written last").await;
        })
        .await;
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!told(app).await);
            assert_eq!(titles(app).await, ["Kept", "Written last"]);
        })
        .await;
    });
}

#[test]
fn without_a_keystore_nothing_is_kept_and_an_unlock_says_nothing() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    rows.set_absent();
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            put(app, "Later").await;
            lock(app).await;
        })
        .await;
        std::fs::copy(&copy, dir.join("vault.sqlite3")).unwrap();
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!told(app).await);
            assert_eq!(titles(app).await, ["Kept"]);
        })
        .await;
    });
}

/// Starting over takes what the vault's file holds into a new vault: it
/// is refused while an earlier copy put in the file's place has not been
/// confirmed, and goes ahead once it has.
#[test]
fn starting_over_waits_for_the_owner_to_confirm_a_file_set_back() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            put(app, "Later").await;
            rows_seen::keep_up(app).await;
            lock(app).await;
        })
        .await;
        std::fs::copy(&copy, dir.join("vault.sqlite3")).unwrap();
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(told(app).await);
            until_devices(app, "ready", |info| info.setup == "ready").await;
            let refused = network::recover_vault(PASSWORD.into(), app.state(), app.clone())
                .await
                .err()
                .unwrap();
            assert_eq!(refused.code, "rows_changed");
            crate::confirm_rows_changed(app.state()).await.unwrap();
            network::recover_vault(PASSWORD.into(), app.state(), app.clone())
                .await
                .unwrap();
            assert_eq!(titles(app).await, ["Kept"]);
        })
        .await;
    });
}

#[test]
fn a_keystore_that_does_not_answer_is_said_at_every_unlock_and_taken_for_no_set_back() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            put(app, "Later").await;
            lock(app).await;
        })
        .await;
        // The earlier copy is put back while the keystore does not answer.
        rows.set_unavailable();
        std::fs::copy(&copy, dir.join("vault.sqlite3")).unwrap();
        run_app(dir, &rows, async |app| {
            for _ in 0..2 {
                unlock(app).await;
                // Said as a check not made, not as rows taken out: the seal
                // is left as it is, and the next unlock says it again.
                assert!(crate::rows_unchecked(app.state()).await.unwrap());
                assert!(!told(app).await);
                lock(app).await;
            }
        })
        .await;
        // Once it answers again, the copy put back meanwhile is found.
        rows.set_answering();
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!crate::rows_unchecked(app.state()).await.unwrap());
            assert!(told(app).await);
            assert_eq!(titles(app).await, ["Kept"]);
        })
        .await;
    });
}

/// An entry that is not a number is taken for none and written over: who
/// can write it can lower the count anyway.
#[test]
fn an_entry_that_is_not_a_number_is_taken_for_none() {
    assert_eq!(crate::rows_seen::kept_count(" 12 "), Some(12));
    assert_eq!(crate::rows_seen::kept_count("twelve"), None);
    assert_eq!(crate::rows_seen::kept_count(""), None);
}

async fn active_device_id(app: &tauri::AppHandle<tauri::test::MockRuntime>) -> [u8; 16] {
    let state = app.state::<AppState>();
    let vault = state.active_slot().vault.clone().lock_owned().await;
    vault.as_ref().unwrap().device_id().unwrap()
}

/// Every vault-mutating command (`delete_entry`, `backup::write`, `set_relay`,
/// `resolve_entry`, `accept_held`, `discard_held`) must advance `rows_seen`
/// synchronously before returning, without waiting for the 2-second debounced
/// sync timer or a manual lock.
#[test]
fn vault_mutations_advance_rows_seen_synchronously_without_waiting_for_sync_timer() {
    use osm_vault_core::{Item, PendingDevice, Vault};

    let (dir, peer_dir, backup_dir, copy_dir) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let rows = Arc::new(MemoryRowsSeen::default());

    tauri::async_runtime::block_on(async {
        run_app(dir.path(), &rows, async |app| {
            crate::create_vault(PASSWORD.into(), app.state(), app.clone())
                .await
                .unwrap();
            let device = active_device_id(app).await;

            // Create two items so we can delete one and create a conflict on the other.
            let mut to_delete = Item::new("Disposable");
            to_delete.password = "temp-pass".into();
            let mut shared = Item::new("Shared");
            shared.password = "initial".into();
            let (del_id, del_rev, shared_id, shared_rev, material, peer_revs_for_conflict) = {
                let state = app.state::<AppState>();
                let slot = state.active_slot();
                let mut vault = slot.vault.lock().await;
                let vault = vault.as_mut().unwrap();
                let d = vault.put(to_delete).unwrap();
                let s = vault.put(shared.clone()).unwrap();
                let material = vault.enrollment_material().unwrap();
                let peer_dev = PendingDevice::generate();
                vault
                    .authorize_device(peer_dev.device_id(), peer_dev.public_key())
                    .unwrap();
                let mut peer_vault = Vault::join(
                    peer_dir.path().join("vault.sqlite3"),
                    PASSWORD,
                    peer_dev,
                    material,
                )
                .unwrap();
                // Sync the initial `Shared` revision into `peer_vault`.
                for rev in vault.encrypted_revisions().unwrap() {
                    peer_vault.stage_revision(rev).unwrap();
                }
                peer_vault.process_staged().unwrap();
                // Produce a concurrent edit on `peer_vault` for `resolve_entry`.
                let mut peer_edit = peer_vault.get(&s.item_id).unwrap().item.clone();
                peer_edit.password = "peer-branch".into();
                peer_vault.update(peer_edit, &s.revision).unwrap();
                let peer_id = peer_vault.device_id().unwrap();
                let conflict_revs: Vec<_> = peer_vault
                    .encrypted_revisions()
                    .unwrap()
                    .into_iter()
                    .filter(|r| r.author_device_id == peer_id)
                    .collect();
                slot.rows_seen.keep_up(vault);
                (
                    d.item_id,
                    d.revision,
                    s.item_id,
                    s.revision,
                    (peer_vault, peer_id),
                    conflict_revs,
                )
            };
            let (mut peer_vault, peer_id) = material;

            // 1. `delete_entry` advances `rows_seen` synchronously.
            let before = rows.get(&device).unwrap().unwrap();
            crate::delete_entry(del_id, del_rev, app.state(), app.clone())
                .await
                .unwrap();
            let after_delete = sealed_rows(app).await;
            assert!(after_delete > before);
            assert_eq!(rows.get(&device).unwrap(), Some(after_delete));

            // 2. `backup::write` (`write_slot` -> `vault.note_backup()`) advances `rows_seen` synchronously.
            let backup_file = backup_dir.path().join("snap.osmbackup");
            backup::write(&app.state(), &backup_file).await.unwrap();
            let after_backup = sealed_rows(app).await;
            assert!(after_backup > after_delete);
            assert_eq!(rows.get(&device).unwrap(), Some(after_backup));

            // 3. `network::set_relay` advances `rows_seen` synchronously.
            let relay_code =
                osm_vault_peer::RelayCode::new("relay.example:47830", [7; 32], [9; 32])
                    .unwrap()
                    .encode()
                    .unwrap()
                    .to_string();
            network::set_relay(Some(relay_code), app.clone())
                .await
                .unwrap();
            let after_relay = sealed_rows(app).await;
            assert!(after_relay > after_backup);
            assert_eq!(rows.get(&device).unwrap(), Some(after_relay));

            // 4. `resolve_entry` advances `rows_seen` synchronously.
            {
                let state = app.state::<AppState>();
                let slot = state.active_slot();
                let mut vault = slot.vault.lock().await;
                let vault = vault.as_mut().unwrap();
                // Create local concurrent edit so `Shared` has 2 heads once peer's arrives.
                let mut local_edit = vault.get(&shared_id).unwrap().item.clone();
                local_edit.password = "local-branch".into();
                vault.update(local_edit, &shared_rev).unwrap();
                for rev in peer_revs_for_conflict {
                    vault.stage_revision(rev).unwrap();
                }
                vault.process_staged().unwrap();
                slot.rows_seen.keep_up(vault);
            }
            let before_resolve = rows.get(&device).unwrap().unwrap();
            let versions = crate::list_versions(shared_id.clone(), app.state())
                .await
                .unwrap();
            assert_eq!(versions.len(), 2);
            let heads: Vec<String> = versions.iter().map(|v| v.revision.clone()).collect();
            crate::resolve_entry(
                shared_id.clone(),
                versions[0].revision.clone(),
                heads,
                app.state(),
                app.clone(),
            )
            .await
            .unwrap();
            let after_resolve = sealed_rows(app).await;
            assert!(after_resolve > before_resolve);
            assert_eq!(rows.get(&device).unwrap(), Some(after_resolve));

            // 5 & 6. `accept_held` and `discard_held` (for a revoked device) each
            // advance `rows_seen` synchronously.
            let late_revs: Vec<_> = {
                let mut held_a = Item::new("Held Accept");
                held_a.password = "a".into();
                let mut held_b = Item::new("Held Discard");
                held_b.password = "b".into();
                let info_a = peer_vault.put(held_a).unwrap();
                let info_b = peer_vault.put(held_b).unwrap();
                peer_vault
                    .encrypted_revisions()
                    .unwrap()
                    .into_iter()
                    .filter(|r| r.item_id == info_a.item_id || r.item_id == info_b.item_id)
                    .collect()
            };
            {
                let state = app.state::<AppState>();
                let slot = state.active_slot();
                let mut vault = slot.vault.lock().await;
                let vault = vault.as_mut().unwrap();
                vault.revoke_device(peer_id).unwrap();
                for rev in late_revs {
                    vault.stage_revision(rev).unwrap();
                }
                let processed = vault.process_staged().unwrap();
                assert_eq!(processed.quarantined, 2);
                slot.rows_seen.keep_up(vault);
            }
            let held = crate::list_held(app.state()).await.unwrap();
            assert_eq!(held.len(), 2);
            let to_accept = held
                .iter()
                .find(|h| h.title == "Held Accept")
                .unwrap()
                .revision
                .clone();
            let to_discard = held
                .iter()
                .find(|h| h.title == "Held Discard")
                .unwrap()
                .revision
                .clone();

            let before_accept = rows.get(&device).unwrap().unwrap();
            crate::accept_held(to_accept, app.state(), app.clone())
                .await
                .unwrap();
            let after_accept = sealed_rows(app).await;
            assert!(after_accept > before_accept);
            assert_eq!(rows.get(&device).unwrap(), Some(after_accept));

            crate::discard_held(to_discard, app.state(), app.clone())
                .await
                .unwrap();
            let after_discard = sealed_rows(app).await;
            assert!(after_discard > after_accept);
            assert_eq!(rows.get(&device).unwrap(), Some(after_discard));
        })
        .await;

        // Also verify rollback detection triggers immediately if the app exits
        // right after `delete_entry` without calling `lock_vault` or waiting 2s.
        let snapshot = copy_dir.path().join("pre-delete.sqlite3");
        let dir2 = tempfile::tempdir().unwrap();
        let rows2 = Arc::new(MemoryRowsSeen::default());
        let (target_id, target_rev) = run_app(dir2.path(), &rows2, async |app| {
            crate::create_vault(PASSWORD.into(), app.state(), app.clone())
                .await
                .unwrap();
            let (id, rev) = {
                let state = app.state::<AppState>();
                let slot = state.active_slot();
                let mut vault = slot.vault.lock().await;
                let info = vault
                    .as_mut()
                    .unwrap()
                    .put(Item::new("Rollback Target"))
                    .unwrap();
                slot.rows_seen.keep_up(vault.as_ref().unwrap());
                (info.item_id, info.revision)
            };
            lock(app).await;
            (id, rev)
        })
        .await;
        std::fs::copy(dir2.path().join("vault.sqlite3"), &snapshot).unwrap();

        // Delete item and drop app immediately (no lock, no 2-second wait).
        run_app(dir2.path(), &rows2, async |app| {
            unlock(app).await;
            crate::delete_entry(target_id, target_rev, app.state(), app.clone())
                .await
                .unwrap();
        })
        .await;

        // Replace vault file with pre-delete snapshot: next unlock MUST detect rollback.
        std::fs::copy(&snapshot, dir2.path().join("vault.sqlite3")).unwrap();
        run_app(dir2.path(), &rows2, async |app| {
            unlock(app).await;
            assert!(
                told(app).await,
                "rollback after synchronous delete_entry must be detected without waiting for sync timer"
            );
        })
        .await;
    });
}
