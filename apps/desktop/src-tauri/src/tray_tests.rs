// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use std::sync::{Arc, Mutex as StdMutex};

use osm_vault_core::{generate_password, PasswordPolicy, Vault};
use tauri::{
    test::{mock_builder, mock_context, noop_assets, MockRuntime},
    Listener, Manager,
};

use crate::{browser, network, settings, tray, AppState};

fn test_app(dir: &tempfile::TempDir) -> (tauri::App<MockRuntime>, String) {
    let path = dir.path().join("vault.sqlite3");
    let password = generate_password(&PasswordPolicy::default()).unwrap();
    Vault::create(&path, &password).unwrap();
    let network =
        network::Network::open(&path, std::sync::Arc::new(osm_vault_peer::NoKeystore)).unwrap();
    let browser = browser::Browser::open(&path);
    let rows_seen = crate::rows_seen::Checkpoint::new(std::sync::Arc::new(
        crate::rows_seen::MemoryRowsSeen::default(),
    ));
    let app = mock_builder()
        .manage(crate::idle::IdleLock::default())
        .manage(tray::TrayState::default())
        .manage(tray::TrayLockMenuItem::<MockRuntime>::default())
        .manage(AppState::for_single_slot_test(
            Vault::open(&path).ok(),
            path,
            network,
            browser,
            rows_seen,
            crate::biometric::BiometricUnlock::disabled_for_tests(),
        ))
        .build(mock_context(noop_assets()))
        .unwrap();
    (app, password)
}

#[tokio::test]
async fn tray_mode_is_off_by_default_and_never_hides_without_live_tray() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _password) = test_app(&dir);
    let handle = app.handle();
    let anchor = app.state::<AppState>().settings_anchor();

    assert!(!settings::read(&anchor).keep_in_tray);
    assert!(!tray::should_hide_on_close(handle));

    // Even if the setting is toggled on in settings.json, a missing tray
    // icon fails closed so CloseRequested never hides into a ghost process.
    settings::set_keep_in_tray_at(&anchor, true).unwrap();
    assert!(!tray::should_hide_on_close(handle));

    // Even if `active` were true, without a live tray handle it still
    // refuses to hide.
    app.state::<tray::TrayState>().set_active_for_tests(true);
    assert!(!tray::should_hide_on_close(handle));
}

#[tokio::test]
async fn lock_all_and_quit_from_tray_invoke_canonical_lock_and_zeroization() {
    let dir = tempfile::tempdir().unwrap();
    let (app, password) = test_app(&dir);
    let handle = app.handle();
    let state = app.state::<AppState>();

    let heard = Arc::new(StdMutex::new(Vec::new()));
    let sink = heard.clone();
    app.listen_any("vault-locked", move |event| {
        sink.lock().unwrap().push(event.payload().to_owned());
    });

    state
        .active_slot()
        .vault
        .lock()
        .await
        .as_mut()
        .unwrap()
        .unlock(&password)
        .unwrap();
    assert!(tray::any_vault_unlocked(&state).await);

    let locked = tray::lock_all_from_tray(handle).await;
    assert!(locked);
    assert!(!tray::any_vault_unlocked(&state).await);
    assert_eq!(*heard.lock().unwrap(), ["\"tray\""]);

    // Second call while already locked is idempotent and emits no duplicate.
    assert!(!tray::lock_all_from_tray(handle).await);
    assert_eq!(heard.lock().unwrap().len(), 1);

    // Unlock again and verify tray Quit locks and sets `quitting`.
    state
        .active_slot()
        .vault
        .lock()
        .await
        .as_mut()
        .unwrap()
        .unlock(&password)
        .unwrap();
    assert!(tray::prepare_quit_from_tray(handle).await);
    assert!(!tray::any_vault_unlocked(&state).await);
    assert!(app.state::<tray::TrayState>().is_quitting());
    assert!(!tray::should_hide_on_close(handle));
}

#[test]
fn tray_menu_labels_contain_no_dynamic_or_secret_placeholders() {
    let (tooltip, open, lock_all, quit) = tray::static_labels_for_tests();
    assert_eq!(tooltip, "Open Secret Manager");
    assert_eq!(open, "Open Open Secret Manager");
    assert_eq!(lock_all, "Lock all vaults now");
    assert_eq!(quit, "Quit");
}
