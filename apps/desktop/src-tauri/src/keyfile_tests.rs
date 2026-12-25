// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Desktop backend integration tests for local keyfile 2FA (ADR-0007 Track A)
//! and Policy A biometric blocking/purging.

use std::sync::Arc;

use osm_desktop_session::{BiometricKind, BiometricOutcome};
use osm_vault_core::{generate_password, Item, KdbxExportOptions, PasswordPolicy, Vault};
use tauri::Manager as _;
use zeroize::Zeroizing;

use crate::{backup, biometric, export, keyfile, workspaces, AppState, CommandError};

fn random_pw() -> String {
    generate_password(&PasswordPolicy::default()).expect("generate test password")
}

fn mock_app_with_biometric(
    dir: &std::path::Path,
    pw: &str,
) -> (
    tauri::App<tauri::test::MockRuntime>,
    Arc<biometric::tests::MemoryBiometricStore>,
    Arc<biometric::tests::FakeBiometricAuth>,
    String,
) {
    let vault_path = dir.join("vault.sqlite3");
    let (mut vault, recovery) = Vault::create(&vault_path, pw).unwrap();
    let mut login = Item::new("Portal");
    login.username = "alice@example.test".into();
    login.password = random_pw();
    login.url = "https://portal.example.test".into();
    vault.put(login).unwrap();

    let rows_seen =
        crate::rows_seen::Checkpoint::new(Arc::new(crate::rows_seen::MemoryRowsSeen::default()));
    rows_seen.keep_up(&vault);
    let network =
        crate::network::Network::open(&vault_path, Arc::new(osm_vault_peer::NoKeystore)).unwrap();
    let browser = crate::browser::Browser::open(&vault_path);

    let store = Arc::new(biometric::tests::MemoryBiometricStore::default());
    let auth = Arc::new(biometric::tests::FakeBiometricAuth::new(
        BiometricKind::TouchId,
        BiometricOutcome::Verified {
            domain_state: Some(b"enrolled-set-1".to_vec()),
        },
    ));
    let bio = biometric::BiometricUnlock::with_backends(store.clone(), auth.clone());

    let app = tauri::test::mock_builder()
        .manage(crate::idle::IdleLock::default())
        .manage(AppState::for_single_slot_test(
            Some(vault),
            vault_path,
            network,
            browser,
            rows_seen,
            bio,
        ))
        .build(tauri::test::mock_context(tauri::test::noop_assets()))
        .unwrap();

    (app, store, auth, recovery.to_string())
}

fn err_code<T>(res: Result<T, CommandError>) -> &'static str {
    match res {
        Ok(_) => panic!("expected command error"),
        Err(err) => err.code,
    }
}

#[tokio::test]
async fn keyfile_2fa_lifecycle_policy_a_biometrics_and_reauth_exports() {
    let dir = tempfile::tempdir().unwrap();
    let pw1 = random_pw();
    let pw2 = random_pw();
    let export_pw = random_pw();
    let (app, store, _auth, _recovery) = mock_app_with_biometric(dir.path(), &pw1);
    let state = app.state::<AppState>();
    let handle = app.handle().clone();

    // 1. Enable Touch ID before turning on keyfile 2FA.
    let bio_before = biometric::enable_biometric_unlock(pw1.clone(), state.clone())
        .await
        .unwrap();
    assert!(bio_before.available && bio_before.enabled && !bio_before.blocked_by_keyfile);
    assert_eq!(store.len(), 1);

    // 2. Generate a 64-byte CSPRNG keyfile (0600, refuses overwrite) and stage it.
    let kf1 = dir.path().join("vault-usb.key");
    let status = keyfile::generate_new_keyfile_in_slot(&state.active_slot(), &kf1)
        .await
        .unwrap();
    assert!(!status.enabled);
    assert_eq!(status.new_file_name.as_deref(), Some("vault-usb.key"));
    assert_eq!(std::fs::metadata(&kf1).unwrap().len(), 64);
    assert_eq!(
        err_code(keyfile::generate_new_keyfile_in_slot(&state.active_slot(), &kf1).await),
        "exists"
    );

    // 3. Enable keyfile 2FA -> Policy A immediately purges Touch ID record + keystore entry.
    let status = keyfile::enable_vault_keyfile(pw1.clone(), state.clone(), handle.clone())
        .await
        .unwrap();
    assert!(status.enabled);
    assert!(status.current_file_name.is_none());
    assert!(status.new_file_name.is_none());
    assert_eq!(store.len(), 0);

    let bio_after = biometric::biometric_unlock_status(state.clone())
        .await
        .unwrap();
    assert!(bio_after.available && !bio_after.enabled && bio_after.blocked_by_keyfile);

    // Re-enabling biometrics while keyfile 2FA is active is blocked (Policy A).
    assert_eq!(
        err_code(biometric::enable_biometric_unlock(pw1.clone(), state.clone()).await),
        "keyfile_blocks_biometric"
    );

    // Slot summary advertises keyfileRequired without exposing any path.
    let summaries = workspaces::list_vault_slots(state.clone()).await.unwrap();
    assert_eq!(summaries.len(), 1);
    assert!(summaries[0].keyfile_required);

    // 4. Lock clears staged keyfiles and blocks password-only & biometric unlock.
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf1)
        .await
        .unwrap();
    crate::lock_everything(&state).await;
    let locked_status = keyfile::keyfile_status(state.clone()).await.unwrap();
    assert!(locked_status.enabled);
    assert!(locked_status.current_file_name.is_none());
    assert!(locked_status.new_file_name.is_none());

    assert_eq!(
        err_code(crate::unlock_vault(pw1.clone(), state.clone(), handle.clone()).await),
        "keyfile_required"
    );
    assert_eq!(
        err_code(biometric::unlock_with_biometrics(state.clone(), handle.clone()).await),
        "keyfile_blocks_biometric"
    );

    // Wrong keyfile is rejected.
    let wrong_kf = dir.path().join("wrong.key");
    keyfile::generate_new_keyfile_in_slot(&state.active_slot(), &wrong_kf)
        .await
        .expect_err("cannot generate new keyfile while locked");
    osm_vault_core::generate_keyfile(&wrong_kf).unwrap();
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &wrong_kf)
        .await
        .unwrap();
    assert_eq!(
        err_code(crate::unlock_vault(pw1.clone(), state.clone(), handle.clone()).await),
        "invalid_credentials"
    );

    // Correct keyfile + password unlocks and clears the staged path.
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf1)
        .await
        .unwrap();
    crate::unlock_vault(pw1.clone(), state.clone(), handle.clone())
        .await
        .unwrap();
    assert!(keyfile::keyfile_status(state.clone())
        .await
        .unwrap()
        .current_file_name
        .is_none());

    // 5. Re-auth exports (KDBX & CXF) and password change require staged current keyfile.
    let kdbx_out = dir.path().join("export.kdbx");
    let cxf_out = dir.path().join("export.cxf.json");
    assert_eq!(
        err_code(
            export::write_kdbx(
                &state,
                Zeroizing::new(pw1.clone()),
                Zeroizing::new(export_pw.clone()),
                &kdbx_out,
                KdbxExportOptions::default(),
            )
            .await
        ),
        "keyfile_required"
    );
    assert!(!kdbx_out.exists());
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf1)
        .await
        .unwrap();
    let exported_kdbx = export::write_kdbx(
        &state,
        Zeroizing::new(pw1.clone()),
        Zeroizing::new(export_pw.clone()),
        &kdbx_out,
        KdbxExportOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(exported_kdbx.items, 1);

    assert_eq!(
        err_code(export::write(&state, Zeroizing::new(pw1.clone()), &cxf_out, true).await),
        "keyfile_required"
    );
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf1)
        .await
        .unwrap();
    let exported_cxf = export::write(&state, Zeroizing::new(pw1.clone()), &cxf_out, true)
        .await
        .unwrap();
    assert_eq!(exported_cxf.items, 1);

    // Password change preserves keyfile 2FA.
    assert_eq!(
        err_code(crate::change_password(pw1.clone(), pw2.clone(), state.clone()).await),
        "keyfile_required"
    );
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf1)
        .await
        .unwrap();
    crate::change_password(pw1.clone(), pw2.clone(), state.clone())
        .await
        .unwrap();
    assert!(
        keyfile::keyfile_status(state.clone())
            .await
            .unwrap()
            .enabled
    );

    // 6. Rotate keyfile kf1 -> kf2.
    let kf2 = dir.path().join("vault-usb-2.key");
    keyfile::generate_new_keyfile_in_slot(&state.active_slot(), &kf2)
        .await
        .unwrap();
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf1)
        .await
        .unwrap();
    let rotated = keyfile::rotate_vault_keyfile(pw2.clone(), state.clone(), handle.clone())
        .await
        .unwrap();
    assert!(rotated.enabled);
    assert!(rotated.current_file_name.is_none() && rotated.new_file_name.is_none());

    // Lock and confirm old keyfile fails while new keyfile succeeds.
    crate::lock_everything(&state).await;
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf1)
        .await
        .unwrap();
    assert_eq!(
        err_code(crate::unlock_vault(pw2.clone(), state.clone(), handle.clone()).await),
        "invalid_credentials"
    );
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf2)
        .await
        .unwrap();
    crate::unlock_vault(pw2.clone(), state.clone(), handle.clone())
        .await
        .unwrap();

    // 7. Remove keyfile -> restores password-only unlock and re-enables biometric option.
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf2)
        .await
        .unwrap();
    let removed = keyfile::remove_vault_keyfile(pw2.clone(), state.clone(), handle.clone())
        .await
        .unwrap();
    assert!(!removed.enabled);

    let bio_unblocked = biometric::biometric_unlock_status(state.clone())
        .await
        .unwrap();
    assert!(bio_unblocked.available && !bio_unblocked.enabled && !bio_unblocked.blocked_by_keyfile);

    crate::lock_everything(&state).await;
    crate::unlock_vault(pw2.clone(), state.clone(), handle.clone())
        .await
        .unwrap();
}

#[tokio::test]
async fn recovery_reset_clears_lost_keyfile_and_slot_switch_clears_staged_paths() {
    let dir = tempfile::tempdir().unwrap();
    let pw1 = random_pw();
    let pw_reset = random_pw();
    let (app, _store, _auth, recovery) = mock_app_with_biometric(dir.path(), &pw1);
    let state = app.state::<AppState>();
    let handle = app.handle().clone();

    let kf = dir.path().join("lost-usb.key");
    keyfile::generate_new_keyfile_in_slot(&state.active_slot(), &kf)
        .await
        .unwrap();
    keyfile::enable_vault_keyfile(pw1.clone(), state.clone(), handle.clone())
        .await
        .unwrap();

    // Stage a keyfile and verify switching to a second slot clears staged paths on the first.
    let slot2 = workspaces::create_vault_slot(
        "Work".into(),
        Some("emerald".into()),
        state.clone(),
        handle.clone(),
    )
    .await
    .unwrap();
    workspaces::select_vault_slot("default".into(), state.clone(), handle.clone())
        .await
        .unwrap();
    keyfile::stage_current_keyfile_in_slot(&state.active_slot(), &kf)
        .await
        .unwrap();
    assert_eq!(
        keyfile::keyfile_status(state.clone())
            .await
            .unwrap()
            .current_file_name
            .as_deref(),
        Some("lost-usb.key")
    );
    workspaces::select_vault_slot(slot2.slot_id, state.clone(), handle.clone())
        .await
        .unwrap();
    workspaces::select_vault_slot("default".into(), state.clone(), handle.clone())
        .await
        .unwrap();
    assert!(keyfile::keyfile_status(state.clone())
        .await
        .unwrap()
        .current_file_name
        .is_none());

    // Lock, simulate lost keyfile, and reset password via recovery key -> clears keyfile 2FA.
    crate::lock_everything(&state).await;
    std::fs::remove_file(&kf).unwrap();
    backup::reset_password(recovery, pw_reset.clone(), state.clone(), handle.clone())
        .await
        .unwrap();
    let after = keyfile::keyfile_status(state.clone()).await.unwrap();
    assert!(!after.enabled);
    assert!(after.current_file_name.is_none());

    crate::lock_everything(&state).await;
    crate::unlock_vault(pw_reset, state.clone(), handle.clone())
        .await
        .unwrap();
}
