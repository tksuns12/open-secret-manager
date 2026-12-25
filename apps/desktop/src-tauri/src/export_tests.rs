// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Exporting the unlocked vault as FIDO CXF 1.0 JSON through the desktop
//! backend's own command code on the mock runtime: password verification,
//! write-only UI summary, passkey toggle, refusal to overwrite existing files,
//! locked refusal, and lossless round-trip back through the desktop importer.

use osm_vault_core::{
    ImportFormat, Item, ItemKind, KdbxCipher, KdbxExportOptions, SshKey, SshKeyAlgorithm, Vault,
};
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::{
    export, import, lock_vault,
    network_tests::{shell, PASSWORD},
    AppState,
};

async fn unlock(app: &AppHandle<tauri::test::MockRuntime>) {
    let state = app.state::<AppState>();
    let mut vault = state.active_slot().vault.clone().lock_owned().await;
    vault.as_mut().unwrap().unlock(PASSWORD).unwrap();
}

fn code<T>(result: Result<T, crate::CommandError>) -> &'static str {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => error.code,
    }
}

#[test]
fn fido_cxf_export_requires_password_refuses_overwrite_and_round_trips_through_import() {
    let dir = tempfile::tempdir().unwrap();
    {
        let (mut vault, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();

        let mut login = Item::new("GitHub");
        login.username = "octocat".into();
        login.password = "export-secret-password".into();
        login.url = "https://github.com/login".into();
        login.totp_secret = Some("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".into());
        login.tags = vec!["work".into()];
        let reg = osm_vault_core::passkey::Registering::from_parts(
            "github.com".into(),
            b"user-handle-desktop".to_vec(),
            "octocat",
            &[],
            Vec::new(),
            osm_vault_core::passkey::UserVerification::Preferred,
        )
        .unwrap();
        let created = reg.create(true, 1_750_000_000).unwrap();
        login.passkeys.push(created.passkey);
        vault.put(login).unwrap();

        let mut card = Item::new("Everyday card");
        card.kind = ItemKind::Card;
        card.custom_fields.insert(
            osm_vault_core::card::NUMBER.into(),
            "4111111111114242".into(),
        );
        card.custom_fields
            .insert(osm_vault_core::card::EXPIRY_MONTH.into(), "08".into());
        card.custom_fields
            .insert(osm_vault_core::card::EXPIRY_YEAR.into(), "2029".into());
        vault.put(card).unwrap();

        let mut note = Item::new("Recovery codes");
        note.kind = ItemKind::SecureNote;
        note.notes = "alpha-beta-gamma".into();
        vault.put(note).unwrap();
    }

    let app = shell(dir.path());
    let handle = app.handle().clone();
    let out_dir = tempfile::tempdir().unwrap();
    let with_passkeys = out_dir.path().join("with-passkeys.cxf.json");
    let without_passkeys = out_dir.path().join("without-passkeys.cxf.json");

    tauri::async_runtime::block_on(async move {
        let state = handle.state::<AppState>();

        // Locked vault refuses without creating a file.
        assert_eq!(
            code(
                export::write(
                    &state,
                    Zeroizing::new(PASSWORD.into()),
                    &with_passkeys,
                    true,
                )
                .await
            ),
            "locked"
        );
        assert!(!with_passkeys.exists());

        unlock(&handle).await;

        // Wrong password refuses without creating a file.
        assert_eq!(
            code(
                export::write(
                    &state,
                    Zeroizing::new("wrong password".into()),
                    &with_passkeys,
                    true,
                )
                .await
            ),
            "invalid_credentials"
        );
        assert!(!with_passkeys.exists());

        // Export with passkeys succeeds and returns only non-secret counts.
        let exported = export::write(
            &state,
            Zeroizing::new(PASSWORD.into()),
            &with_passkeys,
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            (
                exported.items,
                exported.logins,
                exported.notes,
                exported.cards,
                exported.identities,
                exported.passkeys,
                exported.skipped_passkeys,
            ),
            (3, 1, 1, 1, 0, 1, 0)
        );
        assert!(!format!("{exported:?}").contains("export-secret-password"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&with_passkeys)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Existing file is never overwritten.
        let original = std::fs::read(&with_passkeys).unwrap();
        assert_eq!(
            code(
                export::write(
                    &state,
                    Zeroizing::new(PASSWORD.into()),
                    &with_passkeys,
                    true,
                )
                .await
            ),
            "exists"
        );
        assert_eq!(std::fs::read(&with_passkeys).unwrap(), original);

        // Export without passkeys omits passkey private keys and counts skipped_passkeys.
        let no_pk = export::write(
            &state,
            Zeroizing::new(PASSWORD.into()),
            &without_passkeys,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            (no_pk.items, no_pk.passkeys, no_pk.skipped_passkeys),
            (3, 0, 1)
        );

        // Round-trip directly back through the desktop CXF importer.
        let preview = import::preview_file(&state, &with_passkeys, ImportFormat::FidoCxfJson)
            .await
            .unwrap();
        assert_eq!(
            (
                preview.items,
                preview.logins,
                preview.notes,
                preview.cards,
                preview.identities,
            ),
            (3, 1, 1, 1, 0)
        );
        assert!(preview.warnings.is_empty(), "{:?}", preview.warnings);

        lock_vault(handle.state(), handle.clone()).await.unwrap();
        assert_eq!(
            code(
                export::write(
                    &state,
                    Zeroizing::new(PASSWORD.into()),
                    &out_dir.path().join("after-lock.cxf.json"),
                    true,
                )
                .await
            ),
            "locked"
        );
    });
}

#[test]
fn kdbx_export_requires_password_supports_keyfile_refuses_overwrite_and_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let mut secret_bytes = [0u8; 12];
    getrandom::fill(&mut secret_bytes).unwrap();
    let suffix: String = secret_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let item_secret = format!("kdbx-secret-{suffix}");
    let export_pw = format!("kdbx-archive-{suffix}");

    {
        let (mut vault, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();

        let mut login = Item::new("GitHub");
        login.username = "octocat".into();
        login.password = item_secret.clone();
        login.url = "https://github.com/login".into();
        login.extra_urls = vec!["https://gist.github.com".into()];
        login.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        login.tags = vec!["work".into()];
        let reg = osm_vault_core::passkey::Registering::from_parts(
            "github.com".into(),
            b"user-handle-kdbx-desktop".to_vec(),
            "octocat",
            &[],
            Vec::new(),
            osm_vault_core::passkey::UserVerification::Preferred,
        )
        .unwrap();
        login
            .passkeys
            .push(reg.create(true, 1_750_000_000).unwrap().passkey);
        login.ssh_key = Some(
            SshKey::generate(SshKeyAlgorithm::Ed25519, "octocat@host", 1_750_000_000).unwrap(),
        );
        let rev = vault.put(login).unwrap();
        vault
            .attach_bytes(
                &rev.item_id,
                &rev.revision,
                "recovery.txt",
                Some("text/plain"),
                b"codes-123",
            )
            .unwrap();

        let mut note = Item::new("Offline Note");
        note.kind = ItemKind::SecureNote;
        note.notes = "Safe details".into();
        vault.put(note).unwrap();
    }

    let app = shell(dir.path());
    let handle = app.handle().clone();
    let out_dir = tempfile::tempdir().unwrap();
    let out_plain_pw = out_dir.path().join("export-chacha.kdbx");
    let out_with_kf = out_dir.path().join("export-aes-kf.kdbx");
    let kf_path = out_dir.path().join("export.key");
    std::fs::write(&kf_path, [0x7Bu8; 32]).unwrap();

    let fast_chacha = KdbxExportOptions {
        cipher: KdbxCipher::ChaCha20,
        argon2_memory_bytes: 64 * 1024,
        argon2_iterations: 2,
        argon2_parallelism: 1,
        database_name: "Personal".into(),
        exported_at: 1_750_000_000,
    };
    let fast_aes = KdbxExportOptions {
        cipher: KdbxCipher::Aes256Cbc,
        ..fast_chacha.clone()
    };

    tauri::async_runtime::block_on(async move {
        let state = handle.state::<AppState>();

        // Locked vault refuses without creating a file.
        assert_eq!(
            code(
                export::write_kdbx(
                    &state,
                    Zeroizing::new(PASSWORD.into()),
                    Zeroizing::new(export_pw.clone()),
                    &out_plain_pw,
                    fast_chacha.clone(),
                )
                .await
            ),
            "locked"
        );
        assert!(!out_plain_pw.exists());

        unlock(&handle).await;

        // Empty KDBX password without staged keyfile is rejected.
        assert_eq!(
            code(
                export::write_kdbx(
                    &state,
                    Zeroizing::new(PASSWORD.into()),
                    Zeroizing::new(String::new()),
                    &out_plain_pw,
                    fast_chacha.clone(),
                )
                .await
            ),
            "invalid_item"
        );
        assert!(!out_plain_pw.exists());

        // Wrong master password refuses without creating a file.
        assert_eq!(
            code(
                export::write_kdbx(
                    &state,
                    Zeroizing::new("wrong-master-password".into()),
                    Zeroizing::new(export_pw.clone()),
                    &out_plain_pw,
                    fast_chacha.clone(),
                )
                .await
            ),
            "invalid_credentials"
        );
        assert!(!out_plain_pw.exists());

        // Export with ChaCha20 succeeds, writes 0600, reports non-secret counts only.
        let exported = export::write_kdbx(
            &state,
            Zeroizing::new(PASSWORD.into()),
            Zeroizing::new(export_pw.clone()),
            &out_plain_pw,
            fast_chacha.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            (
                exported.items,
                exported.logins,
                exported.notes,
                exported.cards,
                exported.identities,
                exported.attachments,
                exported.skipped_attachments,
                exported.skipped_passkeys,
                exported.skipped_ssh_keys,
            ),
            (2, 1, 1, 0, 0, 1, 0, 1, 1)
        );
        assert!(!format!("{exported:?}").contains(&item_secret));
        assert!(!format!("{exported:?}").contains(&export_pw));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out_plain_pw)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Existing destination file is never overwritten.
        let original = std::fs::read(&out_plain_pw).unwrap();
        assert_eq!(
            code(
                export::write_kdbx(
                    &state,
                    Zeroizing::new(PASSWORD.into()),
                    Zeroizing::new(export_pw.clone()),
                    &out_plain_pw,
                    fast_chacha.clone(),
                )
                .await
            ),
            "exists"
        );
        assert_eq!(std::fs::read(&out_plain_pw).unwrap(), original);

        // Stage keyfile + export AES-256-CBC, verify staged keyfile clears after export.
        let kf_name = export::stage_kdbx_export_keyfile(&state, &kf_path)
            .await
            .unwrap();
        assert_eq!(kf_name, "export.key");
        let exported_kf = export::write_kdbx(
            &state,
            Zeroizing::new(PASSWORD.into()),
            Zeroizing::new(export_pw.clone()),
            &out_with_kf,
            fast_aes,
        )
        .await
        .unwrap();
        assert_eq!(exported_kf.items, 2);
        assert!(state
            .active_slot()
            .pending_kdbx_export_keyfile
            .lock()
            .await
            .is_none());

        // Round-trip keyfile-protected export directly back through desktop KDBX importer.
        import::stage_kdbx_file(&state, &out_with_kf).await.unwrap();
        import::stage_kdbx_keyfile(&state, &kf_path).await.unwrap();
        let preview = import::unlock_kdbx(&state, export_pw.clone())
            .await
            .unwrap();
        assert_eq!(preview.items, 2);
        assert_eq!(preview.logins, 1);
        assert_eq!(preview.notes, 1);
        assert_eq!(preview.attachments, 1);
        assert!(preview.warnings.is_empty(), "{:?}", preview.warnings);

        // Locking wipes any staged export keyfile.
        export::stage_kdbx_export_keyfile(&state, &kf_path)
            .await
            .unwrap();
        assert!(state
            .active_slot()
            .pending_kdbx_export_keyfile
            .lock()
            .await
            .is_some());
        lock_vault(handle.state(), handle.clone()).await.unwrap();
        assert!(state
            .active_slot()
            .pending_kdbx_export_keyfile
            .lock()
            .await
            .is_none());
    });
}
