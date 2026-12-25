// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Unit, security, anti-downgrade, and frozen-vector tests for ADR-0007 Track A
//! local keyfile 2FA (#82).

use std::fs;
use std::path::Path;

use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    crypto::{
        decrypt, derive_password_keyfile_key, encrypt, key_wrap_aad,
        KEY_WRAP_METHOD_PASSWORD_KEYFILE, PASSWORD_KEYFILE_HKDF_INFO,
    },
    fixture_tests::hex,
    generate_keyfile, generate_password,
    keyfile::{read_keyfile_digest, validate_keyfile_path, GENERATED_KEYFILE_BYTES},
    vector_tests::counting,
    Error, Item, PasswordPolicy, Vault, MAX_VAULT_KEYFILE_BYTES,
};

fn random_pw() -> String {
    generate_password(&PasswordPolicy::default()).expect("random password")
}

fn keyfile_vectors() -> Value {
    let vault_id: [u8; 32] = counting(0x10);
    let root_key: [u8; 32] = counting(0x80);
    let password_salt: [u8; 16] = counting(0x20);
    let password_key: [u8; 32] = counting(0x50);
    let nonce: [u8; 24] = counting(0xe0);
    let keyfile_bytes: [u8; 64] = counting(0x90);

    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&Sha256::digest(keyfile_bytes));

    let wrapping_key =
        derive_password_keyfile_key(&password_key, &digest, &vault_id, &password_salt).unwrap();
    let aad = key_wrap_aad(&vault_id, KEY_WRAP_METHOD_PASSWORD_KEYFILE);
    let wrapped_root_key = encrypt(&wrapping_key, &nonce, &aad, &root_key).unwrap();
    let unwrapped = decrypt(&wrapping_key, &nonce, &aad, &wrapped_root_key).unwrap();
    assert_eq!(unwrapped.as_slice(), &root_key);

    // Password-only AAD cannot open the keyfile-wrapped root key.
    assert!(decrypt(
        &wrapping_key,
        &nonce,
        &key_wrap_aad(&vault_id, b"password"),
        &wrapped_root_key,
    )
    .is_err());

    json!({
        "about": "ADR-0007 Track A (Issue #82) local keyfile 2FA key derivation and wrapping vectors. Bytes are lowercase hexadecimal. Inputs are deterministic counting patterns and protect nothing.",
        "inputs": {
            "vault_id": hex(&vault_id),
            "root_key": hex(&root_key),
            "password_salt": hex(&password_salt),
            "password_key": hex(&password_key),
            "nonce": hex(&nonce),
            "keyfile_bytes": hex(&keyfile_bytes),
            "hkdf_info": std::str::from_utf8(PASSWORD_KEYFILE_HKDF_INFO).unwrap(),
            "wrap_method": std::str::from_utf8(KEY_WRAP_METHOD_PASSWORD_KEYFILE).unwrap(),
        },
        "outputs": {
            "keyfile_sha256": hex(&digest),
            "wrapping_key": hex(wrapping_key.as_ref()),
            "password_keyfile_wrap_aad": hex(&aad),
            "root_key_wrapped_by_password_and_keyfile": hex(&wrapped_root_key),
        },
    })
}

#[test]
fn frozen_keyfile_vectors_match() {
    let made = keyfile_vectors();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("vectors-keyfile.json");
    if !path.exists() && std::env::var_os("OSM_WRITE_NEW_FIXTURES").is_some() {
        fs::write(&path, serde_json::to_string_pretty(&made).unwrap() + "\n").unwrap();
    }
    let frozen: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(made, frozen);
}

#[test]
fn generate_keyfile_sets_private_mode_and_refuses_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.key");
    generate_keyfile(&path).unwrap();

    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len(), GENERATED_KEYFILE_BYTES);
    assert!(bytes.iter().any(|&b| b != 0));
    validate_keyfile_path(&path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Refuses overwriting an existing keyfile.
    let err = generate_keyfile(&path).unwrap_err();
    assert!(matches!(
        err,
        Error::Io(ref io) if io.kind() == std::io::ErrorKind::AlreadyExists
    ));
}

#[test]
fn keyfile_validation_refuses_missing_empty_oversized_directory_and_symlink() {
    let dir = tempfile::tempdir().unwrap();

    // Missing file
    assert!(matches!(
        read_keyfile_digest(&dir.path().join("missing.key")),
        Err(Error::InvalidKeyfile(_))
    ));

    // Directory
    assert!(matches!(
        read_keyfile_digest(dir.path()),
        Err(Error::InvalidKeyfile(_))
    ));

    // Empty 0-byte file
    let empty = dir.path().join("empty.key");
    fs::write(&empty, b"").unwrap();
    assert!(matches!(
        read_keyfile_digest(&empty),
        Err(Error::InvalidKeyfile(_))
    ));

    // Exactly 1 MiB succeeds; 1 MiB + 1 byte fails closed.
    let at_cap = dir.path().join("at-cap.key");
    fs::write(&at_cap, vec![0x42_u8; MAX_VAULT_KEYFILE_BYTES as usize]).unwrap();
    assert!(read_keyfile_digest(&at_cap).is_ok());

    let over_cap = dir.path().join("over-cap.key");
    fs::write(
        &over_cap,
        vec![0x42_u8; (MAX_VAULT_KEYFILE_BYTES as usize) + 1],
    )
    .unwrap();
    assert!(matches!(
        read_keyfile_digest(&over_cap),
        Err(Error::InvalidKeyfile(_))
    ));

    // Symlink refused fail-closed.
    #[cfg(unix)]
    {
        let target = dir.path().join("real.key");
        generate_keyfile(&target).unwrap();
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            read_keyfile_digest(&link),
            Err(Error::InvalidKeyfile(_))
        ));
    }
}

#[test]
fn enable_unlock_rotate_change_password_remove_and_policy_a_biometric_block() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let kf1 = dir.path().join("primary.key");
    let kf2 = dir.path().join("rotated.key");
    let wrong_kf = dir.path().join("wrong.key");
    generate_keyfile(&kf1).unwrap();
    generate_keyfile(&kf2).unwrap();
    generate_keyfile(&wrong_kf).unwrap();

    let pw1 = random_pw();
    let pw2 = random_pw();
    let wrong_pw = random_pw();

    let (mut vault, _recovery) = Vault::create(&vault_path, &pw1).unwrap();
    assert!(!vault.keyfile_required());

    let mut login = Item::new("Bank");
    login.username = "owner".into();
    login.password = random_pw();
    let saved = vault.put(login).unwrap();

    // Capture a valid wrapping key BEFORE enabling keyfile 2FA.
    vault.lock();
    let pre_keyfile_wrap = vault.unlock_returning_wrapping_key(&pw1).unwrap();

    // Wrong password cannot enable keyfile.
    assert!(matches!(
        vault.enable_keyfile(&wrong_pw, &kf1),
        Err(Error::InvalidCredentials)
    ));
    assert!(!vault.keyfile_required());

    // Enable keyfile 2FA.
    vault.enable_keyfile(&pw1, &kf1).unwrap();
    assert!(vault.keyfile_required());
    assert!(matches!(
        vault.enable_keyfile(&pw1, &kf2),
        Err(Error::InvalidItem(_))
    ));

    // Reopen from disk and verify Policy A + unlock enforcement.
    vault.lock();
    drop(vault);
    let mut reopened = Vault::open(&vault_path).unwrap();
    assert!(reopened.keyfile_required());

    // Password-only unlock and all biometric wrapping-key paths fail with KeyfileRequired.
    assert!(matches!(reopened.unlock(&pw1), Err(Error::KeyfileRequired)));
    assert!(matches!(
        reopened.unlock_returning_wrapping_key(&pw1),
        Err(Error::KeyfileRequired)
    ));
    assert!(matches!(
        reopened.unlock_with_wrapping_key(&pre_keyfile_wrap),
        Err(Error::KeyfileRequired)
    ));
    assert!(matches!(
        reopened.derive_wrapping_key(&pw1),
        Err(Error::KeyfileRequired)
    ));
    assert!(matches!(
        reopened.check_wrapping_key(&pre_keyfile_wrap),
        Err(Error::KeyfileRequired)
    ));
    assert!(matches!(
        reopened.check_password(&pw1),
        Err(Error::KeyfileRequired)
    ));

    // Wrong password, wrong keyfile, or missing keyfile all fail closed.
    assert!(matches!(
        reopened.unlock_with_keyfile(&wrong_pw, &kf1),
        Err(Error::InvalidCredentials)
    ));
    assert!(matches!(
        reopened.unlock_with_keyfile(&pw1, &wrong_kf),
        Err(Error::InvalidCredentials)
    ));
    assert!(matches!(
        reopened.unlock_with_keyfile(&pw1, Path::new("/nonexistent-keyfile-path-osm")),
        Err(Error::InvalidKeyfile(_))
    ));

    // Correct password + keyfile unlocks and reads item.
    reopened.unlock_with_keyfile(&pw1, &kf1).unwrap();
    assert_eq!(reopened.get(&saved.item_id).unwrap().item.title, "Bank");

    // Unlocked credential verification checks enforce keyfile.
    assert!(matches!(
        reopened.verify_password(&pw1),
        Err(Error::KeyfileRequired)
    ));
    assert!(matches!(
        reopened.verify_credentials(&pw1, None),
        Err(Error::KeyfileRequired)
    ));
    reopened.verify_credentials(&pw1, Some(&kf1)).unwrap();

    // Exports enforce keyfile re-authentication when keyfile 2FA is active.
    let cxf_out = dir.path().join("out.cxf.json");
    let kdbx_out = dir.path().join("out.kdbx");
    let kdbx_pw = random_pw();
    assert!(matches!(
        reopened.export_fido_cxf(&pw1, &cxf_out, crate::CxfExportOptions::default()),
        Err(Error::KeyfileRequired)
    ));
    assert!(!cxf_out.exists());
    let cxf_summary = reopened
        .export_fido_cxf_with_keyfile(
            &pw1,
            Some(&kf1),
            &cxf_out,
            crate::CxfExportOptions::default(),
        )
        .unwrap();
    assert_eq!(cxf_summary.items, 1);

    assert!(matches!(
        reopened.export_kdbx(
            &pw1,
            &kdbx_out,
            &kdbx_pw,
            None,
            &crate::KdbxExportOptions::default()
        ),
        Err(Error::KeyfileRequired)
    ));
    assert!(!kdbx_out.exists());
    let kdbx_summary = reopened
        .export_kdbx_with_keyfile(
            &pw1,
            Some(&kf1),
            &kdbx_out,
            &kdbx_pw,
            None,
            &crate::KdbxExportOptions::default(),
        )
        .unwrap();
    assert_eq!(kdbx_summary.items, 1);

    // Change password preserves keyfile 2FA.
    assert!(matches!(
        reopened.change_password(&pw1, &pw2),
        Err(Error::KeyfileRequired)
    ));
    reopened
        .change_password_with_keyfile(&pw1, Some(&kf1), &pw2)
        .unwrap();
    assert!(reopened.keyfile_required());
    reopened.lock();
    assert!(matches!(
        reopened.unlock_with_keyfile(&pw1, &kf1),
        Err(Error::InvalidCredentials)
    ));
    reopened.unlock_with_keyfile(&pw2, &kf1).unwrap();

    // Rotate keyfile: invalidates kf1, activates kf2.
    assert!(matches!(
        reopened.rotate_keyfile(&pw2, &wrong_kf, &kf2),
        Err(Error::InvalidCredentials)
    ));
    reopened.rotate_keyfile(&pw2, &kf1, &kf2).unwrap();
    reopened.lock();
    assert!(matches!(
        reopened.unlock_with_keyfile(&pw2, &kf1),
        Err(Error::InvalidCredentials)
    ));
    reopened.unlock_with_keyfile(&pw2, &kf2).unwrap();

    // Remove keyfile: returns to password-only Format 8 cleanly.
    assert!(matches!(
        reopened.remove_keyfile(&pw2, &kf1),
        Err(Error::InvalidCredentials)
    ));
    reopened.remove_keyfile(&pw2, &kf2).unwrap();
    assert!(!reopened.keyfile_required());
    reopened.lock();
    drop(reopened);

    // Reopen and verify unlock_factors table was dropped and password-only + biometric work again.
    let mut restored_plain = Vault::open(&vault_path).unwrap();
    assert!(!restored_plain.keyfile_required());
    assert!(matches!(
        restored_plain.unlock_with_keyfile(&pw2, &kf2),
        Err(Error::InvalidCredentials)
    ));
    let wrap = restored_plain.unlock_returning_wrapping_key(&pw2).unwrap();
    restored_plain.lock();
    restored_plain.unlock_with_wrapping_key(&wrap).unwrap();
    assert_eq!(
        restored_plain.get(&saved.item_id).unwrap().item.title,
        "Bank"
    );
}

#[test]
fn anti_downgrade_tampering_and_recovery_key_reset_from_lost_keyfile() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let kf = dir.path().join("usb.key");
    generate_keyfile(&kf).unwrap();

    let pw1 = random_pw();
    let pw_recovered = random_pw();

    let (mut vault, recovery) = Vault::create(&vault_path, &pw1).unwrap();
    let mut note = Item::new("Secret Note");
    note.notes = "survived recovery".into();
    let saved = vault.put(note).unwrap();
    vault.enable_keyfile(&pw1, &kf).unwrap();
    vault.lock();
    drop(vault);

    // Simulate attacker deleting `unlock_factors` in SQLite to attempt downgrade.
    {
        let conn = Connection::open(&vault_path).unwrap();
        conn.execute("DROP TABLE unlock_factors", []).unwrap();
    }
    let mut tampered = Vault::open(&vault_path).unwrap();
    assert!(!tampered.keyfile_required());
    // Downgrade to password-only cryptographically fails (wrong key + AAD).
    assert!(matches!(
        tampered.unlock(&pw1),
        Err(Error::InvalidCredentials)
    ));

    // Recovery key remains independent and resets to password-only cleanly.
    tampered.reset_password(&recovery, &pw_recovered).unwrap();
    assert!(!tampered.keyfile_required());
    assert_eq!(
        tampered.get(&saved.item_id).unwrap().item.notes,
        "survived recovery"
    );
    tampered.lock();
    drop(tampered);

    // Reopen and verify password-only unlock succeeds with the new password.
    let mut after_recovery = Vault::open(&vault_path).unwrap();
    assert!(!after_recovery.keyfile_required());
    after_recovery.unlock(&pw_recovered).unwrap();
    assert_eq!(
        after_recovery.get(&saved.item_id).unwrap().item.notes,
        "survived recovery"
    );
}
