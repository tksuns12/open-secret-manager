// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Integration tests for mobile UniFFI local keyfile 2FA (ADR-0007 Track A)
//! and Policy A biometric refusal.

use std::fs;
use std::sync::Arc;

use osm_mobile::{Device, DeviceState, KeystoreFailure, MobileError, PhoneKeystore};
use osm_vault_core::{generate_password, Item, PasswordPolicy, Vault, MAX_VAULT_KEYFILE_BYTES};

struct NoKeystore;

impl PhoneKeystore for NoKeystore {
    fn seal(&self, _key: Vec<u8>) -> Result<Vec<u8>, KeystoreFailure> {
        Err(KeystoreFailure::Unavailable)
    }

    fn unseal(&self, _sealed: Vec<u8>) -> Result<Vec<u8>, KeystoreFailure> {
        Err(KeystoreFailure::Unavailable)
    }
}

fn random_pw() -> String {
    generate_password(&PasswordPolicy::default()).expect("random test password")
}

fn make_device_with_vault(dir: &std::path::Path, password: &str) -> Arc<Device> {
    let vault_path = dir.join("vault.sqlite3");
    let (mut vault, _recovery) = Vault::create(&vault_path, password).unwrap();
    let mut item = Item::new("Bank");
    item.username = "alice@example.test".into();
    item.password = random_pw();
    item.url = "https://bank.example.test".into();
    vault.put(item).unwrap();
    vault.lock();
    drop(vault);

    Device::open(dir.to_string_lossy().into_owned(), Arc::new(NoKeystore)).unwrap()
}

#[test]
fn mobile_keyfile_2fa_lifecycle_and_policy_a_biometric_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let pw1 = random_pw();
    let pw2 = random_pw();
    let wrong_pw = random_pw();
    let device = make_device_with_vault(dir.path(), &pw1);

    assert_eq!(device.state(), DeviceState::Locked);
    assert!(!device.requires_keyfile());

    // Cannot generate a keyfile while locked.
    let kf1 = dir.path().join("phone-1.key");
    assert!(matches!(
        device.generate_keyfile(kf1.to_string_lossy().into_owned()),
        Err(MobileError::Locked)
    ));

    // Biometric wrapping key works BEFORE enabling keyfile 2FA.
    let wrapping_key = device.unlock_for_biometric(pw1.clone()).unwrap();
    assert_eq!(wrapping_key.len(), 32);
    assert_eq!(device.state(), DeviceState::Unlocked);
    device.lock();
    device.unlock_with_key(wrapping_key.clone()).unwrap();
    assert_eq!(device.state(), DeviceState::Unlocked);

    // Generate keyfile (0600, 64 bytes, refuses overwrite).
    device
        .generate_keyfile(kf1.to_string_lossy().into_owned())
        .unwrap();
    assert_eq!(fs::metadata(&kf1).unwrap().len(), 64);
    assert!(matches!(
        device.generate_keyfile(kf1.to_string_lossy().into_owned()),
        Err(MobileError::FileExists)
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&kf1).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Invalid keyfiles (empty, oversized, symlink) fail closed with InvalidKeyfile.
    let empty = dir.path().join("empty.key");
    fs::write(&empty, b"").unwrap();
    assert!(matches!(
        device.enable_keyfile(pw1.clone(), empty.to_string_lossy().into_owned()),
        Err(MobileError::InvalidKeyfile { .. })
    ));

    let oversized = dir.path().join("oversized.key");
    fs::write(
        &oversized,
        vec![0x5a_u8; (MAX_VAULT_KEYFILE_BYTES as usize) + 1],
    )
    .unwrap();
    assert!(matches!(
        device.enable_keyfile(pw1.clone(), oversized.to_string_lossy().into_owned()),
        Err(MobileError::InvalidKeyfile { .. })
    ));

    #[cfg(unix)]
    {
        let link = dir.path().join("symlink.key");
        std::os::unix::fs::symlink(&kf1, &link).unwrap();
        assert!(matches!(
            device.enable_keyfile(pw1.clone(), link.to_string_lossy().into_owned()),
            Err(MobileError::InvalidKeyfile { .. })
        ));
    }

    // Wrong password does not enable keyfile 2FA.
    assert!(matches!(
        device.enable_keyfile(wrong_pw.clone(), kf1.to_string_lossy().into_owned()),
        Err(MobileError::InvalidCredentials)
    ));
    assert!(!device.requires_keyfile());

    // Enable keyfile 2FA.
    device
        .enable_keyfile(pw1.clone(), kf1.to_string_lossy().into_owned())
        .unwrap();
    assert!(device.requires_keyfile());

    // Policy A: biometric unlock APIs fail closed both unlocked and locked.
    assert!(matches!(
        device.unlock_for_biometric(pw1.clone()),
        Err(MobileError::KeyfileRequired)
    ));
    assert!(matches!(
        device.unlock_with_key(wrapping_key.clone()),
        Err(MobileError::KeyfileRequired)
    ));

    device.lock();
    assert!(device.requires_keyfile());
    assert!(matches!(
        device.unlock(pw1.clone()),
        Err(MobileError::KeyfileRequired)
    ));
    assert!(matches!(
        device.unlock_for_biometric(pw1.clone()),
        Err(MobileError::KeyfileRequired)
    ));
    assert!(matches!(
        device.unlock_with_key(wrapping_key.clone()),
        Err(MobileError::KeyfileRequired)
    ));

    // Wrong keyfile is refused.
    let wrong_kf = dir.path().join("wrong.key");
    osm_vault_core::generate_keyfile(&wrong_kf).unwrap();
    assert!(matches!(
        device.unlock_with_keyfile(pw1.clone(), wrong_kf.to_string_lossy().into_owned()),
        Err(MobileError::InvalidCredentials)
    ));
    assert_eq!(device.state(), DeviceState::Locked);

    // Correct password + keyfile unlocks, and re-verifies while already unlocked.
    device
        .unlock_with_keyfile(pw1.clone(), kf1.to_string_lossy().into_owned())
        .unwrap();
    assert_eq!(device.state(), DeviceState::Unlocked);
    assert_eq!(device.items().unwrap().len(), 1);
    device
        .unlock_with_keyfile(pw1.clone(), kf1.to_string_lossy().into_owned())
        .unwrap();
    assert!(matches!(
        device.unlock_with_keyfile(pw1.clone(), wrong_kf.to_string_lossy().into_owned()),
        Err(MobileError::InvalidCredentials)
    ));

    // Export FIDO CXF requires keyfile when keyfile 2FA is active.
    let cxf_out = dir.path().join("export.cxf.json");
    assert!(matches!(
        device.export_fido_cxf_to_file(pw1.clone(), cxf_out.to_string_lossy().into_owned(), true),
        Err(MobileError::KeyfileRequired)
    ));
    assert!(!cxf_out.exists());
    let exported = device
        .export_fido_cxf_with_keyfile_to_file(
            pw1.clone(),
            Some(kf1.to_string_lossy().into_owned()),
            cxf_out.to_string_lossy().into_owned(),
            true,
        )
        .unwrap();
    assert_eq!(exported.items, 1);

    // Password change requires keyfile and preserves keyfile 2FA.
    assert!(matches!(
        device.change_password(pw1.clone(), pw2.clone()),
        Err(MobileError::KeyfileRequired)
    ));
    device
        .change_password_with_keyfile(
            pw1.clone(),
            Some(kf1.to_string_lossy().into_owned()),
            pw2.clone(),
        )
        .unwrap();
    assert!(device.requires_keyfile());

    // Rotate keyfile kf1 -> kf2.
    let kf2 = dir.path().join("phone-2.key");
    device
        .generate_keyfile(kf2.to_string_lossy().into_owned())
        .unwrap();
    device
        .rotate_keyfile(
            pw2.clone(),
            kf1.to_string_lossy().into_owned(),
            kf2.to_string_lossy().into_owned(),
        )
        .unwrap();
    device.lock();
    assert!(matches!(
        device.unlock_with_keyfile(pw2.clone(), kf1.to_string_lossy().into_owned()),
        Err(MobileError::InvalidCredentials)
    ));
    device
        .unlock_with_keyfile(pw2.clone(), kf2.to_string_lossy().into_owned())
        .unwrap();
    assert_eq!(device.state(), DeviceState::Unlocked);

    // Remove keyfile 2FA -> password-only and biometric wrapping-key unlock work again.
    device
        .remove_keyfile(pw2.clone(), kf2.to_string_lossy().into_owned())
        .unwrap();
    assert!(!device.requires_keyfile());
    device.lock();
    let new_wrapping = device.unlock_for_biometric(pw2.clone()).unwrap();
    assert_eq!(new_wrapping.len(), 32);
    device.lock();
    device.unlock_with_key(new_wrapping).unwrap();
    assert_eq!(device.state(), DeviceState::Unlocked);
}
