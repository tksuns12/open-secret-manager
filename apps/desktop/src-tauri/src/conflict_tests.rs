// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Unit tests for field-level conflict diff computation and zero-plaintext
//! redaction guarantees (#84).

use osm_vault_core::{card, identity, Item, ItemKind, ItemVersion, SshKey, SshKeyAlgorithm};

use crate::conflict::build_conflict_diff;

fn random_secret(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).expect("system RNG");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{prefix}-{hex}")
}

#[test]
fn conflict_diff_reports_metadata_diffs_and_boolean_secret_flags_without_exposing_secrets() {
    let pw_a = random_secret("pw-alpha");
    let pw_b = random_secret("pw-beta");
    let totp_a = "JBSWY3DPEHPK3PXP".to_owned();
    let totp_b = "KRUGS4ZANFZSAYJA".to_owned();
    let custom_secret_a = random_secret("token-a");
    let custom_secret_b = random_secret("token-b");

    let mut left = Item::new("GitHub");
    left.username = "northstar-labs".into();
    left.password = pw_a.clone();
    left.url = "https://github.com".into();
    left.extra_urls = vec!["https://gist.github.com".into()];
    left.tags = vec!["work".into(), "dev".into()];
    left.notes = "Main repo account".into();
    left.totp_secret = Some(totp_a.clone());
    left.custom_fields
        .insert("Recovery PIN".into(), custom_secret_a.clone());
    left.ssh_key =
        Some(SshKey::generate(SshKeyAlgorithm::Ed25519, "laptop", 1_750_000_000).unwrap());

    let mut right = left.clone();
    right.username = "northstar-ops".into();
    right.password = pw_b.clone();
    right.extra_urls = vec!["https://api.github.com".into()];
    right.tags = vec!["work".into(), "ops".into()];
    right.notes = "Updated ops note".into();
    right.totp_secret = Some(totp_b.clone());
    right
        .custom_fields
        .insert("Recovery PIN".into(), custom_secret_b.clone());
    right.ssh_key =
        Some(SshKey::generate(SshKeyAlgorithm::Ed25519, "desktop", 1_750_000_100).unwrap());

    let ssh_priv_left = left.ssh_key.as_ref().unwrap().private_key.clone();
    let ssh_priv_right = right.ssh_key.as_ref().unwrap().private_key.clone();

    let summary = build_conflict_diff(
        left.id.clone(),
        vec![
            ItemVersion {
                revision: "rev-a".into(),
                author_device_id: [1; 16],
                item: Some(left),
                saved_at: Some(1_750_000_000),
            },
            ItemVersion {
                revision: "rev-b".into(),
                author_device_id: [2; 16],
                item: Some(right),
                saved_at: Some(1_750_000_500),
            },
        ],
        Some([1; 16]),
    );

    assert_eq!(summary.versions.len(), 2);
    assert!(summary.versions[0].this_device);
    assert!(!summary.versions[1].this_device);
    assert_eq!(summary.versions[0].saved_at, Some(1_750_000_000));
    assert_eq!(summary.versions[1].saved_at, Some(1_750_000_500));
    assert_eq!(
        summary.versions[0].extra_urls,
        vec!["https://gist.github.com"]
    );
    assert_eq!(
        summary.versions[1].extra_urls,
        vec!["https://api.github.com"]
    );
    assert_eq!(summary.versions[0].custom_field_names, vec!["Recovery PIN"]);

    // Non-secret metadata fields flagged accurately.
    assert!(summary.changed_metadata_fields.contains(&"username"));
    assert!(summary.changed_metadata_fields.contains(&"extraUrls"));
    assert!(summary.changed_metadata_fields.contains(&"tags"));
    assert!(summary.changed_metadata_fields.contains(&"notes"));
    assert!(!summary.changed_metadata_fields.contains(&"title"));
    assert!(!summary.changed_metadata_fields.contains(&"url"));

    // Secret booleans computed accurately.
    assert!(summary.secret_changes.password);
    assert!(summary.secret_changes.totp);
    assert!(summary.secret_changes.custom_fields);
    assert!(summary.secret_changes.ssh_key);
    assert!(!summary.secret_changes.card_number);
    assert!(!summary.secret_changes.identity_ssn);

    // Zero secret plaintext in serialized IPC payload.
    let json = serde_json::to_string(&summary).unwrap();
    for forbidden in [
        &pw_a,
        &pw_b,
        &totp_a,
        &totp_b,
        &custom_secret_a,
        &custom_secret_b,
        &ssh_priv_left,
        &ssh_priv_right,
    ] {
        assert!(
            !json.contains(forbidden),
            "secret leaked into conflict diff JSON"
        );
    }
}

#[test]
fn conflict_diff_redacts_card_and_identity_secrets_while_detecting_changes() {
    let mut card_a = Item::new("Travel Card");
    card_a.kind = ItemKind::Card;
    card_a
        .custom_fields
        .insert(card::CARDHOLDER.into(), "Ada Lovelace".into());
    card_a
        .custom_fields
        .insert(card::NUMBER.into(), "4111111111114242".into());
    card_a
        .custom_fields
        .insert(card::SECURITY_CODE.into(), "841".into());
    card_a
        .custom_fields
        .insert(card::EXPIRY_MONTH.into(), "08".into());
    card_a
        .custom_fields
        .insert(card::EXPIRY_YEAR.into(), "2029".into());

    let mut card_b = card_a.clone();
    card_b
        .custom_fields
        .insert(card::SECURITY_CODE.into(), "992".into());

    let card_diff = build_conflict_diff(
        card_a.id.clone(),
        vec![
            ItemVersion {
                revision: "c1".into(),
                author_device_id: [1; 16],
                item: Some(card_a),
                saved_at: Some(1_750_000_000),
            },
            ItemVersion {
                revision: "c2".into(),
                author_device_id: [2; 16],
                item: Some(card_b),
                saved_at: Some(1_750_000_100),
            },
        ],
        Some([1; 16]),
    );
    assert!(!card_diff.secret_changes.card_number);
    assert!(card_diff.secret_changes.card_security_code);
    assert_eq!(
        card_diff.versions[0]
            .card_meta
            .as_ref()
            .and_then(|c| c.number_ending.as_deref()),
        Some("4242")
    );
    let card_json = serde_json::to_string(&card_diff).unwrap();
    assert!(!card_json.contains("4111111111114242"));
    assert!(!card_json.contains("841"));
    assert!(!card_json.contains("992"));

    let mut id_a = Item::new("Passport");
    id_a.kind = ItemKind::Identity;
    id_a.custom_fields
        .insert(identity::FIRST_NAME.into(), "Ada".into());
    id_a.custom_fields
        .insert(identity::SSN.into(), "123-45-6789".into());
    id_a.custom_fields
        .insert(identity::PASSPORT_NUMBER.into(), "P99887766".into());

    let mut id_b = id_a.clone();
    id_b.custom_fields
        .insert(identity::PASSPORT_NUMBER.into(), "P11223344".into());

    let id_diff = build_conflict_diff(
        id_a.id.clone(),
        vec![
            ItemVersion {
                revision: "i1".into(),
                author_device_id: [1; 16],
                item: Some(id_a),
                saved_at: None,
            },
            ItemVersion {
                revision: "i2".into(),
                author_device_id: [2; 16],
                item: Some(id_b),
                saved_at: None,
            },
        ],
        Some([1; 16]),
    );
    assert!(!id_diff.secret_changes.identity_ssn);
    assert!(id_diff.secret_changes.identity_passport);
    assert!(!id_diff.secret_changes.identity_license);
    let id_json = serde_json::to_string(&id_diff).unwrap();
    assert!(!id_json.contains("123-45-6789"));
    assert!(!id_json.contains("P99887766"));
    assert!(!id_json.contains("P11223344"));
}
