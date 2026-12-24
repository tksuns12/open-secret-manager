// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

use tempfile::tempdir;

use crate::{
    export_fido_cxf_bytes, health, normalize_extra_urls, preview_import, CxfExportOptions, Error,
    ImportFormat, Item, ItemKind, Origin, StandaloneVault, Vault, MAX_EXTRA_URLS,
    MAX_EXTRA_URL_CHARS,
};

fn fresh_test_secret(tag: &str) -> String {
    let mut raw = [0_u8; 16];
    getrandom::fill(&mut raw).expect("entropy");
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    format!("{tag}-{hex}")
}

#[test]
fn empty_extra_urls_omitted_from_json_and_backwards_compatible() {
    let mut item = Item::new("Legacy");
    item.id = "00000000-0000-4000-8000-000000000081".into();
    item.username = "ada".into();
    item.password = fresh_test_secret("pw");
    item.url = "https://example.com".into();

    let encoded = serde_json::to_string(&item).expect("serialize");
    assert!(
        !encoded.contains("extra_urls"),
        "empty extra_urls must be omitted so frozen vectors remain byte-identical: {encoded}"
    );

    // Older JSON without extra_urls deserializes cleanly with empty vec.
    let decoded: Item = serde_json::from_str(&encoded).expect("deserialize");
    assert!(decoded.extra_urls.is_empty());
    assert_eq!(decoded, item);

    // Non-empty extra_urls round-trips cleanly.
    item.extra_urls = vec!["https://sso.example.com".into()];
    let with_extra = serde_json::to_string(&item).expect("serialize with extra");
    assert!(with_extra.contains("\"extra_urls\":[\"https://sso.example.com\"]"));
    let decoded_with_extra: Item = serde_json::from_str(&with_extra).expect("deserialize extra");
    assert_eq!(
        decoded_with_extra.extra_urls,
        vec!["https://sso.example.com"]
    );
}

#[test]
fn extra_urls_validation_bounds_known_fields_and_normalization() {
    // Reject extra_urls smuggled inside unknown_fields.
    let mut smuggled = Item::new("Smuggled");
    smuggled
        .unknown_fields
        .insert("extra_urls".into(), serde_json::json!(["https://a.test"]));
    assert!(matches!(smuggled.validate(), Err(Error::InvalidItem(_))));

    // Reject empty/whitespace extra URL.
    let mut blank = Item::new("Blank");
    blank.extra_urls = vec!["   ".into()];
    assert!(matches!(blank.validate(), Err(Error::InvalidItem(_))));

    // Reject control characters.
    let mut ctl = Item::new("Control");
    ctl.extra_urls = vec!["https://a.test/\nhttps://b.test".into()];
    assert!(matches!(ctl.validate(), Err(Error::InvalidItem(_))));

    // Reject > MAX_EXTRA_URLS and allow exact MAX_EXTRA_URLS.
    let mut capped = Item::new("Capped");
    capped.extra_urls = (0..MAX_EXTRA_URLS)
        .map(|i| format!("https://s{i}.example.com"))
        .collect();
    assert!(capped.validate().is_ok());
    capped
        .extra_urls
        .push("https://overflow.example.com".into());
    assert!(matches!(capped.validate(), Err(Error::InvalidItem(_))));

    // Reject > MAX_EXTRA_URL_CHARS and allow exact MAX_EXTRA_URL_CHARS.
    let prefix = "https://example.com/";
    let exact = format!("{prefix}{}", "a".repeat(MAX_EXTRA_URL_CHARS - prefix.len()));
    assert_eq!(exact.chars().count(), MAX_EXTRA_URL_CHARS);
    let mut exact_item = Item::new("ExactLen");
    exact_item.extra_urls = vec![exact.clone()];
    assert!(exact_item.validate().is_ok());
    let mut overlong_item = Item::new("Overlong");
    overlong_item.extra_urls = vec![format!("{exact}b")];
    assert!(matches!(
        overlong_item.validate(),
        Err(Error::InvalidItem(_))
    ));

    // normalize_extra_urls deduplicates, trims, drops invalid/overlong without truncating, caps at MAX_EXTRA_URLS.
    let normalized = normalize_extra_urls(
        " https://primary.example.com ",
        vec![
            "https://primary.example.com".into(),
            "  https://sso.example.com  ".into(),
            "".into(),
            "https://sso.example.com".into(),
            "https://bad\n.example.com".into(),
            format!("{exact}z"), // overlong must be dropped, never truncated
            "https://portal.example.com".into(),
        ],
    );
    assert_eq!(
        normalized,
        vec!["https://sso.example.com", "https://portal.example.com"]
    );

    // changed_from reports "website" when only extra_urls changes.
    let before = Item::new("Site");
    let mut after = before.clone();
    after.extra_urls = vec!["https://sso.example.com".into()];
    assert_eq!(after.changed_from(&before), vec!["website"]);
}

#[test]
fn strict_exact_origin_matching_across_sqlite_and_standalone_vaults() {
    let dir = tempdir().expect("tempdir");
    let master = fresh_test_secret("master");
    let login_pw = fresh_test_secret("loginpw");
    let (mut vault, _) = Vault::create(dir.path().join("vault.sqlite3"), &master).expect("create");
    let (mut standalone, _) = StandaloneVault::create(&master).expect("standalone");

    let mut login = Item::new("Acme Account");
    login.kind = ItemKind::Login;
    login.username = "ada@acme.test".into();
    login.password = login_pw.clone();
    login.url = "https://app.acme.example/signin".into();
    login.extra_urls = vec![
        "https://sso.acme.example/oauth".into(),
        "https://portal.acme.example:8443/".into(),
        "https://acme.co.uk/login".into(),
        // Wildcard and HTTP entries must never match any HTTPS origin.
        "https://*.acme.example".into(),
        "http://insecure.acme.example".into(),
    ];

    let mut note = Item::new("Non-login with extra URLs");
    note.kind = ItemKind::SecureNote;
    note.extra_urls = vec!["https://sso.acme.example".into()];

    let login_id = login.id.clone();
    let note_id = note.id.clone();
    vault.put(login.clone()).expect("put login");
    vault.put(note.clone()).expect("put note");
    standalone
        .put(login, 1_700_000_001)
        .expect("standalone put");
    standalone
        .put(note, 1_700_000_002)
        .expect("standalone note");

    // Exact HTTPS matches (primary + extra_urls) succeed on both Vault and StandaloneVault.
    for allowed in [
        "https://app.acme.example",
        "https://sso.acme.example",
        "https://portal.acme.example:8443",
        "https://acme.co.uk",
    ] {
        let origin = Origin::parse(allowed).expect("valid https origin");
        let sqlite_matches = vault.logins_for_origin(&origin).expect("sqlite logins");
        assert_eq!(
            sqlite_matches.len(),
            1,
            "expected 1 sqlite match for {allowed}"
        );
        assert_eq!(sqlite_matches[0].id, login_id);
        let creds = vault
            .credentials_for_origin(&login_id, &origin)
            .expect("sqlite creds");
        assert_eq!(creds.password, login_pw);
        assert!(matches!(
            vault.credentials_for_origin(&note_id, &origin),
            Err(Error::OriginMismatch)
        ));

        let sa_matches = standalone
            .logins_for_origin(&origin)
            .expect("standalone logins");
        assert_eq!(
            sa_matches.len(),
            1,
            "expected 1 standalone match for {allowed}"
        );
        let sa_creds = standalone
            .credentials_for_origin(&login_id, &origin)
            .expect("standalone creds");
        assert_eq!(sa_creds.password, login_pw);
    }

    // Strict rejections: parent domain, child subdomain, sibling subdomain, wrong port, wildcard match.
    for rejected in [
        "https://acme.example",
        "https://sub.sso.acme.example",
        "https://other.acme.example",
        "https://portal.acme.example",
        "https://portal.acme.example:9443",
        "https://insecure.acme.example",
    ] {
        let origin = Origin::parse(rejected).expect("valid https origin");
        assert!(
            vault.logins_for_origin(&origin).expect("list").is_empty(),
            "must NOT match {rejected}"
        );
        assert!(matches!(
            vault.credentials_for_origin(&login_id, &origin),
            Err(Error::OriginMismatch)
        ));
        assert!(
            standalone
                .logins_for_origin(&origin)
                .expect("sa list")
                .is_empty(),
            "standalone must NOT match {rejected}"
        );
        assert!(matches!(
            standalone.credentials_for_origin(&login_id, &origin),
            Err(Error::OriginMismatch)
        ));
    }

    // Search finds items by extra URL substring.
    let found_sqlite = vault.search("portal.acme.example").expect("sqlite search");
    assert_eq!(found_sqlite.len(), 1);
    assert_eq!(found_sqlite[0].id, login_id);
    assert_eq!(found_sqlite[0].extra_urls.len(), 5);
    let found_sa = standalone.search("acme.co.uk").expect("sa search");
    assert_eq!(found_sa.len(), 1);
    assert_eq!(found_sa[0].id, login_id);

    // Passkey site matching considers extra URLs.
    assert_eq!(vault.logins_for_site("acme.co.uk").expect("site").len(), 1);
    assert_eq!(
        standalone
            .logins_for_site("acme.co.uk")
            .expect("sa site")
            .len(),
        1
    );

    // Standalone password update succeeds for an extra_urls exact origin and fails for mismatched origin.
    let updated_pw = fresh_test_secret("updatedpw");
    let sso_origin = Origin::parse("https://sso.acme.example").expect("sso");
    let bad_origin = Origin::parse("https://other.acme.example").expect("other");
    assert!(matches!(
        standalone.update_login_password(&login_id, &updated_pw, &bad_origin, 1_700_000_010),
        Err(Error::OriginMismatch)
    ));
    standalone
        .update_login_password(&login_id, &updated_pw, &sso_origin, 1_700_000_011)
        .expect("update via extra origin");

    // Cross-vault copy preserves extra_urls.
    let (mut dest, _) =
        Vault::create(dir.path().join("dest.sqlite3"), &master).expect("create dest");
    let copied = vault
        .copy_item_to(&login_id, &mut dest)
        .expect("copy_item_to");
    let copied_item = dest.get(&copied.item_id).expect("get copied").item;
    assert_eq!(copied_item.extra_urls.len(), 5);
    assert_eq!(copied_item.extra_urls[0], "https://sso.acme.example/oauth");

    // Password health flags passwords containing an extra URL's registrable domain label.
    let mut weak_item = Item::new("Portal");
    weak_item.kind = ItemKind::Login;
    weak_item.url = "https://primary.test".into();
    weak_item.extra_urls = vec!["https://sso.northstar.example".into()];
    weak_item.password = "Xy9!northstar#2026".into();
    let mut check = health::Check::default();
    check.add(&weak_item);
    let report = check.finish();
    assert!(
        report
            .weak
            .iter()
            .any(|w| w.id == weak_item.id && w.reasons.contains(&health::Weakness::HoldsOwnName)),
        "expected HoldsOwnName from extra URL domain label"
    );
}

#[test]
fn bitwarden_and_cxf_round_trip_preserve_multiple_urls() {
    // Bitwarden JSON with multiple login URIs (including duplicate and blank).
    let bw_json = br#"{
        "items": [{
            "type": 1,
            "name": "Corp SSO",
            "favorite": true,
            "login": {
                "username": "ops@corp.example",
                "password": "bw-fixture-password-val",
                "uris": [
                    {"uri": "https://app.corp.example"},
                    {"uri": "   "},
                    {"uri": "https://sso.corp.example"},
                    {"uri": "https://app.corp.example"},
                    {"uri": "https://eu.corp.example:8443/login"}
                ]
            }
        }]
    }"#;
    let preview = preview_import(ImportFormat::BitwardenJson, bw_json).expect("bw preview");
    assert_eq!(preview.items().len(), 1);
    let item = &preview.items()[0];
    assert_eq!(item.url, "https://app.corp.example");
    assert_eq!(
        item.extra_urls,
        vec![
            "https://sso.corp.example",
            "https://eu.corp.example:8443/login"
        ]
    );

    // Export to FIDO CXF 1.0 and re-import: all URLs survive in order.
    let (cxf_bytes, summary) = export_fido_cxf_bytes(
        std::slice::from_ref(item),
        "test-account",
        1_700_000_000,
        CxfExportOptions {
            include_passkeys: false,
        },
    )
    .expect("cxf export");
    assert_eq!(summary.items, 1);

    let cxf_text = std::str::from_utf8(cxf_bytes.as_slice()).expect("utf8");
    assert!(cxf_text.contains("https://sso.corp.example"));
    assert!(cxf_text.contains("https://eu.corp.example:8443/login"));

    let reimported = preview_import(ImportFormat::FidoCxfJson, &cxf_bytes).expect("cxf import");
    assert_eq!(reimported.items().len(), 1);
    assert_eq!(reimported.items()[0].url, "https://app.corp.example");
    assert_eq!(
        reimported.items()[0].extra_urls,
        vec![
            "https://sso.corp.example",
            "https://eu.corp.example:8443/login"
        ]
    );
}
