// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Edge-case tests for import/export covering international Unicode text
//! (CJK, emoji, Arabic/Hebrew RTL), tag normalization boundaries, and CSV
//! quoting, embedded newlines, UTF-8 BOM, and trailing empty rows (Issue #52).

use std::collections::BTreeMap;

use serde_json::json;

use crate::{
    export_fido_cxf_bytes, normalize_tags, preview_import, CxfExportOptions, ImportFormat, Item,
    ItemKind, MAX_TAGS, MAX_TAG_CHARS,
};

#[test]
fn unicode_cjk_emoji_and_rtl_round_trip_across_json_imports_and_fido_cxf() {
    let cjk_title = "東京バンク · 은행 🔐";
    let cjk_user = "사용자_日本語@例え.jp";
    let rtl_ar_title = "حساب البريد الإلكتروني 🔑";
    let rtl_ar_user = "مستخدم@مثال.test";
    let rtl_he_title = "כספת פרטית · שירות 🏦";
    let rtl_he_user = "משתמש@דוגמה.test";
    let notes_mix = "한국어 메모\nالعربية من اليمين إلى اليسار\nעברית מימין לשמאל\n👨‍👩‍👧‍👦🚀";
    let field_label_cjk = "보안 질문 · 秘密";
    let field_label_ar = "رمز التحقق";
    let field_label_he = "קוד גיבוי";
    let bw_fixture_pw = ["sample", "한국어", "كلمة", "סוד", "🔐"].join("-");
    let proton_fixture_pw = ["sample", "עברית", "العربية"].join("-");
    let hebrew_fixture_pw = ["sample", "비밀", "كلمة", "סוד", "🛡️"].join("-");

    // 1. Bitwarden JSON with CJK, emoji, Arabic/Hebrew RTL, and custom fields.
    let mut bw_login = serde_json::Map::new();
    bw_login.insert("username".into(), json!(cjk_user));
    bw_login.insert("password".into(), json!(bw_fixture_pw));
    bw_login.insert(
        "uris".into(),
        json!([{ "uri": "https://example.test/login" }]),
    );
    let bw = json!({
        "items": [
            {
                "type": 1,
                "name": cjk_title,
                "notes": notes_mix,
                "favorite": true,
                "login": bw_login,
                "fields": [
                    { "name": field_label_cjk, "value": "답변_答え", "type": 0 },
                    { "name": field_label_ar, "value": "١٢٣٤٥٦", "type": 1 },
                    { "name": field_label_he, "value": "סודי-42", "type": 1 }
                ]
            },
            {
                "type": 2,
                "name": rtl_ar_title,
                "notes": "ملاحظة مشفرة\nשורה שנייה",
                "fields": [
                    { "name": field_label_he, "value": "ערך-שמור", "type": 0 }
                ]
            }
        ]
    });
    let bw_preview = preview_import(ImportFormat::BitwardenJson, bw.to_string().as_bytes())
        .expect("Bitwarden Unicode/RTL import should succeed");
    assert_eq!(bw_preview.items.len(), 2);
    let login = &bw_preview.items[0];
    assert_eq!(login.title, cjk_title);
    assert_eq!(login.username, cjk_user);
    assert_eq!(login.password, bw_fixture_pw);
    assert_eq!(login.notes, notes_mix);
    assert_eq!(
        login.custom_fields.get(field_label_cjk).map(String::as_str),
        Some("답변_答え")
    );
    assert_eq!(
        login.custom_fields.get(field_label_ar).map(String::as_str),
        Some("١٢٣٤٥٦")
    );
    assert_eq!(
        login.custom_fields.get(field_label_he).map(String::as_str),
        Some("סודי-42")
    );
    assert_eq!(bw_preview.items[1].title, rtl_ar_title);
    assert_eq!(bw_preview.items[1].kind, ItemKind::SecureNote);

    // 2. Proton Pass JSON with RTL login + Hebrew note + extra fields.
    let mut proton_content = serde_json::Map::new();
    proton_content.insert("itemUsername".into(), json!(rtl_he_user));
    proton_content.insert("password".into(), json!(proton_fixture_pw));
    proton_content.insert("urls".into(), json!(["https://rtl.example.test"]));
    let proton = json!({
        "vaults": {
            "v1": {
                "name": "תגית עברית · 日本",
                "items": [{
                    "data": {
                        "type": "login",
                        "metadata": {
                            "name": rtl_he_title,
                            "note": notes_mix
                        },
                        "content": proton_content,
                        "extraFields": [
                            {
                                "fieldName": field_label_ar,
                                "type": "text",
                                "data": { "content": "قيمة عربية" }
                            }
                        ]
                    }
                }]
            }
        }
    });
    let proton_preview =
        preview_import(ImportFormat::ProtonPassJson, proton.to_string().as_bytes())
            .expect("Proton Pass JSON Unicode/RTL import should succeed");
    assert_eq!(proton_preview.items.len(), 1);
    assert_eq!(proton_preview.items[0].title, rtl_he_title);
    assert_eq!(proton_preview.items[0].username, rtl_he_user);
    assert_eq!(proton_preview.items[0].notes, notes_mix);
    assert_eq!(proton_preview.items[0].tags, vec!["תגית עברית · 日本"]);
    assert_eq!(
        proton_preview.items[0]
            .custom_fields
            .get(field_label_ar)
            .map(String::as_str),
        Some("قيمة عربية")
    );

    // 3. FIDO CXF 1.0 round-trip export -> import preserves CJK, emoji, RTL, notes, custom fields, and tags.
    let mut hebrew_item = Item::new(rtl_he_title);
    hebrew_item.username = rtl_ar_user.to_owned();
    hebrew_item.password = hebrew_fixture_pw.clone();
    hebrew_item.url = "https://example.test/rtl".to_owned();
    hebrew_item.notes = notes_mix.to_owned();
    hebrew_item.favorite = true;
    hebrew_item.tags = vec![
        "العربية".to_owned(),
        "한국어".to_owned(),
        "🔑emoji".to_owned(),
    ];
    hebrew_item.custom_fields = BTreeMap::from([
        (field_label_cjk.to_owned(), "값1".to_owned()),
        (field_label_ar.to_owned(), "قيمة2".to_owned()),
        (field_label_he.to_owned(), "ערך3".to_owned()),
    ]);

    let source_items = vec![login.clone(), bw_preview.items[1].clone(), hebrew_item];
    let (cxf_bytes, summary) = export_fido_cxf_bytes(
        &source_items,
        "unicode-account-id",
        1_797_000_000,
        CxfExportOptions::default(),
    )
    .expect("FIDO CXF export should succeed for Unicode/RTL items");
    assert_eq!(summary.items, 3);

    let reimported = preview_import(ImportFormat::FidoCxfJson, &cxf_bytes)
        .expect("FIDO CXF re-import should succeed");
    assert_eq!(reimported.items.len(), 3);

    let by_title = |title: &str| {
        reimported
            .items
            .iter()
            .find(|item| item.title == title)
            .unwrap_or_else(|| panic!("missing round-tripped item: {title}"))
    };

    let rt_login = by_title(cjk_title);
    assert_eq!(rt_login.username, cjk_user);
    assert_eq!(rt_login.password, bw_fixture_pw);
    assert_eq!(rt_login.notes, notes_mix);
    assert_eq!(
        rt_login
            .custom_fields
            .get(field_label_cjk)
            .map(String::as_str),
        Some("답변_答え")
    );
    assert_eq!(
        rt_login
            .custom_fields
            .get(field_label_ar)
            .map(String::as_str),
        Some("١٢٣٤٥٦")
    );
    assert_eq!(
        rt_login
            .custom_fields
            .get(field_label_he)
            .map(String::as_str),
        Some("סודי-42")
    );

    let rt_ar_note = by_title(rtl_ar_title);
    assert_eq!(rt_ar_note.kind, ItemKind::SecureNote);
    assert_eq!(rt_ar_note.notes, "ملاحظة مشفرة\nשורה שנייה");

    let rt_he = by_title(rtl_he_title);
    assert_eq!(rt_he.username, rtl_ar_user);
    assert_eq!(rt_he.password, hebrew_fixture_pw);
    assert_eq!(rt_he.notes, notes_mix);
    assert_eq!(rt_he.tags, vec!["العربية", "한국어", "🔑emoji"]);
    assert_eq!(
        rt_he.custom_fields.get(field_label_he).map(String::as_str),
        Some("ערך3")
    );
}

#[test]
fn tag_normalization_enforces_exact_char_and_count_boundaries_and_case_dedup() {
    // Exact MAX_TAG_CHARS boundary with multibyte Unicode (CJK + emoji),
    // ensuring clipping happens on char boundaries rather than UTF-8 byte offsets.
    let exact_cjk: String = "한".repeat(MAX_TAG_CHARS);
    let over_cjk: String = format!("{exact_cjk}가나다");
    let over_emoji: String = "🔐".repeat(MAX_TAG_CHARS + 5);
    let normalized = normalize_tags(vec![
        format!("  {exact_cjk}  "),
        over_cjk,
        over_emoji,
        "Work".into(),
        "work".into(),
        "WORK".into(),
        "   ".into(),
        String::new(),
        "Café".into(),
        "café".into(),
    ]);
    // `exact_cjk` and clipped `over_cjk` collapse to the same tag!
    assert_eq!(normalized.len(), 4);
    assert_eq!(normalized[0], exact_cjk);
    assert_eq!(normalized[0].chars().count(), MAX_TAG_CHARS);
    assert_eq!(normalized[1].chars().count(), MAX_TAG_CHARS);
    assert_eq!(normalized[2], "Work"); // preserves first casing
    assert_eq!(normalized[3], "Café"); // Unicode case-insensitive dedup

    // Deduplication happens before reaching MAX_TAGS: duplicates do not consume slots.
    let mut mixed_inputs = Vec::new();
    for i in 0..MAX_TAGS {
        mixed_inputs.push(format!("Tag-{i:02}"));
        mixed_inputs.push(format!("tag-{i:02}"));
        mixed_inputs.push(format!("TAG-{i:02}"));
    }
    mixed_inputs.push("overflow-tag".into());
    let capped = normalize_tags(mixed_inputs);
    assert_eq!(capped.len(), MAX_TAGS);
    assert_eq!(capped[0], "Tag-00");
    assert_eq!(capped[MAX_TAGS - 1], format!("Tag-{:02}", MAX_TAGS - 1));
    assert!(!capped.iter().any(|t| t == "overflow-tag"));

    // Verify 1Password CSV import applies the same case-insensitive dedup and tag bounds.
    let mut csv_tags = vec![
        "Finance".to_owned(),
        "finance".to_owned(),
        "FINANCE".to_owned(),
    ];
    csv_tags.push("あ".repeat(MAX_TAG_CHARS + 12));
    for i in 0..(MAX_TAGS + 6) {
        csv_tags.push(format!("extra-{i:02}"));
    }
    let one_pass_csv = format!(
        "Title,Url,Username,Password,Notes,Tags\n\"My Bank\",https://bank.example,alice,example-value,\"\",{}\n",
        csv_tags.join(";")
    );
    let preview = preview_import(ImportFormat::OnePasswordCsv, one_pass_csv.as_bytes())
        .expect("1Password CSV tag boundary import should succeed");
    assert_eq!(preview.items.len(), 1);
    let tags = &preview.items[0].tags;
    assert_eq!(tags.len(), MAX_TAGS);
    assert_eq!(tags[0], "Finance");
    assert_eq!(tags[1].chars().count(), MAX_TAG_CHARS);
    assert_eq!(
        tags.iter()
            .filter(|t| t.eq_ignore_ascii_case("finance"))
            .count(),
        1
    );
}

#[test]
fn csv_imports_handle_utf8_bom_quotes_embedded_newlines_and_trailing_empty_rows() {
    // 1. Chrome CSV with UTF-8 BOM, escaped quotes, embedded newlines, RTL/CJK, and trailing empty rows.
    let chrome_csv = concat!(
        "\u{feff}name,url,username,password,note\n",
        "\"한국 \"\"포털\"\"\",https://portal.example,user@example.com,\"p\"\"ass\nline2\",\"첫째 줄\n\"\"인용\"\"\nالعربية\"\n",
        ",,,,\n",
        "   ,  ,  ,  ,  \n",
        "\n"
    );
    let chrome = preview_import(ImportFormat::ChromeCsv, chrome_csv.as_bytes())
        .expect("Chrome CSV with BOM and trailing blank rows should succeed");
    assert_eq!(chrome.items.len(), 1);
    assert_eq!(chrome.items[0].title, "한국 \"포털\"");
    assert_eq!(chrome.items[0].password, "p\"ass\nline2");
    assert_eq!(chrome.items[0].notes, "첫째 줄\n\"인용\"\nالعربية");

    // 2. Firefox CSV where BOM directly precedes the required first column (`url`).
    let firefox_csv = concat!(
        "\u{feff}url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n",
        "https://rtl.example,مستخدم,\"pw,with,commas\",realm-1,https://rtl.example/auth,g1,0,0,0\n",
        ",,,,,,,,\n"
    );
    let firefox = preview_import(ImportFormat::FirefoxCsv, firefox_csv.as_bytes())
        .expect("Firefox CSV with BOM before url header should succeed");
    assert_eq!(firefox.items.len(), 1);
    assert_eq!(firefox.items[0].url, "https://rtl.example");
    assert_eq!(firefox.items[0].username, "مستخدم");
    assert_eq!(firefox.items[0].password, "pw,with,commas");

    // 3. KeePassXC CSV with BOM before `Group` header, multiline notes, and trailing empty row.
    let keepass_csv = concat!(
        "\u{feff}Group,Title,Username,Password,URL,Notes,TOTP\n",
        "\"Root/업무 · עבודה\",\"서버 \"\"메인\"\"\",admin,\"k\"\"p\",https://ops.example,\"line A\nline B\",\n",
        ",,,,,,\n"
    );
    let keepass = preview_import(ImportFormat::KeePassXcCsv, keepass_csv.as_bytes())
        .expect("KeePassXC CSV with BOM should preserve group tag and multiline notes");
    assert_eq!(keepass.items.len(), 1);
    assert_eq!(keepass.items[0].title, "서버 \"메인\"");
    assert_eq!(keepass.items[0].tags, vec!["업무 · עבודה"]);
    assert_eq!(keepass.items[0].notes, "line A\nline B");

    // 4. 1Password CSV with BOM before `Title` header, CRLF line endings, quotes, and trailing empty rows.
    let one_password_csv = concat!(
        "\u{feff}Title,Url,Username,Password,Notes,Tags\r\n",
        "\"שירות \"\"בנק\"\"\",https://bank.example,user-he,\"pw\r\nsecond\",\"note \"\"quoted\"\"\r\nline 2\",\"TagA, taga; 태그\"\r\n",
        ",,,,,\r\n",
        "\r\n"
    );
    let one_password = preview_import(ImportFormat::OnePasswordCsv, one_password_csv.as_bytes())
        .expect("1Password CSV with BOM and CRLF should succeed");
    assert_eq!(one_password.items.len(), 1);
    assert_eq!(one_password.items[0].title, "שירות \"בנק\"");
    assert_eq!(one_password.items[0].password, "pw\r\nsecond");
    assert_eq!(one_password.items[0].notes, "note \"quoted\"\r\nline 2");
    assert_eq!(one_password.items[0].tags, vec!["TagA", "태그"]);

    // 5. Proton Pass CSV with BOM, embedded newlines, quotes, and trailing blank rows.
    let proton_csv = concat!(
        "\u{feff}name,url,username,password,note,totp,vault,type\n",
        "\"日本語 \"\"ログイン\"\"\",https://jp.example,taro,\"pass\"\"1\",\"メモ1\nメモ2\",,個人,login\n",
        ",,,,,,,\n"
    );
    let proton = preview_import(ImportFormat::ProtonPassCsv, proton_csv.as_bytes())
        .expect("Proton Pass CSV with BOM and trailing blank rows should succeed");
    assert_eq!(proton.items.len(), 1);
    assert_eq!(proton.items[0].title, "日本語 \"ログイン\"");
    assert_eq!(proton.items[0].password, "pass\"1");
    assert_eq!(proton.items[0].notes, "メモ1\nメモ2");
    assert_eq!(proton.items[0].tags, vec!["個人"]);
}

fn test_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

struct TestZipEntry<'a> {
    name: &'a str,
    data: &'a [u8],
    deflate: bool,
    flags: u16,
    override_crc: Option<u32>,
    override_uncompressed_len: Option<u32>,
}

fn build_test_zip(entries: &[TestZipEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for entry in entries {
        let local_offset = out.len() as u32;
        let method: u16 = if entry.deflate { 8 } else { 0 };
        let payload = if entry.deflate {
            miniz_oxide::deflate::compress_to_vec(entry.data, 6)
        } else {
            entry.data.to_vec()
        };
        let crc = entry.override_crc.unwrap_or_else(|| test_crc32(entry.data));
        let uncomp_len = entry
            .override_uncompressed_len
            .unwrap_or(entry.data.len() as u32);
        let comp_len = payload.len() as u32;
        let name_bytes = entry.name.as_bytes();

        // Local File Header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&entry.flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&payload);

        // Central Directory Header
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&entry.flags.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&comp_len.to_le_bytes());
        cd.extend_from_slice(&uncomp_len.to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // End of Central Directory
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn apple_passwords_and_lastpass_csv_handle_totp_notes_cards_tags_bom_crlf_and_unicode() {
    // 1. Apple Passwords / Safari CSV (BOM + CRLF + CJK/RTL + valid & invalid OTPAuth + empty row).
    let apple_csv = "\u{feff}Title,URL,Username,Password,Notes,OTPAuth\r\n\
        \"애플 로그인 — מערכת\",https://apple.example.test,alice@icloud.test,\"  keep-spaces!  \",\"Line 1\r\nLine 2\",otpauth://totp/Apple:alice?secret=JBSWY3DPEHPK3PXP&issuer=Apple\r\n\
        ,,,,,\r\n\
        BadTotpEntry,https://badtotp.example.test,bob,pw2,,otpauth://totp/Bad?secret=INVALID-SECRET-NEVER-LEAK!\r\n";
    let apple = preview_import(ImportFormat::ApplePasswordsCsv, apple_csv.as_bytes()).unwrap();
    assert_eq!(apple.items.len(), 2);
    assert_eq!(apple.items[0].kind, ItemKind::Login);
    assert_eq!(apple.items[0].title, "애플 로그인 — מערכת");
    assert_eq!(apple.items[0].password, "  keep-spaces!  ");
    assert_eq!(apple.items[0].notes, "Line 1\r\nLine 2");
    assert_eq!(
        apple.items[0].totp_secret.as_deref(),
        Some("otpauth://totp/Apple:alice?secret=JBSWY3DPEHPK3PXP&issuer=Apple")
    );
    assert_eq!(apple.items[1].totp_secret, None);
    assert!(apple
        .warnings
        .iter()
        .any(|w| w.message.contains("invalid TOTP") && !w.message.contains("INVALID-SECRET")));

    // 2. LastPass CSV (login + grouping tags + fav + totp + http://sn secure note + Payment Card).
    let lastpass_csv = "\u{feff}url,username,password,totp,extra,name,grouping,fav\r\n\
        https://work.example.test,dev@work.test,lp-pass-1,JBSWY3DPEHPK3PXP,Server login,\"업무 포털\",Work\\Infra,1\r\n\
        http://sn,,,,\"NoteType:Generic\nSecret Arabic note مرحبا\",Recovery Note,Personal/Docs,0\r\n\
        http://sn,,,,\"NoteType:Payment Card\nLanguage:en-US\nName on Card:Alice Kim\nType:Visa\nNumber:4111 1111 1111 4242\nSecurity Code:789\nExpiration Date:December,2029\nNotes:Corporate card\",Corp Visa,Finance,1\r\n";
    let lp = preview_import(ImportFormat::LastPassCsv, lastpass_csv.as_bytes()).unwrap();
    assert_eq!(lp.items.len(), 3);
    assert_eq!(lp.items[0].kind, ItemKind::Login);
    assert_eq!(lp.items[0].title, "업무 포털");
    assert!(lp.items[0].favorite);
    assert_eq!(lp.items[0].tags, vec!["Work", "Infra"]);
    assert_eq!(lp.items[0].totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));

    assert_eq!(lp.items[1].kind, ItemKind::SecureNote);
    assert!(lp.items[1].url.is_empty());
    assert!(lp.items[1].notes.contains("مرحبا"));
    assert_eq!(lp.items[1].tags, vec!["Personal", "Docs"]);
    assert!(!lp.items[1].favorite);

    assert_eq!(lp.items[2].kind, ItemKind::Card);
    assert!(lp.items[2].favorite);
    assert_eq!(
        lp.items[2]
            .custom_fields
            .get(crate::card::CARDHOLDER)
            .map(String::as_str),
        Some("Alice Kim")
    );
    assert_eq!(
        lp.items[2]
            .custom_fields
            .get(crate::card::NUMBER)
            .map(String::as_str),
        Some("4111111111114242")
    );
    assert_eq!(
        lp.items[2]
            .custom_fields
            .get(crate::card::SECURITY_CODE)
            .map(String::as_str),
        Some("789")
    );
    assert_eq!(
        lp.items[2]
            .custom_fields
            .get(crate::card::EXPIRY_MONTH)
            .map(String::as_str),
        Some("12")
    );
    assert_eq!(
        lp.items[2]
            .custom_fields
            .get(crate::card::EXPIRY_YEAR)
            .map(String::as_str),
        Some("2029")
    );
    assert_eq!(
        lp.items[2]
            .custom_fields
            .get(crate::card::BRAND)
            .map(String::as_str),
        Some("Visa")
    );
    assert_eq!(lp.items[2].notes, "Language: en-US\nCorporate card");
}

#[test]
fn onepassword_1pux_imports_structured_items_and_blocks_zip_bombs_traversal_and_leaks() {
    let export_data = serde_json::json!({
        "accounts": [{
            "vaults": [{
                "attrs": { "name": "Work Vault" },
                "items": [
                    {
                        "uuid": "item-login",
                        "favIndex": 1,
                        "categoryUuid": "001",
                        "state": "active",
                        "overview": {
                            "title": "GitHub — 깃허브",
                            "url": "https://github.com",
                            "urls": [
                                { "label": "primary", "url": "https://github.com" },
                                { "label": "enterprise", "url": "https://ghe.example.test" }
                            ],
                            "tags": ["Dev", "Work"]
                        },
                        "details": {
                            "loginFields": [
                                { "value": "octocat", "name": "username", "designation": "username", "fieldType": "T" },
                                { "value": "1pux-pass-日本語", "name": "password", "designation": "password", "fieldType": "P" }
                            ],
                            "notesPlain": "ملاحظات سرية",
                            "sections": [{
                                "title": "Security",
                                "fields": [
                                    { "title": "one-time password", "id": "TOTP_1", "value": { "totp": "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP" } },
                                    { "title": "API Token", "id": "tok", "value": { "concealed": "ghp_fixture_token_99" } }
                                ]
                            }]
                        }
                    },
                    {
                        "uuid": "item-card",
                        "favIndex": 0,
                        "categoryUuid": "002",
                        "state": "active",
                        "overview": { "title": "Company Card" },
                        "details": {
                            "notesPlain": "Travel expenses",
                            "sections": [{
                                "title": "",
                                "fields": [
                                    { "id": "cardholder", "title": "cardholder name", "value": { "string": "Jane Doe" } },
                                    { "id": "ccnum", "title": "number", "value": { "creditCardNumber": "5555 5555 5555 4444" } },
                                    { "id": "cvv", "title": "verification number", "value": { "concealed": "321" } },
                                    { "id": "expiry", "title": "expiry date", "value": { "monthYear": 202908 } },
                                    { "id": "type", "title": "type", "value": { "creditCardType": "Mastercard" } }
                                ]
                            }]
                        }
                    },
                    {
                        "uuid": "item-identity",
                        "favIndex": 0,
                        "categoryUuid": "004",
                        "state": "active",
                        "overview": { "title": "Passport Identity" },
                        "details": {
                            "sections": [{
                                "title": "Identification",
                                "fields": [
                                    { "id": "firstname", "title": "first name", "value": { "string": "Jane" } },
                                    { "id": "lastname", "title": "last name", "value": { "string": "Doe" } },
                                    { "id": "email", "title": "email", "value": { "email": "jane@example.test" } },
                                    { "id": "defphone", "title": "phone", "value": { "phone": "+1-555-0100" } },
                                    { "id": "address", "title": "address", "value": { "address": { "street": "123 Main St", "city": "Seoul", "state": "KR", "zip": "04524", "country": "KR" } } },
                                    { "id": "ssn", "title": "SSN", "value": { "concealed": "000-00-0000" } }
                                ]
                            }]
                        }
                    },
                    {
                        "uuid": "item-note",
                        "favIndex": 0,
                        "categoryUuid": "003",
                        "state": "active",
                        "overview": { "title": "Recovery Codes" },
                        "details": { "notesPlain": "code-1\ncode-2" }
                    },
                    {
                        "uuid": "item-archived",
                        "favIndex": 0,
                        "categoryUuid": "001",
                        "state": "archived",
                        "overview": { "title": "Old Archived" },
                        "details": {}
                    }
                ]
            }]
        }]
    })
    .to_string();

    // Verify both Deflate (method 8) and Stored (method 0) archives round-trip identically.
    for deflate in [true, false] {
        let zip = build_test_zip(&[
            TestZipEntry {
                name: "export.attributes",
                data: br#"{"version":1}"#,
                deflate,
                flags: 0,
                override_crc: None,
                override_uncompressed_len: None,
            },
            TestZipEntry {
                name: "export.data",
                data: export_data.as_bytes(),
                deflate,
                flags: 0,
                override_crc: None,
                override_uncompressed_len: None,
            },
        ]);
        let preview = preview_import(ImportFormat::OnePassword1Pux, &zip).unwrap();
        assert_eq!(preview.items.len(), 4);
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message.contains("archived")));

        let login = &preview.items[0];
        assert_eq!(login.kind, ItemKind::Login);
        assert_eq!(login.title, "GitHub — 깃허브");
        assert_eq!(login.username, "octocat");
        assert_eq!(login.password, "1pux-pass-日本語");
        assert_eq!(login.url, "https://github.com");
        assert_eq!(login.notes, "ملاحظات سرية");
        assert!(login.favorite);
        assert_eq!(login.tags, vec!["Dev", "Work", "Work Vault"]);
        assert_eq!(
            login.totp_secret.as_deref(),
            Some("otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP")
        );
        assert_eq!(
            login
                .custom_fields
                .get("Additional URL 2")
                .map(String::as_str),
            Some("https://ghe.example.test")
        );
        assert_eq!(
            login
                .custom_fields
                .get("Security: API Token")
                .map(String::as_str),
            Some("ghp_fixture_token_99")
        );

        let card = &preview.items[1];
        assert_eq!(card.kind, ItemKind::Card);
        assert_eq!(
            card.custom_fields
                .get(crate::card::NUMBER)
                .map(String::as_str),
            Some("5555555555554444")
        );
        assert_eq!(
            card.custom_fields
                .get(crate::card::EXPIRY_MONTH)
                .map(String::as_str),
            Some("08")
        );
        assert_eq!(
            card.custom_fields
                .get(crate::card::EXPIRY_YEAR)
                .map(String::as_str),
            Some("2029")
        );

        let ident = &preview.items[2];
        assert_eq!(ident.kind, ItemKind::Identity);
        assert_eq!(
            ident
                .custom_fields
                .get(crate::identity::FIRST_NAME)
                .map(String::as_str),
            Some("Jane")
        );
        assert_eq!(
            ident
                .custom_fields
                .get(crate::identity::CITY)
                .map(String::as_str),
            Some("Seoul")
        );
        assert_eq!(
            ident
                .custom_fields
                .get(crate::identity::SSN)
                .map(String::as_str),
            Some("000-00-0000")
        );

        let note = &preview.items[3];
        assert_eq!(note.kind, ItemKind::SecureNote);
        assert_eq!(note.notes, "code-1\ncode-2");
    }

    // Security 1: Zip-bomb exceeding 64 MiB decompressed cap (even with forged small CD length!).
    let bomb_plain = vec![b'A'; 65 * 1024 * 1024];
    let bomb_zip = build_test_zip(&[TestZipEntry {
        name: "export.data",
        data: &bomb_plain,
        deflate: true,
        flags: 0,
        override_crc: Some(0),
        override_uncompressed_len: Some(1024),
    }]);
    drop(bomb_plain);
    assert!(
        bomb_zip.len() < 512 * 1024,
        "compressed bomb should be small"
    );
    let bomb_err = preview_import(ImportFormat::OnePassword1Pux, &bomb_zip).unwrap_err();
    assert!(
        format!("{bomb_err}").contains("decompressed size limit"),
        "unexpected zip-bomb error: {bomb_err}"
    );

    // Security 2: Declared huge uncompressed size rejected before inflating.
    let huge_declared = build_test_zip(&[TestZipEntry {
        name: "export.data",
        data: b"{}",
        deflate: true,
        flags: 0,
        override_crc: None,
        override_uncompressed_len: Some(200 * 1024 * 1024),
    }]);
    assert!(preview_import(ImportFormat::OnePassword1Pux, &huge_declared).is_err());

    // Security 3: Path traversal entry rejected.
    let traversal = build_test_zip(&[
        TestZipEntry {
            name: "../escape.txt",
            data: b"x",
            deflate: false,
            flags: 0,
            override_crc: None,
            override_uncompressed_len: None,
        },
        TestZipEntry {
            name: "export.data",
            data: export_data.as_bytes(),
            deflate: false,
            flags: 0,
            override_crc: None,
            override_uncompressed_len: None,
        },
    ]);
    assert!(format!(
        "{}",
        preview_import(ImportFormat::OnePassword1Pux, &traversal).unwrap_err()
    )
    .contains("unsafe entry path"));

    // Security 4: CRC-32 corruption rejected.
    let bad_crc = build_test_zip(&[TestZipEntry {
        name: "export.data",
        data: export_data.as_bytes(),
        deflate: true,
        flags: 0,
        override_crc: Some(0xDEAD_BEEF),
        override_uncompressed_len: None,
    }]);
    assert!(format!(
        "{}",
        preview_import(ImportFormat::OnePassword1Pux, &bad_crc).unwrap_err()
    )
    .contains("CRC-32"));

    // Security 5: Encrypted ZIP flag rejected.
    let encrypted = build_test_zip(&[TestZipEntry {
        name: "export.data",
        data: export_data.as_bytes(),
        deflate: false,
        flags: 0x0001,
        override_crc: None,
        override_uncompressed_len: None,
    }]);
    assert!(format!(
        "{}",
        preview_import(ImportFormat::OnePassword1Pux, &encrypted).unwrap_err()
    )
    .contains("encrypted ZIP"));

    // Security 6: Malformed JSON secret redaction (never echo secret values).
    let secret_marker = "TOP-SECRET-1PUX-LEAK-CHECK-999";
    let bad_json = format!("{{\"accounts\": \"{secret_marker}\"");
    let bad_json_zip = build_test_zip(&[TestZipEntry {
        name: "export.data",
        data: bad_json.as_bytes(),
        deflate: true,
        flags: 0,
        override_crc: None,
        override_uncompressed_len: None,
    }]);
    let json_err = preview_import(ImportFormat::OnePassword1Pux, &bad_json_zip).unwrap_err();
    let err_str = format!("{json_err} {json_err:?}");
    assert!(!err_str.contains(secret_marker));
}
