// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
#![no_main]

use libfuzzer_sys::fuzz_target;
use osm_vault_core::ssh::{
    classify_sign_request, decode_agent_message, format_allowed_signers_entry,
    validate_allowed_signers_principal, SshKey,
};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 5 {
        0 => {
            let _ = decode_agent_message(rest);
        }
        1 => {
            let _ = classify_sign_request(rest);
        }
        2 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                let _ = SshKey::private_key_pem_needs_passphrase(text);
                let _ = SshKey::import_private_key_pem(text, None, 0);
                let _ = SshKey::import_private_key_pem_with_passphrase(
                    text,
                    Some("fuzz-passphrase"),
                    None,
                    0,
                );
            }
        }
        3 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Ok(principal) = validate_allowed_signers_principal(text) {
                    assert!(!principal.is_empty());
                    assert!(!principal
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control()));
                }
                let mut parts = text.splitn(3, '\0');
                let principal = parts.next().unwrap_or("");
                let key_type = parts.next().unwrap_or("ssh-ed25519");
                let blob = parts.next().unwrap_or("");
                if let Ok(entry) = format_allowed_signers_entry(principal, key_type, blob) {
                    assert!(entry.contains(" namespaces=\"git\" "));
                    assert!(!entry.contains('\n') && !entry.contains('\r'));
                }
            }
        }
        _ => {
            if let Ok(key) = serde_json::from_slice::<SshKey>(rest) {
                let _ = key.summary();
                let _ = key.public_key_wire_blob();
                let _ = key.verify_ssh_wire(b"probe", rest);
            }
        }
    }
});
