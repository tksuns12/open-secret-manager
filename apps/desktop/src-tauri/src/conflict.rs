// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Field-level conflict diff summary for the desktop Review versions modal (#84).
//!
//! Secret fields (`password`, `totp_secret`, card number & CVV, government IDs,
//! custom field values, SSH private key, passkey private keys) are compared
//! strictly in Rust using constant-time equality (`Item::secret_field_diffs`)
//! and returned ONLY as boolean changed flags — never as plaintext values.

use osm_vault_core::{card, identity, AttachmentRef, Item, ItemKind, ItemVersion, SecretFieldDiff};
use serde::Serialize;

use crate::{history, AppState, CommandError};

/// Non-secret card metadata shown during conflict review (never full number or CVV).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictCardMeta {
    pub(crate) cardholder: String,
    pub(crate) expiry_month: String,
    pub(crate) expiry_year: String,
    pub(crate) brand: String,
    pub(crate) number_ending: Option<String>,
}

/// Non-secret identity metadata shown during conflict review (never SSN, passport, or license).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictIdentityMeta {
    pub(crate) first_name: String,
    pub(crate) last_name: String,
    pub(crate) company: String,
    pub(crate) email: String,
    pub(crate) phone: String,
    pub(crate) city: String,
    pub(crate) country: String,
}

/// Boolean-only summary of whether sensitive fields differ across conflicting versions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictSecretChanges {
    pub(crate) password: bool,
    pub(crate) totp: bool,
    pub(crate) card_number: bool,
    pub(crate) card_security_code: bool,
    pub(crate) identity_ssn: bool,
    pub(crate) identity_passport: bool,
    pub(crate) identity_license: bool,
    pub(crate) custom_fields: bool,
    pub(crate) ssh_key: bool,
    pub(crate) passkeys: bool,
}

impl From<SecretFieldDiff> for ConflictSecretChanges {
    fn from(diff: SecretFieldDiff) -> Self {
        Self {
            password: diff.password,
            totp: diff.totp,
            card_number: diff.card_number,
            card_security_code: diff.card_security_code,
            identity_ssn: diff.identity_ssn,
            identity_passport: diff.identity_passport,
            identity_license: diff.identity_license,
            custom_fields: diff.custom_fields,
            ssh_key: diff.ssh_key,
            passkeys: diff.passkeys,
        }
    }
}

/// Non-secret detail for one conflicting head revision.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictVersionDetail {
    pub(crate) revision: String,
    pub(crate) deleted: bool,
    pub(crate) device: String,
    pub(crate) this_device: bool,
    pub(crate) saved_at: Option<u64>,
    pub(crate) kind: &'static str,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) url: String,
    pub(crate) extra_urls: Vec<String>,
    pub(crate) tags: Vec<String>,
    pub(crate) notes: String,
    pub(crate) favorite: bool,
    pub(crate) card_meta: Option<ConflictCardMeta>,
    pub(crate) identity_meta: Option<ConflictIdentityMeta>,
    pub(crate) custom_field_names: Vec<String>,
    pub(crate) passkey_count: usize,
    pub(crate) has_ssh_key: bool,
    pub(crate) attachments: Vec<AttachmentRef>,
    /// Legacy human field names in which this version differs from the others.
    pub(crate) differs: Vec<&'static str>,
}

/// Side-by-side non-secret metadata diff + constant-time boolean secret diff flags.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictDiffSummary {
    pub(crate) item_id: String,
    pub(crate) versions: Vec<ConflictVersionDetail>,
    pub(crate) changed_metadata_fields: Vec<&'static str>,
    pub(crate) secret_changes: ConflictSecretChanges,
}

fn kind_name(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::SecureNote => "secure_note",
        ItemKind::Card => "card",
        ItemKind::Identity => "identity",
    }
}

fn card_meta_of(item: &Item) -> Option<ConflictCardMeta> {
    if item.kind != ItemKind::Card {
        return None;
    }
    let get = |key: &str| item.custom_fields.get(key).cloned().unwrap_or_default();
    let number_ending = item
        .custom_fields
        .get(card::NUMBER)
        .and_then(|number| card::ending(number));
    let brand = item
        .custom_fields
        .get(card::BRAND)
        .cloned()
        .or_else(|| {
            item.custom_fields
                .get(card::NUMBER)
                .and_then(|number| card::brand_of(number))
                .map(str::to_owned)
        })
        .unwrap_or_default();
    Some(ConflictCardMeta {
        cardholder: get(card::CARDHOLDER),
        expiry_month: get(card::EXPIRY_MONTH),
        expiry_year: get(card::EXPIRY_YEAR),
        brand,
        number_ending,
    })
}

fn identity_meta_of(item: &Item) -> Option<ConflictIdentityMeta> {
    if item.kind != ItemKind::Identity {
        return None;
    }
    let get = |key: &str| item.custom_fields.get(key).cloned().unwrap_or_default();
    Some(ConflictIdentityMeta {
        first_name: get(identity::FIRST_NAME),
        last_name: get(identity::LAST_NAME),
        company: get(identity::COMPANY),
        email: get(identity::EMAIL),
        phone: get(identity::PHONE),
        city: get(identity::CITY),
        country: get(identity::COUNTRY),
    })
}

fn extra_custom_field_names(item: &Item) -> Vec<String> {
    item.custom_fields
        .keys()
        .filter(|key| match item.kind {
            ItemKind::Card => !card::CARD_FIELDS.contains(&key.as_str()),
            ItemKind::Identity => !identity::IDENTITY_FIELDS.contains(&key.as_str()),
            ItemKind::Login | ItemKind::SecureNote => true,
        })
        .cloned()
        .collect()
}

/// Computes a non-secret field-level diff summary across all heads of a conflicting item.
pub(crate) fn build_conflict_diff(
    item_id: String,
    versions: Vec<ItemVersion>,
    this_device: Option<[u8; 16]>,
) -> ConflictDiffSummary {
    let live_items: Vec<&Item> = versions.iter().filter_map(|v| v.item.as_ref()).collect();

    // Compute constant-time secret field diff booleans across every pair of live versions.
    let mut secret_diff = SecretFieldDiff::default();
    for (idx, left) in live_items.iter().enumerate() {
        for right in live_items.iter().skip(idx + 1) {
            secret_diff.merge(left.secret_field_diffs(right));
        }
    }

    let differs_for = |item: &Item| {
        let mut names = Vec::new();
        for other in &live_items {
            for name in item.changed_from(other) {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        names
    };

    let details: Vec<ConflictVersionDetail> = versions
        .iter()
        .map(|version| {
            let item = version.item.as_ref();
            ConflictVersionDetail {
                revision: version.revision.clone(),
                deleted: item.is_none(),
                device: history::short_device(&version.author_device_id),
                this_device: Some(version.author_device_id) == this_device,
                saved_at: version.saved_at,
                kind: item.map(|i| kind_name(i.kind)).unwrap_or("login"),
                title: item.map(|i| i.title.clone()).unwrap_or_default(),
                username: item.map(|i| i.username.clone()).unwrap_or_default(),
                url: item.map(|i| i.url.clone()).unwrap_or_default(),
                extra_urls: item.map(|i| i.extra_urls.clone()).unwrap_or_default(),
                tags: item.map(|i| i.tags.clone()).unwrap_or_default(),
                notes: item.map(|i| i.notes.clone()).unwrap_or_default(),
                favorite: item.is_some_and(|i| i.favorite),
                card_meta: item.and_then(card_meta_of),
                identity_meta: item.and_then(identity_meta_of),
                custom_field_names: item.map(extra_custom_field_names).unwrap_or_default(),
                passkey_count: item.map_or(0, |i| i.passkeys.len()),
                has_ssh_key: item.is_some_and(|i| i.ssh_key.is_some()),
                attachments: item
                    .map(|i| i.attachments.iter().map(|d| d.reference()).collect())
                    .unwrap_or_default(),
                differs: item.map(differs_for).unwrap_or_default(),
            }
        })
        .collect();

    let live_details: Vec<&ConflictVersionDetail> =
        details.iter().filter(|detail| !detail.deleted).collect();
    let mut changed_metadata_fields = Vec::new();
    if let Some(first) = live_details.first() {
        let rest = &live_details[1..];
        let checks: [(&'static str, bool); 11] = [
            ("title", rest.iter().any(|d| d.title != first.title)),
            ("type", rest.iter().any(|d| d.kind != first.kind)),
            (
                "username",
                rest.iter().any(|d| d.username != first.username),
            ),
            ("url", rest.iter().any(|d| d.url != first.url)),
            (
                "extraUrls",
                rest.iter().any(|d| d.extra_urls != first.extra_urls),
            ),
            ("tags", rest.iter().any(|d| d.tags != first.tags)),
            ("notes", rest.iter().any(|d| d.notes != first.notes)),
            (
                "favorite",
                rest.iter().any(|d| d.favorite != first.favorite),
            ),
            (
                "cardMeta",
                rest.iter().any(|d| d.card_meta != first.card_meta),
            ),
            (
                "identityMeta",
                rest.iter().any(|d| d.identity_meta != first.identity_meta),
            ),
            (
                "attachments",
                rest.iter().any(|d| d.attachments != first.attachments),
            ),
        ];
        for (name, changed) in checks {
            if changed {
                changed_metadata_fields.push(name);
            }
        }
    }

    ConflictDiffSummary {
        item_id,
        versions: details,
        changed_metadata_fields,
        secret_changes: secret_diff.into(),
    }
}

/// Returns a non-secret field-level conflict diff for `id`, computing secret
/// field changes strictly in Rust with constant-time comparisons.
#[tauri::command]
pub async fn conflict_diff(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<ConflictDiffSummary, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault
        .as_ref()
        .filter(|vault| vault.is_unlocked())
        .ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
    let versions = vault.versions(&id)?;
    Ok(build_conflict_diff(id, versions, vault.device_id()))
}
