// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use std::{collections::BTreeMap, fmt};

use serde::{
    de::{Error as _, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::Value;
use zeroize::Zeroize;

use crate::{
    attachment::{AttachmentDescriptor, AttachmentDiff, MAX_ATTACHMENTS_PER_ITEM},
    passkey::Passkey,
    ssh::SshKey,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    #[default]
    Login,
    SecureNote,
    Identity,
    Card,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub title: String,
    pub kind: ItemKind,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub totp_secret: Option<String>,
    pub custom_fields: BTreeMap<String, String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    /// A login's passkeys (see [`crate::passkey`]). Written only when there
    /// is one, so that an item without stays as earlier builds wrote it,
    /// and read as none when absent: the one field of an item that may be
    /// left out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<Passkey>,
    /// Encrypted file attachment descriptors (see [`crate::attachment`]).
    /// Omitted when empty so items without attachments serialize identically
    /// to earlier frozen formats.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentDescriptor>,
    /// Optional SSH key pair for the native SSH Agent (see [`crate::ssh`],
    /// ADR-0006). Omitted when absent so items without SSH keys serialize
    /// identically to earlier builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key: Option<SshKey>,
    /// Additional website URLs/origins associated with a login (for example
    /// SSO, country portals, or alternate subdomains). Omitted when empty so
    /// items without extra URLs serialize identically to earlier frozen formats.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_urls: Vec<String>,
    /// The fields of a later build that this one does not know, as they
    /// were read, so that an edit here writes them back rather than drops
    /// them. Empty in an item this build made. None may have the name of a
    /// field above.
    #[serde(flatten, deserialize_with = "unknown_fields")]
    pub unknown_fields: BTreeMap<String, Value>,
}

/// This build's names for an item's fields, which an unknown field may not
/// take.
const KNOWN_FIELDS: [&str; 16] = [
    "id",
    "title",
    "kind",
    "username",
    "password",
    "url",
    "notes",
    "totp_secret",
    "custom_fields",
    "tags",
    "favorite",
    "passkeys",
    "attachments",
    "ssh_key",
    "extra_urls",
    SAVED_AT,
];

/// When a version was saved, which is written beside an item's fields in
/// its content (see the storage) but is not one of them: an item read
/// leaves it out, so that two items with the same fields are the same
/// item whenever each was saved.
pub(crate) const SAVED_AT: &str = "saved_at";

/// The fields an item's JSON has besides this build's, each once: a field
/// given twice is refused, as one of this build's is.
fn unknown_fields<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, Value>, D::Error> {
    deserializer.deserialize_map(Fields {
        skipped: Some(SAVED_AT),
    })
}

/// The fields a passkey's JSON has besides this build's, each once, as for
/// an item's.
pub(crate) fn other_fields<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, Value>, D::Error> {
    deserializer.deserialize_map(Fields { skipped: None })
}

/// Fields read once each, but for one that is not kept at all.
struct Fields {
    skipped: Option<&'static str>,
}

impl<'de> Visitor<'de> for Fields {
    type Value = BTreeMap<String, Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an item's fields")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = BTreeMap::new();
        while let Some(name) = map.next_key::<String>()? {
            if Some(name.as_str()) == self.skipped {
                map.next_value::<serde::de::IgnoredAny>()?;
                continue;
            }
            let value = map.next_value()?;
            if let Some(mut earlier) = fields.insert(name, value) {
                zeroize_value(&mut earlier);
                return Err(A::Error::custom("an item field is given twice"));
            }
        }
        Ok(fields)
    }
}

/// Wipes the text in a value, where whatever secret it holds would be.
pub(crate) fn zeroize_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(zeroize_value),
        Value::Object(fields) => {
            for (mut name, mut value) in std::mem::take(fields) {
                name.zeroize();
                zeroize_value(&mut value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Constant-time byte-slice equality (compares lengths and every byte without
/// early exit on content mismatch).
fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    ct_bytes_eq(a.as_bytes(), b.as_bytes())
}

fn ct_opt_str_eq(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => ct_str_eq(x, y),
        _ => false,
    }
}

fn ct_custom_fields_eq(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut all_equal = true;
    for ((ka, va), (kb, vb)) in a.iter().zip(b.iter()) {
        let same_key = ct_str_eq(ka, kb);
        let same_val = ct_str_eq(va, vb);
        all_equal &= same_key & same_val;
    }
    all_equal
}

fn ct_ssh_key_eq(a: Option<&SshKey>, b: Option<&SshKey>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            let mut same = x.algorithm == y.algorithm
                && x.created_at == y.created_at
                && x.unknown_fields == y.unknown_fields;
            same &= ct_str_eq(&x.private_key, &y.private_key);
            same &= ct_str_eq(&x.public_key_blob, &y.public_key_blob);
            same &= ct_str_eq(&x.fingerprint, &y.fingerprint);
            same &= ct_str_eq(&x.comment, &y.comment);
            same
        }
        _ => false,
    }
}

fn ct_passkeys_eq(a: &[Passkey], b: &[Passkey]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut all_equal = true;
    for (x, y) in a.iter().zip(b.iter()) {
        let same_meta = x.rp_id == y.rp_id
            && x.algorithm == y.algorithm
            && x.user_handle == y.user_handle
            && x.user_name == y.user_name
            && x.user_display_name == y.user_display_name
            && x.created_at == y.created_at
            && x.sign_count == y.sign_count
            && x.unknown_fields == y.unknown_fields;
        let same_cred = ct_str_eq(&x.credential_id, &y.credential_id);
        let same_key = ct_str_eq(&x.key, &y.key);
        all_equal &= same_meta & same_cred & same_key;
    }
    all_equal
}

/// Boolean-only comparison of sensitive fields between two versions of an item,
/// computed in constant time without ever exposing secret values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecretFieldDiff {
    pub password: bool,
    pub totp: bool,
    pub card_number: bool,
    pub card_security_code: bool,
    pub identity_ssn: bool,
    pub identity_passport: bool,
    pub identity_license: bool,
    pub custom_fields: bool,
    pub ssh_key: bool,
    pub passkeys: bool,
}

impl SecretFieldDiff {
    /// Merges another pair's differences into this summary via logical OR.
    pub fn merge(&mut self, other: Self) {
        self.password |= other.password;
        self.totp |= other.totp;
        self.card_number |= other.card_number;
        self.card_security_code |= other.card_security_code;
        self.identity_ssn |= other.identity_ssn;
        self.identity_passport |= other.identity_passport;
        self.identity_license |= other.identity_license;
        self.custom_fields |= other.custom_fields;
        self.ssh_key |= other.ssh_key;
        self.passkeys |= other.passkeys;
    }
}

impl Item {
    /// The fields this item has changed from `before`, by name: `title`,
    /// `type`, `username`, `password`, `website`, `one-time code`, `notes`,
    /// `other fields`, `tags`, `favorite`, `passkeys`, and `fields of a
    /// later version` for those this build does not know. Names only, never
    /// values.
    pub fn changed_from(&self, before: &Item) -> Vec<&'static str> {
        [
            (before.title != self.title, "title"),
            (before.kind != self.kind, "type"),
            (before.username != self.username, "username"),
            (!ct_str_eq(&before.password, &self.password), "password"),
            (
                before.url != self.url || before.extra_urls != self.extra_urls,
                "website",
            ),
            (
                !ct_opt_str_eq(before.totp_secret.as_deref(), self.totp_secret.as_deref()),
                "one-time code",
            ),
            (before.notes != self.notes, "notes"),
            (
                !ct_custom_fields_eq(&before.custom_fields, &self.custom_fields),
                "other fields",
            ),
            (before.tags != self.tags, "tags"),
            (before.favorite != self.favorite, "favorite"),
            (
                !ct_passkeys_eq(&before.passkeys, &self.passkeys),
                "passkeys",
            ),
            (before.attachments != self.attachments, "attachments"),
            (
                !ct_ssh_key_eq(before.ssh_key.as_ref(), self.ssh_key.as_ref()),
                "SSH key",
            ),
            (
                before.unknown_fields != self.unknown_fields,
                "fields of a later version",
            ),
        ]
        .into_iter()
        .filter_map(|(changed, name)| changed.then_some(name))
        .collect()
    }

    /// Computes boolean-only differences for sensitive fields using constant-time
    /// comparison so UI layers can report what changed without receiving any secret.
    pub fn secret_field_diffs(&self, other: &Item) -> SecretFieldDiff {
        fn field<'a>(item: &'a Item, key: &str) -> Option<&'a str> {
            item.custom_fields.get(key).map(String::as_str)
        }
        let is_structured_secret_or_meta = |kind: ItemKind, key: &str| match kind {
            ItemKind::Card => crate::card::CARD_FIELDS.contains(&key),
            ItemKind::Identity => crate::identity::IDENTITY_FIELDS.contains(&key),
            ItemKind::Login | ItemKind::SecureNote => false,
        };
        let extra_custom_a: BTreeMap<String, String> = self
            .custom_fields
            .iter()
            .filter(|(k, _)| !is_structured_secret_or_meta(self.kind, k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let extra_custom_b: BTreeMap<String, String> = other
            .custom_fields
            .iter()
            .filter(|(k, _)| !is_structured_secret_or_meta(other.kind, k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let diff = SecretFieldDiff {
            password: !ct_str_eq(&self.password, &other.password),
            totp: !ct_opt_str_eq(self.totp_secret.as_deref(), other.totp_secret.as_deref()),
            card_number: !ct_opt_str_eq(
                field(self, crate::card::NUMBER),
                field(other, crate::card::NUMBER),
            ),
            card_security_code: !ct_opt_str_eq(
                field(self, crate::card::SECURITY_CODE),
                field(other, crate::card::SECURITY_CODE),
            ),
            identity_ssn: !ct_opt_str_eq(
                field(self, crate::identity::SSN),
                field(other, crate::identity::SSN),
            ),
            identity_passport: !ct_opt_str_eq(
                field(self, crate::identity::PASSPORT_NUMBER),
                field(other, crate::identity::PASSPORT_NUMBER),
            ),
            identity_license: !ct_opt_str_eq(
                field(self, crate::identity::LICENSE_NUMBER),
                field(other, crate::identity::LICENSE_NUMBER),
            ),
            custom_fields: !ct_custom_fields_eq(&extra_custom_a, &extra_custom_b),
            ssh_key: !ct_ssh_key_eq(self.ssh_key.as_ref(), other.ssh_key.as_ref()),
            passkeys: !ct_passkeys_eq(&self.passkeys, &other.passkeys),
        };
        // Zeroize temporary copies of extra custom fields before returning.
        for (mut k, mut v) in extra_custom_a {
            k.zeroize();
            v.zeroize();
        }
        for (mut k, mut v) in extra_custom_b {
            k.zeroize();
            v.zeroize();
        }
        diff
    }

    /// Added and removed attachment references relative to `before` (names and
    /// sizes only, never keys or file contents).
    pub fn attachment_diff_from(&self, before: &Item) -> AttachmentDiff {
        crate::attachment::diff_attachments(&before.attachments, &self.attachments)
    }
}

impl Drop for Item {
    fn drop(&mut self) {
        self.id.zeroize();
        self.title.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.url.zeroize();
        for extra in &mut self.extra_urls {
            extra.zeroize();
        }
        self.extra_urls.clear();
        self.notes.zeroize();
        self.totp_secret.zeroize();
        for (mut name, mut value) in std::mem::take(&mut self.custom_fields) {
            name.zeroize();
            value.zeroize();
        }
        for tag in &mut self.tags {
            tag.zeroize();
        }
        self.tags.clear();
        self.passkeys.clear();
        self.attachments.clear();
        self.ssh_key = None;
        for (mut name, mut value) in std::mem::take(&mut self.unknown_fields) {
            name.zeroize();
            zeroize_value(&mut value);
        }
    }
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("favorite", &self.favorite)
            .field("contents", &"[REDACTED]")
            .finish()
    }
}

impl Default for Item {
    fn default() -> Self {
        Self {
            id: crate::crypto::new_uuid_v4(),
            title: String::new(),
            kind: ItemKind::Login,
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            totp_secret: None,
            custom_fields: BTreeMap::new(),
            tags: Vec::new(),
            favorite: false,
            passkeys: Vec::new(),
            attachments: Vec::new(),
            ssh_key: None,
            extra_urls: Vec::new(),
            unknown_fields: BTreeMap::new(),
        }
    }
}

impl Item {
    pub fn new(title: impl Into<String>) -> Self {
        let mut item = Self::default();
        item.title = title.into();
        item
    }

    /// Yields the primary URL (if non-empty) followed by all non-empty extra URLs.
    pub fn all_urls(&self) -> impl Iterator<Item = &str> {
        let primary = (!self.url.is_empty()).then_some(self.url.as_str());
        primary.into_iter().chain(
            self.extra_urls
                .iter()
                .map(String::as_str)
                .filter(|value| !value.is_empty()),
        )
    }

    /// Whether this item is a login whose primary or additional URLs match
    /// `origin` under strict exact HTTPS origin comparison (no wildcard or
    /// parent-domain matching).
    pub fn matches_origin(&self, origin: &crate::Origin) -> bool {
        self.kind == ItemKind::Login
            && self
                .all_urls()
                .any(|address| crate::Origin::of_url(address).as_ref() == Some(origin))
    }

    pub(crate) fn validate(&self) -> crate::Result<()> {
        if self.id.is_empty() {
            return Err(crate::Error::InvalidItem("id must not be empty".into()));
        }
        if self.id.len() > 128 {
            return Err(crate::Error::InvalidItem("id is too long".into()));
        }
        if self.title.trim().is_empty() {
            return Err(crate::Error::InvalidItem("title must not be empty".into()));
        }
        if self
            .totp_secret
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(crate::Error::InvalidItem(
                "TOTP secret must not be empty".into(),
            ));
        }
        if crate::shared::RESERVED_IDS.contains(&self.id.as_str()) {
            return Err(crate::Error::InvalidItem(
                "that ID is one the vault keeps notes of its own under".into(),
            ));
        }
        if self
            .unknown_fields
            .keys()
            .any(|name| KNOWN_FIELDS.contains(&name.as_str()))
        {
            return Err(crate::Error::InvalidItem(
                "an unknown field has the name of a known one".into(),
            ));
        }
        if self.attachments.len() > MAX_ATTACHMENTS_PER_ITEM {
            return Err(crate::Error::InvalidItem(format!(
                "an item may have at most {MAX_ATTACHMENTS_PER_ITEM} attachments"
            )));
        }
        if self.extra_urls.len() > MAX_EXTRA_URLS {
            return Err(crate::Error::InvalidItem(format!(
                "an item may have at most {MAX_EXTRA_URLS} additional URLs"
            )));
        }
        for extra in &self.extra_urls {
            if extra.trim().is_empty() {
                return Err(crate::Error::InvalidItem(
                    "additional URL must not be empty".into(),
                ));
            }
            if extra.chars().count() > MAX_EXTRA_URL_CHARS {
                return Err(crate::Error::InvalidItem(format!(
                    "additional URL must be at most {MAX_EXTRA_URL_CHARS} characters"
                )));
            }
            if extra.chars().any(char::is_control) {
                return Err(crate::Error::InvalidItem(
                    "additional URL must not contain control characters".into(),
                ));
            }
        }
        if let Some(ref ssh_key) = self.ssh_key {
            ssh_key.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionInfo {
    pub item_id: String,
    pub revision: String,
    /// Sorted revision IDs this revision supersedes; more than one for a
    /// conflict resolution.
    pub parents: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    pub item: Item,
    pub revision: String,
    /// The item has concurrent heads. `item` and `revision` are then one
    /// deterministic live head, and changes must go through `Vault::resolve`.
    pub conflict: bool,
}

impl fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultItem")
            .field("item", &self.item)
            .field("revision", &self.revision)
            .field("conflict", &self.conflict)
            .finish()
    }
}

/// Result of storing a received revision for later processing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageOutcome {
    /// Stored durably; it will be verified when processed.
    Staged,
    /// Already stored, staged, or quarantined.
    Duplicate,
}

/// Result of processing staged revisions after unlock.
#[derive(Debug, Default)]
pub struct IngressReport {
    pub applied: usize,
    pub quarantined: usize,
    /// Failed verification and were discarded.
    pub rejected: usize,
    /// Still waiting for a parent.
    pub pending: usize,
    /// Why the first rejected revision failed.
    pub first_rejection: Option<crate::Error>,
}

/// What a fork into a new trust domain carried over and what it left in the
/// source vault.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForkReport {
    /// Items carried over.
    pub items: usize,
    /// Items carried with more than one version, still to be resolved.
    pub conflicts: usize,
    /// Revisions held for the owner's review, not carried.
    pub held_left_behind: usize,
    /// Received revisions not yet verified, not carried.
    pub staged_left_behind: usize,
}

/// What a backup holds, as read back by the device that wrote it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupCheck {
    /// Items with any revision, deleted ones included.
    pub items: usize,
    /// Revisions of those items: every version, kept as history.
    pub revisions: usize,
    /// Revisions held for the owner's review.
    pub held: usize,
    /// Verified encrypted file attachment blobs included in the backup (0 for v4).
    pub attachments: usize,
}

/// Result of cryptographically verifying an existing `.osmbackup` file (v4 or
/// v5) without mutating any vault state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupVerification {
    pub check: BackupCheck,
    /// Backup format version (`4` for JSON, `5` for streaming binary with attachments).
    pub format_version: u32,
    /// 32-byte vault identifier authenticated by the backup header.
    pub vault_id: [u8; 32],
}

/// A revision held because its author is not an authorized device. It was
/// encrypted with the vault key but is not part of the item's history until
/// the owner accepts it.
#[derive(Clone, PartialEq, Eq)]
pub struct QuarantinedRevision {
    pub revision: String,
    pub item_id: String,
    pub author_device_id: [u8; 16],
    /// The author is a device this vault knows, in practice one that was
    /// removed, and the revision verifies under its key. Accepting or
    /// rejecting it then settles it on every device; otherwise accepting
    /// re-authors the content and rejecting only drops it here.
    pub known_author: bool,
    /// Parents named by the author.
    pub parents: Vec<String>,
    /// `None` when the held revision deletes the item.
    pub item: Option<Item>,
}

impl fmt::Debug for QuarantinedRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuarantinedRevision")
            .field("revision", &self.revision)
            .field("item_id", &self.item_id)
            .field("author_device_id", &self.author_device_id)
            .field("known_author", &self.known_author)
            .field("parents", &self.parents)
            .field("deleted", &self.item.is_none())
            .finish()
    }
}

/// One current head of an item, for reviewing a conflict.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemVersion {
    pub revision: String,
    pub author_device_id: [u8; 16],
    /// `None` when this head deletes the item.
    pub item: Option<Item>,
    /// When this version was saved, in Unix seconds by the author device's clock
    /// (`None` if not recorded by an older build).
    pub saved_at: Option<u64>,
}

impl fmt::Debug for ItemVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemVersion")
            .field("revision", &self.revision)
            .field("author_device_id", &self.author_device_id)
            .field("deleted", &self.item.is_none())
            .field("saved_at", &self.saved_at)
            .finish()
    }
}

/// One stored version of an item, for its history.
#[derive(Clone, PartialEq, Eq)]
pub struct HistoryVersion {
    pub revision: String,
    /// The versions it followed: none for the first, one for an edit,
    /// several where it settled a conflict.
    pub parents: Vec<String>,
    pub author_device_id: [u8; 16],
    /// `None` when this version deletes the item.
    pub item: Option<Item>,
    /// It is one of the item's current versions.
    pub current: bool,
    /// What it changed from the version it followed, by field (see
    /// [`Item::changed_from`]); nothing for the first version or a
    /// deletion.
    pub changed: Vec<&'static str>,
    /// When it was saved, in seconds since 1970, by the clock of the device
    /// that saved it, which nothing checks: for showing only. `None` for a
    /// version saved by a build that wrote no time, and for one whose time
    /// is that of a version it followed, which a build that keeps fields it
    /// does not know carried over.
    pub saved_at: Option<u64>,
}

impl fmt::Debug for HistoryVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryVersion")
            .field("revision", &self.revision)
            .field("parents", &self.parents)
            .field("author_device_id", &self.author_device_id)
            .field("deleted", &self.item.is_none())
            .field("current", &self.current)
            .field("changed", &self.changed)
            .field("saved_at", &self.saved_at)
            .finish()
    }
}

/// An item that every one of its current versions deletes.
#[derive(Clone, PartialEq, Eq)]
pub struct DeletedItem {
    pub item_id: String,
    /// The version the deletion followed, which a restore brings back.
    pub last: ItemVersion,
    /// The deletions that are its current versions, which a restore names.
    pub heads: Vec<String>,
    /// Who deleted it: the author of its newest deletion.
    pub deleted_by: [u8; 16],
    /// When, by that device's clock, in seconds since 1970, if its
    /// deletion says (see [`HistoryVersion::saved_at`]).
    pub deleted_at: Option<u64>,
}

impl fmt::Debug for DeletedItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeletedItem")
            .field("item_id", &self.item_id)
            .field("last", &self.last)
            .field("heads", &self.heads)
            .field("deleted_by", &self.deleted_by)
            .field("deleted_at", &self.deleted_at)
            .finish()
    }
}

/// Maximum number of tags normalized onto an item via desktop/mobile editors.
pub const MAX_TAGS: usize = 32;
/// Maximum character length of one tag normalized via desktop/mobile editors.
pub const MAX_TAG_CHARS: usize = 64;

/// Trims whitespace, drops blank tags, deduplicates case-insensitively while
/// preserving first casing and order, and caps count/length to [`MAX_TAGS`] /
/// [`MAX_TAG_CHARS`].
pub fn normalize_tags(tags: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for raw in tags {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let clipped: String = trimmed.chars().take(MAX_TAG_CHARS).collect();
        if seen.insert(clipped.to_lowercase()) {
            out.push(clipped);
            if out.len() >= MAX_TAGS {
                break;
            }
        }
    }
    out
}

/// Maximum number of additional URLs stored on a login item.
pub const MAX_EXTRA_URLS: usize = 20;
/// Maximum character length of one additional URL.
pub const MAX_EXTRA_URL_CHARS: usize = 2_048;

/// Trims whitespace, drops blank or control-character or overlong entries
/// (never truncating a URL, which could alter its origin), removes duplicates
/// of `primary_url` or earlier entries while preserving order, and caps the
/// result at [`MAX_EXTRA_URLS`].
pub fn normalize_extra_urls(
    primary_url: &str,
    extra_urls: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let primary = primary_url.trim();
    let mut seen = std::collections::HashSet::new();
    if !primary.is_empty() {
        seen.insert(primary.to_owned());
    }
    let mut out = Vec::new();
    for mut raw in extra_urls {
        let trimmed = raw.trim();
        let valid = !trimmed.is_empty()
            && trimmed.chars().count() <= MAX_EXTRA_URL_CHARS
            && !trimmed.chars().any(char::is_control);
        if valid && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
            if out.len() >= MAX_EXTRA_URLS {
                raw.zeroize();
                break;
            }
        }
        raw.zeroize();
    }
    out
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub kind: ItemKind,
    pub username: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_urls: Vec<String>,
    pub favorite: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    pub revision: String,
    pub conflict: bool,
    /// For a card, the last four digits of its number, which may be shown
    /// (see [`crate::card::ending`]).
    pub card_ending: Option<String>,
    /// For a card, its brand as stored, or else as its number names it.
    pub brand: Option<String>,
    /// How many passkeys it holds.
    pub passkeys: usize,
    /// How many encrypted file attachments it holds.
    #[serde(default)]
    pub attachments: usize,
    /// Whether this item holds an SSH key for the native SSH Agent.
    #[serde(default)]
    pub has_ssh_key: bool,
    /// Whether this item has a configured TOTP (one-time code) secret.
    pub has_totp: bool,
}

impl fmt::Debug for ItemSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemSummary")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("favorite", &self.favorite)
            .field("contents", &"[REDACTED]")
            .field("revision", &self.revision)
            .field("conflict", &self.conflict)
            .finish()
    }
}

impl ItemSummary {
    /// Yields the primary URL (if non-empty) followed by all non-empty extra URLs.
    pub fn all_urls(&self) -> impl Iterator<Item = &str> {
        let primary = (!self.url.is_empty()).then_some(self.url.as_str());
        primary.into_iter().chain(
            self.extra_urls
                .iter()
                .map(String::as_str)
                .filter(|value| !value.is_empty()),
        )
    }

    /// Whether this item summary represents a login whose primary or extra URLs
    /// match `origin` under strict exact HTTPS origin comparison.
    pub fn matches_origin(&self, origin: &crate::Origin) -> bool {
        self.kind == ItemKind::Login
            && self
                .all_urls()
                .any(|address| crate::Origin::of_url(address).as_ref() == Some(origin))
    }
}

impl From<VaultItem> for ItemSummary {
    fn from(value: VaultItem) -> Self {
        let VaultItem {
            item,
            revision,
            conflict,
        } = value;
        let card = |name| {
            (item.kind == ItemKind::Card)
                .then(|| item.custom_fields.get(name))
                .flatten()
        };
        let number = card(crate::card::NUMBER);
        Self {
            id: item.id.clone(),
            title: item.title.clone(),
            kind: item.kind,
            username: item.username.clone(),
            url: item.url.clone(),
            extra_urls: item.extra_urls.clone(),
            favorite: item.favorite,
            tags: item.tags.clone(),
            revision,
            conflict,
            card_ending: number.and_then(|number| crate::card::ending(number)),
            brand: card(crate::card::BRAND)
                .filter(|brand| !brand.trim().is_empty())
                .cloned()
                .or_else(|| {
                    number
                        .and_then(|number| crate::card::brand_of(number))
                        .map(str::to_owned)
                }),
            passkeys: item.passkeys.len(),
            attachments: item.attachments.len(),
            has_ssh_key: item.ssh_key.is_some(),
            has_totp: item
                .totp_secret
                .as_deref()
                .is_some_and(|secret| !secret.trim().is_empty()),
        }
    }
}

/// What filling a login into a page releases, and nothing else of the item.
#[derive(Clone, PartialEq, Eq)]
pub struct FillCredentials {
    pub username: String,
    pub password: String,
}

impl Drop for FillCredentials {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

impl fmt::Debug for FillCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FillCredentials([REDACTED])")
    }
}

/// One unlock of a vault, from the moment it is unlocked until it locks.
/// Unlocking again starts another, so a decision the owner made during one
/// unlock can be told apart from the next. It names the unlock and is not a
/// secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnlockSession([u8; 16]);

impl UnlockSession {
    pub(crate) fn new(id: [u8; 16]) -> Self {
        Self(id)
    }
}

impl fmt::Display for UnlockSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for UnlockSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnlockSession({self})")
    }
}

impl std::str::FromStr for UnlockSession {
    type Err = crate::Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || crate::Error::InvalidItem("invalid unlock session".into());
        let mut id = [0_u8; 16];
        if text.len() != 2 * id.len() || !text.is_ascii() {
            return Err(invalid());
        }
        for (byte, pair) in id.iter_mut().zip(text.as_bytes().chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| invalid())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
        }
        Ok(Self(id))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    BitwardenJson,
    FidoCxfJson,
    ProtonPassJson,
    ProtonPassCsv,
    ChromeCsv,
    FirefoxCsv,
    KeePassXcCsv,
    OnePasswordCsv,
    ApplePasswordsCsv,
    LastPassCsv,
    OnePassword1Pux,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportWarning {
    pub row: usize,
    pub message: String,
}

/// Decrypted attachment bytes staged in memory for a confirmed import
/// (for example from a KeePass `.kdbx` database); zeroized on drop and never
/// written to disk until the owner confirms the import.
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub(crate) struct StagedImportAttachment {
    pub(crate) item_index: usize,
    pub(crate) filename: String,
    pub(crate) data: zeroize::Zeroizing<Vec<u8>>,
}

pub struct ImportPreview {
    pub(crate) items: Vec<Item>,
    pub(crate) warnings: Vec<ImportWarning>,
    pub(crate) confirmation_id: [u8; 16],
    pub(crate) attachments: Vec<StagedImportAttachment>,
}

impl ImportPreview {
    pub fn items(&self) -> &[Item] {
        &self.items
    }
    pub fn warnings(&self) -> &[ImportWarning] {
        &self.warnings
    }
    pub fn valid_count(&self) -> usize {
        self.items.len()
    }
    pub fn attachment_count(&self) -> usize {
        self.attachments.len()
    }
}

impl fmt::Debug for ImportPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportPreview")
            .field("valid_count", &self.items.len())
            .field("attachment_count", &self.attachments.len())
            .field("warnings", &self.warnings)
            .finish_non_exhaustive()
    }
}

/// What [`crate::generate_password`] makes: `length` characters, at least
/// one of each kind chosen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordPolicy {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Leaves out characters easily taken for one another
    /// ([`crate::PASSWORD_LOOK_ALIKES`]): from letters, and from digits only
    /// when letters are chosen too, so that digits alone are all ten.
    pub avoid_look_alike: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_look_alike: true,
        }
    }
}

/// Policy for generating a random multi-word passphrase from the built-in
/// 1,024-word English list (10 bits of entropy per word).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphrasePolicy {
    /// Number of words to join (allowed range: 3..=12; default 5).
    pub words: usize,
    /// Separator placed between words: `-`, `.`, `_`, ` `, or empty.
    pub separator: String,
    /// Capitalize the first letter of each word.
    pub capitalize: bool,
    /// Append a random digit (0–9) to one randomly chosen word.
    pub include_number: bool,
}

impl Default for PassphrasePolicy {
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".into(),
            capitalize: false,
            include_number: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_tags_trims_deduplicates_and_bounds() {
        let cleaned = normalize_tags(vec![
            "  Work ".into(),
            "".into(),
            "   ".into(),
            "finance".into(),
            "work".into(),
            "FINANCE".into(),
            "Ops".into(),
        ]);
        assert_eq!(cleaned, vec!["Work", "finance", "Ops"]);

        let long_tag = "a".repeat(MAX_TAG_CHARS + 10);
        let bounded = normalize_tags(vec![long_tag]);
        assert_eq!(bounded[0].chars().count(), MAX_TAG_CHARS);

        let many: Vec<String> = (0..(MAX_TAGS + 5)).map(|i| format!("tag-{i}")).collect();
        assert_eq!(normalize_tags(many).len(), MAX_TAGS);
    }
}
