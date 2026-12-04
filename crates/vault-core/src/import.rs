use std::collections::{BTreeMap, HashMap};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    card, crypto::random_array, passkey, Error, ImportFormat, ImportPreview, ImportWarning, Item,
    ItemKind, Passkey, Result,
};

const MAX_IMPORT_BYTES: usize = 128 * 1024 * 1024;
/// More entries than any export of a person's logins has; a file with more
/// is some other file.
const MAX_IMPORT_ITEMS: usize = 100_000;

pub fn preview_import(format: ImportFormat, bytes: &[u8]) -> Result<ImportPreview> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(Error::InvalidImport("input is too large".into()));
    }
    let (items, warnings) = match format {
        ImportFormat::BitwardenJson => parse_bitwarden(bytes)?,
        ImportFormat::FidoCxfJson => parse_fido_cxf(bytes)?,
        ImportFormat::ChromeCsv => parse_csv(bytes, CsvFlavor::Chrome)?,
        ImportFormat::FirefoxCsv => parse_csv(bytes, CsvFlavor::Firefox)?,
        ImportFormat::KeePassXcCsv => parse_csv(bytes, CsvFlavor::KeePassXc)?,
        ImportFormat::OnePasswordCsv => parse_csv(bytes, CsvFlavor::OnePassword)?,
    };
    if items.is_empty() {
        return Err(Error::InvalidImport("no valid entries found".into()));
    }
    if items.len() > MAX_IMPORT_ITEMS {
        return Err(too_many());
    }
    Ok(ImportPreview {
        items,
        warnings,
        confirmation_id: random_array(),
    })
}

struct BitwardenExport {
    items: Vec<BitwardenItem>,
}

struct BoundedItemsSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedItemsSeed<'_> {
    type Value = Vec<BitwardenItem>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ItemsVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ItemsVisitor<'_> {
            type Value = Vec<BitwardenItem>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of Bitwarden items")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_IMPORT_ITEMS));
                while let Some(item) = seq.next_element::<BitwardenItem>()? {
                    if items.len() >= MAX_IMPORT_ITEMS {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many items"));
                    }
                    items.push(item);
                }
                Ok(items)
            }
        }

        deserializer.deserialize_seq(ItemsVisitor {
            too_many: self.too_many,
        })
    }
}

struct BoundedExportSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedExportSeed<'_> {
    type Value = BitwardenExport;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ExportVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ExportVisitor<'_> {
            type Value = BitwardenExport;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Bitwarden JSON export object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items: Option<Vec<BitwardenItem>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "items" {
                        if items.is_some() {
                            return Err(serde::de::Error::duplicate_field("items"));
                        }
                        items = Some(map.next_value_seed(BoundedItemsSeed {
                            too_many: self.too_many,
                        })?);
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(BitwardenExport {
                    items: items.unwrap_or_default(),
                })
            }
        }

        deserializer.deserialize_map(ExportVisitor {
            too_many: self.too_many,
        })
    }
}

#[derive(Deserialize)]
struct BitwardenItem {
    #[serde(rename = "type")]
    item_type: u8,
    #[serde(default)]
    name: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    favorite: bool,
    login: Option<BitwardenLogin>,
    #[serde(default)]
    fields: Vec<BitwardenField>,
    card: Option<BTreeMap<String, Value>>,
    identity: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
struct BitwardenLogin {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BitwardenUri>,
    #[serde(default, rename = "fido2Credentials")]
    passkeys: Option<Vec<BitwardenPasskey>>,
}

/// A passkey as Bitwarden exports one: every value text.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenPasskey {
    /// A GUID, for its 16 bytes, or `b64.` and the bytes in base64url.
    credential_id: Option<String>,
    key_type: Option<String>,
    key_algorithm: Option<String>,
    key_curve: Option<String>,
    /// PKCS #8, in base64url.
    key_value: Option<String>,
    rp_id: Option<String>,
    user_handle: Option<String>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    counter: Option<String>,
    creation_date: Option<String>,
}

impl BitwardenPasskey {
    /// The passkey, if it is one this app can use and keep.
    fn passkey(&self) -> Option<Passkey> {
        if self.key_type.as_deref().unwrap_or("public-key") != "public-key"
            || self.key_algorithm.as_deref() != Some("ECDSA")
            || self.key_curve.as_deref() != Some("P-256")
        {
            return None;
        }
        let id = self.credential_id.as_deref()?;
        let credential_id = match id.strip_prefix("b64.") {
            Some(encoded) => decoded(encoded)?,
            None => guid_bytes(id)?,
        };
        let key = Zeroizing::new(decoded(self.key_value.as_deref()?)?);
        passkey::imported(
            &credential_id,
            self.rp_id.as_deref()?,
            &decoded(self.user_handle.as_deref()?)?,
            self.user_name.as_deref().unwrap_or_default(),
            self.user_display_name.as_deref().unwrap_or_default(),
            &key,
            self.creation_date
                .as_deref()
                .and_then(seconds_of)
                .unwrap_or_default(),
            self.counter
                .as_deref()
                .and_then(|counter| counter.trim().parse().ok())
                .unwrap_or_default(),
        )
    }
}

impl Drop for BitwardenPasskey {
    fn drop(&mut self) {
        self.credential_id.zeroize();
        self.key_value.zeroize();
        self.rp_id.zeroize();
        self.user_handle.zeroize();
        self.user_name.zeroize();
        self.user_display_name.zeroize();
    }
}

/// Bytes in base64url, or in base64, padded or not.
fn decoded(text: &str) -> Option<Vec<u8>> {
    let text: Zeroizing<String> = Zeroizing::new(
        text.trim_end_matches('=')
            .chars()
            .map(|char| match char {
                '+' => '-',
                '/' => '_',
                other => other,
            })
            .collect(),
    );
    Base64UrlUnpadded::decode_vec(&text).ok()
}

/// The 16 bytes of a GUID, in the order it is written.
fn guid_bytes(guid: &str) -> Option<Vec<u8>> {
    let hyphens = [8, 13, 18, 23];
    if guid.len() != 36
        || !guid.char_indices().all(|(at, char)| {
            if hyphens.contains(&at) {
                char == '-'
            } else {
                char.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    let digits = guid.replace('-', "");
    (0..32)
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).ok())
        .collect()
}

/// Seconds since 1970 of a time as an export writes it,
/// `2024-01-31T10:05:33.123Z`; `None` for any other form.
fn seconds_of(time: &str) -> Option<u64> {
    let (date, clock) = time.strip_suffix('Z')?.split_once('T')?;
    let numbers = |text: &str, separator| {
        let parts = text
            .split(separator)
            .map(|part| {
                (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
                    .then(|| part.parse::<i64>().ok())
                    .flatten()
            })
            .collect::<Option<Vec<_>>>()?;
        <[i64; 3]>::try_from(parts).ok()
    };
    let [year, month, day] = numbers(date, '-')?;
    let [hour, minute, second] = numbers(clock.split('.').next()?, ':')?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Days since 1970 of a date in the Gregorian calendar.
    let year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = year.div_euclid(400);
    let of_era = year.checked_sub(era.checked_mul(400)?)?;
    let of_year = (153_i64.checked_mul((month + 9) % 12)? + 2) / 5 + day - 1;
    let days = era
        .checked_mul(146_097)?
        .checked_add(of_era.checked_mul(365)?)?
        .checked_add(of_era / 4)?
        .checked_sub(of_era / 100)?
        .checked_add(of_year)?
        .checked_sub(719_468)?;
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    u64::try_from(seconds).ok()
}

#[derive(Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: String,
}

#[derive(Deserialize)]
struct BitwardenField {
    name: Option<String>,
    value: Option<String>,
}

// What an export holds is wiped once it has been read: values moved into
// items leave empty strings behind, and anything skipped is not left in
// freed memory. The file's own bytes belong to the caller.
impl Drop for BitwardenItem {
    fn drop(&mut self) {
        self.name.zeroize();
        self.notes.zeroize();
        for values in [&mut self.card, &mut self.identity].into_iter().flatten() {
            values.values_mut().for_each(wipe);
        }
    }
}

impl Drop for BitwardenLogin {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.totp.zeroize();
        for uri in &mut self.uris {
            uri.uri.zeroize();
        }
    }
}

impl Drop for BitwardenField {
    fn drop(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
    }
}

/// Wipes the strings inside a JSON value.
fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe),
        Value::Object(fields) => fields.values_mut().for_each(wipe),
        _ => {}
    }
}

fn too_many() -> Error {
    Error::InvalidImport(format!("more than {MAX_IMPORT_ITEMS} entries"))
}

fn parse_bitwarden(bytes: &[u8]) -> Result<(Vec<Item>, Vec<ImportWarning>)> {
    // Where the file stops being a Bitwarden export, and nothing of what it
    // says there: the parser's own message quotes the value it met, which
    // can be a password.
    let mut too_many_flag = false;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let parsed = serde::de::DeserializeSeed::deserialize(
        BoundedExportSeed {
            too_many: &mut too_many_flag,
        },
        &mut deserializer,
    )
    .and_then(|value| {
        deserializer.end()?;
        Ok(value)
    });
    let mut export = match parsed {
        Ok(export) => export,
        Err(_) if too_many_flag => return Err(too_many()),
        Err(error) => {
            return Err(Error::InvalidImport(format!(
                "not a Bitwarden JSON export (line {}, column {})",
                error.line(),
                error.column()
            )));
        }
    };
    if export.items.len() > MAX_IMPORT_ITEMS {
        return Err(too_many());
    }
    let mut items = Vec::with_capacity(export.items.len());
    let mut warnings = Vec::new();
    for (index, mut source) in std::mem::take(&mut export.items).into_iter().enumerate() {
        let row = index + 1;
        let kind = match source.item_type {
            1 => ItemKind::Login,
            2 => ItemKind::SecureNote,
            3 => ItemKind::Card,
            4 => ItemKind::Identity,
            other => {
                warnings.push(ImportWarning {
                    row,
                    message: format!("unsupported Bitwarden item type {other}; skipped"),
                });
                continue;
            }
        };
        if source.name.trim().is_empty() {
            warnings.push(ImportWarning {
                row,
                message: "empty title; skipped".into(),
            });
            continue;
        }
        // Values are taken out, not copied, so that what is wiped when the
        // parsed export is dropped is what was not used.
        let mut custom_fields = BTreeMap::new();
        for field in &mut source.fields {
            if let (Some(name), Some(value)) = (field.name.take(), field.value.take()) {
                if !name.is_empty() {
                    custom_fields.insert(name, value);
                }
            }
        }
        flatten_values(&mut custom_fields, source.card.as_mut());
        flatten_values(&mut custom_fields, source.identity.as_mut());
        let (username, password, url, totp_secret) = source
            .login
            .as_mut()
            .map(|login| {
                (
                    std::mem::take(&mut login.username),
                    std::mem::take(&mut login.password),
                    login
                        .uris
                        .iter_mut()
                        .find(|uri| !uri.uri.is_empty())
                        .map(|uri| std::mem::take(&mut uri.uri))
                        .unwrap_or_default(),
                    login.totp.take().filter(|value| !value.trim().is_empty()),
                )
            })
            .unwrap_or_default();
        if !url.is_empty() && url::Url::parse(&url).is_err() {
            warnings.push(ImportWarning {
                row,
                message: "URL is not absolute; imported unchanged".into(),
            });
        }
        let mut passkeys = Vec::new();
        let mut left = 0;
        let exported = source
            .login
            .as_ref()
            .and_then(|login| login.passkeys.as_ref());
        for exported in exported.into_iter().flatten() {
            match exported.passkey() {
                Some(passkey)
                    if kind == ItemKind::Login
                        && passkeys.len() < passkey::MAX_PASSKEYS
                        && !passkeys.iter().any(|kept: &Passkey| {
                            kept.rp_id == passkey.rp_id
                                && kept.credential_id == passkey.credential_id
                        }) =>
                {
                    passkeys.push(passkey)
                }
                _ => left += 1,
            }
        }
        if left > 0 {
            warnings.push(ImportWarning {
                row,
                message: format!(
                    "{left} passkey{} not imported: this app takes P-256 keys for a site's domain, \
                     at most {} on a login",
                    if left == 1 { " was" } else { "s were" },
                    passkey::MAX_PASSKEYS
                ),
            });
        }
        items.push(Item {
            id: Uuid::new_v4().to_string(),
            title: std::mem::take(&mut source.name),
            kind,
            username,
            password,
            url,
            notes: std::mem::take(&mut source.notes),
            totp_secret,
            custom_fields,
            tags: Vec::new(),
            favorite: source.favorite,
            passkeys,
            unknown_fields: BTreeMap::new(),
        });
    }
    Ok((items, warnings))
}

/// A Bitwarden card or identity field's name as the owner reads it; one
/// this build does not know keeps the export's own.
fn readable(name: &str) -> String {
    match name {
        "cardholderName" => card::CARDHOLDER,
        "brand" => card::BRAND,
        "number" => card::NUMBER,
        "expMonth" => card::EXPIRY_MONTH,
        "expYear" => card::EXPIRY_YEAR,
        "code" => card::SECURITY_CODE,
        "title" => crate::identity::TITLE,
        "firstName" => crate::identity::FIRST_NAME,
        "middleName" => crate::identity::MIDDLE_NAME,
        "lastName" => crate::identity::LAST_NAME,
        "address1" => crate::identity::ADDRESS_1,
        "address2" => crate::identity::ADDRESS_2,
        "address3" => crate::identity::ADDRESS_3,
        "city" => crate::identity::CITY,
        "state" => crate::identity::STATE,
        "postalCode" => crate::identity::POSTAL_CODE,
        "country" => crate::identity::COUNTRY,
        "company" => crate::identity::COMPANY,
        "email" => crate::identity::EMAIL,
        "phone" => crate::identity::PHONE,
        "ssn" => crate::identity::SSN,
        "username" => "Username",
        "passportNumber" => crate::identity::PASSPORT_NUMBER,
        "licenseNumber" => crate::identity::LICENSE_NUMBER,
        other => other,
    }
    .to_owned()
}

fn flatten_values(
    target: &mut BTreeMap<String, String>,
    values: Option<&mut BTreeMap<String, Value>>,
) {
    for (name, value) in values.into_iter().flatten() {
        let string = match value {
            Value::String(value) => std::mem::take(value),
            Value::Number(value) => value.to_string(),
            Value::Bool(value) => value.to_string(),
            _ => continue,
        };
        match target.entry(readable(name)) {
            std::collections::btree_map::Entry::Vacant(slot) if !string.is_empty() => {
                slot.insert(string);
            }
            // Not used: a field of that name is there already.
            _ => {
                let mut string = string;
                string.zeroize();
            }
        }
    }
}

#[derive(Clone, Copy)]
enum CsvFlavor {
    Chrome,
    Firefox,
    KeePassXc,
    OnePassword,
}

fn parse_csv(bytes: &[u8], flavor: CsvFlavor) -> Result<(Vec<Item>, Vec<ImportWarning>)> {
    // Header names are normalized below; field values, especially passwords,
    // must retain leading/trailing whitespace exactly as exported.
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::None)
        .from_reader(bytes);
    let headers = reader.headers()?.clone();
    let indices: HashMap<String, usize> = headers
        .iter()
        .enumerate()
        .map(|(index, name)| (name.trim().to_ascii_lowercase(), index))
        .collect();
    let url_key = match flavor {
        CsvFlavor::OnePassword
            if !indices.contains_key("url") && indices.contains_key("website") =>
        {
            "website"
        }
        _ => "url",
    };
    require_header(&indices, url_key)?;
    require_header(&indices, "username")?;
    require_header(&indices, "password")?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for (offset, record) in reader.records().enumerate() {
        let row = offset + 2;
        let record = record?;
        if items.len() >= MAX_IMPORT_ITEMS {
            return Err(too_many());
        }
        let kind = match flavor {
            CsvFlavor::OnePassword => {
                let raw_type = field(&record, &indices, "type");
                let normalized = raw_type.trim();
                if normalized.is_empty() || normalized.eq_ignore_ascii_case("login") {
                    ItemKind::Login
                } else if normalized.eq_ignore_ascii_case("secure note") {
                    ItemKind::SecureNote
                } else {
                    warnings.push(ImportWarning {
                        row,
                        message: "unsupported 1Password entry type; skipped".into(),
                    });
                    continue;
                }
            }
            _ => ItemKind::Login,
        };
        let url = field(&record, &indices, url_key);
        let username = field(&record, &indices, "username");
        let password = field(&record, &indices, "password");
        let title_key = match flavor {
            CsvFlavor::KeePassXc | CsvFlavor::OnePassword => "title",
            CsvFlavor::Chrome | CsvFlavor::Firefox => "name",
        };
        let mut title = field(&record, &indices, title_key);
        // An item needs a title that is more than blanks.
        if title.trim().is_empty() {
            title = if !url.trim().is_empty() {
                url.clone()
            } else if !username.trim().is_empty() {
                username.clone()
            } else {
                format!("Imported login {row}")
            };
            warnings.push(ImportWarning {
                row,
                message: "missing title; generated one".into(),
            });
        }
        if !url.is_empty() && url::Url::parse(&url).is_err() {
            warnings.push(ImportWarning {
                row,
                message: "URL is not absolute; imported unchanged".into(),
            });
        }
        let notes = match flavor {
            CsvFlavor::Chrome => field(&record, &indices, "note"),
            CsvFlavor::Firefox => {
                let realm = field(&record, &indices, "httprealm");
                let origin = field(&record, &indices, "formactionorigin");
                [
                    (!realm.is_empty()).then(|| format!("HTTP realm: {realm}")),
                    (!origin.is_empty()).then(|| format!("Form action: {origin}")),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("\n")
            }
            CsvFlavor::KeePassXc | CsvFlavor::OnePassword => field(&record, &indices, "notes"),
        };
        let totp_secret = if kind == ItemKind::Login {
            let raw = match flavor {
                CsvFlavor::KeePassXc => field(&record, &indices, "totp"),
                CsvFlavor::OnePassword => {
                    let otpauth = field(&record, &indices, "otpauth");
                    if !otpauth.trim().is_empty() {
                        otpauth
                    } else {
                        field(&record, &indices, "one-time password")
                    }
                }
                CsvFlavor::Chrome | CsvFlavor::Firefox => String::new(),
            };
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        } else {
            None
        };
        let favorite = match flavor {
            CsvFlavor::OnePassword => {
                let raw = field(&record, &indices, "favorite");
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes"
                )
            }
            _ => false,
        };
        let mut tags = Vec::new();
        match flavor {
            CsvFlavor::KeePassXc => {
                let raw_group = field(&record, &indices, "group");
                let trimmed = raw_group.trim();
                let stripped = trimmed
                    .strip_prefix("Root/")
                    .or_else(|| trimmed.strip_prefix("root/"))
                    .unwrap_or(trimmed);
                if !stripped.is_empty() && !stripped.eq_ignore_ascii_case("root") {
                    tags.push(stripped.to_owned());
                }
            }
            CsvFlavor::OnePassword => {
                let raw_tags = field(&record, &indices, "tags");
                for part in raw_tags.split([';', ',']) {
                    let tag = part.trim();
                    if !tag.is_empty() && !tags.iter().any(|existing| existing == tag) {
                        tags.push(tag.to_owned());
                    }
                }
            }
            CsvFlavor::Chrome | CsvFlavor::Firefox => {}
        }
        items.push(Item {
            id: Uuid::new_v4().to_string(),
            title,
            kind,
            username: if kind == ItemKind::Login {
                username
            } else {
                String::new()
            },
            password: if kind == ItemKind::Login {
                password
            } else {
                String::new()
            },
            url: if kind == ItemKind::Login {
                url
            } else {
                String::new()
            },
            notes,
            totp_secret,
            custom_fields: BTreeMap::new(),
            tags,
            favorite,
            passkeys: Vec::new(),
            unknown_fields: BTreeMap::new(),
        });
    }
    Ok((items, warnings))
}

fn require_header(indices: &HashMap<String, usize>, name: &str) -> Result<()> {
    if indices.contains_key(name) {
        Ok(())
    } else {
        Err(Error::InvalidImport(format!(
            "missing required column {name}"
        )))
    }
}

fn field(record: &csv::StringRecord, indices: &HashMap<String, usize>, name: &str) -> String {
    indices
        .get(name)
        .and_then(|index| record.get(*index))
        .unwrap_or_default()
        .to_owned()
}

const MAX_CXF_ACCOUNTS: usize = 1024;
const MAX_CXF_COLLECTIONS: usize = 10_000;
const MAX_CXF_CREDENTIALS_PER_ITEM: usize = 256;

struct CxfExport {
    version_major: u32,
    accounts: Vec<CxfAccount>,
}

struct CxfAccount {
    collections: Vec<CxfCollection>,
    items: Vec<CxfItem>,
}

struct CxfCollection {
    title: String,
    item_ids: Vec<String>,
}

impl Drop for CxfCollection {
    fn drop(&mut self) {
        self.title.zeroize();
        for id in &mut self.item_ids {
            id.zeroize();
        }
    }
}

struct CxfItem {
    id: Option<String>,
    title: String,
    creation_at: Option<u64>,
    favorite: bool,
    tags: Vec<String>,
    scope_urls: Vec<String>,
    credentials: Vec<CxfCredential>,
}

impl Drop for CxfItem {
    fn drop(&mut self) {
        self.id.zeroize();
        self.title.zeroize();
        for tag in &mut self.tags {
            tag.zeroize();
        }
        for url in &mut self.scope_urls {
            url.zeroize();
        }
    }
}

#[derive(Default)]
struct CxfFieldValue {
    label: Option<String>,
    value: String,
}

impl Drop for CxfFieldValue {
    fn drop(&mut self) {
        self.label.zeroize();
        self.value.zeroize();
    }
}

impl<'de> Deserialize<'de> for CxfFieldValue {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct FieldVisitor;

        impl<'de> serde::de::Visitor<'de> for FieldVisitor {
            type Value = CxfFieldValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CXF EditableField object or scalar value")
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v.to_owned(),
                })
            }

            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v,
                })
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v.to_string(),
                })
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v.to_string(),
                })
            }

            fn visit_bool<E: serde::de::Error>(
                self,
                v: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v.to_string(),
                })
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue::default())
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut label: Option<String> = None;
                let mut value = String::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "label" => {
                            label = map.next_value::<Option<String>>()?;
                        }
                        "value" => {
                            let scalar = map.next_value::<Option<CxfScalar>>()?;
                            if let Some(mut scalar) = scalar {
                                value = std::mem::take(&mut scalar.0);
                            }
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(CxfFieldValue { label, value })
            }
        }

        deserializer.deserialize_any(FieldVisitor)
    }
}

struct CxfScalar(String);

impl Drop for CxfScalar {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<'de> Deserialize<'de> for CxfScalar {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct ScalarVisitor;

        impl<'de> serde::de::Visitor<'de> for ScalarVisitor {
            type Value = CxfScalar;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a scalar value")
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_owned()))
            }

            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_string()))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_string()))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_string()))
            }

            fn visit_bool<E: serde::de::Error>(
                self,
                v: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_string()))
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(String::new()))
            }
        }

        deserializer.deserialize_any(ScalarVisitor)
    }
}

struct CxfUint(Option<u64>);

impl<'de> Deserialize<'de> for CxfUint {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct UintVisitor;

        impl<'de> serde::de::Visitor<'de> for UintVisitor {
            type Value = CxfUint;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an unsigned integer or numeric string")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(CxfUint(Some(v)))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(CxfUint(u64::try_from(v).ok()))
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfUint(v.trim().parse::<u64>().ok()))
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(CxfUint(None))
            }
        }

        deserializer.deserialize_any(UintVisitor)
    }
}

struct CxfVersionMajor(u32);

impl<'de> Deserialize<'de> for CxfVersionMajor {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct VersionVisitor;

        impl<'de> serde::de::Visitor<'de> for VersionVisitor {
            type Value = CxfVersionMajor;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CXF version object or major version integer")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                u32::try_from(v)
                    .map(CxfVersionMajor)
                    .map_err(|_| E::custom("invalid CXF version"))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut major: Option<u32> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "major" {
                        major = Some(map.next_value::<u32>()?);
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                major
                    .map(CxfVersionMajor)
                    .ok_or_else(|| serde::de::Error::missing_field("major"))
            }
        }

        deserializer.deserialize_any(VersionVisitor)
    }
}

struct CxfLinkedItem(Option<String>);

impl<'de> Deserialize<'de> for CxfLinkedItem {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct LinkedVisitor;

        impl<'de> serde::de::Visitor<'de> for LinkedVisitor {
            type Value = CxfLinkedItem;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an item ID or linked item object")
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfLinkedItem((!v.is_empty()).then(|| v.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfLinkedItem((!v.is_empty()).then_some(v)))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut item: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "item" {
                        item = map.next_value::<Option<String>>()?;
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(CxfLinkedItem(item.filter(|id| !id.is_empty())))
            }
        }

        deserializer.deserialize_any(LinkedVisitor)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CxfCredential {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    username: Option<CxfFieldValue>,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    password: Option<CxfFieldValue>,
    #[serde(default)]
    urls: Vec<String>,
    // Passkey fields
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    rp_id: Option<String>,
    #[serde(default)]
    user_display_name: Option<String>,
    #[serde(default)]
    user_handle: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    creation_date: Option<String>,
    #[serde(default)]
    creation_at: Option<CxfUint>,
    #[serde(default)]
    counter: Option<CxfUint>,
    #[serde(default)]
    sign_count: Option<CxfUint>,
    // TOTP fields
    #[serde(default)]
    secret: Option<CxfFieldValue>,
    #[serde(default)]
    period: Option<CxfUint>,
    #[serde(default)]
    digits: Option<CxfUint>,
    #[serde(default)]
    algorithm: Option<String>,
    // Note fields
    #[serde(default)]
    content: Option<CxfFieldValue>,
    // Credit card & document fields
    #[serde(default)]
    number: Option<CxfFieldValue>,
    #[serde(default)]
    full_name: Option<CxfFieldValue>,
    #[serde(default)]
    card_type: Option<CxfFieldValue>,
    #[serde(default)]
    verification_number: Option<CxfFieldValue>,
    #[serde(default)]
    expiry_date: Option<CxfFieldValue>,
    #[serde(default)]
    valid_from: Option<CxfFieldValue>,
    #[serde(default)]
    pin: Option<CxfFieldValue>,
    #[serde(default)]
    document_number: Option<CxfFieldValue>,
    // Person name & address fields
    #[serde(default)]
    title: Option<CxfFieldValue>,
    #[serde(default)]
    given_name: Option<CxfFieldValue>,
    #[serde(default)]
    middle_name: Option<CxfFieldValue>,
    #[serde(default)]
    surname: Option<CxfFieldValue>,
    #[serde(default)]
    organization: Option<CxfFieldValue>,
    #[serde(default)]
    street_address: Option<CxfFieldValue>,
    #[serde(default)]
    dependent_locality: Option<CxfFieldValue>,
    #[serde(default)]
    city: Option<CxfFieldValue>,
    #[serde(default)]
    territory: Option<CxfFieldValue>,
    #[serde(default)]
    postal_code: Option<CxfFieldValue>,
    #[serde(default)]
    country: Option<CxfFieldValue>,
    #[serde(default)]
    tel: Option<CxfFieldValue>,
    #[serde(default)]
    email: Option<CxfFieldValue>,
    // Custom fields
    #[serde(default)]
    fields: Vec<CxfFieldValue>,
}

impl Drop for CxfCredential {
    fn drop(&mut self) {
        self.kind.zeroize();
        self.user_name.zeroize();
        for url in &mut self.urls {
            url.zeroize();
        }
        self.credential_id.zeroize();
        self.rp_id.zeroize();
        self.user_display_name.zeroize();
        self.user_handle.zeroize();
        self.key.zeroize();
        self.creation_date.zeroize();
        self.algorithm.zeroize();
    }
}

impl CxfCredential {
    fn passkey(&self, item_created_at: Option<u64>) -> Option<Passkey> {
        let credential_id = decoded(self.credential_id.as_deref()?)?;
        let rp_id = self.rp_id.as_deref()?;
        let user_handle = decoded(self.user_handle.as_deref()?)?;
        let key = Zeroizing::new(decoded(self.key.as_deref()?)?);
        let user_name = self
            .username
            .as_ref()
            .map(|field| field.value.as_str())
            .filter(|name| !name.is_empty())
            .or(self.user_name.as_deref())
            .unwrap_or_default();
        let created_at = self
            .creation_at
            .as_ref()
            .and_then(|v| v.0)
            .or_else(|| self.creation_date.as_deref().and_then(seconds_of))
            .or(item_created_at)
            .unwrap_or_default();
        let sign_count = self
            .sign_count
            .as_ref()
            .and_then(|v| v.0)
            .or_else(|| self.counter.as_ref().and_then(|v| v.0))
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or_default();
        passkey::imported(
            &credential_id,
            rp_id,
            &user_handle,
            user_name,
            self.user_display_name.as_deref().unwrap_or_default(),
            &key,
            created_at,
            sign_count,
        )
    }
}

struct BoundedCxfExportSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfExportSeed<'_> {
    type Value = CxfExport;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ExportVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ExportVisitor<'_> {
            type Value = CxfExport;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a FIDO CXF JSON export object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut version_major: Option<u32> = None;
                let mut accounts: Option<Vec<CxfAccount>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "version" => {
                            if version_major.is_some() {
                                return Err(serde::de::Error::duplicate_field("version"));
                            }
                            version_major = Some(map.next_value::<CxfVersionMajor>()?.0);
                        }
                        "accounts" => {
                            if accounts.is_some() {
                                return Err(serde::de::Error::duplicate_field("accounts"));
                            }
                            accounts = Some(map.next_value_seed(BoundedCxfAccountsSeed {
                                remaining_items: self.remaining_items,
                                too_many: self.too_many,
                            })?);
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                let version_major =
                    version_major.ok_or_else(|| serde::de::Error::missing_field("version"))?;
                let accounts =
                    accounts.ok_or_else(|| serde::de::Error::missing_field("accounts"))?;
                Ok(CxfExport {
                    version_major,
                    accounts,
                })
            }
        }

        deserializer.deserialize_map(ExportVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfAccountsSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfAccountsSeed<'_> {
    type Value = Vec<CxfAccount>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct AccountsVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for AccountsVisitor<'_> {
            type Value = Vec<CxfAccount>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of CXF accounts")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut accounts =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_CXF_ACCOUNTS));
                while let Some(account) = seq.next_element_seed(BoundedCxfAccountSeed {
                    remaining_items: self.remaining_items,
                    too_many: self.too_many,
                })? {
                    if accounts.len() >= MAX_CXF_ACCOUNTS {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many accounts"));
                    }
                    accounts.push(account);
                }
                Ok(accounts)
            }
        }

        deserializer.deserialize_seq(AccountsVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfAccountSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfAccountSeed<'_> {
    type Value = CxfAccount;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct AccountVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for AccountVisitor<'_> {
            type Value = CxfAccount;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CXF account object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut collections = Vec::new();
                let mut items = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "collections" => {
                            collections = map.next_value_seed(BoundedCxfCollectionsSeed {
                                too_many: self.too_many,
                            })?;
                        }
                        "items" => {
                            items = map.next_value_seed(BoundedCxfItemsSeed {
                                remaining_items: self.remaining_items,
                                too_many: self.too_many,
                            })?;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(CxfAccount { collections, items })
            }
        }

        deserializer.deserialize_map(AccountVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfCollectionsSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfCollectionsSeed<'_> {
    type Value = Vec<CxfCollection>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct CollectionsVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for CollectionsVisitor<'_> {
            type Value = Vec<CxfCollection>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of CXF collections")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct RawCollection {
                    #[serde(default)]
                    title: String,
                    #[serde(default, alias = "itemIds")]
                    items: Vec<CxfLinkedItem>,
                }

                let mut collections =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_CXF_COLLECTIONS));
                while let Some(raw) = seq.next_element::<RawCollection>()? {
                    if collections.len() >= MAX_CXF_COLLECTIONS {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many collections"));
                    }
                    collections.push(CxfCollection {
                        title: raw.title,
                        item_ids: raw.items.into_iter().filter_map(|link| link.0).collect(),
                    });
                }
                Ok(collections)
            }
        }

        deserializer.deserialize_seq(CollectionsVisitor {
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfItemsSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfItemsSeed<'_> {
    type Value = Vec<CxfItem>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ItemsVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ItemsVisitor<'_> {
            type Value = Vec<CxfItem>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of CXF items")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(*self.remaining_items));
                while let Some(item) = seq.next_element_seed(BoundedCxfItemSeed {
                    too_many: self.too_many,
                })? {
                    if *self.remaining_items == 0 {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many items"));
                    }
                    *self.remaining_items -= 1;
                    items.push(item);
                }
                Ok(items)
            }
        }

        deserializer.deserialize_seq(ItemsVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfItemSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfItemSeed<'_> {
    type Value = CxfItem;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ItemVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ItemVisitor<'_> {
            type Value = CxfItem;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CXF item object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                #[derive(Deserialize)]
                struct RawScope {
                    #[serde(default)]
                    urls: Vec<String>,
                }

                let mut id = None;
                let mut title = String::new();
                let mut creation_at = None;
                let mut favorite = false;
                let mut tags = Vec::new();
                let mut scope_urls = Vec::new();
                let mut credentials = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "id" => id = map.next_value::<Option<String>>()?,
                        "title" => title = map.next_value::<Option<String>>()?.unwrap_or_default(),
                        "creationAt" => {
                            creation_at = map.next_value::<Option<CxfUint>>()?.and_then(|v| v.0)
                        }
                        "favorite" => favorite = map.next_value::<Option<bool>>()?.unwrap_or(false),
                        "tags" => {
                            tags = map.next_value::<Option<Vec<String>>>()?.unwrap_or_default()
                        }
                        "scope" => {
                            if let Some(scope) = map.next_value::<Option<RawScope>>()? {
                                scope_urls = scope.urls;
                            }
                        }
                        "credentials" => {
                            credentials = map.next_value_seed(BoundedCxfCredentialsSeed {
                                too_many: self.too_many,
                            })?;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(CxfItem {
                    id,
                    title,
                    creation_at,
                    favorite,
                    tags,
                    scope_urls,
                    credentials,
                })
            }
        }

        deserializer.deserialize_map(ItemVisitor {
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfCredentialsSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfCredentialsSeed<'_> {
    type Value = Vec<CxfCredential>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct CredsVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for CredsVisitor<'_> {
            type Value = Vec<CxfCredential>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of CXF credentials")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut creds = Vec::with_capacity(
                    seq.size_hint()
                        .unwrap_or(0)
                        .min(MAX_CXF_CREDENTIALS_PER_ITEM),
                );
                while let Some(cred) = seq.next_element::<CxfCredential>()? {
                    if creds.len() >= MAX_CXF_CREDENTIALS_PER_ITEM {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many credentials"));
                    }
                    creds.push(cred);
                }
                Ok(creds)
            }
        }

        deserializer.deserialize_seq(CredsVisitor {
            too_many: self.too_many,
        })
    }
}

/// Inserts a non-empty field value into `target` if the slot is vacant,
/// zeroizing unused text.
fn insert_cxf_field(
    target: &mut BTreeMap<String, String>,
    key: &str,
    value: Option<CxfFieldValue>,
) {
    let Some(mut field) = value else {
        return;
    };
    let text = std::mem::take(&mut field.value);
    if text.is_empty() {
        return;
    }
    match target.entry(key.to_owned()) {
        std::collections::btree_map::Entry::Vacant(slot) => {
            slot.insert(text);
        }
        std::collections::btree_map::Entry::Occupied(_) => {
            let mut text = text;
            text.zeroize();
        }
    }
}

/// Parses a CXF `year-month` expiry date (`YYYY-MM`, `YYYY/MM`, `MM/YYYY`, or
/// `MM/YY`) into `(month_2digit, year_4digit)`.
fn parse_cxf_expiry(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let (left, right) = trimmed
        .split_once('-')
        .or_else(|| trimmed.split_once('/'))?;
    let left = left.trim();
    let right = right.trim();
    if left.len() == 4
        && left.bytes().all(|b| b.is_ascii_digit())
        && (1..=2).contains(&right.len())
        && right.bytes().all(|b| b.is_ascii_digit())
    {
        let month: u32 = right.parse().ok()?;
        if (1..=12).contains(&month) {
            return Some((format!("{month:02}"), left.to_owned()));
        }
    } else if (1..=2).contains(&left.len())
        && left.bytes().all(|b| b.is_ascii_digit())
        && (right.len() == 4 || right.len() == 2)
        && right.bytes().all(|b| b.is_ascii_digit())
    {
        let month: u32 = left.parse().ok()?;
        if (1..=12).contains(&month) {
            let year = if right.len() == 2 {
                format!("20{right}")
            } else {
                right.to_owned()
            };
            return Some((format!("{month:02}"), year));
        }
    }
    None
}

fn cxf_totp_secret(cred: &mut CxfCredential) -> std::result::Result<Option<String>, &'static str> {
    let Some(mut raw_field) = cred.secret.take() else {
        return Ok(None);
    };
    let raw = Zeroizing::new(std::mem::take(&mut raw_field.value));
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with("otpauth://") {
        return Ok(Some(trimmed.to_owned()));
    }
    let period = cred.period.as_ref().and_then(|v| v.0).unwrap_or(30);
    let digits = cred.digits.as_ref().and_then(|v| v.0).unwrap_or(6);
    if period == 0 {
        return Err("TOTP period must be positive; skipped");
    }
    if digits != 6 && digits != 8 {
        return Err("TOTP digits must be 6 or 8; skipped");
    }
    let alg = match cred
        .algorithm
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => "SHA1",
        Some(value)
            if value.eq_ignore_ascii_case("sha1") || value.eq_ignore_ascii_case("sha-1") =>
        {
            "SHA1"
        }
        Some(value)
            if value.eq_ignore_ascii_case("sha256") || value.eq_ignore_ascii_case("sha-256") =>
        {
            "SHA256"
        }
        Some(value)
            if value.eq_ignore_ascii_case("sha512") || value.eq_ignore_ascii_case("sha-512") =>
        {
            "SHA512"
        }
        Some(_) => return Err("unsupported TOTP algorithm; skipped"),
    };
    if alg == "SHA1" && digits == 6 && period == 30 {
        return Ok(Some(trimmed.to_owned()));
    }
    let cleaned: Zeroizing<String> = Zeroizing::new(
        trimmed
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace() && *ch != '-')
            .collect(),
    );
    if cleaned.is_empty()
        || !cleaned
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'=')
    {
        return Err("invalid TOTP secret characters; skipped");
    }
    Ok(Some(format!(
        "otpauth://totp/?secret={}&algorithm={alg}&digits={digits}&period={period}",
        cleaned.as_str()
    )))
}

fn parse_fido_cxf(bytes: &[u8]) -> Result<(Vec<Item>, Vec<ImportWarning>)> {
    let mut remaining_items = MAX_IMPORT_ITEMS;
    let mut too_many_flag = false;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let parsed = serde::de::DeserializeSeed::deserialize(
        BoundedCxfExportSeed {
            remaining_items: &mut remaining_items,
            too_many: &mut too_many_flag,
        },
        &mut deserializer,
    )
    .and_then(|value| {
        deserializer.end()?;
        Ok(value)
    });
    let mut export = match parsed {
        Ok(export) => export,
        Err(_) if too_many_flag => return Err(too_many()),
        Err(error) => {
            return Err(Error::InvalidImport(format!(
                "not a FIDO CXF JSON export (line {}, column {})",
                error.line(),
                error.column()
            )));
        }
    };
    if export.version_major > 1 {
        return Err(Error::InvalidImport("unsupported FIDO CXF version".into()));
    }

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut row = 0_usize;

    for mut account in std::mem::take(&mut export.accounts) {
        let mut collection_tags: HashMap<String, Vec<String>> = HashMap::new();
        for collection in &account.collections {
            let tag = collection.title.trim();
            if tag.is_empty() {
                continue;
            }
            for item_id in &collection.item_ids {
                collection_tags
                    .entry(item_id.clone())
                    .or_default()
                    .push(tag.to_owned());
            }
        }

        for mut source in std::mem::take(&mut account.items) {
            row += 1;
            if source.title.trim().is_empty() {
                warnings.push(ImportWarning {
                    row,
                    message: "empty title; skipped".into(),
                });
                continue;
            }

            let mut has_login = false;
            let mut has_card = false;
            let mut has_identity = false;
            let mut has_note = false;
            let mut has_custom = false;

            let mut username = String::new();
            let mut password = String::new();
            let mut url = source
                .scope_urls
                .iter_mut()
                .find(|candidate| !candidate.trim().is_empty())
                .map(std::mem::take)
                .unwrap_or_default();
            let mut notes = String::new();
            let mut totp_secret: Option<String> = None;
            let mut custom_fields = BTreeMap::new();
            let mut passkeys: Vec<Passkey> = Vec::new();
            let mut skipped_passkeys = 0_usize;

            for mut cred in std::mem::take(&mut source.credentials) {
                match cred.kind.as_str() {
                    "basic-auth" => {
                        has_login = true;
                        if username.is_empty() {
                            if let Some(mut field) = cred.username.take() {
                                username = std::mem::take(&mut field.value);
                            }
                        }
                        if password.is_empty() {
                            if let Some(mut field) = cred.password.take() {
                                password = std::mem::take(&mut field.value);
                            }
                        }
                        if url.is_empty() {
                            if let Some(found) = cred
                                .urls
                                .iter_mut()
                                .find(|candidate| !candidate.trim().is_empty())
                            {
                                url = std::mem::take(found);
                            }
                        }
                    }
                    "passkey" => match cred.passkey(source.creation_at) {
                        Some(passkey)
                            if passkeys.len() < passkey::MAX_PASSKEYS
                                && !passkeys.iter().any(|kept| {
                                    kept.rp_id == passkey.rp_id
                                        && kept.credential_id == passkey.credential_id
                                }) =>
                        {
                            has_login = true;
                            passkeys.push(passkey);
                        }
                        _ => skipped_passkeys += 1,
                    },
                    "totp" => {
                        if totp_secret.is_none() {
                            match cxf_totp_secret(&mut cred) {
                                Ok(Some(secret)) => {
                                    has_login = true;
                                    totp_secret = Some(secret);
                                }
                                Ok(None) => {}
                                Err(reason) => warnings.push(ImportWarning {
                                    row,
                                    message: reason.into(),
                                }),
                            }
                        }
                    }
                    "note" => {
                        has_note = true;
                        if let Some(mut content) = cred.content.take() {
                            let text = std::mem::take(&mut content.value);
                            if !text.is_empty() {
                                if !notes.is_empty() {
                                    notes.push_str("\n\n");
                                }
                                notes.push_str(&text);
                                let mut text = text;
                                text.zeroize();
                            }
                        }
                    }
                    "credit-card" => {
                        has_card = true;
                        insert_cxf_field(&mut custom_fields, card::NUMBER, cred.number.take());
                        insert_cxf_field(
                            &mut custom_fields,
                            card::CARDHOLDER,
                            cred.full_name.take(),
                        );
                        insert_cxf_field(&mut custom_fields, card::BRAND, cred.card_type.take());
                        insert_cxf_field(
                            &mut custom_fields,
                            card::SECURITY_CODE,
                            cred.verification_number.take(),
                        );
                        if let Some(mut expiry) = cred.expiry_date.take() {
                            let raw = Zeroizing::new(std::mem::take(&mut expiry.value));
                            if let Some((month, year)) = parse_cxf_expiry(&raw) {
                                custom_fields
                                    .entry(card::EXPIRY_MONTH.to_owned())
                                    .or_insert(month);
                                custom_fields
                                    .entry(card::EXPIRY_YEAR.to_owned())
                                    .or_insert(year);
                            }
                        }
                        insert_cxf_field(&mut custom_fields, "PIN", cred.pin.take());
                        insert_cxf_field(&mut custom_fields, "Valid from", cred.valid_from.take());
                    }
                    "person-name" => {
                        has_identity = true;
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::TITLE,
                            cred.title.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::FIRST_NAME,
                            cred.given_name.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::MIDDLE_NAME,
                            cred.middle_name.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::LAST_NAME,
                            cred.surname.take(),
                        );
                    }
                    "address" => {
                        has_identity = true;
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::COMPANY,
                            cred.organization.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::ADDRESS_1,
                            cred.street_address.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::ADDRESS_2,
                            cred.dependent_locality.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::CITY,
                            cred.city.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::STATE,
                            cred.territory.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::POSTAL_CODE,
                            cred.postal_code.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::COUNTRY,
                            cred.country.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::PHONE,
                            cred.tel.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::EMAIL,
                            cred.email.take(),
                        );
                    }
                    "passport" => {
                        has_identity = true;
                        let number = cred.document_number.take().or_else(|| cred.number.take());
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::PASSPORT_NUMBER,
                            number,
                        );
                    }
                    "drivers-license" => {
                        has_identity = true;
                        let number = cred.document_number.take().or_else(|| cred.number.take());
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::LICENSE_NUMBER,
                            number,
                        );
                    }
                    "social-security-number" => {
                        has_identity = true;
                        let number = cred.number.take().or_else(|| cred.document_number.take());
                        insert_cxf_field(&mut custom_fields, crate::identity::SSN, number);
                    }
                    "identity-document" => {
                        has_identity = true;
                        let number = cred.document_number.take().or_else(|| cred.number.take());
                        insert_cxf_field(&mut custom_fields, "Document number", number);
                    }
                    "custom-fields" => {
                        has_custom = true;
                        for mut field in std::mem::take(&mut cred.fields) {
                            let label = field
                                .label
                                .take()
                                .map(|text| text.trim().to_owned())
                                .unwrap_or_default();
                            let value = std::mem::take(&mut field.value);
                            if !label.is_empty() && !value.is_empty() {
                                match custom_fields.entry(label) {
                                    std::collections::btree_map::Entry::Vacant(slot) => {
                                        slot.insert(value);
                                    }
                                    std::collections::btree_map::Entry::Occupied(_) => {
                                        let mut value = value;
                                        value.zeroize();
                                    }
                                }
                            } else {
                                let mut value = value;
                                value.zeroize();
                            }
                        }
                    }
                    other => {
                        let safe_name = (!other.is_empty()
                            && other.len() <= 32
                            && other.bytes().all(|b| {
                                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
                            }))
                        .then_some(other);
                        warnings.push(ImportWarning {
                            row,
                            message: match safe_name {
                                Some(name) => {
                                    format!("unsupported CXF credential type {name}; skipped")
                                }
                                None => "unsupported CXF credential type; skipped".into(),
                            },
                        });
                    }
                }
            }

            if skipped_passkeys > 0 {
                warnings.push(ImportWarning {
                    row,
                    message: format!(
                        "{skipped_passkeys} passkey{} not imported: this app takes P-256 keys for a site's domain, \
                         at most {} on a login",
                        if skipped_passkeys == 1 { " was" } else { "s were" },
                        passkey::MAX_PASSKEYS
                    ),
                });
            }

            let kind = if has_login {
                ItemKind::Login
            } else if has_card {
                ItemKind::Card
            } else if has_identity {
                ItemKind::Identity
            } else if has_note || has_custom {
                ItemKind::SecureNote
            } else {
                warnings.push(ImportWarning {
                    row,
                    message: "no supported credentials; skipped".into(),
                });
                continue;
            };

            if kind == ItemKind::Login && username.is_empty() {
                if let Some(first_name) = passkeys
                    .iter()
                    .find(|pk| !pk.user_name.is_empty())
                    .map(|pk| pk.user_name.clone())
                {
                    username = first_name;
                }
            }

            if !url.is_empty() && url::Url::parse(&url).is_err() {
                warnings.push(ImportWarning {
                    row,
                    message: "URL is not absolute; imported unchanged".into(),
                });
            }

            let mut raw_tags = std::mem::take(&mut source.tags);
            if let Some(item_id) = source.id.as_deref() {
                if let Some(extra) = collection_tags.get(item_id) {
                    raw_tags.extend(extra.iter().cloned());
                }
            }
            let tags = crate::normalize_tags(raw_tags);

            items.push(Item {
                id: Uuid::new_v4().to_string(),
                title: std::mem::take(&mut source.title),
                kind,
                username: if kind == ItemKind::Login {
                    username
                } else {
                    username.zeroize();
                    String::new()
                },
                password: if kind == ItemKind::Login {
                    password
                } else {
                    password.zeroize();
                    String::new()
                },
                url: if kind == ItemKind::Login {
                    url
                } else {
                    url.zeroize();
                    String::new()
                },
                notes,
                totp_secret: if kind == ItemKind::Login {
                    totp_secret
                } else {
                    totp_secret.zeroize();
                    None
                },
                custom_fields,
                tags,
                favorite: source.favorite,
                passkeys: if kind == ItemKind::Login {
                    passkeys
                } else {
                    Vec::new()
                },
                unknown_fields: BTreeMap::new(),
            });
        }
    }

    Ok((items, warnings))
}
