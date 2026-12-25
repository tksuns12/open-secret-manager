// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Direct encrypted KeePass `.kdbx` (KDBX 3.1 / 4.x) importer (Issue #57).
//!
//! Security properties:
//! - `#![forbid(unsafe_code)]`; uses only already-pinned workspace crypto crates
//!   (`argon2`, `aes`, `chacha20`, `sha2`, `hmac`, `base64ct`) plus pure-Rust
//!   `miniz_oxide` (bounded DEFLATE) and our strict zero-dependency XML reader
//!   (`kdbx_xml.rs`, which rejects `<!DOCTYPE>` / `<!ENTITY>` fail-closed).
//! - Enforces hard bounds on input size (`128 MiB`), keyfile size (`1 MiB`),
//!   header field size (`1 MiB`), Argon2 memory (`512 MiB`) / iterations (`100`)
//!   / parallelism (`16`), AES-KDF rounds (`10_000_000`), gzip decompression
//!   (`64 MiB` zip-bomb cap), item count (`100_000`), and attachments (`10 MiB`
//!   per file, `16` per item, `128 MiB` total).
//! - Verifies KDBX 3.1 `StreamStartBytes` + `HashedBlockStream` (and optional
//!   `<Meta><HeaderHash>`) and KDBX 4 `HeaderSha256` + `HeaderHmac` +
//!   `HmacBlockStream` in constant time before parsing XML.
//! - Wraps passwords, keyfile bytes, composite/transformed/master/HMAC keys,
//!   decrypted XML payloads, and staged attachment bytes in `Zeroizing<...>`,
//!   and never embeds secret values in error or warning strings.

use std::collections::{BTreeMap, HashMap};

use aes::{
    cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit},
    Aes256,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64ct::{Base64, Encoding};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    ChaCha20,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    attachment::{sanitize_filename, MAX_ATTACHMENTS_PER_ITEM, MAX_ATTACHMENT_BYTES},
    card,
    crypto::{new_uuid_v4, random_array},
    identity,
    kdbx_xml::{parse_xml, XmlNode},
    model::StagedImportAttachment,
    normalize_extra_urls, normalize_tags,
    util::{parse_totp, TotpAlgorithm},
    validate_totp_input, Error, ImportPreview, ImportWarning, Item, ItemKind, Result,
};

type HmacSha256 = Hmac<Sha256>;

/// Primary KDBX signature (`0x9AA2D903` LE).
const KDBX_SIG1: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];
/// Secondary KDBX 2.x/3.x/4.x signature (`0xB54BFB67` LE).
const KDBX_SIG2: [u8; 4] = [0x67, 0xFB, 0x4B, 0xB5];
/// Legacy KDBX 1.x signature (`0xB54BFB65` LE).
const KDBX_SIG2_V1: [u8; 4] = [0x65, 0xFB, 0x4B, 0xB5];

const CIPHER_AES256_CBC: [u8; 16] = [
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
];
const CIPHER_CHACHA20: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0x39, 0xB5, 0x67, 0x28, 0x96, 0xDD, 0xE5, 0xB3, 0xE8,
];

const KDF_AES_KDBX3: [u8; 16] = [
    0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA,
];
const KDF_AES_KDBX4: [u8; 16] = [
    0x7C, 0x02, 0xBB, 0x82, 0x79, 0xA7, 0x4A, 0xC0, 0x92, 0x7D, 0x11, 0x4A, 0x00, 0x64, 0x82, 0x38,
];
const KDF_ARGON2D: [u8; 16] = [
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];

/// Fixed 8-byte Salsa20 nonce mandated by the KDBX specification.
const SALSA20_KDBX_NONCE: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

/// Maximum `.kdbx` input file size accepted (128 MiB).
pub const MAX_KDBX_BYTES: usize = 128 * 1024 * 1024;
/// Maximum optional keyfile size accepted (1 MiB).
pub const MAX_KEYFILE_BYTES: usize = 1024 * 1024;
/// Maximum byte length of a single outer/inner header field (except KDBX 4 binaries).
const MAX_HEADER_FIELD_BYTES: usize = 1024 * 1024;
/// Maximum byte length of a single KDBX 4 inner-header binary attachment field
/// (`1` flag byte + `MAX_ATTACHMENT_BYTES`, plus headroom to skip cleanly with warning).
const MAX_INNER_BINARY_FIELD_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of outer/inner header fields.
const MAX_HEADER_FIELDS: usize = 4096;
/// Maximum number of VariantDictionary entries.
const MAX_VARIANT_DICT_ENTRIES: usize = 64;
/// Maximum decrypted / decompressed XML + inner header payload size (64 MiB zip-bomb cap).
pub const MAX_KDBX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum total staged attachment bytes across one KDBX import (128 MiB).
const MAX_KDBX_TOTAL_ATTACHMENT_BYTES: usize = 128 * 1024 * 1024;
/// Maximum items imported from a single KDBX file.
const MAX_KDBX_ITEMS: usize = 100_000;
/// Maximum HashedBlockStream / HmacBlockStream blocks.
const MAX_STREAM_BLOCKS: u64 = 16_384;

/// Tunable KDF bounds (production defaults vs. fast fuzz limits).
#[derive(Clone, Copy, Debug)]
pub struct KdbxLimits {
    pub max_aes_rounds: u64,
    pub max_argon2_memory_bytes: u64,
    pub max_argon2_iterations: u64,
    pub max_argon2_parallelism: u32,
    pub max_decompressed_bytes: usize,
}

impl Default for KdbxLimits {
    fn default() -> Self {
        Self {
            max_aes_rounds: 10_000_000,
            max_argon2_memory_bytes: 512 * 1024 * 1024,
            max_argon2_iterations: 100,
            max_argon2_parallelism: 16,
            max_decompressed_bytes: MAX_KDBX_DECOMPRESSED_BYTES,
        }
    }
}

/// Checks whether `bytes` starts with a KDBX 3/4 header signature.
pub fn is_kdbx_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && bytes[0..4] == KDBX_SIG1 && bytes[4..8] == KDBX_SIG2
}

/// Decrypts and parses an encrypted KeePass `.kdbx` (v3.1 or v4.x) database
/// into an [`ImportPreview`] without touching the vault until confirmed.
pub fn preview_kdbx_import(
    bytes: &[u8],
    password: &str,
    keyfile: Option<&[u8]>,
) -> Result<ImportPreview> {
    preview_kdbx_import_with_limits(bytes, password, keyfile, KdbxLimits::default())
}

/// Variant of [`preview_kdbx_import`] accepting explicit resource bounds (used
/// by libFuzzer targets to keep per-input KDF work bounded).
pub fn preview_kdbx_import_with_limits(
    bytes: &[u8],
    password: &str,
    keyfile: Option<&[u8]>,
    limits: KdbxLimits,
) -> Result<ImportPreview> {
    if bytes.len() > MAX_KDBX_BYTES {
        return Err(Error::InvalidImport("KDBX file is too large".into()));
    }
    if bytes.len() < 12 {
        return Err(Error::InvalidImport("not a valid KeePass KDBX file".into()));
    }
    if bytes[0..4] != KDBX_SIG1 {
        return Err(Error::InvalidImport("not a valid KeePass KDBX file".into()));
    }
    if bytes[4..8] == KDBX_SIG2_V1 {
        return Err(Error::InvalidImport(
            "KDBX 1.x (.kdb) databases are not supported; upgrade to KDBX 3.1 or 4 first".into(),
        ));
    }
    if bytes[4..8] != KDBX_SIG2 {
        return Err(Error::InvalidImport("not a valid KeePass KDBX file".into()));
    }
    if password.is_empty() && keyfile.is_none() {
        return Err(Error::InvalidImport(
            "enter the database password or choose a key file".into(),
        ));
    }
    if let Some(kf) = keyfile {
        if kf.is_empty() {
            return Err(Error::InvalidImport("the chosen key file is empty".into()));
        }
        if kf.len() > MAX_KEYFILE_BYTES {
            return Err(Error::InvalidImport(
                "key file exceeds the 1 MiB limit".into(),
            ));
        }
    }

    let _minor = u16::from_le_bytes([bytes[8], bytes[9]]);
    let major = u16::from_le_bytes([bytes[10], bytes[11]]);

    let composite_key = build_composite_key(password, keyfile)?;

    let decrypted = match major {
        3 => decrypt_kdbx3(bytes, &composite_key, limits)?,
        4 => decrypt_kdbx4(bytes, &composite_key, limits)?,
        _ => {
            return Err(Error::InvalidImport(
                "unsupported KDBX format version; supported versions are KDBX 3.1 and 4".into(),
            ));
        }
    };

    let xml_str = std::str::from_utf8(&decrypted.xml_bytes)
        .map_err(|_| Error::InvalidImport("KDBX XML payload is not valid UTF-8".into()))?;
    let root = parse_xml(xml_str)?;
    if root.name != "KeePassFile" {
        return Err(Error::InvalidImport(
            "KDBX payload is missing the KeePassFile root element".into(),
        ));
    }

    // For KDBX 3.1, if <Meta><HeaderHash> is present, verify it matches SHA-256(raw_header).
    if let Some(expected_header_hash) = decrypted.kdbx3_header_sha256 {
        if let Some(meta) = root.child("Meta") {
            if let Some(hash_b64) = meta.child_text("HeaderHash") {
                let cleaned = strip_ascii_ws(hash_b64);
                if !cleaned.is_empty() {
                    let stored = Base64::decode_vec(&cleaned)
                        .map_err(|_| Error::InvalidImport("malformed KDBX HeaderHash".into()))?;
                    if !ct_eq(&stored, &expected_header_hash) {
                        return Err(Error::InvalidImport(
                            "KDBX header integrity check failed".into(),
                        ));
                    }
                }
            }
        }
    }

    let (items, attachments, warnings) = extract_items_from_xml(
        &root,
        decrypted.inner_stream,
        decrypted.kdbx4_binaries,
        limits.max_decompressed_bytes,
    )?;

    if items.is_empty() {
        return Err(Error::InvalidImport("no valid entries found".into()));
    }
    if items.len() > MAX_KDBX_ITEMS {
        return Err(Error::InvalidImport(format!(
            "more than {MAX_KDBX_ITEMS} entries"
        )));
    }

    Ok(ImportPreview {
        items,
        warnings,
        confirmation_id: random_array(),
        attachments,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OuterCipher {
    Aes256Cbc,
    ChaCha20,
}

impl OuterCipher {
    fn from_uuid(uuid: &[u8]) -> Result<Self> {
        if uuid == CIPHER_AES256_CBC {
            Ok(Self::Aes256Cbc)
        } else if uuid == CIPHER_CHACHA20 {
            Ok(Self::ChaCha20)
        } else {
            Err(Error::InvalidImport(
                "unsupported KDBX cipher; supported ciphers are AES-256 and ChaCha20".into(),
            ))
        }
    }
}

struct DecryptedKdbx {
    xml_bytes: Zeroizing<Vec<u8>>,
    inner_stream: InnerStreamCipher,
    kdbx4_binaries: Vec<Zeroizing<Vec<u8>>>,
    kdbx3_header_sha256: Option<[u8; 32]>,
}

// -----------------------------------------------------------------------------
// Composite key & keyfile parsing
// -----------------------------------------------------------------------------

fn build_composite_key(password: &str, keyfile: Option<&[u8]>) -> Result<Zeroizing<[u8; 32]>> {
    let mut hasher = Sha256::new();
    if !password.is_empty() {
        let pw_hash: Zeroizing<[u8; 32]> =
            Zeroizing::new(Sha256::digest(password.as_bytes()).into());
        hasher.update(pw_hash.as_ref());
    }
    if let Some(kf_bytes) = keyfile {
        let kf_hash = parse_keyfile(kf_bytes)?;
        hasher.update(kf_hash.as_ref());
    }
    Ok(Zeroizing::new(hasher.finalize().into()))
}

fn parse_keyfile(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    // 1) Try XML KeyFile (v1.0 base64 or v2.0 hex with 4-byte SHA-256 prefix check).
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim();
        if trimmed.starts_with('<') {
            if let Ok(root) = parse_xml(trimmed) {
                if root.name == "KeyFile" {
                    let version = root
                        .child("Meta")
                        .and_then(|meta| meta.child_text("Version"))
                        .map(str::trim)
                        .unwrap_or("1.00");
                    let data_node = root
                        .child("Key")
                        .and_then(|key| key.child("Data"))
                        .ok_or_else(|| {
                            Error::InvalidImport("malformed KeePass XML key file".into())
                        })?;
                    let cleaned = Zeroizing::new(strip_ascii_ws(&data_node.text));
                    if version.starts_with("2.") {
                        let decoded = Zeroizing::new(decode_hex(&cleaned).ok_or_else(|| {
                            Error::InvalidImport("malformed KeePass v2 XML key file".into())
                        })?);
                        if decoded.len() != 32 {
                            return Err(Error::InvalidImport(
                                "KeePass v2 XML key file must contain 32 bytes".into(),
                            ));
                        }
                        if let Some(expected_hash_hex) = data_node.attr("Hash") {
                            let expected =
                                decode_hex(expected_hash_hex.trim()).ok_or_else(|| {
                                    Error::InvalidImport(
                                        "malformed KeePass v2 key file hash".into(),
                                    )
                                })?;
                            if expected.len() != 4 {
                                return Err(Error::InvalidImport(
                                    "malformed KeePass v2 key file hash".into(),
                                ));
                            }
                            let actual: Zeroizing<[u8; 32]> =
                                Zeroizing::new(Sha256::digest(decoded.as_slice()).into());
                            if !ct_eq(&actual[..4], &expected) {
                                return Err(Error::InvalidImport(
                                    "KeePass v2 XML key file hash verification failed".into(),
                                ));
                            }
                        }
                        let mut key = Zeroizing::new([0u8; 32]);
                        key.copy_from_slice(&decoded);
                        return Ok(key);
                    } else {
                        let decoded =
                            Zeroizing::new(Base64::decode_vec(&cleaned).map_err(|_| {
                                Error::InvalidImport("malformed KeePass v1 XML key file".into())
                            })?);
                        if decoded.len() != 32 {
                            return Err(Error::InvalidImport(
                                "KeePass v1 XML key file must contain 32 bytes".into(),
                            ));
                        }
                        let mut key = Zeroizing::new([0u8; 32]);
                        key.copy_from_slice(&decoded);
                        return Ok(key);
                    }
                }
            }
        }
    }

    // 2) Raw 32-byte binary keyfile.
    if bytes.len() == 32 {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(bytes);
        return Ok(key);
    }

    // 3) Raw 64-byte ASCII hexadecimal keyfile.
    if bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit) {
        if let Ok(hex_str) = std::str::from_utf8(bytes) {
            if let Some(decoded) = decode_hex(hex_str) {
                let decoded = Zeroizing::new(decoded);
                if decoded.len() == 32 {
                    let mut key = Zeroizing::new([0u8; 32]);
                    key.copy_from_slice(&decoded);
                    return Ok(key);
                }
            }
        }
    }

    // 4) Arbitrary file fallback: SHA-256 of the file contents.
    Ok(Zeroizing::new(Sha256::digest(bytes).into()))
}

// -----------------------------------------------------------------------------
// KDBX 3.1 decryption
// -----------------------------------------------------------------------------

fn decrypt_kdbx3(
    bytes: &[u8],
    composite_key: &[u8; 32],
    limits: KdbxLimits,
) -> Result<DecryptedKdbx> {
    let mut pos = 12usize;
    let mut cipher: Option<OuterCipher> = None;
    let mut compression: Option<u32> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut transform_seed: Option<Vec<u8>> = None;
    let mut transform_rounds: Option<u64> = None;
    let mut encryption_iv: Option<Vec<u8>> = None;
    let mut protected_stream_key: Option<Zeroizing<Vec<u8>>> = None;
    let mut stream_start_bytes: Option<Vec<u8>> = None;
    let mut inner_stream_id: u32 = 0;

    let mut fields = 0usize;
    let header_end = loop {
        fields += 1;
        if fields > MAX_HEADER_FIELDS {
            return Err(Error::InvalidImport("too many KDBX header fields".into()));
        }
        if pos + 3 > bytes.len() {
            return Err(Error::InvalidImport("truncated KDBX 3 header".into()));
        }
        let id = bytes[pos];
        let len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        pos += 3;
        if pos + len > bytes.len() {
            return Err(Error::InvalidImport("truncated KDBX 3 header field".into()));
        }
        let data = &bytes[pos..pos + len];
        pos += len;

        match id {
            0 => break pos,
            1 => {} // Comment
            2 => cipher = Some(OuterCipher::from_uuid(data)?),
            3 => {
                compression = Some(read_u32_le(data, "invalid KDBX compression flag")?);
            }
            4 => master_seed = Some(data.to_vec()),
            5 => transform_seed = Some(data.to_vec()),
            6 => {
                transform_rounds = Some(read_u64_le(data, "invalid KDBX transform rounds")?);
            }
            7 => encryption_iv = Some(data.to_vec()),
            8 => protected_stream_key = Some(Zeroizing::new(data.to_vec())),
            9 => stream_start_bytes = Some(data.to_vec()),
            10 => {
                inner_stream_id = read_u32_le(data, "invalid KDBX inner stream ID")?;
            }
            _ => {}
        }
    };

    let raw_header = &bytes[..header_end];
    let header_sha256: [u8; 32] = Sha256::digest(raw_header).into();

    let cipher = cipher.ok_or_else(|| Error::InvalidImport("missing KDBX cipher ID".into()))?;
    let compression =
        compression.ok_or_else(|| Error::InvalidImport("missing KDBX compression flag".into()))?;
    if compression > 1 {
        return Err(Error::InvalidImport(
            "unsupported KDBX compression algorithm".into(),
        ));
    }
    let master_seed =
        master_seed.ok_or_else(|| Error::InvalidImport("missing KDBX master seed".into()))?;
    if master_seed.len() != 32 {
        return Err(Error::InvalidImport(
            "invalid KDBX master seed length".into(),
        ));
    }
    let transform_seed =
        transform_seed.ok_or_else(|| Error::InvalidImport("missing KDBX transform seed".into()))?;
    if transform_seed.len() != 32 {
        return Err(Error::InvalidImport(
            "invalid KDBX transform seed length".into(),
        ));
    }
    let transform_rounds = transform_rounds
        .ok_or_else(|| Error::InvalidImport("missing KDBX transform rounds".into()))?;
    let encryption_iv =
        encryption_iv.ok_or_else(|| Error::InvalidImport("missing KDBX encryption IV".into()))?;
    let stream_start_bytes = stream_start_bytes
        .ok_or_else(|| Error::InvalidImport("missing KDBX stream start bytes".into()))?;
    if stream_start_bytes.len() != 32 {
        return Err(Error::InvalidImport(
            "invalid KDBX stream start bytes length".into(),
        ));
    }

    let seed_arr: [u8; 32] = transform_seed
        .as_slice()
        .try_into()
        .expect("checked 32 bytes");
    let transformed_key = derive_aes_kdf(composite_key, &seed_arr, transform_rounds, limits)?;
    let master_key = build_master_key(&master_seed, &transformed_key);

    let ciphertext = &bytes[header_end..];
    let decrypted_outer = decrypt_outer_payload(cipher, &master_key, &encryption_iv, ciphertext)?;

    if decrypted_outer.len() < 32 || !ct_eq(&decrypted_outer[..32], &stream_start_bytes) {
        return Err(Error::InvalidImport(
            "wrong password, key file, or corrupted KDBX database".into(),
        ));
    }

    let payload = read_hashed_block_stream(&decrypted_outer[32..], limits.max_decompressed_bytes)?;
    let xml_bytes = if compression == 1 {
        gunzip_bounded(&payload, limits.max_decompressed_bytes)?
    } else {
        payload
    };

    let inner_stream = InnerStreamCipher::new(
        inner_stream_id,
        protected_stream_key.as_deref().map(Vec::as_slice),
    )?;

    Ok(DecryptedKdbx {
        xml_bytes,
        inner_stream,
        kdbx4_binaries: Vec::new(),
        kdbx3_header_sha256: Some(header_sha256),
    })
}

fn read_hashed_block_stream(data: &[u8], max_bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut pos = 0usize;
    let mut expected_index = 0u32;
    let mut out = Zeroizing::new(Vec::new());

    loop {
        if u64::from(expected_index) > MAX_STREAM_BLOCKS {
            return Err(Error::InvalidImport(
                "KDBX hashed stream has too many blocks".into(),
            ));
        }
        if pos + 40 > data.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX hashed block stream".into(),
            ));
        }
        let block_index =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let stored_hash = &data[pos + 4..pos + 36];
        let block_size = u32::from_le_bytes([
            data[pos + 36],
            data[pos + 37],
            data[pos + 38],
            data[pos + 39],
        ]) as usize;
        pos += 40;

        if block_index != expected_index {
            return Err(Error::InvalidImport(
                "invalid KDBX hashed block sequence".into(),
            ));
        }
        if block_size == 0 {
            if !ct_eq(stored_hash, &[0u8; 32]) {
                return Err(Error::InvalidImport(
                    "invalid KDBX hashed block terminator".into(),
                ));
            }
            if pos != data.len() {
                return Err(Error::InvalidImport(
                    "unexpected trailing bytes after KDBX hashed block stream".into(),
                ));
            }
            break;
        }
        if pos + block_size > data.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX hashed block payload".into(),
            ));
        }
        if out.len().saturating_add(block_size) > max_bytes {
            return Err(Error::InvalidImport(
                "KDBX payload exceeds maximum allowed size".into(),
            ));
        }
        let block = &data[pos..pos + block_size];
        pos += block_size;

        let actual_hash: [u8; 32] = Sha256::digest(block).into();
        if !ct_eq(&actual_hash, stored_hash) {
            return Err(Error::InvalidImport(
                "KDBX block integrity check failed".into(),
            ));
        }
        out.extend_from_slice(block);
        expected_index = expected_index
            .checked_add(1)
            .ok_or_else(|| Error::InvalidImport("KDBX block index overflow".into()))?;
    }

    Ok(out)
}

// -----------------------------------------------------------------------------
// KDBX 4.x decryption
// -----------------------------------------------------------------------------

fn decrypt_kdbx4(
    bytes: &[u8],
    composite_key: &[u8; 32],
    limits: KdbxLimits,
) -> Result<DecryptedKdbx> {
    let mut pos = 12usize;
    let mut cipher: Option<OuterCipher> = None;
    let mut compression: Option<u32> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut encryption_iv: Option<Vec<u8>> = None;
    let mut kdf_params_bytes: Option<Vec<u8>> = None;

    let mut fields = 0usize;
    let header_end = loop {
        fields += 1;
        if fields > MAX_HEADER_FIELDS {
            return Err(Error::InvalidImport("too many KDBX header fields".into()));
        }
        if pos + 5 > bytes.len() {
            return Err(Error::InvalidImport("truncated KDBX 4 header".into()));
        }
        let id = bytes[pos];
        let len = u32::from_le_bytes([
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
        ]) as usize;
        pos += 5;
        if len > MAX_HEADER_FIELD_BYTES || pos + len > bytes.len() {
            return Err(Error::InvalidImport(
                "truncated or oversized KDBX 4 header field".into(),
            ));
        }
        let data = &bytes[pos..pos + len];
        pos += len;

        match id {
            0 => break pos,
            1 | 12 => {} // Comment, PublicCustomData
            2 => cipher = Some(OuterCipher::from_uuid(data)?),
            3 => {
                compression = Some(read_u32_le(data, "invalid KDBX compression flag")?);
            }
            4 => master_seed = Some(data.to_vec()),
            7 => encryption_iv = Some(data.to_vec()),
            11 => kdf_params_bytes = Some(data.to_vec()),
            _ => {}
        }
    };

    let raw_header = &bytes[..header_end];
    if header_end + 64 > bytes.len() {
        return Err(Error::InvalidImport(
            "truncated KDBX 4 header digest and HMAC".into(),
        ));
    }
    let stored_header_sha = &bytes[header_end..header_end + 32];
    let stored_header_hmac = &bytes[header_end + 32..header_end + 64];

    let actual_header_sha: [u8; 32] = Sha256::digest(raw_header).into();
    if !ct_eq(&actual_header_sha, stored_header_sha) {
        return Err(Error::InvalidImport(
            "KDBX 4 header checksum mismatch; file is corrupted or tampered".into(),
        ));
    }

    let cipher = cipher.ok_or_else(|| Error::InvalidImport("missing KDBX cipher ID".into()))?;
    let compression =
        compression.ok_or_else(|| Error::InvalidImport("missing KDBX compression flag".into()))?;
    if compression > 1 {
        return Err(Error::InvalidImport(
            "unsupported KDBX compression algorithm".into(),
        ));
    }
    let master_seed =
        master_seed.ok_or_else(|| Error::InvalidImport("missing KDBX master seed".into()))?;
    if master_seed.len() != 32 {
        return Err(Error::InvalidImport(
            "invalid KDBX master seed length".into(),
        ));
    }
    let encryption_iv =
        encryption_iv.ok_or_else(|| Error::InvalidImport("missing KDBX encryption IV".into()))?;
    let kdf_params_bytes = kdf_params_bytes
        .ok_or_else(|| Error::InvalidImport("missing KDBX 4 KDF parameters".into()))?;

    let transformed_key = derive_kdbx4_kdf(composite_key, &kdf_params_bytes, limits)?;
    let master_key = build_master_key(&master_seed, &transformed_key);

    // hmac_key_base = SHA-512(master_seed || transformed_key || 0x01)
    let mut base_hasher = Sha512::new();
    base_hasher.update(&master_seed);
    base_hasher.update(transformed_key.as_ref());
    base_hasher.update([0x01u8]);
    let hmac_key_base: Zeroizing<[u8; 64]> = Zeroizing::new(base_hasher.finalize().into());

    // header_hmac_key = SHA-512(u64::MAX_LE || hmac_key_base)
    let header_hmac_key = kdbx4_hmac_block_key(u64::MAX, &hmac_key_base);
    let mut header_mac = HmacSha256::new_from_slice(header_hmac_key.as_ref())
        .map_err(|_| Error::InvalidImport("HMAC initialization failed".into()))?;
    header_mac.update(raw_header);
    let expected_header_hmac: [u8; 32] = header_mac.finalize().into_bytes().into();
    if !ct_eq(&expected_header_hmac, stored_header_hmac) {
        return Err(Error::InvalidImport(
            "wrong password, key file, or tampered KDBX database".into(),
        ));
    }

    let ciphertext =
        read_hmac_block_stream(&bytes[header_end + 64..], &hmac_key_base, MAX_KDBX_BYTES)?;
    let decrypted_outer = decrypt_outer_payload(cipher, &master_key, &encryption_iv, &ciphertext)?;
    let decompressed = if compression == 1 {
        gunzip_bounded(&decrypted_outer, limits.max_decompressed_bytes)?
    } else {
        decrypted_outer
    };

    // Parse KDBX 4 Inner Header prepended to XML payload.
    let mut inner_pos = 0usize;
    let mut inner_stream_id: u32 = 0;
    let mut inner_stream_key: Option<Zeroizing<Vec<u8>>> = None;
    let mut inner_binaries: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut total_binary_bytes = 0usize;

    let mut inner_fields = 0usize;
    let xml_start = loop {
        inner_fields += 1;
        if inner_fields > MAX_HEADER_FIELDS {
            return Err(Error::InvalidImport(
                "too many KDBX 4 inner header fields".into(),
            ));
        }
        if inner_pos + 5 > decompressed.len() {
            return Err(Error::InvalidImport("truncated KDBX 4 inner header".into()));
        }
        let id = decompressed[inner_pos];
        let len = u32::from_le_bytes([
            decompressed[inner_pos + 1],
            decompressed[inner_pos + 2],
            decompressed[inner_pos + 3],
            decompressed[inner_pos + 4],
        ]) as usize;
        inner_pos += 5;
        let field_limit = if id == 3 {
            MAX_INNER_BINARY_FIELD_BYTES
        } else {
            MAX_HEADER_FIELD_BYTES
        };
        if len > field_limit || inner_pos + len > decompressed.len() {
            return Err(Error::InvalidImport(
                "truncated or oversized KDBX 4 inner header field".into(),
            ));
        }
        let data = &decompressed[inner_pos..inner_pos + len];
        inner_pos += len;

        match id {
            0 => break inner_pos,
            1 => {
                inner_stream_id = read_u32_le(data, "invalid KDBX 4 inner stream ID")?;
            }
            2 => inner_stream_key = Some(Zeroizing::new(data.to_vec())),
            3 => {
                if data.is_empty() {
                    return Err(Error::InvalidImport(
                        "malformed KDBX 4 binary attachment header".into(),
                    ));
                }
                // First byte is flags (bit 0 = memory protection); remainder is raw bytes.
                let payload = &data[1..];
                total_binary_bytes = total_binary_bytes.saturating_add(payload.len());
                if total_binary_bytes
                    > MAX_KDBX_TOTAL_ATTACHMENT_BYTES + MAX_INNER_BINARY_FIELD_BYTES
                {
                    return Err(Error::InvalidImport(
                        "KDBX attachment data exceeds maximum import size".into(),
                    ));
                }
                inner_binaries.push(Zeroizing::new(payload.to_vec()));
            }
            _ => {}
        }
    };

    let inner_stream = InnerStreamCipher::new(
        inner_stream_id,
        inner_stream_key.as_deref().map(Vec::as_slice),
    )?;
    let xml_bytes = Zeroizing::new(decompressed[xml_start..].to_vec());

    Ok(DecryptedKdbx {
        xml_bytes,
        inner_stream,
        kdbx4_binaries: inner_binaries,
        kdbx3_header_sha256: None,
    })
}

fn kdbx4_hmac_block_key(block_index: u64, hmac_key_base: &[u8; 64]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    h.update(block_index.to_le_bytes());
    h.update(hmac_key_base);
    Zeroizing::new(h.finalize().into())
}

fn read_hmac_block_stream(
    data: &[u8],
    hmac_key_base: &[u8; 64],
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut pos = 0usize;
    let mut block_index = 0u64;
    let mut out = Zeroizing::new(Vec::new());

    loop {
        if block_index > MAX_STREAM_BLOCKS {
            return Err(Error::InvalidImport(
                "KDBX 4 HMAC stream has too many blocks".into(),
            ));
        }
        if pos + 36 > data.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX 4 HMAC block stream".into(),
            ));
        }
        let stored_hmac = &data[pos..pos + 32];
        let block_size_u32 = u32::from_le_bytes([
            data[pos + 32],
            data[pos + 33],
            data[pos + 34],
            data[pos + 35],
        ]);
        let block_size = block_size_u32 as usize;
        pos += 36;
        if pos + block_size > data.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX 4 HMAC block payload".into(),
            ));
        }
        if out.len().saturating_add(block_size) > max_bytes {
            return Err(Error::InvalidImport(
                "KDBX 4 ciphertext exceeds maximum allowed size".into(),
            ));
        }
        let block = &data[pos..pos + block_size];
        pos += block_size;

        let block_key = kdbx4_hmac_block_key(block_index, hmac_key_base);
        let mut mac = HmacSha256::new_from_slice(block_key.as_ref())
            .map_err(|_| Error::InvalidImport("HMAC initialization failed".into()))?;
        mac.update(&block_index.to_le_bytes());
        mac.update(&block_size_u32.to_le_bytes());
        mac.update(block);
        let expected: [u8; 32] = mac.finalize().into_bytes().into();
        if !ct_eq(&expected, stored_hmac) {
            return Err(Error::InvalidImport(
                "KDBX 4 block integrity check failed; file is corrupted or tampered".into(),
            ));
        }

        if block_size == 0 {
            if pos != data.len() {
                return Err(Error::InvalidImport(
                    "unexpected trailing bytes after KDBX 4 HMAC block stream".into(),
                ));
            }
            break;
        }
        out.extend_from_slice(block);
        block_index = block_index
            .checked_add(1)
            .ok_or_else(|| Error::InvalidImport("KDBX 4 block index overflow".into()))?;
    }

    Ok(out)
}

// -----------------------------------------------------------------------------
// KDFs: AES-KDF, Argon2d, Argon2id (VariantDictionary)
// -----------------------------------------------------------------------------

enum VariantValue {
    UInt32(u32),
    UInt64(u64),
    Bytes(Vec<u8>),
    Other,
}

fn parse_variant_dict(bytes: &[u8]) -> Result<HashMap<String, VariantValue>> {
    if bytes.len() < 2 {
        return Err(Error::InvalidImport(
            "truncated KDBX VariantDictionary".into(),
        ));
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if (version >> 8) != 0x01 {
        return Err(Error::InvalidImport(
            "unsupported KDBX VariantDictionary version".into(),
        ));
    }
    let mut pos = 2usize;
    let mut map = HashMap::new();
    let mut entries = 0usize;

    loop {
        if pos >= bytes.len() {
            return Err(Error::InvalidImport(
                "unterminated KDBX VariantDictionary".into(),
            ));
        }
        let kind = bytes[pos];
        pos += 1;
        if kind == 0 {
            break;
        }
        entries += 1;
        if entries > MAX_VARIANT_DICT_ENTRIES {
            return Err(Error::InvalidImport(
                "too many KDBX VariantDictionary entries".into(),
            ));
        }
        if pos + 4 > bytes.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX VariantDictionary key length".into(),
            ));
        }
        let name_len =
            u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        pos += 4;
        if name_len > 256 || pos + name_len + 4 > bytes.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX VariantDictionary key".into(),
            ));
        }
        let name = std::str::from_utf8(&bytes[pos..pos + name_len])
            .map_err(|_| Error::InvalidImport("invalid UTF-8 in KDBX VariantDictionary".into()))?
            .to_owned();
        pos += name_len;

        let val_len =
            u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        pos += 4;
        if val_len > MAX_HEADER_FIELD_BYTES || pos + val_len > bytes.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX VariantDictionary value".into(),
            ));
        }
        let val_bytes = &bytes[pos..pos + val_len];
        pos += val_len;

        let value = match kind {
            0x04 => VariantValue::UInt32(read_u32_le(val_bytes, "invalid VariantDict UInt32")?),
            0x05 => VariantValue::UInt64(read_u64_le(val_bytes, "invalid VariantDict UInt64")?),
            0x42 => VariantValue::Bytes(val_bytes.to_vec()),
            0x08 | 0x0C | 0x0D | 0x18 => VariantValue::Other,
            _ => {
                return Err(Error::InvalidImport(
                    "unsupported KDBX VariantDictionary type".into(),
                ));
            }
        };
        map.insert(name, value);
    }

    Ok(map)
}

fn derive_kdbx4_kdf(
    composite_key: &[u8; 32],
    dict_bytes: &[u8],
    limits: KdbxLimits,
) -> Result<Zeroizing<[u8; 32]>> {
    let dict = parse_variant_dict(dict_bytes)?;
    let uuid = match dict.get("$UUID") {
        Some(VariantValue::Bytes(b)) if b.len() == 16 => b.as_slice(),
        _ => {
            return Err(Error::InvalidImport("missing KDBX 4 KDF UUID".into()));
        }
    };

    if uuid == KDF_AES_KDBX3 || uuid == KDF_AES_KDBX4 {
        let seed = match dict.get("S") {
            Some(VariantValue::Bytes(b)) if b.len() == 32 => b.as_slice(),
            _ => {
                return Err(Error::InvalidImport("invalid KDBX 4 AES-KDF salt".into()));
            }
        };
        let rounds = match dict.get("R") {
            Some(VariantValue::UInt64(r)) => *r,
            _ => {
                return Err(Error::InvalidImport("invalid KDBX 4 AES-KDF rounds".into()));
            }
        };
        let seed_arr: [u8; 32] = seed.try_into().expect("checked 32 bytes");
        return derive_aes_kdf(composite_key, &seed_arr, rounds, limits);
    }

    let alg = if uuid == KDF_ARGON2D {
        Algorithm::Argon2d
    } else if uuid == KDF_ARGON2ID {
        Algorithm::Argon2id
    } else {
        return Err(Error::InvalidImport(
            "unsupported KDBX 4 KDF; supported KDFs are Argon2d, Argon2id, and AES-KDF".into(),
        ));
    };

    let salt = match dict.get("S") {
        Some(VariantValue::Bytes(b)) if (8..=64).contains(&b.len()) => b.as_slice(),
        _ => {
            return Err(Error::InvalidImport("invalid KDBX Argon2 salt".into()));
        }
    };
    let parallelism = match dict.get("P") {
        Some(VariantValue::UInt32(p)) => *p,
        _ => {
            return Err(Error::InvalidImport(
                "missing KDBX Argon2 parallelism".into(),
            ));
        }
    };
    let memory_bytes = match dict.get("M") {
        Some(VariantValue::UInt64(m)) => *m,
        _ => {
            return Err(Error::InvalidImport("missing KDBX Argon2 memory".into()));
        }
    };
    let iterations = match dict.get("I") {
        Some(VariantValue::UInt64(i)) => *i,
        _ => {
            return Err(Error::InvalidImport(
                "missing KDBX Argon2 iterations".into(),
            ));
        }
    };
    let version = match dict.get("V") {
        Some(VariantValue::UInt32(0x10)) => Version::V0x10,
        Some(VariantValue::UInt32(0x13)) => Version::V0x13,
        _ => {
            return Err(Error::InvalidImport(
                "unsupported KDBX Argon2 version".into(),
            ));
        }
    };
    if matches!(dict.get("K"), Some(VariantValue::Bytes(b)) if !b.is_empty())
        || matches!(dict.get("A"), Some(VariantValue::Bytes(b)) if !b.is_empty())
    {
        return Err(Error::InvalidImport(
            "KDBX Argon2 secret/associated-data parameters are not supported".into(),
        ));
    }

    if parallelism == 0 || parallelism > limits.max_argon2_parallelism {
        return Err(Error::InvalidImport(
            "KDBX Argon2 parallelism out of supported bounds".into(),
        ));
    }
    if iterations == 0 || iterations > limits.max_argon2_iterations {
        return Err(Error::InvalidImport(
            "KDBX Argon2 iterations out of supported bounds".into(),
        ));
    }
    if memory_bytes < 8192
        || memory_bytes > limits.max_argon2_memory_bytes
        || !memory_bytes.is_multiple_of(1024)
    {
        return Err(Error::InvalidImport(
            "KDBX Argon2 memory cost out of supported bounds".into(),
        ));
    }
    let m_cost_kib = u32::try_from(memory_bytes / 1024).map_err(|_| {
        Error::InvalidImport("KDBX Argon2 memory cost out of supported bounds".into())
    })?;
    let t_cost = u32::try_from(iterations).map_err(|_| {
        Error::InvalidImport("KDBX Argon2 iterations out of supported bounds".into())
    })?;
    let params = Params::new(m_cost_kib, t_cost, parallelism, Some(32))
        .map_err(|_| Error::InvalidImport("invalid KDBX Argon2 parameters".into()))?;
    let argon2 = Argon2::new(alg, version, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(composite_key, salt, &mut *out)
        .map_err(|_| Error::InvalidImport("KDBX Argon2 key derivation failed".into()))?;
    Ok(out)
}

fn derive_aes_kdf(
    composite_key: &[u8; 32],
    transform_seed: &[u8; 32],
    rounds: u64,
    limits: KdbxLimits,
) -> Result<Zeroizing<[u8; 32]>> {
    if rounds == 0 || rounds > limits.max_aes_rounds {
        return Err(Error::InvalidImport(
            "KDBX AES-KDF rounds out of supported bounds".into(),
        ));
    }
    let cipher = Aes256::new(transform_seed.into());
    let mut left = Zeroizing::new([0u8; 16]);
    let mut right = Zeroizing::new([0u8; 16]);
    left.copy_from_slice(&composite_key[..16]);
    right.copy_from_slice(&composite_key[16..32]);
    for _ in 0..rounds {
        cipher.encrypt_block((&mut *left).into());
        cipher.encrypt_block((&mut *right).into());
    }
    let mut h = Sha256::new();
    h.update(left.as_ref());
    h.update(right.as_ref());
    Ok(Zeroizing::new(h.finalize().into()))
}

fn build_master_key(master_seed: &[u8], transformed_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(master_seed);
    h.update(transformed_key);
    Zeroizing::new(h.finalize().into())
}

// -----------------------------------------------------------------------------
// Outer payload decryption (AES-256-CBC + PKCS#7, ChaCha20)
// -----------------------------------------------------------------------------

fn decrypt_outer_payload(
    cipher: OuterCipher,
    master_key: &[u8; 32],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    match cipher {
        OuterCipher::Aes256Cbc => {
            if iv.len() != 16 {
                return Err(Error::InvalidImport(
                    "invalid KDBX AES-256-CBC IV length".into(),
                ));
            }
            if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
                return Err(Error::InvalidImport(
                    "invalid KDBX AES-256-CBC ciphertext length".into(),
                ));
            }
            let aes = Aes256::new(master_key.into());
            let mut plain = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
            let mut prev = [0u8; 16];
            prev.copy_from_slice(iv);

            for chunk in ciphertext.as_chunks::<16>().0 {
                let mut block = *chunk;
                aes.decrypt_block((&mut block).into());
                for (dst, &p) in block.iter_mut().zip(prev.iter()) {
                    *dst ^= p;
                }
                plain.extend_from_slice(&block);
                prev = *chunk;
            }

            // Strict constant-time PKCS#7 padding check.
            let pad_byte = *plain.last().expect("non-empty");
            let pad_len = usize::from(pad_byte);
            if pad_len == 0 || pad_len > 16 || pad_len > plain.len() {
                return Err(Error::InvalidImport(
                    "wrong password, key file, or corrupted KDBX database".into(),
                ));
            }
            let mut bad = 0u8;
            for &b in &plain[plain.len() - pad_len..] {
                bad |= b ^ pad_byte;
            }
            if core::hint::black_box(bad) != 0 {
                return Err(Error::InvalidImport(
                    "wrong password, key file, or corrupted KDBX database".into(),
                ));
            }
            let new_len = plain.len() - pad_len;
            plain.truncate(new_len);
            Ok(plain)
        }
        OuterCipher::ChaCha20 => {
            if iv.len() != 12 {
                return Err(Error::InvalidImport(
                    "invalid KDBX ChaCha20 IV length".into(),
                ));
            }
            let nonce: &[u8; 12] = iv.try_into().expect("checked 12 bytes");
            let mut plain = Zeroizing::new(ciphertext.to_vec());
            let mut stream = ChaCha20::new(master_key.into(), nonce.into());
            stream.apply_keystream(&mut plain);
            Ok(plain)
        }
    }
}

// -----------------------------------------------------------------------------
// Bounded RFC 1952 Gzip decompression (pure Rust via miniz_oxide)
// -----------------------------------------------------------------------------

fn gunzip_bounded(data: &[u8], max_bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < 18 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 0x08 {
        return Err(Error::InvalidImport("invalid KDBX gzip header".into()));
    }
    let flg = data[3];
    if (flg & 0xE0) != 0 {
        return Err(Error::InvalidImport(
            "unsupported KDBX gzip header flags".into(),
        ));
    }
    let mut pos = 10usize;

    // FEXTRA
    if (flg & 0x04) != 0 {
        if pos + 2 > data.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX gzip extra field".into(),
            ));
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + xlen > data.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX gzip extra field".into(),
            ));
        }
        pos += xlen;
    }
    // FNAME
    if (flg & 0x08) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        if pos >= data.len() {
            return Err(Error::InvalidImport("truncated KDBX gzip filename".into()));
        }
        pos += 1;
    }
    // FCOMMENT
    if (flg & 0x10) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        if pos >= data.len() {
            return Err(Error::InvalidImport("truncated KDBX gzip comment".into()));
        }
        pos += 1;
    }
    // FHCRC
    if (flg & 0x02) != 0 {
        if pos + 2 > data.len() {
            return Err(Error::InvalidImport(
                "truncated KDBX gzip header CRC".into(),
            ));
        }
        let expected_hcrc = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let actual_hcrc = (crc32_ieee(&data[..pos]) & 0xFFFF) as u16;
        if expected_hcrc != actual_hcrc {
            return Err(Error::InvalidImport("KDBX gzip header CRC mismatch".into()));
        }
        pos += 2;
    }

    if pos + 8 > data.len() {
        return Err(Error::InvalidImport("truncated KDBX gzip trailer".into()));
    }
    let trailer_start = data.len() - 8;
    let deflate_stream = &data[pos..trailer_start];
    let expected_crc = u32::from_le_bytes([
        data[trailer_start],
        data[trailer_start + 1],
        data[trailer_start + 2],
        data[trailer_start + 3],
    ]);
    let expected_isize = u32::from_le_bytes([
        data[trailer_start + 4],
        data[trailer_start + 5],
        data[trailer_start + 6],
        data[trailer_start + 7],
    ]);

    let inflated = Zeroizing::new(
        miniz_oxide::inflate::decompress_to_vec_with_limit(deflate_stream, max_bytes).map_err(
            |err| match err.status {
                miniz_oxide::inflate::TINFLStatus::HasMoreOutput => Error::InvalidImport(
                    "decompressed KDBX payload exceeds the 64 MiB safety limit".into(),
                ),
                _ => Error::InvalidImport("corrupted KDBX compressed payload".into()),
            },
        )?,
    );

    if crc32_ieee(&inflated) != expected_crc {
        return Err(Error::InvalidImport("KDBX gzip CRC-32 mismatch".into()));
    }
    if (inflated.len() as u32) != expected_isize {
        return Err(Error::InvalidImport("KDBX gzip size mismatch".into()));
    }
    Ok(inflated)
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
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

// -----------------------------------------------------------------------------
// Inner random stream cipher (None, Salsa20/20, ChaCha20)
// -----------------------------------------------------------------------------

enum InnerStreamCipher {
    None,
    Salsa20(Salsa20Stream),
    ChaCha20(ChaCha20),
}

impl InnerStreamCipher {
    fn new(id: u32, key: Option<&[u8]>) -> Result<Self> {
        match id {
            0 => Ok(Self::None),
            2 => {
                let raw_key = key.ok_or_else(|| {
                    Error::InvalidImport("missing KDBX Salsa20 protected stream key".into())
                })?;
                let hashed: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(raw_key).into());
                Ok(Self::Salsa20(Salsa20Stream::new(
                    &hashed,
                    &SALSA20_KDBX_NONCE,
                )))
            }
            3 => {
                let raw_key = key.ok_or_else(|| {
                    Error::InvalidImport("missing KDBX ChaCha20 protected stream key".into())
                })?;
                let hashed: Zeroizing<[u8; 64]> = Zeroizing::new(Sha512::digest(raw_key).into());
                let chacha_key: &[u8; 32] = hashed[..32].try_into().expect("32 bytes");
                let chacha_nonce: &[u8; 12] = hashed[32..44].try_into().expect("12 bytes");
                Ok(Self::ChaCha20(ChaCha20::new(
                    chacha_key.into(),
                    chacha_nonce.into(),
                )))
            }
            _ => Err(Error::InvalidImport(
                "unsupported KDBX inner stream cipher".into(),
            )),
        }
    }

    pub(crate) fn apply_keystream(&mut self, buf: &mut [u8]) {
        match self {
            Self::None => {}
            Self::Salsa20(salsa) => salsa.apply_keystream(buf),
            Self::ChaCha20(chacha) => chacha.apply_keystream(buf),
        }
    }
}

/// Pure-Rust DJB Salsa20/20 stream cipher (RFC / eSTREAM specification).
pub(crate) struct Salsa20Stream {
    state: [u32; 16],
    block: [u8; 64],
    pos: usize,
}

impl Drop for Salsa20Stream {
    fn drop(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
    }
}

impl Salsa20Stream {
    pub(crate) fn new(key: &[u8; 32], nonce: &[u8; 8]) -> Self {
        let mut state = [0u32; 16];
        // "expand 32-byte k"
        state[0] = 0x6170_7865;
        state[5] = 0x3320_646E;
        state[10] = 0x7962_2D32;
        state[15] = 0x6B20_6574;

        state[1] = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        state[2] = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
        state[3] = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        state[4] = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);

        state[6] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        state[7] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
        state[8] = 0; // counter low
        state[9] = 0; // counter high

        state[11] = u32::from_le_bytes([key[16], key[17], key[18], key[19]]);
        state[12] = u32::from_le_bytes([key[20], key[21], key[22], key[23]]);
        state[13] = u32::from_le_bytes([key[24], key[25], key[26], key[27]]);
        state[14] = u32::from_le_bytes([key[28], key[29], key[30], key[31]]);

        Self {
            state,
            block: [0u8; 64],
            pos: 64,
        }
    }

    fn next_block(&mut self) {
        let mut x = self.state;
        for _ in 0..10 {
            // Column rounds
            salsa_quarter(&mut x, 0, 4, 8, 12);
            salsa_quarter(&mut x, 5, 9, 13, 1);
            salsa_quarter(&mut x, 10, 14, 2, 6);
            salsa_quarter(&mut x, 15, 3, 7, 11);
            // Row rounds
            salsa_quarter(&mut x, 0, 1, 2, 3);
            salsa_quarter(&mut x, 5, 6, 7, 4);
            salsa_quarter(&mut x, 10, 11, 8, 9);
            salsa_quarter(&mut x, 15, 12, 13, 14);
        }
        for (i, (&xi, &si)) in x.iter().zip(self.state.iter()).enumerate() {
            let word = xi.wrapping_add(si).to_le_bytes();
            self.block[i * 4..(i + 1) * 4].copy_from_slice(&word);
        }
        x.zeroize();
        // Increment 64-bit block counter (state[8], state[9]).
        let (low, carry) = self.state[8].overflowing_add(1);
        self.state[8] = low;
        if carry {
            self.state[9] = self.state[9].wrapping_add(1);
        }
        self.pos = 0;
    }

    pub(crate) fn apply_keystream(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            if self.pos >= 64 {
                self.next_block();
            }
            *byte ^= self.block[self.pos];
            self.pos += 1;
        }
    }
}

#[inline]
fn salsa_quarter(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
    x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
    x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
    x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
}

// -----------------------------------------------------------------------------
// XML <KeePassFile> traversal and OSM Item mapping
// -----------------------------------------------------------------------------

struct BinaryPool {
    kdbx4: Vec<Zeroizing<Vec<u8>>>,
    kdbx3: HashMap<String, Zeroizing<Vec<u8>>>,
}

impl BinaryPool {
    fn get(&self, id: &str) -> Option<&[u8]> {
        if let Some(bytes) = self.kdbx3.get(id) {
            return Some(bytes.as_slice());
        }
        id.parse::<usize>()
            .ok()
            .and_then(|idx| self.kdbx4.get(idx))
            .map(|bytes| bytes.as_slice())
    }
}

struct ExtractContext {
    stream: InnerStreamCipher,
    binaries: BinaryPool,
    recycle_bin_uuid: Option<Vec<u8>>,
    items: Vec<Item>,
    attachments: Vec<StagedImportAttachment>,
    total_attachment_bytes: usize,
    warnings: Vec<ImportWarning>,
    row: usize,
}

fn extract_items_from_xml(
    root: &XmlNode,
    stream: InnerStreamCipher,
    kdbx4_binaries: Vec<Zeroizing<Vec<u8>>>,
    max_decompressed_bytes: usize,
) -> Result<(Vec<Item>, Vec<StagedImportAttachment>, Vec<ImportWarning>)> {
    let mut recycle_bin_uuid: Option<Vec<u8>> = None;
    let mut kdbx3_binaries: HashMap<String, Zeroizing<Vec<u8>>> = HashMap::new();
    let mut total_kdbx3_bin_bytes = 0usize;

    if let Some(meta) = root.child("Meta") {
        let enabled = meta
            .child_text("RecycleBinEnabled")
            .map(|v| !v.trim().eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        if enabled {
            if let Some(uuid_b64) = meta.child_text("RecycleBinUUID") {
                let cleaned = strip_ascii_ws(uuid_b64);
                if let Ok(raw) = Base64::decode_vec(&cleaned) {
                    if raw.len() == 16 && raw.iter().any(|&b| b != 0) {
                        recycle_bin_uuid = Some(raw);
                    }
                }
            }
        }
        if let Some(bins) = meta.child("Binaries") {
            let pool_budget = MAX_KDBX_TOTAL_ATTACHMENT_BYTES + MAX_INNER_BINARY_FIELD_BYTES;
            for bin in &bins.children {
                if bin.name != "Binary" {
                    continue;
                }
                let Some(id) = bin.attr("ID") else {
                    continue;
                };
                let compressed = bin
                    .attr("Compressed")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
                let remaining = pool_budget.saturating_sub(total_kdbx3_bin_bytes);
                let non_ws_len = bin
                    .text
                    .bytes()
                    .filter(|b| !b.is_ascii_whitespace())
                    .count();
                if !compressed && ((non_ws_len / 4) * 3).saturating_sub(2) > remaining {
                    return Err(Error::InvalidImport(
                        "KDBX binary attachment pool exceeds maximum import size".into(),
                    ));
                }
                let cleaned = Zeroizing::new(strip_ascii_ws(&bin.text));
                let Ok(raw) = Base64::decode_vec(&cleaned) else {
                    continue;
                };
                let raw = Zeroizing::new(raw);
                let decoded = if compressed {
                    let cap = max_decompressed_bytes.min(remaining.saturating_add(1));
                    gunzip_bounded(&raw, cap)?
                } else {
                    raw
                };
                total_kdbx3_bin_bytes = total_kdbx3_bin_bytes.saturating_add(decoded.len());
                if total_kdbx3_bin_bytes > pool_budget {
                    return Err(Error::InvalidImport(
                        "KDBX binary attachment pool exceeds maximum import size".into(),
                    ));
                }
                kdbx3_binaries.insert(id.to_owned(), decoded);
            }
        }
    }

    let xml_root = root
        .child("Root")
        .ok_or_else(|| Error::InvalidImport("KDBX XML is missing the Root element".into()))?;

    let mut ctx = ExtractContext {
        stream,
        binaries: BinaryPool {
            kdbx4: kdbx4_binaries,
            kdbx3: kdbx3_binaries,
        },
        recycle_bin_uuid,
        items: Vec::new(),
        attachments: Vec::new(),
        total_attachment_bytes: 0,
        warnings: Vec::new(),
        row: 0,
    };

    let mut group_path = Vec::new();
    for child in &xml_root.children {
        if child.name == "Group" {
            walk_group(child, &mut group_path, false, true, &mut ctx)?;
        }
    }

    Ok((ctx.items, ctx.attachments, ctx.warnings))
}

/// Walks `<Group>` nodes strictly in XML document order. Even when inside the
/// Recycle Bin (`in_recycle_bin == true`), every `<Value Protected="True">` is
/// still decrypted through `ctx.stream` so the stream cipher stays synchronized
/// for all subsequent entries!
fn walk_group(
    group: &XmlNode,
    group_path: &mut Vec<String>,
    parent_in_recycle_bin: bool,
    is_top_level: bool,
    ctx: &mut ExtractContext,
) -> Result<()> {
    let mut is_recycle = parent_in_recycle_bin;
    if !is_recycle {
        if let (Some(target), Some(uuid_b64)) = (&ctx.recycle_bin_uuid, group.child_text("UUID")) {
            let cleaned = strip_ascii_ws(uuid_b64);
            if let Ok(decoded) = Base64::decode_vec(&cleaned) {
                if decoded == *target {
                    is_recycle = true;
                }
            }
        }
    }

    let name = group
        .child_text("Name")
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let pushed = !is_top_level && !name.is_empty();
    if pushed {
        group_path.push(name);
    }

    for child in &group.children {
        match child.name.as_str() {
            "Entry" => {
                walk_entry(child, group_path, is_recycle, ctx)?;
            }
            "Group" => {
                walk_group(child, group_path, is_recycle, false, ctx)?;
            }
            _ => {}
        }
    }

    if pushed {
        group_path.pop();
    }
    Ok(())
}

fn walk_entry(
    entry: &XmlNode,
    group_path: &[String],
    in_recycle_bin: bool,
    ctx: &mut ExtractContext,
) -> Result<()> {
    // Parse all fields in exact document order so protected values advance the
    // inner stream cipher in lockstep with KeePass.
    let mut title = String::new();
    let mut username = String::new();
    let mut password = Zeroizing::new(String::new());
    let mut url = String::new();
    let mut raw_extra_urls: Vec<String> = Vec::new();
    let mut notes = Zeroizing::new(String::new());
    let mut otp_uri: Option<Zeroizing<String>> = None;
    let mut time_otp_secret: Option<Zeroizing<String>> = None;
    let mut time_otp_period: Option<String> = None;
    let mut time_otp_length: Option<String> = None;
    let mut time_otp_algorithm: Option<String> = None;
    let mut totp_seed: Option<Zeroizing<String>> = None;
    let mut totp_settings: Option<String> = None;
    let mut custom_fields: BTreeMap<String, String> = BTreeMap::new();
    let mut raw_tags = Vec::new();
    let mut entry_binaries: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut entry_binary_bytes = 0usize;
    let mut had_any_binary = false;
    let mut warned_too_many_binaries = false;
    let mut warned_oversized_binary = false;
    let mut warned_total_binary_cap = false;
    let mut entry_binary_warnings: Vec<String> = Vec::new();

    for child in &entry.children {
        match child.name.as_str() {
            "String" => {
                let key = child.child_text("Key").unwrap_or("").trim();
                let value = match child.child("Value") {
                    Some(val_node) => read_value_node(val_node, &mut ctx.stream)?,
                    None => Zeroizing::new(String::new()),
                };
                if in_recycle_bin {
                    continue;
                }
                match key {
                    "Title" => title = value.to_string(),
                    "UserName" => username = value.to_string(),
                    "Password" => password = value,
                    "URL" => {
                        let candidate = value.trim();
                        if !candidate.is_empty() {
                            if url.trim().is_empty() {
                                url = candidate.to_owned();
                            } else {
                                raw_extra_urls.push(candidate.to_owned());
                            }
                        }
                    }
                    "Notes" => notes = value,
                    "otp" => {
                        let trimmed = value.trim();
                        if !trimmed.is_empty() {
                            otp_uri = Some(Zeroizing::new(trimmed.to_owned()));
                        }
                    }
                    "TimeOtp-Secret-Base32" => {
                        let trimmed = value.trim();
                        if !trimmed.is_empty() {
                            time_otp_secret = Some(Zeroizing::new(trimmed.to_owned()));
                        }
                    }
                    "TimeOtp-Period" => time_otp_period = Some(value.trim().to_owned()),
                    "TimeOtp-Length" => time_otp_length = Some(value.trim().to_owned()),
                    "TimeOtp-Algorithm" => time_otp_algorithm = Some(value.trim().to_owned()),
                    "TOTP Seed" => {
                        let trimmed = value.trim();
                        if !trimmed.is_empty() {
                            totp_seed = Some(Zeroizing::new(trimmed.to_owned()));
                        }
                    }
                    "TOTP Settings" => totp_settings = Some(value.trim().to_owned()),
                    other if is_kdbx_extra_url_key(other) && !value.trim().is_empty() => {
                        raw_extra_urls.push(value.trim().to_owned());
                    }
                    other if !other.is_empty() && !value.is_empty() => {
                        custom_fields.insert(other.to_owned(), value.to_string());
                    }
                    _ => {}
                }
            }
            "Tags" if !in_recycle_bin => {
                for part in child.text.split([';', ',']) {
                    let tag = part.trim();
                    if !tag.is_empty() {
                        raw_tags.push(tag.to_owned());
                    }
                }
            }
            "Binary" if !in_recycle_bin => {
                let filename = child.child_text("Key").unwrap_or("").trim();
                if let Some(val_node) = child.child("Value") {
                    if let Some(ref_id) = val_node.attr("Ref") {
                        if let Some(bytes) = ctx.binaries.get(ref_id.trim()) {
                            had_any_binary = true;
                            if entry_binaries.len() >= MAX_ATTACHMENTS_PER_ITEM {
                                if !warned_too_many_binaries {
                                    entry_binary_warnings.push(format!(
                                        "entry has more than {MAX_ATTACHMENTS_PER_ITEM} attachments; extra attachments skipped"
                                    ));
                                    warned_too_many_binaries = true;
                                }
                            } else if (bytes.len() as u64) > MAX_ATTACHMENT_BYTES {
                                if !warned_oversized_binary {
                                    entry_binary_warnings.push(
                                        "attachment exceeds the 10 MiB limit and was skipped"
                                            .into(),
                                    );
                                    warned_oversized_binary = true;
                                }
                            } else if ctx
                                .total_attachment_bytes
                                .saturating_add(entry_binary_bytes)
                                .saturating_add(bytes.len())
                                > MAX_KDBX_TOTAL_ATTACHMENT_BYTES
                            {
                                if !warned_total_binary_cap {
                                    entry_binary_warnings.push(
                                        "total imported attachment size exceeded the 128 MiB limit; attachment skipped"
                                            .into(),
                                    );
                                    warned_total_binary_cap = true;
                                }
                            } else {
                                entry_binary_bytes += bytes.len();
                                entry_binaries
                                    .push((filename.to_owned(), Zeroizing::new(bytes.to_vec())));
                            }
                        }
                    } else {
                        let non_ws_len = val_node
                            .text
                            .bytes()
                            .filter(|b| !b.is_ascii_whitespace())
                            .count();
                        if non_ws_len > 0 {
                            let min_decoded = ((non_ws_len / 4) * 3).saturating_sub(2);
                            if entry_binaries.len() >= MAX_ATTACHMENTS_PER_ITEM {
                                had_any_binary = true;
                                if !warned_too_many_binaries {
                                    entry_binary_warnings.push(format!(
                                        "entry has more than {MAX_ATTACHMENTS_PER_ITEM} attachments; extra attachments skipped"
                                    ));
                                    warned_too_many_binaries = true;
                                }
                            } else if (min_decoded as u64) > MAX_ATTACHMENT_BYTES {
                                had_any_binary = true;
                                if !warned_oversized_binary {
                                    entry_binary_warnings.push(
                                        "attachment exceeds the 10 MiB limit and was skipped"
                                            .into(),
                                    );
                                    warned_oversized_binary = true;
                                }
                            } else if ctx
                                .total_attachment_bytes
                                .saturating_add(entry_binary_bytes)
                                .saturating_add(min_decoded)
                                > MAX_KDBX_TOTAL_ATTACHMENT_BYTES
                            {
                                had_any_binary = true;
                                if !warned_total_binary_cap {
                                    entry_binary_warnings.push(
                                        "total imported attachment size exceeded the 128 MiB limit; attachment skipped"
                                            .into(),
                                    );
                                    warned_total_binary_cap = true;
                                }
                            } else {
                                let cleaned = Zeroizing::new(strip_ascii_ws(&val_node.text));
                                if let Ok(raw) = Base64::decode_vec(&cleaned) {
                                    let raw = Zeroizing::new(raw);
                                    had_any_binary = true;
                                    if (raw.len() as u64) > MAX_ATTACHMENT_BYTES {
                                        if !warned_oversized_binary {
                                            entry_binary_warnings.push(
                                                "attachment exceeds the 10 MiB limit and was skipped"
                                                    .into(),
                                            );
                                            warned_oversized_binary = true;
                                        }
                                    } else if ctx
                                        .total_attachment_bytes
                                        .saturating_add(entry_binary_bytes)
                                        .saturating_add(raw.len())
                                        > MAX_KDBX_TOTAL_ATTACHMENT_BYTES
                                    {
                                        if !warned_total_binary_cap {
                                            entry_binary_warnings.push(
                                                "total imported attachment size exceeded the 128 MiB limit; attachment skipped"
                                                    .into(),
                                            );
                                            warned_total_binary_cap = true;
                                        }
                                    } else {
                                        entry_binary_bytes += raw.len();
                                        entry_binaries.push((filename.to_owned(), raw));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "History" => {
                // Must still advance the inner stream cipher through any protected
                // values inside <History>, while discarding historical revisions.
                advance_protected_values(child, &mut ctx.stream)?;
            }
            _ => {}
        }
    }

    if in_recycle_bin {
        wipe_custom_fields(&mut custom_fields);
        return Ok(());
    }

    ctx.row += 1;
    let row = ctx.row;

    if !group_path.is_empty() {
        raw_tags.insert(0, group_path.join("/"));
    }
    let tags = normalize_tags(raw_tags);

    // Resolve TOTP from KeePassXC (`otp`), KeePass 2.47+ (`TimeOtp-*`), or KeeOtp (`TOTP Seed`).
    let mut totp_secret: Option<String> = None;
    let candidate_totp = resolve_kdbx_totp(
        otp_uri.as_deref().map(String::as_str),
        time_otp_secret.as_deref().map(String::as_str),
        time_otp_period.as_deref(),
        time_otp_length.as_deref(),
        time_otp_algorithm.as_deref(),
        totp_seed.as_deref().map(String::as_str),
        totp_settings.as_deref(),
    );
    if let Some(candidate) = candidate_totp {
        if validate_totp_input(&candidate).is_ok() {
            totp_secret = Some(candidate.to_string());
        } else {
            ctx.warnings.push(ImportWarning {
                row,
                message: "entry has an unsupported or invalid TOTP configuration; TOTP skipped"
                    .into(),
            });
        }
    }

    if url.trim().is_empty() && !raw_extra_urls.is_empty() {
        url = raw_extra_urls.remove(0);
    }
    let extra_urls = normalize_extra_urls(&url, raw_extra_urls);

    let has_login_fields = !username.trim().is_empty()
        || !password.is_empty()
        || !url.trim().is_empty()
        || !extra_urls.is_empty()
        || totp_secret.is_some();
    let has_any_content = has_login_fields
        || !title.trim().is_empty()
        || !notes.trim().is_empty()
        || !custom_fields.is_empty()
        || had_any_binary;

    if !has_any_content {
        ctx.warnings.push(ImportWarning {
            row,
            message: "empty entry skipped".into(),
        });
        wipe_custom_fields(&mut custom_fields);
        return Ok(());
    }

    if ctx.items.len() >= MAX_KDBX_ITEMS {
        wipe_custom_fields(&mut custom_fields);
        return Err(Error::InvalidImport(format!(
            "more than {MAX_KDBX_ITEMS} entries"
        )));
    }

    let icon_id = entry
        .child_text("IconID")
        .and_then(|s| s.trim().parse::<u32>().ok());
    let kind = if has_login_fields {
        ItemKind::Login
    } else if icon_id == Some(66)
        && custom_fields
            .keys()
            .any(|k| card::CARD_FIELDS.contains(&k.as_str()))
    {
        ItemKind::Card
    } else if icon_id == Some(43)
        && (custom_fields
            .keys()
            .any(|k| identity::IDENTITY_FIELDS.contains(&k.as_str()))
            || custom_fields.contains_key("Custom: Title"))
    {
        if let Some(prefix) = custom_fields.remove("Custom: Title") {
            custom_fields
                .entry(identity::TITLE.to_owned())
                .or_insert(prefix);
        }
        ItemKind::Identity
    } else {
        ItemKind::SecureNote
    };
    let final_title = if !title.trim().is_empty() {
        title.trim().to_owned()
    } else if !url.trim().is_empty() {
        url.trim().to_owned()
    } else if !username.trim().is_empty() {
        username.trim().to_owned()
    } else {
        format!("Untitled entry {row}")
    };

    let item_index = ctx.items.len();
    for message in entry_binary_warnings {
        ctx.warnings.push(ImportWarning { row, message });
    }
    for (staged_for_item, (raw_name, data)) in entry_binaries.into_iter().enumerate() {
        let filename = sanitize_filename(&raw_name)
            .unwrap_or_else(|_| format!("attachment-{}.bin", staged_for_item + 1));
        ctx.total_attachment_bytes += data.len();
        ctx.attachments.push(StagedImportAttachment {
            item_index,
            filename,
            data,
        });
    }

    let item = Item {
        id: new_uuid_v4(),
        title: final_title,
        kind,
        username: if kind == ItemKind::Login {
            username
        } else {
            String::new()
        },
        password: if kind == ItemKind::Login {
            password.to_string()
        } else {
            String::new()
        },
        url: if kind == ItemKind::Login {
            url
        } else {
            String::new()
        },
        notes: notes.to_string(),
        totp_secret: if kind == ItemKind::Login {
            totp_secret
        } else {
            None
        },
        custom_fields,
        tags,
        favorite: false,
        passkeys: Vec::new(),
        attachments: Vec::new(),
        ssh_key: None,
        extra_urls: if kind == ItemKind::Login {
            extra_urls
        } else {
            Vec::new()
        },
        unknown_fields: BTreeMap::new(),
    };
    ctx.items.push(item);
    Ok(())
}

/// Recognizes common KeePass ecosystem additional-URL string field names
/// (`KP2A_URL`, `KP2A_URL_*`, `Additional URL`, `Additional URL *`,
/// `URL_<digits>`, `URL <digits>`).
fn is_kdbx_extra_url_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.eq_ignore_ascii_case("KP2A_URL") || trimmed.eq_ignore_ascii_case("Additional URL") {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("KP2A_URL_") {
        return !rest.is_empty();
    }
    if let Some(rest) = upper.strip_prefix("ADDITIONAL URL ") {
        return !rest.trim().is_empty();
    }
    if let Some(rest) = upper
        .strip_prefix("URL_")
        .or_else(|| upper.strip_prefix("URL "))
    {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn read_value_node(node: &XmlNode, stream: &mut InnerStreamCipher) -> Result<Zeroizing<String>> {
    let protected = node
        .attr("Protected")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    if !protected {
        return Ok(Zeroizing::new(node.text.clone()));
    }
    let cleaned = Zeroizing::new(strip_ascii_ws(&node.text));
    if cleaned.is_empty() {
        return Ok(Zeroizing::new(String::new()));
    }
    let mut raw = Zeroizing::new(
        Base64::decode_vec(&cleaned)
            .map_err(|_| Error::InvalidImport("malformed protected KDBX value".into()))?,
    );
    stream.apply_keystream(&mut raw);
    let text = std::str::from_utf8(&raw).map_err(|_| {
        Error::InvalidImport("decrypted KDBX protected value is not valid UTF-8".into())
    })?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn advance_protected_values(node: &XmlNode, stream: &mut InnerStreamCipher) -> Result<()> {
    if node.name == "Value"
        && node
            .attr("Protected")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    {
        let _ = read_value_node(node, stream)?;
    }
    for child in &node.children {
        advance_protected_values(child, stream)?;
    }
    Ok(())
}

fn resolve_kdbx_totp(
    otp_uri: Option<&str>,
    time_otp_secret: Option<&str>,
    time_otp_period: Option<&str>,
    time_otp_length: Option<&str>,
    time_otp_algorithm: Option<&str>,
    totp_seed: Option<&str>,
    totp_settings: Option<&str>,
) -> Option<Zeroizing<String>> {
    if let Some(uri) = otp_uri {
        return Some(Zeroizing::new(uri.to_owned()));
    }
    if let Some(secret) = time_otp_secret {
        let cleaned: String = secret
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if cleaned.is_empty() {
            return None;
        }
        let period = time_otp_period
            .and_then(|p| p.parse::<u64>().ok())
            .unwrap_or(30);
        let digits = time_otp_length
            .and_then(|d| d.parse::<u32>().ok())
            .unwrap_or(6);
        let alg = match time_otp_algorithm.map(str::to_ascii_uppercase).as_deref() {
            Some("HMAC-SHA-256" | "SHA256" | "SHA-256") => "SHA256",
            Some("HMAC-SHA-512" | "SHA512" | "SHA-512") => "SHA512",
            _ => "SHA1",
        };
        if period == 30 && digits == 6 && alg == "SHA1" {
            return Some(Zeroizing::new(cleaned));
        }
        return Some(Zeroizing::new(format!(
            "otpauth://totp/KeePass?secret={cleaned}&digits={digits}&period={period}&algorithm={alg}"
        )));
    }
    if let Some(seed) = totp_seed {
        let cleaned: String = seed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if cleaned.is_empty() {
            return None;
        }
        if let Some(settings) = totp_settings {
            let mut parts = settings.split(';');
            let period = parts
                .next()
                .and_then(|p| p.trim().parse::<u64>().ok())
                .unwrap_or(30);
            let digits = parts
                .next()
                .and_then(|d| d.trim().parse::<u32>().ok())
                .unwrap_or(6);
            if period != 30 || digits != 6 {
                return Some(Zeroizing::new(format!(
                    "otpauth://totp/KeePass?secret={cleaned}&digits={digits}&period={period}"
                )));
            }
        }
        return Some(Zeroizing::new(cleaned));
    }
    None
}

// -----------------------------------------------------------------------------
// Small helpers
// -----------------------------------------------------------------------------

fn wipe_custom_fields(fields: &mut BTreeMap<String, String>) {
    for value in fields.values_mut() {
        value.zeroize();
    }
    fields.clear();
}

fn read_u32_le(bytes: &[u8], msg: &'static str) -> Result<u32> {
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| Error::InvalidImport(msg.into()))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], msg: &'static str) -> Result<u64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::InvalidImport(msg.into()))?;
    Ok(u64::from_le_bytes(arr))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

fn strip_ascii_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let pair_str = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(pair_str, 16).ok()?);
    }
    Some(out)
}

// -----------------------------------------------------------------------------
// Encrypted KeePass .kdbx v4.0 export (Issue #83)
// -----------------------------------------------------------------------------

/// Outer payload cipher for exported KDBX 4.0 databases.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KdbxCipher {
    #[default]
    ChaCha20,
    Aes256Cbc,
}

/// Configuration for [`export_kdbx`].
#[derive(Clone, Debug)]
pub struct KdbxExportOptions {
    pub cipher: KdbxCipher,
    pub database_name: String,
    pub argon2_memory_bytes: u64,
    pub argon2_iterations: u64,
    pub argon2_parallelism: u32,
    pub exported_at: u64,
}

impl Default for KdbxExportOptions {
    fn default() -> Self {
        Self {
            cipher: KdbxCipher::ChaCha20,
            database_name: "Open Secret Manager".into(),
            // 64 MiB / 3 iterations / 2 lanes: matches strong interactive KDBX 4 defaults.
            argon2_memory_bytes: 64 * 1024 * 1024,
            argon2_iterations: 3,
            argon2_parallelism: 2,
            exported_at: 0,
        }
    }
}

/// A decrypted attachment staged in memory for inclusion in a KDBX 4.0 export.
pub struct KdbxExportAttachment {
    pub item_index: usize,
    pub filename: String,
    pub data: Zeroizing<Vec<u8>>,
}

/// Non-secret summary returned after exporting a KDBX 4.0 archive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KdbxExportSummary {
    pub items: usize,
    pub logins: usize,
    pub notes: usize,
    pub cards: usize,
    pub identities: usize,
    pub attachments: usize,
    pub skipped_passkeys: usize,
    pub skipped_ssh_keys: usize,
    pub skipped_attachments: usize,
}

const MIN_EXPORT_ARGON2_MEMORY_BYTES: u64 = 64 * 1024;
const MAX_EXPORT_ARGON2_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
const KDBX4_HMAC_BLOCK_SIZE: usize = 1024 * 1024;
/// Seconds between 0001-01-01T00:00:00Z (.NET epoch used by KDBX 4) and 1970-01-01T00:00:00Z.
const KDBX4_EPOCH_OFFSET_SECS: i64 = 62_135_596_800;

/// Serializes and encrypts `items` (and optional bounded `attachments`) into a
/// valid KeePass KDBX 4.0 database (`Argon2id`, ChaCha20 or AES-256-CBC outer
/// cipher, ChaCha20 inner protected stream cipher, Gzip XML payload, and
/// `HmacBlockStream`).
pub fn export_kdbx(
    items: &[Item],
    attachments: &[KdbxExportAttachment],
    password: &str,
    keyfile: Option<&[u8]>,
    options: &KdbxExportOptions,
) -> Result<(Zeroizing<Vec<u8>>, KdbxExportSummary)> {
    if password.is_empty() && keyfile.is_none() {
        return Err(Error::InvalidItem(
            "enter a password or choose a key file for the KeePass export".into(),
        ));
    }
    if let Some(kf) = keyfile {
        if kf.is_empty() {
            return Err(Error::InvalidItem("the chosen key file is empty".into()));
        }
        if kf.len() > MAX_KEYFILE_BYTES {
            return Err(Error::InvalidItem(
                "key file exceeds the 1 MiB limit".into(),
            ));
        }
    }
    if options.argon2_memory_bytes < MIN_EXPORT_ARGON2_MEMORY_BYTES
        || options.argon2_memory_bytes > MAX_EXPORT_ARGON2_MEMORY_BYTES
        || !options.argon2_memory_bytes.is_multiple_of(1024)
    {
        return Err(Error::InvalidItem(
            "invalid KDBX Argon2id memory parameter".into(),
        ));
    }
    if options.argon2_iterations == 0 || options.argon2_iterations > 100 {
        return Err(Error::InvalidItem(
            "invalid KDBX Argon2id iterations parameter".into(),
        ));
    }
    if options.argon2_parallelism == 0 || options.argon2_parallelism > 16 {
        return Err(Error::InvalidItem(
            "invalid KDBX Argon2id parallelism parameter".into(),
        ));
    }

    let composite_key = build_composite_key(password, keyfile)?;
    let master_seed: Zeroizing<[u8; 32]> = Zeroizing::new(random_array());
    let kdf_salt: [u8; 32] = random_array();
    let inner_stream_key: Zeroizing<[u8; 32]> = Zeroizing::new(random_array());
    let iv: Vec<u8> = match options.cipher {
        KdbxCipher::ChaCha20 => random_array::<12>().to_vec(),
        KdbxCipher::Aes256Cbc => random_array::<16>().to_vec(),
    };

    // Build KDBX 4.0 outer header.
    let kdf_dict = encode_variant_dict(&[
        ("$UUID", 0x42, &KDF_ARGON2ID),
        ("S", 0x42, &kdf_salt),
        ("P", 0x04, &options.argon2_parallelism.to_le_bytes()),
        ("M", 0x05, &options.argon2_memory_bytes.to_le_bytes()),
        ("I", 0x05, &options.argon2_iterations.to_le_bytes()),
        ("V", 0x04, &0x13u32.to_le_bytes()),
    ]);

    let mut header = Vec::with_capacity(256);
    header.extend_from_slice(&KDBX_SIG1);
    header.extend_from_slice(&KDBX_SIG2);
    header.extend_from_slice(&0u16.to_le_bytes()); // minor = 0
    header.extend_from_slice(&4u16.to_le_bytes()); // major = 4

    push_tlv4(
        &mut header,
        2,
        match options.cipher {
            KdbxCipher::ChaCha20 => &CIPHER_CHACHA20,
            KdbxCipher::Aes256Cbc => &CIPHER_AES256_CBC,
        },
    );
    push_tlv4(&mut header, 3, &1u32.to_le_bytes()); // CompressionFlags = GZip
    push_tlv4(&mut header, 4, master_seed.as_slice());
    push_tlv4(&mut header, 7, &iv);
    push_tlv4(&mut header, 11, &kdf_dict);
    push_tlv4(&mut header, 0, b"\r\n\r\n");

    // Derive KDF transformed key, master encryption key, and HMAC key base.
    let m_kib = u32::try_from(options.argon2_memory_bytes / 1024)
        .map_err(|_| Error::InvalidItem("KDBX Argon2id memory parameter overflow".into()))?;
    let t_cost = u32::try_from(options.argon2_iterations)
        .map_err(|_| Error::InvalidItem("KDBX Argon2id iterations overflow".into()))?;
    let params = Params::new(m_kib, t_cost, options.argon2_parallelism, Some(32))
        .map_err(|_| Error::InvalidItem("invalid KDBX Argon2id parameters".into()))?;
    let mut transformed = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(composite_key.as_slice(), &kdf_salt, transformed.as_mut())
        .map_err(|_| Error::Crypto)?;

    let master_key = build_master_key(master_seed.as_slice(), &transformed);
    let mut hmac_base_hasher = Sha512::new();
    hmac_base_hasher.update(master_seed.as_slice());
    hmac_base_hasher.update(transformed.as_slice());
    hmac_base_hasher.update([0x01u8]);
    let hmac_key_base: Zeroizing<[u8; 64]> = Zeroizing::new(hmac_base_hasher.finalize().into());

    let header_sha256: [u8; 32] = Sha256::digest(&header).into();
    let header_hmac_key = kdbx4_hmac_block_key(u64::MAX, &hmac_key_base);
    let mut header_mac =
        HmacSha256::new_from_slice(header_hmac_key.as_slice()).map_err(|_| Error::Crypto)?;
    header_mac.update(&header);
    let header_hmac: [u8; 32] = header_mac.finalize().into_bytes().into();

    // Stage bounded attachments into the KDBX 4 inner header binary pool.
    let mut summary = KdbxExportSummary::default();
    let mut per_item_refs: HashMap<usize, Vec<(String, usize)>> = HashMap::new();
    let mut pool_entries: Vec<&[u8]> = Vec::new();
    let mut total_attachment_bytes = 0usize;

    for att in attachments {
        if att.item_index >= items.len() {
            summary.skipped_attachments += 1;
            continue;
        }
        if (att.data.len() as u64) > MAX_ATTACHMENT_BYTES {
            summary.skipped_attachments += 1;
            continue;
        }
        let item_list = per_item_refs.entry(att.item_index).or_default();
        if item_list.len() >= MAX_ATTACHMENTS_PER_ITEM {
            summary.skipped_attachments += 1;
            continue;
        }
        if total_attachment_bytes
            .checked_add(att.data.len())
            .is_none_or(|sum| sum > MAX_KDBX_TOTAL_ATTACHMENT_BYTES)
        {
            summary.skipped_attachments += 1;
            continue;
        }
        let ref_idx = pool_entries.len();
        pool_entries.push(att.data.as_slice());
        total_attachment_bytes += att.data.len();
        let name = sanitize_filename(&att.filename)
            .unwrap_or_else(|_| format!("attachment-{}.bin", ref_idx + 1));
        item_list.push((name, ref_idx));
        summary.attachments += 1;
    }

    // Build KDBX 4 inner header + XML document in exact protected-stream order.
    let mut inner_plain = Zeroizing::new(Vec::new());
    push_tlv4(&mut inner_plain, 1, &3u32.to_le_bytes()); // ChaCha20 inner stream
    push_tlv4(&mut inner_plain, 2, inner_stream_key.as_slice());
    for bin in &pool_entries {
        let mut entry = Zeroizing::new(Vec::with_capacity(1 + bin.len()));
        entry.push(0x01); // memory-protected flag
        entry.extend_from_slice(bin);
        push_tlv4(&mut inner_plain, 3, entry.as_slice());
    }
    push_tlv4(&mut inner_plain, 0, &[]);

    let mut inner_stream = InnerStreamCipher::new(3, Some(inner_stream_key.as_slice()))?;
    let xml = build_kdbx4_xml(
        items,
        &per_item_refs,
        options,
        &mut inner_stream,
        &mut summary,
    );
    inner_plain.extend_from_slice(xml.as_bytes());
    drop(xml);

    // Gzip-compress inner header + XML and encrypt outer payload.
    let compressed = gzip_compress_zeroizing(&inner_plain);
    drop(inner_plain);

    let ciphertext = encrypt_outer_payload(options.cipher, &master_key, &iv, &compressed)?;
    drop(compressed);

    // Assemble final KDBX 4.0 file: outer header + SHA-256 + HMAC + HmacBlockStream.
    let mut out = Zeroizing::new(Vec::with_capacity(
        header.len() + 64 + ciphertext.len() + 128,
    ));
    out.extend_from_slice(&header);
    out.extend_from_slice(&header_sha256);
    out.extend_from_slice(&header_hmac);

    let mut block_index = 0u64;
    for chunk in ciphertext.chunks(KDBX4_HMAC_BLOCK_SIZE) {
        append_hmac_block(&mut out, &hmac_key_base, block_index, chunk)?;
        block_index = block_index
            .checked_add(1)
            .ok_or_else(|| Error::InvalidItem("KDBX export too large".into()))?;
    }
    // Terminator block (length 0).
    append_hmac_block(&mut out, &hmac_key_base, block_index, &[])?;

    Ok((out, summary))
}

fn push_tlv4(buf: &mut Vec<u8>, id: u8, data: &[u8]) {
    buf.push(id);
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

fn encode_variant_dict(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0100u16.to_le_bytes());
    for (name, ty, val) in entries {
        out.push(*ty);
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(val.len() as u32).to_le_bytes());
        out.extend_from_slice(val);
    }
    out.push(0x00);
    out
}

fn append_hmac_block(
    out: &mut Vec<u8>,
    hmac_key_base: &[u8; 64],
    block_index: u64,
    chunk: &[u8],
) -> Result<()> {
    let len_u32 = u32::try_from(chunk.len())
        .map_err(|_| Error::InvalidItem("KDBX block exceeds 4 GiB".into()))?;
    let block_key = kdbx4_hmac_block_key(block_index, hmac_key_base);
    let mut mac = HmacSha256::new_from_slice(block_key.as_slice()).map_err(|_| Error::Crypto)?;
    mac.update(&block_index.to_le_bytes());
    mac.update(&len_u32.to_le_bytes());
    mac.update(chunk);
    let digest: [u8; 32] = mac.finalize().into_bytes().into();
    out.extend_from_slice(&digest);
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(chunk);
    Ok(())
}

fn encrypt_outer_payload(
    cipher: KdbxCipher,
    master_key: &[u8; 32],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    match cipher {
        KdbxCipher::ChaCha20 => {
            let nonce: &[u8; 12] = iv.try_into().map_err(|_| Error::Crypto)?;
            let mut ct = Zeroizing::new(plaintext.to_vec());
            ChaCha20::new(master_key.into(), nonce.into()).apply_keystream(&mut ct);
            Ok(ct)
        }
        KdbxCipher::Aes256Cbc => {
            let iv_arr: &[u8; 16] = iv.try_into().map_err(|_| Error::Crypto)?;
            let aes = Aes256::new(master_key.into());
            let pad = 16 - (plaintext.len() % 16);
            let mut padded = Zeroizing::new(Vec::with_capacity(plaintext.len() + pad));
            padded.extend_from_slice(plaintext);
            padded.extend(std::iter::repeat_n(pad as u8, pad));
            let mut out = Zeroizing::new(Vec::with_capacity(padded.len()));
            let mut prev = *iv_arr;
            for chunk in padded.as_chunks::<16>().0 {
                let mut block = [0u8; 16];
                for i in 0..16 {
                    block[i] = chunk[i] ^ prev[i];
                }
                aes.encrypt_block((&mut block).into());
                out.extend_from_slice(&block);
                prev = block;
            }
            Ok(out)
        }
    }
}

fn gzip_compress_zeroizing(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let deflated = Zeroizing::new(miniz_oxide::deflate::compress_to_vec(data, 6));
    let mut out = Zeroizing::new(Vec::with_capacity(18 + deflated.len()));
    // RFC 1952 Gzip header (deflate, no flags, mtime 0, OS unknown).
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
    out.extend_from_slice(&deflated);
    let crc = crc32_ieee(data);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn kdbx4_timestamp_b64(unix_secs: u64) -> String {
    let ticks = (unix_secs as i64).saturating_add(KDBX4_EPOCH_OFFSET_SECS);
    Base64::encode_string(&ticks.to_le_bytes())
}

fn kdbx_uuid_b64(item_id: &str) -> String {
    let hex_only: String = item_id.chars().filter(|c| *c != '-').collect();
    if hex_only.len() == 32 {
        if let Some(bytes) = decode_hex(&hex_only) {
            if bytes.len() == 16 {
                return Base64::encode_string(&bytes);
            }
        }
    }
    let fallback: [u8; 16] = random_array();
    Base64::encode_string(&fallback)
}

/// Escapes XML text and strips code points disallowed by XML 1.0 (control
/// characters other than `\t`, `\n`, `\r`, plus U+FFFE / U+FFFF).
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 || c == '\u{FFFE}' || c == '\u{FFFF}' => {}
            c => out.push(c),
        }
    }
    out
}

fn protect_xml_value(stream: &mut InnerStreamCipher, plaintext: &str) -> String {
    if plaintext.is_empty() {
        return String::new();
    }
    let mut buf = Zeroizing::new(plaintext.as_bytes().to_vec());
    stream.apply_keystream(&mut buf);
    Base64::encode_string(&buf)
}

fn push_plain_string(xml: &mut String, key: &str, value: &str) {
    xml.push_str("<String><Key>");
    xml.push_str(&escape_xml(key));
    xml.push_str("</Key><Value>");
    xml.push_str(&escape_xml(value));
    xml.push_str("</Value></String>");
}

fn push_protected_string(xml: &mut String, stream: &mut InnerStreamCipher, key: &str, value: &str) {
    xml.push_str("<String><Key>");
    xml.push_str(&escape_xml(key));
    xml.push_str("</Key><Value Protected=\"True\">");
    let protected = protect_xml_value(stream, value);
    xml.push_str(&protected);
    xml.push_str("</Value></String>");
}

fn is_kdbx_protected_custom_field(kind: ItemKind, key: &str) -> bool {
    match kind {
        ItemKind::Card => !matches!(
            key,
            card::CARDHOLDER | card::EXPIRY_MONTH | card::EXPIRY_YEAR | card::BRAND
        ),
        ItemKind::Identity => !matches!(
            key,
            identity::TITLE
                | identity::FIRST_NAME
                | identity::MIDDLE_NAME
                | identity::LAST_NAME
                | identity::COMPANY
                | identity::EMAIL
                | identity::PHONE
                | identity::ADDRESS_1
                | identity::ADDRESS_2
                | identity::ADDRESS_3
                | identity::CITY
                | identity::STATE
                | identity::POSTAL_CODE
                | identity::COUNTRY
        ),
        ItemKind::Login | ItemKind::SecureNote => true,
    }
}

fn format_kdbx_totp_uri(raw: &str, title: &str, username: &str) -> Zeroizing<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("otpauth://") {
        return Zeroizing::new(trimmed.to_owned());
    }
    let Ok(cfg) = parse_totp(trimmed) else {
        return Zeroizing::new(trimmed.to_owned());
    };
    let secret: String = cfg
        .secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let label_raw = if !title.trim().is_empty() && !username.trim().is_empty() {
        format!("{}:{}", title.trim(), username.trim())
    } else if !title.trim().is_empty() {
        title.trim().to_owned()
    } else {
        "Account".to_owned()
    };
    let encoded_label = percent_encode_uri_segment(&label_raw);
    let alg = match cfg.algorithm {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
        TotpAlgorithm::Sha512 => "SHA512",
    };
    Zeroizing::new(format!(
        "otpauth://totp/{encoded_label}?secret={secret}&digits={}&period={}&algorithm={alg}",
        cfg.digits, cfg.period
    ))
}

fn percent_encode_uri_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(
                char::from_digit(u32::from(byte >> 4), 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
            out.push(
                char::from_digit(u32::from(byte & 0x0f), 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
        }
    }
    out
}

fn build_kdbx4_xml(
    items: &[Item],
    per_item_refs: &HashMap<usize, Vec<(String, usize)>>,
    options: &KdbxExportOptions,
    stream: &mut InnerStreamCipher,
    summary: &mut KdbxExportSummary,
) -> Zeroizing<String> {
    let db_name = if options.database_name.trim().is_empty() {
        "Open Secret Manager"
    } else {
        options.database_name.trim()
    };
    let ts_b64 = kdbx4_timestamp_b64(options.exported_at);
    let root_uuid = Base64::encode_string(&random_array::<16>());

    let mut xml = Zeroizing::new(String::with_capacity(4096 + items.len() * 512));
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>");
    xml.push_str("<KeePassFile><Meta>");
    xml.push_str("<Generator>Open Secret Manager</Generator>");
    xml.push_str("<DatabaseName>");
    xml.push_str(&escape_xml(db_name));
    xml.push_str("</DatabaseName>");
    xml.push_str("<DatabaseNameChanged>");
    xml.push_str(&ts_b64);
    xml.push_str("</DatabaseNameChanged>");
    xml.push_str("<RecycleBinEnabled>False</RecycleBinEnabled>");
    xml.push_str("<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes></MemoryProtection>");
    xml.push_str("</Meta><Root><Group>");
    xml.push_str("<UUID>");
    xml.push_str(&root_uuid);
    xml.push_str("</UUID>");
    xml.push_str("<Name>");
    xml.push_str(&escape_xml(db_name));
    xml.push_str("</Name>");
    xml.push_str("<Times><CreationTime>");
    xml.push_str(&ts_b64);
    xml.push_str("</CreationTime><LastModificationTime>");
    xml.push_str(&ts_b64);
    xml.push_str("</LastModificationTime><LastAccessTime>");
    xml.push_str(&ts_b64);
    xml.push_str("</LastAccessTime><Expires>False</Expires></Times>");

    for (index, item) in items.iter().enumerate() {
        summary.items += 1;
        match item.kind {
            ItemKind::Login => summary.logins += 1,
            ItemKind::SecureNote => summary.notes += 1,
            ItemKind::Card => summary.cards += 1,
            ItemKind::Identity => summary.identities += 1,
        }
        summary.skipped_passkeys += item.passkeys.len();
        if item.ssh_key.is_some() {
            summary.skipped_ssh_keys += 1;
        }

        let icon_id = match item.kind {
            ItemKind::Login => 0,
            ItemKind::SecureNote => 48,
            ItemKind::Card => 66,
            ItemKind::Identity => 43,
        };

        xml.push_str("<Entry><UUID>");
        xml.push_str(&kdbx_uuid_b64(&item.id));
        xml.push_str("</UUID><IconID>");
        xml.push_str(&icon_id.to_string());
        xml.push_str("</IconID><Times><CreationTime>");
        xml.push_str(&ts_b64);
        xml.push_str("</CreationTime><LastModificationTime>");
        xml.push_str(&ts_b64);
        xml.push_str("</LastModificationTime><LastAccessTime>");
        xml.push_str(&ts_b64);
        xml.push_str("</LastAccessTime><Expires>False</Expires></Times>");

        push_plain_string(&mut xml, "Title", &item.title);
        if item.kind == ItemKind::Login {
            push_plain_string(&mut xml, "UserName", &item.username);
            push_protected_string(&mut xml, stream, "Password", &item.password);
            push_plain_string(&mut xml, "URL", &item.url);
            for (url_idx, extra_url) in item.extra_urls.iter().enumerate() {
                if !extra_url.trim().is_empty() {
                    push_plain_string(
                        &mut xml,
                        &format!("KP2A_URL_{}", url_idx + 1),
                        extra_url.trim(),
                    );
                }
            }
            if let Some(totp_raw) = item
                .totp_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let uri = format_kdbx_totp_uri(totp_raw, &item.title, &item.username);
                push_protected_string(&mut xml, stream, "otp", &uri);
            }
        }
        push_plain_string(&mut xml, "Notes", &item.notes);

        for (raw_key, raw_val) in &item.custom_fields {
            let trimmed_key = raw_key.trim();
            if trimmed_key.is_empty() || raw_val.is_empty() {
                continue;
            }
            let safe_key: std::borrow::Cow<'_, str> = if matches!(
                trimmed_key,
                "Title" | "UserName" | "Password" | "URL" | "Notes" | "otp"
            ) || is_kdbx_extra_url_key(trimmed_key)
            {
                std::borrow::Cow::Owned(format!("Custom: {trimmed_key}"))
            } else {
                std::borrow::Cow::Borrowed(trimmed_key)
            };
            if is_kdbx_protected_custom_field(item.kind, trimmed_key) {
                push_protected_string(&mut xml, stream, &safe_key, raw_val);
            } else {
                push_plain_string(&mut xml, &safe_key, raw_val);
            }
        }

        let clean_tags: Vec<String> = item
            .tags
            .iter()
            .map(|t| t.trim().replace([';', ','], " "))
            .filter(|t| !t.is_empty())
            .collect();
        if !clean_tags.is_empty() {
            xml.push_str("<Tags>");
            xml.push_str(&escape_xml(&clean_tags.join(";")));
            xml.push_str("</Tags>");
        }

        if let Some(att_refs) = per_item_refs.get(&index) {
            for (filename, pool_idx) in att_refs {
                xml.push_str("<Binary><Key>");
                xml.push_str(&escape_xml(filename));
                xml.push_str("</Key><Value Ref=\"");
                xml.push_str(&pool_idx.to_string());
                xml.push_str("\" /></Binary>");
            }
        }

        xml.push_str("</Entry>");
    }

    xml.push_str("</Group></Root></KeePassFile>");
    xml
}
