// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Unit, fixture, adversarial, and end-to-end vault tests for direct encrypted
//! KeePass `.kdbx` (v3.1 / v4.x) import (Issue #57).

use std::path::PathBuf;

use aes::{
    cipher::{BlockCipherEncrypt, KeyInit},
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

use crate::{
    card, export_kdbx, identity, is_kdbx_bytes, preview_kdbx_import,
    preview_kdbx_import_with_limits, totp_code, Item, ItemKind, KdbxCipher, KdbxExportAttachment,
    KdbxExportOptions, KdbxLimits, SshKey, SshKeyAlgorithm,
};

type HmacSha256 = Hmac<Sha256>;

const CIPHER_AES256_CBC: [u8; 16] = [
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
];
const CIPHER_CHACHA20: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0x39, 0xB5, 0x67, 0x28, 0x96, 0xDD, 0xE5, 0xB3, 0xE8,
];
const KDF_ARGON2D: [u8; 16] = [
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];
const SALSA20_KDBX_NONCE: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("kdbx")
        .join(name)
}

// -----------------------------------------------------------------------------
// Reference test builders (gzip, AES-CBC, KDBX 3.1, KDBX 4.0)
// -----------------------------------------------------------------------------

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(data, 6);
    let mut out = Vec::with_capacity(18 + deflated.len());
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
    out.extend_from_slice(&deflated);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc = !crc;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let aes = Aes256::new(key.into());
    let pad = 16 - (plain.len() % 16);
    let mut padded = plain.to_vec();
    padded.extend(std::iter::repeat_n(pad as u8, pad));
    let mut out = Vec::with_capacity(padded.len());
    let mut prev = *iv;
    for chunk in padded.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        aes.encrypt_block((&mut block).into());
        out.extend_from_slice(&block);
        prev = block;
    }
    out
}

fn salsa20_xor(key: &[u8; 32], nonce: &[u8; 8], offset_bytes: &mut usize, data: &mut [u8]) {
    fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
        x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
        x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
        x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
    }
    fn block_at(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> [u8; 64] {
        let mut s = [0u32; 16];
        s[0] = 0x6170_7865;
        s[5] = 0x3320_646E;
        s[10] = 0x7962_2D32;
        s[15] = 0x6B20_6574;
        for i in 0..4 {
            s[1 + i] = u32::from_le_bytes(key[i * 4..(i + 1) * 4].try_into().unwrap());
            s[11 + i] = u32::from_le_bytes(key[16 + i * 4..20 + i * 4].try_into().unwrap());
        }
        s[6] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
        s[7] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
        s[8] = counter as u32;
        s[9] = (counter >> 32) as u32;
        let mut x = s;
        for _ in 0..10 {
            qr(&mut x, 0, 4, 8, 12);
            qr(&mut x, 5, 9, 13, 1);
            qr(&mut x, 10, 14, 2, 6);
            qr(&mut x, 15, 3, 7, 11);
            qr(&mut x, 0, 1, 2, 3);
            qr(&mut x, 5, 6, 7, 4);
            qr(&mut x, 10, 11, 8, 9);
            qr(&mut x, 15, 12, 13, 14);
        }
        let mut out = [0u8; 64];
        for i in 0..16 {
            out[i * 4..(i + 1) * 4].copy_from_slice(&x[i].wrapping_add(s[i]).to_le_bytes());
        }
        out
    }
    for byte in data.iter_mut() {
        let blk = block_at(key, nonce, (*offset_bytes / 64) as u64);
        *byte ^= blk[*offset_bytes % 64];
        *offset_bytes += 1;
    }
}

fn protect_salsa20(key_raw: &[u8], offset: &mut usize, plaintext: &str) -> String {
    let key: [u8; 32] = Sha256::digest(key_raw).into();
    let mut buf = plaintext.as_bytes().to_vec();
    salsa20_xor(&key, &SALSA20_KDBX_NONCE, offset, &mut buf);
    Base64::encode_string(&buf)
}

fn protect_chacha20(stream: &mut ChaCha20, plaintext: &str) -> String {
    let mut buf = plaintext.as_bytes().to_vec();
    stream.apply_keystream(&mut buf);
    Base64::encode_string(&buf)
}

fn build_variant_dict(entries: &[(&str, u8, Vec<u8>)]) -> Vec<u8> {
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

fn build_kdbx3_sample(
    password: &str,
    rounds: u64,
    compress: bool,
    xml_body_fn: impl FnOnce([u8; 32]) -> String,
) -> Vec<u8> {
    let master_seed = [0x11u8; 32];
    let transform_seed = [0x22u8; 32];
    let iv = [0x33u8; 16];
    let protected_key = [0x44u8; 32];
    let stream_start = [0x55u8; 32];

    let mut header = Vec::new();
    header.extend_from_slice(&[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5]);
    header.extend_from_slice(&1u16.to_le_bytes()); // minor = 1
    header.extend_from_slice(&3u16.to_le_bytes()); // major = 3

    let push3 = |buf: &mut Vec<u8>, id: u8, data: &[u8]| {
        buf.push(id);
        buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
        buf.extend_from_slice(data);
    };
    push3(&mut header, 2, &CIPHER_AES256_CBC);
    push3(&mut header, 3, &(u32::from(compress)).to_le_bytes());
    push3(&mut header, 4, &master_seed);
    push3(&mut header, 5, &transform_seed);
    push3(&mut header, 6, &rounds.to_le_bytes());
    push3(&mut header, 7, &iv);
    push3(&mut header, 8, &protected_key);
    push3(&mut header, 9, &stream_start);
    push3(&mut header, 10, &2u32.to_le_bytes()); // Salsa20
    push3(&mut header, 0, b"\r\n\r\n");

    let header_hash: [u8; 32] = Sha256::digest(&header).into();
    let xml = xml_body_fn(header_hash);

    let payload = if compress {
        gzip_compress(xml.as_bytes())
    } else {
        xml.into_bytes()
    };

    // StreamStartBytes + HashedBlockStream
    let mut inner = Vec::new();
    inner.extend_from_slice(&stream_start);
    // Block 0
    inner.extend_from_slice(&0u32.to_le_bytes());
    let blk_hash: [u8; 32] = Sha256::digest(&payload).into();
    inner.extend_from_slice(&blk_hash);
    inner.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    inner.extend_from_slice(&payload);
    // Terminator block 1
    inner.extend_from_slice(&1u32.to_le_bytes());
    inner.extend_from_slice(&[0u8; 32]);
    inner.extend_from_slice(&0u32.to_le_bytes());

    let composite: [u8; 32] = Sha256::digest(Sha256::digest(password.as_bytes())).into();
    let aes = Aes256::new((&transform_seed).into());
    let mut left: [u8; 16] = composite[..16].try_into().unwrap();
    let mut right: [u8; 16] = composite[16..32].try_into().unwrap();
    for _ in 0..rounds {
        aes.encrypt_block((&mut left).into());
        aes.encrypt_block((&mut right).into());
    }
    let mut th = Sha256::new();
    th.update(left);
    th.update(right);
    let transformed: [u8; 32] = th.finalize().into();

    let mut mh = Sha256::new();
    mh.update(master_seed);
    mh.update(transformed);
    let master_key: [u8; 32] = mh.finalize().into();

    let ciphertext = aes256_cbc_encrypt(&master_key, &iv, &inner);
    let mut file = header;
    file.extend_from_slice(&ciphertext);
    file
}

#[allow(clippy::too_many_arguments)]
fn build_kdbx4_sample(
    password: &str,
    keyfile_32: Option<&[u8; 32]>,
    argon2_alg: Algorithm,
    use_chacha_outer: bool,
    compress: bool,
    memory_bytes: u64,
    iterations: u64,
    parallelism: u32,
    inner_binaries: &[&[u8]],
    xml: &str,
    inner_stream_key: &[u8; 32],
) -> Vec<u8> {
    let master_seed = [0xA1u8; 32];
    let kdf_salt = [0xB2u8; 32];
    let iv: Vec<u8> = if use_chacha_outer {
        vec![0xC3u8; 12]
    } else {
        vec![0xC3u8; 16]
    };

    let kdf_uuid = match argon2_alg {
        Algorithm::Argon2d => KDF_ARGON2D,
        Algorithm::Argon2id => KDF_ARGON2ID,
        _ => unreachable!(),
    };
    let kdf_dict = build_variant_dict(&[
        ("$UUID", 0x42, kdf_uuid.to_vec()),
        ("S", 0x42, kdf_salt.to_vec()),
        ("P", 0x04, parallelism.to_le_bytes().to_vec()),
        ("M", 0x05, memory_bytes.to_le_bytes().to_vec()),
        ("I", 0x05, iterations.to_le_bytes().to_vec()),
        ("V", 0x04, 0x13u32.to_le_bytes().to_vec()),
    ]);

    let mut header = Vec::new();
    header.extend_from_slice(&[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5]);
    header.extend_from_slice(&0u16.to_le_bytes()); // minor = 0
    header.extend_from_slice(&4u16.to_le_bytes()); // major = 4

    let push4 = |buf: &mut Vec<u8>, id: u8, data: &[u8]| {
        buf.push(id);
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(data);
    };
    push4(
        &mut header,
        2,
        if use_chacha_outer {
            &CIPHER_CHACHA20
        } else {
            &CIPHER_AES256_CBC
        },
    );
    push4(&mut header, 3, &(u32::from(compress)).to_le_bytes());
    push4(&mut header, 4, &master_seed);
    push4(&mut header, 7, &iv);
    push4(&mut header, 11, &kdf_dict);
    push4(&mut header, 0, b"\r\n\r\n");

    let mut ch = Sha256::new();
    if !password.is_empty() {
        ch.update(Sha256::digest(password.as_bytes()));
    }
    if let Some(kf) = keyfile_32 {
        ch.update(kf);
    }
    let composite: [u8; 32] = ch.finalize().into();

    let params = Params::new(
        (memory_bytes / 1024) as u32,
        iterations as u32,
        parallelism,
        Some(32),
    )
    .unwrap();
    let mut transformed = [0u8; 32];
    Argon2::new(argon2_alg, Version::V0x13, params)
        .hash_password_into(&composite, &kdf_salt, &mut transformed)
        .unwrap();

    let mut mh = Sha256::new();
    mh.update(master_seed);
    mh.update(transformed);
    let master_key: [u8; 32] = mh.finalize().into();

    let mut bh = Sha512::new();
    bh.update(master_seed);
    bh.update(transformed);
    bh.update([0x01u8]);
    let hmac_key_base: [u8; 64] = bh.finalize().into();

    let block_key = |idx: u64| -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(idx.to_le_bytes());
        h.update(hmac_key_base);
        h.finalize().into()
    };

    let header_sha: [u8; 32] = Sha256::digest(&header).into();
    let mut hmac = HmacSha256::new_from_slice(&block_key(u64::MAX)).unwrap();
    hmac.update(&header);
    let header_hmac: [u8; 32] = hmac.finalize().into_bytes().into();

    // Inner Header + XML
    let mut inner_plain = Vec::new();
    push4(&mut inner_plain, 1, &3u32.to_le_bytes()); // ChaCha20 inner stream
    push4(&mut inner_plain, 2, inner_stream_key);
    for bin in inner_binaries {
        let mut entry = Vec::with_capacity(1 + bin.len());
        entry.push(0x01); // memory-protected flag
        entry.extend_from_slice(bin);
        push4(&mut inner_plain, 3, &entry);
    }
    push4(&mut inner_plain, 0, &[]);
    inner_plain.extend_from_slice(xml.as_bytes());

    let pre_encrypt = if compress {
        gzip_compress(&inner_plain)
    } else {
        inner_plain
    };

    let ciphertext = if use_chacha_outer {
        let nonce: [u8; 12] = iv.as_slice().try_into().unwrap();
        let mut ct = pre_encrypt;
        ChaCha20::new((&master_key).into(), (&nonce).into()).apply_keystream(&mut ct);
        ct
    } else {
        let iv_arr: [u8; 16] = iv.as_slice().try_into().unwrap();
        aes256_cbc_encrypt(&master_key, &iv_arr, &pre_encrypt)
    };

    let mut out = header;
    out.extend_from_slice(&header_sha);
    out.extend_from_slice(&header_hmac);

    // HmacBlockStream: block 0 (ciphertext) + block 1 (terminator)
    for (idx, chunk) in [(0u64, ciphertext.as_slice()), (1u64, &[][..])] {
        let len_u32 = chunk.len() as u32;
        let mut m = HmacSha256::new_from_slice(&block_key(idx)).unwrap();
        m.update(&idx.to_le_bytes());
        m.update(&len_u32.to_le_bytes());
        m.update(chunk);
        let mac: [u8; 32] = m.finalize().into_bytes().into();
        out.extend_from_slice(&mac);
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

fn generate_v3_fixture() -> Vec<u8> {
    let protected_key = [0x44u8; 32];
    let mut off = 0usize;
    let recycle_uuid_b64 = Base64::encode_string(&[0xEEu8; 16]);
    let att_gzip = Base64::encode_string(&gzip_compress(b"kdbx3 recovery codes: 1111-2222"));

    // Protected values in exact document order:
    // 1) Recycle Bin entry password (must advance stream even though skipped!)
    let recycled_pw = protect_salsa20(&protected_key, &mut off, "deleted-secret-should-not-import");
    // 2) Active login password
    let login_pw = protect_salsa20(&protected_key, &mut off, "kdbx3-s3cr3t-p@ss");
    // 3) History entry password (must advance stream even though skipped!)
    let history_pw = protect_salsa20(&protected_key, &mut off, "old-history-password");
    // 4) Second login password (verifies stream stayed synchronized after Recycle Bin + History!)
    let second_pw = protect_salsa20(&protected_key, &mut off, "second-entry-pw!");

    build_kdbx3_sample("kdbx3-master-pass", 64, true, |header_hash| {
        let header_hash_b64 = Base64::encode_string(&header_hash);
        format!(
            r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta>
    <HeaderHash>{header_hash_b64}</HeaderHash>
    <RecycleBinEnabled>True</RecycleBinEnabled>
    <RecycleBinUUID>{recycle_uuid_b64}</RecycleBinUUID>
    <Binaries>
      <Binary ID="0" Compressed="True">{att_gzip}</Binary>
    </Binaries>
  </Meta>
  <Root>
    <Group>
      <Name>Root</Name>
      <Group>
        <UUID>{recycle_uuid_b64}</UUID>
        <Name>Recycle Bin</Name>
        <Entry>
          <String><Key>Title</Key><Value>Deleted Bank</Value></String>
          <String><Key>UserName</Key><Value>gone</Value></String>
          <String><Key>Password</Key><Value Protected="True">{recycled_pw}</Value></String>
        </Entry>
      </Group>
      <Group>
        <Name>Work</Name>
        <Group>
          <Name>Infra</Name>
          <Entry>
            <String><Key>Title</Key><Value>Prod &amp; SSH &lt;1&gt;</Value></String>
            <String><Key>UserName</Key><Value>ops@example.com</Value></String>
            <String><Key>Password</Key><Value Protected="True">{login_pw}</Value></String>
            <String><Key>URL</Key><Value>https://prod.example.com</Value></String>
            <String><Key>Notes</Key><Value>Primary production login</Value></String>
            <String><Key>TOTP Seed</Key><Value>JBSWY3DPEHPK3PXP</Value></String>
            <String><Key>TOTP Settings</Key><Value>30;6</Value></String>
            <String><Key>Region</Key><Value>ap-northeast-2</Value></String>
            <Binary><Key>recovery.txt</Key><Value Ref="0" /></Binary>
            <History>
              <Entry>
                <String><Key>Title</Key><Value>Old Prod</Value></String>
                <String><Key>Password</Key><Value Protected="True">{history_pw}</Value></String>
              </Entry>
            </History>
          </Entry>
          <Entry>
            <String><Key>Title</Key><Value>Staging</Value></String>
            <String><Key>UserName</Key><Value>stage</Value></String>
            <String><Key>Password</Key><Value Protected="True">{second_pw}</Value></String>
            <String><Key>URL</Key><Value>https://staging.example.com</Value></String>
          </Entry>
        </Group>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#
        )
    })
}

fn generate_v4_chacha_fixture() -> Vec<u8> {
    let inner_key = [0x77u8; 32];
    let hashed: [u8; 64] = Sha512::digest(inner_key).into();
    let ck: [u8; 32] = hashed[..32].try_into().unwrap();
    let cn: [u8; 12] = hashed[32..44].try_into().unwrap();
    let mut stream = ChaCha20::new((&ck).into(), (&cn).into());

    let recycle_uuid_b64 = Base64::encode_string(&[0xDDu8; 16]);
    let recycled_pw = protect_chacha20(&mut stream, "trashed-v4-secret");
    let gh_pw = protect_chacha20(&mut stream, "gh-v4-p@ssw0rd!");
    let gh_otp = protect_chacha20(
        &mut stream,
        "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30&algorithm=SHA256",
    );
    let hist_pw = protect_chacha20(&mut stream, "stale-history-v4");
    let aws_pw = protect_chacha20(&mut stream, "aws-console-pass-42");
    let aws_totp = protect_chacha20(&mut stream, "JBSWY3DPEHPK3PXP");

    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta>
    <RecycleBinEnabled>True</RecycleBinEnabled>
    <RecycleBinUUID>{recycle_uuid_b64}</RecycleBinUUID>
  </Meta>
  <Root>
    <Group>
      <Name>Database</Name>
      <Group>
        <UUID>{recycle_uuid_b64}</UUID>
        <Name>Recycle Bin</Name>
        <Entry>
          <String><Key>Title</Key><Value>Deleted</Value></String>
          <String><Key>Password</Key><Value Protected="True">{recycled_pw}</Value></String>
        </Entry>
      </Group>
      <Group>
        <Name>Personal</Name>
        <Entry>
          <Tags>dev;open-source</Tags>
          <String><Key>Title</Key><Value>GitHub</Value></String>
          <String><Key>UserName</Key><Value>alice</Value></String>
          <String><Key>Password</Key><Value Protected="True">{gh_pw}</Value></String>
          <String><Key>URL</Key><Value>https://github.com</Value></String>
          <String><Key>Notes</Key><Value>Main account</Value></String>
          <String><Key>otp</Key><Value Protected="True">{gh_otp}</Value></String>
          <String><Key>SSH Key Hint</Key><Value>ed25519-main</Value></String>
          <Binary><Key>backup-codes.txt</Key><Value Ref="0" /></Binary>
          <History>
            <Entry>
              <String><Key>Password</Key><Value Protected="True">{hist_pw}</Value></String>
            </Entry>
          </History>
        </Entry>
        <Entry>
          <String><Key>Title</Key><Value>AWS</Value></String>
          <String><Key>UserName</Key><Value>root@example.com</Value></String>
          <String><Key>Password</Key><Value Protected="True">{aws_pw}</Value></String>
          <String><Key>URL</Key><Value>https://console.aws.amazon.com</Value></String>
          <String><Key>TimeOtp-Secret-Base32</Key><Value Protected="True">{aws_totp}</Value></String>
          <String><Key>TimeOtp-Period</Key><Value>30</Value></String>
          <String><Key>TimeOtp-Length</Key><Value>6</Value></String>
          <String><Key>TimeOtp-Algorithm</Key><Value>HMAC-SHA-1</Value></String>
        </Entry>
        <Entry>
          <String><Key>Title</Key><Value>Safe Combination</Value></String>
          <String><Key>Notes</Key><Value>12-34-56</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#
    );

    build_kdbx4_sample(
        "kdbx4-chacha-pass",
        None,
        Algorithm::Argon2id,
        true,
        true,
        64 * 1024,
        2,
        1,
        &[b"github-backup-code-987654"],
        &xml,
        &inner_key,
    )
}

fn generate_v4_keyfile_fixture() -> (Vec<u8>, String) {
    let key_bytes: [u8; 32] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32,
        0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF, 0x00,
    ];
    let hash: [u8; 32] = Sha256::digest(key_bytes).into();
    let hash_hex = format!(
        "{:02X}{:02X}{:02X}{:02X}",
        hash[0], hash[1], hash[2], hash[3]
    );
    let key_hex: String = key_bytes.iter().map(|b| format!("{b:02X}")).collect();
    let keyx = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<KeyFile>
  <Meta>
    <Version>2.0</Version>
  </Meta>
  <Key>
    <Data Hash="{hash_hex}">
      {} {}
    </Data>
  </Key>
</KeyFile>
"#,
        &key_hex[..32],
        &key_hex[32..]
    );

    let inner_key = [0x88u8; 32];
    let hashed: [u8; 64] = Sha512::digest(inner_key).into();
    let ck: [u8; 32] = hashed[..32].try_into().unwrap();
    let cn: [u8; 12] = hashed[32..44].try_into().unwrap();
    let mut stream = ChaCha20::new((&ck).into(), (&cn).into());
    let pw = protect_chacha20(&mut stream, "argon2d-keyfile-secret");

    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta />
  <Root>
    <Group>
      <Name>Root</Name>
      <Group>
        <Name>Finance</Name>
        <Entry>
          <String><Key>Title</Key><Value>Hardware Vault</Value></String>
          <String><Key>UserName</Key><Value>treasury</Value></String>
          <String><Key>Password</Key><Value Protected="True">{pw}</Value></String>
          <String><Key>URL</Key><Value>https://vault.example.org</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#
    );

    let db = build_kdbx4_sample(
        "kdbx4-argon2d-pass",
        Some(&key_bytes),
        Algorithm::Argon2d,
        false,
        true,
        64 * 1024,
        2,
        1,
        &[],
        &xml,
        &inner_key,
    );
    (db, keyx)
}

#[test]
fn salsa20_matches_official_estream_test_vector() {
    // Official eSTREAM Salsa20/20 256-bit Set 1 Vector #0:
    // Key = 80 00 .. 00, IV = 00 .. 00, Counter = 0 (first 64-byte keystream block).
    let mut key = [0u8; 32];
    key[0] = 0x80;
    let nonce = [0u8; 8];
    let expected: [u8; 64] = [
        0xE3, 0xBE, 0x8F, 0xDD, 0x8B, 0xEC, 0xA2, 0xE3, 0xEA, 0x8E, 0xF9, 0x47, 0x5B, 0x29, 0xA6,
        0xE7, 0x00, 0x39, 0x51, 0xE1, 0x09, 0x7A, 0x5C, 0x38, 0xD2, 0x3B, 0x7A, 0x5F, 0xAD, 0x9F,
        0x68, 0x44, 0xB2, 0x2C, 0x97, 0x55, 0x9E, 0x27, 0x23, 0xC7, 0xCB, 0xBD, 0x3F, 0xE4, 0xFC,
        0x8D, 0x9A, 0x07, 0x44, 0x65, 0x2A, 0x83, 0xE7, 0x2A, 0x9C, 0x46, 0x18, 0x76, 0xAF, 0x4D,
        0x7E, 0xF1, 0xA1, 0x17,
    ];

    // Verify production Salsa20Stream in kdbx.rs (including multi-call streaming across bytes).
    let mut prod_out = [0u8; 64];
    let mut prod = crate::kdbx::Salsa20Stream::new(&key, &nonce);
    prod.apply_keystream(&mut prod_out[..19]);
    prod.apply_keystream(&mut prod_out[19..]);
    assert_eq!(prod_out, expected);

    // Verify independent test helper matches the exact same vector.
    let mut helper_out = [0u8; 64];
    let mut off = 0usize;
    salsa20_xor(&key, &nonce, &mut off, &mut helper_out);
    assert_eq!(helper_out, expected);
}

#[test]
fn committed_kdbx_v3_and_v4_fixtures_parse_and_import_atomically() {
    let v3_bytes = std::fs::read(fixture_path("v3-aes-salsa20.kdbx")).unwrap();
    let v4_bytes = std::fs::read(fixture_path("v4-argon2id-chacha20.kdbx")).unwrap();
    let v4_kf_bytes = std::fs::read(fixture_path("v4-argon2d-keyfile.kdbx")).unwrap();
    let keyx_bytes = std::fs::read(fixture_path("sample.keyx")).unwrap();

    assert!(is_kdbx_bytes(&v3_bytes));
    assert!(is_kdbx_bytes(&v4_bytes));
    assert!(is_kdbx_bytes(&v4_kf_bytes));
    assert!(!is_kdbx_bytes(&keyx_bytes));

    // Verify committed bytes match deterministic reference fixtures.
    assert_eq!(v3_bytes, generate_v3_fixture());
    assert_eq!(v4_bytes, generate_v4_chacha_fixture());
    let (expected_kf_db, expected_keyx) = generate_v4_keyfile_fixture();
    assert_eq!(v4_kf_bytes, expected_kf_db);
    assert_eq!(keyx_bytes, expected_keyx.as_bytes());

    // 1) KDBX 3.1 (AES-KDF + AES-256-CBC + Gzip + Salsa20 + Recycle Bin + History + Attachment)
    let p3 = preview_kdbx_import(&v3_bytes, "kdbx3-master-pass", None).unwrap();
    assert_eq!(p3.valid_count(), 2);
    assert_eq!(p3.attachment_count(), 1);
    assert!(p3.warnings().is_empty());
    let first = &p3.items()[0];
    assert_eq!(first.title, "Prod & SSH <1>");
    assert_eq!(first.kind, ItemKind::Login);
    assert_eq!(first.username, "ops@example.com");
    assert_eq!(first.password, "kdbx3-s3cr3t-p@ss");
    assert_eq!(first.url, "https://prod.example.com");
    assert_eq!(first.notes, "Primary production login");
    assert_eq!(first.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(
        first.custom_fields.get("Region").map(String::as_str),
        Some("ap-northeast-2")
    );
    assert_eq!(first.tags, vec!["Work/Infra".to_owned()]);
    assert_eq!(p3.items()[1].title, "Staging");
    assert_eq!(p3.items()[1].password, "second-entry-pw!");

    // 2) KDBX 4.0 (Argon2id + ChaCha20 outer + Gzip + ChaCha20 inner + Inner Header binary)
    let p4 = preview_kdbx_import(&v4_bytes, "kdbx4-chacha-pass", None).unwrap();
    assert_eq!(p4.valid_count(), 3);
    assert_eq!(p4.attachment_count(), 1);
    assert!(p4.warnings().is_empty());
    let gh = &p4.items()[0];
    assert_eq!(gh.title, "GitHub");
    assert_eq!(gh.password, "gh-v4-p@ssw0rd!");
    assert!(gh.totp_secret.as_deref().unwrap().contains("SHA256"));
    assert!(totp_code(gh.totp_secret.as_deref().unwrap(), 59).is_ok());
    assert_eq!(gh.tags, vec!["Personal", "dev", "open-source"]);
    assert_eq!(
        gh.custom_fields.get("SSH Key Hint").map(String::as_str),
        Some("ed25519-main")
    );
    let aws = &p4.items()[1];
    assert_eq!(aws.title, "AWS");
    assert_eq!(aws.password, "aws-console-pass-42");
    assert_eq!(aws.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    let note = &p4.items()[2];
    assert_eq!(note.title, "Safe Combination");
    assert_eq!(note.kind, ItemKind::SecureNote);
    assert_eq!(note.notes, "12-34-56");

    // 3) KDBX 4.0 (Argon2d + AES-256-CBC + XML v2.0 KeyFile)
    assert!(preview_kdbx_import(&v4_kf_bytes, "kdbx4-argon2d-pass", None).is_err());
    let pkf = preview_kdbx_import(&v4_kf_bytes, "kdbx4-argon2d-pass", Some(&keyx_bytes)).unwrap();
    assert_eq!(pkf.valid_count(), 1);
    assert_eq!(pkf.items()[0].title, "Hardware Vault");
    assert_eq!(pkf.items()[0].password, "argon2d-keyfile-secret");
    assert_eq!(pkf.items()[0].tags, vec!["Finance".to_owned()]);

    // 4) Full SQLite Vault atomic import round-trip including encrypted .osmblob attachment
    #[cfg(feature = "sqlite")]
    {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = crate::Vault::create(dir.path().join("vault.sqlite3"), "vault-pass-12345")
            .unwrap()
            .0;
        let revs = vault.confirm_import(p4).unwrap();
        assert_eq!(revs.len(), 3);
        let gh_item = vault.get(&revs[0].item_id).unwrap().item;
        assert_eq!(gh_item.attachments.len(), 1);
        assert_eq!(gh_item.attachments[0].filename, "backup-codes.txt");
        let mut recovered = Vec::new();
        vault
            .export_attachment_to_writer(&gh_item.id, &gh_item.attachments[0].id, &mut recovered)
            .unwrap();
        assert_eq!(recovered, b"github-backup-code-987654");
    }
}

#[test]
fn keyfile_formats_and_keyfile_only_database_work() {
    let raw_key: [u8; 32] = [0x5Au8; 32];
    let hex_key: String = raw_key.iter().map(|b| format!("{b:02x}")).collect();
    let xml_v1 = format!(
        "<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{}</Data></Key></KeyFile>",
        Base64::encode_string(&raw_key)
    );
    let arbitrary_file = b"arbitrary-file-used-as-keyfile-payload";
    let arbitrary_hash: [u8; 32] = Sha256::digest(arbitrary_file).into();

    let inner_key = [0x12u8; 32];
    let xml = r#"<KeePassFile><Meta/><Root><Group><Name>Root</Name><Entry><String><Key>Title</Key><Value>OnlyKey</Value></String><String><Key>UserName</Key><Value>u</Value></String></Entry></Group></Root></KeePassFile>"#;

    // Keyfile-only database (empty password!)
    let db_raw = build_kdbx4_sample(
        "",
        Some(&raw_key),
        Algorithm::Argon2id,
        true,
        false,
        64 * 1024,
        1,
        1,
        &[],
        xml,
        &inner_key,
    );
    assert_eq!(
        preview_kdbx_import(&db_raw, "", Some(&raw_key))
            .unwrap()
            .valid_count(),
        1
    );
    assert_eq!(
        preview_kdbx_import(&db_raw, "", Some(hex_key.as_bytes()))
            .unwrap()
            .valid_count(),
        1
    );
    assert_eq!(
        preview_kdbx_import(&db_raw, "", Some(xml_v1.as_bytes()))
            .unwrap()
            .valid_count(),
        1
    );

    let db_arb = build_kdbx4_sample(
        "",
        Some(&arbitrary_hash),
        Algorithm::Argon2id,
        true,
        false,
        64 * 1024,
        1,
        1,
        &[],
        xml,
        &inner_key,
    );
    assert_eq!(
        preview_kdbx_import(&db_arb, "", Some(arbitrary_file))
            .unwrap()
            .valid_count(),
        1
    );

    // Corrupted XML v2 hash is rejected fail-closed.
    let bad_v2 = format!(
        r#"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="DEADBEEF">{hex_key}</Data></Key></KeyFile>"#
    );
    assert!(preview_kdbx_import(&db_raw, "", Some(bad_v2.as_bytes())).is_err());
}

#[test]
fn rejects_tampering_wrong_password_zip_bomb_xxe_and_excessive_kdf_without_leaking_secrets() {
    let v4 = generate_v4_chacha_fixture();
    let v3 = generate_v3_fixture();

    // Wrong password never echoes password in error string.
    let err = preview_kdbx_import(&v4, "SUPER_SECRET_WRONG_PASSWORD", None).unwrap_err();
    assert!(!err.to_string().contains("SUPER_SECRET_WRONG_PASSWORD"));

    let err3 = preview_kdbx_import(&v3, "ANOTHER_SECRET_PASSWORD", None).unwrap_err();
    assert!(!err3.to_string().contains("ANOTHER_SECRET_PASSWORD"));

    // Tampered KDBX 4 header byte, header HMAC byte, payload byte, and trailing garbage.
    for flip_idx in [12usize, v4.len() - 40, v4.len() - 5] {
        let mut tampered = v4.clone();
        tampered[flip_idx] ^= 0x01;
        assert!(preview_kdbx_import(&tampered, "kdbx4-chacha-pass", None).is_err());
    }
    let mut trailing = v4.clone();
    trailing.push(0x99);
    assert!(preview_kdbx_import(&trailing, "kdbx4-chacha-pass", None).is_err());

    // Tampered KDBX 3.1 ciphertext fails closed.
    let mut tampered3 = v3.clone();
    let last = tampered3.len() - 1;
    tampered3[last] ^= 0x01;
    assert!(preview_kdbx_import(&tampered3, "kdbx3-master-pass", None).is_err());

    // KDBX 1.x magic rejected clearly.
    let kdbx1 = [0x03, 0xD9, 0xA2, 0x9A, 0x65, 0xFB, 0x4B, 0xB5, 0, 0, 1, 0];
    assert!(preview_kdbx_import(&kdbx1, "pass", None).is_err());

    // Empty password AND no keyfile rejected.
    assert!(preview_kdbx_import(&v4, "", None).is_err());

    // Excessive Argon2 memory bound rejected before allocation.
    let inner_key = [0x99u8; 32];
    let xml = r#"<KeePassFile><Meta/><Root><Group><Name>R</Name><Entry><String><Key>Title</Key><Value>A</Value></String></Entry></Group></Root></KeePassFile>"#;
    let bomb_limits = KdbxLimits {
        max_argon2_memory_bytes: 32 * 1024,
        ..KdbxLimits::default()
    };
    assert!(preview_kdbx_import_with_limits(&v4, "kdbx4-chacha-pass", None, bomb_limits).is_err());

    // Gzip zip-bomb: 2 MiB of zeros compresses into ~2 KiB, refused by a 1 MiB decompressed cap!
    let huge_notes = "A".repeat(2 * 1024 * 1024);
    let bomb_xml = format!(
        r#"<KeePassFile><Meta/><Root><Group><Name>R</Name><Entry><String><Key>Title</Key><Value>Bomb</Value></String><String><Key>Notes</Key><Value>{huge_notes}</Value></String></Entry></Group></Root></KeePassFile>"#
    );
    let bomb_db = build_kdbx4_sample(
        "bomb-pass",
        None,
        Algorithm::Argon2id,
        true,
        true,
        64 * 1024,
        1,
        1,
        &[],
        &bomb_xml,
        &inner_key,
    );
    let strict_decompressed = KdbxLimits {
        max_decompressed_bytes: 1024 * 1024,
        ..KdbxLimits::default()
    };
    let bomb_err =
        preview_kdbx_import_with_limits(&bomb_db, "bomb-pass", None, strict_decompressed)
            .unwrap_err();
    assert!(bomb_err.to_string().contains("safety limit"));

    // XML DOCTYPE / ENTITY (XXE / billion laughs) rejected fail-closed.
    let xxe_xml = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><KeePassFile><Meta/><Root><Group><Name>R</Name><Entry><String><Key>Title</Key><Value>&xxe;</Value></String></Entry></Group></Root></KeePassFile>"#;
    let xxe_db = build_kdbx4_sample(
        "xxe-pass",
        None,
        Algorithm::Argon2id,
        true,
        false,
        64 * 1024,
        1,
        1,
        &[],
        xxe_xml,
        &inner_key,
    );
    assert!(preview_kdbx_import(&xxe_db, "xxe-pass", None).is_err());

    // Oversized (>10 MiB) attachment is skipped with a warning without aborting the entry!
    let oversized_att = vec![0x41u8; 10 * 1024 * 1024 + 1];
    let att_xml = r#"<KeePassFile><Meta/><Root><Group><Name>R</Name><Entry><String><Key>Title</Key><Value>HasBigFile</Value></String><Binary><Key>huge.bin</Key><Value Ref="0" /></Binary></Entry></Group></Root></KeePassFile>"#;
    let att_db = build_kdbx4_sample(
        "att-pass",
        None,
        Algorithm::Argon2id,
        true,
        true,
        64 * 1024,
        1,
        1,
        &[&oversized_att],
        att_xml,
        &inner_key,
    );
    let preview = preview_kdbx_import(&att_db, "att-pass", None).unwrap();
    assert_eq!(preview.valid_count(), 1);
    assert_eq!(preview.attachment_count(), 0);
    assert_eq!(preview.warnings().len(), 1);
    assert!(preview.warnings()[0].message.contains("10 MiB"));

    // Debug output on ImportPreview never leaks passwords.
    let dbg = format!("{preview:?}");
    assert!(!dbg.contains("att-pass"));
    assert!(dbg.contains("attachment_count: 0"));
    let _ = xml;
}

#[test]
fn repeated_binary_ref_enforces_caps_before_cloning() {
    let inner_key = [0x22u8; 32];

    // 1) A single 4 MiB binary referenced 500 times across three entries would
    // allocate ~6 GiB if cloned before enforcing per-item (16) and total (128 MiB)
    // caps. Enforcing caps before cloning keeps allocation strictly within 128 MiB
    // and completes cleanly with one warning per entry.
    let blob_4mib = vec![0x5Au8; 4 * 1024 * 1024];
    let mut xml = String::from("<KeePassFile><Meta/><Root><Group><Name>R</Name>");
    for entry_idx in 0..3 {
        xml.push_str(&format!(
            "<Entry><String><Key>Title</Key><Value>Entry{entry_idx}</Value></String>"
        ));
        for bin_idx in 0..500 {
            xml.push_str(&format!(
                "<Binary><Key>f{bin_idx}.bin</Key><Value Ref=\"0\" /></Binary>"
            ));
        }
        xml.push_str("</Entry>");
    }
    xml.push_str("</Group></Root></KeePassFile>");

    let db = build_kdbx4_sample(
        "cap-pass",
        None,
        Algorithm::Argon2id,
        true,
        true,
        64 * 1024,
        1,
        1,
        &[&blob_4mib],
        &xml,
        &inner_key,
    );
    let preview = preview_kdbx_import(&db, "cap-pass", None).unwrap();
    assert_eq!(preview.valid_count(), 3);
    // Entry0 takes 16 * 4 MiB = 64 MiB, Entry1 takes 16 * 4 MiB = 64 MiB (128 MiB total),
    // Entry2 hits the 128 MiB cap on its first attachment and clones none.
    assert_eq!(preview.attachment_count(), 32);
    assert_eq!(preview.warnings().len(), 3);
    assert!(preview.warnings()[0].message.contains("more than 16"));
    assert!(preview.warnings()[1].message.contains("more than 16"));
    assert!(preview.warnings()[2].message.contains("128 MiB"));

    // 2) An oversized (>10 MiB) pooled binary referenced 200 times skips without
    // cloning and emits a single warning for the entry.
    let oversized = vec![0x42u8; 10 * 1024 * 1024 + 1];
    let mut big_xml = String::from(
        "<KeePassFile><Meta/><Root><Group><Name>R</Name><Entry><String><Key>Title</Key><Value>Huge</Value></String>",
    );
    for i in 0..200 {
        big_xml.push_str(&format!(
            "<Binary><Key>huge{i}.bin</Key><Value Ref=\"0\" /></Binary>"
        ));
    }
    big_xml.push_str("</Entry></Group></Root></KeePassFile>");
    let big_db = build_kdbx4_sample(
        "cap-pass",
        None,
        Algorithm::Argon2id,
        true,
        true,
        64 * 1024,
        1,
        1,
        &[&oversized],
        &big_xml,
        &inner_key,
    );
    let big_preview = preview_kdbx_import(&big_db, "cap-pass", None).unwrap();
    assert_eq!(big_preview.valid_count(), 1);
    assert_eq!(big_preview.attachment_count(), 0);
    assert_eq!(big_preview.warnings().len(), 1);
    assert!(big_preview.warnings()[0].message.contains("10 MiB"));
}

#[test]
fn kdbx4_import_maps_kp2a_and_additional_urls_to_extra_urls() {
    let inner_key = [0x33u8; 32];
    let xml = concat!(
        "<KeePassFile><Meta/><Root><Group><Name>Root</Name><Entry>",
        "<String><Key>Title</Key><Value>Corp SSO</Value></String>",
        "<String><Key>UserName</Key><Value>ada</Value></String>",
        "<String><Key>URL</Key><Value>https://app.corp.example</Value></String>",
        "<String><Key>KP2A_URL_1</Key><Value>https://sso.corp.example</Value></String>",
        "<String><Key>KP2A_URL_2</Key><Value>https://app.corp.example</Value></String>",
        "<String><Key>Additional URL 2</Key><Value>https://eu.corp.example</Value></String>",
        "<String><Key>URL_3</Key><Value>https://jp.corp.example</Value></String>",
        "<String><Key>URL</Key><Value>https://admin.corp.example</Value></String>",
        "<String><Key>Department</Key><Value>Security</Value></String>",
        "</Entry></Group></Root></KeePassFile>"
    );
    let db = build_kdbx4_sample(
        "kdbx-multi-url",
        None,
        Algorithm::Argon2id,
        true,
        true,
        64 * 1024,
        1,
        1,
        &[],
        xml,
        &inner_key,
    );
    let preview = preview_kdbx_import(&db, "kdbx-multi-url", None).unwrap();
    assert_eq!(preview.items().len(), 1);
    let item = &preview.items()[0];
    assert_eq!(item.kind, ItemKind::Login);
    assert_eq!(item.url, "https://app.corp.example");
    assert_eq!(
        item.extra_urls,
        vec![
            "https://sso.corp.example",
            "https://eu.corp.example",
            "https://jp.corp.example",
            "https://admin.corp.example",
        ]
    );
    assert_eq!(
        item.custom_fields.get("Department").map(String::as_str),
        Some("Security")
    );
    assert!(!item.custom_fields.contains_key("KP2A_URL_1"));
}

fn fast_export_options(cipher: KdbxCipher) -> KdbxExportOptions {
    KdbxExportOptions {
        cipher,
        argon2_memory_bytes: 64 * 1024,
        argon2_iterations: 2,
        argon2_parallelism: 1,
        database_name: "OSM Export <Test> & Co".into(),
        exported_at: 1_750_000_000,
    }
}

fn random_test_secret(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("system RNG");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{prefix}-{hex}")
}

#[test]
fn kdbx4_export_round_trips_all_item_kinds_chacha20_and_aes256_cbc() {
    let mut login = Item::new("Prod & <API> \"Main\"\x00\x07");
    login.username = "ops@example.com".into();
    login.password = random_test_secret("pw-<&>'\"");
    login.url = "https://api.example.com".into();
    login.extra_urls = vec![
        "https://auth.example.com".into(),
        "https://eu.example.com".into(),
    ];
    login.notes = "Line 1\nLine 2\t<tag>\x01".into();
    login.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
    login.tags = vec!["Work/Infra".into(), "Critical".into()];
    login
        .custom_fields
        .insert("Region".into(), "ap-northeast-2".into());
    login
        .custom_fields
        .insert("Password".into(), "secondary-pin-9999".into());
    let reg = crate::passkey::Registering::from_parts(
        "api.example.com".into(),
        b"user-handle-kdbx".to_vec(),
        "ops@example.com",
        &[],
        Vec::new(),
        crate::passkey::UserVerification::Preferred,
    )
    .unwrap();
    login
        .passkeys
        .push(reg.create(true, 1_750_000_000).unwrap().passkey);
    login.ssh_key =
        Some(SshKey::generate(SshKeyAlgorithm::Ed25519, "ops@host", 1_750_000_000).unwrap());

    let mut note = Item::new("Recovery Note");
    note.kind = ItemKind::SecureNote;
    note.notes = "Keep offline & verify".into();
    note.tags = vec!["Personal".into()];
    note.custom_fields
        .insert("Safe Code".into(), "44-22-11".into());

    let mut card_item = Item::new("Corporate Card");
    card_item.kind = ItemKind::Card;
    card_item
        .custom_fields
        .insert(card::CARDHOLDER.into(), "Ada Lovelace".into());
    card_item
        .custom_fields
        .insert(card::NUMBER.into(), "4111111111114242".into());
    card_item
        .custom_fields
        .insert(card::EXPIRY_MONTH.into(), "08".into());
    card_item
        .custom_fields
        .insert(card::EXPIRY_YEAR.into(), "2029".into());
    card_item
        .custom_fields
        .insert(card::SECURITY_CODE.into(), "987".into());
    card_item
        .custom_fields
        .insert(card::BRAND.into(), "Visa".into());

    let mut id_item = Item::new("Primary ID");
    id_item.kind = ItemKind::Identity;
    id_item
        .custom_fields
        .insert(identity::TITLE.into(), "Dr.".into());
    id_item
        .custom_fields
        .insert(identity::FIRST_NAME.into(), "Ada".into());
    id_item
        .custom_fields
        .insert(identity::LAST_NAME.into(), "Lovelace".into());
    id_item
        .custom_fields
        .insert(identity::EMAIL.into(), "ada@example.org".into());
    id_item
        .custom_fields
        .insert(identity::SSN.into(), "123-45-6789".into());

    let items = vec![
        login.clone(),
        note.clone(),
        card_item.clone(),
        id_item.clone(),
    ];
    let oversized = vec![0xABu8; 10 * 1024 * 1024 + 1];
    let attachments = vec![
        KdbxExportAttachment {
            item_index: 0,
            filename: "backup-codes.txt".into(),
            data: zeroize::Zeroizing::new(b"code-1\ncode-2\n".to_vec()),
        },
        KdbxExportAttachment {
            item_index: 0,
            filename: "too-big.bin".into(),
            data: zeroize::Zeroizing::new(oversized),
        },
    ];

    let export_pw = random_test_secret("kdbx-export");
    // Empty password without keyfile is rejected fail-closed.
    assert!(export_kdbx(
        &items,
        &attachments,
        "",
        None,
        &fast_export_options(KdbxCipher::ChaCha20)
    )
    .is_err());

    for cipher in [KdbxCipher::ChaCha20, KdbxCipher::Aes256Cbc] {
        let (bytes, summary) = export_kdbx(
            &items,
            &attachments,
            &export_pw,
            None,
            &fast_export_options(cipher),
        )
        .unwrap();
        assert!(is_kdbx_bytes(&bytes));
        assert_eq!(summary.items, 4);
        assert_eq!(summary.logins, 1);
        assert_eq!(summary.notes, 1);
        assert_eq!(summary.cards, 1);
        assert_eq!(summary.identities, 1);
        assert_eq!(summary.attachments, 1);
        assert_eq!(summary.skipped_attachments, 1);
        assert_eq!(summary.skipped_passkeys, 1);
        assert_eq!(summary.skipped_ssh_keys, 1);

        // Wrong password fails without echoing password; tampered byte fails closed.
        let wrong_pw = random_test_secret("wrong");
        let err = preview_kdbx_import(&bytes, &wrong_pw, None).unwrap_err();
        assert!(!err.to_string().contains(&wrong_pw));
        let mut tampered = bytes.to_vec();
        let idx = tampered.len() - 40;
        tampered[idx] ^= 0x01;
        assert!(preview_kdbx_import(&tampered, &export_pw, None).is_err());

        // Lossless round-trip through preview_kdbx_import.
        let preview = preview_kdbx_import(&bytes, &export_pw, None).unwrap();
        assert!(preview.warnings().is_empty(), "{:?}", preview.warnings());
        assert_eq!(preview.valid_count(), 4);
        assert_eq!(preview.attachment_count(), 1);

        let rt_login = &preview.items()[0];
        assert_eq!(rt_login.kind, ItemKind::Login);
        assert_eq!(rt_login.title, "Prod & <API> \"Main\"");
        assert_eq!(rt_login.username, login.username);
        assert_eq!(rt_login.password, login.password);
        assert_eq!(rt_login.url, login.url);
        assert_eq!(rt_login.extra_urls, login.extra_urls);
        assert_eq!(rt_login.notes, "Line 1\nLine 2\t<tag>");
        assert_eq!(rt_login.tags, vec!["Work/Infra", "Critical"]);
        assert_eq!(
            rt_login.custom_fields.get("Region").map(String::as_str),
            Some("ap-northeast-2")
        );
        assert_eq!(
            rt_login
                .custom_fields
                .get("Custom: Password")
                .map(String::as_str),
            Some("secondary-pin-9999")
        );
        assert_eq!(
            totp_code(rt_login.totp_secret.as_deref().unwrap(), 59).unwrap(),
            totp_code("JBSWY3DPEHPK3PXP", 59).unwrap()
        );
        assert_eq!(preview.attachments[0].item_index, 0);
        assert_eq!(preview.attachments[0].filename, "backup-codes.txt");
        assert_eq!(preview.attachments[0].data.as_slice(), b"code-1\ncode-2\n");

        let rt_note = &preview.items()[1];
        assert_eq!(rt_note.kind, ItemKind::SecureNote);
        assert_eq!(rt_note.title, "Recovery Note");
        assert_eq!(rt_note.notes, "Keep offline & verify");
        assert_eq!(rt_note.tags, vec!["Personal"]);
        assert_eq!(
            rt_note.custom_fields.get("Safe Code").map(String::as_str),
            Some("44-22-11")
        );

        let rt_card = &preview.items()[2];
        assert_eq!(rt_card.kind, ItemKind::Card);
        assert_eq!(
            rt_card.custom_fields.get(card::NUMBER).map(String::as_str),
            Some("4111111111114242")
        );
        assert_eq!(
            rt_card
                .custom_fields
                .get(card::SECURITY_CODE)
                .map(String::as_str),
            Some("987")
        );

        let rt_id = &preview.items()[3];
        assert_eq!(rt_id.kind, ItemKind::Identity);
        assert_eq!(
            rt_id.custom_fields.get(identity::TITLE).map(String::as_str),
            Some("Dr.")
        );
        assert_eq!(
            rt_id.custom_fields.get(identity::SSN).map(String::as_str),
            Some("123-45-6789")
        );
    }
}

#[test]
fn kdbx4_export_supports_xml_v2_and_raw_keyfiles() {
    let mut login = Item::new("Treasury");
    login.username = "admin".into();
    login.password = random_test_secret("treasury");
    let items = vec![login.clone()];

    // 1) Password + XML v2.0 keyfile
    let keyx_bytes = std::fs::read(fixture_path("sample.keyx")).unwrap();
    let export_pw = random_test_secret("kf-pass");
    let (bytes, _) = export_kdbx(
        &items,
        &[],
        &export_pw,
        Some(&keyx_bytes),
        &fast_export_options(KdbxCipher::ChaCha20),
    )
    .unwrap();
    assert!(preview_kdbx_import(&bytes, &export_pw, None).is_err());
    let preview = preview_kdbx_import(&bytes, &export_pw, Some(&keyx_bytes)).unwrap();
    assert_eq!(preview.items()[0].password, login.password);

    // 2) Keyfile-only (empty password) with 32-byte raw keyfile
    let raw_key = [0x4Du8; 32];
    let (kf_only, _) = export_kdbx(
        &items,
        &[],
        "",
        Some(&raw_key),
        &fast_export_options(KdbxCipher::Aes256Cbc),
    )
    .unwrap();
    assert!(preview_kdbx_import(&kf_only, "", None).is_err());
    let preview2 = preview_kdbx_import(&kf_only, "", Some(&raw_key)).unwrap();
    assert_eq!(preview2.items()[0].password, login.password);
}

#[cfg(feature = "sqlite")]
#[test]
fn vault_export_kdbx_writes_private_file_excludes_trash_and_counts_missing_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let vault_pw = random_test_secret("vault-master");
    let export_pw = random_test_secret("kdbx-out");
    let (mut vault, _) = crate::Vault::create(dir.path().join("vault.sqlite3"), &vault_pw).unwrap();

    let mut live = Item::new("GitHub");
    live.username = "octocat".into();
    live.password = random_test_secret("gh");
    live.url = "https://github.com".into();
    live.extra_urls = vec!["https://gist.github.com".into()];
    let live_rev = vault.put(live).unwrap();

    // Attach two encrypted files, then delete the second blob from disk to simulate a missing blob.
    let kept_att = vault
        .attach_bytes(
            &live_rev.item_id,
            &live_rev.revision,
            "notes.txt",
            Some("text/plain"),
            b"hello-kdbx",
        )
        .unwrap();
    let missing_att = vault
        .attach_bytes(
            &live_rev.item_id,
            &kept_att.1.revision,
            "missing.bin",
            None,
            b"will-be-removed",
        )
        .unwrap();
    let blob_dir = crate::attachments_dir_for(&dir.path().join("vault.sqlite3"));
    let missing_blob_path = blob_dir.join(format!("{}.osmblob", missing_att.0.id));
    std::fs::remove_file(&missing_blob_path).unwrap();

    let mut trashed = Item::new("Deleted Account");
    trashed.username = "gone".into();
    trashed.password = random_test_secret("gone");
    let trashed_rev = vault.put(trashed).unwrap();
    vault
        .delete(&trashed_rev.item_id, &trashed_rev.revision)
        .unwrap();

    let out_path = dir.path().join("exported.kdbx");
    let opts = fast_export_options(KdbxCipher::ChaCha20);

    // Wrong current password refuses without creating a file.
    assert!(vault
        .export_kdbx("wrong-current-password", &out_path, &export_pw, None, &opts)
        .is_err());
    assert!(!out_path.exists());

    // Valid export creates 0600 file, omits trashed item, includes intact attachment, counts missing blob.
    let summary = vault
        .export_kdbx(&vault_pw, &out_path, &export_pw, None, &opts)
        .unwrap();
    assert_eq!(summary.items, 1);
    assert_eq!(summary.logins, 1);
    assert_eq!(summary.attachments, 1);
    assert_eq!(summary.skipped_attachments, 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Existing file is never overwritten.
    let original = std::fs::read(&out_path).unwrap();
    let exists_err = vault
        .export_kdbx(&vault_pw, &out_path, &export_pw, None, &opts)
        .unwrap_err();
    assert!(matches!(
        exists_err,
        crate::Error::Io(ref io) if io.kind() == std::io::ErrorKind::AlreadyExists
    ));
    assert_eq!(std::fs::read(&out_path).unwrap(), original);

    // Round-trip exported file back through preview_kdbx_import.
    let preview = preview_kdbx_import(&original, &export_pw, None).unwrap();
    assert_eq!(preview.valid_count(), 1);
    assert_eq!(preview.items()[0].title, "GitHub");
    assert_eq!(
        preview.items()[0].extra_urls,
        vec!["https://gist.github.com"]
    );
    assert_eq!(preview.attachment_count(), 1);
    assert_eq!(preview.attachments[0].filename, "notes.txt");
    assert_eq!(preview.attachments[0].data.as_slice(), b"hello-kdbx");

    // Locked vault refuses.
    vault.lock();
    assert!(vault
        .export_kdbx(
            &vault_pw,
            dir.path().join("locked.kdbx"),
            &export_pw,
            None,
            &opts
        )
        .is_err());
}

/// Regenerates the deterministic KDBX fixtures on disk when run explicitly with
/// `cargo test -p osm-vault-core write_kdbx_fixtures -- --ignored`.
#[test]
#[ignore]
fn write_kdbx_fixtures() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("kdbx");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("v3-aes-salsa20.kdbx"), generate_v3_fixture()).unwrap();
    std::fs::write(
        dir.join("v4-argon2id-chacha20.kdbx"),
        generate_v4_chacha_fixture(),
    )
    .unwrap();
    let (kf_db, keyx) = generate_v4_keyfile_fixture();
    std::fs::write(dir.join("v4-argon2d-keyfile.kdbx"), kf_db).unwrap();
    std::fs::write(dir.join("sample.keyx"), keyx).unwrap();
}
