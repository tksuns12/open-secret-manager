# Two-factor vault unlock (local keyfile and reserved FIDO2 hardware key)

Status: accepted — Track A (local keyfile 2FA, #82) implemented in `vault-core`, Desktop, and `osm-cli` (Mobile follow-up PR); Track B (FIDO2 CTAP2 `hmac-secret`, #98) slot reserved, 2026-12-25.

## Context

Open Secret Manager protects each device's local `vault.sqlite3` root key with a per-device master password stretched through Argon2id (`m = 64 MiB`, `t = 3`, `p = 1`) and wrapped with XChaCha20-Poly1305 under `aad = osm-key-wrap-v1\0 || vault_id || "password"`. While per-device passwords isolate compromises across devices and keep offline brute-force costly, power users migrating from KeePassXC often want **offline two-factor vault unlock** combining **something you know** (the device password) with **something you have** (either a local/removable keyfile or, later, a FIDO2 hardware security key) — without introducing cloud accounts, hosted authentication servers, or breaking existing frozen vault formats.

At the same time, two-factor unlock introduces three specific hazards that must be resolved upfront rather than patched later:

1. **Biometric bypass of 2FA:** Desktop (Touch ID / Windows Hello) and Mobile (Android Keystore / iOS Keychain) biometric unlock seals the derived password-wrapping key (or password) in OS keystore storage. If biometric unlock remained enabled alongside a keyfile, the vault could be unlocked without presenting the keyfile, silently defeating the second factor.
2. **Format churn across `#82` and `#98`:** Adding local keyfile 2FA now and multi-key FIDO2 `hmac-secret` (#98) later must not force two incompatible vault format migrations or disturb frozen Format 1–8 fixtures for vaults that never enable 2FA.
3. **Permanent lockout on lost keyfile:** A lost USB drive or deleted keyfile must remain recoverable when the owner preserved their independent offline Emergency Recovery Key (`OSM-RK1-...`), without weakening password+keyfile authentication against an attacker who holds only the database and password.

## Options

- **Bump `VAULT_FORMAT_VERSION` to 9 for every vault immediately.** Clean single schema, but forces format churn on every existing password-only vault and complicates interoperability with existing builds even for owners who never enable 2FA.
- **Store keyfile-only wrap without binding AAD to the factor mode.** Simpler, but permits downgrade confusion between password-only and password+keyfile wrappers and lacks domain separation.
- **Allow OS biometric unlock to cache the combined password+keyfile wrapping key.** Convenient, but undermines the "something you have" security guarantee because the vault unlocks without the keyfile present.
- **Zero-churn optional `unlock_factors` table + domain-separated `HKDF-SHA256` & `password+keyfile` AAD + strict biometric blocking (Policy A) + reserved multi-row `hardware_unlock_wrappers` slot for `#98`.** The one chosen.

## Decision

### 1. Track A — Optional local keyfile 2FA (`#82`)

1. **Strict opt-in and zero-churn backward compatibility:**
   - Local keyfile 2FA is **OFF by default** and strictly **per-device** (it wraps only this device's `root_key`; synced revisions, epoch keys, other devices' passwords, and `.osmbackup` v4/v5 archives remain untouched).
   - Vaults without keyfile 2FA stay **Format 8 byte-for-byte unchanged** with no extra SQLite tables, preserving every frozen fixture (`crates/vault-core/fixtures/format-1` through `format-8` and `vectors*.json`).
   - When enabled on a device, an optional STRICT singleton table `unlock_factors` is created in the same SQLite `IMMEDIATE` transaction that rewraps `vault_meta.password_wrapped_key`:
     ```sql
     CREATE TABLE IF NOT EXISTS unlock_factors (
         singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
         mode TEXT NOT NULL CHECK(mode IN ('password_keyfile_v1')),
         updated_at INTEGER NOT NULL CHECK(updated_at >= 0)
     ) STRICT;
     ```
   - `validate_schema` whitelists `unlock_factors` with exact STRICT DDL verification (matching the existing optional `unconfirmed_recovery` table pattern). When keyfile 2FA is removed or cleared via recovery reset, `unlock_factors` is dropped atomically inside the same transaction.

2. **Bounded keyfile handling (native Rust `Zeroizing` only):**
   - Keyfile bytes are read strictly inside native Rust via `open_regular_file` (refusing symlinks, directories, FIFOs, and Unix `dev`/`ino` TOCTOU swaps), rejecting empty (`0` byte) files and files larger than **1 MiB** (`1,048,576` bytes).
   - Reading streams in bounded `8 KiB` `Zeroizing` stack buffers straight into `SHA-256`, yielding a 32-byte `Zeroizing<[u8; 32]>` `keyfile_digest`. Keyfile bytes never cross WebView JavaScript or mobile FFI boundaries; callers pass only file paths (or native file-picker references resolved inside native code).
   - Built-in keyfile generation (`Vault::generate_keyfile`) creates 64 bytes from the OS CSPRNG (`getrandom`) using `create_new(true)` with owner-only `0600` permissions on Unix and `sync_all()`, refusing to overwrite any existing file or symlink. Any user-supplied regular file (`1 B..=1 MiB`) is also accepted.

3. **Domain-separated key derivation and anti-downgrade AEAD:**
   - `password_key = Argon2id(password, password_salt, kdf)` (`32` bytes, `KdfConfig::default()` on every wrap/rotate).
   - `keyfile_digest = SHA-256(keyfile_bytes)` (`32` bytes).
   - `ikm = password_key || keyfile_digest` (`64` bytes, `Zeroizing`).
   - `hkdf_salt = vault_id || password_salt` (`48` bytes).
   - `wrapping_key = HKDF-SHA256(ikm, hkdf_salt, info = "osm-password-keyfile-v1")` (`32` bytes, RFC 5869 single block `T(1)`).
   - `password_wrapped_key = XChaCha20-Poly1305(key = wrapping_key, nonce = password_nonce, aad = "osm-key-wrap-v1\0" || vault_id || "password+keyfile", plaintext = root_key)`.
   - **Anti-downgrade property:** Deleting or altering `unlock_factors` in `vault.sqlite3` cannot downgrade a keyfile-protected vault to password-only because `password_wrapped_key` is cryptographically authenticated under `b"password+keyfile"` and the HKDF-combined key. Conversely, passing a keyfile to a password-only vault fails closed rather than silently ignoring it.
   - Frozen cross-implementation test vectors are pinned in `crates/vault-core/fixtures/vectors-keyfile.json` and verified independently by `scripts/verify-vectors.mjs` (zero Rust crates linked).

4. **Strict biometric blocking (Policy A):**
   - While local keyfile 2FA is active on a vault, `osm-vault-core` refuses all password-only and wrapping-key shortcut unlock methods (`unlock`, `unlock_returning_wrapping_key`, `unlock_with_wrapping_key`, `derive_wrapping_key`, `check_wrapping_key`, `verify_password`, `change_password`) with `Error::KeyfileRequired`.
   - Desktop and Mobile immediately purge any existing OS keystore/keychain biometric record for that vault slot when keyfile 2FA is enabled, refuse enabling biometrics while keyfile 2FA is active, and hide the biometric unlock prompt on locked keyfile vaults.

5. **Lifecycle and disaster recovery:**
   - **Enable:** Requires unlocked vault + current password verification + valid keyfile. Rewraps `root_key` under `password+keyfile` with fresh salt/nonce and default KDF parameters, writes `unlock_factors`, and purges biometrics.
   - **Rotate:** Requires unlocked vault + current password + current keyfile + new keyfile. Rewraps `root_key` under `current_password + new_keyfile` with fresh salt/nonce.
   - **Change password:** `change_password_with_keyfile` verifies current password + current keyfile and rewraps `root_key` under `new_password + same_keyfile`, preserving keyfile 2FA.
   - **Remove:** Requires unlocked vault + current password + current keyfile. Rewraps `root_key` under `current_password` alone (`b"password"` AAD) and drops `unlock_factors`.
   - **Disaster recovery (lost keyfile or forgotten password):** `recovery_wrapped_key` remains wrapped independently under `OSM-RK1-...` (`b"recovery"` AAD). Calling `Vault::reset_password(recovery_key, new_password)` unlocks via the recovery key, rewraps `root_key` under `new_password` alone, and drops `unlock_factors` atomically so the owner is never permanently locked out if they kept their Emergency Recovery Key.

### 2. Track B — Reserved extension slot for FIDO2 CTAP2 `hmac-secret` (`#98`)

To ensure `#98` requires no breaking change to `vault_meta` or `unlock_factors`:

- Future hardware-key 2FA will allow registering **two or more** FIDO2 credentials (primary + backup security keys) in a separate optional STRICT table:
  ```sql
  CREATE TABLE IF NOT EXISTS hardware_unlock_wrappers (
      credential_id BLOB PRIMARY KEY CHECK(length(credential_id) BETWEEN 1 AND 256),
      label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 64),
      hmac_salt BLOB NOT NULL CHECK(length(hmac_salt) = 32),
      nonce BLOB NOT NULL CHECK(length(nonce) = 24),
      wrapped_key BLOB NOT NULL CHECK(length(wrapped_key) = 48),
      created_at INTEGER NOT NULL CHECK(created_at >= 0)
  ) STRICT;
  ```
- Each wrapper will combine `Argon2id(password, password_salt, kdf)` with the CTAP2 `hmac-secret` output using `HKDF-SHA256(ikm = password_key || hmac_secret, salt = vault_id || password_salt || credential_id, info = "osm-password-fido2-v1")` and `aad = key_wrap_aad(vault_id, b"password+fido2")`, with `unlock_factors.mode` extended to record the active hardware factor policy while keeping `recovery_wrapped_key` independent.
- Any OS HID / WebAuthn FFI needed by `#98` remains isolated inside `osm-desktop-session` (preserving `#![forbid(unsafe_code)]` across `osm-vault-core` and `open-secret-manager`), and no new FIDO2/CTAP2 crate will be added until a dedicated `#98` implementation review validates license compatibility and `cargo audit`.

## What it does not give

- **Protection if the keyfile is stored in the same directory or cloud folder as `vault.sqlite3`.** Keyfile 2FA only provides meaningful second-factor separation when kept on separate media (for example, a removable USB drive) or outside the backup/sync location holding `vault.sqlite3`.
- **Hardware-bound non-extractability.** Unlike a FIDO2 hardware token (#98), a local keyfile is a file that can be copied by any process with read permission to its mount point while attached.
- **Biometric convenience while keyfile 2FA is active.** Policy A intentionally disables Touch ID / Windows Hello / Android & iOS biometrics on keyfile-protected vaults so the keyfile cannot be bypassed.

## Milestones and verification

- **M1 — ADR-0007, `osm-vault-core`, Desktop, and `osm-cli` (this PR, Part of #82):**
  - `docs/adr/0007-two-factor-vault-unlock.md`, `crates/vault-core/src/keyfile.rs`, `storage.rs` + `crypto.rs` integration, `fixtures/vectors-keyfile.json`, `scripts/verify-vectors.mjs` independent check, `keyfile_tests.rs`.
  - Desktop Unlock/Settings/Export/ChangePassword keyfile UI, Policy A biometric blocking & keystore purge, `en`/`ko` translations, Rust and Playwright WebKit tests.
  - `osm-cli --keyfile <path>` support across `list`, `totp`, `ssh-pubkey`, `run`, and `verify-backup --vault`, plus shell completions and CLI integration tests.
- **M2 — Mobile Android & iOS (`crates/mobile`, `apps/mobile/{android,ios}`, Closes #82):**
  - UniFFI keyfile 2FA APIs + Policy A biometric purge, Compose & SwiftUI unlock/management flows, bounded private file staging without FFI byte exposure, and EN/KO parity.
- **M3 — Hardware key 2FA (`#98`, deferred):**
  - Implement Track B (`hardware_unlock_wrappers`) once CTAP2 crate evaluation and physical-key test strategy are approved.
