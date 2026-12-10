# For an outside reviewer

Open Secret Manager is a password manager in which each device keeps its own
encrypted vault and the devices sync with each other directly on a local
network, with no server. This packet says what to look at and in what order,
where the evidence is, and what we would most like a reviewer to answer. It
has not been reviewed by anyone outside the project; this is the request.

## Read first

1. [Threat model](threat-model.md): the attackers, the boundaries, and what
   is out of scope.
2. [Formats](formats.md): every stored and wire format, frozen since Phase
   6a, with the rules for changing one.
3. [Implementation status](implementation-status.md): the evidence for each
   part, labelled by how it was checked, and what each part still lacks.
4. [Release](release.md): the supported configurations, the remaining risks
   we publish, and how a package is built and checked.
5. [Disaster recovery](disaster-recovery.md): what the owner keeps and does
   when devices are lost.

## The code

About 124,100 lines of Rust, TypeScript, Kotlin, and Swift, tests included. Each part below counts the lines of the source files `git ls-files` lists in its folders (`.rs`, `.ts`, `.tsx`, `.mjs`, `.kt`, `.swift`), tests included, frozen fixtures and generated bindings left out, rounded to the hundred (recounted on 2026-12-04); `apps/desktop/src-tauri` is counted without its `session` folder, which has its own row.

| Part | Lines | What it does | Look at |
| --- | --- | --- | --- |
| `crates/vault-core` | 23,100 | The encrypted vault: keys, revisions, signatures, the history of each item, trash dismissal (`dismiss_deleted`, `empty_trash` via signed purge tombstones), held revisions, backups, recovery, structured cards & identities (`card.rs`, `identity.rs`), imports (Bitwarden JSON, FIDO CXF JSON, Chrome/Firefox/KeePassXC/1Password CSV), portable FIDO CXF 1.0 JSON export (`export.rs`, `Vault::export_fido_cxf`, `Vault::verify_password`), tags (`normalize_tags`), on-device password health, RFC 6238 SHA-1/256/512 TOTP with TTL (`TotpCode`), and passkeys: making and signing with one (browser JSON & iOS `from_parts`), and which sites it is for | `src/crypto.rs` (every primitive and each AAD); `src/storage.rs`: `verify_revision`, `validate_shape`, `is_active_author`, `apply_encrypted_revision`, `dismiss_deleted`, `empty_trash`, `verify_password`, `export_fido_cxf`, `restore_backup`, `fork`, `reset_password`; `src/import.rs`: `parse_fido_cxf`, `parse_bitwarden`, bounded zeroized deserialization; `src/export.rs`: `export_fido_cxf_bytes` (zeroized two-pass serialization, optional passkey private-key toggle, `0600` `create_new` write); `src/card.rs`, `src/identity.rs` (`IdentityChange`, write-only secret government IDs); `src/model.rs`: `normalize_tags`; `src/health.rs`: `Check` (ephemeral-key HMAC-SHA256 reuse check with no plaintext retention); `src/passkey.rs`: `rp_id_allowed` (which sites a passkey is for), `Registering::{from_options,from_parts}` and `Signing::{from_options,from_parts}` (what a request may ask), `Passkey::assert`, `check_written` (what this device may write) and `keep_all` (no passkey lost to a resolution or a restore); `src/util.rs`: `generate_password`, `generate_passphrase`, `totp_code_with_ttl`, `validate_totp_input` |
| `crates/vault-membership` | 8,100 | Which devices belong to a vault, decided by a Raft majority (OpenRaft 0.9) over signed requests, including ML-KEM-768 `pq_recipient_key` registration (`RegisterPqKey`), membership-preserving key rotation (`RotateKey`), and `OSK2` anti-downgrade enforcement | `src/state.rs`: `is_enrolled`, `complete`, `register_pq_key`, `rotate_key`, `check_envelope` (mandatory `OSK2` once `pq_recipient_key` is set), `authority_digest` (`osm-pairing-authority-pq-v1`), and how keys and authority follow signed enrollment rather than Raft membership |
| `crates/vault-peer` | 16,500 | Pairing wire v3 with a six-digit code the owner compares on both screens (binding `joiner_pq_key` and v2 relay invitations), sync, and the members' channel, over TLS 1.3 with pinned certificates and RFC 10024 `X25519MLKEM768` hybrid post-quantum key exchange (`libcrux-ml-kem` + `ring`); the relay (`osm-relay`) and a device's way through it | `src/pq.rs`: `X25519_MLKEM768`, `tls_crypto_provider`, RFC 10024 byte order (`ML-KEM || X25519`), FIPS 203 public-key modulus check (`validate_public_key`), `ZeroizingMlKem768PrivateKey`, and `hybrid_component` 1-RTT classical fallback; `src/pairing.rs`: `pre_transcript_v3`, `transcript_v3`, `short_code_v3`, `Joiner::finish_enrollment` (`open_hybrid`), `Invitation::decode` (v1/v2 relay binding), `PairingConnection::take_relay`; `src/transport.rs`: frame limits before authentication, and `run_session` (it reads the peer's frames while it sends); `src/session/inventory.rs`: how two devices compare what they hold, and what a peer's IDs must be; `src/control.rs`: `Traced` (tracing every member's `pq_recipient_key` including founder's, and `RotateKey`), `grant_requests` 256-envelope chunking, and what a vault takes from committed membership; `src/members.rs`: `take_in` and `AddressBook::claim` (which addresses a roster may change, and whose); `src/relay.rs`: what the relay checks, and that a device registers only under its own certificate's pin |
| `crates/vault-sync` | 2,800 | Key envelopes (`OSK1` classical HPKE and `OSK2` hybrid X25519 + Cryspen `libcrux-ml-kem` ML-KEM-768 HPKE PSK mode) and one-use invitation tokens | `src/hpke_keys.rs`: deterministic ML-KEM-768 `(d, z)` derivation from `recipient_secret`, FIPS 203 `validate_public_key`, `Drop` zeroization of `PqRecipientPrivateKey`, `OSK2` `psk_id`/AAD binding (`seal_epoch_key_hybrid`, `open_epoch_key_hybrid`), and frozen fixtures (`vectors.txt`, `vectors-osk2.txt`) |
| `crates/origin` | 290 | The rule for which page a login may be filled into: the exact origin (a passkey's sites follow another rule, in `vault-core`'s `src/passkey.rs`) | all of it |
| `crates/browser-link`, `apps/native-host`, `crates/vault-browser` | 9,900 | The browser path for logins, sign-up/change-password forms (`signup_request` / `signup_reply` v2), cards, non-secret contact/address identities (`identity_request` / `identity_reply` v2), and passkeys: messages and frames, the host a browser starts (it holds no vault), Unix socket and Windows named-pipe transport ([ADR 0001](adr/0001-windows-browser-link.md)), and the desktop's end where a request waits for the owner | `crates/browser-link/src/message.rs`: `SignupRequest::check`, `IdentityRequest::check`, `Response::{answers_signup,answers_identity}`, strict duplicate-key rejection; `crates/vault-browser/src/desk.rs`: `approve`, `approve_other`, `approve_new_login`, `approve_update_password`, `approve_card`, `approve_identity`, `approve_passkey_create`, `approve_passkey_get`, and `submit` (a page's request gives way to the owner's); `crates/vault-browser/src/broker.rs`: `check`; `apps/native-host/src/host.rs`: what it checks before passing a request on, and which answers it hands back |
| `apps/desktop/src-tauri` | 16,500 | The desktop app's native side: commands, devices and sync (including away-from-network relay invitations), structured cards & identities (`IdentityDetail`/`IdentityInput`), write-only custom fields (`CustomFieldInput`), trash dismissal (`dismiss_deleted_entry`/`empty_trash`), opt-in biometric vault unlock (`src/biometric.rs`), live TOTP code + TTL (`current_totp`), tags, password health, manual update check, the browser socket/pipe, archives, backups, imports (including FIDO CXF), portable FIDO CXF export (`src/export.rs`), settings, and the count in the keystore that finds the vault's file set back (`src/rows_seen.rs`) | `src/lib.rs` (which secrets cross to the window: the stored password, one-time secret, card number/code, identity government IDs, and custom fields' values never do), `src/history.rs` (`dismiss_deleted_entry`, `empty_trash`), `src/biometric.rs` (XChaCha20-Poly1305 sealing into `biometric-unlock.json` under OS keystore key, macOS `evaluatedPolicyDomainState` AAD binding, invalidation on password/vault changes), `src/import.rs` (an export is read here and only counts reach the window), `src/export.rs` (password re-verification before save dialog, direct native `0600` write, only counts returned to the window), `src/browser.rs` (`approve_fill`, `approve_fill_other`, `approve_new_login`, `approve_update_password`, `approve_card`, `approve_identity`, and `approve_passkey`: when the owner counts as verified), `src/network.rs` (`start_invite`'s `away`, `recover_vault`, `restore`), `src/settings.rs` (what `settings.json` may hold) |
| `apps/desktop/src-tauri/session` | 2,700 | `unsafe` code, with `crates/unix-peer-cred` (a socket peer's account) and `crates/win-pipe-acl` (the browser pipe's access list): registering for macOS and Windows session notifications to lock on sleep/screen lock, concealing copied secrets from clipboard history/cloud sync, and asking macOS (Touch ID / `evaluatedPolicyDomainState` or password) or Windows (Windows Hello `UserConsentVerifier`) to verify the owner for passkeys or biometric vault unlock | `src/macos.rs`, `src/windows.rs`, `crates/unix-peer-cred/src/lib.rs`, `crates/win-pipe-acl/src/lib.rs` |
| `apps/desktop/src`, `apps/browser-extension/src` | 7,700 | The window (structured cards & identities, write-only custom fields editor, trash dismissal/empty trash, FIDO CXF import & password-confirmed export, tags, live TOTP countdown, biometric unlock settings/lock UI, sign-up/change-password `FillPanel`, `IdentityFillPanel`), and the extension (0.1.4) | `apps/browser-extension/src/background.ts` (what a reply must match before it is filled, transparent `signup_request` / `identity_request` → `fill_request` v1 fallback on older apps; `servePasskey`: which page's passkey request is taken, and with what origin; `followAccess`: the scripts it puts into pages only while it has access to all sites); `content.ts` (`findNewPasswords`, `findIdentity`, `fillIdentity`, multi-field confirmation filling, `maxlength` hint); `passkey-bridge.ts` and `passkey-page.ts` (isolated passkey page/content IPC) |
| `crates/mobile` | 8,300 | The phone apps' one interface to the shared code (UniFFI bindings for Kotlin and Swift): a device of a vault that joins without a vote (direct or via v2 relay invitation), unlocks, reads, writes (logins, notes, cards, identities, write-only custom fields with 3-way rebase, and tags), trash dismissal (`dismiss_deleted`/`empty_trash`), FIDO CXF 1.0 portable export & bounded preview/confirm import (`export_fido_cxf_to_file`, `preview_fido_cxf_file`, `confirm_import`, `cancel_import`), live TOTP + `is_valid_totp_uri`, checks password health, fills (logins, cards, non-secret identities), saves, Android & iOS passkeys, and syncs while the app is open | `src/fill.rs` (what a phone offers, fills, and saves into, and for whom: a page only its own origins' logins, an app only those chosen for it, sealed in `app-logins.json`): `offer`, `fill`, `update_saved`, `save_new`, `fill_card`, `offer_identities`, `fill_identity`; `src/lib.rs`: what crosses into Kotlin and Swift (`IdentityDetail`/`IdentityDraft` with write-only government IDs, `CustomFieldDraft`, `IdentityFill` with non-secret contact/address fields only, `CxfExportSummary`/`CxfImportSummary` with counts only), `dismiss_deleted`, `empty_trash`, `export_fido_cxf_to_file`, `preview_fido_cxf_file`, `confirm_import`, `cancel_import`, `one_time_code_with_ttl`, `is_valid_totp_uri`, `password_health`, `check_passkey_request`, `passkey_creation`, `create_passkey`, `passkey_sign_in`, `sign_in_with_passkey`, `ios_passkey_creation`, `ios_create_passkey`, `ios_passkey_sign_in`, `ios_sign_in_with_passkey`; `src/runtime.rs`: relay-join persistence only after enrollment completes, `pending_import` cleared on lock |
| `apps/mobile/android` | 14,800 | The Android app (logins, notes, cards, structured identities, write-only custom fields editor, trash dismissal/empty trash, SAF FIDO CXF import/export, tags, live TOTP + `otpauth://` QR scanner), its autofill service (logins, sign-up strong-password generation, cards, non-secret contact/address identities), and its Android 14+ Credential Manager provider (passkeys + `TYPE_PASSWORD_CREDENTIAL`) | `app/.../Attention.kt`, `MainActivity.kt` (structured card & identity editors/filters, `CustomFieldsEditor`, `DeletedList`, `CxfImportScreen`, `CxfExportScreen`), `VaultSession.kt` (health checks narrowed to unlock/writes/syncs/list changes/60s timer; bounded SAF staging + immediate zero-wipe), `autofill/Requester.kt`, `Form.kt`, `LinkedSites.kt`, `OtherFieldService.kt`, `FillActivity.kt`, `SaveActivity.kt` and `PendingSave.kt`, `GenerateActivity.kt`, `BiometricUnlock.kt`, `FingerprintPrompts.kt`, `VaultApp.kt`, `VaultAutofillService.kt`, `ScanInvitation.kt` (invitations + 2FA `otpauth://` QR), `CardForm.kt`, `CardFillActivity.kt`, `IdentityForm.kt`, `IdentityFillActivity.kt`, `passkey/PasskeyAsker.kt`, `passkey/PasskeyProviderService.kt` (passkeys + Credential Manager passwords with locked zero-leakage), `passkey/PasskeyActivity.kt` |
| `apps/mobile/ios` | 7,000 | The iOS app (logins, notes, cards, structured identities, write-only custom fields editor, trash dismissal/empty trash, document-picker FIDO CXF import/export, tags, live TOTP + `otpauth://` QR scanner) and its AutoFill extension (passwords, inline sign-up strong-password generation, iOS 17+ Passkeys, iOS 18+ text insertion for logins/cards/identities, iOS 26.2+ save) | `App/Attention.swift`, `App/Screens.swift` (structured card & identity editors/filters, custom fields section, `DeletedList`, `CxfImportScreen`, `CxfExportScreen`, `DocumentExportSheet`), `App/VaultModel.swift` (bounded security-scoped CXF import + zero-wiped temp staging), `Shared/FillRequester.swift`, `Shared/Generator.swift`, `Shared/GeneratorOptions.swift`, `AutoFill/CredentialProviderViewController.swift`, `AutoFill/FillModel.swift` (`fill`, `saveNew`, `update`, `saveAndFillNew`, `updateAndFill`, `createPasskey`, `signInWithPasskey`, `InsertField.of`, fresh-unlock/biometrics-only UV + fail-closed password verification), `AutoFill/FillView.swift`, `Shared/BiometricUnlock.swift`, `App/ScanInvitation.swift` |

Everything else in the Rust workspaces forbids `unsafe`; those three crates
allow it only in their platform calls, and `crates/mobile` denies it in its
own code but holds the foreign function interface UniFFI generates, which
is made of it. Nothing writes a log, but for one line the generated iOS
bindings print (see the threat model).

## Trust boundaries in one paragraph each

**Disk.** A vault file holds ciphertext, signed revision headers, and
wrapped keys (256-bit symmetric Argon2id + XChaCha20-Poly1305). The password (Argon2id) or the recovery key unwraps a
per-device root key, which unwraps the rest. Since format 8 (Phase 10) a
seal under the root key covers which rows the file holds; rows a file
writer takes out or changes are reported at the next unlock. A file
writer can still roll the file back, whole or the sealed rows together with
their seal, without detection; that is a published risk. Beside the vault,
`control.sqlite3` stores the unencrypted Raft control log; since 2026-12-09
its epoch-key envelopes use hybrid post-quantum `OSK2` (X25519 + Cryspen
`libcrux-ml-kem` ML-KEM-768 via RFC 9180 HPKE PSK mode) with anti-downgrade
enforcement once a device registers its ML-KEM-768 key, eliminating the
sole classical asymmetric disk-side HNDL surface for newly sealed epochs. Opt-in desktop
biometric vault unlock (macOS Touch ID / Windows Hello, since 2026-12-02)
seals this device's password into `biometric-unlock.json` with
XChaCha20-Poly1305 under a random wrapping key kept in the OS keystore
(`org.opensecretmanager.biometric-unlock`, binding macOS
`evaluatedPolicyDomainState` in AAD); unlike phone hardware-gated keys, the
biometric check is enforced by the app process while the keystore protects
the wrapping key at rest.

**Devices.** Every revision is signed by its device and verified against
the vault's authorized authors before it joins the history; anything else
is held for the owner. Which devices are authors—and each member's
post-quantum ML-KEM-768 recipient key, including the founder's—follows
signed enrollment, `RegisterPqKey`, `RotateKey`, and removal requests
committed by a majority of the voting devices. Raft itself is not
trusted for authority: its membership entries carry no signature.

**Network.** Members talk over TLS 1.3 with both certificates pinned in
committed membership, preferring RFC 10024 hybrid post-quantum key exchange
(`X25519MLKEM768`, Cryspen `libcrux-ml-kem` + `ring` X25519, since 2026-12-08)
with 1-RTT fallback to classical key exchange for earlier builds. Before authentication, frames are limited to 64 KiB
and to a time limit. Pairing binds both sides to a transcript whose short
code the owner compares. Since Phase 16 a device keeps several addresses
for each other (its VPN's, IPv6), and may reach them through a relay the
owner runs (`osm-relay`), which joins two connections by one-use tickets
and passes the devices' pinned TLS along: it sees which pins talk, when,
and how much, and can drop connections, but not read or pass for a
device. Its code, with a token that only admits to it, is kept in the
vault and in each device's peer store, sealed by the system's keystore
where there is one (since 2026-11-25) and otherwise unsealed. Since Phase
21, a version 2 invitation can carry that relay code so a new device can
join away from the inviter's networks; the joiner holds the relay in
memory while pairing and writes it to the peer store only once enrollment
completes. The desktop app's manual **Check for updates** button (since
0.1.5) is the only other outbound request: a single HTTPS GET to GitHub's
releases API on user click, with no automatic download or telemetry.

**Browser.** The extension asks only when the owner presses its button; the
host relays and checks; the desktop app releases a login only when the
owner picks it in the app, for the page's exact origin (or another login
only after an explicit mismatch warning and confirmation), and only under
the unlock the choice was made in. On a sign-up or change-password page
(since 2026-12-03), the extension sends a `signup_request` (version 2,
falling back transparently to `fill_request` v1 on older apps) with any
`maxlength` cap; the desktop app generates a strong password (refusing
fields under 8 characters), saves a new login or updates an existing
exact-origin login's password first, and fills all visible new-password and
confirmation fields (`signup_reply`) without submitting the form. A card
goes to any `https` page the owner chooses it for, and to a frame of
another site only once the owner gave the extension access to all sites, a
switch off by default. On a top-level `https` contact or address form
(since 2026-12-03), the extension sends an `identity_request` (version 2)
naming only visible non-secret contact/address fields; the desktop app
releases only those requested non-secret fields (`identity_reply`) after
explicit choice and cooldown, and government ID numbers (SSN, passport,
license) are excluded by type and never autofilled. With access to all
sites on, a page can also start a request, for a
passkey, by calling WebAuthn while the owner is using it: the extension
takes it only from the page itself, with the origin the browser reports,
and the app signs only for a site the page is under, after the owner
chooses, verified by Touch ID, Windows Hello, or a password when the site
asks.

**Phones.** A phone runs the same shared code as a member without a vote,
locks when its app leaves the screen, and can keep its password behind the
phone's biometrics, which it asks for by itself when it shows the vault
locked, as the app comes back or a fill, save, or passkey screen opens,
though not after the owner's own Lock (Phase 19); on Android the owner can have it stay unlocked for 1,
5, or 15 minutes, an hour, or 4 hours after the app is left or the screen
turns off (a minute unless changed), though on a phone without a lock
screen the screen turning off locks it at once (2026-11-17). Its autofill fills only after the
owner unlocks and chooses on the app's own screen; on Android, while the
vault stays unlocked, the system's list under a field, or the keyboard's
strip, names the logins offered there, and choosing one fills it. That list is read without waiting for
the app's other calls (`VaultSession.offer`), so that going online or a sync cannot make it late: it
names nothing while the vault is locked, once a lock is asked for though not yet run, or once the time
it stays unlocked for has run out. On Android a page's domain is believed
only from a browser on Google's published list, checked by its signing
certificate, and Android does not say the page's port; any other app is
offered only logins the owner chose for it, and suggested those of a site
whose links Android verified for it. On iOS the system says who
asks; an app it names by nothing gets a choice the owner makes after a
warning. A save of what another app's form sent can change only the
password of a login that form could be filled with; anything else is a new
login, and nothing is written before the owner unlocks and chooses. On both
Android (Phase 19) and iOS AutoFill (since 2026-12-03), a sign-up or change
of password offers a strong password made with the owner's generator
settings: once the owner unlocks and chooses, it is written to the vault
before filling under the same `Requester` rules (a new login, or updating
the password of a login that form could be filled with, keeping the old one
in history). On Android 14 and later the app answers both passkey and
password (`TYPE_PASSWORD_CREDENTIAL`, since 2026-12-02) requests through
Android's Credential Manager with locked-vault zero-leakage: it signs a
browser's passkey client data only for a browser on Google's list, and for
any other app makes the client data for that app's own origin
(`android:apk-key-hash:`), after warning the owner the first time it asks
for a site's passkeys. On iOS 17 and later (since 2026-12-02), the AutoFill
extension likewise answers passkey registration and sign-in requests
(`ProvidesPasskeys`) with zero `ASCredentialIdentityStore` pre-registration
and strict fresh-unlock / biometrics-only / fail-closed vault-password user
verification.

## The evidence

- `scripts/check.sh --network --browsers` runs every check: formatting,
  lints with warnings as errors, Rust unit/integration/property tests
  across the vault, membership, pairing and sync (in process, between
  processes, and in desktop shells), browser link/host/broker, and desktop
  biometric sealing; the extension's headless Chromium and Firefox E2E
  tests (including sign-up/change-password generation and v1 fallback;
  Firefox skips one test of its own passkeys); and the dependency policy
  and advisory audits. Automated CI runs across all three desktop OSes on
  every push and pull request: `.github/workflows/ci.yml` (`ubuntu-22.04`
  and `macos-15`, including 63 Playwright WebKit desktop window tests) and
  `.github/workflows/windows.yml` (`windows-latest` MSVC build and tests,
  including the Windows named-pipe browser link), plus weekly scheduled
  advisory audits and coverage-guided fuzzing across all eleven targets in
  `.github/workflows/fuzz.yml` (`ubuntu-22.04`, also runnable via
  `workflow_dispatch`). With `--mobile`
  `scripts/check.sh` also runs the phone tests: the bindings in an iOS
  simulator and on an Android emulator, and the two apps' UI, AutoFill,
  and Credential Manager tests through the real shared code. With `--linux`
  it runs the desktop's Linux code in a container, and drives the real app
  there end to end. The fuzz targets are linted and audited every run; with
  `--fuzz` they also run, five minutes each by default.
- Frozen formats: files every build reads, in each crate's `fixtures/`.
- Property tests on every parser that takes outside input, and crash tests
  that kill a process writing to a vault (Phase 6a stop 2); coverage-guided
  fuzzing of eleven targets over those parsers, `scripts/fuzz.sh` (including
  `import` across 6 formats including FIDO CXF + SHA-256/512 TOTP, `passkey_options` across
  browser JSON and iOS `from_parts`, and `browser_messages` covering
  `Request::read` including `signup_request` / `identity_request` v2 and
  `Response::read` including `signup_reply` / `identity_reply`), with
  minimized corpora kept in `fuzz/corpus/`.
- The release scripts and the reproducibility check: see
  [release.md](release.md).

## What we would most like answered

1. Is any secret disclosed to a party the threat model excludes: to a device
   that was removed, to a page other than the login's exact origin, or to
   the window of the desktop app?
2. Can a device that was never enrolled, or was removed, get its revisions
   accepted or be given a key, by any sequence of Raft entries, requests,
   or sync messages? (A property test found one such path in Phase 6a and
   it was fixed; see `is_enrolled`.)
3. Are the AAD and signature domains in `crypto.rs` and `biometric.rs`
   enough to keep values from one place being accepted in another?
4. Is the pairing transcript and its six-digit code a sound way to bind the
   two devices, given that the owner compares it by eye?
5. Is anything in the frozen formats a mistake that will be costly to keep?
6. On the phones, is it sound to believe a page's domain from the browsers
   on Google's list, and to let the owner pick a login for an app that
   cannot be checked against its address?
7. Is the relay sound as a party that sees only TLS between devices: its
   tickets travel in the clear, its token lives in the vault and in each
   peer store, and a removed device keeps the token until the owner makes
   a new one?
8. Are passkeys sound as kept here: their keys in the vault, synced and
   backed up as passwords are; user verification claimed only when the
   owner was verified in that request; a site's passkeys given only to
   pages under it, by the public suffix list; a counter of 0; on Android, a
   browser's client data signed only for a browser on Google's list; and on
   iOS, `ProvidesPasskeys` with zero `ASCredentialIdentityStore`
   pre-registration and 60-second fresh-unlock / biometrics-only /
   fail-closed vault-password UV?
9. With the extension's access to all sites turned on, can a page, a frame
   in it, or another site get a passkey signed, or a card's fields, that
   the owner did not choose for it?
10. On Android, desktop browsers, and iOS AutoFill, can a sign-up or
    change-password form, by how it names or hides its fields, get a
    generated password filled where the owner would not see it, or update
    a login's password that the owner did not mean to change?
11. For opt-in desktop biometric vault unlock (`biometric-unlock.json` + OS
    keystore wrapping key + macOS `evaluatedPolicyDomainState` AAD), is the
    threat-model boundary and automatic invalidation sound given ad-hoc
    macOS signing and unpackaged Windows binaries?
12. For the hybrid post-quantum layer built on Cryspen's pure-Rust
    `libcrux-ml-kem` (`X25519MLKEM768` RFC 10024 TLS 1.3 in `vault-peer/src/pq.rs`,
    `OSK2` X25519 + ML-KEM-768 RFC 9180 HPKE PSK mode in `vault-sync/src/hpke_keys.rs`,
    `RegisterPqKey`/`RotateKey` and `OSK2` anti-downgrade in `vault-membership/src/state.rs`,
    and pairing wire v3 in `vault-peer/src/pairing.rs`), are the domain
    separations, deterministic `(d, z)` key derivation from `recipient_secret`,
    `psk_id`/AAD bindings, FIPS 203 public-key modulus checks, and `Traced`
    verification free from downgrade, confusion, or key-substitution flaws?

## What is known to be missing

The full list is the right-hand column of the delivery matrix in
[implementation-status.md](implementation-status.md). In short: no outside
review until this one; macOS and Windows packages are not signed with a
paid vendor identity (no Apple notarization, no Windows Authenticode);
coverage-guided fuzzing runs on a weekly CI schedule
(`.github/workflows/fuzz.yml`, minutes per parser) and on request, rather
than continuously 24/7; the native lifecycle locks were tried for real on macOS for
a screen lock and a sleep (Phase 14), and after a screen saver and a user
switch the app was found locked without saying by what (Phase 15), on
Linux only in a container, and on Windows session locking, clipboard
history/cloud exclusion, Credential Manager rollback counts, and Windows
Hello prompts are implemented and built/tested in CI
(`.github/workflows/windows.yml`) but not yet manually tried on a physical
Windows desktop; live interactive Touch ID prompts on a packaged macOS
`.app` (for vault unlock and passkeys) were not driven by an automated
test; the backup screens and the system's file dialogs were driven in the
real app only on Linux; the desktop app (`desktop-v0.3.0`,
macOS/Linux/Windows), browser extension (`0.1.4` live on Chrome Web Store and
Firefox Add-ons), and signed Android APK
(`android-v0.3.0`, GitHub Releases; offered to F-Droid via `fdroiddata!57672`, reopening after `2026-12-30` for F-Droid's 3-month rule) are released, while the iOS app has no release and has run only
in a simulator (live Safari/app WebAuthn passkeys and physical-camera QR
scans on iPhone and Android remain untested on real phones); portable FIDO CXF 1.0 JSON export (with password confirmation and optional passkey private keys) and bounded FIDO CXF import are implemented across `vault-core`, Desktop, Android (SAF), and iOS (document picker), while encrypted FIDO CXP protocol transfer is not yet implemented; the iOS app's AutoFill tests pass
on the iOS 26.5 simulator only with AutoFill turned on by the script, as
neither 26.5 nor 27.0 simulators here show the system's prompts for it
reliably; and Phase 21's version 2 relay invitations have not yet been
scanned with a physical phone camera or joined across real networks
through a hosted relay.
