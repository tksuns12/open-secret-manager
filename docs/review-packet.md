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

About 103,000 lines of Rust, TypeScript, Kotlin, and Swift, tests included. Each part below counts the lines of the source files `git ls-files` lists in its folders (`.rs`, `.ts`, `.tsx`, `.mjs`, `.kt`, `.swift`), tests included, frozen fixtures and generated bindings left out, rounded to the hundred (Phase 21; recounted on 2026-12-01); `apps/desktop/src-tauri` is counted without its `session` folder, which has its own row.

| Part | Lines | What it does | Look at |
| --- | --- | --- | --- |
| `crates/vault-core` | 19,900 | The encrypted vault: keys, revisions, signatures, the history of each item, held revisions, backups, recovery, imports, on-device password health, and passkeys: making and signing with one, and which sites it is for | `src/crypto.rs` (every primitive and each AAD); `src/storage.rs`: `verify_revision`, `validate_shape`, `is_active_author`, `apply_encrypted_revision`, `restore_backup`, `fork`, `reset_password`; `src/health.rs`: `Check` (ephemeral-key HMAC-SHA256 reuse check with no plaintext retention); `src/passkey.rs`: `rp_id_allowed` (which sites a passkey is for), `Registering::from_options` and `Signing::from_options` (what a request may ask), `Passkey::assert`, `check_written` (what this device may write) and `keep_all` (no passkey lost to a resolution or a restore); `src/util.rs`: `generate_password` (the system's random source, each kind chosen at least once, and the look-alikes left out) |
| `crates/vault-membership` | 8,100 | Which devices belong to a vault, decided by a Raft majority (OpenRaft 0.9) over signed requests | `src/state.rs`: `is_enrolled`, `complete`, and how keys and authority follow signed enrollment rather than Raft membership |
| `crates/vault-peer` | 16,600 | Pairing with a six-digit code the owner compares on both screens (including v2 invitations carrying a relay), sync, and the members' channel, over TLS 1.3 with pinned certificates; the relay (`osm-relay`) and a device's way through it | `src/pairing.rs`: `pre_transcript_v2`, `transcript_v2`, `short_code_v2`, `Invitation::decode` (v1/v2 relay binding), `PairingConnection::take_relay`; `src/transport.rs`: frame limits before authentication, and `run_session` (it reads the peer's frames while it sends); `src/session/inventory.rs`: how two devices compare what they hold, and what a peer's IDs must be; `src/control.rs`: what a vault takes from committed membership; `src/members.rs`: `take_in` and `AddressBook::claim` (which addresses a roster may change, and whose); `src/relay.rs`: what the relay checks, and that a device registers only under its own certificate's pin |
| `crates/vault-sync` | 2,800 | Key envelopes (HPKE) and one-use invitation tokens | the envelope and token code and its fixtures |
| `crates/origin` | 290 | The rule for which page a login may be filled into: the exact origin (a passkey's sites follow another rule, in `vault-core`'s `src/passkey.rs`) | all of it |
| `crates/browser-link`, `apps/native-host`, `crates/vault-browser` | 8,900 | The browser path for logins, cards, and passkeys: messages and frames, the host a browser starts (it holds no vault), Unix socket and Windows named-pipe transport ([ADR 0001](adr/0001-windows-browser-link.md)), and the desktop's end where a request waits for the owner | `crates/vault-browser/src/desk.rs`: `approve`, `approve_card`, `approve_passkey_create`, `approve_passkey_get`, and `submit` (a page's request gives way to the owner's); `crates/vault-browser/src/broker.rs`: `check`; `apps/native-host/src/host.rs`: what it checks before passing a request on, and which answers it hands back |
| `apps/desktop/src-tauri` | 13,700 | The desktop app's native side: commands, devices and sync (including away-from-network relay invitations), password health, manual update check, the browser socket/pipe, archives, backups, imports, settings, and the count in the keystore that finds the vault's file set back (`src/rows_seen.rs`) | `src/lib.rs` (which secrets cross to the window: the stored password, one-time secret, and other fields' values never do), `src/import.rs` (an export is read here and only counts reach the window), `src/browser.rs` (`approve_fill`, `approve_card`, and `approve_passkey`: when the owner counts as verified), `src/network.rs` (`start_invite`'s `away`, `recover_vault`, `restore`), `src/settings.rs` (what `settings.json` may hold: the wait before locking and the generator's choice, each read on its own, a value it does not allow read as the default) |
| `apps/desktop/src-tauri/session` | 2,300 | `unsafe` code, with `crates/unix-peer-cred` (a socket peer's account) and `crates/win-pipe-acl` (the browser pipe's access list): registering for macOS and Windows session notifications to lock on sleep/screen lock, concealing copied secrets from clipboard history/cloud sync, and asking macOS (Touch ID or password) or Windows (Windows Hello `UserConsentVerifier`) to verify the owner for a passkey | `src/macos.rs`, `src/windows.rs`, `crates/unix-peer-cred/src/lib.rs`, `crates/win-pipe-acl/src/lib.rs` |
| `apps/desktop/src`, `apps/browser-extension/src` | 5,700 | The window, and the extension (0.1.2) | `apps/browser-extension/src/background.ts` (what a reply must match before it is filled; `servePasskey`: which page's passkey request is taken, and with what origin; `followAccess`: the scripts it puts into pages only while it has access to all sites); `passkey-bridge.ts` and `passkey-page.ts` (isolated passkey page/content IPC: what a page can tell the extension, and what it cannot) |
| `crates/mobile` | 6,700 | The phone apps' one interface to the shared code (UniFFI bindings for Kotlin and Swift): a device of a vault that joins without a vote (direct or via v2 relay invitation), unlocks, reads, writes, checks password health, fills, saves, and syncs while the app is open | `src/fill.rs` (what a phone offers, fills, and saves into, and for whom: a page only its own origins' logins, an app only those chosen for it): `offer`, `fill` (`owner_chose`: a login the owner picked on the phone just now), `update_saved`, `save_new`, `fill_card`, and the choices kept in `app-logins.json`; `src/lib.rs`: what crosses into Kotlin and Swift, `password_health`, `check_passkey_request`, `passkey_creation`, `create_passkey`, `passkey_sign_in`, `sign_in_with_passkey`; `src/runtime.rs`: relay-join persistence only after enrollment completes |
| `apps/mobile/android` | 13,000 | The Android app, its autofill service, and its passkey provider | `app/.../Attention.kt`, `VaultSession.kt` (health checks narrowed to unlock/writes/syncs/list changes/60s timer, excluded from reads, app switches, and `forPasskey`), `autofill/Requester.kt` (when a page's domain is believed), `Form.kt` (which fields take the username and the password, and which a new password: `newPasswords`), `LinkedSites.kt` (which sites name an app as their own), `OtherFieldService.kt` (what the accessibility service reads, for which app, and which field it fills), `FillActivity.kt`, `SaveActivity.kt` and `PendingSave.kt` (what a save may change, and where the form's password waits), `GenerateActivity.kt` (a password made at a sign-up: what it may change, written before the form is sent, and which fields it fills), `BiometricUnlock.kt`, `FingerprintPrompts.kt` and `VaultSession.takeAskAtOnce` (when the fingerprint is asked for without a tap, and never after the owner's Lock), `VaultApp.kt` and `VaultSession.onBackground` (locking when the app is left, at once or after the time chosen), `VaultAutofillService.kt` and `VaultSession.offer` (what the system's list and the keyboard's strip name while the vault is unlocked, read beside the app's other calls), `ScanInvitation.kt` (what a scanned QR code may be, and that no frame is kept), `CardForm.kt` and `CardFillActivity.kt` (which fields take a card's, and that a hidden one takes none), `passkey/PasskeyAsker.kt` (whose origin is believed, and whose client data is signed), `passkey/PasskeyProviderService.kt` (what the system's list names while locked and unlocked), `passkey/PasskeyActivity.kt` |
| `apps/mobile/ios` | 5,200 | The iOS app and its AutoFill extension | `App/Attention.swift`, `App/VaultModel.swift` (`wentToBackground`, `becameActive`: when Face ID or Touch ID is asked for without a tap, and health checks narrowed to unlock/writes/syncs/list changes/60s timer), `Shared/FillRequester.swift` (who asks, from what iOS says), `AutoFill/FillModel.swift` (`fill`, `saveNew`, `update`, and what of an item can be inserted as text), `Shared/BiometricUnlock.swift`, `App/ScanInvitation.swift` |

Everything else in the Rust workspaces forbids `unsafe`; those three crates
allow it only in their platform calls, and `crates/mobile` denies it in its
own code but holds the foreign function interface UniFFI generates, which
is made of it. Nothing writes a log, but for one line the generated iOS
bindings print (see the threat model).

## Trust boundaries in one paragraph each

**Disk.** A vault file holds ciphertext, signed revision headers, and
wrapped keys. The password (Argon2id) or the recovery key unwraps a
per-device root key, which unwraps the rest. Since format 8 (Phase 10) a
seal under the root key covers which rows the file holds; rows a file
writer takes out or changes are reported at the next unlock. A file
writer can still roll the file back, whole or the sealed rows together with
their seal, without detection; that is a published risk.

**Devices.** Every revision is signed by its device and verified against
the vault's authorized authors before it joins the history; anything else
is held for the owner. Which devices are authors follows signed enrollment
and removal, committed by a majority of the devices. Raft itself is not
trusted for authority: its membership entries carry no signature.

**Network.** Members talk over TLS 1.3 with both certificates pinned in
committed membership. Before authentication, frames are limited to 64 KiB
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
owner picks it in the app, for the page's exact origin, and only under the
unlock the choice was made in. A card goes to any `https` page the owner
chooses it for, and to a frame of another site only once the owner gave
the extension access to all sites, a switch off by default. With it on, a
page can also start a request, for a passkey, by calling WebAuthn while the
owner is using it: the extension takes it only from the page itself, with
the origin the browser reports, and the app signs only for a site the page
is under, after the owner chooses, verified by Touch ID or a password when
the site asks.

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
login, and nothing is written before the owner unlocks and chooses. On
Android a sign-up or a change of password is also offered a password made
for it: once the owner unlocks and chooses, it is written to the vault
before the form is sent, under the same rule (a new login, or the new
password of a login that form could be filled with, the old one kept in
its history), and filled only into the form's new password fields. On
Android 14 and later the app also answers passkey requests through
Android's Credential Manager: it signs a browser's client data only for a
browser on Google's list, and for any other app makes the client data for
that app's own origin (`android:apk-key-hash:`), after warning the owner
the first time it asks for a site's passkeys.

## The evidence

- `scripts/check.sh --network --browsers` runs every check: formatting,
  lints with warnings as errors, 555 Rust tests (6 ignored worker helpers;
  covering the vault, membership, pairing and sync in process, between
  processes, and in desktop shells), the extension's 30 tests in headless
  Chromium and Firefox (Firefox skips one, of its own passkeys), and the
  dependency policy and advisory audits. `.github/workflows/windows.yml`
  runs the Rust/desktop MSVC build and tests (including the Windows
  named-pipe browser link) on `windows-latest` on every push and pull
  request. With `--mobile` `scripts/check.sh` also runs the phone tests:
  the bindings in an iOS simulator and on an Android emulator, and the two
  apps' UI and autofill tests through the real shared code. With `--linux`
  it runs the desktop's Linux code in a container, and drives the real app
  there end to end (pairing, backup and restore, archive, a conflict
  settled through its review). The desktop window's own tests
  (`apps/desktop/window/`) run in headless WebKit on its browser preview
  every time, and the fuzz targets are linted and audited; with `--fuzz`
  they also run, five minutes each by default.
- Frozen formats: files every build reads, in each crate's `fixtures/`.
- Property tests on every parser that takes outside input, and crash tests
  that kill a process writing to a vault (Phase 6a stop 2); coverage-guided
  fuzzing of eleven targets over those parsers, `scripts/fuzz.sh` (Phase 13;
  a site's passkey options since Phase 18; since 2026-11-28 also the
  members' opening exchange, an inviter's last answer, the relay's messages
  and code, the control-plane JSON, a backup file, and a vault file; since
  2026-12-01 also seeded with frozen v2 relay invitations and v2 pairing
  wire messages), with the inputs it has found kept in `fuzz/corpus/`
  (Phase 14; 1.42M runs across all 11 targets on 2026-12-01 with 0
  failures).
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
3. Are the AAD and signature domains in `crypto.rs` enough to keep values
   from one place being accepted in another?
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
   pages under it, by the public suffix list; a counter of 0; and, on
   Android, a browser's client data signed only for a browser on Google's
   list?
9. With the extension's access to all sites turned on, can a page, a frame
   in it, or another site get a passkey signed, or a card's fields, that
   the owner did not choose for it?
10. On Android, can a form, by how it names or hides its fields, get a
    password made for it filled where the owner would not see it, or a
    login's password changed that the owner did not mean to change?

## What is known to be missing

The full list is the right-hand column of the delivery matrix in
[implementation-status.md](implementation-status.md). In short: no outside
review until this one; macOS and Windows packages are not signed with a
paid vendor identity (no Apple notarization, no Windows Authenticode);
coverage-guided fuzzing runs on request, minutes per parser, not
continuously; the native lifecycle locks were tried for real on macOS for
a screen lock and a sleep (Phase 14), and after a screen saver and a user
switch the app was found locked without saying by what (Phase 15), on
Linux only in a container, and on Windows session locking, clipboard
history/cloud exclusion, Credential Manager rollback counts, and Windows
Hello passkey verification are implemented and built/tested in CI
(`.github/workflows/windows.yml`) but not yet manually tried for real
sleep, screen lock, or Windows Hello prompts on a Windows desktop; the backup screens and the system's file
dialogs were driven in the real app only on Linux; the desktop app
(`desktop-v0.1.5`, macOS/Linux/Windows), browser extension (`0.1.2`,
Chrome Web Store and Firefox Add-ons), and signed Android APK
(`android-v0.1.5`, GitHub and submitted to F-Droid) are published, while
the iOS app has no release and has run only in a simulator; passkeys are
not on iOS and cannot be exported; a password is made at a sign-up only
in Android's autofill, and the Mac unlocks only with the password, not
Touch ID, until its app is signed by a developer team; a Mac's Touch ID
for passkeys was not driven by a test; the iOS app's AutoFill tests pass
on the iOS 26.5 simulator only with AutoFill turned on by the script, as
neither 26.5 nor 27.0 simulators here show the system's prompts for it
reliably; and Phase 21's version 2 relay invitations have not yet been
scanned with a physical phone camera or joined across real networks
through a hosted relay.
