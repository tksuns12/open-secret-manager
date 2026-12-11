<p align="center"><img src="packaging/icon/icon.svg" width="112" alt="The Open Secret Manager icon: a shield with a keyhole, and three devices joined around it"></p>

# Open Secret Manager

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/tksuns12/open-secret-manager/badge)](https://scorecard.dev/viewer/?uri=github.com/tksuns12/open-secret-manager)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17545/badge)](https://www.bestpractices.dev/projects/17545)
[![CodeQL](https://github.com/tksuns12/open-secret-manager/actions/workflows/codeql.yml/badge.svg)](https://github.com/tksuns12/open-secret-manager/actions/workflows/codeql.yml)
[![Security audits & fuzzing](https://github.com/tksuns12/open-secret-manager/actions/workflows/fuzz.yml/badge.svg)](https://github.com/tksuns12/open-secret-manager/actions/workflows/fuzz.yml)

[![CI (Linux & macOS)](https://github.com/tksuns12/open-secret-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/tksuns12/open-secret-manager/actions/workflows/ci.yml)
[![Windows CI](https://github.com/tksuns12/open-secret-manager/actions/workflows/windows.yml/badge.svg)](https://github.com/tksuns12/open-secret-manager/actions/workflows/windows.yml)
[![License: GPL-3.0](https://img.shields.io/github/license/tksuns12/open-secret-manager?color=blue)](LICENSE)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-FFDD00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/gilkang)

[![Desktop release](https://img.shields.io/github/v/release/tksuns12/open-secret-manager?label=Desktop&logo=github)](https://github.com/tksuns12/open-secret-manager/releases/latest)
[![Android release](https://img.shields.io/github/v/tag/tksuns12/open-secret-manager?filter=android-v*&label=Android&sort=semver&logo=android)](https://github.com/tksuns12/open-secret-manager/releases)
[![Chrome Web Store](https://img.shields.io/chrome-web-store/v/pnjdoenkfffomcidikbkcegcpgipdjog?label=Chrome%20Web%20Store&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/pnjdoenkfffomcidikbkcegcpgipdjog)
[![Firefox Add-ons](https://img.shields.io/amo/v/open-secret-manager?label=Firefox%20Add-ons&logo=firefoxbrowser&logoColor=white)](https://addons.mozilla.org/addon/open-secret-manager/)

Open Secret Manager is an owner-controlled, peer-to-peer password manager for
computers and phones. Every device keeps its own encrypted vault. There is no
account, hosted synchronisation service, or telemetry. Devices that cannot
reach each other directly can go through a relay the owner runs themselves
(`osm-relay`), which passes their end-to-end TLS along and can read nothing
of it ([reaching devices](docs/reaching-devices.md)).

**Status.** A young project. Its maintainer uses it on their own computer
and phone, but nobody outside the project has reviewed its design or code
yet ([the review packet](docs/review-packet.md) is the request): keep a copy
of your passwords elsewhere too. To report a weakness, see
[SECURITY.md](SECURITY.md).

<p>
  <img src="docs/images/desktop-vault.png" alt="The desktop app: the vault's items, and one login" width="610">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/3.png" alt="The Android app: a login" width="175">
</p>

The desktop window on its sample data, and the Android app. A page's
request [waits in the window](docs/images/desktop-passkey.png) until you
choose; [the Devices panel](docs/images/desktop-devices.png) lists your
devices and invites new ones. What the apps keep and send:
[PRIVACY.md](PRIVACY.md).

## Getting it

A vault is made on a computer; phones join it from there.
New here? [Getting started](docs/getting-started.md) goes from nothing to a
computer, a browser, and a phone sharing one vault.

| Where | How |
| --- | --- |
| macOS 14 or later, Apple Silicon | `brew install --cask tksuns12/tap/open-secret-manager` (update with `brew upgrade --cask open-secret-manager`), or the disk image from [Releases](https://github.com/tksuns12/open-secret-manager/releases). It is not notarized, so macOS refuses to open it the first time; choose **Open Anyway** in System Settings › Privacy & Security. [Check the download](docs/release.md#how-to-verify-a-download) first. |
| Linux, x86_64 | The `.deb` from Releases. Built in a container, not yet tried on a Linux desktop. |
| Android 9 or later, 64-bit ARM | [F-Droid](https://f-droid.org/packages/org.opensecretmanager.app/) once it is accepted there, or the APK from Releases. Both are the same APK, signed with the project's key ([its certificate](docs/release.md#supported-configurations)): F-Droid builds the app from source itself and publishes the signed APK only if its build is the same, file for file. |
| iOS 17 or later | No download: build it with Xcode and sign it with an Apple developer team of your own ([how](docs/phone-trial.md#getting-the-app-onto-the-phone)). |
| Browsers: Chromium-based, Firefox 128 or later | The extension, which needs the desktop app: for Chromium-based browsers from the [Chrome Web Store](https://chromewebstore.google.com/detail/pnjdoenkfffomcidikbkcegcpgipdjog) (needs version 0.1.1 or later of the desktop app); for Firefox from [Firefox's add-ons site](https://addons.mozilla.org/addon/open-secret-manager/), or built and loaded as [its README](apps/browser-extension/README.md#building-and-loading) says. |
| Windows 10 or later, x86_64 | The `-windows-x64-setup.exe` from Releases: an installer for the signed-in user, which needs no administrator. It is not signed, so Windows SmartScreen warns the first time; choose **More info**, then **Run anyway**. [Check the download](docs/release.md#how-to-verify-a-download) first. Tried by the project's owner on one Windows computer, [as far as docs/release.md says](docs/release.md#supported-configurations). |

The project does not join app stores' or platform vendors' paid programs,
so nothing it publishes depends on one: no Apple notarization, no App
Store, no Google Play. The Android app reaches people through F-Droid,
which builds it from this repository.

## How it is built

The repository is deliberately split at the security boundary:

- `crates/vault-core` owns the encrypted local vault, unlock state, revisions,
  imports (which the desktop app offers for Bitwarden, Chrome, and Firefox
  exports), backups, recovery, password generation, and TOTP.
- `crates/vault-sync` owns authenticated ciphertext transport primitives,
  invitations, locked receipt, and epoch key envelopes. It never receives a
  plaintext record. Direct TLS sockets and the OpenRaft adapter are explicit
  integration work, not hidden behind this crate.
- `crates/vault-peer` owns owner-confirmed pairing and the revision sync
  protocol as sans-IO steps over bounded frames, carried over TLS 1.3 with
  both device certificates pinned, couples each vault to the control
  plane (enrollment, removal with key rotation, reconciliation), and carries
  the control plane's own messages and sync between any two members over
  the same pinned TLS. The `osm-peer` binary is a development CLI that runs
  one device of a vault as a process, and `osm-relay` is the relay the owner
  may run, which joins two devices' connections without holding a key of
  either.
- `crates/vault-membership` is the membership control plane on OpenRaft:
  signed enrollment and removal requests decided by a Raft majority, with
  SQLite-backed log and state. It also decides key epochs: a removal
  carries the next epoch key sealed to every remaining device, active only
  once the removal completes. Tests run it in-process, over TLS between
  listeners in one process, between separate device processes, and in the
  desktop shell.
- `crates/origin` is the one rule for which page a login may be filled
  into: HTTPS, the exact host, and the exact port.
- `crates/browser-link` defines what the browser extension, the native
  messaging host, and the desktop session say to each other. It cannot open
  a vault.
- `crates/vault-browser` is the desktop session's end of a browser fill: a
  request waits there until the owner picks a login for the page's exact
  origin or turns it down. The `osm-fill` binary is a development stand-in
  for the app.
- `apps/desktop` is a Tauri 2/React shell. Its native commands are the only
  route from the interface to the Rust core. While it is open it also
  listens for the native messaging host, shows each request from a browser
  for the owner to decide, and connects a browser by writing the host's
  manifest into that browser's folder. Its `session` crate is what it needs
  from macOS directly: notice of sleep, a screen lock, or a user switch, on
  which the app locks, and a clipboard entry that stays on this Mac and out
  of clipboard history.
- `apps/native-host` is the process a browser starts for the extension. It
  holds no vault and no key: it checks each request and passes it to the
  desktop session over a socket only the owner's account can reach.
- `apps/browser-extension` is one WebExtension source tree that builds for
  Chromium and for Firefox. On a press of its toolbar button it asks the
  app for a login for the page's origin and fills the one the owner chooses
  there. It has no access to pages otherwise and stores nothing. Its tests
  run it in headless Chromium and in headless Firefox.
- `crates/mobile` is the interface the phone apps use, through Kotlin and
  Swift bindings that UniFFI generates: one device of a vault, which joins
  from another device without a vote, unlocks, shows and copies what the
  vault holds, writes logins, cards and notes, fills logins and saves those
  another app's form sent, and syncs while the app is open.
- `apps/mobile` holds the Android and iOS apps, which join a vault from a
  computer, unlock with their password or a fingerprint or face, show and
  copy what the vault holds, create and edit logins, cards and notes, fill logins
  into other apps and into pages once the owner unlocks and chooses one,
  save a login another app or a page sent once the owner unlocks and
  chooses where, change their own password, and sync while open.
  `scripts/test-mobile.sh` runs their tests on an emulator and in
  simulators; see `apps/mobile/README.md`.

The prototype is intentionally offline-first. Local vault use does not depend
on a peer or a network. Devices pair by invitation and a six-digit code the
owner compares on both screens; the vault's devices then agree, by majority,
to enroll the new one, and any device can later be removed, which moves the
others to a new key. The desktop app does this from its Devices panel and
syncs with every member automatically wherever it reaches them: on the local
network, over the owner's VPN, or through the owner's relay; a locked device
still takes part and stores what it receives until the next unlock. There is
no discovery beyond the addresses in the invitation and those the devices
learn from each other. Each device is invited
either to vote or not: the devices that vote decide together, and a change
needs most of them reachable, so with two voters both must be. A device that
does not vote, such as a phone, holds the keys and syncs like the others and
never holds a change up; a vault of one voting computer can remove a lost
phone alone. When too many voting devices are lost to remove them, one device
can start over as a new vault with new keys from what it holds; the others
join it again. Three or more voting devices tolerate one being lost.

A backup is one encrypted file the app saves where you choose and reads back
at once; it opens with the vault's recovery key. If every device is lost, a
new computer restores it as a new vault, and the recovery key also replaces a
forgotten password. [Disaster recovery](docs/disaster-recovery.md) says what
to keep and what to do in each case.

## Development

The Rust workspace is the source of truth for security-sensitive behaviour.
GitHub Actions runs Linux, macOS, Windows, and CodeQL checks on every push and
pull request (`.github/workflows/ci.yml`, `windows.yml`, `codeql.yml`), and
`scripts/check.sh` runs the full local suite before a commit:

```text
scripts/check.sh              # formatting, lints, all tests, both interfaces, licenses,
                              # and the desktop window in headless WebKit
scripts/check.sh --network    # also the advisory audits of every dependency
scripts/check.sh --browsers   # also the extension in headless Chromium and Firefox
scripts/check.sh --mobile     # also both phone apps, in a simulator and on an emulator
scripts/check.sh --linux      # also the desktop's Linux code and the real app end to end,
                              # in a Linux container
```

The window's tests need Playwright's WebKit once: `npx playwright install webkit`
in `apps/desktop`.

Every dependency has to come from the official registry under a license a
GPL-3.0 program may include (`dependency-policy.json`, checked by
`scripts/dependencies.mjs`). Advisories the audit reports and the project
accepts are listed with their reasons in `.cargo/audit.toml`; any other one,
a yanked crate included, fails the check.

The storage and wire formats are frozen: each crate's `fixtures/` folder holds
files written by the code, which the tests read with every build. Read
[the format contract](docs/formats.md#frozen-formats-phase-6-stop-1) before
changing what is stored or sent; a frozen file is never edited or made again.

The desktop shell is developed separately because Tauri bundles platform
toolchains and native WebView dependencies:

```text
cd apps/desktop
npm install
npm run tauri:dev
```

`npm run tauri:build` packages the app. It builds the native messaging host
from the Rust workspace and puts it inside the package, beside the app's own
program, which is where the app looks for it when you connect a browser in
its Browser panel. A development run finds the host where the workspace
builds it (`cargo build -p osm-native-host`).

The browser package uses the same TypeScript source for Chromium and Firefox:

```text
cd apps/browser-extension
npm install
npm run typecheck
npm run build
npm test
npm run test:e2e
npm run test:e2e:firefox
```

The last two run the built extension in headless Chromium and in headless
Firefox with the real native messaging host; see
`apps/browser-extension/README.md` for what they need.

Before a release, read [the threat model](docs/threat-model.md), [the format
contract](docs/formats.md), and [the implementation status](docs/implementation-status.md).
[Release](docs/release.md) states the supported configurations and the
remaining risks, and how a package is built, reproduced, and checked;
[the review packet](docs/review-packet.md) is the starting point for an
outside reviewer.
They distinguish implemented primitives from the integration and platform
review gates that remain for a public stable release.

## Security boundary

The delivered core protects vault records at rest and authenticates the bounded
sync envelopes it handles. It does not yet claim a complete network path, and
it does not protect a device while its vault is unlocked, a compromised owner
device, a malicious enrolled consensus participant, or secrets that were
already displayed or copied. Raft-style membership control handles crashes and
partitions; it is not Byzantine fault tolerance. A public stable release must
complete an independent security review.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for coding standards, DCO sign-off,
testing requirements, and pull requests, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
for community standards, [GOVERNANCE.md](GOVERNANCE.md) for project roles and
decision-making, [ROADMAP.md](ROADMAP.md) for planned work and non-goals, and
[SECURITY.md](SECURITY.md) for reporting vulnerabilities privately.

## Supporting

Open Secret Manager is independent, free, and GPL-3.0 licensed, with no
accounts, subscriptions, or paid store tiers. If you find it useful and want
to support ongoing development, you can
[buy me a coffee](https://buymeacoffee.com/gilkang).

## License

GNU General Public License, version 3 only (`GPL-3.0-only`); the text is in
[LICENSE](LICENSE).
