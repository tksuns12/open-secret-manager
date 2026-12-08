# Roadmap

This document states what Open Secret Manager intends to build—and explicitly
intends **not** to build—over the next 12+ months. Dates and priorities may
shift based on security review findings and contributor availability. For what
is already implemented and verified today, see
[`docs/implementation-status.md`](docs/implementation-status.md).

## Explicit non-goals

Open Secret Manager is designed around strict owner control and minimal attack
surface. The project explicitly does **not** intend to:

- Run a hosted cloud sync service, user accounts, telemetry, or analytics.
- Introduce an in-app silent automatic updater (updates remain explicit via
  Homebrew, WinGet, F-Droid, or user-initiated release verification).
- Depend on paid platform vendor programs or closed app stores (no paid Apple
  App Store, Google Play, or paid OS notarization lock-in).
- Expose stored secrets (passwords, TOTP seeds, card numbers/CVVs, identity
  government IDs, custom field values, or plaintext exports) to WebView
  JavaScript or mobile UI state.
- Claim Byzantine fault tolerance for the membership control plane (it handles
  crashes and partitions, not malicious enrolled voters).

## Near term (0–6 months)

1. **Independent external security audit:** Complete a third-party review of
   the cryptographic design, vault/backup/wire formats, membership control
   plane, browser native-messaging link, and mobile autofill/passkey boundaries
   ([`docs/review-packet.md`](docs/review-packet.md); external audit support
   applications have been submitted to OpenSSF, OSTIF, and Mozilla MOSS).
2. **OpenSSF Best Practices Silver & supply-chain hardening:** Close remaining
   OpenSSF Best Practices Silver criteria (governance, roadmap, code of
   conduct, style guides, automated statement coverage verification, and signed
   git release tags), maintain GitHub Immutable Releases and Sigstore SLSA v1
   build provenance across desktop releases, and track upstream fixes for
   transitive OSV findings (`curve25519-dalek` via `ed25519-dalek`, Gradle
   verification metadata).
3. **Physical-device verification of remaining platform edges:** Verify live
   interactive Windows Hello and session sleep/lock on a physical Windows
   desktop, live Touch ID on a packaged macOS `.app`, physical Linux desktop
   session locking/clipboard hints (Wayland + X11), live Safari/app WebAuthn
   passkeys on a physical iPhone, and interactive SAF/Files picker flows for
   FIDO CXF 1.0 import/export on physical Android and iOS devices.
4. **Package distribution completion:** Complete initial and `0.2.1+`
   publication in `microsoft/winget-pkgs` (following `#493509`), verify F-Droid
   reproducible builds for `android-v0.2.1+`, and keep Homebrew Cask and
   Chrome/Firefox browser extensions current.

## Medium to long term (6–12+ months)

1. **Encrypted FIDO CXP protocol transfer:** Build on the shipped FIDO CXF 1.0
   portable JSON import/export across Desktop, Android, and iOS to support
   encrypted Credential Exchange Protocol (CXP) migration with compatible
   password managers when OS platform APIs stabilize across targets.
2. **Internationalization (i18n) and accessibility:** Expand zero-dependency
   localization beyond the initial English (`en`) and Korean (`ko`) catalogs
   shipped across Desktop, Browser Extension, Android, and iOS to additional
   languages, and complement the shipped WAI-ARIA, keyboard focus-trap, mobile
   heading/live-region semantics, and automated WCAG 2.1 AA contrast checks
   with live manual screen-reader sessions (VoiceOver, TalkBack, NVDA/Orca).
3. **Additional maintainers and OpenSSF Gold readiness:** Onboard at least one
   independent co-maintainer/reviewer so pull requests have two-person review
   (`bus_factor >= 2`, `two_person_review >= 50%`), add per-file SPDX
   license/copyright headers where appropriate, and raise automated statement
   and branch coverage toward OpenSSF Gold targets.
4. **Multi-device usability & self-hosted relay operations:** Improve hosted
   `osm-relay` deployment documentation/containers and real-network WAN testing
   for version 2 relay invitations scanned by physical phone cameras.
