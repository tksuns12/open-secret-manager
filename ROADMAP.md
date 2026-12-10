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
   the cryptographic design, hybrid post-quantum key exchange (`X25519MLKEM768`
   transport and `OSK2` epoch-key envelopes via Cryspen `libcrux-ml-kem`),
   vault/backup/wire formats, membership control plane, browser
   native-messaging link, and mobile autofill/passkey boundaries
   ([`docs/review-packet.md`](docs/review-packet.md); actively seeking
   independent reviewers and audit support after initial grant inquiries).
2. **Post-quantum vault migration UX & verification:** Add in-app post-quantum
   status visibility and membership-preserving epoch-key rotation (`RotateKey`)
   controls for vaults upgraded from `0.2.1`, verify `0.3.0` reproducible
   Android builds (`scripts/reproduce-android.sh`), external RFC 10024
   `X25519MLKEM768` TLS interop, and mobile Pairing Wire v3 E2E suites.
3. **OpenSSF Best Practices Silver & supply-chain hardening:** Maintain
   OpenSSF Best Practices Silver (`#17545`, currently 98% Silver / 100%
   Passing), GitHub Immutable Releases, and Sigstore SLSA v1 build provenance
   across desktop releases, keep dependencies current (`cargo audit --deny
   warnings`, Dependabot), and track upstream fixes for transitive advisories
   (`curve25519-dalek` via `ed25519-dalek`, Gradle verification metadata).
4. **Physical-device verification of remaining platform edges:** Verify live
   interactive Windows Hello and session sleep/lock on a physical Windows
   desktop, live Touch ID on a packaged macOS `.app`, physical Linux desktop
   session locking/clipboard hints (Wayland + X11), live Safari/app WebAuthn
   passkeys on a physical iPhone, and physical-device `0.2.1 -> 0.3.0` upgrade
   and FIDO CXF 1.0 import/export flows on Android and iOS.
5. **Package distribution completion:** Complete `microsoft/winget-pkgs`
   initial publication (`#493509`, validation passed, awaiting moderator merge)
   and follow immediately with the `0.3.0` update manifests; reopen F-Droid
   inclusion (`fdroid/fdroiddata!57672`, build/APK checks passed, paused for
   F-Droid's 3-month active development rule) after `2026-12-30` with `0.3.0+`;
   and publish browser extension `0.1.5` (en/ko i18n + WCAG 2.1 AA) alongside
   Homebrew Cask `0.3.0`.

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
