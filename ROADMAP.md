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
  Homebrew, WinGet, F-Droid, or the opt-in 2-of-2 verified update check in
  [`docs/adr/0003-verified-update-delivery.md`](docs/adr/0003-verified-update-delivery.md)
  where the user initiates any download and install).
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
   native-messaging link, WASM post-quantum mTLS remote/standalone extension
   modes ([`docs/adr/0002-browser-extension-without-desktop.md`](docs/adr/0002-browser-extension-without-desktop.md)),
   2-of-2 hybrid `Ed25519 + ML-DSA-65` + Sigstore update verification
   ([`docs/adr/0003-verified-update-delivery.md`](docs/adr/0003-verified-update-delivery.md)),
   and mobile autofill/passkey boundaries
   ([`docs/review-packet.md`](docs/review-packet.md); actively seeking
   independent reviewers and audit support after initial grant inquiries).
2. **Self-hosted `osm-relay` WAN verification (#61):** Turnkey container and
   reverse-proxy deployment templates (Docker, Compose + Caddy automatic WSS,
   and Fly.io under `packaging/relay/`) plus a hardened bare-metal `systemd`
   unit and WebSocket reverse-proxy troubleshooting FAQ (#51/#100) are shipped
   for `osm-relay --features relay-ws`; remaining work is real-network WAN
   testing for version 2 relay invitations scanned by physical phone cameras.
3. **OpenSSF Best Practices Silver & Gold & performance/CI hardening:** Keep
   OpenSSF Best Practices `#17545` current (**100% Passing, 98% Silver** — with
   `access_continuity` the sole remaining solo-maintainer Silver `MUST` — and
   **70% Gold**; OpenSSF Scorecard **8.2/10** with `Vulnerabilities 10/10`,
   CodeQL at `0` open alerts in #124, pinned Guava `33.7.2-android` and
   Dependabot alerts in #125, PR DCO enforcement, CI-enforced per-file
   `SPDX-FileCopyrightText` and `SPDX-License-Identifier: GPL-3.0-only` headers
   with unit tests in #50/#56, SSH-signed release tags `version_tags_signed`
   since `desktop-v0.6.0` / `android-v0.7.0`, 2-of-2 hybrid PQ + Sigstore SLSA
   v1 release signing, byte-for-byte reproducible Android CI attestation,
   independent zero-dependency frozen crypto vector verifier in #99, and
   15-target `libFuzzer` with pinned nightly/`cargo-audit`/`cargo-fuzz`
   versions, PR-only CI concurrency & caching, and Rust dependency
   deduplication in #110/#126). Vault performance and WASM footprint hardening
   are also shipped: single-query SQLite item listing/counting, elimination of
   redundant full-vault decryptions, and `O(N + M)` import matching (#107/#130),
   plus a compact raw-DEFLATE Mozilla Public Suffix List data table replacing
   code-generated `psl`, size-optimized `wasm-release` profile + `wasm-opt -Oz`,
   and extension WASM size budget guards reducing `osm_wasm_vault_bg.wasm` from
   3.53 MB to 2.21 MB uncompressed (929 KB gzipped) and `osm_wasm_bridge_bg.wasm`
   from 737 KB to 665 KB (#108).
4. **Physical-device verification & iOS parity (#61):** Verify live interactive
   Windows Hello, session sleep/lock, and Named Pipe SSH Agent on a physical
   Windows desktop, live Touch ID on a packaged macOS `.app`, physical Linux
   desktop session locking/clipboard hints (Wayland + X11), external RFC 10024
   `X25519MLKEM768` TLS interop, and live Safari/app WebAuthn passkeys on a
   physical iPhone (iOS codebase is at `0.8.2` feature parity with Android
   `0.8.2`, including multi-vault workspaces, encrypted attachments, encrypted
   `.osmbackup` export and offline verification, opt-in HIBP k-Anonymity check,
   SSH public key display, and opt-in 2-of-2 verified update checks).
5. **Package distribution completion:** Complete `microsoft/winget-pkgs`
   initial publication (`#493509`, updated in-place to `0.8.0`, CLA passed,
   Azure validation pipeline running / awaiting moderator merge);
   reopen F-Droid inclusion (`fdroid/fdroiddata!57672`, build/APK checks
   passed, paused for F-Droid's 3-month active development rule) after
   `2026-12-30` with `0.8.2+`; and expand Linux packaging alongside the shipped
   `.deb`, `.AppImage`, and minimal-permission Flatpak manifest/AppStream
   package (#54) with community AUR & NixOS templates (#60).
   Package-manager-aware Desktop update handoff (Homebrew Cask, Flatpak,
   `.deb`/`.AppImage`, and WinGet; #87), Homebrew Cask (`0.8.0`), signed
   `osm-cli` (`cli-v0.1.0`) and its Homebrew Formula (`tksuns12/tap/osm-cli`,
   #91/#131), and Browser Extension (`0.3.3` live on both Firefox Add-ons and
   Chrome Web Store) are implemented / live.
6. **UI/UX design system overhaul (#80):** Rework visual hierarchy, typography,
   spacing, iconography, and sidebar layout across Desktop, Mobile (Android &
   iOS), and Browser Extension (#80; Draft PR #88 is currently paused / on hold
   for future design review) while strictly preserving the zero-plaintext UI
   boundary (backed by the shipped Playwright WebKit overflow and
   multi-vault/theme/locale regression checks in #86).

## Medium to long term (6–12+ months)

1. **Encrypted FIDO CXP protocol transfer:** Build on the shipped FIDO CXF 1.0
   portable JSON import/export across Desktop, Android, and iOS to support
   encrypted Credential Exchange Protocol (CXP) migration with compatible
   password managers when OS platform APIs stabilize across targets.
2. **Internationalization (i18n) and accessibility:** Expand zero-dependency
   localization beyond the initial English (`en`) and Korean (`ko`) catalogs
   shipped across Desktop, Browser Extension, Android, and iOS to additional
   languages (`ja`, `zh-CN`, `es`, `fr`, `ar` + RTL; #53), and complement the
   shipped WAI-ARIA, keyboard focus-trap, mobile heading/live-region semantics,
   and automated WCAG 2.1 AA contrast checks with live manual screen-reader
   sessions (VoiceOver, TalkBack, NVDA, Orca; #64).
3. **Additional maintainers and OpenSSF Gold readiness:** Onboard at least one
   independent co-maintainer/reviewer via open contributor issues (`#53`–`#98`)
   and GitHub Discussions so pull requests have two-person review
   (`bus_factor >= 2`, `two_person_review >= 50%`); per-file
   `SPDX-FileCopyrightText` and `SPDX-License-Identifier: GPL-3.0-only` headers
   are enforced in CI (`scripts/check-spdx.mjs`), and automated LLVM coverage
   (`scripts/coverage.sh`, **94.34% total line coverage / 93.84% pure
   production lines, 91.27% regions, 93.00% functions** across the 7 core
   security crates) meets the OpenSSF Gold >90% statement coverage threshold.
4. **Additional vault capabilities within the strict security boundary:**
   Bounded encrypted file attachments ([ADR-0004](docs/adr/0004-encrypted-file-attachments.md)),
   cryptographically isolated multi-vault workspaces with simultaneous unlock
   ([ADR-0005](docs/adr/0005-multi-vault-workspaces.md)), opt-in HIBP
   k-Anonymity breached password checks, opt-in Native SSH Agent
   ([ADR-0006](docs/adr/0006-native-ssh-agent.md), including Desktop SSH keys
   filter #49/#67 and passphrase-protected OpenSSH `bcrypt-pbkdf` key import #55),
   direct encrypted KeePass `.kdbx` import (#57), Apple Passwords / Safari CSV,
   LastPass CSV, and bounded pure-Rust 1Password `.1pux` importers (#94/#132),
   `.osmbackup` (v4/v5) export and offline integrity verification across
   Desktop, Android, and iOS (#58), Unicode/RTL/BOM import-export edge tests &
   CSV fixes (#52/#78), `osm-cli` (`verify-backup`, `list`, `totp`,
   `ssh-pubkey`, `run -- <cmd>` secret-env injection with fail-closed `osm://`
   resolution and `LockedOnDrop`, plus `bash`/`zsh`/`fish` shell completions;
   #59/#79/#92/#131), signed cross-platform `osm-cli` release automation and
   Homebrew formula template (#91/#131), Git SSH commit signing integration
   (`SSHSIG` namespace/hash verification, `allowed_signers` export/copy, and
   OS-specific `git config` snippets; #93/#138), printable offline Emergency
   Recovery Kit modal with memory-only QR SVG generation and black-on-white
   `@media print` layout (#97/#139), opt-in automatic local encrypted
   `.osmbackup` v5 snapshots with verified atomic rotation (#95/#140),
   multiple URLs / origins per login item with strict exact HTTPS origin
   matching across Desktop, Browser Extension, Android, iOS, and `osm-cli`
   (#81), encrypted KeePass `.kdbx` v4.0 export across `vault-core` and Desktop
   (#83/#142), explicit user-triggered Desktop P2P / `osm-relay` connection
   diagnostics and side-by-side non-secret field-level conflict diff UI
   (#84/#143), mobile shared backup reminder banner and in-app conflict
   resolution UI across Android and iOS (#96/#144), opt-in Desktop system tray /
   menu bar mode (`keepInTray`, default OFF, fail-safe close handling, and
   non-secret tray actions; Part of #85 / #145), optional local keyfile 2FA
   ([ADR-0007](docs/adr/0007-two-factor-vault-unlock.md) Track A: HKDF-SHA256
   key combination with `password+keyfile` AAD, Policy A biometric blocking and
   keystore purge, `osm-cli --keyfile`, and Desktop/Android/iOS unlock and
   management UI; #82/#146), and bounded batched ingress processing with opt-in
   512 MiB backup/ingress stress tests (#63) are implemented while preserving
   zero-plaintext UI, write-only secrets, vault-agnostic browser messaging, and
   Raft membership invariants in [`docs/threat-model.md`](docs/threat-model.md).
   Scoped next tracks live in GitHub Issues: FIDO2 `hmac-secret` hardware key
   2FA (#98, using the extension slot reserved in ADR-0007) and optional Desktop
   global quick-access shortcut (remaining scope of #85).
