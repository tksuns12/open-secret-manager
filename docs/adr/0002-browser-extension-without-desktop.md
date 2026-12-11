# Browser filling without the desktop app uses two tracks over one relayed PQ-mTLS transport

Status: accepted and Track 1 implemented, 2026-12-11. Shared transport spike (M1–M4, [docs/wasm-pq-relay-spike.md](../wasm-pq-relay-spike.md)) and Track 1 (phone-backed thin extension over `b'B'`) are implemented and verified; Track 2 (opt-in standalone extension) remains planned.

## Context

Today the browser extension holds no vault, no key, and no list of logins (`apps/browser-extension`). When the owner clicks the toolbar button on a page, the extension sends only the tab, document, and origin through the native messaging host (`apps/native-host`) to the desktop app, where the owner picks the login to fill.

That split is what lets the project publish the extension on the Chrome Web Store and Firefox Add-ons without breaking its rule against silent automatic updates (`ROADMAP.md`): the stores push updates to the extension without user verification, while the desktop app holds the vault and updates only when the owner installs a release. If the extension is compromised by a malicious store update, the blast radius is limited to pages the extension can reach—it cannot silently read the vault or steal the master password.

Users who cannot or do not want to install the desktop app and register a native messaging host (for instance on a locked-down computer, a Chromebook, or a phone-only setup) ask whether the extension can run standalone without weakening security.

Most of the runtime, cryptographic, storage, and sync gaps of a browser environment can be closed—or brought close to mobile parity—inside a WebExtension:

- Compiling the vault's pure-Rust cryptography (`argon2`, `chacha20poly1305`, `ed25519-dalek`, `p256`, `libcrux-ml-kem`, `zeroize`) to WebAssembly with fixed pre-allocated linear memory and a **zero standing key** lifecycle (unlock on demand, release one chosen login, immediately zeroize and lock; backed by extension-origin WebAuthn PRF where supported, with password fallback) eliminates Manifest V3 30-second service-worker key persistence (`chrome.storage.session`) and missing OS sleep-hook exposure.
- Browser Site Isolation isolates the extension origin from web renderers and other extensions; keeping `activeTab` as the default, forbidding in-page overlays (using only the toolbar popup or a separate extension popup window), and running exact-origin and passkey RP ID validation inside Rust/WASM preserves page-to-vault boundaries.
- Following the iOS model—encrypting transport keys and relay tokens inside the vault, never syncing while locked, and never touching `chrome.storage.sync`—prevents offline browser-profile theft from impersonating the device on the network.
- Running pure-Rust `rustls` (`X25519MLKEM768` + pinned Ed25519 mutual TLS 1.3) in WASM inside a WebSocket (`wss://`) stream bridged by a self-hosted `osm-relay` preserves end-to-end post-quantum transport security and peer-based rollback detection as a non-voting Raft learner.

One structural boundary remains irreducible for any store-distributed standalone vault extension: **silent automatic updates**. In both Chromium and Firefox, removing `connect-src 'none'` from `manifest.json` triggers no permission re-approval prompt, and `fetch()` to an attacker-controlled server with permissive CORS requires no `host_permissions`. Even with WebAuthn/hardware-key gating, a compromised extension update owns the unlock prompt and WASM runtime and can exfiltrate the vault on the next unlock. Browser extensions have no remote attestation that a peer could verify before syncing.

## Options

- **A pure store-distributed standalone vault extension.** Solves onboarding friction, but contradicts the project's non-goal against silent automatic updaters for code that holds the vault: one compromised store update exposes the entire vault on the next unlock.
- **A self-hosted / non-auto-updating standalone extension.** Disables store updates (manual Firefox update opt-out, unbranded/ESR builds, or OS enterprise policies for Chromium), closing the silent-update gap at the cost of installation friction worse than installing the desktop app on standard Chrome and Firefox.
- **A phone-backed thin extension alone.** Keeps the extension thin (zero vault, zero keys, zero item list) and routes fill requests over a self-hosted relay to the owner's enrolled phone app for biometric/screen approval. Preserves zero security degradation without installing a desktop app, but requires an enrolled phone and relay reachability for every fill.
- **Two tracks over one shared relayed PQ-mTLS transport.** The one chosen.

## Decision

Adopt a two-track architecture built on one shared browser transport foundation (`osm-relay` WebSocket adapter + pure-Rust WASM pinned mTLS 1.3 with `X25519MLKEM768`):

1. **Shared foundation first ([docs/wasm-pq-relay-spike.md](../wasm-pq-relay-spike.md)).**
   - Add an opt-in WebSocket listener (`--ws-listen`) to `osm-relay`, powered by `tokio-tungstenite` isolated behind an `osm-relay`-only feature so desktop and mobile binaries gain zero new dependencies.
   - Generalize `crates/vault-peer/src/relay.rs` from `TcpStream` to a boxed `AsyncRead + AsyncWrite` stream trait (`RelayStream`) so `osm-relay` bridges browser WebSocket binary streams and existing unmodified native TCP devices transparently via `copy_bidirectional`.
   - Build a `unsafe_code = "forbid"` pure-Rust `crates/peer-tls` crate (using only cryptographic crates already in `Cargo.lock`: `rustls`, `rustls-webpki`, `libcrux-ml-kem`, `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `aes-gcm`, `sha2`, `hmac`, `hkdf`, `rcgen`, `getrandom`, `zeroize`) compiled to `wasm32-unknown-unknown` as a sans-IO TLS 1.3 state machine speaking RFC 10024 `X25519MLKEM768` and pinned Ed25519 mutual authentication inside `wss://`. Even if an outer reverse proxy (Fly.io, Caddy, Nginx) terminates outer TLS, relay tokens, device pins, and peer traffic stay protected inside the inner pinned TLS 1.3 streams.
   - Keep `OSM-RELAY1-`, native TCP peers, and all shipped `<= 0.3.1` desktop/Android/iOS apps completely unchanged; record an optional `ws_url` field in the vault's `osm-relay` note (ignored by earlier builds).

2. **Track 1 — Phone-backed thin extension (Tier 1, no security degradation).**
   - The extension remains thin: it holds no vault, no master password, and no list of logins.
   - On user action, the extension sends the fill/passkey request over `osm-relay` WSS + inner pinned `X25519MLKEM768` mTLS to the owner's enrolled phone (or desktop) using a dedicated opening byte (`b'B'`, separate from member sync `0x16` and pairing `b'P'`). The paired browser is never enrolled as a vault member and receives no epoch keys or revision history.
   - The owner approves on the phone's own screen (with hardware-gated biometrics) and only the single chosen credential returns to fill the page.

3. **Track 2 — Opt-in hardened standalone extension (Tier 2, explicit residual limits).**
   - Optional mode for environments with neither a desktop app nor an enrolled phone, clearly separated in the UI and `docs/threat-model.md` as Tier 2 rather than equivalent to native custody.
   - Enforces: Zero Standing Key (unlock per action in fixed pre-allocated WASM linear memory, immediate `zeroize` on completion, WebAuthn PRF where supported with password fallback); `activeTab` default with zero in-page overlays (toolbar popup / separate extension popup window only); iOS-model local storage (all transport keys and relay tokens encrypted inside the vault, no locked background sync, `chrome.storage.local`/OPFS only, never `chrome.storage.sync`); and non-voting Raft learner sync over the shared `osm-relay` WSS + inner PQ-mTLS tunnel.

## What it does not give

- **Silent store updates in Track 2.** Any extension installed from the Chrome Web Store or Firefox Add-ons with automatic updates enabled trusts the store and publishing credentials not to push a malicious version. In Track 2, such an update can capture the password and exfiltrate the vault on the next unlock without triggering a browser permission prompt. Track 1 limits that blast radius to active web pages, matching the desktop-linked extension today.
- **OS clipboard concealment in Track 2.** Browsers expose no API for macOS `ConcealedType`, Windows Cloud Clipboard / history exclusion, or Linux `x-kde-passwordManagerHint`. Form autofill avoids the clipboard, but manual secret copying in Track 2 cannot be concealed and must either be disabled or carry an explicit warning.
- **Separate OS process from all-sites page scripts in Track 2.** When the owner turns on the optional `https://*/*` switch for passkeys and cross-origin payment frames, the extension's single process handles both untrusted page-bridged IPC and the WASM vault core—a wider TCB than separating the vault in a desktop or phone app.
- **Offline rollback checkpoint and eviction immunity in Track 2.** Browsers have no OS keystore for a local `rows_seen` counter (matching phones and Linux without a Secret Service), and uninstalling the extension or resetting the browser profile deletes local extension storage unless backed up or synced with another device.
- **Direct local-network TCP from the browser.** Both tracks require a self-hosted `osm-relay` exposing a `wss://` endpoint behind WebPKI TLS (e.g., Fly.io edge TLS or Caddy/Nginx). Native devices continue to connect directly over LAN/VPN/IPv6 TCP without a relay.
- **Phone-free operation in Track 1.** Track 1 requires an enrolled phone (or desktop) to be reachable through the relay and used to confirm each fill.

## Verification

- **Shared transport spike (M1–M4, 2026-12-11):** All four milestones ([docs/wasm-pq-relay-spike.md](../wasm-pq-relay-spike.md)) passed: `crates/peer-tls` (`osm-peer-tls`, `unsafe_code = "forbid"`, zero new external crates) interoperates byte-for-byte with `osm-vault-peer`'s `ring` + `libcrux-ml-kem` TLS 1.3 stack (`X25519MLKEM768`, 1-RTT classical `X25519` fallback, ChaCha20-Poly1305 and AES-256-GCM, multi-record fragmentation, TLS 1.3 `KeyUpdate`, and a live `serve_relay` + `Relay` bridge); `crates/wasm-bridge` compiles cleanly to `wasm32-unknown-unknown` (249.3 KiB gzipped in spike / 268.7 KiB gzipped with full Track 1 APIs under `--profile wasm-release`, 3.29 ms median both-sides / 1.64 ms estimated client-side `X25519MLKEM768` handshake in V8 WASM, and zero linear memory growth with 4 MiB pre-allocation); `osm-relay`'s opt-in `relay-ws` adapter (`serve_relay_with_ws`, `--ws-listen`) bridges WebSocket pure-Rust `osm-peer-tls` clients and unmodified native TCP `osm-vault-peer` peers bidirectionally over `X25519MLKEM768` while enforcing CSWSH `Origin` filtering, `1003` close on Text frames, and pin-mismatch fail-closed behavior with zero WebSocket dependencies added to desktop or mobile builds; and `apps/browser-extension/e2e/wasm-relay-spike.mjs` verified real MV3 background workers in both headless Chromium and headless Firefox.
- **Track 1 — Phone-backed thin extension (2026-12-11):** Implemented and verified across shared Rust (`crates/peer-tls`, `crates/vault-peer`, `crates/vault-browser`, `crates/wasm-bridge`, `crates/mobile`), `apps/browser-extension`, and Android/iOS mobile UIs (`docs/implementation-status.md`, item 31):
  - Isolated `browsers.sqlite3` (`user_version = 1`, max 16), `OSM-BROWSER1-` link codes, 6-digit `osm-browser-pair-v1` SAS pairing on `b'B' || b'P'`, `b'B'` fill demux into `osm-vault-browser::serve_remote`, and immediate revocation verified in Rust (`osm-vault-peer` + `osm-mobile` `tests/remote_browser.rs`).
  - Extension WASM relay transport (`src/relay-transport.ts`), Options pairing UI (WCAG 2.1 AA, en/ko i18n), and real **no-native-host** end-to-end tests (`apps/browser-extension/e2e/remote-fill.mjs`) verified in both headless Chromium (1.38s) and headless Firefox (1.81s): `OSM-BROWSER1-` pairing with 6-digit SAS match, live HTTPS login fill over `osm-relay --ws-listen` + inner `X25519MLKEM768` mTLS 1.3, and immediate post-revocation rejection.
  - Mobile pairing & remote-approval screens added in Android (`VaultSession.kt`, `MainActivity.kt`, `I18n.kt`) and iOS (`VaultModel.swift`, `Screens.swift`, `{en,ko}.lproj/Localizable.strings`): cross-platform i18n (`scripts/check-i18n.test.mjs` 4/4) and iOS Simulator `xcodebuild` (`OpenSecretManager` + `AutoFill`, 0 errors / 0 warnings) passed; Android Gradle compile and live emulator/simulator/physical-phone runs remain to be executed.
- **Track 2 (opt-in standalone extension):** Planned; implementation has not started yet.
