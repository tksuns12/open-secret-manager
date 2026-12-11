# Browser relay and WASM PQ-mTLS spike

Design and verification plan for the shared browser transport layer decided in
[ADR 0002](adr/0002-browser-extension-without-desktop.md): a WebSocket (`wss://`)
listener on `osm-relay` paired with a pure-Rust WebAssembly pinned mutual TLS 1.3
(`X25519MLKEM768`) implementation that interoperates byte-for-byte with unmodified
native Open Secret Manager devices.

Status: M1–M4 all verified on 2026-12-11 (`crates/peer-tls`, `crates/wasm-bridge`, `crates/vault-peer` `relay-ws`, `tests/peer_tls_interop.rs`, `tests/relay_ws_bridge.rs`, `apps/browser-extension/e2e/wasm-relay-spike.mjs`); spike Go/No-Go gates passed. Product tracks (Track 1 / Track 2) not yet started.

## Goal and constraints

Prove that a browser extension running in Chromium and Firefox (Manifest V3) can
register with `osm-relay`, dial an existing unmodified native OSM device, and
complete the exact RFC 10024 `X25519MLKEM768` + pinned Ed25519 mutual TLS 1.3
handshake over a bridged stream—under the project's existing constraints:

- **Zero new cryptographic crates.** Every primitive required for a TLS 1.3
  pure-Rust `rustls::crypto::CryptoProvider` is already present in `Cargo.lock`:
  `rustls 0.23.48`, `rustls-webpki 0.103.17`, `rustls-pki-types 1.15.1`,
  `libcrux-ml-kem 0.0.12`, `x25519-dalek 3.0.0`, `ed25519-dalek 2.2.0`,
  `chacha20poly1305 0.10.1`, `aes-gcm 0.11.1`, `sha2`, `hmac`, `hkdf`,
  `rcgen 0.14.12`, `getrandom`, and `zeroize`.
- **No `unsafe` in workspace crates.** Preserve `unsafe_code = "forbid"` from
  the root `Cargo.toml` across every new crate.
- **No new dependencies in desktop or mobile apps.** Isolate `tokio-tungstenite`
  behind an `osm-relay`-only Cargo feature (e.g. `relay-ws`), keeping desktop,
  Android (F-Droid reproducible builds), and iOS dependency trees unchanged.
- **Zero wire breaks for `<= 0.3.1` devices.** Keep `OSM-RELAY1-`, native TCP
  relay framing (`b'C'`, `b'J' || ticket`), and peer mTLS 1.3 wire bytes
  unchanged.
- **Outer reverse proxy stays untrusted.** When `osm-relay` runs behind Fly.io,
  Caddy, or Nginx terminating outer `wss://` TLS on port 443, both `CONTROL`
  (carrying `ToRelay::Register { version: 1, token }` and `Dial { to }`) and
  `JOIN` (peer traffic) still run inner pinned TLS 1.3 end-to-end. The proxy
  sees at most the 32-byte one-use `JOIN` ticket (already in the clear on TCP in
  `docs/threat-model.md`) and connection timing/volume metadata—never the relay
  token, device pins, or peer plaintext.

## Non-goals for this spike

- Track 1 remote-fill approval UI on Android/iOS or the browser fill protocol
  over `b'B'` (only the opening-byte reservation is specified here).
- Track 2 standalone vault storage (OPFS/`chrome.storage.local`), WebAuthn PRF
  unlock, or extension popup UI.
- WebTransport (HTTP/3 QUIC) server support (see rationale below).

## Workspace layout

`crates/vault-peer` currently depends directly on `rusqlite`, `tokio`,
`tokio-rustls`, `ring`, `socket2`, and `if-addrs`, which do not target
`wasm32-unknown-unknown`. Split the pure transport-crypto and sans-IO framing
layer cleanly:

| Crate | Targets | Responsibility |
| --- | --- | --- |
| `crates/peer-tls` *(new)* | Native + `wasm32-unknown-unknown` | Pure-Rust `CryptoProvider` (`X25519MLKEM768` + `X25519`, TLS 1.3 only, Ed25519 only), `PinnedServer` / `PinnedClients` verifiers, injectable `TimeProvider`, pure-Rust Ed25519 self-signed certificate generation via `rcgen` without `ring`, and sans-IO `PinnedTlsStream` + `ToRelay`/`FromRelay` canonical postcard framing. |
| `crates/wasm-bridge` *(new)* | `wasm32-unknown-unknown` | Thin `wasm-bindgen` exports over `osm-peer-tls`, `WasmTimeProvider` (`Date.now()`), `getrandom` `wasm_js` wiring, and `Uint8Array` I/O for JS. |
| `crates/vault-peer` *(minimal change)* | Native | Generalize `src/relay.rs` from `TcpStream` to `Box<dyn RelayStream>`; add `WsByteStream` + `--ws-listen` behind `relay-ws` feature in `src/bin/osm-relay.rs`; add cross-provider tests against `crates/peer-tls`. |

During the spike, leave `crates/vault-peer/src/pq.rs` (`ring` + `libcrux-ml-kem`)
untouched so native code paths carry zero regression risk while `crates/peer-tls`
is verified against it.

## Component specifications

### 1. Pure-Rust WASM `CryptoProvider` (`crates/peer-tls`)

OSM's transport identity (`crates/vault-peer/src/peers.rs`) uses self-signed
Ed25519 certificates exclusively (`rcgen::PKCS_ED25519`), TLS 1.3 exclusively,
mandatory client authentication, disabled session resumption, and SHA-256
certificate pin matching with empty intermediate chains (`crates/vault-peer/src/transport.rs`).

The pure-Rust `CryptoProvider` therefore implements only the minimal surface:

- **Protocol version:** `rustls::version::TLS13` only (`rustls` built with
  `default-features = false, features = ["std"]`, no `tls12`, no `ring`, no
  `aws_lc_rs`).
- **Key exchange groups (in preference order):**
  1. `NamedGroup::X25519MLKEM768` (`0x11EC`, RFC 10024 byte order:
     `ML-KEM-768 ek/ct || X25519 pub`, shared secret `ML-KEM-768 ss || X25519 ss`).
     Composes `libcrux_ml_kem::mlkem768` (FIPS 203 `validate_public_key` check
     and `Drop`-zeroized decapsulation key, matching `crates/vault-peer/src/pq.rs`)
     with `x25519-dalek` (`EphemeralSecret`). **Must reject non-contributory
     shared secrets** (`!shared.was_contributory()` -> `PeerMisbehaved::InvalidKeyShare`).
     Implements `ActiveKeyExchange::hybrid_component()` for 1-RTT classical
     fallback to pre-PQ peers.
  2. `NamedGroup::X25519` (`x25519-dalek`, same contributory check).
- **TLS 1.3 cipher suites:**
  1. `TLS13_CHACHA20_POLY1305_SHA256` (`chacha20poly1305` + `sha2::Sha256` +
     `hmac` + `hkdf`, using `rustls::crypto::tls13::HkdfUsingHmac` and
     `rustls::crypto::cipher::{make_tls13_aad, Nonce}`).
  2. `TLS13_AES_256_GCM_SHA384` (`aes-gcm` + `sha2::Sha384` + `hmac` + `hkdf`).
  Both suites are supported by native `ring::default_provider()`, ensuring full
  interoperability.
- **Signatures and certificates:**
  - `SignatureScheme::ED25519` only.
  - Verification implements `rustls_pki_types::SignatureVerificationAlgorithm`
    for `webpki::alg_id::ED25519`, calling `ed25519_dalek::VerifyingKey::verify_strict`
    to reject small-order keys and non-canonical signatures.
  - Self-signed certificate generation uses `rcgen` (`default-features = false`)
    with a small custom `rcgen::SigningKey` + `rcgen::PublicKeyData` wrapper over
    `ed25519-dalek` (no `ring` feature).
- **Randomness and time on `wasm32-unknown-unknown`:**
  - `SecureRandom` delegates to `getrandom::fill`. Verified via
    `cargo tree -p osm-peer-tls -e normal`: `osm-peer-tls` pulls only a single
    `getrandom` version (`0.3.4`), wired on `wasm32` with `getrandom/wasm_js`
    and `RUSTFLAGS='--cfg getrandom_backend="wasm_js"'`.
  - `std::time::SystemTime::now()` panics on `wasm32-unknown-unknown`, and
    `rustls/std` also references `UnixTime::now()` internally. Enabling
    `rustls-pki-types/web` (`web-time 1.1.0`, `MIT OR Apache-2.0`) strictly
    under `[target.'cfg(target_arch = "wasm32")'.dependencies]` satisfies
    `rustls/std` on `wasm32` without adding `web-time` to native or mobile
    targets, while `crates/wasm-bridge` injects `WasmTimeProvider`
    (`js_sys::Date::now()`) via `builder_with_details`.
- **Linear memory hygiene:**
  - Pre-allocate WASM initial linear memory (`-C link-arg=--initial-memory=...`)
    in release builds so runtime `memory.grow()` does not copy pages holding
    handshake secrets without zeroing the previous backing buffer.

### 2. Sans-IO WASM state machine and JS WebSocket bridge

`rustls::ClientConnection` and `rustls::ServerConnection` operate purely on byte
slices (`read_tls`, `process_new_packets`, `write_tls`). Keeping `crates/peer-tls`
and `crates/wasm-bridge` completely sans-IO avoids pulling `tokio` or async
executors into WASM and keeps every state transition deterministic and fuzzable.

Minimal JS-to-WASM interface:

```text
start_control(relay_pin, relay_token, client_cert_der, client_seed_32) -> Handle
start_peer(peer_pin, client_cert_der, client_seed_32, opening_byte_opt) -> Handle
feed_tls(handle, encrypted_bytes: Uint8Array) -> { outbound_tls, inbound_plain, handshake_done, negotiated_group }
write_plain(handle, plaintext: Uint8Array) -> Uint8Array
close(handle) -> Uint8Array  // emits TLS close_notify and zeroizes handle state
```

Browser JS responsibilities (MV3 Service Worker / popup / worker):

- Open `new WebSocket(wsUrl)` with `ws.binaryType = "arraybuffer"`.
- Send `[0x43]` (`b'C'`) + initial TLS ClientHello on `CONTROL`, or
  `[0x4A, ...ticket32]` (`b'J' || ticket`) + optional opening byte + TLS
  ClientHello on `JOIN`.
- Reject any non-`ArrayBuffer` `onmessage` payload immediately and close the
  socket.
- Enforce backpressure when `ws.bufferedAmount > 256 KiB`.
- Tear down the socket and call `close(handle)` immediately when the request or
  sync finishes so no standing key survives across MV3 service-worker lifetime.

### 3. `osm-relay` WebSocket adapter (`crates/vault-peer`)

Changes in `crates/vault-peer/src/relay.rs` and `src/bin/osm-relay.rs`:

1. **Stream abstraction:**
   - Define `pub trait RelayStream: AsyncRead + AsyncWrite + Unpin + Send {}`
     (blanket-implemented for all matching types, including `TcpStream` and
     `WsByteStream`).
   - Change `Relayed.waiting` from `HashMap<[u8; 32], (TcpStream, Instant)>` to
     `HashMap<[u8; 32], (Box<dyn RelayStream>, Instant)>`, and pass
     `Box<dyn RelayStream>` into `relay_connection`, `serve_device`, and `join`.
   - `tokio::io::copy_bidirectional` then bridges `(TcpStream, TcpStream)`,
     `(WsByteStream, TcpStream)`, and `(WsByteStream, WsByteStream)` under the
     exact same `Limited<Watched<S>>` limits (`BRIDGE_MAX_BYTES = 1 GiB`,
     `BRIDGE_IDLE_TIMEOUT = 300s`, `BRIDGE_MAX_LIFETIME = 3600s`,
     `MAX_DEVICES = 64`, `MAX_BRIDGES = 256`, `MAX_TICKETS_PER_DEVICE = 16`).

2. **`WsByteStream` (behind `relay-ws` feature, `tokio-tungstenite`):**
   - Configure `WebSocketConfig` with `max_message_size = Some(64 * 1024)` and
     `max_frame_size = Some(64 * 1024)` (fits max TLS 1.3 ~16.4 KiB records with
     headroom while bounding per-connection memory).
   - Accept only exact HTTP path `GET /osm-relay` (return `404` otherwise).
   - Accept only `Message::Binary` data frames; receiving `Message::Text` closes
     with `1003 Unsupported Data` and terminates the stream. Handle `Ping`/`Pong`
     and `Close` normally.
   - Buffer incoming binary payload chunks in a bounded internal buffer for
     `AsyncRead::poll_read`; frame `AsyncWrite::poll_write` slices as binary
     frames (chunked to `<= 32 KiB`).

3. **CSWSH (`Origin`) protection:**
   - Reject random web page origins (`http://*`, `https://*`) with `403 Forbidden`
     during the WebSocket upgrade handshake—**before** consuming a `MAX_UNAUTH`
     TLS handshake slot—so a hostile web page cannot DoS the relay's pre-auth
     budget.
   - Allowlist: absent `Origin` (non-browser clients), `chrome-extension://<OSM_CWS_ID>`,
     `moz-extension://*`, plus explicit `--ws-allow-origin <origin>` flags for
     development/local unpacked builds.

4. **Reverse-proxy client IP accounting (`MAX_UNAUTH_PER_IP`):**
   - Behind Fly.io, Caddy, or Nginx, all sockets arrive from the proxy's IP and
     would collide on `MAX_UNAUTH_PER_IP = 16`.
   - Add an opt-in `--ws-trust-proxy-header <Fly-Client-IP|X-Forwarded-For>`
     flag, honored **only** when the TCP peer IP is loopback or RFC 1918 / ULA
     private space so direct public sockets can never spoof client IPs.

5. **CLI and Fly.io deployment:**
   - Extend `osm-relay` with optional flags:
     `osm-relay [--print-code] [--ws-listen <addr>] [--ws-allow-origin <origin>] [--ws-trust-proxy-header <header>] <folder> <listen-addr> <public-addr>`
   - In `deploy/fly/fly.toml`, expose port `443` (`handlers = ["tls", "http"]`)
     pointing to `internal_port = 47831` alongside the existing raw TCP `47830`
     service. Fly's edge supplies automatic Let's Encrypt TLS for
     `wss://<app>.fly.dev/osm-relay` while inner pinned TLS 1.3 keeps the proxy
     untrusted.

### 4. Backward compatibility and opening bytes

- **`OSM-RELAY1-` stays frozen.** Native devices continue encoding and decoding
  `OSM-RELAY1-` (`version = 1`, `host:port`, `pin`, `token`) identically.
- **Vault `osm-relay` note (`crates/vault-core/src/storage.rs`):** `RelaySetting`
  deserializes JSON without `deny_unknown_fields`. Adding an optional
  `ws_url: Option<String>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`)
  is forward- and backward-compatible with all `<= 0.3.1` builds.
- **Opening-byte separation (`crates/vault-peer/src/members.rs`):**
  - `0x16`: member mTLS 1.3 (used by native members and future Track 2 learners).
  - `b'P'` (`0x50`): pairing wire v3 over relay.
  - `b'B'` (`0x42`, reserved for Track 1): remote browser fill/passkey channel,
    routed to a separate sink with its own browser-pin table so a paired thin
    browser extension is never enrolled in the vault's membership control plane.
    Earlier builds treat `b'B'` as an invalid TLS ClientHello and fail closed.

### 5. Why `wss://` first instead of WebTransport

WebTransport supports `serverCertificateHashes` (self-signed pinned servers
without a WebPKI CA), but the W3C specification caps pinned certificate lifetimes
at **14 days**, which requires continuous automated cert rotation and breaks
OSM's static `RelayCode.pin`. WebTransport also relies on UDP/QUIC (often blocked
on restricted networks), has uneven Safari support, and adds a large QUIC/HTTP3
server dependency tree. Standard `wss://` works in every browser and MV3 service
worker behind free automated WebPKI TLS (Fly.io/Caddy), while inner pinned
`X25519MLKEM768` mTLS prevents outer TLS or proxy compromise from affecting
confidentiality or authentication. `RelayStream` keeps WebTransport possible as
a later drop-in transport if requirements change.

## Verification milestones and Go/No-Go gates

| Milestone | Scope | Go / No-Go Gate |
| --- | --- | --- |
| **M1. In-memory cross-provider interop** | Implement `crates/peer-tls`; add tests driving `pure_rust_provider()` (as both client and server) against `osm_vault_peer::pq::tls_crypto_provider()` (`ring` + `libcrux-ml-kem`). Cover `X25519MLKEM768` handshake, 1-RTT classical `X25519` fallback, > 16 KiB fragmented application data, TLS 1.3 `KeyUpdate`, pin mismatch, intermediate-chain rejection, low-order X25519 keys, out-of-range ML-KEM coefficients, and non-canonical Ed25519 signatures. | All interop and negative crypto tests pass in `cargo test`; `unsafe_code = "forbid"`; zero new crypto crates; `scripts/dependencies.mjs` passes. |
| **M2. `wasm32-unknown-unknown` build & sizing** | Add `crates/wasm-bridge` and build for `wasm32-unknown-unknown` (`getrandom_backend="wasm_js"`). Benchmark handshake latency and measure `.wasm` bundle size. | Clean release build; handshake `< 30 ms` in JS/WASM runtime; gzipped `.wasm` `< 350 KiB`. |
| **M3. `osm-relay --ws-listen` ↔ native TCP bridge** | Generalize `relay.rs` to `Box<dyn RelayStream>`; add `WsByteStream` (`relay-ws` feature), `Origin` filter, and proxy-header guard. Run integration tests bridging a WS pure-Rust TLS client through `osm-relay` to an unmodified native TCP `osm-peer`, exchanging `Hello` / `Summary`, plus CSWSH `403`, Text-frame `1003`, and proxy-MITM pin-failure tests. | Existing `osm-vault-peer` suite 100% green; WS↔TCP bridge and negative security tests pass; desktop/mobile dependency trees unchanged. |
| **M4. Headless Chromium & Firefox E2E** | Add a spike test under `apps/browser-extension/e2e` loading the WASM module inside an MV3 extension background worker, connecting over WS to local `osm-relay --ws-listen`, and completing an `X25519MLKEM768` pinned mTLS 1.3 handshake with a local native `osm-peer`. | Both headless Chromium and headless Firefox complete the handshake and report `negotiated_group == X25519MLKEM768`. |

## M1 results (2026-12-11)

Implemented `crates/peer-tls` (`osm-peer-tls`, `unsafe_code = "forbid"`, pure
Rust) and cross-provider integration tests in
`crates/vault-peer/tests/peer_tls_interop.rs` on macOS (`aarch64-apple-darwin`):

- **Zero new external crates:** `git diff Cargo.lock` added only the workspace
  member `osm-peer-tls`. `cargo tree -p osm-peer-tls -e normal` contains no
  `ring`, `aws-lc-rs`, `tokio`, or `rusqlite`, and only `getrandom 0.3.4`.
- **`cargo test -p osm-peer-tls --locked`:** 7 passed, 0 failed (`X25519MLKEM768`
  round-trip, low-order X25519 rejection, out-of-range FIPS 203 ML-KEM
  coefficient rejection, truncated share rejection, both
  `TLS13_CHACHA20_POLY1305_SHA256` and `TLS13_AES_256_GCM_SHA384` end-to-end
  with 40 KB multi-record fragmentation and TLS 1.3 `KeyUpdate`, 1-RTT classical
  `X25519` fallback, wrong server/client pin rejection, intermediate-chain
  rejection, corrupt PKCS#8 rejection, strict Ed25519 rejection of
  non-canonical `S >= L` signatures, and canonical postcard relay frame bounds).
- **`cargo test -p osm-vault-peer --test peer_tls_interop --locked`:** 4 passed,
  0 failed:
  1. Pure-Rust `osm-peer-tls` client ↔ native `osm-vault-peer` (`ring` +
     `libcrux-ml-kem`) server over both ChaCha20-Poly1305 and AES-256-GCM,
     negotiating `NamedGroup::X25519MLKEM768`, 36 KB multi-record transfer, and
     post-`KeyUpdate` messaging.
  2. Native `osm-vault-peer` client ↔ pure-Rust `osm-peer-tls` server
     negotiating `X25519MLKEM768`, plus loading a `ring`-generated PKCS#8
     Ed25519 key in `osm-peer-tls`.
  3. 1-RTT classical `X25519` fallback in both directions.
  4. Pure-Rust sans-IO `osm-peer-tls` client speaking `CONTROL` + inner
     `X25519MLKEM768` TLS 1.3 + `ToRelay::Register` / `Dial` + `JOIN` through a
     live `osm_vault_peer::serve_relay` to an unmodified native
     `osm_vault_peer::Relay` peer, completing end-to-end `X25519MLKEM768` mTLS
     and bidirectional payload transfer.
- **Lints & policy:** `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings`, and
  `node scripts/dependencies.mjs --offline` all passed.

## M2 results (2026-12-11)

Implemented `crates/wasm-bridge` (`osm-wasm-bridge`, `#![deny(unsafe_code)]`,
`wasm-bindgen 0.2.128`) and the V8 WebAssembly harness
`crates/wasm-bridge/test-wasm.mjs` on macOS (`aarch64-apple-darwin`, Node.js
v19.9.0, `wasm-bindgen-cli 0.2.128`), linked with
`RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C link-arg=--initial-memory=4194304'`
(4 MiB pre-allocated linear memory):

| Profile | Raw `.wasm` | Gzipped `.wasm.gz` (gate `< 350 KiB`) | JS glue | Both-sides `X25519MLKEM768` handshake median / p95 (50 runs, gate `< 30 ms`) | Est. client-side median | Linear memory growth |
| --- | --- | --- | --- | --- | --- | --- |
| `--release` (`opt-level = 3`, `lto = "thin"`) | 899 KiB | 331.9 KiB (339,895 B) | 31 KiB | 1.10 ms / 1.33 ms | 0.55 ms | — |
| `--profile wasm-release` (`opt-level = "s"`, `lto = "fat"`) | 672 KiB | **249.3 KiB** (255,328 B) | 32 KiB | **3.29 ms** / 3.77 ms | **1.64 ms** | **0** (`4,194,304 -> 4,194,304 B`, `grew: false`) |

- **Dependency impact:** only `web-time 1.1.0` (`MIT OR Apache-2.0`) was added
  to `Cargo.lock`, gated to `target_arch = "wasm32"` via
  `rustls-pki-types/web`; desktop, Android, and iOS dependency trees are
  unchanged.
- **V8 WASM verification (`node crates/wasm-bridge/test-wasm.mjs`):** passed
  identity generation via Web Crypto `crypto.getRandomValues`, deterministic
  `from_seed`, full `X25519MLKEM768` pinned mTLS 1.3 handshake, 40 KB
  multi-record transfer, TLS 1.3 `KeyUpdate`, `close_notify`, pin-mismatch
  rejection, relay frame encoding/bounds rejection, and zero `memory.grow()`
  across 55 handshakes (5 warmup + 50 measured).
- **Lints & policy:** `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `wasm32-unknown-unknown` clippy (`-D warnings`) on `osm-peer-tls` and
  `osm-wasm-bridge`, and `node scripts/dependencies.mjs --offline` all passed.

## M3 results (2026-12-11)

Generalized `crates/vault-peer/src/relay.rs` from `TcpStream` to
`Box<dyn RelayStream>` (keeping `serve_relay` unchanged), added the opt-in
`relay-ws` feature (`crates/vault-peer/src/relay_ws.rs`, `serve_relay_with_ws`),
extended `crates/vault-peer/src/bin/osm-relay.rs` with `--ws-listen`,
`--ws-allow-origin`, and `--ws-trust-proxy-header`, and added the M3
integration suite in `crates/vault-peer/tests/relay_ws_bridge.rs` on macOS
(`aarch64-apple-darwin`):

- **`WsByteStream` and pre-auth hardening (`crates/vault-peer/src/relay_ws.rs`):**
  - Enforces exact `GET /osm-relay` (rejecting wrong paths and query strings
    with `404`), single-header `Origin` validation (allowing absent `Origin`,
    `chrome-extension://pnjdoenkfffomcidikbkcegcpgipdjog`, strict lowercase
    UUID `moz-extension://<uuid>`, and `--ws-allow-origin`; rejecting arbitrary
    web origins, unknown Chrome extensions, and duplicate `Origin` headers with
    `403`), and private-proxy-only `Fly-Client-IP` / rightmost `X-Forwarded-For`
    resolution before acquiring `MAX_UNAUTH` / `MAX_UNAUTH_PER_IP` permits.
  - Bounds incoming frames/messages to 64 KiB, rejects unmasked client frames,
    chunks outgoing Binary frames to `<= 32 KiB` with eager flushing, and closes
    on `Message::Text` with RFC 6455 `1003 Unsupported Data`.
- **`cargo test -p osm-vault-peer --features relay-ws --test relay_ws_bridge --locked`:**
  5 passed, 0 failed:
  1. Pure-Rust `osm-peer-tls` client over WebSocket `/osm-relay` (CWS `Origin`)
     bridged through `serve_relay_with_ws` to an unmodified native TCP
     `osm-vault-peer::Relay` peer, negotiating `X25519MLKEM768` on both
     `CONTROL` and `JOIN` and exchanging `SyncMessage::Hello` + 256-bucket
     `Summary` (~8.2 KiB).
  2. Reverse direction: unmodified native TCP peer dialing a WS-registered
     `moz-extension://<uuid>` pure-Rust client over `X25519MLKEM768`.
  3. CSWSH `403` (evil web origin, unknown Chrome extension), wrong path and
     query-string `404`, a 24-request `403` burst leaving `MAX_UNAUTH_PER_IP`
     (16) unexhausted, and explicit `--ws-allow-origin` acceptance.
  4. `Message::Text` frame receiving `Close(1003 Unsupported)`.
  5. Compromised reverse proxy presenting an attacker Ed25519 certificate
     failing closed at inner TLS with `PeerTlsError::PinMismatch` before the
     relay token is sent.
- **Existing suite & CLI unit tests:**
  - `cargo test -p osm-vault-peer --locked` (default features): 123 lib tests
    passed (1 ignored fixture-writer test), 4 `osm-relay` CLI tests passed, 7
    multi-process `control_plane` tests passed, and 4 `peer_tls_interop` tests
    passed; 0 failed.
  - `relay_ws` unit tests (2 passed) and `osm-relay` CLI tests under
    `--features relay-ws` (4 passed) passed.
- **Dependency isolation & policy:**
  - Only 5 crates were added to `Cargo.lock`, all behind `relay-ws` and all
    GPL-3.0-compatible: `tokio-tungstenite 0.30.0` (`MIT`), `tungstenite 0.30.0`
    (`MIT OR Apache-2.0`), `http 1.6.0` (`MIT OR Apache-2.0`), `httparse 1.10.1`
    (`MIT OR Apache-2.0`), and `sha1 0.11.0` (`MIT OR Apache-2.0`).
  - Default `osm-vault-peer`, `osm-mobile`, and `apps/desktop/src-tauri`
    (`725 dependencies`) gain zero WebSocket crates.
  - `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`,
    `cargo clippy -p osm-vault-peer --features relay-ws --all-targets --locked -- -D warnings`,
    and `node scripts/dependencies.mjs --offline` all passed.

## M4 results (2026-12-11)

Added the self-contained MV3 spike E2E test
`apps/browser-extension/e2e/wasm-relay-spike.mjs` and ran it against real
`osm-relay --ws-listen` (`--features relay-ws`) and unmodified native
`osm-peer` processes on macOS (`aarch64-apple-darwin`, Node.js v24.21.0,
`wasm-bindgen --target web` from `--profile wasm-release` with 4 MiB
pre-allocated linear memory):

| Browser | Runtime context | Extension `Origin` | `CONTROL` (`osm-relay`) | `JOIN` (`osm-peer` over `b'P'`) | Linear memory growth | Web-page CSWSH blocked |
| --- | --- | --- | --- | --- | --- | --- |
| Headless Chromium (Playwright) | MV3 Service Worker (`ServiceWorkerGlobalScope`) | `chrome-extension://hjgekjgkjnakgmiopldddikdkcjhnmge` (via `--ws-allow-origin`) | `X25519MLKEM768` (359.40 ms warm) | `X25519MLKEM768` (782.00 ms warm) | **0** (`4,194,304 -> 4,194,304 B`) | Yes (`webPageWsOpened == false`) |
| Headless Firefox (Selenium) | MV3 background module script | `moz-extension://<random-uuid>` (allowed by default, no `--ws-allow-origin`) | `X25519MLKEM768` (**14.00 ms**) | `X25519MLKEM768` (**9.00 ms**) | **0** (`4,194,304 -> 4,194,304 B`) | Yes (`webPageWsOpened == false`) |

- **End-to-end checks in both browsers:**
  - Loaded `osm_wasm_bridge_bg.wasm` inside the MV3 extension background worker
    under `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'`.
  - Generated an Ed25519 transport identity via Web Crypto
    `crypto.getRandomValues`, completed `X25519MLKEM768` pinned mTLS 1.3 to
    `osm-relay --ws-listen`, authenticated `Register` / `Registered`, verified
    encrypted `Ping` / `Pong`, and dialed unmodified native `osm-peer` by pin.
  - Bridged `JOIN` (`b'J' || ticket || b'P' || ClientHello`) through `osm-relay`
    to `osm-peer`, verified `negotiated_kx_group == "X25519MLKEM768"` and exact
    `peer_pin == inviter_transport_pin`, sent an encrypted TLS 1.3 application
    probe frame, and confirmed clean `close_notify` teardown with zero TLS
    decryption or authentication alerts.
  - Verified a regular `http://127.0.0.1` web page tab in the same browser
    cannot open a WebSocket to `osm-relay` (`403 Forbidden`).

## Not done

- All four spike milestones (M1–M4) passed their Go/No-Go gates.
- `deploy/fly/fly.toml` and `deploy/fly/Dockerfile` are not yet updated for
  production `--ws-listen` rollout.
- Track 1 (phone-backed thin extension over `b'B'`) and Track 2 (opt-in
  hardened standalone extension) are not yet implemented.
- Nothing in `docs/formats.md`, `docs/threat-model.md`, or
  `docs/implementation-status.md` has been updated yet.
