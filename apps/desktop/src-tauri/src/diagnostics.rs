// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Explicit, user-triggered, read-only P2P and `osm-relay` connection
//! diagnostics for the desktop Devices panel (#84).
//!
//! No probe ever runs on startup, unlock, timer, or panel mount: checks run
//! strictly when the owner clicks "Run connection check". Outputs are scrubbed
//! of all secrets, keys, relay tokens, and vault item metadata.

use std::{
    net::IpAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use osm_vault_peer::{AddressProbe, AddressProbeStatus, RelayCode, RelayProbeStatus};
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime};

use crate::{network, update, AppState, CommandError};

/// Bounded per-target network timeout so explicit diagnostics finish quickly
/// while giving Windows TCP SYN retries enough room to surface `ConnectionRefused`.
pub(crate) const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Non-secret result of probing one direct peer address.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressProbeReport {
    pub(crate) address: String,
    pub(crate) status: &'static str,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) tls_verified: bool,
    pub(crate) detail: Option<String>,
}

/// Non-secret diagnostic summary for one remote peer device.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerDiagnostics {
    pub(crate) device: String,
    pub(crate) votes: bool,
    pub(crate) cut_off: bool,
    pub(crate) pq_ready: bool,
    pub(crate) replaced: bool,
    pub(crate) reachable: bool,
    pub(crate) addresses: Vec<AddressProbeReport>,
    pub(crate) hints: Vec<String>,
}

/// Non-secret outcome of an optional read-only `osm-relay` WSS endpoint probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WssProbeOutcome {
    pub(crate) status: &'static str,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) detail: Option<String>,
}

/// Non-secret diagnostic summary for `osm-relay` (TCP pinned mTLS + optional WSS).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayDiagnostics {
    pub(crate) configured: bool,
    pub(crate) address: Option<String>,
    pub(crate) connected: bool,
    pub(crate) status: &'static str,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) wss_endpoint: Option<String>,
    pub(crate) wss_status: Option<&'static str>,
    pub(crate) wss_latency_ms: Option<u64>,
    pub(crate) detail: Option<String>,
    pub(crate) hints: Vec<String>,
}

/// Complete scrubbed connection diagnostics report returned to DevicesPanel.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncDiagnosticsReport {
    pub(crate) checked_at: u64,
    pub(crate) setup: &'static str,
    pub(crate) this_device: Option<String>,
    pub(crate) own_addresses: Vec<String>,
    pub(crate) epoch: u64,
    pub(crate) epoch_pq: &'static str,
    pub(crate) quorum: usize,
    pub(crate) sync_state: &'static str,
    pub(crate) last_synced_at: Option<u64>,
    pub(crate) pending_revisions: usize,
    pub(crate) peers: Vec<PeerDiagnostics>,
    pub(crate) relay: RelayDiagnostics,
    pub(crate) hints: Vec<String>,
    pub(crate) summary_text: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn short_device_hex(hex: &str) -> String {
    hex.chars().take(8).collect()
}

fn probe_status_label(status: AddressProbeStatus) -> &'static str {
    match status {
        AddressProbeStatus::Reachable => "reachable",
        AddressProbeStatus::Refused => "refused",
        AddressProbeStatus::Timeout => "timeout",
        AddressProbeStatus::TlsMismatch => "tls_mismatch",
        AddressProbeStatus::TlsError => "tls_error",
        AddressProbeStatus::Removed => "removed",
        AddressProbeStatus::VaultMismatch => "vault_mismatch",
        AddressProbeStatus::NotAMember => "not_a_member",
        AddressProbeStatus::UnsupportedVersion => "unsupported_version",
        AddressProbeStatus::Unreachable => "unreachable",
    }
}

fn relay_probe_label(status: RelayProbeStatus) -> &'static str {
    match status {
        RelayProbeStatus::TlsVerified => "tls_verified_not_registered",
        RelayProbeStatus::Refused => "refused",
        RelayProbeStatus::Timeout => "timeout",
        RelayProbeStatus::TlsMismatch => "tls_mismatch",
        RelayProbeStatus::TlsError => "tls_error",
        RelayProbeStatus::Unreachable => "unreachable",
    }
}

/// Derives the standard `wss://<host>/osm-relay` endpoint when `relay_address`
/// (`host:port`) uses a DNS hostname. Returns `None` for literal IP addresses so
/// LAN/loopback relays are not spuriously probed on port 443.
pub(crate) fn derive_relay_wss_url(relay_address: &str) -> Option<String> {
    let trimmed = relay_address.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') {
        return None;
    }
    let host = trimmed.rsplit_once(':').map_or(trimmed, |(h, _)| h);
    if host.is_empty()
        || host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok()
        || !host.contains('.')
    {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return None;
    }
    Some(format!("wss://{host}/osm-relay"))
}

fn random_ws_key() -> String {
    let mut nonce = [0u8; 16];
    let _ = getrandom::fill(&mut nonce);
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(24);
    for chunk in nonce.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Read-only HTTP/1.1 WebSocket upgrade probe against an `osm-relay` WSS/WS URL.
/// Sends NO relay tokens, device keys, or cookies; enforces `Policy::none()`
/// redirects and a strict bounded timeout.
pub(crate) async fn probe_relay_wss_url(wss_url: &str, timeout: Duration) -> WssProbeOutcome {
    let http_url = if let Some(rest) = wss_url.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = wss_url.strip_prefix("ws://") {
        // Plain ws:// is permitted exclusively for loopback unit tests.
        let host = rest
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("");
        if host != "127.0.0.1" && host != "localhost" && !rest.starts_with("[::1]") {
            return WssProbeOutcome {
                status: "unreachable",
                latency_ms: None,
                detail: Some("only wss:// endpoints are allowed".into()),
            };
        }
        format!("http://{rest}")
    } else {
        return WssProbeOutcome {
            status: "unreachable",
            latency_ms: None,
            detail: Some("unsupported relay WebSocket URL scheme".into()),
        };
    };

    let _ = osm_vault_peer::tls_crypto_provider().install_default();
    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .http1_only()
        .build()
    {
        Ok(client) => client,
        Err(_) => {
            return WssProbeOutcome {
                status: "tls_error",
                latency_ms: None,
                detail: Some("failed to initialize TLS client".into()),
            };
        }
    };

    let started = Instant::now();
    let response = client
        .get(&http_url)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", random_ws_key())
        .send()
        .await;

    match response {
        Ok(resp) => {
            let latency_ms = Some(started.elapsed().as_millis() as u64);
            let code = resp.status().as_u16();
            match code {
                101 => WssProbeOutcome {
                    status: "reachable",
                    latency_ms,
                    detail: None,
                },
                400 | 403 => WssProbeOutcome {
                    status: "origin_or_policy",
                    latency_ms,
                    detail: Some(format!("HTTP {code} (WebSocket endpoint active)")),
                },
                404 | 405 => WssProbeOutcome {
                    status: "not_enabled",
                    latency_ms,
                    detail: Some(format!("HTTP {code} (/osm-relay not enabled on proxy)")),
                },
                _ => WssProbeOutcome {
                    status: "unreachable",
                    latency_ms,
                    detail: Some(format!("HTTP {code}")),
                },
            }
        }
        Err(error) => {
            if error.is_timeout() {
                WssProbeOutcome {
                    status: "timeout",
                    latency_ms: None,
                    detail: Some("WebSocket probe timed out".into()),
                }
            } else {
                let mut is_refused = false;
                let mut is_tls = false;
                let mut current: Option<&(dyn std::error::Error + 'static)> = Some(&error);
                while let Some(err) = current {
                    if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
                        if io_err.kind() == std::io::ErrorKind::ConnectionRefused {
                            is_refused = true;
                        }
                    }
                    let msg = err.to_string().to_ascii_lowercase();
                    if msg.contains("connection refused") {
                        is_refused = true;
                    }
                    if msg.contains("tls")
                        || msg.contains("certificate")
                        || msg.contains("handshake")
                    {
                        is_tls = true;
                    }
                    current = err.source();
                }
                if is_refused {
                    WssProbeOutcome {
                        status: "refused",
                        latency_ms: None,
                        detail: Some("connection refused".into()),
                    }
                } else if is_tls {
                    WssProbeOutcome {
                        status: "tls_error",
                        latency_ms: None,
                        detail: Some("TLS certificate or handshake error".into()),
                    }
                } else {
                    WssProbeOutcome {
                        status: "unreachable",
                        latency_ms: None,
                        detail: Some("host unreachable".into()),
                    }
                }
            }
        }
    }
}

fn address_report(probe: AddressProbe) -> AddressProbeReport {
    AddressProbeReport {
        address: probe.address,
        status: probe_status_label(probe.status),
        latency_ms: probe.latency_ms,
        tls_verified: probe.tls_verified,
        detail: probe.detail,
    }
}

fn peer_hints(
    addresses: &[AddressProbeReport],
    replaced: bool,
    cut_off: bool,
    relay_configured: bool,
    relay_connected: bool,
) -> Vec<String> {
    let mut hints = Vec::new();
    if replaced {
        hints.push(
            "Another device answered at this peer's address. If it started over as a new vault, put this device's copy away and rejoin."
                .into(),
        );
        return hints;
    }
    if cut_off {
        hints.push(
            "This peer was cut off by an unsigned membership change and cannot sync until membership is repaired."
                .into(),
        );
    }
    if addresses.is_empty() {
        if relay_configured && relay_connected {
            hints.push(
                "No direct LAN/VPN address recorded yet; sync can still reach this peer via your connected relay."
                    .into(),
            );
        } else {
            hints.push(
                "No direct address recorded yet. Open Open Secret Manager on both devices on the same network or configure an osm-relay."
                    .into(),
            );
        }
        return hints;
    }
    let reachable = addresses.iter().any(|a| a.status == "reachable");
    if !reachable {
        if addresses.iter().any(|a| a.status == "tls_mismatch") {
            hints.push(
                "A host answered with a different TLS certificate pin. Verify the peer's IP did not get reassigned or start over."
                    .into(),
            );
        } else if addresses.iter().any(|a| a.status == "timeout") {
            hints.push(
                "Direct connection timed out. Check local firewall rules (TCP 47820), VPN connectivity, or configure an osm-relay for devices on different networks."
                    .into(),
            );
        } else if addresses.iter().any(|a| a.status == "refused") {
            hints.push(
                "Connection was refused. Confirm Open Secret Manager is open on that device (even while locked) and listening on the same network."
                    .into(),
            );
        } else {
            hints.push(
                "Peer is unreachable directly. Bring both devices onto the same network or route through an osm-relay."
                    .into(),
            );
        }
        if relay_configured && relay_connected {
            hints.push(
                "Your relay is connected and will bridge sync automatically if the peer is also connected to the relay."
                    .into(),
            );
        }
    }
    if addresses.iter().any(|a| a.status == "unsupported_version") {
        hints.push("Update both devices to the latest Open Secret Manager release.".into());
    }
    hints
}

fn relay_hints(
    configured: bool,
    status: &str,
    wss_status: Option<&str>,
    any_peer_unreachable: bool,
) -> Vec<String> {
    let mut hints = Vec::new();
    if !configured {
        if any_peer_unreachable {
            hints.push(
                "No relay is configured. Set up self-hosted osm-relay if your devices sync across different networks."
                    .into(),
            );
        }
        return hints;
    }
    match status {
        "connected" => {}
        "tls_verified_not_registered" => hints.push(
            "Relay TLS certificate verified, but registration is not active yet. Check that the relay token matches and try again."
                .into(),
        ),
        "tls_mismatch" => hints.push(
            "Relay TLS certificate pin did not match the saved relay code. Re-copy the OSM-RELAY1 code from osm-relay."
                .into(),
        ),
        "refused" => hints.push(
            "Relay refused TCP connection. Verify osm-relay is running and its TCP port is open."
                .into(),
        ),
        "timeout" => hints.push(
            "Relay timed out. Check DNS, firewall rules, and outbound TCP access to the relay port."
                .into(),
        ),
        _ => hints.push(
            "Relay could not be reached. Check network connectivity and the host:port in your relay code."
                .into(),
        ),
    }
    if let Some(ws) = wss_status {
        match ws {
            "not_enabled" => hints.push(
                "Relay WSS (/osm-relay) returned 404/405. Start osm-relay with --ws-listen if browser extensions connect through this relay."
                    .into(),
            ),
            "timeout" | "refused" | "tls_error" | "unreachable" => hints.push(
                "Relay WSS endpoint could not be reached over HTTPS/443. Check your TLS reverse proxy if browser extensions use this relay."
                    .into(),
            ),
            _ => {}
        }
    }
    hints
}

/// Formats a strictly scrubbed, non-secret plain-text report suitable for pasting
/// into a bug report or troubleshooting notes. Contains NO passwords, keys,
/// tokens, or vault item names.
pub(crate) fn format_scrubbed_summary(report: &SyncDiagnosticsReport) -> String {
    let mut lines = Vec::new();
    lines.push("Open Secret Manager — Sync Connection Diagnostics (scrubbed)".to_owned());
    lines.push(format!(
        "Setup: {} | Device: {} | Epoch: {} ({}) | Quorum: {}",
        report.setup,
        report.this_device.as_deref().unwrap_or("none"),
        report.epoch,
        report.epoch_pq,
        report.quorum
    ));
    lines.push(format!(
        "Sync state: {} | Pending unlock: {} | Last synced: {}",
        report.sync_state,
        report.pending_revisions,
        report
            .last_synced_at
            .map(|ts| ts.to_string())
            .unwrap_or_else(|| "never".into())
    ));
    if !report.own_addresses.is_empty() {
        lines.push(format!("Local listen: {}", report.own_addresses.join(", ")));
    }
    if report.relay.configured {
        let lat = report
            .relay
            .latency_ms
            .map(|ms| format!(" ({ms} ms)"))
            .unwrap_or_default();
        let wss = match (&report.relay.wss_endpoint, report.relay.wss_status) {
            (Some(ep), Some(st)) => format!(" | WSS {ep}: {st}"),
            _ => String::new(),
        };
        lines.push(format!(
            "Relay: {} — {}{lat}{wss}",
            report.relay.address.as_deref().unwrap_or("unknown"),
            report.relay.status
        ));
    } else {
        lines.push("Relay: not configured".to_owned());
    }
    if report.peers.is_empty() {
        lines.push("Peers: none".to_owned());
    } else {
        for peer in &report.peers {
            let role = if peer.votes { "voter" } else { "non-voter" };
            let pq = if peer.pq_ready { "pq" } else { "classical" };
            let state = if peer.reachable {
                "reachable"
            } else {
                "unreachable"
            };
            lines.push(format!("Peer {} ({role}, {pq}): {state}", peer.device));
            for addr in &peer.addresses {
                let lat = addr
                    .latency_ms
                    .map(|ms| format!(" {ms} ms"))
                    .unwrap_or_default();
                let tls = if addr.tls_verified {
                    "mTLS ok"
                } else {
                    "mTLS unverified"
                };
                lines.push(format!(
                    "  - {} -> {} ({tls}{lat})",
                    addr.address, addr.status
                ));
            }
        }
    }
    if !report.hints.is_empty() {
        lines.push("Hints:".to_owned());
        for hint in &report.hints {
            lines.push(format!("  * {hint}"));
        }
    }
    lines.join("\n")
}

pub(crate) async fn run_diagnostics_for_slot(
    slot: &crate::workspaces::VaultSlot,
    timeout: Duration,
) -> SyncDiagnosticsReport {
    let snap = network::diagnostic_snapshot(slot).await;
    let checked_at = now_unix();
    let this_device = snap.this_device_hex.as_deref().map(short_device_hex);

    // Probe relay first (or concurrently) if configured.
    let (relay_diag, relay_configured, relay_connected) = match (&snap.relay, &snap.endpoint) {
        (Some((relay, raw_code)), Some(endpoint)) => {
            let address = relay.address().to_owned();
            let connected = relay.connected();
            let (status, latency_ms, detail) = if connected {
                match relay.ping(timeout).await {
                    Ok(ms) => ("connected", Some(ms), None),
                    Err(_) => match RelayCode::decode(raw_code) {
                        Ok(code) => {
                            let probe = endpoint.probe_relay(&code, timeout).await;
                            (
                                relay_probe_label(probe.status),
                                probe.latency_ms,
                                probe.detail,
                            )
                        }
                        Err(_) => ("unreachable", None, Some("invalid relay code".into())),
                    },
                }
            } else {
                match RelayCode::decode(raw_code) {
                    Ok(code) => {
                        let probe = endpoint.probe_relay(&code, timeout).await;
                        (
                            relay_probe_label(probe.status),
                            probe.latency_ms,
                            probe.detail,
                        )
                    }
                    Err(_) => ("unreachable", None, Some("invalid relay code".into())),
                }
            };

            let wss_endpoint = derive_relay_wss_url(&address);
            let wss_probe = match wss_endpoint.as_deref() {
                Some(url) => Some(probe_relay_wss_url(url, timeout).await),
                None => None,
            };

            let diag = RelayDiagnostics {
                configured: true,
                address: Some(address),
                connected: status == "connected",
                status,
                latency_ms,
                wss_endpoint,
                wss_status: wss_probe.as_ref().map(|w| w.status),
                wss_latency_ms: wss_probe.as_ref().and_then(|w| w.latency_ms),
                detail: detail.or_else(|| wss_probe.and_then(|w| w.detail)),
                hints: Vec::new(),
            };
            let is_conn = diag.connected;
            (diag, true, is_conn)
        }
        _ => (
            RelayDiagnostics {
                configured: false,
                address: None,
                connected: false,
                status: "not_configured",
                latency_ms: None,
                wss_endpoint: None,
                wss_status: None,
                wss_latency_ms: None,
                detail: None,
                hints: Vec::new(),
            },
            false,
            false,
        ),
    };

    // Probe every remote peer's direct addresses concurrently (bounded by timeout).
    let mut peer_reports = Vec::with_capacity(snap.peers.len());
    if let Some(endpoint) = &snap.endpoint {
        for peer in &snap.peers {
            let mut handles = Vec::new();
            if let Some(pin) = peer.pin {
                for address in &peer.addresses {
                    let ep = endpoint.clone();
                    let addr = address.clone();
                    handles.push(tokio::spawn(async move {
                        ep.probe_address(pin, &addr, timeout).await
                    }));
                }
            }
            let mut addr_reports = Vec::with_capacity(handles.len());
            for handle in handles {
                if let Ok(probe) = handle.await {
                    addr_reports.push(address_report(probe));
                }
            }
            let reachable = addr_reports.iter().any(|a| a.status == "reachable");
            let hints = peer_hints(
                &addr_reports,
                peer.replaced,
                peer.cut_off,
                relay_configured,
                relay_connected,
            );
            peer_reports.push(PeerDiagnostics {
                device: short_device_hex(&peer.device_hex),
                votes: peer.votes,
                cut_off: peer.cut_off,
                pq_ready: peer.pq_ready,
                replaced: peer.replaced,
                reachable,
                addresses: addr_reports,
                hints,
            });
        }
    }

    let any_peer_unreachable = peer_reports.iter().any(|p| !p.reachable);
    let mut relay = relay_diag;
    relay.hints = relay_hints(
        relay.configured,
        relay.status,
        relay.wss_status,
        any_peer_unreachable,
    );

    let mut hints = Vec::new();
    match snap.setup {
        "keystore_unavailable" => hints.push(
            "OS keystore did not return this device's network key. Unlock or allow access in your keystore, then lock and unlock the vault."
                .into(),
        ),
        "keystore_lost" => hints.push(
            "OS keystore no longer holds this device's network key. Remove this device from another member and rejoin."
                .into(),
        ),
        "control_missing" => hints.push(
            "This device holds no control-plane membership log. Start over from this copy or rejoin."
                .into(),
        ),
        "removed" => hints.push(
            "This device was removed from the vault and will not receive further sync updates."
                .into(),
        ),
        _ => {}
    }
    if snap.sync.pending > 0 {
        hints.push(format!(
            "{} received change(s) are queued and will be verified on the next unlock.",
            snap.sync.pending
        ));
    }
    if snap.epoch_pq == "classical" && peer_reports.iter().all(|p| p.pq_ready) {
        hints.push(
            "All devices support ML-KEM-768 + X25519. Rotate the key epoch in Devices to upgrade key envelopes."
                .into(),
        );
    }
    if snap.setup == "ready"
        && any_peer_unreachable
        && !relay.configured
        && !peer_reports.is_empty()
    {
        hints.push(
            "One or more devices were unreachable directly and no relay is configured. Check LAN/VPN connectivity or configure an osm-relay."
                .into(),
        );
    }

    let mut report = SyncDiagnosticsReport {
        checked_at,
        setup: snap.setup,
        this_device,
        own_addresses: snap.own_addresses,
        epoch: snap.epoch,
        epoch_pq: snap.epoch_pq,
        quorum: snap.quorum,
        sync_state: snap.sync.state,
        last_synced_at: snap.sync.last_synced_at,
        pending_revisions: snap.sync.pending,
        peers: peer_reports,
        relay,
        hints,
        summary_text: String::new(),
    };
    report.summary_text = format_scrubbed_summary(&report);
    if let Ok(mut cached) = slot.last_diagnostics_summary.lock() {
        *cached = Some(report.summary_text.clone());
    }
    report
}

/// Explicitly probes peer direct addresses, pinned mTLS, configured `osm-relay`,
/// and epoch/sync state on owner click. Never called automatically.
#[tauri::command]
pub async fn diagnose_sync_connections<R: Runtime>(
    app: AppHandle<R>,
) -> Result<SyncDiagnosticsReport, CommandError> {
    let slot = app.state::<AppState>().active_slot();
    Ok(run_diagnostics_for_slot(&slot, DEFAULT_PROBE_TIMEOUT).await)
}

/// Copies the last Rust-generated scrubbed diagnostics summary for the active
/// vault slot to the system clipboard. Never accepts arbitrary text from WebView.
#[tauri::command]
pub async fn copy_diagnostics_summary<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    let slot = app.state::<AppState>().active_slot();
    let summary = slot
        .last_diagnostics_summary
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .ok_or_else(|| CommandError {
            code: "not_found",
            message: "run a connection check first".into(),
        })?;
    update::copy_plain_text(&app, summary).await
}
