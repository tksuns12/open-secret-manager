// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Loopback, refused, timeout, TLS pin mismatch, `osm-relay`, and WSS probe
//! tests for explicit P2P / relay connection diagnostics (#84).

use std::{sync::Arc, time::Duration};

use osm_vault_core::Vault;
use osm_vault_membership::{device_id_from_bytes, ControlNode, NodeOptions};
use osm_vault_peer::{
    control, probe_relay_endpoint, serve_members, serve_relay, start_node, AddressBook,
    AddressProbeStatus, MemberEndpoint, MemoryKeystore, PeerStore, Relay, RelayCode,
    RelayProbeStatus,
};
use tauri::Manager;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use crate::{
    diagnostics::{derive_relay_wss_url, probe_relay_wss_url, run_diagnostics_for_slot},
    network_tests::{shell, PASSWORD},
    AppState,
};

fn random_password() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("system RNG");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn direct_peer_probe_classifies_reachable_refused_timeout_and_tls_mismatch() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let vault_pw = random_password();
        let (vault, _) = Vault::create(dir.path().join("v1.sqlite3"), &vault_pw).unwrap();
        let device_a = device_id_from_bytes(vault.device_id().unwrap());
        let mut peers_a = PeerStore::open(
            dir.path().join("peers_a.sqlite3"),
            Arc::new(MemoryKeystore::default()),
        )
        .unwrap();
        let endpoint_a =
            MemberEndpoint::new(vault.vault_id(), &mut peers_a, AddressBook::with_loopback())
                .unwrap();
        let founding = control::Founding::prepare(&vault, &mut peers_a).unwrap();
        let node_a: Arc<ControlNode> = start_node(
            dir.path().join("control_a.sqlite3"),
            device_a,
            &endpoint_a,
            NodeOptions::default(),
        )
        .await
        .unwrap();
        founding.commit(&node_a).await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener.local_addr().unwrap().to_string();
        let (sync_tx, _sync_rx) = tokio::sync::mpsc::channel(4);
        let server_task = tokio::spawn(serve_members(
            listener,
            endpoint_a.clone(),
            node_a.clone(),
            Some(sync_tx),
        ));

        // 1) Reachable loopback member over pinned mTLS 1.3 + Open/Welcome.
        let reachable = endpoint_a
            .probe_address(endpoint_a.pin(), &addr_a, Duration::from_secs(2))
            .await;
        assert_eq!(reachable.status, AddressProbeStatus::Reachable);
        assert!(reachable.tls_verified);
        assert!(reachable.latency_ms.is_some());

        // 2) Wrong TLS certificate pin reports TlsMismatch fail-closed.
        let mut wrong_pin = endpoint_a.pin();
        wrong_pin[0] ^= 0xff;
        let mismatch = endpoint_a
            .probe_address(wrong_pin, &addr_a, Duration::from_secs(2))
            .await;
        assert_eq!(mismatch.status, AddressProbeStatus::TlsMismatch);
        assert!(!mismatch.tls_verified);

        // 3) Closed loopback port reports Refused (allow >2s for Windows loopback SYN retry).
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused_addr = closed.local_addr().unwrap().to_string();
        drop(closed);
        let refused = endpoint_a
            .probe_address(endpoint_a.pin(), &refused_addr, Duration::from_secs(6))
            .await;
        assert_eq!(refused.status, AddressProbeStatus::Refused);
        assert!(!refused.tls_verified);

        // 4) Stalled listener (accepts TCP, never completes TLS) reports Timeout.
        let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled.local_addr().unwrap().to_string();
        let stall_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = stalled.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let timed_out = endpoint_a
            .probe_address(endpoint_a.pin(), &stalled_addr, Duration::from_millis(250))
            .await;
        assert_eq!(timed_out.status, AddressProbeStatus::Timeout);
        assert!(!timed_out.tls_verified);

        stall_task.abort();
        server_task.abort();
        let _ = node_a.shutdown().await;
    });
}

#[test]
fn relay_ping_and_handshake_probe_handle_live_wrong_pin_and_refused() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let mut relay_store = PeerStore::open(
            dir.path().join("relay_store.sqlite3"),
            Arc::new(MemoryKeystore::default()),
        )
        .unwrap();
        let mut client_store = PeerStore::open(
            dir.path().join("client_store.sqlite3"),
            Arc::new(MemoryKeystore::default()),
        )
        .unwrap();
        let relay_id = relay_store.transport_identity().unwrap();
        let client_id = client_store.transport_identity().unwrap();
        let mut token = [0u8; 32];
        getrandom::fill(&mut token).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap().to_string();
        let relay_code = RelayCode::new(&relay_addr, relay_id.pin(), token).unwrap();
        let relay_server = tokio::spawn(serve_relay(listener, relay_id.clone(), token));

        // 1) Read-only handshake probe verifies pinned TLS without registering.
        let ok_probe = probe_relay_endpoint(&relay_code, &client_id, Duration::from_secs(2)).await;
        assert_eq!(ok_probe.status, RelayProbeStatus::TlsVerified);
        assert!(ok_probe.latency_ms.is_some());

        // 2) Live Relay::ping returns RTT over active authenticated control stream.
        let (relay, _rx) = Relay::start(relay_code.clone(), client_id.clone());
        for _ in 0..40 {
            if relay.connected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(relay.connected());
        let rtt = relay.ping(Duration::from_secs(2)).await.unwrap();
        assert!(rtt < 2_000);

        // 3) Wrong relay certificate pin is rejected as TlsMismatch.
        let mut bad_pin = relay_id.pin();
        bad_pin[0] ^= 0x55;
        let wrong_code = RelayCode::new(&relay_addr, bad_pin, token).unwrap();
        let mismatch = probe_relay_endpoint(&wrong_code, &client_id, Duration::from_secs(2)).await;
        assert_eq!(mismatch.status, RelayProbeStatus::TlsMismatch);

        // 4) Refused relay port reports Refused.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap().to_string();
        drop(closed);
        let closed_code = RelayCode::new(&closed_addr, relay_id.pin(), token).unwrap();
        let refused = probe_relay_endpoint(&closed_code, &client_id, Duration::from_secs(6)).await;
        assert_eq!(refused.status, RelayProbeStatus::Refused);

        drop(relay);
        relay_server.abort();
    });
}

#[test]
fn relay_wss_probe_handles_101_403_404_refused_timeout_and_host_derivation() {
    assert_eq!(
        derive_relay_wss_url("relay.example.com:47830").as_deref(),
        Some("wss://relay.example.com/osm-relay")
    );
    assert_eq!(derive_relay_wss_url("127.0.0.1:47830"), None);
    assert_eq!(derive_relay_wss_url("192.168.1.5:47830"), None);
    assert_eq!(derive_relay_wss_url("[::1]:47830"), None);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        async fn serve_once(status_line: &'static str) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(status_line.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
            format!("ws://127.0.0.1:{}/osm-relay", addr.port())
        }

        let url_101 = serve_once(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await;
        let res_101 = probe_relay_wss_url(&url_101, Duration::from_secs(2)).await;
        assert_eq!(res_101.status, "reachable");
        assert!(res_101.latency_ms.is_some());

        let url_403 = serve_once("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
        let res_403 = probe_relay_wss_url(&url_403, Duration::from_secs(2)).await;
        assert_eq!(res_403.status, "origin_or_policy");

        let url_404 = serve_once("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
        let res_404 = probe_relay_wss_url(&url_404, Duration::from_secs(2)).await;
        assert_eq!(res_404.status, "not_enabled");

        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_url = format!(
            "ws://127.0.0.1:{}/osm-relay",
            closed.local_addr().unwrap().port()
        );
        drop(closed);
        let res_refused = probe_relay_wss_url(&closed_url, Duration::from_secs(6)).await;
        assert_eq!(res_refused.status, "refused");

        let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_url = format!(
            "ws://127.0.0.1:{}/osm-relay",
            stalled.local_addr().unwrap().port()
        );
        let stall_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = stalled.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let res_timeout = probe_relay_wss_url(&stalled_url, Duration::from_millis(250)).await;
        assert_eq!(res_timeout.status, "timeout");
        stall_task.abort();
    });
}

#[test]
fn diagnostics_summary_never_contains_secrets_and_clears_on_lock() {
    let dir = tempfile::tempdir().unwrap();
    let item_pw = random_password();
    {
        let (mut vault, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
        let mut item = osm_vault_core::Item::new("SuperSecretBank");
        item.password = item_pw.clone();
        vault.put(item).unwrap();
    }
    let app = shell(dir.path());
    let handle = app.handle().clone();

    tauri::async_runtime::block_on(async move {
        let state = handle.state::<AppState>();
        let slot = state.active_slot();
        // Unlock so the control plane starts cleanly on the mock shell.
        {
            let mut vault = slot.vault.clone().lock_owned().await;
            vault.as_mut().unwrap().unlock(PASSWORD).unwrap();
        }
        let report = run_diagnostics_for_slot(&slot, Duration::from_secs(1)).await;
        assert!(!report.summary_text.is_empty());
        assert!(slot.last_diagnostics_summary.lock().unwrap().is_some());

        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(PASSWORD));
        assert!(!json.contains(&item_pw));
        assert!(!json.contains("SuperSecretBank"));
        assert!(!report.summary_text.contains(PASSWORD));
        assert!(!report.summary_text.contains(&item_pw));
        assert!(!report.summary_text.contains("SuperSecretBank"));

        // Locking clears cached diagnostics summary from RAM.
        slot.lock_state().await;
        assert!(slot.last_diagnostics_summary.lock().unwrap().is_none());
    });
}
