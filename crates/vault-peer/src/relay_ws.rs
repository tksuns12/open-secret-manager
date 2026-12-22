// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! WebSocket (`ws://` behind a TLS-terminating reverse proxy such as Fly.io or
//! Caddy) adapter for `osm-relay`.
//!
//! Unwraps RFC 6455 Binary frames into an `AsyncRead + AsyncWrite` byte stream
//! so the relay's existing `CONTROL` (inner pinned TLS 1.3) and `JOIN`
//! (`copy_bidirectional`) logic bridges browser extensions and unmodified
//! native TCP devices transparently.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::{Sink, Stream};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::{header, HeaderMap, StatusCode},
        protocol::{frame::coding::CloseCode, CloseFrame, WebSocketConfig},
        Bytes, Message, Utf8Bytes,
    },
    WebSocketStream,
};

use crate::transport::{KeyGuard, KeyLimiter};

/// Exact HTTP path accepted for WebSocket relay upgrades.
pub const WS_PATH: &str = "/osm-relay";

/// Published Chrome Web Store extension origin allowed by default.
pub const OSM_CHROME_EXTENSION_ORIGIN: &str = "chrome-extension://pnjdoenkfffomcidikbkcegcpgipdjog";

/// Maximum incoming WebSocket message and single-frame payload size (fits max
/// TLS 1.3 ~16.4 KiB records with headroom while bounding per-connection RAM).
const MAX_WS_PAYLOAD: usize = 64 * 1024;

/// Maximum bytes emitted per outgoing WebSocket Binary frame.
const MAX_WS_WRITE_CHUNK: usize = 32 * 1024;

/// Tighter deadline for reading HTTP upgrade request headers on `--ws-listen`
/// so stalled pre-header TCP connections cannot linger for the full TLS
/// `HANDSHAKE_TIMEOUT`.
pub(crate) const WS_UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);

/// Header trusted for client IP rate-limiting when `osm-relay`'s WebSocket
/// listener sits behind a local/private reverse proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyIpHeader {
    FlyClientIp,
    XForwardedFor,
}

/// Configuration for `osm-relay`'s optional WebSocket listener (`--ws-listen`).
#[derive(Clone, Debug, Default)]
pub struct RelayWsConfig {
    /// Additional exact `Origin` values allowed alongside the default
    /// `chrome-extension://<OSM_CWS_ID>`, `moz-extension://<uuid>`, and absent
    /// `Origin` (e.g. unpacked development extensions).
    pub allow_origins: Vec<String>,
    /// Optional proxy header used for `MAX_UNAUTH_PER_IP` accounting, honored
    /// **only** when the TCP socket peer is loopback or private network space.
    pub trust_proxy_header: Option<ProxyIpHeader>,
}

/// Returns whether `ip` belongs to loopback or a local/private proxy network
/// where trusting a reverse-proxy client IP header is safe.
pub(crate) fn is_private_proxy_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        // RFC 6598 CGNAT / shared address space (100.64.0.0/10, e.g. Tailscale/Fly).
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    v6.is_loopback()
        // ULA fc00::/7 (includes Fly.io 6PN fdaa::/16) and link-local fe80::/10.
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

/// Returns whether pre-header WebSocket upgrades from `socket_peer` must be
/// capped by per-socket-IP permits immediately on `TcpListener::accept`.
///
/// Enforced whenever proxy IP headers are disabled, and also for untrusted
/// non-private peers even when proxy headers are enabled (whose headers are
/// ignored by [`resolve_client_ip`]). Trusted loopback/private reverse proxies
/// multiplexing many clients are exempt from pre-header per-socket-IP caps.
pub(crate) fn should_limit_ws_upgrade_socket_ip(
    socket_peer: IpAddr,
    config: &RelayWsConfig,
) -> bool {
    config.trust_proxy_header.is_none() || !is_private_proxy_ip(socket_peer)
}

/// Resolves the client IP used for `MAX_UNAUTH_PER_IP` accounting.
pub(crate) fn resolve_client_ip(
    socket_peer: IpAddr,
    headers: &HeaderMap,
    trust_proxy_header: Option<ProxyIpHeader>,
) -> IpAddr {
    let canonical = socket_peer.to_canonical();
    let Some(header_kind) = trust_proxy_header else {
        return canonical;
    };
    if !is_private_proxy_ip(canonical) {
        return canonical;
    }
    match header_kind {
        ProxyIpHeader::FlyClientIp => headers
            .get_all("fly-client-ip")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .unwrap_or(canonical),
        ProxyIpHeader::XForwardedFor => {
            // Take the rightmost valid IP appended by our reverse proxy so a
            // client cannot spoof the leftmost entry of X-Forwarded-For.
            headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|s| s.split(','))
                .rev()
                .find_map(|part| part.trim().parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical())
                .unwrap_or(canonical)
        }
    }
}

/// Validates the HTTP `Origin` header to block Cross-Site WebSocket Hijacking
/// (CSWSH) and pre-auth slot exhaustion from arbitrary websites.
pub(crate) fn is_allowed_origin(origin: Option<&str>, allow_origins: &[String]) -> bool {
    let Some(origin) = origin else {
        // Non-browser clients omit Origin.
        return true;
    };
    if origin == OSM_CHROME_EXTENSION_ORIGIN {
        return true;
    }
    if is_valid_moz_extension_origin(origin) {
        return true;
    }
    allow_origins.iter().any(|allowed| allowed == origin)
}

/// Matches strictly `moz-extension://<8-4-4-4-12 lowercase hex UUID>` with no
/// path, query, port, or trailing characters.
fn is_valid_moz_extension_origin(origin: &str) -> bool {
    let Some(uuid) = origin.strip_prefix("moz-extension://") else {
        return false;
    };
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

fn error_response(status: StatusCode, body: &'static str) -> ErrorResponse {
    let mut resp = ErrorResponse::new(Some(body.to_owned()));
    *resp.status_mut() = status;
    resp
}

pub(crate) fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(MAX_WS_PAYLOAD)
        // Eagerly flush TLS handshake records and small relay frames instead
        // of buffering up to 128 KiB.
        .write_buffer_size(0)
        .max_write_buffer_size(256 * 1024)
        .max_message_size(Some(MAX_WS_PAYLOAD))
        .max_frame_size(Some(MAX_WS_PAYLOAD))
        .accept_unmasked_frames(false)
}

/// Result of accepting and validating a WebSocket upgrade before passing the
/// resulting stream into `relay_connection`.
pub(crate) struct AcceptedWs {
    pub stream: WsByteStream,
    pub unauth_permit: OwnedSemaphorePermit,
    pub ip_guard: KeyGuard<IpAddr>,
}

/// Validates HTTP path, `Origin`, and pre-auth connection budgets during the
/// WebSocket upgrade handshake. Rejected requests (404 / 403 / 503) never
/// consume `MAX_UNAUTH` TLS handshake slots.
pub(crate) async fn accept_ws_stream(
    tcp: TcpStream,
    socket_peer: IpAddr,
    config: &RelayWsConfig,
    unauth: &Arc<Semaphore>,
    unauth_per_ip: &KeyLimiter<IpAddr>,
    max_unauth_per_ip: usize,
) -> Option<AcceptedWs> {
    let mut acquired: Option<(OwnedSemaphorePermit, KeyGuard<IpAddr>)> = None;
    let allow_origins = &config.allow_origins;
    let trust_proxy_header = config.trust_proxy_header;

    let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        if req.uri().path() != WS_PATH || req.uri().query().is_some() {
            return Err(error_response(StatusCode::NOT_FOUND, "not found"));
        }
        let mut origins = req.headers().get_all(header::ORIGIN).iter();
        let origin = match (origins.next(), origins.next()) {
            (None, _) => None,
            (Some(_), Some(_)) => {
                // Reject duplicate Origin headers to prevent header smuggling.
                return Err(error_response(StatusCode::FORBIDDEN, "forbidden origin"));
            }
            (Some(val), None) => match val.to_str() {
                Ok(s) => Some(s),
                Err(_) => return Err(error_response(StatusCode::FORBIDDEN, "forbidden origin")),
            },
        };
        if !is_allowed_origin(origin, allow_origins) {
            return Err(error_response(StatusCode::FORBIDDEN, "forbidden origin"));
        }
        let client_ip = resolve_client_ip(socket_peer, req.headers(), trust_proxy_header);
        let Ok(unauth_permit) = unauth.clone().try_acquire_owned() else {
            return Err(error_response(StatusCode::SERVICE_UNAVAILABLE, "busy"));
        };
        let Some(ip_guard) = unauth_per_ip.try_acquire(client_ip, max_unauth_per_ip) else {
            return Err(error_response(StatusCode::TOO_MANY_REQUESTS, "busy"));
        };
        acquired = Some((unauth_permit, ip_guard));
        Ok(resp)
    };

    let ws = accept_hdr_async_with_config(tcp, callback, Some(ws_config()))
        .await
        .ok()?;
    let (unauth_permit, ip_guard) = acquired?;
    Some(AcceptedWs {
        stream: WsByteStream::new(ws),
        unauth_permit,
        ip_guard,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseState {
    Open,
    /// Queued a `1003 Unsupported Data` close frame after receiving a Text
    /// frame; waiting to send/flush it before reporting `InvalidData`.
    SendUnsupported,
    FlushingUnsupported,
    Closed,
}

/// Adapts a `WebSocketStream<S>` carrying RFC 6455 Binary frames into a
/// raw `AsyncRead + AsyncWrite` byte stream for `osm-relay`.
pub(crate) struct WsByteStream<S = TcpStream> {
    ws: WebSocketStream<S>,
    read_buf: Bytes,
    read_pos: usize,
    close_state: CloseState,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsByteStream<S> {
    pub(crate) fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: Bytes::new(),
            read_pos: 0,
            close_state: CloseState::Open,
        }
    }

    fn poll_finish_unsupported(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.close_state {
                CloseState::SendUnsupported => match Pin::new(&mut self.ws).poll_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => {
                        let close = Message::Close(Some(CloseFrame {
                            code: CloseCode::Unsupported,
                            reason: Utf8Bytes::from_static("binary frames only"),
                        }));
                        let _ = Pin::new(&mut self.ws).start_send(close);
                        self.close_state = CloseState::FlushingUnsupported;
                    }
                    Poll::Ready(Err(_)) => {
                        self.close_state = CloseState::Closed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "text WebSocket frames are not allowed",
                        )));
                    }
                },
                CloseState::FlushingUnsupported => match Pin::new(&mut self.ws).poll_flush(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(_) => {
                        self.close_state = CloseState::Closed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "text WebSocket frames are not allowed",
                        )));
                    }
                },
                CloseState::Closed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "text WebSocket frames are not allowed",
                    )));
                }
                CloseState::Open => unreachable!(),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.close_state != CloseState::Open {
            return self.poll_finish_unsupported(cx);
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.read_pos < self.read_buf.len() {
            let remaining = &self.read_buf[self.read_pos..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.read_pos += take;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf = Bytes::new();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if data.is_empty() {
                        continue;
                    }
                    let take = data.len().min(buf.remaining());
                    buf.put_slice(&data[..take]);
                    if take < data.len() {
                        self.read_buf = data;
                        self.read_pos = take;
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_)))) => {
                    // Tungstenite queues a Pong frame; flush if ready and keep reading.
                    let _ = Pin::new(&mut self.ws).poll_flush(cx);
                    continue;
                }
                Poll::Ready(Some(Ok(Message::Pong(_) | Message::Frame(_)))) => continue,
                Poll::Ready(Some(Ok(Message::Close(_)))) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(Message::Text(_)))) => {
                    self.close_state = CloseState::SendUnsupported;
                    return self.poll_finish_unsupported(cx);
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(err)));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.close_state != CloseState::Open {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.ws).poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(io::Error::other(err))),
            Poll::Ready(Ok(())) => {
                let take = buf.len().min(MAX_WS_WRITE_CHUNK);
                let payload = Bytes::copy_from_slice(&buf[..take]);
                if let Err(err) = Pin::new(&mut self.ws).start_send(Message::Binary(payload)) {
                    return Poll::Ready(Err(io::Error::other(err)));
                }
                // Push buffered bytes onto the underlying transport when it is
                // immediately writable, but always report `Ok(take)` once
                // `start_send` has accepted the frame so `poll_write` never
                // returns `Poll::Pending` after consuming input. Callers drive
                // completion with `poll_flush` (as `write_frame` and
                // `tokio::io::copy_bidirectional` do).
                match Pin::new(&mut self.ws).poll_flush(cx) {
                    Poll::Ready(Err(err)) => Poll::Ready(Err(io::Error::other(err))),
                    Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(take)),
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_allowlist_blocks_web_origins_and_allows_extensions() {
        let extra = vec!["chrome-extension://hjgekjgkjnakgmiopldddikdkcjhnmge".to_owned()];

        assert!(is_allowed_origin(None, &extra));
        assert!(is_allowed_origin(Some(OSM_CHROME_EXTENSION_ORIGIN), &extra));
        assert!(is_allowed_origin(
            Some("moz-extension://12345678-9abc-def0-1234-56789abcdef0"),
            &extra
        ));
        assert!(is_allowed_origin(
            Some("chrome-extension://hjgekjgkjnakgmiopldddikdkcjhnmge"),
            &extra
        ));

        for rejected in [
            "https://evil.example",
            "http://localhost:8080",
            "null",
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "moz-extension://12345678-9abc-def0-1234-56789abcdef0/path",
            "moz-extension://12345678-9ABC-def0-1234-56789abcdef0",
            "moz-extension://not-a-uuid",
        ] {
            assert!(
                !is_allowed_origin(Some(rejected), &extra),
                "should reject origin {rejected}"
            );
        }
    }

    #[test]
    fn proxy_ip_header_is_honored_only_from_private_proxies_and_takes_rightmost_xff() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.42".parse().unwrap(),
        );
        headers.insert("fly-client-ip", "203.0.113.99".parse().unwrap());

        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let fly_6pn: IpAddr = "fdaa:0:1::2".parse().unwrap();
        let public: IpAddr = "192.0.2.55".parse().unwrap();

        assert_eq!(
            resolve_client_ip(loopback, &headers, Some(ProxyIpHeader::XForwardedFor)),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            resolve_client_ip(fly_6pn, &headers, Some(ProxyIpHeader::FlyClientIp)),
            "203.0.113.99".parse::<IpAddr>().unwrap()
        );
        // Direct public socket cannot spoof client IP via proxy headers.
        assert_eq!(
            resolve_client_ip(public, &headers, Some(ProxyIpHeader::XForwardedFor)),
            public
        );
        assert_eq!(
            resolve_client_ip(public, &headers, Some(ProxyIpHeader::FlyClientIp)),
            public
        );
        // Without opt-in, even loopback ignores headers.
        assert_eq!(resolve_client_ip(loopback, &headers, None), loopback);
    }

    #[tokio::test]
    async fn ws_byte_stream_poll_write_never_drops_or_duplicates_under_backpressure() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        };
        use std::task::Waker;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_tungstenite::tungstenite::protocol::Role;

        struct WriteGate {
            blocked: AtomicBool,
            waker: Mutex<Option<Waker>>,
        }

        impl WriteGate {
            fn new(blocked: bool) -> Arc<Self> {
                Arc::new(Self {
                    blocked: AtomicBool::new(blocked),
                    waker: Mutex::new(None),
                })
            }

            fn set_blocked(&self, blocked: bool) {
                self.blocked.store(blocked, Ordering::SeqCst);
                if !blocked {
                    if let Some(waker) = self.waker.lock().unwrap().take() {
                        waker.wake();
                    }
                }
            }
        }

        struct GatedIo<S> {
            inner: S,
            gate: Arc<WriteGate>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for GatedIo<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for GatedIo<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.gate.blocked.load(Ordering::SeqCst) {
                    *self.gate.waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if self.gate.blocked.load(Ordering::SeqCst) {
                    *self.gate.waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let gate = WriteGate::new(true);
        let mut cfg = ws_config();
        // Keep the internal write buffer tiny so backpressure engages quickly.
        cfg.write_buffer_size = 64;
        cfg.max_write_buffer_size = 128;

        let mut server = WsByteStream::new(
            WebSocketStream::from_raw_socket(
                GatedIo {
                    inner: server_io,
                    gate: gate.clone(),
                },
                Role::Server,
                Some(cfg),
            )
            .await,
        );
        let mut client = WsByteStream::new(
            WebSocketStream::from_raw_socket(client_io, Role::Client, Some(ws_config())).await,
        );

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Even while the underlying socket is blocked, a `poll_write` that
        // queues bytes into tungstenite MUST return `Poll::Ready(Ok(n))` (never
        // `Poll::Pending` after consuming bytes).
        let mut expected = Vec::new();
        let first = b"FIRST-FRAME-PAYLOAD";
        match Pin::new(&mut server).poll_write(&mut cx, first) {
            Poll::Ready(Ok(n)) => {
                assert_eq!(n, first.len());
                expected.extend_from_slice(&first[..n]);
            }
            other => panic!("expected Ready(Ok) when frame accepted, got {other:?}"),
        }

        // Fill until tungstenite's write buffer actually exerts backpressure
        // (`poll_ready` returns `Poll::Pending` before consuming any bytes).
        let cancelled_buf = vec![0xEEu8; 200];
        let mut hit_pending = false;
        for i in 0..8u8 {
            let chunk = vec![0x30 + i; 48];
            match Pin::new(&mut server).poll_write(&mut cx, &chunk) {
                Poll::Ready(Ok(n)) => expected.extend_from_slice(&chunk[..n]),
                Poll::Pending => {
                    hit_pending = true;
                    break;
                }
                Poll::Ready(Err(err)) => panic!("unexpected write error: {err}"),
            }
        }
        if !hit_pending {
            assert!(matches!(
                Pin::new(&mut server).poll_write(&mut cx, &cancelled_buf),
                Poll::Pending
            ));
        }

        // Simulate cancellation of the `Pending` write: switch to a completely
        // different buffer after unblocking. None of `cancelled_buf` may appear
        // on the wire, and every byte of `after_cancel` MUST arrive intact.
        gate.set_blocked(false);
        let after_cancel = b"AFTER-CANCEL-DISTINCT-PAYLOAD";
        server.write_all(after_cancel).await.unwrap();
        server.flush().await.unwrap();
        expected.extend_from_slice(after_cancel);

        let mut received = vec![0u8; expected.len()];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
    }
}
