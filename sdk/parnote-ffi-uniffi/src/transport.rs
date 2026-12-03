// SPDX-License-Identifier: MIT OR Apache-2.0
//! Native pure-Rust HTTP transport (with per-endpoint Bearer auth headers) and
//! pure-Rust WebSocket connector (`tungstenite` + `rustls` `ring` backend,
//! zero OpenSSL, honoring `validate_wss_url` and automatic polling fallback).

use std::{
    collections::BTreeMap,
    io::Read,
    net::TcpStream,
    sync::{Arc, Once},
    time::Duration,
};

use parnote_sdk_core::{
    platform::{HttpResponse, HttpTransport, TransportError, WsConnector, WsSubscription},
    rpc::validate_wss_url,
};
use tungstenite::{
    Connector, Message, WebSocket, client_tls_with_config,
    http::{HeaderValue, Request},
    stream::MaybeTlsStream,
};
use zeroize::Zeroizing;

use crate::{callbacks::HttpTransportCallback, types::FfiHttpHeader};

static INIT_RUSTLS: Once = Once::new();

pub(crate) fn ensure_rustls_ring_provider() {
    INIT_RUSTLS.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Blocking pure-Rust HTTPS transport (`ureq` + `rustls`) that attaches
/// optional per-endpoint `Authorization: Bearer <token>` headers (e.g. for
/// scoped Devnet soak gateways such as `sol-dev.parnote.org`).
pub(crate) struct BearerUreqTransport {
    agent: ureq::Agent,
    bearer_by_url: BTreeMap<String, Zeroizing<String>>,
}

impl core::fmt::Debug for BearerUreqTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BearerUreqTransport").field("bearer_endpoints", &self.bearer_by_url.len()).finish()
    }
}

impl BearerUreqTransport {
    pub(crate) fn new(timeout: Duration, bearer_by_url: BTreeMap<String, Zeroizing<String>>) -> Self {
        ensure_rustls_ring_provider();
        let agent = ureq::AgentBuilder::new().timeout(timeout).user_agent("parnote-sdk-ffi/3").build();
        BearerUreqTransport { agent, bearer_by_url }
    }

    pub(crate) fn get(&self, url: &str) -> Result<HttpResponse, TransportError> {
        let mut req = self.agent.get(url);
        if let Some(tok) = self.bearer_by_url.get(url) {
            let hdr = Zeroizing::new(format!("Bearer {}", tok.as_str()));
            req = req.set("Authorization", &hdr);
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                let s = t.to_string();
                return Err(if s.contains("timed out") || s.contains("Timeout") {
                    TransportError::Timeout
                } else {
                    TransportError::Connect(s)
                });
            }
        };
        let status = resp.status();
        let retry_after_s = resp.header("Retry-After").and_then(|v| v.trim().parse().ok());
        let mut body = Vec::new();
        resp.into_reader()
            .take(32 * 1024 * 1024)
            .read_to_end(&mut body)
            .map_err(|e| TransportError::Other(e.to_string()))?;
        Ok(HttpResponse { status, retry_after_s, body })
    }
}

impl HttpTransport for BearerUreqTransport {
    async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        let mut req = self.agent.post(url).set("Content-Type", "application/json");
        if let Some(tok) = self.bearer_by_url.get(url) {
            let hdr = Zeroizing::new(format!("Bearer {}", tok.as_str()));
            req = req.set("Authorization", &hdr);
        }
        let resp = match req.send_bytes(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                let s = t.to_string();
                return Err(if s.contains("timed out") || s.contains("Timeout") {
                    TransportError::Timeout
                } else {
                    TransportError::Connect(s)
                });
            }
        };
        let status = resp.status();
        let retry_after_s = resp.header("Retry-After").and_then(|v| v.trim().parse().ok());
        let mut resp_body = Vec::new();
        resp.into_reader()
            .take(32 * 1024 * 1024)
            .read_to_end(&mut resp_body)
            .map_err(|e| TransportError::Other(e.to_string()))?;
        Ok(HttpResponse { status, retry_after_s, body: resp_body })
    }
}

/// Transport selector: uses `BearerUreqTransport` by default, or delegates to a
/// host-supplied `HttpTransportCallback` (still passing the `Authorization:
/// Bearer <token>` header for configured endpoints).
pub(crate) enum FfiHttpTransport {
    Ureq(BearerUreqTransport),
    Host { cb: Arc<dyn HttpTransportCallback>, bearer_by_url: BTreeMap<String, Zeroizing<String>> },
}

impl FfiHttpTransport {
    pub(crate) fn new(
        timeout: Duration,
        bearer_by_url: BTreeMap<String, Zeroizing<String>>,
        host_cb: Option<Arc<dyn HttpTransportCallback>>,
    ) -> Self {
        match host_cb {
            Some(cb) => FfiHttpTransport::Host { cb, bearer_by_url },
            None => FfiHttpTransport::Ureq(BearerUreqTransport::new(timeout, bearer_by_url)),
        }
    }

    pub(crate) fn fetch_get(&self, url: &str) -> Result<HttpResponse, TransportError> {
        match self {
            FfiHttpTransport::Ureq(u) => u.get(url),
            FfiHttpTransport::Host { cb, bearer_by_url } => {
                let mut headers = Vec::new();
                if let Some(tok) = bearer_by_url.get(url) {
                    headers.push(FfiHttpHeader {
                        name: "Authorization".into(),
                        value: format!("Bearer {}", tok.as_str()),
                    });
                }
                cb.post(url.into(), headers, Vec::new())
                    .map(|r| HttpResponse { status: r.status, retry_after_s: r.retry_after_s, body: r.body })
                    .map_err(|e| TransportError::Connect(e.to_string()))
            }
        }
    }
}

impl HttpTransport for FfiHttpTransport {
    async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        match self {
            FfiHttpTransport::Ureq(u) => u.post(url, body).await,
            FfiHttpTransport::Host { cb, bearer_by_url } => {
                let mut headers = vec![FfiHttpHeader { name: "Content-Type".into(), value: "application/json".into() }];
                if let Some(tok) = bearer_by_url.get(url) {
                    headers.push(FfiHttpHeader {
                        name: "Authorization".into(),
                        value: format!("Bearer {}", tok.as_str()),
                    });
                }
                cb.post(url.into(), headers, body.to_vec())
                    .map(|r| HttpResponse { status: r.status, retry_after_s: r.retry_after_s, body: r.body })
                    .map_err(|e| {
                        let s = e.to_string();
                        if s.contains("timeout") || s.contains("Timeout") {
                            TransportError::Timeout
                        } else {
                            TransportError::Connect(s)
                        }
                    })
            }
        }
    }
}

/// Pure-Rust WebSocket subscription backed by `tungstenite` + `rustls` (`ring`,
/// zero OpenSSL).
pub(crate) struct NativeWsSubscription {
    socket: WebSocket<MaybeTlsStream<TcpStream>>,
}

impl WsSubscription for NativeWsSubscription {
    async fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.socket.read() {
                Ok(Message::Text(t)) => return Some(t.as_bytes().to_vec()),
                Ok(Message::Binary(b)) => return Some(b.to_vec()),
                Ok(Message::Ping(p)) => {
                    let _ = self.socket.send(Message::Pong(p));
                }
                Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => continue,
                Ok(Message::Close(_)) | Err(_) => return None,
            }
        }
    }
}

/// Native pure-Rust `WsConnector` using `tungstenite` and `rustls` with
/// `webpki-roots` and the `ring` crypto provider (zero OpenSSL).
///
/// Validates every URL through `parnote_sdk_core::rpc::validate_wss_url` and
/// fails cleanly with `TransportError` so `Router::subscribe` automatically
/// falls back to HTTP polling on any unreachable or non-WSS endpoint.
pub(crate) struct NativeWsConnector {
    allow_private: bool,
    timeout: Duration,
    bearer_by_wss: BTreeMap<String, Zeroizing<String>>,
}

impl NativeWsConnector {
    pub(crate) fn new(
        allow_private: bool,
        timeout: Duration,
        bearer_by_wss: BTreeMap<String, Zeroizing<String>>,
    ) -> Self {
        ensure_rustls_ring_provider();
        NativeWsConnector { allow_private, timeout, bearer_by_wss }
    }

    fn tls_connector() -> Result<Connector, TransportError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| TransportError::Connect(format!("rustls config: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Connector::Rustls(Arc::new(cfg)))
    }
}

impl WsConnector for NativeWsConnector {
    type Sub = NativeWsSubscription;

    async fn subscribe(&self, url: &str, request: &[u8]) -> Result<Self::Sub, TransportError> {
        validate_wss_url(url, self.allow_private).map_err(|e| TransportError::Connect(e.to_string()))?;
        let parsed = url::Url::parse(url).map_err(|e| TransportError::Connect(e.to_string()))?;
        let host = parsed.host_str().ok_or_else(|| TransportError::Connect("WSS URL missing host".into()))?;
        let port =
            parsed.port_or_known_default().ok_or_else(|| TransportError::Connect("WSS URL missing port".into()))?;
        let addr = format!("{host}:{port}");
        let stream = TcpStream::connect(&addr).map_err(|e| TransportError::Connect(format!("tcp {addr}: {e}")))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let mut req_builder = Request::builder().uri(url);
        if let Some(tok) = self.bearer_by_wss.get(url) {
            let hdr_str = Zeroizing::new(format!("Bearer {}", tok.as_str()));
            if let Ok(val) = HeaderValue::from_str(&hdr_str) {
                req_builder = req_builder.header("Authorization", val);
            }
        }
        let ws_key = tungstenite::handshake::client::generate_key();
        let req = req_builder
            .header("Host", if parsed.port().is_some() { format!("{host}:{port}") } else { host.to_string() })
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", ws_key)
            .body(())
            .map_err(|e| TransportError::Connect(format!("ws request: {e}")))?;

        let connector = if parsed.scheme() == "wss" { Some(Self::tls_connector()?) } else { None };
        let (mut socket, _) = client_tls_with_config(req, stream, None, connector)
            .map_err(|e| TransportError::Connect(format!("ws handshake: {e}")))?;
        let text = core::str::from_utf8(request)
            .map_err(|e| TransportError::Other(format!("ws subscribe payload utf-8: {e}")))?;
        socket
            .send(Message::Text(text.into()))
            .map_err(|e| TransportError::Connect(format!("ws send subscribe: {e}")))?;
        Ok(NativeWsSubscription { socket })
    }
}
