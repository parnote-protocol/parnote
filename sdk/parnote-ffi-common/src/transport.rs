// SPDX-License-Identifier: MIT OR Apache-2.0
//! Native pure-Rust HTTP and WebSocket transports hardened against SSRF,
//! DNS rebinding, redirect downgrade, connect starvation, and unbounded
//! payloads (`P32-C-P2-1`). Zero OpenSSL, zero WASM/JIT.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
#[cfg(feature = "native")]
use std::{
    io::{self, Read},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::Once,
};

use parnote_sdk_core::platform::{HttpResponse, HttpTransport, TransportError, WsConnector, WsSubscription};
#[cfg(feature = "native")]
use parnote_sdk_core::rpc::validate_wss_url;
#[cfg(feature = "native")]
use tungstenite::{
    Connector, Message, WebSocket, client_tls_with_config,
    http::{HeaderValue, Request},
    protocol::WebSocketConfig,
    stream::MaybeTlsStream,
};
use zeroize::Zeroizing;

use crate::{callbacks::HostHttpTransportCallback, types::CommonHttpHeader};

/// Maximum HTTP response body size (32 MiB) accepted from both native `ureq`
/// and host-provided `HostHttpTransportCallback`.
pub const MAX_HTTP_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Maximum WebSocket frame and message size (2 MiB).
pub const MAX_WS_MESSAGE_BYTES: usize = 2 * 1024 * 1024;

#[cfg(feature = "native")]
static INIT_RUSTLS: Once = Once::new();

#[cfg(feature = "native")]
pub fn ensure_rustls_ring_provider() {
    INIT_RUSTLS.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Returns `true` only if `ip` is globally routable (rejecting loopback,
/// RFC1918, CGNAT, link-local, documentation, benchmark, multicast, reserved,
/// unspecified, ULA, and non-public IPv4-mapped IPv6 addresses).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network"), 100.64.0.0/10 (CGNAT), 192.0.0.0/24 (IETF),
    // 198.18.0.0/15 (benchmarking), 240.0.0.0/4 (reserved).
    if a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240
    {
        return false;
    }
    true
}

/// Strips userinfo, path, query string, and fragment from a URL so error
/// strings returned to the host never leak RPC API keys (`P32-F-I-08`).
pub fn redact_url_for_error(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(u) => match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => format!("{}://{h}:{p}/<redacted>", u.scheme()),
            (Some(h), None) => format!("{}://{h}/<redacted>", u.scheme()),
            _ => "<redacted-url>".into(),
        },
        Err(_) => "<redacted-url>".into(),
    }
}

pub fn scrub_url_in_err(msg: String, raw_url: &str) -> String {
    if raw_url.is_empty() {
        return msg;
    }
    let redacted = redact_url_for_error(raw_url);
    let mut out = msg.replace(raw_url, &redacted);
    if let Ok(parsed) = url::Url::parse(raw_url) {
        let norm = parsed.as_str();
        if norm != raw_url {
            out = out.replace(norm, &redacted);
        }
    }
    out
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let segs = ip.segments();
    // Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052, used by iOS IPv6-only
    // cellular DNS64): extract embedded IPv4 from the low 32 bits and apply
    // `is_public_ipv4` so public destinations work while private/loopback/
    // link-local targets remain blocked (`R3-P32-C-I-1`).
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded =
            Ipv4Addr::new((segs[6] >> 8) as u8, (segs[6] & 0xff) as u8, (segs[7] >> 8) as u8, (segs[7] & 0xff) as u8);
        return is_public_ipv4(embedded);
    }
    // Unique local fc00::/7, link-local fe80::/10, site-local fec0::/10,
    // documentation 2001:db8::/32, local-use NAT64 64:ff9b:1::/48,
    // 6to4 2002::/16, and IPv4-compatible ::/96 (P32-F-I-08).
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    let is_6to4 = segs[0] == 0x2002;
    let is_ipv4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0];
    if (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || is_nat64_local
        || is_6to4
        || is_ipv4_compat
    {
        return false;
    }
    true
}

/// DNS resolver rejecting non-public resolved `IpAddr`s when `!allow_private`
/// (prevents DNS-rebinding SSRF on both `ureq` and `tungstenite`).
#[cfg(feature = "native")]
struct PublicIpResolver {
    allow_private: bool,
}

#[cfg(feature = "native")]
impl ureq::Resolver for PublicIpResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
        if !self.allow_private {
            for a in &addrs {
                if !is_public_ip(a.ip()) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("resolved non-public IP {} forbidden when allow_private_urls is false", a.ip()),
                    ));
                }
            }
        }
        Ok(addrs)
    }
}

/// Blocking pure-Rust HTTPS transport (`ureq` + `rustls`, `.redirects(0)`,
/// DNS-rebinding IP check, redacted `Debug`) attaching optional per-endpoint
/// `Authorization: Bearer <token>` headers.
#[cfg(feature = "native")]
pub struct BearerUreqTransport {
    agent: ureq::Agent,
    bearer_by_url: BTreeMap<String, Zeroizing<String>>,
}

#[cfg(feature = "native")]
impl core::fmt::Debug for BearerUreqTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BearerUreqTransport").field("bearer_endpoints", &self.bearer_by_url.len()).finish()
    }
}

#[cfg(feature = "native")]
impl BearerUreqTransport {
    pub fn new(timeout: Duration, allow_private: bool, bearer_by_url: BTreeMap<String, Zeroizing<String>>) -> Self {
        ensure_rustls_ring_provider();
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .resolver(PublicIpResolver { allow_private })
            .user_agent("parnote-sdk-ffi/3")
            .build();
        BearerUreqTransport { agent, bearer_by_url }
    }

    pub fn get(&self, url: &str) -> Result<HttpResponse, TransportError> {
        let mut req = self.agent.get(url);
        if let Some(tok) = self.bearer_by_url.get(url) {
            let hdr = Zeroizing::new(format!("Bearer {}", tok.as_str()));
            req = req.set("Authorization", &hdr);
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                let s = scrub_url_in_err(t.to_string(), url);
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
            .take((MAX_HTTP_BODY_BYTES + 1) as u64)
            .read_to_end(&mut body)
            .map_err(|e| TransportError::Other(e.to_string()))?;
        if body.len() > MAX_HTTP_BODY_BYTES {
            return Err(TransportError::Other("HTTP response body exceeds 32 MiB cap".into()));
        }
        Ok(HttpResponse { status, retry_after_s, body })
    }
}

#[cfg(feature = "native")]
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
                let s = scrub_url_in_err(t.to_string(), url);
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
            .take((MAX_HTTP_BODY_BYTES + 1) as u64)
            .read_to_end(&mut resp_body)
            .map_err(|e| TransportError::Other(e.to_string()))?;
        if resp_body.len() > MAX_HTTP_BODY_BYTES {
            return Err(TransportError::Other("HTTP response body exceeds 32 MiB cap".into()));
        }
        Ok(HttpResponse { status, retry_after_s, body: resp_body })
    }
}

/// Transport selector: uses `BearerUreqTransport` by default, or delegates to a
/// host-supplied `HostHttpTransportCallback` (capping responses at 32 MiB and
/// using HTTP `GET` for `fetch_get` and HTTP `POST` for `post`).
pub enum FfiHttpTransport {
    #[cfg(feature = "native")]
    Ureq(BearerUreqTransport),
    Host {
        cb: Arc<dyn HostHttpTransportCallback>,
        bearer_by_url: BTreeMap<String, Zeroizing<String>>,
    },
}

impl core::fmt::Debug for FfiHttpTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            #[cfg(feature = "native")]
            FfiHttpTransport::Ureq(u) => f.debug_tuple("Ureq").field(u).finish(),
            FfiHttpTransport::Host { bearer_by_url, .. } => {
                f.debug_struct("Host").field("bearer_endpoints", &bearer_by_url.len()).finish()
            }
        }
    }
}

impl FfiHttpTransport {
    #[cfg(feature = "native")]
    pub fn new(
        timeout: Duration,
        allow_private: bool,
        bearer_by_url: BTreeMap<String, Zeroizing<String>>,
        host_cb: Option<Arc<dyn HostHttpTransportCallback>>,
    ) -> Self {
        match host_cb {
            Some(cb) => FfiHttpTransport::Host { cb, bearer_by_url },
            None => FfiHttpTransport::Ureq(BearerUreqTransport::new(timeout, allow_private, bearer_by_url)),
        }
    }

    /// Without `native` there is no built-in HTTP stack: a missing host
    /// transport fails every call closed instead of silently degrading.
    #[cfg(not(feature = "native"))]
    pub fn new(
        _timeout: Duration,
        _allow_private: bool,
        bearer_by_url: BTreeMap<String, Zeroizing<String>>,
        host_cb: Option<Arc<dyn HostHttpTransportCallback>>,
    ) -> Self {
        let cb = host_cb.unwrap_or_else(|| Arc::new(MissingHostTransport));
        FfiHttpTransport::Host { cb, bearer_by_url }
    }

    pub fn fetch_get(&self, url: &str) -> Result<HttpResponse, TransportError> {
        match self {
            #[cfg(feature = "native")]
            FfiHttpTransport::Ureq(u) => u.get(url),
            FfiHttpTransport::Host { cb, bearer_by_url } => {
                let mut headers = Vec::new();
                if let Some(tok) = bearer_by_url.get(url) {
                    headers.push(CommonHttpHeader {
                        name: "Authorization".into(),
                        value: format!("Bearer {}", tok.as_str()),
                    });
                }
                let r = cb
                    .get(url.into(), headers)
                    .map_err(|e| TransportError::Connect(scrub_url_in_err(e.to_string(), url)))?;
                if r.body.len() > MAX_HTTP_BODY_BYTES {
                    return Err(TransportError::Other("host HTTP response body exceeds 32 MiB cap".into()));
                }
                Ok(HttpResponse { status: r.status, retry_after_s: r.retry_after_s, body: r.body })
            }
        }
    }
}

impl HttpTransport for FfiHttpTransport {
    async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        match self {
            #[cfg(feature = "native")]
            FfiHttpTransport::Ureq(u) => u.post(url, body).await,
            FfiHttpTransport::Host { cb, bearer_by_url } => {
                let mut headers =
                    vec![CommonHttpHeader { name: "Content-Type".into(), value: "application/json".into() }];
                if let Some(tok) = bearer_by_url.get(url) {
                    headers.push(CommonHttpHeader {
                        name: "Authorization".into(),
                        value: format!("Bearer {}", tok.as_str()),
                    });
                }
                let r = cb.post(url.into(), headers, body.to_vec()).map_err(|e| {
                    let s = scrub_url_in_err(e.to_string(), url);
                    if s.contains("timeout") || s.contains("Timeout") {
                        TransportError::Timeout
                    } else {
                        TransportError::Connect(s)
                    }
                })?;
                if r.body.len() > MAX_HTTP_BODY_BYTES {
                    return Err(TransportError::Other("host HTTP response body exceeds 32 MiB cap".into()));
                }
                Ok(HttpResponse { status: r.status, retry_after_s: r.retry_after_s, body: r.body })
            }
        }
    }
}

/// Pure-Rust WebSocket subscription backed by `tungstenite` + `rustls` (`ring`).
#[cfg(feature = "native")]
pub struct NativeWsSubscription {
    socket: WebSocket<MaybeTlsStream<TcpStream>>,
}

#[cfg(feature = "native")]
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

/// Native pure-Rust `WsConnector` with DNS-rebinding IP check, bounded
/// `TcpStream::connect_timeout`, and 2 MiB WebSocket message/frame caps.
#[cfg(feature = "native")]
pub struct NativeWsConnector {
    allow_private: bool,
    timeout: Duration,
    bearer_by_wss: BTreeMap<String, Zeroizing<String>>,
}

#[cfg(feature = "native")]
impl core::fmt::Debug for NativeWsConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NativeWsConnector")
            .field("allow_private", &self.allow_private)
            .field("timeout", &self.timeout)
            .field("bearer_endpoints", &self.bearer_by_wss.len())
            .finish()
    }
}

#[cfg(feature = "native")]
impl NativeWsConnector {
    pub fn new(allow_private: bool, timeout: Duration, bearer_by_wss: BTreeMap<String, Zeroizing<String>>) -> Self {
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

#[cfg(feature = "native")]
impl WsConnector for NativeWsConnector {
    type Sub = NativeWsSubscription;

    async fn subscribe(&self, url: &str, request: &[u8]) -> Result<Self::Sub, TransportError> {
        validate_wss_url(url, self.allow_private)
            .map_err(|e| TransportError::Connect(scrub_url_in_err(e.to_string(), url)))?;
        let parsed = url::Url::parse(url).map_err(|e| TransportError::Connect(scrub_url_in_err(e.to_string(), url)))?;
        let host = parsed.host_str().ok_or_else(|| TransportError::Connect("WSS URL missing host".into()))?;
        let port =
            parsed.port_or_known_default().ok_or_else(|| TransportError::Connect("WSS URL missing port".into()))?;
        let netloc = format!("{host}:{port}");
        let addrs: Vec<SocketAddr> =
            netloc.to_socket_addrs().map_err(|e| TransportError::Connect(format!("resolve {netloc}: {e}")))?.collect();
        if addrs.is_empty() {
            return Err(TransportError::Connect(format!("no addresses resolved for {netloc}")));
        }
        if !self.allow_private {
            for a in &addrs {
                if !is_public_ip(a.ip()) {
                    return Err(TransportError::Connect(format!(
                        "resolved non-public IP {} forbidden for WSS when allow_private_urls is false",
                        a.ip()
                    )));
                }
            }
        }
        let mut last_err = None;
        let mut connected = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let stream = connected.ok_or_else(|| {
            let e = last_err.map_or_else(|| "connect failed".into(), |e| e.to_string());
            if e.contains("timed out") || e.contains("TimedOut") {
                TransportError::Timeout
            } else {
                TransportError::Connect(format!("tcp {netloc}: {e}"))
            }
        })?;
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

        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(MAX_WS_MESSAGE_BYTES);
        ws_cfg.max_frame_size = Some(MAX_WS_MESSAGE_BYTES);

        let connector = if parsed.scheme() == "wss" { Some(Self::tls_connector()?) } else { None };
        let (mut socket, _) = client_tls_with_config(req, stream, Some(ws_cfg), connector)
            .map_err(|e| TransportError::Connect(format!("ws handshake: {e}")))?;
        let text = core::str::from_utf8(request)
            .map_err(|e| TransportError::Other(format!("ws subscribe payload utf-8: {e}")))?;
        socket
            .send(Message::Text(text.into()))
            .map_err(|e| TransportError::Connect(format!("ws send subscribe: {e}")))?;
        Ok(NativeWsSubscription { socket })
    }
}

/// Host transport placeholder used when a build without `native` was given no
/// [`HostHttpTransportCallback`]: every call fails closed.
#[cfg(not(feature = "native"))]
struct MissingHostTransport;

#[cfg(not(feature = "native"))]
impl HostHttpTransportCallback for MissingHostTransport {
    fn post(
        &self,
        _url: String,
        _headers: Vec<CommonHttpHeader>,
        _body: Vec<u8>,
    ) -> crate::error::CommonResult<crate::types::CommonHttpResponse> {
        Err(crate::error::CommonError::Config { message: "no host HTTP transport configured".into() })
    }

    fn get(
        &self,
        _url: String,
        _headers: Vec<CommonHttpHeader>,
    ) -> crate::error::CommonResult<crate::types::CommonHttpResponse> {
        Err(crate::error::CommonError::Config { message: "no host HTTP transport configured".into() })
    }
}

/// WebSocket connector for builds without `native`. Subscriptions are never
/// available, so the router always takes its HTTP polling path (the same path
/// it takes for providers that accept WSS but serve no subscriptions).
#[derive(Debug, Default)]
#[cfg(not(feature = "native"))]
pub struct PollingOnlyWsConnector;

/// Subscription type of [`PollingOnlyWsConnector`]; it never yields.
#[derive(Debug)]
#[cfg(not(feature = "native"))]
pub struct NoWsSubscription;

#[cfg(not(feature = "native"))]
impl WsSubscription for NoWsSubscription {
    async fn next(&mut self) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(not(feature = "native"))]
impl WsConnector for PollingOnlyWsConnector {
    type Sub = NoWsSubscription;

    async fn subscribe(&self, _url: &str, _request: &[u8]) -> Result<Self::Sub, TransportError> {
        Err(TransportError::Connect("WebSocket subscriptions are not available in this build; polling".into()))
    }
}

/// The WebSocket connector of this build.
#[cfg(feature = "native")]
pub type FfiWsConnector = NativeWsConnector;
/// The WebSocket connector of this build.
#[cfg(not(feature = "native"))]
pub type FfiWsConnector = PollingOnlyWsConnector;
