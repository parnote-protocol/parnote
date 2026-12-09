// SPDX-License-Identifier: AGPL-3.0-or-later
//! The general HTTP/1.1 client of the swap executor, telemetry and the wallet
//! backend, with one routing rule: every request reaches its target through
//! the Tor gate or the loopback interface, never anything else.
//!
//! | URL | Route |
//! | :--- | :--- |
//! | `http://<56 base32>.onion[:port]/...` | [`NetMonitor::connect_endpoint`] (plaintext inside the onion circuit) |
//! | `https://<dns name>[:port]/...` | [`NetMonitor::connect_endpoint`] (TLS through a Tor exit; Devnet with `--allow-devnet-https-over-tor` only) |
//! | `http://127.0.0.1:<port>/...`, `http://[::1]:<port>/...`, `http://localhost:<port>/...` | [`crate::loopback`], only for ports registered with [`HttpClient::allow_loopback`] (the operator's `zephyr-wallet-rpc`) |
//!
//! Anything else (plaintext to a DNS name, an IP literal other than loopback,
//! an unregistered loopback port, another scheme) is refused before any
//! socket exists. Tor not `READY` is `E_TOR_DOWN` and no connection is
//! attempted. The same client backs `parnote-ffi-common`'s
//! `HostHttpTransportCallback` (Solana RPC, maker API) and
//! `parnote-sdk-core`'s `HttpTransport` (the `wallet2` backend), so the swap
//! engine has no network path of its own.
//!
//! Every exchange has a total wall-clock deadline ([`TOR_REQUEST_DEADLINE`],
//! [`LOOPBACK_REQUEST_DEADLINE`]) checked between reads, on top of the
//! transports' per-operation timeouts, so a server that drips one byte at
//! a time cannot hold a caller longer than that.
//!
//! Loopback endpoints may carry HTTP Digest credentials (`zephyr-wallet-rpc
//! --rpc-login`, MD5, `qop=auth`): a `401` with a Digest challenge is answered
//! once.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use md5::{Digest as _, Md5};
use parnote_ffi_common::callbacks::HostHttpTransportCallback;
use parnote_ffi_common::error::{CommonError, CommonResult};
use parnote_ffi_common::types::{CommonHttpHeader, CommonHttpResponse};
use parnote_sdk_core::hex;
use parnote_sdk_core::platform::{HttpResponse, HttpTransport, TransportError};
use zeroize::Zeroizing;

use crate::endpoint::Endpoint;
use crate::error::{ErrorCode, WireError};
use crate::loopback::{self, Loopback};
use crate::tor::{ByteStream, NetError, NetMonitor, is_v3_onion};

/// Largest response accepted (headers and body). Solana `getAccountInfo` of
/// the 128 KiB `RootHistory` is about 180 KiB of base64.
pub const MAX_RESPONSE: usize = 4 * 1024 * 1024;
/// Largest request body sent.
pub const MAX_REQUEST: usize = 1024 * 1024;
/// Largest response accepted from a Zephyr daemon by the embedded wallet
/// (a `/get_blocks.bin` batch of full blocks with their transactions).
pub const ZEPHYR_DAEMON_MAX_RESPONSE: usize = 32 * 1024 * 1024;
/// Total wall-clock budget of one exchange through Tor.
pub const TOR_REQUEST_DEADLINE: Duration = Duration::from_secs(120);
/// Total wall-clock budget of one exchange with the operator's loopback
/// `zephyr-wallet-rpc` (a refresh or a sweep can take minutes).
pub const LOOPBACK_REQUEST_DEADLINE: Duration = Duration::from_secs(600);

/// Why [`read_bounded`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadLimit {
    TooLarge,
    Deadline,
    Io,
}

/// Reads to end of stream, at most `max` bytes, and gives up once
/// `deadline` has passed (checked before every read; one read is bounded
/// by the transport's own timeout).
pub fn read_bounded<R: Read + ?Sized>(r: &mut R, max: usize, deadline: Instant) -> Result<Vec<u8>, ReadLimit> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if Instant::now() >= deadline {
            return Err(ReadLimit::Deadline);
        }
        match r.read(&mut chunk) {
            Ok(0) => return Ok(buf),
            Ok(n) => {
                if buf.len() + n > max {
                    return Err(ReadLimit::TooLarge);
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(ReadLimit::Io),
        }
    }
}

/// HTTP Digest credentials of a loopback endpoint.
#[derive(Clone)]
pub struct Credentials {
    pub user: String,
    pub password: Zeroizing<String>,
}

impl core::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Credentials").field("user", &self.user).field("password", &"<redacted>").finish()
    }
}

impl Credentials {
    /// Parses `user:password`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (u, p) = s.split_once(':').ok_or("credentials must be user:password")?;
        if u.is_empty() || p.is_empty() || u.contains(['\r', '\n', '"']) || p.contains(['\r', '\n']) {
            return Err("credentials must be user:password without quotes or line breaks".into());
        }
        Ok(Credentials { user: u.to_owned(), password: Zeroizing::new(p.to_owned()) })
    }
}

/// One answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub retry_after_s: Option<u64>,
    pub body: Vec<u8>,
}

/// Why no answer came back.
#[derive(Debug, Clone, PartialEq)]
pub enum HttpError {
    /// Refused before or instead of any traffic (`E_TOR_DOWN`, `E_BOUNDS`).
    Refused(WireError),
    /// The target could not be reached or answered something that is not
    /// HTTP/1.1; a stable reason token.
    Unreachable(String),
}

impl HttpError {
    pub fn reason(&self) -> String {
        match self {
            HttpError::Refused(w) => {
                format!("{}:{}", w.code.as_str(), w.detail.get("reason").and_then(|v| v.as_str()).unwrap_or("refused"))
            }
            HttpError::Unreachable(r) => r.clone(),
        }
    }

    /// The wire error for a caller that reports `code` on unreachability.
    pub fn to_wire(&self, code: ErrorCode) -> WireError {
        match self {
            HttpError::Refused(w) => w.clone(),
            HttpError::Unreachable(r) => WireError::new(code).with("reason", r.as_str()),
        }
    }
}

/// A parsed and routed request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Tor(Endpoint),
    Loopback(Loopback, u16),
}

/// Where a URL goes, plus its `Host` header and request path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routed {
    pub target: Target,
    pub host_header: String,
    pub path: String,
}

/// The client.
#[derive(Debug)]
pub struct HttpClient {
    net: Arc<NetMonitor>,
    loopback: Mutex<BTreeMap<u16, Option<Credentials>>>,
    requests: AtomicU64,
}

impl HttpClient {
    pub fn new(net: Arc<NetMonitor>) -> Arc<Self> {
        Arc::new(HttpClient { net, loopback: Mutex::new(BTreeMap::new()), requests: AtomicU64::new(0) })
    }

    pub fn net(&self) -> &Arc<NetMonitor> {
        &self.net
    }

    /// Registers a loopback port (the operator's `zephyr-wallet-rpc`).
    pub fn allow_loopback(&self, port: u16, creds: Option<Credentials>) {
        lock(&self.loopback).insert(port, creds);
    }

    /// How many requests were routed (tests and audits).
    pub fn request_count(&self) -> u64 {
        self.requests.load(Ordering::SeqCst)
    }

    /// Parses and routes `url` without touching the network.
    pub fn route(&self, url: &str) -> Result<Routed, HttpError> {
        let refused = |reason: &str| HttpError::Refused(WireError::bounds("url", reason, Value::Null));
        let u = url::Url::parse(url).map_err(|_| refused("not_a_url"))?;
        if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
            return Err(refused("userinfo_or_fragment"));
        }
        let mut path = u.path().to_owned();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = u.query() {
            path.push('?');
            path.push_str(q);
        }
        if path.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(refused("bad_path"));
        }
        let port = u.port_or_known_default().ok_or_else(|| refused("no_port"))?;
        match (u.scheme(), u.host()) {
            ("https", Some(url::Host::Domain(d))) => {
                let ep = Endpoint::https(d, port, self.net.policy().allows_https()).map_err(|_| {
                    refused(if self.net.policy().allows_https() {
                        "not_dns_hostname"
                    } else {
                        "clearnet_https_not_allowed"
                    })
                })?;
                Ok(Routed { host_header: ep.host_header(), target: Target::Tor(ep), path })
            }
            ("http", Some(url::Host::Domain(d))) if is_v3_onion(&d.to_ascii_lowercase()) => {
                let ep = Endpoint::onion(d, port).map_err(|_| refused("not_v3_onion"))?;
                Ok(Routed { host_header: ep.host_header(), target: Target::Tor(ep), path })
            }
            ("http", Some(host)) => {
                let lb = match host {
                    url::Host::Ipv4(a) if a.octets() == [127, 0, 0, 1] => Loopback::V4,
                    url::Host::Ipv6(a) if a.is_loopback() => Loopback::V6,
                    url::Host::Domain(d) if d.eq_ignore_ascii_case("localhost") => Loopback::V4,
                    _ => return Err(refused("plaintext_to_clearnet_host")),
                };
                if !lock(&self.loopback).contains_key(&port) {
                    return Err(refused("loopback_port_not_configured"));
                }
                Ok(Routed { host_header: format!("{}:{port}", lb.host()), target: Target::Loopback(lb, port), path })
            }
            _ => Err(refused("scheme_or_host_not_allowed")),
        }
    }

    fn open(&self, t: &Target) -> Result<Box<dyn ByteStream>, HttpError> {
        match t {
            Target::Tor(ep) => self.net.connect_endpoint(ep).map_err(|e| match e {
                NetError::Refused(w) => HttpError::Refused(w),
                NetError::Unreachable(r) => HttpError::Unreachable(r),
            }),
            Target::Loopback(lb, port) => loopback::connect(*lb, *port)
                .map(|s| Box::new(s) as Box<dyn ByteStream>)
                .map_err(|e| HttpError::Unreachable(format!("loopback_{:?}", e.kind()))),
        }
    }

    /// An I/O failure on a Tor stream is `E_TOR_DOWN` when Tor dropped meanwhile.
    fn io_failure(&self, t: &Target, stage: &str) -> HttpError {
        if let Target::Tor(_) = t
            && let Err(e) = self.net.require_ready()
        {
            return HttpError::Refused(e);
        }
        HttpError::Unreachable(format!("{stage}_failed"))
    }

    /// One request. `headers` are extra headers (validated); `body` makes it
    /// carry `Content-Length`.
    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<Reply, HttpError> {
        self.request_bounded(method, url, headers, body, MAX_RESPONSE)
    }

    /// [`HttpClient::request`] with its own response cap: the embedded
    /// Zephyr wallet's `/get_blocks.bin` batches ([`ZEPHYR_DAEMON_MAX_RESPONSE`]).
    /// Routing, the Tor gate and the deadlines are the same.
    pub fn request_bounded(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        max_response: usize,
    ) -> Result<Reply, HttpError> {
        let r = self.route(url)?;
        if !matches!(method, "GET" | "POST") {
            return Err(HttpError::Refused(WireError::bounds("method", "not_get_or_post", Value::Null)));
        }
        for (k, v) in headers {
            if !valid_header(k, v) {
                return Err(HttpError::Refused(WireError::bounds("header", "invalid", Value::Null)));
            }
        }
        if body.is_some_and(|b| b.len() > MAX_REQUEST) {
            return Err(HttpError::Refused(WireError::bounds("body", "too_large", MAX_REQUEST as u64)));
        }
        let creds = match &r.target {
            Target::Loopback(_, port) => lock(&self.loopback).get(port).cloned().flatten(),
            Target::Tor(_) => None,
        };
        let first = self.exchange(&r, method, headers, body, None, max_response)?;
        if first.0.status != 401 {
            return Ok(first.0);
        }
        let (Some(c), Some(chal)) = (creds, first.1) else {
            return Ok(first.0);
        };
        let auth = digest_authorization(&c, &chal, method, &r.path, &random_cnonce())
            .ok_or_else(|| HttpError::Unreachable("digest_challenge_unsupported".into()))?;
        Ok(self.exchange(&r, method, headers, body, Some(auth), max_response)?.0)
    }

    fn exchange(
        &self,
        r: &Routed,
        method: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        authorization: Option<String>,
        max_response: usize,
    ) -> Result<(Reply, Option<String>), HttpError> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now()
            + match r.target {
                Target::Tor(_) => TOR_REQUEST_DEADLINE,
                Target::Loopback(..) => LOOPBACK_REQUEST_DEADLINE,
            };
        let mut s = self.open(&r.target)?;
        let mut req = Zeroizing::new(format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: parnote-walletd\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            r.path, r.host_header
        ));
        for (k, v) in headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        if let Some(a) = &authorization {
            req.push_str("Authorization: ");
            req.push_str(a);
            req.push_str("\r\n");
        }
        if let Some(b) = body {
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        let mut bytes = Zeroizing::new(req.as_bytes().to_vec());
        if let Some(b) = body {
            bytes.extend_from_slice(b);
        }
        s.write_all(&bytes).map_err(|_| self.io_failure(&r.target, "write"))?;
        s.flush().map_err(|_| self.io_failure(&r.target, "write"))?;
        let buf = read_bounded(&mut s, max_response, deadline).map_err(|e| match e {
            ReadLimit::TooLarge => HttpError::Unreachable("response_too_large".into()),
            ReadLimit::Deadline => HttpError::Unreachable("deadline_exceeded".into()),
            ReadLimit::Io => self.io_failure(&r.target, "read"),
        })?;
        parse_response(&buf).map_err(|e| HttpError::Unreachable(e.into()))
    }

    pub fn get(&self, url: &str) -> Result<Reply, HttpError> {
        self.request("GET", url, &[], None)
    }

    pub fn post_json(&self, url: &str, body: &[u8]) -> Result<Reply, HttpError> {
        self.request("POST", url, &[("Content-Type".into(), "application/json".into())], Some(body))
    }
}

use serde_json::Value;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn valid_header(k: &str, v: &str) -> bool {
    !k.is_empty()
        && k.len() <= 64
        && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !matches!(
            k.to_ascii_lowercase().as_str(),
            "host" | "content-length" | "connection" | "transfer-encoding" | "accept-encoding"
        )
        && v.len() <= 8192
        && v.bytes().all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
}

fn random_cnonce() -> String {
    use rand_core::{OsRng, RngCore};
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex::encode(&b)
}

/// Parses a raw HTTP/1.1 response: status, `Retry-After`, the Digest
/// challenge (if any) and the body (`Content-Length`, chunked, or until
/// close). A `Content-Encoding` other than `identity` is refused.
pub fn parse_response(raw: &[u8]) -> Result<(Reply, Option<String>), &'static str> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no_header_end")?;
    let head = core::str::from_utf8(&raw[..split]).map_err(|_| "bad_header")?;
    let rest = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let (ver, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err("bad_status_line");
    }
    if code.len() != 3 {
        return Err("bad_status_line");
    }
    let status: u16 = code.parse().map_err(|_| "bad_status_line")?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut retry_after_s = None;
    let mut challenge = None;
    for l in lines {
        let (k, v) = l.split_once(':').ok_or("bad_header")?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err("duplicate_content_length");
                }
                content_length = Some(v.parse().map_err(|_| "bad_content_length")?);
            }
            "transfer-encoding" => {
                if !v.eq_ignore_ascii_case("chunked") {
                    return Err("unsupported_transfer_encoding");
                }
                chunked = true;
            }
            "content-encoding" if !v.eq_ignore_ascii_case("identity") => return Err("unsupported_content_encoding"),
            "retry-after" => retry_after_s = v.parse().ok(),
            "www-authenticate" if v.len() > 7 && v[..7].eq_ignore_ascii_case("digest ") => {
                challenge = Some(v[7..].to_owned());
            }
            _ => {}
        }
    }
    let body = if chunked {
        if content_length.is_some() {
            return Err("chunked_with_content_length");
        }
        dechunk(rest)?
    } else {
        match content_length {
            Some(n) if n <= rest.len() => rest[..n].to_vec(),
            Some(_) => return Err("truncated_body"),
            None => rest.to_vec(),
        }
    };
    Ok((Reply { status, retry_after_s, body }, challenge))
}

/// Decodes a complete chunked body (trailers ignored).
pub fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").ok_or("bad_chunk")?;
        let line = core::str::from_utf8(&b[..eol]).map_err(|_| "bad_chunk")?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || size_hex.len() > 8 || !size_hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("bad_chunk");
        }
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| "bad_chunk")?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size + 2 || &b[size..size + 2] != b"\r\n" {
            return Err("truncated_chunk");
        }
        if out.len() + size > MAX_RESPONSE {
            return Err("response_too_large");
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

/// Parses the `key="value"` pairs of a Digest challenge.
fn digest_params(chal: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut rest = chal.trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else { break };
        let key = rest[..eq].trim().trim_start_matches(',').trim().to_ascii_lowercase();
        rest = rest[eq + 1..].trim_start();
        let value;
        if let Some(r) = rest.strip_prefix('"') {
            let Some(end) = r.find('"') else { break };
            value = r[..end].to_owned();
            rest = r[end + 1..].trim_start().trim_start_matches(',').trim_start();
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            value = rest[..end].trim().to_owned();
            rest = rest[end..].trim_start_matches(',').trim_start();
        }
        out.insert(key, value);
    }
    out
}

fn md5_hex(s: &str) -> String {
    hex::encode(&Md5::digest(s.as_bytes()))
}

/// The `Authorization` value answering an MD5 `qop=auth` Digest challenge
/// (RFC 7616 Section 3.4, as `zephyr-wallet-rpc --rpc-login` speaks it).
pub fn digest_authorization(c: &Credentials, chal: &str, method: &str, uri: &str, cnonce: &str) -> Option<String> {
    let p = digest_params(chal);
    let realm = p.get("realm")?;
    let nonce = p.get("nonce")?;
    if let Some(a) = p.get("algorithm")
        && !a.eq_ignore_ascii_case("MD5")
    {
        return None;
    }
    if !p.get("qop").is_some_and(|q| q.split(',').any(|x| x.trim() == "auth")) {
        return None;
    }
    if [realm, nonce].iter().any(|v| v.contains(['"', '\r', '\n'])) || cnonce.contains('"') {
        return None;
    }
    let ha1 = Zeroizing::new(md5_hex(&format!("{}:{realm}:{}", c.user, c.password.as_str())));
    let ha2 = md5_hex(&format!("{method}:{uri}"));
    let nc = "00000001";
    let response = md5_hex(&format!("{}:{nonce}:{nc}:{cnonce}:auth:{ha2}", ha1.as_str()));
    let mut h = format!(
        "Digest username=\"{}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", algorithm=MD5, qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{response}\"",
        c.user
    );
    if let Some(o) = p.get("opaque") {
        if o.contains(['"', '\r', '\n']) {
            return None;
        }
        h.push_str(&format!(", opaque=\"{o}\""));
    }
    Some(h)
}

impl HostHttpTransportCallback for HttpClient {
    fn post(&self, url: String, headers: Vec<CommonHttpHeader>, body: Vec<u8>) -> CommonResult<CommonHttpResponse> {
        let hs = common_headers(headers);
        let r = self
            .request("POST", &url, &hs.0, Some(&body))
            .map_err(|e| CommonError::Rpc { message: format!("walletd transport: {}", e.reason()) })?;
        Ok(CommonHttpResponse { status: r.status, retry_after_s: r.retry_after_s, body: r.body })
    }

    fn get(&self, url: String, headers: Vec<CommonHttpHeader>) -> CommonResult<CommonHttpResponse> {
        let hs = common_headers(headers);
        let r = self
            .request("GET", &url, &hs.0, None)
            .map_err(|e| CommonError::Rpc { message: format!("walletd transport: {}", e.reason()) })?;
        Ok(CommonHttpResponse { status: r.status, retry_after_s: r.retry_after_s, body: r.body })
    }
}

/// Header pairs that may carry a bearer token: wiped on drop.
struct SecretHeaders(Vec<(String, String)>);

impl Drop for SecretHeaders {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (k, v) in &mut self.0 {
            k.zeroize();
            v.zeroize();
        }
    }
}

fn common_headers(h: Vec<CommonHttpHeader>) -> SecretHeaders {
    SecretHeaders(h.iter().map(|x| (x.name.clone(), x.value.clone())).collect())
}

/// The `parnote-sdk-core` transport over the same client (the `wallet2`
/// backend). Completes on its first poll: the request runs inside.
#[derive(Debug, Clone)]
pub struct SdkHttp(pub Arc<HttpClient>);

impl HttpTransport for SdkHttp {
    async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        match self.0.post_json(url, body) {
            Ok(r) => Ok(HttpResponse { status: r.status, retry_after_s: r.retry_after_s, body: r.body }),
            Err(HttpError::Unreachable(r)) if r.contains("TimedOut") || r.contains("timed") => {
                Err(TransportError::Timeout)
            }
            Err(HttpError::Unreachable(r)) if r == "response_too_large" => Err(TransportError::ResponseTooLarge),
            Err(e) => Err(TransportError::Connect(e.reason())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that drips one byte per call, sleeping `delay` each time.
    struct Drip {
        left: usize,
        delay: Duration,
    }

    impl Read for Drip {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.left == 0 || buf.is_empty() {
                return Ok(0);
            }
            std::thread::sleep(self.delay);
            self.left -= 1;
            buf[0] = b'x';
            Ok(1)
        }
    }

    #[test]
    fn reads_have_a_wall_clock_deadline_and_a_size_bound() {
        // A server dripping one byte every 20 ms for 10 s is cut off at the
        // 150 ms deadline, whatever the per-read timeout.
        let t = Instant::now();
        let mut d = Drip { left: 500, delay: Duration::from_millis(20) };
        assert_eq!(
            read_bounded(&mut d, 1 << 20, Instant::now() + Duration::from_millis(150)),
            Err(ReadLimit::Deadline)
        );
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        let mut d = Drip { left: 10, delay: Duration::ZERO };
        assert_eq!(read_bounded(&mut d, 5, Instant::now() + Duration::from_secs(5)), Err(ReadLimit::TooLarge));
        let mut d = Drip { left: 5, delay: Duration::ZERO };
        assert_eq!(read_bounded(&mut d, 5, Instant::now() + Duration::from_secs(5)).unwrap().len(), 5);
    }
    use crate::clock::ManualClock;
    use crate::tor::mock::{MockTor, RecordingTls};
    use crate::tor::{NetPolicy, RawStatus};

    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    fn client(policy: NetPolicy) -> (Arc<MockTor>, Arc<HttpClient>) {
        let t = Arc::new(MockTor::default());
        let net = NetMonitor::with_policy(
            Some(t.clone()),
            Arc::new(ManualClock::new(1)),
            policy,
            Arc::new(RecordingTls::default()),
        );
        net.start();
        (t, HttpClient::new(net))
    }

    #[test]
    fn routing_is_tor_or_registered_loopback_only() {
        let (_t, c) = client(NetPolicy::DevnetHttpsOverTor);
        let r = c.route("https://api.devnet.solana.com").unwrap();
        assert_eq!((r.path.as_str(), r.host_header.as_str()), ("/", "api.devnet.solana.com"));
        assert!(matches!(r.target, Target::Tor(_)));
        let r = c.route(&format!("http://{ONION}:8080/quote?a=1")).unwrap();
        assert_eq!(r.path, "/quote?a=1");
        for bad in [
            "http://api.devnet.solana.com/",
            "https://127.0.0.1/",
            "http://10.0.0.1:18083/json_rpc",
            "http://127.0.0.2:18083/json_rpc",
            "http://127.0.0.1:18083/json_rpc",
            "ftp://x.org/",
            "https://u:p@x.org/",
            "https://x.org/#frag",
            "wss://x.org/",
        ] {
            assert!(matches!(c.route(bad), Err(HttpError::Refused(_))), "{bad}");
        }
        c.allow_loopback(18083, None);
        assert!(matches!(
            c.route("http://127.0.0.1:18083/json_rpc").unwrap().target,
            Target::Loopback(Loopback::V4, 18083)
        ));
        assert!(matches!(
            c.route("http://[::1]:18083/json_rpc").unwrap().target,
            Target::Loopback(Loopback::V6, 18083)
        ));
        assert!(matches!(c.route("http://localhost:18083/").unwrap().target, Target::Loopback(Loopback::V4, 18083)));
        // Onion-only gate: https is refused.
        let (_t, c) = client(NetPolicy::OnionOnly);
        assert!(matches!(c.route("https://api.devnet.solana.com/"), Err(HttpError::Refused(_))));
    }

    #[test]
    fn tor_down_means_zero_connects() {
        let (t, c) = client(NetPolicy::DevnetHttpsOverTor);
        let e = c.get("https://zph-dev.parnote.org/get_info").unwrap_err();
        assert!(matches!(e, HttpError::Refused(ref w) if w.code == ErrorCode::TorDown));
        assert_eq!(t.connect_count(), 0);
        t.report(RawStatus::Ready);
        *t.response.lock().unwrap() =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n".to_vec();
        let r = c.post_json("https://api.devnet.solana.com", b"{}").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"{\"a\":1}"[..]));
        let w = String::from_utf8(t.written.lock().unwrap()[0].clone()).unwrap();
        assert!(w.starts_with("POST / HTTP/1.1\r\nHost: api.devnet.solana.com\r\n"), "{w}");
        assert!(w.contains("Content-Type: application/json\r\n") && w.ends_with("Content-Length: 2\r\n\r\n{}"));
    }

    #[test]
    fn response_parsing_is_strict() {
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab").is_err());
        assert!(parse_response(b"HTTP/1.1 2000 OK\r\n\r\n").is_err());
        assert_eq!(dechunk(b"zz\r\n"), Err("bad_chunk"));
        assert!(dechunk(b"5\r\nab\r\n0\r\n\r\n").is_err());
        assert_eq!(dechunk(b"9\r\nab\r\n0\r\n\r\n"), Err("truncated_chunk"));
        let (r, chal) = parse_response(
            b"HTTP/1.1 401 Unauthorized\r\nRetry-After: 3\r\nWWW-Authenticate: Digest qop=\"auth\",algorithm=MD5,realm=\"monero-rpc\",nonce=\"abc\",stale=false\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert_eq!((r.status, r.retry_after_s), (401, Some(3)));
        assert!(chal.unwrap().contains("realm=\"monero-rpc\""));
    }

    #[test]
    fn digest_matches_the_rfc_2617_example() {
        // RFC 2617 Section 3.5 example (MD5, qop=auth).
        let c = Credentials { user: "Mufasa".into(), password: Zeroizing::new("Circle Of Life".into()) };
        let chal = r#"realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let h = digest_authorization(&c, chal, "GET", "/dir/index.html", "0a4f113b").unwrap();
        assert!(h.contains("response=\"6629fae49393a05397450978507c4ef1\""), "{h}");
        assert!(h.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""));
        assert!(digest_authorization(&c, "realm=\"r\", nonce=\"n\", qop=\"auth-int\"", "GET", "/", "x").is_none());
        assert!(
            digest_authorization(&c, "realm=\"r\", nonce=\"n\", qop=\"auth\", algorithm=SHA-256", "GET", "/", "x")
                .is_none()
        );
        assert!(Credentials::parse("nouser").is_err());
        assert!(!format!("{:?}", Credentials::parse("a:b").unwrap()).contains("b\""));
    }

    #[test]
    fn invalid_headers_are_refused_before_routing_traffic() {
        let (t, c) = client(NetPolicy::DevnetHttpsOverTor);
        t.report(RawStatus::Ready);
        for (k, v) in [("Host", "x"), ("X-A", "a\r\nb"), ("Bad Name", "x"), ("Content-Length", "1")] {
            let e = c.request("GET", "https://x.parnote.org/", &[(k.into(), v.into())], None).unwrap_err();
            assert!(matches!(e, HttpError::Refused(_)), "{k}");
        }
        assert_eq!(t.connect_count(), 0);
    }
}
