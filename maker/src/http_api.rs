// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure-Rust HTTP/1.1 API server implementing `spec/MAKER_API.md` + isolated
//! `0600` Unix domain socket operator admin server (`M2-P1-05`, `M2-P1-10`,
//! `M2-P2-01`, `M2-P2-05`, `M2-P2-08`):
//!
//! Public HTTP (`MakerHttpServer`):
//! - `GET /announcement`
//! - `GET /quote`
//! - `GET /quote/indicative` (`SOL/ZPH` only)
//! - `POST /swap/init` and `POST /swap/init?probe=1`
//! - `POST /swap/confirm`
//! - `POST /swap/cosign` (session token + strict counterparty auth signature)
//! - `POST /swap/sponsor` (PoW + session token, wire-decoded Groth16 + atomic)
//! - `OPTIONS` on each of these paths: CORS preflight (`W-3`)
//!
//! CORS (`W-3`): an exact origin allowlist (`MakerConfig::effective_cors_origins`,
//! `https://wallet-dev.parnote.org` by default in `dev`). Preflights answer
//! `204` with `Access-Control-Allow-Origin` (the request origin),
//! `Access-Control-Allow-Methods: GET, POST, OPTIONS`,
//! `Access-Control-Allow-Headers: Content-Type` and
//! `Access-Control-Max-Age: 86400`; other responses carry
//! `Access-Control-Allow-Origin`. Every public response carries
//! `Vary: Origin`; a disallowed origin gets no CORS grant, and credentials are
//! never allowed.
//!
//! Operator Admin UDS (`MakerAdminServer`, mode `0600`, NEVER exposed on public HTTP):
//! - `POST /admin/kill-switch`
//! - `POST /admin/confirm-user`
//! - `GET /admin/status`

use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use parnote_ffi_common::types::CommonUserConfirmation;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    engine::{HttpCosignRequest, MakerDaemon, SwapConfirmRequest},
    error::{HttpErrorCode, MakerError, Result},
};

const MAX_REQ_BODY_BYTES: usize = 256 * 1024;
/// Hard cap on request-line + headers combined (`M2-P1-10`).
pub const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_HEADER_LINES: usize = 64;
const WHOLE_REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Bounded worker thread pool size (`M2-P1-10`: never spawn unbounded threads per connection).
const HTTP_WORKER_THREADS: usize = 32;
const HTTP_QUEUE_CAPACITY: usize = 64;

static CORRELATION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Public paths that answer CORS preflights (`W-3`).
const PUBLIC_PATHS: [&str; 7] = [
    "/announcement",
    "/quote",
    "/quote/indicative",
    "/swap/init",
    "/swap/confirm",
    "/swap/cosign",
    "/swap/sponsor",
];
const CORS_PREFLIGHT_HEADERS: &str = "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Max-Age: 86400\r\n";

/// Extra response header lines for one public request (`W-3`): `Vary: Origin`
/// always, plus the CORS grant for an allowlisted origin (and the preflight
/// headers on `OPTIONS`).
fn cors_header_lines(allowed_origin: Option<&str>, preflight: bool) -> String {
    let mut h = String::from("Vary: Origin\r\n");
    if let Some(o) = allowed_origin {
        h.push_str("Access-Control-Allow-Origin: ");
        h.push_str(o);
        h.push_str("\r\n");
        if preflight {
            h.push_str(CORS_PREFLIGHT_HEADERS);
        }
    }
    h
}

/// A public response writer that adds the request's CORS header lines.
struct PublicOut<'a> {
    stream: &'a mut TcpStream,
    cors: String,
}

impl PublicOut<'_> {
    fn respond(
        &mut self,
        status: u16,
        content_type: &str,
        body: &[u8],
        retry_after: Option<u64>,
    ) -> std::io::Result<()> {
        write_response_with(
            self.stream,
            status,
            content_type,
            body,
            retry_after,
            &self.cors,
        )
    }

    fn error(&mut self, err: &MakerError) -> std::io::Result<()> {
        write_error_with(self.stream, err, &self.cors)
    }
}

fn next_correlation_id() -> String {
    let n = CORRELATION_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("mk-{n:016x}")
}

/// Clock & tip provider injected into the HTTP server (deterministic in tests).
pub trait ApiClockAndTip: Send + Sync {
    fn now_utc(&self) -> i64;
    fn target_tip(&self) -> u64;
    /// Returns `Some(tip)` only when a fresh non-zero target-chain tip is available (`R2-M2-P2-01`).
    fn target_tip_checked(&self) -> Option<u64> {
        let t = self.target_tip();
        if t > 0 { Some(t) } else { None }
    }
}

/// Default production wall-clock provider backed by a custom tip function.
pub struct SystemApiClock {
    pub tip_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl ApiClockAndTip for SystemApiClock {
    fn now_utc(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
    fn target_tip(&self) -> u64 {
        (self.tip_fn)()
    }
}

/// Lock-free cached target-chain tip updated strictly by the background tick loop
/// so HTTP handlers NEVER call `wallet_pool` (`R2-M2-P2-01`).
pub struct CachedApiClockTip {
    tip: AtomicU64,
    updated_at_utc: AtomicI64,
    max_age_s: i64,
}

impl CachedApiClockTip {
    pub fn new(max_age_s: i64) -> Self {
        Self {
            tip: AtomicU64::new(0),
            updated_at_utc: AtomicI64::new(0),
            max_age_s: max_age_s.max(1),
        }
    }

    pub fn update_tip(&self, tip: u64, now_utc: i64) {
        if tip > 0 {
            self.tip.store(tip, Ordering::SeqCst);
            self.updated_at_utc.store(now_utc, Ordering::SeqCst);
        }
    }
}

impl ApiClockAndTip for CachedApiClockTip {
    fn now_utc(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn target_tip(&self) -> u64 {
        self.target_tip_checked().unwrap_or(0)
    }

    fn target_tip_checked(&self) -> Option<u64> {
        let tip = self.tip.load(Ordering::SeqCst);
        let updated = self.updated_at_utc.load(Ordering::SeqCst);
        if tip == 0 || updated == 0 {
            return None;
        }
        let now = self.now_utc();
        if now.saturating_sub(updated) > self.max_age_s {
            return None;
        }
        Some(tip)
    }
}

pub struct MakerHttpServer {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_handle: Option<JoinHandle<()>>,
    worker_handles: Vec<JoinHandle<()>>,
}

impl MakerHttpServer {
    pub fn start(
        bind_addr: &str,
        daemon: Arc<MakerDaemon>,
        clock_tip: Arc<dyn ApiClockAndTip>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| MakerError::Io(format!("bind {bind_addr}: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| MakerError::Io(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| MakerError::Io(e.to_string()))?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&shutdown);

        // Fixed bounded worker pool (`M2-P1-10`).
        let (tx, rx) = mpsc::sync_channel::<TcpStream>(HTTP_QUEUE_CAPACITY);
        let shared_rx = Arc::new(Mutex::new(rx));
        let mut worker_handles = Vec::with_capacity(HTTP_WORKER_THREADS);
        for _ in 0..HTTP_WORKER_THREADS {
            let rx_c = Arc::clone(&shared_rx);
            let d = Arc::clone(&daemon);
            let ct = Arc::clone(&clock_tip);
            worker_handles.push(thread::spawn(move || {
                loop {
                    let stream = {
                        let guard = rx_c.lock().unwrap_or_else(|p| p.into_inner());
                        match guard.recv() {
                            Ok(s) => s,
                            Err(_) => break,
                        }
                    };
                    let _ = handle_public_connection(stream, &d, ct.as_ref());
                }
            }));
        }

        let accept_handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if let Err(mpsc::TrySendError::Full(mut rejected)) = tx.try_send(stream) {
                            let _ = rejected.set_write_timeout(Some(Duration::from_secs(1)));
                            let _ = write_response(
                                &mut rejected,
                                503,
                                "application/json",
                                br#"{"error":{"code":"CAPACITY_EXHAUSTED","message":"server busy"}}"#,
                                Some(5),
                            );
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
            drop(tx);
        });

        Ok(MakerHttpServer {
            addr,
            shutdown,
            accept_handle: Some(accept_handle),
            worker_handles,
        })
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        for h in self.worker_handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for MakerHttpServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Dedicated `0600` Unix domain socket operator admin server (`M2-P1-05`, `M2-P1-03`).
/// Never bound to any public TCP/HTTP port.
pub struct MakerAdminServer {
    pub socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

#[derive(Deserialize)]
struct AdminConfirmUserPayload {
    swap_id_hex: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    tx_hash: Option<String>,
    #[serde(default)]
    action: Option<String>,
}

impl MakerAdminServer {
    pub fn start(
        socket_path: &Path,
        daemon: Arc<MakerDaemon>,
        clock_tip: Arc<dyn ApiClockAndTip>,
    ) -> Result<Self> {
        if let Some(parent) = socket_path.parent() {
            let mut db = fs::DirBuilder::new();
            db.recursive(true).mode(0o700);
            db.create(parent)
                .map_err(|e| MakerError::Io(format!("create admin socket dir: {e}")))?;
        }
        if socket_path.exists() {
            let _ = fs::remove_file(socket_path);
        }
        let listener = UnixListener::bind(socket_path).map_err(|e| {
            MakerError::Io(format!("bind admin socket {}: {e}", socket_path.display()))
        })?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| MakerError::Io(format!("chmod 0600 admin socket: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| MakerError::Io(format!("admin socket nonblocking: {e}")))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&shutdown);
        let path_owned = socket_path.to_path_buf();
        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_admin_connection(stream, &daemon, clock_tip.as_ref());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        });

        Ok(MakerAdminServer {
            socket_path: path_owned,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for MakerAdminServer {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum ReadRequestErr {
    Empty,
    HeadersTooLarge,
    BodyTooLarge,
    Malformed,
    Timeout,
    Io(std::io::Error),
}

fn parse_query(qs: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.replace("%3A", ":").replace("%3a", ":"));
        } else {
            map.insert(pair.to_string(), String::new());
        }
    }
    map
}

/// Reads an HTTP/1.1 request with hard 8 KiB cap on request-line + headers,
/// hard 256 KiB cap on body, and a strict whole-request deadline (`M2-P1-10`).
fn read_bounded_http_request<R: Read>(
    stream: &mut R,
    deadline: Instant,
) -> std::result::Result<ParsedHttpRequest, ReadRequestErr> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if Instant::now() > deadline {
            return Err(ReadRequestErr::Timeout);
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ReadRequestErr::HeadersTooLarge);
        }
        let n = match stream.read(&mut tmp) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(ReadRequestErr::Empty);
                }
                return Err(ReadRequestErr::Malformed);
            }
            Ok(n) => n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(ReadRequestErr::Timeout);
            }
            Err(e) => return Err(ReadRequestErr::Io(e)),
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos + 4 > MAX_HEADER_BYTES {
                return Err(ReadRequestErr::HeadersTooLarge);
            }
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ReadRequestErr::HeadersTooLarge);
        }
    };

    let head_str =
        std::str::from_utf8(&buf[..header_end - 4]).map_err(|_| ReadRequestErr::Malformed)?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or(ReadRequestErr::Malformed)?;
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(ReadRequestErr::Malformed);
    }
    let method = parts[0].to_string();
    let target = parts[1];
    let (path_s, qs) = target.split_once('?').unwrap_or((target, ""));
    let path = path_s.to_string();
    let query = parse_query(qs);

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut header_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > MAX_HEADER_LINES {
            return Err(ReadRequestErr::HeadersTooLarge);
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = match headers.get("content-length") {
        Some(s) => s.parse::<usize>().map_err(|_| ReadRequestErr::Malformed)?,
        None => 0,
    };
    if content_len > MAX_REQ_BODY_BYTES {
        return Err(ReadRequestErr::BodyTooLarge);
    }

    let mut body = buf[header_end..].to_vec();
    if body.len() > content_len {
        body.truncate(content_len);
    }
    while body.len() < content_len {
        if Instant::now() > deadline {
            return Err(ReadRequestErr::Timeout);
        }
        let rem = content_len - body.len();
        let to_read = rem.min(tmp.len());
        let n = match stream.read(&mut tmp[..to_read]) {
            Ok(0) => return Err(ReadRequestErr::Malformed),
            Ok(n) => n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(ReadRequestErr::Timeout);
            }
            Err(e) => return Err(ReadRequestErr::Io(e)),
        };
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn write_response<W: Write>(
    stream: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
    retry_after: Option<u64>,
) -> std::io::Result<()> {
    write_response_with(stream, status, content_type, body, retry_after, "")
}

/// [`write_response`] with extra pre-formatted header lines (each ending in `\r\n`).
fn write_response_with<W: Write>(
    stream: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
    retry_after: Option<u64>,
    extra_headers: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ra) = retry_after {
        head.push_str(&format!("Retry-After: {ra}\r\n"));
    }
    head.push_str(extra_headers);
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Redacts internal error details from HTTP JSON responses (`M2-P2-08`) and
/// emits a correlation ID while logging internal diagnostics to `stderr`.
fn write_error<W: Write>(stream: &mut W, err: &MakerError) -> std::io::Result<()> {
    write_error_with(stream, err, "")
}

/// [`write_error`] with extra pre-formatted header lines.
fn write_error_with<W: Write>(
    stream: &mut W,
    err: &MakerError,
    extra_headers: &str,
) -> std::io::Result<()> {
    let (status, code, retry) = err.http_status_and_code();
    let cid = next_correlation_id();
    if status >= 500 {
        eprintln!("[{cid}] maker HTTP {status} {code}: {err}");
    }
    let body = serde_json::to_vec(&json!({
        "error": {
            "code": code,
            "message": err.public_http_message(),
            "correlation_id": cid,
        }
    }))
    .unwrap_or_default();
    write_response_with(
        stream,
        status,
        "application/json",
        &body,
        retry,
        extra_headers,
    )
}

fn handle_public_connection(
    mut stream: TcpStream,
    daemon: &MakerDaemon,
    clock_tip: &dyn ApiClockAndTip,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let deadline = Instant::now() + WHOLE_REQUEST_DEADLINE;

    let req = match read_bounded_http_request(&mut stream, deadline) {
        Ok(r) => r,
        Err(ReadRequestErr::Empty) => return Ok(()),
        Err(ReadRequestErr::HeadersTooLarge) => {
            let r = write_response(
                &mut stream,
                431,
                "application/json",
                br#"{"error":{"code":"INVALID_REQUEST","message":"request headers exceed 8 KiB limit"}}"#,
                None,
            );
            let _ = stream.shutdown(std::net::Shutdown::Write);
            return r;
        }
        Err(ReadRequestErr::BodyTooLarge) => {
            return write_response(
                &mut stream,
                413,
                "application/json",
                br#"{"error":{"code":"INVALID_REQUEST","message":"request body exceeds 256 KiB limit"}}"#,
                None,
            );
        }
        Err(ReadRequestErr::Timeout) => {
            return write_response(
                &mut stream,
                408,
                "application/json",
                br#"{"error":{"code":"INVALID_REQUEST","message":"request timeout"}}"#,
                None,
            );
        }
        Err(ReadRequestErr::Malformed) => {
            return write_error(
                &mut stream,
                &MakerError::http(HttpErrorCode::InvalidRequest, "malformed HTTP request"),
            );
        }
        Err(ReadRequestErr::Io(e)) => return Err(e),
    };

    let now_utc = clock_tip.now_utc();
    // M2-P2-05: honor CF-Connecting-IP ONLY when explicitly configured on clearnet listener!
    let cf_ip = if daemon.trust_cloudflare_headers() {
        req.headers.get("cf-connecting-ip").map(String::as_str)
    } else {
        None
    };

    // W-3: CORS for an allowlisted browser origin (exact match only).
    let allowed_origin = req
        .headers
        .get("origin")
        .map(String::as_str)
        .filter(|o| daemon.cors_origin_allowed(o));
    if req.method == "OPTIONS" {
        if !PUBLIC_PATHS.contains(&req.path.as_str()) {
            return write_error_with(
                &mut stream,
                &MakerError::http(HttpErrorCode::NotFound, "unknown endpoint"),
                &cors_header_lines(None, false),
            );
        }
        return write_response_with(
            &mut stream,
            204,
            "text/plain",
            b"",
            None,
            &cors_header_lines(allowed_origin, true),
        );
    }
    let mut out = PublicOut {
        cors: cors_header_lines(allowed_origin, false),
        stream: &mut stream,
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/announcement") => match daemon.handle_announcement(now_utc) {
            Ok((json_body, raw_wire)) => {
                if req
                    .headers
                    .get("accept")
                    .is_some_and(|a| a.contains("application/octet-stream"))
                {
                    out.respond(200, "application/octet-stream", &raw_wire, None)
                } else {
                    let bytes = serde_json::to_vec(&json_body).unwrap_or_default();
                    out.respond(200, "application/json", &bytes, None)
                }
            }
            Err(e) => out.error(&e),
        },
        ("GET", "/quote/indicative") => {
            let asset = req.query.get("asset").map(String::as_str);
            match daemon.handle_indicative_quote(asset, now_utc) {
                Ok(val) => {
                    let bytes = serde_json::to_vec(&val).unwrap_or_default();
                    out.respond(200, "application/json", &bytes, None)
                }
                Err(e) => out.error(&e),
            }
        }
        ("GET", "/quote") => {
            let dir = req.query.get("direction").map(String::as_str).unwrap_or("");
            let asset = req
                .query
                .get("asset")
                .map(String::as_str)
                .unwrap_or("zephyr:ZPH");
            let payout = req
                .query
                .get("payout_amount")
                .and_then(|s| s.parse::<u64>().ok());
            let target_amt = req
                .query
                .get("target_amount")
                .and_then(|s| s.parse::<u64>().ok());
            match daemon.handle_quote(dir, asset, payout, target_amt, now_utc) {
                Ok(resp) => {
                    let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                    out.respond(200, "application/json", &bytes, None)
                }
                Err(e) => out.error(&e),
            }
        }
        ("POST", "/swap/init") => {
            if req.query.get("probe").map(String::as_str) == Some("1") {
                match daemon.handle_init_probe() {
                    Ok(resp) => {
                        let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                        out.respond(200, "application/json", &bytes, None)
                    }
                    Err(e) => out.error(&e),
                }
            } else {
                let parsed: Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => {
                        return out.error(&MakerError::http(
                            HttpErrorCode::InvalidRequest,
                            "invalid JSON body",
                        ));
                    }
                };
                let Some(target_tip) = clock_tip.target_tip_checked() else {
                    return out.error(&MakerError::http(
                        HttpErrorCode::Paused,
                        "target chain tip unavailable or stale",
                    ));
                };
                match daemon.handle_swap_init(&parsed, now_utc, target_tip, cf_ip) {
                    Ok(resp) => {
                        let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                        out.respond(200, "application/json", &bytes, None)
                    }
                    Err(e) => out.error(&e),
                }
            }
        }
        ("POST", "/swap/confirm") => {
            let parsed: SwapConfirmRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => {
                    return out.error(&MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "invalid confirm JSON",
                    ));
                }
            };
            let Some(target_tip) = clock_tip.target_tip_checked() else {
                return out.error(&MakerError::http(
                    HttpErrorCode::Paused,
                    "target chain tip unavailable or stale",
                ));
            };
            match daemon.handle_swap_confirm(parsed, now_utc, target_tip) {
                Ok(()) => out.respond(200, "application/json", b"{\"status\":\"active\"}", None),
                Err(e) => out.error(&e),
            }
        }
        // M2-P2-01: Authenticated POST /swap/cosign
        ("POST", "/swap/cosign") => {
            let parsed: HttpCosignRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => {
                    return out.error(&MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "invalid cosign JSON",
                    ));
                }
            };
            match daemon.handle_cosign_http(parsed, now_utc) {
                Ok(res) => {
                    let bytes = serde_json::to_vec(&json!({
                        "signature_hex": hex::encode(res.signature_bytes),
                        "signer_pubkey": res.signer_pubkey,
                    }))
                    .unwrap_or_default();
                    out.respond(200, "application/json", &bytes, None)
                }
                Err(e) => out.error(&e),
            }
        }
        // M2-P2-01: PoW + session-token gated POST /swap/sponsor
        ("POST", "/swap/sponsor") => {
            let parsed: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => {
                    return out.error(&MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "invalid sponsor JSON",
                    ));
                }
            };
            match daemon.handle_sponsor_http(&parsed, now_utc, cf_ip) {
                Ok(sub) => {
                    let bytes = serde_json::to_vec(&sub).unwrap_or_default();
                    out.respond(200, "application/json", &bytes, None)
                }
                Err(e) => out.error(&e),
            }
        }
        // M2-P1-05: `/admin/*` is STRICTLY REMOVED from public HTTP!
        _ => out.error(&MakerError::http(
            HttpErrorCode::NotFound,
            "unknown endpoint",
        )),
    }
}

fn handle_admin_connection(
    mut stream: UnixStream,
    daemon: &MakerDaemon,
    clock_tip: &dyn ApiClockAndTip,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let deadline = Instant::now() + WHOLE_REQUEST_DEADLINE;

    let req = match read_bounded_http_request(&mut stream, deadline) {
        Ok(r) => r,
        Err(ReadRequestErr::Empty) => return Ok(()),
        Err(_) => {
            return write_error(
                &mut stream,
                &MakerError::http(HttpErrorCode::InvalidRequest, "malformed admin request"),
            );
        }
    };
    // Reject forwarded proxy headers even on UDS as defense-in-depth (`M2-P1-05`).
    if req.headers.contains_key("x-forwarded-for") || req.headers.contains_key("cf-connecting-ip") {
        return write_error(
            &mut stream,
            &MakerError::http(
                HttpErrorCode::PowInvalid,
                "proxied headers forbidden on admin socket",
            ),
        );
    }

    let now_utc = clock_tip.now_utc();
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/admin/kill-switch") => {
            daemon.engage_kill_switch("operator admin UDS kill switch");
            write_response(
                &mut stream,
                200,
                "application/json",
                b"{\"kill_switch\":true}",
                None,
            )
        }
        ("POST", "/admin/resume") => {
            daemon.resume_from_admin();
            write_response(
                &mut stream,
                200,
                "application/json",
                b"{\"kill_switch\":false,\"paused\":false}",
                None,
            )
        }
        ("POST", "/admin/confirm-user") => {
            let payload: AdminConfirmUserPayload = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => {
                    return write_error(
                        &mut stream,
                        &MakerError::http(
                            HttpErrorCode::InvalidRequest,
                            "invalid confirm-user JSON",
                        ),
                    );
                }
            };
            let confirmation = match payload
                .action
                .as_deref()
                .unwrap_or("refund_from_ready_without_full_timer")
            {
                "refund_from_ready_without_full_timer" | "confirm_bob_never_claimed" => {
                    CommonUserConfirmation::RefundFromReadyWithoutFullTimer
                }
                _ => {
                    return write_error(
                        &mut stream,
                        &MakerError::http(
                            HttpErrorCode::InvalidRequest,
                            "unknown confirm-user action",
                        ),
                    );
                }
            };
            let _ = (&payload.reason, &payload.tx_hash);
            match daemon.confirm_swap_user(&payload.swap_id_hex, confirmation) {
                Ok(()) => write_response(
                    &mut stream,
                    200,
                    "application/json",
                    b"{\"confirmed\":true}",
                    None,
                ),
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("GET", "/admin/status") => {
            let status = daemon.status_snapshot(now_utc);
            let bytes = serde_json::to_vec(&status).unwrap_or_default();
            write_response(&mut stream, 200, "application/json", &bytes, None)
        }
        _ => write_error(
            &mut stream,
            &MakerError::http(HttpErrorCode::NotFound, "unknown admin endpoint"),
        ),
    }
}
