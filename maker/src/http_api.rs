// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure-Rust HTTP/1.1 API server implementing `spec/MAKER_API.md`:
//! - `GET /announcement`
//! - `GET /quote`
//! - `GET /quote/indicative` (`SOL/ZPH` only)
//! - `POST /swap/init` and `POST /swap/init?probe=1`
//! - `POST /swap/confirm`
//! - `POST /admin/kill-switch` (loopback only)

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};

use crate::{
    engine::{MakerDaemon, SwapConfirmRequest},
    error::{HttpErrorCode, MakerError, Result},
};

const MAX_REQ_BODY_BYTES: usize = 256 * 1024;
const MAX_HEADER_LINES: usize = 64;

/// Clock & tip provider injected into the HTTP server (deterministic in tests).
pub trait ApiClockAndTip: Send + Sync {
    fn now_utc(&self) -> i64;
    fn target_tip(&self) -> u64;
}

/// Default production wall-clock provider.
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

pub struct MakerHttpServer {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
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

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let d = Arc::clone(&daemon);
                        let ct = Arc::clone(&clock_tip);
                        thread::spawn(move || {
                            let _ = handle_connection(stream, peer, &d, ct.as_ref());
                        });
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

        Ok(MakerHttpServer {
            addr,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MakerHttpServer {
    fn drop(&mut self) {
        self.stop();
    }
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

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    retry_after: Option<u64>,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ra) = retry_after {
        head.push_str(&format!("Retry-After: {ra}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn write_error(stream: &mut TcpStream, err: &MakerError) -> std::io::Result<()> {
    let (status, code, retry) = err.http_status_and_code();
    let body = serde_json::to_vec(&json!({
        "error": { "code": code, "message": err.to_string() }
    }))
    .unwrap_or_default();
    write_response(stream, status, "application/json", &body, retry)
}

fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    daemon: &MakerDaemon,
    clock_tip: &dyn ApiClockAndTip,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_error(
            &mut stream,
            &MakerError::http(HttpErrorCode::InvalidRequest, "malformed request line"),
        );
    }
    let method = parts[0];
    let target = parts[1];
    let (path, qs) = target.split_once('?').unwrap_or((target, ""));
    let query = parse_query(qs);

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for _ in 0..MAX_HEADER_LINES {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_REQ_BODY_BYTES {
        return write_error(
            &mut stream,
            &MakerError::http(HttpErrorCode::InvalidRequest, "body exceeds 256 KiB limit"),
        );
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    let now_utc = clock_tip.now_utc();
    let target_tip = clock_tip.target_tip();
    let cf_ip = headers.get("cf-connecting-ip").map(String::as_str);

    match (method, path) {
        ("GET", "/announcement") => match daemon.handle_announcement(now_utc) {
            Ok((json_body, raw_wire)) => {
                if headers
                    .get("accept")
                    .is_some_and(|a| a.contains("application/octet-stream"))
                {
                    write_response(
                        &mut stream,
                        200,
                        "application/octet-stream",
                        &raw_wire,
                        None,
                    )
                } else {
                    let bytes = serde_json::to_vec(&json_body).unwrap_or_default();
                    write_response(&mut stream, 200, "application/json", &bytes, None)
                }
            }
            Err(e) => write_error(&mut stream, &e),
        },
        ("GET", "/quote/indicative") => {
            let asset = query.get("asset").map(String::as_str);
            match daemon.handle_indicative_quote(asset, now_utc) {
                Ok(val) => {
                    let bytes = serde_json::to_vec(&val).unwrap_or_default();
                    write_response(&mut stream, 200, "application/json", &bytes, None)
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("GET", "/quote") => {
            let dir = query.get("direction").map(String::as_str).unwrap_or("");
            let asset = query
                .get("asset")
                .map(String::as_str)
                .unwrap_or("zephyr:ZPH");
            let payout = query
                .get("payout_amount")
                .and_then(|s| s.parse::<u64>().ok());
            let target_amt = query
                .get("target_amount")
                .and_then(|s| s.parse::<u64>().ok());
            match daemon.handle_quote(dir, asset, payout, target_amt, now_utc) {
                Ok(resp) => {
                    let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                    write_response(&mut stream, 200, "application/json", &bytes, None)
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/swap/init") => {
            if query.get("probe").map(String::as_str) == Some("1") {
                match daemon.handle_init_probe() {
                    Ok(resp) => {
                        let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                        write_response(&mut stream, 200, "application/json", &bytes, None)
                    }
                    Err(e) => write_error(&mut stream, &e),
                }
            } else {
                let parsed: Value = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        return write_error(
                            &mut stream,
                            &MakerError::http(
                                HttpErrorCode::InvalidRequest,
                                format!("invalid JSON: {e}"),
                            ),
                        );
                    }
                };
                match daemon.handle_swap_init(&parsed, now_utc, target_tip, cf_ip) {
                    Ok(resp) => {
                        let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                        write_response(&mut stream, 200, "application/json", &bytes, None)
                    }
                    Err(e) => write_error(&mut stream, &e),
                }
            }
        }
        ("POST", "/swap/confirm") => {
            let parsed: SwapConfirmRequest = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return write_error(
                        &mut stream,
                        &MakerError::http(
                            HttpErrorCode::InvalidRequest,
                            format!("invalid confirm JSON: {e}"),
                        ),
                    );
                }
            };
            match daemon.handle_swap_confirm(parsed, now_utc) {
                Ok(()) => write_response(
                    &mut stream,
                    200,
                    "application/json",
                    b"{\"status\":\"active\"}",
                    None,
                ),
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/admin/kill-switch") => {
            if !peer.ip().is_loopback() {
                return write_error(
                    &mut stream,
                    &MakerError::http(
                        HttpErrorCode::PowInvalid,
                        "admin kill switch is loopback-only",
                    ),
                );
            }
            daemon.engage_kill_switch("loopback admin HTTP trigger");
            write_response(
                &mut stream,
                200,
                "application/json",
                b"{\"kill_switch\":true}",
                None,
            )
        }
        _ => write_error(
            &mut stream,
            &MakerError::http(HttpErrorCode::NotFound, "unknown endpoint"),
        ),
    }
}
