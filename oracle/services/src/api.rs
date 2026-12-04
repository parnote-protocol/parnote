// SPDX-License-Identifier: AGPL-3.0-or-later
//! Keyless, read-only `oracle-api` HTTP server.
//!
//! Holds ZERO signing keys. Serves verified, already-signed `parnote-oracle-v1`
//! snapshots on:
//! - `GET /latest`
//! - `GET /snapshot/{seq}`
//! - `GET /health`
//!
//! All endpoints emit permissive read-only CORS headers (`Access-Control-Allow-Origin: *`).

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use serde_json::{Value, json};

/// Keyless in-memory store of already-signed snapshots served by `oracle-api`.
#[derive(Default)]
pub struct SnapshotStore {
    by_seq: BTreeMap<u64, String>,
    latest_seq: Option<u64>,
}

impl SnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn publish_signed(&mut self, sequence: u64, signed_json: String) {
        self.by_seq.insert(sequence, signed_json);
        self.latest_seq = Some(self.latest_seq.map_or(sequence, |cur| cur.max(sequence)));
    }

    pub fn latest(&self) -> Option<&str> {
        self.latest_seq
            .and_then(|s| self.by_seq.get(&s).map(String::as_str))
    }

    pub fn get(&self, seq: u64) -> Option<&str> {
        self.by_seq.get(&seq).map(String::as_str)
    }

    pub fn latest_sequence(&self) -> Option<u64> {
        self.latest_seq
    }
}

/// Keyless read-only HTTP server for signed oracle snapshots.
pub struct OracleApiServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl OracleApiServer {
    pub fn start(bind_addr: &str, store: Arc<RwLock<SnapshotStore>>) -> Result<Self, String> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| format!("bind oracle-api {bind_addr}: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => handle_conn(stream, &store),
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for OracleApiServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_conn(mut stream: TcpStream, store: &Arc<RwLock<SnapshotStore>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 4096];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");

    if method == "OPTIONS" {
        write_response(&mut stream, 204, "No Content", "");
        return;
    }
    if method != "GET" {
        let body = serde_json::to_string(&json!({"error": "method_not_allowed"})).unwrap();
        write_response(&mut stream, 405, "Method Not Allowed", &body);
        return;
    }

    let guard = match store.read() {
        Ok(g) => g,
        Err(_) => {
            write_response(
                &mut stream,
                500,
                "Internal Server Error",
                r#"{"error":"store_poisoned"}"#,
            );
            return;
        }
    };

    if path == "/health" {
        let v: Value = json!({
            "ok": true,
            "keyless": true,
            "latest_sequence": guard.latest_sequence(),
        });
        write_response(&mut stream, 200, "OK", &v.to_string());
    } else if path == "/latest" {
        match guard.latest() {
            Some(body) => write_response(&mut stream, 200, "OK", body),
            None => write_response(&mut stream, 404, "Not Found", r#"{"error":"no_snapshot"}"#),
        }
    } else if let Some(seq_str) = path.strip_prefix("/snapshot/") {
        if let Ok(seq) = seq_str.parse::<u64>() {
            match guard.get(seq) {
                Some(body) => write_response(&mut stream, 200, "OK", body),
                None => write_response(&mut stream, 404, "Not Found", r#"{"error":"not_found"}"#),
            }
        } else {
            write_response(
                &mut stream,
                400,
                "Bad Request",
                r#"{"error":"bad_sequence"}"#,
            );
        }
    } else {
        write_response(&mut stream, 404, "Not Found", r#"{"error":"not_found"}"#);
    }
}

fn write_response(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, OPTIONS\r\n\
         Cache-Control: public, max-age=15\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}
