// SPDX-License-Identifier: AGPL-3.0-or-later
//! Keyless, read-only, signature-verifying `oracle-api` HTTP server (`O-14`, `M3-P1-03`).
//!
//! Hard guarantees:
//! - Holds ZERO signing keys.
//! - Verifies every snapshot via `parnote_oracle_verify::snapshot::verify_snapshot_raw`
//!   plus monotonic sequence & hash-chain linkage BEFORE publishing.
//! - Periodic background directory reloader (default 5s) publishing new verified
//!   snapshots without restart.
//! - Bounded worker thread pool (16 workers, bounded queue 64), read AND write
//!   timeouts, header size cap, `X-Content-Type-Options: nosniff`, and CORS.

use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use parnote_oracle_verify::snapshot::{PrevSnapshotState, VerificationPolicy, verify_snapshot_raw};
use serde_json::{Value, json};

use crate::signer::current_utc_seconds;

const WORKER_COUNT: usize = 16;
const QUEUE_BOUND: usize = 64;
const MAX_REQ_BYTES: usize = 8192;

/// Keyless in-memory store of verified signed snapshots served by `oracle-api`.
#[derive(Default)]
pub struct SnapshotStore {
    by_seq: BTreeMap<u64, String>,
    latest_seq: Option<u64>,
    latest_payload_sha256: Option<String>,
}

impl SnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Publishes an already-verified signed snapshot directly (unit-test helper).
    pub fn publish_signed(&mut self, sequence: u64, signed_json: String) {
        self.by_seq.insert(sequence, signed_json);
        self.latest_seq = Some(self.latest_seq.map_or(sequence, |cur| cur.max(sequence)));
    }

    /// Cryptographically verifies a raw JSON snapshot via `parnote-oracle-verify`
    /// (two-tier Ed25519 signature, pinned root key, genesis, TTL, expiry, AND
    /// monotonic sequence / `prev_snapshot_sha256` chain) BEFORE publishing (`O-14`).
    pub fn publish_verified_raw(
        &mut self,
        raw_json: &str,
        policy: &VerificationPolicy,
        now_utc: i64,
    ) -> Result<u64, String> {
        let prev = match (self.latest_seq, self.latest_payload_sha256.as_ref()) {
            (Some(sequence), Some(sha)) => Some(PrevSnapshotState {
                sequence,
                payload_sha256_hex: sha.clone(),
            }),
            _ => None,
        };
        let verified = verify_snapshot_raw(raw_json, policy, prev.as_ref(), now_utc)?;
        if let Some(cur) = self.latest_seq
            && verified.sequence <= cur
        {
            return Err(format!(
                "snapshot sequence {} is not strictly newer than latest {cur}",
                verified.sequence
            ));
        }
        self.by_seq.insert(verified.sequence, raw_json.to_string());
        self.latest_seq = Some(verified.sequence);
        self.latest_payload_sha256 = Some(verified.payload_sha256_hex);
        Ok(verified.sequence)
    }

    /// Scans `dir` for `.json` snapshots sorted ascending by declared `sequence`,
    /// verifies each new snapshot via [`Self::publish_verified_raw`], and
    /// publishes only valid monotonic snapshots (`O-14`). Invalid or tampered
    /// files are rejected and never published.
    pub fn reload_verified_dir(
        &mut self,
        dir: &Path,
        policy: &VerificationPolicy,
        now_utc: i64,
    ) -> usize {
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        let mut candidates: Vec<(u64, String)> = Vec::new();
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&p)
                && let Ok(v) = serde_json::from_str::<Value>(&raw)
                && let Some(seq) = v
                    .get("payload")
                    .and_then(|p| p.get("sequence"))
                    .and_then(Value::as_u64)
            {
                candidates.push((seq, raw));
            }
        }
        candidates.sort_by_key(|(seq, _)| *seq);
        let mut ingested = 0usize;
        for (seq, raw) in candidates {
            if self.by_seq.contains_key(&seq) {
                continue;
            }
            if self.publish_verified_raw(&raw, policy, now_utc).is_ok() {
                ingested += 1;
            }
        }
        ingested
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

/// Keyless read-only HTTP server for signed oracle snapshots with bounded
/// worker thread pool, read+write timeouts, and optional periodic verified reloader.
pub struct OracleApiServer {
    addr: String,
    stop: Arc<AtomicBool>,
    accept_handle: Option<JoinHandle<()>>,
    reloader_handle: Option<JoinHandle<()>>,
    workers: Vec<JoinHandle<()>>,
}

impl OracleApiServer {
    pub fn start(bind_addr: &str, store: Arc<RwLock<SnapshotStore>>) -> Result<Self, String> {
        Self::start_inner(bind_addr, store, None)
    }

    /// Starts `oracle-api` with a periodic verified directory reloader (`O-14`).
    pub fn start_with_reloader(
        bind_addr: &str,
        store: Arc<RwLock<SnapshotStore>>,
        snap_dir: PathBuf,
        policy: VerificationPolicy,
        reload_interval: Duration,
        clock_override: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    ) -> Result<Self, String> {
        Self::start_inner(
            bind_addr,
            store,
            Some((snap_dir, policy, reload_interval, clock_override)),
        )
    }

    #[allow(clippy::type_complexity)]
    fn start_inner(
        bind_addr: &str,
        store: Arc<RwLock<SnapshotStore>>,
        reloader: Option<(
            PathBuf,
            VerificationPolicy,
            Duration,
            Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
        )>,
    ) -> Result<Self, String> {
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

        // Bounded worker pool (O-14: prevents single-threaded HoL blocking and thread exhaustion)
        let (tx, rx) = mpsc::sync_channel::<TcpStream>(QUEUE_BOUND);
        let shared_rx = Arc::new(Mutex::new(rx));
        let mut workers = Vec::with_capacity(WORKER_COUNT);
        for _ in 0..WORKER_COUNT {
            let rx_c = Arc::clone(&shared_rx);
            let store_c = Arc::clone(&store);
            workers.push(thread::spawn(move || {
                loop {
                    let stream = {
                        let guard = rx_c.lock().unwrap_or_else(|p| p.into_inner());
                        match guard.recv() {
                            Ok(s) => s,
                            Err(_) => break,
                        }
                    };
                    handle_conn(stream, &store_c);
                }
            }));
        }

        let stop_acc = Arc::clone(&stop);
        let accept_handle = thread::spawn(move || {
            while !stop_acc.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Err(mpsc::TrySendError::Full(mut rejected)) = tx.try_send(stream) {
                            let _ = rejected.set_write_timeout(Some(Duration::from_secs(1)));
                            write_response(
                                &mut rejected,
                                503,
                                "Service Unavailable",
                                r#"{"error":"server_busy"}"#,
                            );
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            drop(tx);
        });

        let reloader_handle = reloader.map(|(dir, policy, interval, clock_fn)| {
            let stop_rel = Arc::clone(&stop);
            let store_rel = Arc::clone(&store);
            thread::spawn(move || {
                let mut elapsed = interval; // trigger immediate initial scan
                let step = Duration::from_millis(25);
                while !stop_rel.load(Ordering::SeqCst) {
                    if elapsed >= interval {
                        let now = match &clock_fn {
                            Some(f) => f(),
                            None => current_utc_seconds().unwrap_or(0),
                        };
                        if let Ok(mut g) = store_rel.write() {
                            let _ = g.reload_verified_dir(&dir, &policy, now);
                        }
                        elapsed = Duration::ZERO;
                    }
                    thread::sleep(step);
                    elapsed += step;
                }
            })
        });

        Ok(Self {
            addr,
            stop,
            accept_handle: Some(accept_handle),
            reloader_handle,
            workers,
        })
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.reloader_handle.take() {
            let _ = h.join();
        }
        for w in self.workers.drain(..) {
            let _ = w.join();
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
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; MAX_REQ_BYTES];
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
         X-Content-Type-Options: nosniff\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, OPTIONS\r\n\
         Cache-Control: public, max-age=15\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}
