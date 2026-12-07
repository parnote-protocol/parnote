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
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use parnote_oracle_verify::snapshot::{PrevSnapshotState, VerificationPolicy, verify_snapshot_raw};
use serde_json::{Value, json};

use crate::signer::current_utc_seconds;

const WORKER_COUNT: usize = 16;
const QUEUE_BOUND: usize = 64;
const MAX_REQ_BYTES: usize = 8192;
const MAX_SNAPSHOT_FILE_BYTES: u64 = 4 * 1024 * 1024;
const REQ_TOTAL_DEADLINE: Duration = Duration::from_secs(2);
const ACCEPT_INITIAL_BACKOFF_MS: u64 = 5;
const ACCEPT_MAX_BACKOFF_MS: u64 = 200;

/// Default maximum number of verified snapshots retained in memory by [`SnapshotStore`].
pub const MAX_STORED_SNAPSHOTS: usize = 256;

/// One verified snapshot staged outside the [`SnapshotStore`] write lock.
struct StagedSnapshot {
    sequence: u64,
    raw_json: String,
    payload_sha256_hex: String,
    expires_at: i64,
    /// True when this snapshot is fresh at `now_utc` and may advance `latest_seq`.
    is_fresh_tip: bool,
}

/// Keyless in-memory store of verified signed snapshots served by `oracle-api`.
pub struct SnapshotStore {
    by_seq: BTreeMap<u64, String>,
    latest_seq: Option<u64>,
    latest_payload_sha256: Option<String>,
    latest_expires_at: Option<i64>,
    max_entries: usize,
}

impl Default for SnapshotStore {
    fn default() -> Self {
        Self::with_capacity(MAX_STORED_SNAPSHOTS)
    }
}

impl SnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a store retaining at most `max_entries` snapshots in `by_seq`
    /// (minimum `1`, always preserving `latest_seq`).
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            by_seq: BTreeMap::new(),
            latest_seq: None,
            latest_payload_sha256: None,
            latest_expires_at: None,
            max_entries: max_entries.max(1),
        }
    }

    fn prune_old(&mut self) {
        while self.by_seq.len() > self.max_entries {
            let Some(&oldest) = self.by_seq.keys().next() else {
                break;
            };
            if Some(oldest) == self.latest_seq {
                break;
            }
            self.by_seq.remove(&oldest);
        }
    }

    /// Publishes an already-verified signed snapshot directly (unit-test helper).
    #[cfg(test)]
    pub fn publish_signed(&mut self, sequence: u64, signed_json: String) {
        self.by_seq.insert(sequence, signed_json);
        self.latest_seq = Some(self.latest_seq.map_or(sequence, |cur| cur.max(sequence)));
        self.prune_old();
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
        self.latest_expires_at = Some(verified.expires_at);
        self.prune_old();
        Ok(verified.sequence)
    }

    /// Loads, parses, and verifies candidate snapshots from `dir` WITHOUT holding
    /// any lock on `SnapshotStore`, returning only newly verified snapshots ready
    /// for incremental swap into the store.
    ///
    /// Expired-link chain gap recovery:
    /// 1. If intermediate snapshots between `cur_tip` and a fresh snapshot have
    ///    expired (`now_utc >= expires_at`), they are verified historically at
    ///    their own `timestamp` (`<= now_utc`) to prove the full cryptographic
    ///    `prev_snapshot_sha256` chain up to the fresh tip, and committed only
    ///    once a fresh snapshot is reached.
    /// 2. If intermediate files are absent/pruned from disk AND the currently
    ///    published `latest` snapshot is itself already expired (or absent),
    ///    re-anchors cleanly on the highest freshly valid snapshot strictly
    ///    newer than `cur_latest_seq` rather than wedging permanently.
    fn stage_verified_dir(
        cur_latest_seq: Option<u64>,
        cur_latest_sha: Option<String>,
        cur_latest_expires_at: Option<i64>,
        dir: &Path,
        policy: &VerificationPolicy,
        now_utc: i64,
    ) -> Vec<StagedSnapshot> {
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut by_decl_seq: BTreeMap<u64, (String, Option<i64>)> = BTreeMap::new();
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(meta) = ent.metadata() else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_SNAPSHOT_FILE_BYTES {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&p)
                && let Ok(v) = serde_json::from_str::<Value>(&raw)
                && let Some(payload) = v.get("payload")
                && let Some(seq) = payload.get("sequence").and_then(Value::as_u64)
            {
                if cur_latest_seq.is_some_and(|cur| seq <= cur) {
                    continue;
                }
                let ts = payload.get("timestamp").and_then(Value::as_i64);
                by_decl_seq.insert(seq, (raw, ts));
            }
        }
        if by_decl_seq.is_empty() {
            return Vec::new();
        }

        // Pass 1: Walk ascending from current tip, bridging through expired
        // intermediate links via historical cryptographic verification.
        let mut cur_prev = match (cur_latest_seq, cur_latest_sha) {
            (Some(sequence), Some(payload_sha256_hex)) => Some(PrevSnapshotState {
                sequence,
                payload_sha256_hex,
            }),
            _ => None,
        };
        let mut staged: Vec<StagedSnapshot> = Vec::new();
        let mut pending_bridge: Vec<StagedSnapshot> = Vec::new();

        for (_seq, (raw, decl_ts)) in &by_decl_seq {
            if let Ok(v) = verify_snapshot_raw(raw, policy, cur_prev.as_ref(), now_utc) {
                cur_prev = Some(PrevSnapshotState {
                    sequence: v.sequence,
                    payload_sha256_hex: v.payload_sha256_hex.clone(),
                });
                staged.append(&mut pending_bridge);
                staged.push(StagedSnapshot {
                    sequence: v.sequence,
                    raw_json: raw.clone(),
                    payload_sha256_hex: v.payload_sha256_hex,
                    expires_at: v.expires_at,
                    is_fresh_tip: true,
                });
            } else if let Some(snap_ts) = *decl_ts
                && snap_ts <= now_utc
                && let Ok(v) = verify_snapshot_raw(raw, policy, cur_prev.as_ref(), snap_ts)
                && now_utc >= v.expires_at
            {
                // Valid historical link in the hash chain; hold until a fresh
                // snapshot is reached so we never publish an expired tip.
                cur_prev = Some(PrevSnapshotState {
                    sequence: v.sequence,
                    payload_sha256_hex: v.payload_sha256_hex.clone(),
                });
                pending_bridge.push(StagedSnapshot {
                    sequence: v.sequence,
                    raw_json: raw.clone(),
                    payload_sha256_hex: v.payload_sha256_hex,
                    expires_at: v.expires_at,
                    is_fresh_tip: false,
                });
            }
        }

        if !staged.is_empty() {
            return staged;
        }

        // Pass 2: If no contiguous path reached a fresh snapshot AND the current
        // tip is absent or already expired, recover cleanly from missing/expired
        // intermediate files by re-anchoring on the highest freshly valid
        // snapshot strictly newer than `cur_latest_seq`.
        let tip_is_expired_or_absent =
            cur_latest_seq.is_none() || cur_latest_expires_at.is_some_and(|exp| now_utc >= exp);
        if tip_is_expired_or_absent {
            for (_seq, (raw, _)) in by_decl_seq.iter().rev() {
                if let Ok(v) = verify_snapshot_raw(raw, policy, None, now_utc)
                    && cur_latest_seq.is_none_or(|cur| v.sequence > cur)
                {
                    return vec![StagedSnapshot {
                        sequence: v.sequence,
                        raw_json: raw.clone(),
                        payload_sha256_hex: v.payload_sha256_hex,
                        expires_at: v.expires_at,
                        is_fresh_tip: true,
                    }];
                }
            }
        }

        Vec::new()
    }

    /// Applies pre-verified snapshots incrementally under the write lock.
    fn apply_staged(&mut self, staged: Vec<StagedSnapshot>) -> usize {
        let mut ingested = 0usize;
        for entry in staged {
            if self.latest_seq.is_some_and(|cur| entry.sequence <= cur) {
                continue;
            }
            self.by_seq.insert(entry.sequence, entry.raw_json);
            if entry.is_fresh_tip {
                self.latest_seq = Some(entry.sequence);
                self.latest_payload_sha256 = Some(entry.payload_sha256_hex);
                self.latest_expires_at = Some(entry.expires_at);
            }
            ingested += 1;
        }
        if ingested > 0 {
            self.prune_old();
        }
        ingested
    }

    /// Scans `dir` for `.json` snapshots sorted ascending by declared `sequence`,
    /// verifies each new snapshot (recovering cleanly across expired chain links),
    /// and publishes only valid monotonic snapshots (`O-14`). Invalid or tampered
    /// files are rejected and never published.
    pub fn reload_verified_dir(
        &mut self,
        dir: &Path,
        policy: &VerificationPolicy,
        now_utc: i64,
    ) -> usize {
        let staged = Self::stage_verified_dir(
            self.latest_seq,
            self.latest_payload_sha256.clone(),
            self.latest_expires_at,
            dir,
            policy,
            now_utc,
        );
        self.apply_staged(staged)
    }

    /// Performs disk I/O, JSON parsing, and Ed25519 verification completely
    /// OUTSIDE the `RwLock` write lock, then acquires the write lock briefly
    /// only to swap in the newly verified snapshots incrementally.
    pub fn reload_verified_dir_locked(
        store: &Arc<RwLock<Self>>,
        dir: &Path,
        policy: &VerificationPolicy,
        now_utc: i64,
    ) -> usize {
        let (cur_seq, cur_sha, cur_exp) = {
            let Ok(g) = store.read() else {
                return 0;
            };
            (
                g.latest_seq,
                g.latest_payload_sha256.clone(),
                g.latest_expires_at,
            )
        };
        let staged = Self::stage_verified_dir(cur_seq, cur_sha, cur_exp, dir, policy, now_utc);
        if staged.is_empty() {
            return 0;
        }
        if let Ok(mut g) = store.write() {
            g.apply_staged(staged)
        } else {
            0
        }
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

    pub fn stored_count(&self) -> usize {
        self.by_seq.len()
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
            let mut backoff_ms = ACCEPT_INITIAL_BACKOFF_MS;
            while !stop_acc.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        backoff_ms = ACCEPT_INITIAL_BACKOFF_MS;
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
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(ref e)
                        if matches!(
                            e.kind(),
                            ErrorKind::Interrupted
                                | ErrorKind::ConnectionAborted
                                | ErrorKind::ConnectionReset
                                | ErrorKind::TimedOut
                        ) => {}
                    Err(ref e) if matches!(e.raw_os_error(), Some(libc::EBADF | libc::EINVAL)) => {
                        break;
                    }
                    Err(_) => {
                        // Transient accept error (e.g. EMFILE / ENFILE / ENOBUFS):
                        // retry with bounded exponential backoff instead of exiting.
                        let sleep_ms = backoff_ms;
                        backoff_ms = (backoff_ms.saturating_mul(2)).min(ACCEPT_MAX_BACKOFF_MS);
                        thread::sleep(Duration::from_millis(sleep_ms));
                    }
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
                        let _ = SnapshotStore::reload_verified_dir_locked(
                            &store_rel, &dir, &policy, now,
                        );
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

fn read_http_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let deadline = Instant::now() + REQ_TOTAL_DEADLINE;
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_REQ_BYTES.saturating_sub(buf.len()));
                buf.extend_from_slice(&chunk[..take]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n")
                    || buf.windows(2).any(|w| w == b"\n\n")
                    || buf.len() >= MAX_REQ_BYTES
                {
                    break;
                }
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    (!buf.is_empty()).then_some(buf)
}

fn handle_conn(mut stream: TcpStream, store: &Arc<RwLock<SnapshotStore>>) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let Some(buf) = read_http_head(&mut stream) else {
        return;
    };
    let req = String::from_utf8_lossy(&buf);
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
