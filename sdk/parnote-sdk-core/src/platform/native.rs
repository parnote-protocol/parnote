// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host implementations of the platform traits (`native` feature).

use alloc::{string::String, vec::Vec};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub use rand_core::OsRng;

use crate::{
    error::{Result, err},
    platform::{Clock, HttpResponse, HttpTransport, TransportError, WalStorage},
};

/// System wall clock plus `Instant` monotonic clock.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        SystemClock { origin: Instant::now() }
    }
}

impl Clock for SystemClock {
    fn device_utc(&self) -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
    }
    fn monotonic_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }
}

/// File-backed WAL: `append` writes, `sync` calls `fsync` (`File::sync_all`).
#[derive(Debug)]
pub struct FileWal {
    path: PathBuf,
    file: File,
}

impl FileWal {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let existed = path.exists();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&path)
            .map_err(|e| err!(Wal, "open {}: {e}", path.display()))?;
        if !existed {
            // Make the new directory entry durable too (POSIX); best effort elsewhere.
            #[cfg(unix)]
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                File::open(dir).and_then(|d| d.sync_all()).map_err(|e| err!(Wal, "fsync directory: {e}"))?;
            }
        }
        Ok(FileWal { path, file })
    }
}

impl WalStorage for FileWal {
    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.file.write_all(bytes).map_err(|e| err!(Wal, "append: {e}"))
    }
    fn sync(&mut self) -> Result<()> {
        self.file.sync_all().map_err(|e| err!(Wal, "fsync: {e}"))
    }
    fn read_all(&self) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        File::open(&self.path)
            .and_then(|mut f| f.read_to_end(&mut v))
            .map_err(|e| err!(Wal, "read {}: {e}", self.path.display()))?;
        Ok(v)
    }
    fn truncate_to(&mut self, len: usize) -> Result<()> {
        self.file.set_len(len as u64).map_err(|e| err!(Wal, "truncate: {e}"))?;
        self.file.sync_all().map_err(|e| err!(Wal, "fsync: {e}"))
    }
}

/// Blocking HTTPS transport (rustls). Each call blocks the calling thread;
/// native embedders run SDK futures on a worker thread.
#[derive(Debug)]
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn new(timeout: Duration) -> Self {
        UreqTransport { agent: ureq::AgentBuilder::new().timeout(timeout).user_agent("parnote-sdk/3").build() }
    }
}

impl HttpTransport for UreqTransport {
    async fn post(&self, url: &str, body: &[u8]) -> core::result::Result<HttpResponse, TransportError> {
        let r = self.agent.post(url).set("Content-Type", "application/json").send_bytes(body);
        let resp = match r {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                let s: String = t.to_string();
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
