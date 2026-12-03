// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host implementations of the platform traits (`native` feature).

use alloc::{string::String, vec::Vec};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub use rand_core::OsRng;

use crate::{
    error::{Result, err},
    platform::{Clock, HttpResponse, HttpTransport, TransportError, WalStorage},
};

/// System wall clock plus a monotonic clock that keeps counting while the
/// device sleeps where the platform exposes one: on Linux and Android the
/// boot-time clock (`/proc/uptime`, which includes suspend), elsewhere
/// `Instant` (which may pause during sleep, so the Section 6.4 item 2 timer
/// then needs awake time). The value never goes backwards.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
    boot_origin_ms: Option<u64>,
    last: core::cell::Cell<u64>,
}

fn boottime_ms() -> Option<u64> {
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return None;
    }
    let s = std::fs::read_to_string("/proc/uptime").ok()?;
    let first = s.split_whitespace().next()?;
    let (whole, frac) = first.split_once('.').unwrap_or((first, "0"));
    let ms = whole.parse::<u64>().ok()?.checked_mul(1000)?;
    let frac_ms = frac.chars().chain(core::iter::repeat('0')).take(3).collect::<String>().parse::<u64>().ok()?;
    ms.checked_add(frac_ms)
}

impl Default for SystemClock {
    fn default() -> Self {
        SystemClock { origin: Instant::now(), boot_origin_ms: boottime_ms(), last: core::cell::Cell::new(0) }
    }
}

impl Clock for SystemClock {
    fn device_utc(&self) -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
    }
    fn monotonic_ms(&self) -> u64 {
        let inst = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let boot = self.boot_origin_ms.and_then(|o| boottime_ms().map(|n| n.saturating_sub(o))).unwrap_or(0);
        let v = inst.max(boot).max(self.last.get());
        self.last.set(v);
        v
    }
}

/// File-backed WAL: `append` writes, `sync` calls `fsync` (`File::sync_all`).
///
/// The file is locked exclusively for the life of the value
/// (`File::try_lock`), so two processes can never drive one swap. The head
/// commitment lives at `head_path` (defaulting to `<path>.head`, or an
/// independent non-backed-up path via [`FileWal::open_with_head_path`] for
/// Phase 3.2 Keychain / backup-excluded storage), replaced atomically (write
/// a temporary file, `fsync`, rename, `fsync` the directory). Exclude the head
/// commitment from device backups so a restored WAL backup is always caught as
/// a rollback and fails closed.
#[derive(Debug)]
pub struct FileWal {
    path: PathBuf,
    head_path: PathBuf,
    file: File,
}

fn fsync_dir(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        File::open(dir).and_then(|d| d.sync_all()).map_err(|e| err!(Wal, "fsync directory: {e}"))?;
    }
    let _ = path;
    Ok(())
}

impl FileWal {
    /// Opens a file-backed WAL with the default sibling `<path>.head` commitment path.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let mut hp = path.clone().into_os_string();
        hp.push(".head");
        Self::open_with_head_path(path, PathBuf::from(hp))
    }

    /// Opens a file-backed WAL storing its MAC-ed head commitment at an
    /// explicit separate `head_path` (e.g. a non-backed-up directory or
    /// OS-protected credential store location so a directory backup cannot
    /// restore the WAL and its head together).
    pub fn open_with_head_path(path: impl Into<PathBuf>, head_path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let head_path = head_path.into();
        let existed = path.exists();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&path)
            .map_err(|e| err!(Wal, "open {}: {e}", path.display()))?;
        file.try_lock().map_err(|e| err!(Wal, "WAL {} is in use by another process: {e}", path.display()))?;
        if !existed {
            // Make the new directory entry durable too (POSIX); best effort elsewhere.
            fsync_dir(&path)?;
        }
        Ok(FileWal { path, head_path, file })
    }

    pub fn head_path(&self) -> &std::path::Path {
        &self.head_path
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
        // Read directly from the already-locked `self.file` handle rather than
        // opening a second handle (which fails with ERROR_LOCK_VIOLATION under
        // Windows mandatory file locks).
        let mut f = &self.file;
        f.seek(SeekFrom::Start(0)).map_err(|e| err!(Wal, "seek {}: {e}", self.path.display()))?;
        let mut v = Vec::new();
        f.read_to_end(&mut v).map_err(|e| err!(Wal, "read {}: {e}", self.path.display()))?;
        let _ = f.seek(SeekFrom::End(0));
        Ok(v)
    }
    fn truncate_to(&mut self, len: usize) -> Result<()> {
        self.file.set_len(len as u64).map_err(|e| err!(Wal, "truncate: {e}"))?;
        self.file.sync_all().map_err(|e| err!(Wal, "fsync: {e}"))
    }
    fn supports_head(&self) -> bool {
        true
    }
    fn read_head(&self) -> Result<Option<Vec<u8>>> {
        match std::fs::read(&self.head_path) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(err!(Wal, "read head: {e}")),
        }
    }
    fn write_head(&mut self, head: &[u8]) -> Result<()> {
        let hp = &self.head_path;
        let mut tmp = hp.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let mut f = File::create(&tmp).map_err(|e| err!(Wal, "head: {e}"))?;
        f.write_all(head).and_then(|_| f.sync_all()).map_err(|e| err!(Wal, "head: {e}"))?;
        std::fs::rename(&tmp, hp).map_err(|e| err!(Wal, "head rename: {e}"))?;
        fsync_dir(hp)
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
