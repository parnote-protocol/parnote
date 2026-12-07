// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host implementations of the platform traits (`native` feature).

use alloc::{string::String, vec::Vec};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub use rand_core::OsRng;

use crate::{
    error::{Result, err, scrub_url_in_err},
    platform::{Clock, HttpResponse, HttpTransport, TransportError, WalStorage},
};

/// Maximum HTTP response body size (32 MiB) accepted by [`UreqTransport`].
pub const MAX_RESP_BYTES: usize = 32 * 1024 * 1024;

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

fn canonical_or_normalized(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
        let dir = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
        if let Ok(cp) = std::fs::canonicalize(dir) {
            return cp.join(name);
        }
    }
    p.to_path_buf()
}

fn open_private_wal_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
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
        if path == head_path || canonical_or_normalized(&path) == canonical_or_normalized(&head_path) {
            return Err(err!(Wal, "WAL path and head_path must be distinct"));
        }
        let existed = path.exists();
        let file = open_private_wal_file(&path).map_err(|e| err!(Wal, "open {}: {e}", path.display()))?;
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
        let mut f = create_private_file(&tmp).map_err(|e| err!(Wal, "head: {e}"))?;
        f.write_all(head).and_then(|_| f.sync_all()).map_err(|e| err!(Wal, "head: {e}"))?;
        std::fs::rename(&tmp, hp).map_err(|e| err!(Wal, "head rename: {e}"))?;
        fsync_dir(hp)
    }
}

/// Returns `true` only if `ip` is globally routable (rejecting loopback,
/// RFC1918, CGNAT `100.64.0.0/10`, link-local, documentation, benchmark,
/// multicast, reserved, unspecified, ULA `fc00::/7`, `fe80::/10`, and
/// non-public IPv4-mapped IPv6 addresses, `Carbon S2 H-03`).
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

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let segs = ip.segments();
    // Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052): check embedded IPv4.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded =
            Ipv4Addr::new((segs[6] >> 8) as u8, (segs[6] & 0xff) as u8, (segs[7] >> 8) as u8, (segs[7] & 0xff) as u8);
        return is_public_ipv4(embedded);
    }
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
/// (prevents DNS-rebinding SSRF, `Carbon S2 H-03`).
#[derive(Clone, Copy, Debug)]
pub struct PublicIpResolver {
    pub allow_private: bool,
}

impl ureq::Resolver for PublicIpResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
        if !self.allow_private {
            for a in &addrs {
                if !is_public_ip(a.ip()) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        alloc::format!(
                            "resolved non-public IP {} forbidden when allow_private_urls is false",
                            a.ip()
                        ),
                    ));
                }
            }
        }
        Ok(addrs)
    }
}

/// Blocking HTTPS transport (rustls), hardened with `.redirects(0)`,
/// [`PublicIpResolver`] anti-DNS-rebinding, hard [`MAX_RESP_BYTES`] cap, and
/// URL credential/query scrubbing (`Carbon S2 H-03`, `Fable S2 L-2, L-8`).
#[derive(Debug)]
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    /// Creates a hardened transport rejecting redirects and non-public IPs.
    pub fn new(timeout: Duration) -> Self {
        Self::with_timeout(timeout, false)
    }

    /// Creates a transport with explicit `allow_private` policy (set `true`
    /// only for operator-configured local/private RPCs or local tests).
    pub fn with_timeout(timeout: Duration, allow_private: bool) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .resolver(PublicIpResolver { allow_private })
            .user_agent("parnote-sdk/3")
            .build();
        UreqTransport { agent }
    }

    /// Creates a transport whose connect-time DNS policy is the caller-supplied
    /// `resolver` (for example an authority-scoped resolver that permits
    /// loopback only for a local wallet-rpc and enforces [`is_public_ip`] on
    /// every resolved address of remote daemons). Redirects stay disabled.
    pub fn with_resolver(timeout: Duration, resolver: impl ureq::Resolver + 'static) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .resolver(resolver)
            .user_agent("parnote-sdk/3")
            .build();
        UreqTransport { agent }
    }
}

impl HttpTransport for UreqTransport {
    async fn post(&self, url: &str, body: &[u8]) -> core::result::Result<HttpResponse, TransportError> {
        let r = self.agent.post(url).set("Content-Type", "application/json").send_bytes(body);
        let resp = match r {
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
            .take((MAX_RESP_BYTES + 1) as u64)
            .read_to_end(&mut body)
            .map_err(|e| TransportError::Other(scrub_url_in_err(e.to_string(), url)))?;
        if body.len() > MAX_RESP_BYTES {
            return Err(TransportError::ResponseTooLarge);
        }
        Ok(HttpResponse { status, retry_after_s, body })
    }
}
