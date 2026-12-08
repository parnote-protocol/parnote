// SPDX-License-Identifier: AGPL-3.0-or-later
//! Strict fail-closed Tor transport (WP3).
//!
//! All swap network traffic of walletd leaves through [`NetMonitor::connect`],
//! the only outbound path in the crate:
//!
//! - It refuses with `E_TOR_DOWN` unless the state machine is `READY`, before
//!   the transport is touched. There is no clear-net fallback: walletd has no
//!   code that opens a TCP or UDP socket of its own (a source scan in the
//!   crate tests enforces that), and without the `tor-arti` feature it has no
//!   transport at all and stays `BLOCKED`.
//! - It accepts only v3 onion service hosts (`<56 base32>.onion`): maker
//!   endpoints are onion services, so traffic never even reaches an exit.
//! - [`NetMonitor::connect_endpoint`] adds one Devnet-only exception: with
//!   `--allow-devnet-https-over-tor` (refused unless the network is Devnet),
//!   an `https://<dns name>` endpoint is reached through a Tor exit and
//!   wrapped in TLS (rustls, web PKI roots). The stream still comes only from
//!   the Tor transport, the name is resolved by the exit, and plaintext to a
//!   clear-net name is never possible.
//!
//! State machine (`TorStateMachine`): `BOOTSTRAPPING -> READY` when the
//! transport is ready for traffic; any loss of readiness while `READY` is
//! `BLOCKED` (never a silent fall back to `BOOTSTRAPPING`); recovery from
//! `BLOCKED` always passes through `BOOTSTRAPPING` before `READY`. Every
//! transition is pushed to subscribers as `net.state`.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::clock::Clock;
use crate::endpoint::{Endpoint, Scheme, is_dns_hostname};
use crate::error::{ErrorCode, WireError};

/// The state shown by the Tor pill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorState {
    Bootstrapping,
    Ready,
    Blocked,
}

impl TorState {
    pub const fn as_str(self) -> &'static str {
        match self {
            TorState::Bootstrapping => "BOOTSTRAPPING",
            TorState::Ready => "READY",
            TorState::Blocked => "BLOCKED",
        }
    }
}

/// What a transport reports about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawStatus {
    Bootstrapping,
    Ready,
    Blocked,
}

/// One state change with a stable reason token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub state: TorState,
    pub reason: &'static str,
}

/// Pure transition rules.
#[derive(Debug, Clone)]
pub struct TorStateMachine {
    state: TorState,
}

impl TorStateMachine {
    /// With a transport: starts `BOOTSTRAPPING`.
    pub fn with_transport() -> Self {
        TorStateMachine { state: TorState::Bootstrapping }
    }

    /// Without a transport: `BLOCKED` forever.
    pub fn without_transport() -> Self {
        TorStateMachine { state: TorState::Blocked }
    }

    pub fn state(&self) -> TorState {
        self.state
    }

    /// Applies one raw report; returns the transitions it causes, in order.
    pub fn observe(&mut self, raw: RawStatus) -> Vec<Transition> {
        use RawStatus as R;
        use TorState as S;
        let out: Vec<Transition> = match (self.state, raw) {
            (S::Bootstrapping, R::Bootstrapping) | (S::Ready, R::Ready) | (S::Blocked, R::Blocked) => vec![],
            (S::Bootstrapping, R::Ready) => vec![Transition { state: S::Ready, reason: "bootstrapped" }],
            (S::Bootstrapping, R::Blocked) => vec![Transition { state: S::Blocked, reason: "bootstrap_blocked" }],
            (S::Ready, R::Bootstrapping) => vec![Transition { state: S::Blocked, reason: "readiness_lost" }],
            (S::Ready, R::Blocked) => vec![Transition { state: S::Blocked, reason: "transport_lost" }],
            (S::Blocked, R::Bootstrapping) => vec![Transition { state: S::Bootstrapping, reason: "recovering" }],
            (S::Blocked, R::Ready) => vec![
                Transition { state: S::Bootstrapping, reason: "recovering" },
                Transition { state: S::Ready, reason: "bootstrapped" },
            ],
        };
        if let Some(last) = out.last() {
            self.state = last.state;
        }
        out
    }
}

/// A connected byte stream through Tor.
pub trait ByteStream: Read + Write + Send {}
impl<T: Read + Write + Send> ByteStream for T {}

/// Callback through which a transport reports its status.
pub type StatusSink = Arc<dyn Fn(RawStatus) + Send + Sync>;

/// A Tor implementation. Implementations must never open a clear-net
/// connection to the target: `connect` either reaches it through Tor or fails.
pub trait TorTransport: Send + Sync + core::fmt::Debug {
    /// Starts bootstrapping; reports every status change through `sink`.
    fn start(&self, sink: StatusSink);
    /// Opens a stream to `host:port` through Tor.
    fn connect(&self, host: &str, port: u16) -> io::Result<Box<dyn ByteStream>>;
    fn name(&self) -> &'static str;
}

/// A point-in-time view, as pushed in `net.state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetSnapshot {
    pub state: TorState,
    /// Increments on every transition (gap-free, starts at `0`).
    pub seq: u64,
    pub since_ms: u64,
    pub reason: &'static str,
    pub transport: &'static str,
}

impl NetSnapshot {
    pub fn to_json(&self) -> Value {
        json!({
            "tor": self.state.as_str(),
            "seq": self.seq,
            "since_ms": self.since_ms,
            "reason": self.reason,
            "transport": self.transport,
            "mode": "strict_fail_closed",
        })
    }
}

type Listener = Box<dyn Fn(&NetSnapshot) + Send + Sync>;

/// Which endpoints the gate may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetPolicy {
    /// v3 onion services only (always the case on Mainnet).
    #[default]
    OnionOnly,
    /// Onion services, plus `https://<dns name>` through a Tor exit (Devnet,
    /// `--allow-devnet-https-over-tor`).
    DevnetHttpsOverTor,
}

impl NetPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            NetPolicy::OnionOnly => "onion_only",
            NetPolicy::DevnetHttpsOverTor => "devnet_https_over_tor",
        }
    }

    pub const fn allows_https(self) -> bool {
        matches!(self, NetPolicy::DevnetHttpsOverTor)
    }
}

/// Wraps a Tor stream in TLS for `server_name`. Injectable so tests can
/// check routing and SNI without a handshake.
pub trait TlsWrap: Send + Sync + core::fmt::Debug {
    fn wrap(&self, server_name: &str, stream: Box<dyn ByteStream>) -> io::Result<Box<dyn ByteStream>>;
}

/// rustls with the `ring` provider and the Mozilla web PKI roots.
#[derive(Debug, Default, Clone, Copy)]
pub struct RustlsWrap;

impl TlsWrap for RustlsWrap {
    fn wrap(&self, server_name: &str, stream: Box<dyn ByteStream>) -> io::Result<Box<dyn ByteStream>> {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        // rustls 0.23.48 deprecates the ring provider only for lacking
        // post-quantum key exchange. ring is already the crypto backend of
        // the graph (arti, rustls-webpki); aws-lc-rs would add a C build.
        // This path serves Devnet only (`--allow-devnet-https-over-tor`).
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(server_name.to_owned())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(io::Error::other)?;
        Ok(Box::new(rustls::StreamOwned::new(conn, stream)))
    }
}

/// Why [`NetMonitor::connect_endpoint`] did not return a stream.
#[derive(Debug, Clone, PartialEq)]
pub enum NetError {
    /// Refused by the gate before or instead of any traffic (`E_TOR_DOWN`,
    /// `E_BOUNDS`); pass it through unchanged.
    Refused(WireError),
    /// Tor is `READY` but the transport failed to reach the target; the
    /// caller maps this to its own code (`E_MAKER_UNREACHABLE`,
    /// `E_NODE_UNREACHABLE`). The value is a stable reason token.
    Unreachable(String),
}

struct NetInner {
    sm: TorStateMachine,
    snap: NetSnapshot,
}

/// Owns the Tor state machine and the one outbound gate.
pub struct NetMonitor {
    inner: Mutex<NetInner>,
    transport: Option<Arc<dyn TorTransport>>,
    listeners: Mutex<Vec<Listener>>,
    clock: Arc<dyn Clock>,
    policy: NetPolicy,
    tls: Arc<dyn TlsWrap>,
}

impl core::fmt::Debug for NetMonitor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NetMonitor").field("snapshot", &self.snapshot()).finish_non_exhaustive()
    }
}

impl NetMonitor {
    /// An onion-only gate.
    pub fn new(transport: Option<Arc<dyn TorTransport>>, clock: Arc<dyn Clock>) -> Arc<Self> {
        Self::with_policy(transport, clock, NetPolicy::OnionOnly, Arc::new(RustlsWrap))
    }

    /// A gate with an explicit endpoint policy and TLS wrapper. The caller
    /// guarantees [`NetPolicy::DevnetHttpsOverTor`] is only used on Devnet
    /// (`main.rs` refuses it otherwise).
    pub fn with_policy(
        transport: Option<Arc<dyn TorTransport>>,
        clock: Arc<dyn Clock>,
        policy: NetPolicy,
        tls: Arc<dyn TlsWrap>,
    ) -> Arc<Self> {
        let (sm, reason, name) = match &transport {
            Some(t) => (TorStateMachine::with_transport(), "starting", t.name()),
            None => (TorStateMachine::without_transport(), "no_transport", "none"),
        };
        let snap = NetSnapshot { state: sm.state(), seq: 0, since_ms: clock.now_ms(), reason, transport: name };
        Arc::new(NetMonitor {
            inner: Mutex::new(NetInner { sm, snap }),
            transport,
            listeners: Mutex::new(vec![]),
            clock,
            policy,
            tls,
        })
    }

    pub fn policy(&self) -> NetPolicy {
        self.policy
    }

    /// Starts the transport, wiring its reports into the state machine.
    pub fn start(self: &Arc<Self>) {
        if let Some(t) = &self.transport {
            let me = Arc::downgrade(self);
            t.start(Arc::new(move |raw| {
                if let Some(m) = me.upgrade() {
                    m.observe(raw);
                }
            }));
        }
    }

    /// Registers a transition listener (the push hub).
    pub fn on_change(&self, f: impl Fn(&NetSnapshot) + Send + Sync + 'static) {
        lock(&self.listeners).push(Box::new(f));
    }

    /// Applies a raw transport report.
    pub fn observe(&self, raw: RawStatus) {
        let changed: Vec<NetSnapshot> = {
            let mut g = lock(&self.inner);
            let ts = g.sm.observe(raw);
            let now = self.clock.now_ms();
            ts.into_iter()
                .map(|t| {
                    g.snap.state = t.state;
                    g.snap.seq += 1;
                    g.snap.since_ms = now;
                    g.snap.reason = t.reason;
                    g.snap.clone()
                })
                .collect()
        };
        if changed.is_empty() {
            return;
        }
        let ls = lock(&self.listeners);
        for s in &changed {
            for l in ls.iter() {
                l(s);
            }
        }
    }

    pub fn snapshot(&self) -> NetSnapshot {
        lock(&self.inner).snap.clone()
    }

    pub fn is_ready(&self) -> bool {
        self.snapshot().state == TorState::Ready
    }

    /// `E_TOR_DOWN` unless `READY`.
    pub fn require_ready(&self) -> Result<(), WireError> {
        let s = self.snapshot();
        if s.state == TorState::Ready { Ok(()) } else { Err(tor_down(&s)) }
    }

    /// The onion-only outbound path: plaintext inside an onion circuit.
    pub fn connect(&self, host: &str, port: u16) -> Result<Box<dyn ByteStream>, WireError> {
        self.require_ready()?;
        if !is_v3_onion(host) {
            return Err(WireError::bounds("host", "not_v3_onion", "<56 base32>.onion"));
        }
        if port == 0 {
            return Err(WireError::bounds("port", "zero", 1u64));
        }
        self.open(host, port).map_err(|e| match e {
            NetError::Refused(w) => w,
            NetError::Unreachable(r) => WireError::new(ErrorCode::MakerUnreachable).with("reason", r),
        })
    }

    /// Opens a stream to a validated [`Endpoint`]: onion endpoints as
    /// [`NetMonitor::connect`] does, `https` endpoints only under
    /// [`NetPolicy::DevnetHttpsOverTor`], through the Tor transport, then TLS.
    /// Static checks come first, then Tor `READY`, then the transport.
    pub fn connect_endpoint(&self, ep: &Endpoint) -> Result<Box<dyn ByteStream>, NetError> {
        if ep.port == 0 {
            return Err(NetError::Refused(WireError::bounds("port", "zero", 1u64)));
        }
        match ep.scheme {
            Scheme::OnionHttp => {
                if !is_v3_onion(&ep.host) {
                    return Err(NetError::Refused(WireError::bounds("host", "not_v3_onion", "<56 base32>.onion")));
                }
                self.require_ready().map_err(NetError::Refused)?;
                self.open(&ep.host, ep.port)
            }
            Scheme::Https => {
                if !self.policy.allows_https() {
                    return Err(NetError::Refused(WireError::bounds(
                        "host",
                        "clearnet_https_not_allowed",
                        "<56 base32>.onion",
                    )));
                }
                if !is_dns_hostname(&ep.host) {
                    return Err(NetError::Refused(WireError::bounds("host", "not_dns_hostname", "public DNS name")));
                }
                self.require_ready().map_err(NetError::Refused)?;
                let s = self.open(&ep.host, ep.port)?;
                self.tls.wrap(&ep.host, s).map_err(|e| NetError::Unreachable(format!("tls_{:?}", e.kind())))
            }
        }
    }

    /// The one place a stream is obtained from the transport.
    fn open(&self, host: &str, port: u16) -> Result<Box<dyn ByteStream>, NetError> {
        self.require_ready().map_err(NetError::Refused)?;
        let t = match &self.transport {
            Some(t) => t,
            None => return Err(NetError::Refused(tor_down(&self.snapshot()))),
        };
        match t.connect(host, port) {
            Ok(s) => Ok(s),
            Err(e) => {
                let s = self.snapshot();
                if s.state != TorState::Ready {
                    Err(NetError::Refused(tor_down(&s)))
                } else {
                    Err(NetError::Unreachable(format!("{:?}", e.kind())))
                }
            }
        }
    }
}

fn tor_down(s: &NetSnapshot) -> WireError {
    WireError::new(ErrorCode::TorDown).with("tor", s.state.as_str()).with("reason", s.reason)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A panicked holder cannot leave these structures half-updated in a way
    // that matters for safety (every update is a single assignment block).
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// `<56 lowercase base32 characters>.onion`, the v3 onion service form.
pub fn is_v3_onion(host: &str) -> bool {
    match host.strip_suffix(".onion") {
        Some(label) => label.len() == 56 && label.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)),
        None => false,
    }
}

/// The in-process `arti` client.
#[cfg(feature = "tor-arti")]
pub mod arti {
    use std::io::{self, Read, Write};
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
    use arti_client::{BootstrapBehavior, DataStream, StreamPrefs, TorClient};
    use futures::StreamExt;
    use futures::io::{AsyncReadExt, AsyncWriteExt};
    use tor_rtcompat::PreferredRuntime;

    use super::{ByteStream, RawStatus, StatusSink, TorTransport};

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
    const IO_TIMEOUT: Duration = Duration::from_secs(60);

    /// Maps an `arti` bootstrap status onto the raw status.
    pub fn map_status(ready_for_traffic: bool, blocked: bool) -> RawStatus {
        if blocked {
            RawStatus::Blocked
        } else if ready_for_traffic {
            RawStatus::Ready
        } else {
            RawStatus::Bootstrapping
        }
    }

    pub struct ArtiTransport {
        rt: tokio::runtime::Runtime,
        client: OnceLock<Arc<TorClient<PreferredRuntime>>>,
        state_dir: PathBuf,
        cache_dir: PathBuf,
    }

    impl core::fmt::Debug for ArtiTransport {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ArtiTransport").field("state_dir", &self.state_dir).finish_non_exhaustive()
        }
    }

    impl ArtiTransport {
        pub fn new(state_dir: PathBuf, cache_dir: PathBuf) -> io::Result<Self> {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("walletd-arti")
                .enable_all()
                .build()?;
            Ok(ArtiTransport { rt, client: OnceLock::new(), state_dir, cache_dir })
        }
    }

    impl TorTransport for ArtiTransport {
        fn start(&self, sink: StatusSink) {
            sink(RawStatus::Bootstrapping);
            let _guard = self.rt.enter();
            let cfg = match TorClientConfigBuilder::from_directories(&self.state_dir, &self.cache_dir).build() {
                Ok(c) => c,
                Err(_) => return sink(RawStatus::Blocked),
            };
            let client = match TorClient::builder()
                .config(cfg)
                .bootstrap_behavior(BootstrapBehavior::Manual)
                .create_unbootstrapped()
            {
                Ok(c) => c,
                Err(_) => return sink(RawStatus::Blocked),
            };
            let _ = self.client.set(client.clone());
            let events_sink = sink.clone();
            let mut events = client.bootstrap_events();
            self.rt.spawn(async move {
                while let Some(st) = events.next().await {
                    events_sink(map_status(st.ready_for_traffic(), st.blocked().is_some()));
                }
                // The status stream only ends when the client is gone.
                events_sink(RawStatus::Blocked);
            });
            self.rt.spawn(async move {
                if client.bootstrap().await.is_err() {
                    sink(RawStatus::Blocked);
                }
            });
        }

        fn connect(&self, host: &str, port: u16) -> io::Result<Box<dyn ByteStream>> {
            let client =
                self.client.get().ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "arti not started"))?;
            let mut prefs = StreamPrefs::new();
            prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
            let target = (host.to_owned(), port);
            let fut = client.connect_with_prefs(target, &prefs);
            let ds = self
                .rt
                .block_on(async { tokio::time::timeout(CONNECT_TIMEOUT, fut).await })
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tor connect timed out"))?
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(Box::new(BlockingStream { ds, handle: self.rt.handle().clone() }))
        }

        fn name(&self) -> &'static str {
            "arti"
        }
    }

    /// Blocking `Read`/`Write` over an `arti` stream, for walletd's
    /// thread-per-connection callers.
    struct BlockingStream {
        ds: DataStream,
        handle: tokio::runtime::Handle,
    }

    impl Read for BlockingStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let ds = &mut self.ds;
            self.handle
                .block_on(async { tokio::time::timeout(IO_TIMEOUT, ds.read(buf)).await })
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tor read timed out"))?
        }
    }

    impl Write for BlockingStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let ds = &mut self.ds;
            self.handle
                .block_on(async { tokio::time::timeout(IO_TIMEOUT, ds.write(buf)).await })
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tor write timed out"))?
        }

        fn flush(&mut self) -> io::Result<()> {
            let ds = &mut self.ds;
            self.handle
                .block_on(async { tokio::time::timeout(IO_TIMEOUT, ds.flush()).await })
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tor flush timed out"))?
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn bootstrap_status_mapping_is_fail_closed() {
            assert_eq!(map_status(false, false), RawStatus::Bootstrapping);
            assert_eq!(map_status(true, false), RawStatus::Ready);
            // A blockage wins even when arti still claims readiness.
            assert_eq!(map_status(true, true), RawStatus::Blocked);
            assert_eq!(map_status(false, true), RawStatus::Blocked);
        }

        #[test]
        fn connect_before_start_fails_without_any_socket() {
            let t = tempfile::tempdir().unwrap();
            let a = ArtiTransport::new(t.path().join("s"), t.path().join("c")).unwrap();
            assert_eq!(a.connect("x.onion", 80).err().unwrap().kind(), io::ErrorKind::NotConnected);
        }
    }
}

/// Deterministic in-memory transport for tests: counts every connect the
/// gate lets through and serves canned responses.
#[cfg(test)]
pub mod mock {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    pub struct MockTor {
        sink: Mutex<Option<StatusSink>>,
        pub connects: AtomicUsize,
        /// Bytes each stream will answer with.
        pub response: Mutex<Vec<u8>>,
        /// Everything written by callers, per stream.
        pub written: Arc<Mutex<Vec<Vec<u8>>>>,
        pub fail_connect: std::sync::atomic::AtomicBool,
        /// Per-host answers, preferred over `response`.
        pub by_host: Mutex<std::collections::HashMap<String, Vec<u8>>>,
        /// Hosts whose connect fails.
        pub fail_hosts: Mutex<std::collections::HashSet<String>>,
        /// Every `host:port` the gate let through, in order.
        pub targets: Mutex<Vec<(String, u16)>>,
    }

    impl core::fmt::Debug for MockTor {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("MockTor").field("connects", &self.connects).finish_non_exhaustive()
        }
    }

    impl MockTor {
        pub fn report(&self, raw: RawStatus) {
            let s = self.sink.lock().unwrap().clone();
            if let Some(s) = s {
                s(raw);
            }
        }

        pub fn connect_count(&self) -> usize {
            self.connects.load(Ordering::SeqCst)
        }
    }

    #[derive(Debug)]
    pub struct MockStream {
        rd: io::Cursor<Vec<u8>>,
        idx: usize,
        written: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.rd.read(buf)
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.lock().unwrap()[self.idx].extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl TorTransport for MockTor {
        fn start(&self, sink: StatusSink) {
            *self.sink.lock().unwrap() = Some(sink);
        }

        fn connect(&self, host: &str, port: u16) -> io::Result<Box<dyn ByteStream>> {
            self.connects.fetch_add(1, Ordering::SeqCst);
            self.targets.lock().unwrap().push((host.to_owned(), port));
            if self.fail_connect.load(Ordering::SeqCst) || self.fail_hosts.lock().unwrap().contains(host) {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "mock refused"));
            }
            let answer = match self.by_host.lock().unwrap().get(host) {
                Some(b) => b.clone(),
                None => self.response.lock().unwrap().clone(),
            };
            let mut w = self.written.lock().unwrap();
            w.push(Vec::new());
            Ok(Box::new(MockStream { rd: io::Cursor::new(answer), idx: w.len() - 1, written: self.written.clone() }))
        }

        fn name(&self) -> &'static str {
            "mock"
        }
    }

    /// Records the SNI of every wrap and passes the stream through.
    #[derive(Debug, Default)]
    pub struct RecordingTls {
        pub names: Mutex<Vec<String>>,
    }

    impl TlsWrap for RecordingTls {
        fn wrap(&self, server_name: &str, stream: Box<dyn ByteStream>) -> io::Result<Box<dyn ByteStream>> {
            self.names.lock().unwrap().push(server_name.to_owned());
            Ok(stream)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::MockTor;
    use super::*;
    use crate::clock::ManualClock;

    pub const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    #[test]
    fn transitions_are_strict() {
        use RawStatus as R;
        use TorState as S;
        let mut sm = TorStateMachine::with_transport();
        assert_eq!(sm.state(), S::Bootstrapping);
        assert!(sm.observe(R::Bootstrapping).is_empty());
        assert_eq!(sm.observe(R::Ready), vec![Transition { state: S::Ready, reason: "bootstrapped" }]);
        assert!(sm.observe(R::Ready).is_empty());
        // Losing readiness while READY is BLOCKED, never BOOTSTRAPPING.
        assert_eq!(sm.observe(R::Bootstrapping), vec![Transition { state: S::Blocked, reason: "readiness_lost" }]);
        // Recovery always passes through BOOTSTRAPPING.
        let ts = sm.observe(R::Ready);
        assert_eq!(ts.iter().map(|t| t.state).collect::<Vec<_>>(), vec![S::Bootstrapping, S::Ready]);
        assert_eq!(sm.observe(R::Blocked)[0], Transition { state: S::Blocked, reason: "transport_lost" });
        assert_eq!(sm.observe(R::Bootstrapping)[0].state, S::Bootstrapping);
        assert_eq!(sm.observe(R::Blocked)[0], Transition { state: S::Blocked, reason: "bootstrap_blocked" });
    }

    #[test]
    fn exhaustive_transition_table_never_reaches_ready_from_blocked_directly() {
        use RawStatus as R;
        for start in [R::Bootstrapping, R::Ready, R::Blocked] {
            for raw in [R::Bootstrapping, R::Ready, R::Blocked] {
                let mut sm = TorStateMachine::with_transport();
                sm.observe(start);
                let before = sm.state();
                let ts = sm.observe(raw);
                if before == TorState::Blocked
                    && let Some(first) = ts.first()
                {
                    assert_ne!(first.state, TorState::Ready);
                }
                if before == TorState::Ready
                    && let Some(first) = ts.first()
                {
                    assert_eq!(first.state, TorState::Blocked);
                }
            }
        }
    }

    #[test]
    fn no_transport_is_blocked_and_never_connects() {
        let m = NetMonitor::new(None, Arc::new(ManualClock::new(1)));
        m.start();
        let s = m.snapshot();
        assert_eq!((s.state, s.reason, s.transport), (TorState::Blocked, "no_transport", "none"));
        let e = m.connect(ONION, 80).err().unwrap();
        assert_eq!(e.code, ErrorCode::TorDown);
        assert_eq!(e.detail["tor"], "BLOCKED");
    }

    #[test]
    fn gate_refuses_before_touching_the_transport_unless_ready() {
        let t = Arc::new(MockTor::default());
        let m = NetMonitor::new(Some(t.clone()), Arc::new(ManualClock::new(1)));
        m.start();
        assert_eq!(m.connect(ONION, 80).err().unwrap().code, ErrorCode::TorDown);
        t.report(RawStatus::Blocked);
        assert_eq!(m.connect(ONION, 80).err().unwrap().code, ErrorCode::TorDown);
        assert_eq!(t.connect_count(), 0, "zero connection attempts while not READY");
        t.report(RawStatus::Ready);
        assert!(m.connect(ONION, 80).is_ok());
        assert_eq!(t.connect_count(), 1);
        t.report(RawStatus::Blocked);
        assert_eq!(m.connect(ONION, 80).err().unwrap().code, ErrorCode::TorDown);
        assert_eq!(t.connect_count(), 1);
    }

    #[test]
    fn gate_only_accepts_v3_onion_hosts() {
        let t = Arc::new(MockTor::default());
        let m = NetMonitor::new(Some(t.clone()), Arc::new(ManualClock::new(1)));
        m.start();
        t.report(RawStatus::Ready);
        for bad in ["example.com", "127.0.0.1", "[::1]", "abc.onion", &ONION.to_uppercase(), "localhost"] {
            assert_eq!(m.connect(bad, 80).err().unwrap().code, ErrorCode::Bounds, "{bad}");
        }
        assert_eq!(t.connect_count(), 0);
    }

    #[test]
    fn transport_failure_while_ready_is_maker_unreachable() {
        let t = Arc::new(MockTor::default());
        t.fail_connect.store(true, std::sync::atomic::Ordering::SeqCst);
        let m = NetMonitor::new(Some(t.clone()), Arc::new(ManualClock::new(1)));
        m.start();
        t.report(RawStatus::Ready);
        assert_eq!(m.connect(ONION, 80).err().unwrap().code, ErrorCode::MakerUnreachable);
    }

    #[test]
    fn listeners_get_every_transition_with_gap_free_seq() {
        let t = Arc::new(MockTor::default());
        let clock = Arc::new(ManualClock::new(10));
        let m = NetMonitor::new(Some(t.clone()), clock.clone());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        m.on_change(move |s| s2.lock().unwrap().push((s.state, s.seq, s.reason)));
        m.start();
        t.report(RawStatus::Bootstrapping);
        t.report(RawStatus::Ready);
        clock.advance(5);
        t.report(RawStatus::Blocked);
        t.report(RawStatus::Ready);
        let got = seen.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![
                (TorState::Ready, 1, "bootstrapped"),
                (TorState::Blocked, 2, "transport_lost"),
                (TorState::Bootstrapping, 3, "recovering"),
                (TorState::Ready, 4, "bootstrapped"),
            ]
        );
        assert_eq!(m.snapshot().since_ms, 15);
        assert_eq!(m.snapshot().to_json()["mode"], "strict_fail_closed");
    }

    fn https_gate(policy: NetPolicy) -> (Arc<MockTor>, Arc<super::mock::RecordingTls>, Arc<NetMonitor>) {
        let t = Arc::new(MockTor::default());
        let tls = Arc::new(super::mock::RecordingTls::default());
        let m = NetMonitor::with_policy(Some(t.clone()), Arc::new(ManualClock::new(1)), policy, tls.clone());
        m.start();
        (t, tls, m)
    }

    #[test]
    fn https_endpoints_need_the_devnet_policy_and_never_skip_the_gate() {
        let ep = Endpoint::parse_url("https://maker-api-dev.parnote.org", true).unwrap();
        // Onion-only gate: refused before touching the transport, even when READY.
        let (t, tls, m) = https_gate(NetPolicy::OnionOnly);
        t.report(RawStatus::Ready);
        match m.connect_endpoint(&ep).err().unwrap() {
            NetError::Refused(e) => {
                assert_eq!(
                    (e.code, e.detail["reason"].as_str()),
                    (ErrorCode::Bounds, Some("clearnet_https_not_allowed"))
                )
            }
            other => panic!("{other:?}"),
        }
        assert_eq!((t.connect_count(), tls.names.lock().unwrap().len()), (0, 0));
        assert_eq!(m.policy().as_str(), "onion_only");

        // Devnet gate, Tor not READY: E_TOR_DOWN and zero connects.
        let (t, tls, m) = https_gate(NetPolicy::DevnetHttpsOverTor);
        match m.connect_endpoint(&ep).err().unwrap() {
            NetError::Refused(e) => assert_eq!(e.code, ErrorCode::TorDown),
            other => panic!("{other:?}"),
        }
        assert_eq!(t.connect_count(), 0);

        // READY: one Tor stream to host:443, wrapped in TLS with SNI = host.
        t.report(RawStatus::Ready);
        assert!(m.connect_endpoint(&ep).is_ok());
        assert_eq!(t.targets.lock().unwrap().clone(), vec![("maker-api-dev.parnote.org".to_owned(), 443)]);
        assert_eq!(tls.names.lock().unwrap().clone(), vec!["maker-api-dev.parnote.org".to_owned()]);
        assert_eq!(m.policy().as_str(), "devnet_https_over_tor");

        // A hand-built endpoint with an IP literal is still refused.
        let bad = Endpoint { scheme: Scheme::Https, host: "127.0.0.1".into(), port: 443 };
        assert!(matches!(m.connect_endpoint(&bad), Err(NetError::Refused(e)) if e.code == ErrorCode::Bounds));
        // Plain connect stays onion only under every policy.
        assert_eq!(m.connect("maker-api-dev.parnote.org", 443).err().unwrap().code, ErrorCode::Bounds);
        assert_eq!(t.connect_count(), 1);

        // Transport failure while READY is Unreachable, for the caller to map.
        t.fail_connect.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(m.connect_endpoint(&ep), Err(NetError::Unreachable(_))));
    }

    #[test]
    fn rustls_wrapper_builds_with_web_pki_roots() {
        // No handshake happens until the first read or write.
        let s: Box<dyn ByteStream> = Box::new(io::Cursor::new(Vec::new()));
        assert!(RustlsWrap.wrap("zph-dev.parnote.org", s).is_ok());
        let s: Box<dyn ByteStream> = Box::new(io::Cursor::new(Vec::new()));
        assert!(RustlsWrap.wrap("not a name", s).is_err());
    }

    #[test]
    fn onion_syntax() {
        assert!(is_v3_onion(ONION));
        assert!(!is_v3_onion(&ONION.replace(".onion", ".onion.")));
        assert!(!is_v3_onion("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscry1.onion"));
    }
}
