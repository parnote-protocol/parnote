// SPDX-License-Identifier: MIT OR Apache-2.0
//! Platform boundary. The protocol core never touches the file system, the
//! network, the clock or the OS random source directly; it goes through these
//! traits. `native` (default) provides host implementations; a `wasm32`
//! embedder supplies its own (IndexedDB WAL, `fetch` transport, `Date.now()` /
//! `performance.now()`, `crypto.getRandomValues`).

#[cfg(feature = "native")]
pub mod native;

use alloc::{string::String, vec::Vec};
use core::future::Future;

pub use rand_core::{CryptoRng, RngCore};

use crate::error::Result;

/// Wall clock and monotonic clock.
pub trait Clock {
    /// Device UTC, unix seconds. Only ever used as a veto (`SDK_CLOCK_SKEW_MAX`).
    fn device_utc(&self) -> i64;
    /// Monotonic milliseconds since an arbitrary process-local origin. Never
    /// persisted: after a restart a fresh timer starts (Section 6.4 item 2).
    fn monotonic_ms(&self) -> u64;
}

/// Append-only durable byte log for the write-ahead log.
pub trait WalStorage {
    /// Appends bytes at the end of the log (not yet durable).
    fn append(&mut self, bytes: &[u8]) -> Result<()>;
    /// Makes every appended byte durable (`fsync`). Only after this returns
    /// may the caller act on the record.
    fn sync(&mut self) -> Result<()>;
    /// The whole durable log.
    fn read_all(&self) -> Result<Vec<u8>>;
    /// Durably truncates the log to `len` bytes (drops a torn final frame).
    fn truncate_to(&mut self, len: usize) -> Result<()>;
    /// `true` when this storage keeps a head commitment outside the log
    /// (anti-rollback, `crate::wal`). Platform secure storage (Keychain,
    /// Keystore) or a second `fsync`ed file outside device backups is the
    /// intended home; a storage that returns `false` gets no rollback
    /// detection.
    fn supports_head(&self) -> bool {
        false
    }
    /// The last committed head (`crate::wal::HEAD_LEN` bytes), if any.
    fn read_head(&self) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Durably replaces the head commitment.
    fn write_head(&mut self, head: &[u8]) -> Result<()> {
        let _ = head;
        Ok(())
    }
}

/// An HTTP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    /// `Retry-After` seconds, if the server sent one.
    pub retry_after_s: Option<u64>,
    pub body: Vec<u8>,
}

/// Transport-level failure classes the router reacts to.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportError {
    Timeout,
    Connect(String),
    ResponseTooLarge,
    Other(String),
}

/// HTTP POST transport for JSON-RPC.
pub trait HttpTransport {
    fn post(&self, url: &str, body: &[u8]) -> impl Future<Output = core::result::Result<HttpResponse, TransportError>>;
}

/// One WebSocket subscription stream (account or signature notifications).
pub trait WsSubscription {
    /// Next notification payload; `None` when the stream closed.
    fn next(&mut self) -> impl Future<Output = Option<Vec<u8>>>;
}

/// WebSocket connector. Many providers accept WSS connections but do not
/// serve subscriptions (observed on the Parnote devnet gateway), so the
/// router treats every WSS failure as "fall back to HTTP polling".
pub trait WsConnector {
    type Sub: WsSubscription;
    fn subscribe(
        &self,
        url: &str,
        request: &[u8],
    ) -> impl Future<Output = core::result::Result<Self::Sub, TransportError>>;
}

/// Pluggable randomness: every key, nonce, salt and jitter draw requires a
/// `CryptoRng` bound so callers cannot pass a non-cryptographic generator.
pub trait SdkRng: RngCore + CryptoRng {}
impl<T: RngCore + CryptoRng> SdkRng for T {}

/// In-memory WAL storage with crash injection, for tests and embedders that
/// persist elsewhere. `durable` is what survives a crash.
#[derive(Clone, Debug, Default)]
pub struct MemWal {
    pub durable: Vec<u8>,
    pub pending: Vec<u8>,
    /// Fault plan: fail the `n`-th append (0-based) if set.
    pub fail_append_at: Option<usize>,
    /// Fault plan: fail the `n`-th sync (0-based) if set.
    pub fail_sync_at: Option<usize>,
    pub appends: usize,
    pub syncs: usize,
    /// Head commitment kept "outside" the log; it survives crashes (it models
    /// platform secure storage). `head_enabled` turns head support on.
    pub head: Option<Vec<u8>>,
    pub head_enabled: bool,
}

impl MemWal {
    /// A `MemWal` with head commitments enabled.
    pub fn with_head() -> Self {
        MemWal { head_enabled: true, ..Default::default() }
    }

    /// Simulates a crash: pending (unsynced) bytes are lost.
    pub fn crash(&mut self) {
        self.pending.clear();
    }

    /// Simulates a torn write: `n` bytes of the pending tail reach the disk.
    pub fn crash_torn(&mut self, n: usize) {
        let n = n.min(self.pending.len());
        self.durable.extend_from_slice(&self.pending[..n]);
        self.pending.clear();
    }
}

impl WalStorage for MemWal {
    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        let i = self.appends;
        self.appends += 1;
        if self.fail_append_at == Some(i) {
            return Err(crate::error::Error::Wal("injected append failure".into()));
        }
        self.pending.extend_from_slice(bytes);
        Ok(())
    }

    fn sync(&mut self) -> Result<()> {
        let i = self.syncs;
        self.syncs += 1;
        if self.fail_sync_at == Some(i) {
            return Err(crate::error::Error::Wal("injected fsync failure".into()));
        }
        let p = core::mem::take(&mut self.pending);
        self.durable.extend(p);
        Ok(())
    }

    fn read_all(&self) -> Result<Vec<u8>> {
        Ok(self.durable.clone())
    }

    fn truncate_to(&mut self, len: usize) -> Result<()> {
        self.durable.truncate(len);
        self.pending.clear();
        Ok(())
    }

    fn supports_head(&self) -> bool {
        self.head_enabled
    }

    fn read_head(&self) -> Result<Option<Vec<u8>>> {
        Ok(if self.head_enabled { self.head.clone() } else { None })
    }

    fn write_head(&mut self, head: &[u8]) -> Result<()> {
        if self.head_enabled {
            self.head = Some(head.to_vec());
        }
        Ok(())
    }
}

/// A manual clock for tests and deterministic simulation.
#[derive(Clone, Debug, Default)]
pub struct ManualClock {
    pub utc: core::cell::Cell<i64>,
    pub mono_ms: core::cell::Cell<u64>,
}

impl ManualClock {
    pub fn new(utc: i64) -> Self {
        ManualClock { utc: core::cell::Cell::new(utc), mono_ms: core::cell::Cell::new(0) }
    }

    pub fn advance(&self, secs: i64) {
        self.utc.set(self.utc.get() + secs);
        self.mono_ms.set(self.mono_ms.get() + (secs.max(0) as u64) * 1000);
    }
}

impl Clock for ManualClock {
    fn device_utc(&self) -> i64 {
        self.utc.get()
    }
    fn monotonic_ms(&self) -> u64 {
        self.mono_ms.get()
    }
}

#[cfg(not(target_arch = "wasm32"))]
/// Minimal single-threaded executor for the SDK's futures (native callers and
/// tests). Futures that never return `Pending` complete in one poll; a future
/// that does return `Pending` is re-polled after its waker fires.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    use std::{
        sync::{Arc, Condvar, Mutex},
        task::{Context, Poll, Wake, Waker},
    };
    struct Signal(Mutex<bool>, Condvar);
    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            *self.0.lock().expect("signal") = true;
            self.1.notify_one();
        }
    }
    let sig = Arc::new(Signal(Mutex::new(false), Condvar::new()));
    let waker = Waker::from(sig.clone());
    let mut cx = Context::from_waker(&waker);
    let mut fut = core::pin::pin!(fut);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        let mut woke = sig.0.lock().expect("signal");
        while !*woke {
            woke = sig.1.wait(woke).expect("signal");
        }
        *woke = false;
    }
}
