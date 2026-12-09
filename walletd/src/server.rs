// SPDX-License-Identifier: AGPL-3.0-or-later
//! The local IPC server: accept loop, peer check, framed request loop and a
//! single writer per connection (responses and pushes share one queue, so
//! frames never interleave). The same loop serves the Unix socket (Linux,
//! macOS) and the Windows named pipe, through [`IpcListener`] and
//! [`IpcStream`].
//!
//! Idle connections cost no wakeups: the reader blocks on the next header.
//! Once the first header byte has arrived, the rest of the header and the
//! whole payload must follow within one wall-clock deadline
//! ([`PAYLOAD_TIMEOUT`], measured with `Instant`, every read's timeout set
//! to what is left), so a client dripping one byte at a time cannot hold a
//! connection thread longer than that.
//!
//! At most `max_conns` connections are served. When a new one arrives at
//! that limit, the connection idle the longest (between frames, never mid
//! frame, and not subscribed to pushes) is closed to make room; only when
//! no such connection exists does the new one get `E_CAPACITY` (`id` `0`)
//! and close. Idle sockets therefore cannot lock Parnote Studio out.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::daemon::{ConnCtx, Daemon, OUTBOX_DEPTH, OutFrame, frame_error_reply};
use crate::error::{ErrorCode, WireError};
use crate::frame::{self, FrameError, HEADER_LEN};
use crate::proto;
use crate::transport::{PeerError, PeerIdentity, PeerUser, authorize};

pub const PAYLOAD_TIMEOUT: Duration = Duration::from_secs(10);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_CONNS: usize = 16;

/// Structured audit log sink (one JSON object per event).
pub type LogFn = Arc<dyn Fn(Value) + Send + Sync>;

/// One accepted local connection, as the server uses it.
pub trait IpcStream: Read + Write + Send + Sync + Sized + 'static {
    /// A second handle on the same connection (the writer, the closer).
    fn try_clone_stream(&self) -> io::Result<Self>;
    /// Ends the connection for every handle: a blocked read returns.
    fn close(&self);
    /// Bounds every following read (`None`: wait for as long as it takes).
    fn set_read_deadline(&self, d: Option<Duration>) -> io::Result<()>;
    /// Bounds every following write.
    fn set_write_deadline(&self, d: Option<Duration>) -> io::Result<()>;
    /// Who is on the other end, from the operating system.
    fn peer(&self) -> Result<PeerIdentity, PeerError>;
}

/// The listening endpoint.
pub trait IpcListener: Send {
    type Stream: IpcStream;
    /// Waits for the next connection. Starts nothing for it (no thread, no
    /// read): [`Server::serve`] checks its connection capacity first, and
    /// only an admitted connection gets a thread.
    fn accept_next(&self) -> io::Result<Self::Stream>;
    /// Unblocks a pending [`IpcListener::accept_next`] (connects once to the
    /// endpoint at `path`).
    fn wake(path: &std::path::Path);
}

#[cfg(unix)]
mod unix_impl {
    use std::io;
    use std::net::Shutdown;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;

    use super::{IpcListener, IpcStream};
    use crate::transport::{PeerError, PeerIdentity, unix::peer_identity};

    impl IpcStream for UnixStream {
        fn try_clone_stream(&self) -> io::Result<Self> {
            self.try_clone()
        }
        fn close(&self) {
            let _ = self.shutdown(Shutdown::Both);
        }
        fn set_read_deadline(&self, d: Option<Duration>) -> io::Result<()> {
            self.set_read_timeout(d)
        }
        fn set_write_deadline(&self, d: Option<Duration>) -> io::Result<()> {
            self.set_write_timeout(d)
        }
        fn peer(&self) -> Result<PeerIdentity, PeerError> {
            peer_identity(self)
        }
    }

    impl IpcListener for UnixListener {
        type Stream = UnixStream;
        fn accept_next(&self) -> io::Result<UnixStream> {
            self.accept().map(|(s, _)| s)
        }
        fn wake(path: &std::path::Path) {
            let _ = UnixStream::connect(path);
        }
    }
}

/// What the accept loop knows of one live connection.
#[derive(Debug)]
struct Slot<S> {
    /// A clone of the stream, to close it when evicted.
    stream: S,
    state: Arc<SlotState>,
}

#[derive(Debug, Default)]
struct SlotState {
    /// Milliseconds since the server started, at the last frame boundary.
    last_ms: AtomicU64,
    /// Inside a frame (header begun) or handling a request.
    busy: AtomicBool,
}

type Slots<S> = Arc<Mutex<BTreeMap<u64, Slot<S>>>>;

pub struct Server<L: IpcListener> {
    listener: L,
    path: PathBuf,
    daemon: Arc<Daemon>,
    expected: PeerUser,
    max_conns: usize,
    frame_deadline: Duration,
    active: Arc<AtomicUsize>,
    next_id: AtomicU64,
    stop: Arc<AtomicBool>,
    log: LogFn,
    slots: Slots<L::Stream>,
    started: Instant,
}

impl<L: IpcListener> core::fmt::Debug for Server<L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Server").field("path", &self.path).finish_non_exhaustive()
    }
}

/// Stops a running [`Server::serve`] loop.
#[derive(Clone)]
pub struct StopHandle {
    stop: Arc<AtomicBool>,
    path: PathBuf,
    wake: fn(&std::path::Path),
}

impl core::fmt::Debug for StopHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StopHandle").field("path", &self.path).finish_non_exhaustive()
    }
}

impl StopHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblock `accept`.
        (self.wake)(&self.path);
    }
}

impl<L: IpcListener> Server<L> {
    pub fn new(listener: L, path: PathBuf, daemon: Arc<Daemon>, expected: PeerUser, log: LogFn) -> Self {
        Server {
            listener,
            path,
            daemon,
            expected,
            max_conns: MAX_CONNS,
            frame_deadline: PAYLOAD_TIMEOUT,
            active: Arc::new(AtomicUsize::new(0)),
            next_id: AtomicU64::new(1),
            stop: Arc::new(AtomicBool::new(false)),
            log,
            slots: Arc::new(Mutex::new(BTreeMap::new())),
            started: Instant::now(),
        }
    }

    pub fn with_max_conns(mut self, n: usize) -> Self {
        self.max_conns = n;
        self
    }

    /// The wall-clock budget of one frame once its first byte arrived
    /// (tests shorten it).
    pub fn with_frame_deadline(mut self, d: Duration) -> Self {
        self.frame_deadline = d;
        self
    }

    /// Closes the connection idle the longest: between frames and not
    /// subscribed. Returns its id, or `None` if every connection is busy or
    /// subscribed.
    fn evict_idle(&self) -> Option<u64> {
        let mut g = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        let victim = g
            .iter()
            .filter(|(id, s)| !s.state.busy.load(Ordering::SeqCst) && !self.daemon.hub().contains(**id))
            .min_by_key(|(_, s)| s.state.last_ms.load(Ordering::SeqCst))
            .map(|(id, _)| *id)?;
        if let Some(s) = g.remove(&victim) {
            s.stream.close();
        }
        Some(victim)
    }

    pub fn stop_handle(&self) -> StopHandle {
        StopHandle { stop: self.stop.clone(), path: self.path.clone(), wake: L::wake }
    }

    /// Accepts until stopped.
    pub fn serve(self) -> io::Result<()> {
        loop {
            let conn = self.listener.accept_next();
            if self.stop.load(Ordering::SeqCst) {
                break;
            }
            let stream = match conn {
                Ok(s) => s,
                Err(e) => {
                    (self.log)(json!({"event": "accept_error", "error": e.to_string()}));
                    continue;
                }
            };
            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            // Capacity first: nothing runs for this connection (no thread,
            // no read) until it is admitted.
            if self.active.load(Ordering::SeqCst) >= self.max_conns
                && let Some(victim) = self.evict_idle()
            {
                (self.log)(json!({"event": "conn_evicted", "conn": victim, "reason": "idle_at_capacity", "for": id}));
            } else if self.active.load(Ordering::SeqCst) >= self.max_conns {
                let e = WireError::new(ErrorCode::Capacity)
                    .with("table", "connections")
                    .with("limit", self.max_conns as u64);
                let mut s = stream;
                // Bounded on every platform (the Windows pipe included), so a
                // refused client that never reads cannot stall the accept loop.
                let _ = s.set_write_deadline(Some(WRITE_TIMEOUT));
                if let Ok(f) = frame::encode_json(&proto::err(0, &e)) {
                    let _ = s.write_all(&f);
                }
                s.close();
                (self.log)(json!({"event": "conn_refused", "conn": id, "reason": "capacity"}));
                continue;
            }
            let state = Arc::new(SlotState::default());
            state.last_ms.store(self.started.elapsed().as_millis() as u64, Ordering::SeqCst);
            match stream.try_clone_stream() {
                Ok(c) => {
                    self.slots
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(id, Slot { stream: c, state: state.clone() });
                }
                Err(_) => {
                    stream.close();
                    continue;
                }
            }
            self.active.fetch_add(1, Ordering::SeqCst);
            let (daemon, expected, log, active, slots) =
                (self.daemon.clone(), self.expected.clone(), self.log.clone(), self.active.clone(), self.slots.clone());
            let conn = ConnParams { id, frame_deadline: self.frame_deadline, state, started: self.started };
            let spawned = std::thread::Builder::new().name(format!("walletd-conn-{id}")).spawn(move || {
                handle_conn(stream, &daemon, &expected, &conn, &log);
                slots.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                active.fetch_sub(1, Ordering::SeqCst);
            });
            if spawned.is_err() {
                self.slots.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }
}

/// One connection thread's parameters.
#[derive(Debug)]
struct ConnParams {
    id: u64,
    frame_deadline: Duration,
    state: Arc<SlotState>,
    started: Instant,
}

/// Reads into `buf` until full, every read bounded by what is left of
/// `deadline` (a true wall-clock bound, not a per-read one).
fn read_full_by<S: IpcStream>(s: &mut S, buf: &mut [u8], deadline: Instant) -> Result<(), FrameError> {
    let mut got = 0;
    while got < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(FrameError::Io(io::ErrorKind::TimedOut));
        }
        s.set_read_deadline(Some(left)).map_err(|e| FrameError::Io(e.kind()))?;
        match s.read(&mut buf[got..]) {
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(FrameError::Io(e.kind())),
        }
    }
    Ok(())
}

/// Reads one frame: the first header byte without a timeout (idle is
/// free), then the rest of the header and the payload within one
/// wall-clock `deadline`. `busy` is raised from the first byte on.
fn read_frame_timed<S: IpcStream>(
    s: &mut S,
    deadline: Duration,
    busy: &AtomicBool,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut hdr = [0u8; HEADER_LEN];
    s.set_read_deadline(None).map_err(|e| FrameError::Io(e.kind()))?;
    loop {
        match s.read(&mut hdr[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e.kind())),
        }
    }
    busy.store(true, Ordering::SeqCst);
    let by = Instant::now() + deadline;
    read_full_by(s, &mut hdr[1..], by)?;
    let len = frame::check_len(u32::from_be_bytes(hdr))?;
    let mut buf = vec![0u8; len];
    read_full_by(s, &mut buf, by)?;
    Ok(Some(buf))
}

fn handle_conn<S: IpcStream>(mut stream: S, daemon: &Arc<Daemon>, expected: &PeerUser, conn: &ConnParams, log: &LogFn) {
    let id = conn.id;
    let peer = match stream.peer() {
        Ok(p) => p,
        Err(e) => {
            log(json!({"event": "peer_rejected", "conn": id, "reason": e.to_string()}));
            stream.close();
            return;
        }
    };
    if let Err(e) = authorize(&peer, expected) {
        log(json!({"event": "peer_rejected", "conn": id, "peer": peer.audit_json(), "reason": e.to_string()}));
        stream.close();
        return;
    }
    log(json!({"event": "peer_accepted", "conn": id, "peer": peer.audit_json()}));

    let (Ok(mut wstream), Ok(cstream)) = (stream.try_clone_stream(), stream.try_clone_stream()) else {
        stream.close();
        return;
    };
    let _ = wstream.set_write_deadline(Some(WRITE_TIMEOUT));
    let (tx, rx) = sync_channel::<OutFrame>(OUTBOX_DEPTH);
    let writer = std::thread::spawn(move || {
        for f in rx {
            if wstream.write_all(&f).is_err() {
                wstream.close();
                break;
            }
        }
    });
    let ctx = ConnCtx {
        id,
        peer_pid: peer.pid,
        outbox: tx,
        close: Arc::new(move || {
            cstream.close();
        }),
    };
    let send = |v: &Value| -> bool {
        let f = match frame::encode_json(v) {
            Ok(f) => f,
            Err(_) => match frame::encode_json(&proto::err(
                v.get("id").and_then(Value::as_u64).unwrap_or(0),
                &WireError::new(ErrorCode::Internal).with("reason", "response_too_large"),
            )) {
                Ok(f) => f,
                Err(_) => return false,
            },
        };
        ctx.outbox.send(Arc::new(f)).is_ok()
    };
    loop {
        let r = read_frame_timed(&mut stream, conn.frame_deadline, &conn.state.busy);
        match r {
            Ok(None) => break,
            Ok(Some(p)) => match daemon.handle_payload(&ctx, &p) {
                Ok(resp) => {
                    if !send(&resp) {
                        break;
                    }
                    conn.state.last_ms.store(conn.started.elapsed().as_millis() as u64, Ordering::SeqCst);
                    conn.state.busy.store(false, Ordering::SeqCst);
                }
                Err(close_with) => {
                    let _ = send(&close_with);
                    log(json!({"event": "frame_rejected", "conn": id, "detail": close_with["err"]["detail"]}));
                    break;
                }
            },
            Err(FrameError::Truncated) => break,
            Err(FrameError::Io(k)) => {
                if k == io::ErrorKind::TimedOut {
                    log(json!({"event": "frame_rejected", "conn": id, "reason": "frame_deadline"}));
                }
                break;
            }
            Err(e) => {
                let _ = send(&frame_error_reply(&e));
                log(json!({"event": "frame_rejected", "conn": id, "reason": e.reason()}));
                break;
            }
        }
    }
    daemon.hub().remove(id);
    drop(ctx);
    let _ = writer.join();
    stream.close();
    log(json!({"event": "conn_closed", "conn": id}));
}
