// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unix socket server: accept loop, peer check, framed request loop and a
//! single writer per connection (responses and pushes share one queue, so
//! frames never interleave).
//!
//! Idle connections cost no wakeups: the reader blocks on the next header.
//! Once a header has arrived, its payload must follow within
//! [`PAYLOAD_TIMEOUT`]. At most `max_conns` connections are served; the next
//! one gets `E_CAPACITY` (`id` `0`) and is closed.

use std::io::{self, Read};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use serde_json::{Value, json};

use crate::daemon::{ConnCtx, Daemon, OUTBOX_DEPTH, OutFrame, frame_error_reply};
use crate::error::{ErrorCode, WireError};
use crate::frame::{self, FrameError, HEADER_LEN};
use crate::proto;
use crate::transport::unix::peer_identity;
use crate::transport::{PeerUser, authorize};

pub const PAYLOAD_TIMEOUT: Duration = Duration::from_secs(10);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_CONNS: usize = 16;

/// Structured audit log sink (one JSON object per event).
pub type LogFn = Arc<dyn Fn(Value) + Send + Sync>;

pub struct Server {
    listener: UnixListener,
    path: PathBuf,
    daemon: Arc<Daemon>,
    expected: PeerUser,
    max_conns: usize,
    active: Arc<AtomicUsize>,
    next_id: AtomicU64,
    stop: Arc<AtomicBool>,
    log: LogFn,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Server").field("path", &self.path).finish_non_exhaustive()
    }
}

/// Stops a running [`Server::serve`] loop.
#[derive(Debug, Clone)]
pub struct StopHandle {
    stop: Arc<AtomicBool>,
    path: PathBuf,
}

impl StopHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblock `accept`.
        let _ = UnixStream::connect(&self.path);
    }
}

impl Server {
    pub fn new(listener: UnixListener, path: PathBuf, daemon: Arc<Daemon>, expected: PeerUser, log: LogFn) -> Self {
        Server {
            listener,
            path,
            daemon,
            expected,
            max_conns: MAX_CONNS,
            active: Arc::new(AtomicUsize::new(0)),
            next_id: AtomicU64::new(1),
            stop: Arc::new(AtomicBool::new(false)),
            log,
        }
    }

    pub fn with_max_conns(mut self, n: usize) -> Self {
        self.max_conns = n;
        self
    }

    pub fn stop_handle(&self) -> StopHandle {
        StopHandle { stop: self.stop.clone(), path: self.path.clone() }
    }

    /// Accepts until stopped.
    pub fn serve(self) -> io::Result<()> {
        for conn in self.listener.incoming() {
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
            if self.active.load(Ordering::SeqCst) >= self.max_conns {
                let e = WireError::new(ErrorCode::Capacity)
                    .with("table", "connections")
                    .with("limit", self.max_conns as u64);
                let mut s = stream;
                let _ = s.set_write_timeout(Some(WRITE_TIMEOUT));
                if let Ok(f) = frame::encode_json(&proto::err(0, &e)) {
                    let _ = io::Write::write_all(&mut s, &f);
                }
                let _ = s.shutdown(Shutdown::Both);
                (self.log)(json!({"event": "conn_refused", "conn": id, "reason": "capacity"}));
                continue;
            }
            self.active.fetch_add(1, Ordering::SeqCst);
            let (daemon, expected, log, active) =
                (self.daemon.clone(), self.expected.clone(), self.log.clone(), self.active.clone());
            let spawned = std::thread::Builder::new().name(format!("walletd-conn-{id}")).spawn(move || {
                handle_conn(stream, &daemon, &expected, id, &log);
                active.fetch_sub(1, Ordering::SeqCst);
            });
            if spawned.is_err() {
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }
}

/// Reads one frame: the header without a timeout (idle is free), the
/// payload within [`PAYLOAD_TIMEOUT`].
fn read_frame_timed(s: &mut UnixStream) -> Result<Option<Vec<u8>>, FrameError> {
    let mut hdr = [0u8; HEADER_LEN];
    let mut got = 0;
    s.set_read_timeout(None).map_err(|e| FrameError::Io(e.kind()))?;
    while got < HEADER_LEN {
        match s.read(&mut hdr[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => {
                got += n;
                if got > 0 {
                    s.set_read_timeout(Some(PAYLOAD_TIMEOUT)).map_err(|e| FrameError::Io(e.kind()))?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e.kind())),
        }
    }
    let len = frame::check_len(u32::from_be_bytes(hdr))?;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        k => FrameError::Io(k),
    })?;
    Ok(Some(buf))
}

fn handle_conn(mut stream: UnixStream, daemon: &Arc<Daemon>, expected: &PeerUser, id: u64, log: &LogFn) {
    let peer = match peer_identity(&stream) {
        Ok(p) => p,
        Err(e) => {
            log(json!({"event": "peer_rejected", "conn": id, "reason": e.to_string()}));
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
    };
    if let Err(e) = authorize(&peer, expected) {
        log(json!({"event": "peer_rejected", "conn": id, "peer": peer.audit_json(), "reason": e.to_string()}));
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    log(json!({"event": "peer_accepted", "conn": id, "peer": peer.audit_json()}));

    let (Ok(mut wstream), Ok(cstream)) = (stream.try_clone(), stream.try_clone()) else {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    };
    let _ = wstream.set_write_timeout(Some(WRITE_TIMEOUT));
    let (tx, rx) = sync_channel::<OutFrame>(OUTBOX_DEPTH);
    let writer = std::thread::spawn(move || {
        for f in rx {
            if io::Write::write_all(&mut wstream, &f).is_err() {
                let _ = wstream.shutdown(Shutdown::Both);
                break;
            }
        }
    });
    let ctx = ConnCtx {
        id,
        outbox: tx,
        close: Arc::new(move || {
            let _ = cstream.shutdown(Shutdown::Both);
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
        match read_frame_timed(&mut stream) {
            Ok(None) => break,
            Ok(Some(p)) => match daemon.handle_payload(&ctx, &p) {
                Ok(resp) => {
                    if !send(&resp) {
                        break;
                    }
                }
                Err(close_with) => {
                    let _ = send(&close_with);
                    log(json!({"event": "frame_rejected", "conn": id, "detail": close_with["err"]["detail"]}));
                    break;
                }
            },
            Err(FrameError::Truncated) | Err(FrameError::Io(_)) => break,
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
    let _ = stream.shutdown(Shutdown::Both);
    log(json!({"event": "conn_closed", "conn": id}));
}
