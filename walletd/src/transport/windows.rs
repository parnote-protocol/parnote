// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows named-pipe transport.
//!
//! The pipe is `\\.\pipe\parnote-walletd-<user SID>` ([`super::pipe_name_for_sid`]).
//! walletd creates it with:
//!
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a squatter that created the name
//!   first makes walletd refuse to start instead of sharing the name;
//! - `PIPE_REJECT_REMOTE_CLIENTS`, so SMB clients are refused by the kernel;
//! - `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE`, carrying the same `u32`
//!   big-endian framing as the Unix socket;
//! - a security descriptor from [`super::pipe_sddl`]: owner the user SID, a
//!   protected DACL with one entry granting `GENERIC_ALL` to that SID only (no
//!   `Everyone`, no `Administrators`, no inheritance). If the descriptor
//!   cannot be built, walletd does not listen (fail closed).
//!
//! The kernel checks the DACL when a client opens the pipe, so a connection
//! that exists comes from a process running as the user. Reading the
//! client's token SID once more would need `ImpersonateNamedPipeClient` and
//! `GetTokenInformation`, which no audited safe crate wraps; walletd keeps
//! `forbid(unsafe_code)` and records the kernel-enforced SID with the
//! client's process id (`GetNamedPipeClientProcessId`) in the audit log,
//! through the same [`super::authorize`] rule as on Unix.
//!
//! The user SID comes from the fixed system binary [`WHOAMI`]
//! (`whoami /user /fo csv /nh`, never from `PATH`), parsed strictly by
//! [`super::parse_whoami_sid`].
//!
//! Each connection has a reader thread doing blocking reads into a bounded
//! channel, so the server's frame deadline is a `recv_timeout` and an
//! eviction wakes the reader at once. An evicted client that stays connected
//! keeps that thread blocked until it goes away (a same-user client; the
//! out-of-band confirmer, not the transport, is the security boundary).

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use interprocess::os::windows::named_pipe::{DuplexPipeStream, PipeListener, PipeListenerOptions, PipeMode, pipe_mode};
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use widestring::U16CString;

use super::{PeerError, PeerIdentity, PeerUser, parse_whoami_sid, pipe_name_for_sid, pipe_sddl};
use crate::server::{IpcListener, IpcStream};

/// The only program walletd runs to learn the user SID.
pub const WHOAMI: &str = r"C:\Windows\System32\whoami.exe";

/// Kernel buffer of each direction: one whole frame and its header.
const PIPE_BUFFER: u32 = 65_536 + 4;
/// Chunks a connection's reader may hold before it waits for the server.
const READ_QUEUE: usize = 16;

/// The current user's SID, from [`WHOAMI`].
pub fn expected_user() -> Result<PeerUser, PeerError> {
    let out = Command::new(WHOAMI)
        .args(["/user", "/fo", "csv", "/nh"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| PeerError::Unavailable(format!("whoami: {e}")))?;
    if !out.status.success() {
        return Err(PeerError::Unavailable("whoami failed".into()));
    }
    let text = String::from_utf8(out.stdout).map_err(|_| PeerError::Unavailable("whoami output".into()))?;
    parse_whoami_sid(&text).map(PeerUser::Sid).ok_or_else(|| PeerError::Unavailable("whoami output".into()))
}

/// The listening pipe.
#[derive(Debug)]
pub struct PipeServer {
    listener: PipeListener<pipe_mode::Bytes, pipe_mode::Bytes>,
    name: String,
    sid: String,
}

impl PipeServer {
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Creates the pipe of `sid` (see the module docs). Fails closed: a
/// malformed SID, a descriptor that cannot be built or a name already
/// taken is an error, and nothing listens.
pub fn bind(sid: &str) -> io::Result<PipeServer> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_owned());
    let name = pipe_name_for_sid(sid).ok_or_else(|| bad("malformed user SID"))?;
    let sddl = pipe_sddl(sid).ok_or_else(|| bad("malformed user SID"))?;
    let wide = U16CString::from_str(&sddl).map_err(|_| bad("SDDL holds a NUL"))?;
    let sd = SecurityDescriptor::deserialize(&wide)?;
    let listener = PipeListenerOptions::new()
        .path(name.as_str())
        .mode(PipeMode::Bytes)
        .accept_remote(false)
        .input_buffer_size_hint(PIPE_BUFFER)
        .output_buffer_size_hint(PIPE_BUFFER)
        .security_descriptor(Some(sd))
        .create_duplex::<pipe_mode::Bytes>()?;
    Ok(PipeServer { listener, name, sid: sid.to_owned() })
}

type Chunk = io::Result<Vec<u8>>;

#[derive(Debug)]
struct Shared {
    pipe: DuplexPipeStream<pipe_mode::Bytes>,
    closed: AtomicBool,
    /// Wakes a reader waiting on the channel when the connection is closed.
    wake: SyncSender<Chunk>,
    rx: Mutex<Receiver<Chunk>>,
    write: Mutex<()>,
}

/// One accepted connection (every clone shares the pipe and its reader).
#[derive(Debug)]
pub struct PipeConn {
    shared: Arc<Shared>,
    pending: Vec<u8>,
    read_deadline: Mutex<Option<Duration>>,
    sid: String,
}

impl PipeConn {
    fn new(pipe: DuplexPipeStream<pipe_mode::Bytes>, sid: String) -> io::Result<Self> {
        let (tx, rx) = sync_channel::<Chunk>(READ_QUEUE);
        let shared = Arc::new(Shared {
            pipe,
            closed: AtomicBool::new(false),
            wake: tx.clone(),
            rx: Mutex::new(rx),
            write: Mutex::new(()),
        });
        let reader = shared.clone();
        std::thread::Builder::new().name("walletd-pipe-reader".into()).spawn(move || {
            let mut buf = vec![0u8; PIPE_BUFFER as usize];
            loop {
                if reader.closed.load(Ordering::SeqCst) {
                    break;
                }
                match (&reader.pipe).read(&mut buf) {
                    Ok(0) => {
                        let _ = tx.send(Ok(Vec::new()));
                        break;
                    }
                    Ok(n) => {
                        if tx.send(Ok(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        })?;
        Ok(PipeConn { shared, pending: Vec::new(), read_deadline: Mutex::new(None), sid })
    }

    fn deadline(&self) -> Option<Duration> {
        *self.read_deadline.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Read for PipeConn {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pending.is_empty() {
            if self.shared.closed.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let until = self.deadline().map(|d| Instant::now() + d);
            let rx = self.shared.rx.lock().unwrap_or_else(|p| p.into_inner());
            let msg = match until {
                None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(u) => rx.recv_timeout(u.saturating_duration_since(Instant::now())),
            };
            drop(rx);
            match msg {
                Ok(Ok(chunk)) if chunk.is_empty() => return Ok(0),
                Ok(Ok(chunk)) => self.pending = chunk,
                Ok(Err(e)) => return Err(e),
                Err(RecvTimeoutError::Timeout) => return Err(io::ErrorKind::TimedOut.into()),
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
            }
            if self.shared.closed.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
        }
        let n = out.len().min(self.pending.len());
        out[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

impl Write for PipeConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.shared.closed.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let _one = self.shared.write.lock().unwrap_or_else(|p| p.into_inner());
        (&self.shared.pipe).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl IpcStream for PipeConn {
    fn try_clone_stream(&self) -> io::Result<Self> {
        Ok(PipeConn {
            shared: self.shared.clone(),
            pending: Vec::new(),
            read_deadline: Mutex::new(None),
            sid: self.sid.clone(),
        })
    }

    fn close(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        let _ = self.shared.wake.try_send(Err(io::ErrorKind::ConnectionAborted.into()));
    }

    fn set_read_deadline(&self, d: Option<Duration>) -> io::Result<()> {
        *self.read_deadline.lock().unwrap_or_else(|p| p.into_inner()) = d;
        Ok(())
    }

    fn set_write_deadline(&self, _d: Option<Duration>) -> io::Result<()> {
        // A blocking pipe write waits for Studio to read; Studio reads
        // continuously, and a stuck write ends with the connection.
        Ok(())
    }

    /// The kernel admitted this client through the user-only DACL; its
    /// process id is recorded for the audit log.
    fn peer(&self) -> Result<PeerIdentity, PeerError> {
        Ok(PeerIdentity {
            user: PeerUser::Sid(self.sid.clone()),
            pid: self.shared.pipe.client_process_id().ok().map(i64::from),
            exe: None,
        })
    }
}

impl IpcListener for PipeServer {
    type Stream = PipeConn;

    fn accept_next(&self) -> io::Result<PipeConn> {
        PipeConn::new(self.listener.accept()?, self.sid.clone())
    }

    fn wake(path: &Path) {
        let _ = DuplexPipeStream::<pipe_mode::Bytes>::connect_by_path(path);
    }
}
