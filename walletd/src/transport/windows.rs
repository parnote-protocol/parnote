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
//! **I/O.** Every pipe instance is overlapped and driven by one small
//! process-wide tokio runtime ([`runtime`], one `walletd-pipe-io` worker),
//! through interprocess's tokio listener (the same options and security
//! descriptor as above, so the same kernel checks). This module starts no
//! thread per connection: the server's connection thread reads and its
//! writer thread writes, each call one `block_on` of a single overlapped
//! operation, bounded by the handle's deadline and raced against the
//! connection's close signal. So:
//!
//! - a read and a write in flight together never wait on each other (a
//!   synchronous, non-overlapped handle would serialize them and a pending
//!   read would hold every response back);
//! - [`IpcStream::set_write_deadline`] is real: a write the client does not
//!   drain in time fails with `TimedOut`, so stalled subscribers cannot hold
//!   the server's writer threads (and through them its connection slots);
//! - [`IpcStream::close`] wakes any read or write in flight at once with
//!   `ConnectionAborted` and skips interprocess's flush-on-drop thread, so
//!   the pipe handle closes as soon as the last clone drops and the client
//!   is disconnected. mio cancels the pending read then; a write still in
//!   flight keeps the kernel instance until it completes or the client goes
//!   away (mio never cancels writes, so delivered responses are not cut
//!   short), but no walletd thread waits for it.

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use interprocess::os::windows::named_pipe::tokio::{DuplexPipeStream as AsyncPipe, PipeListener as AsyncListener};
use interprocess::os::windows::named_pipe::{DuplexPipeStream, PipeListenerOptions, PipeMode, pipe_mode};
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use widestring::U16CString;

use super::{PeerError, PeerIdentity, PeerUser, parse_whoami_sid, pipe_name_for_sid, pipe_sddl};
use crate::server::{IpcListener, IpcStream};

/// The only program walletd runs to learn the user SID.
pub const WHOAMI: &str = r"C:\Windows\System32\whoami.exe";

/// Kernel buffer of each direction: one whole frame and its header.
const PIPE_BUFFER: u32 = 65_536 + 4;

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

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// The pipe transport's runtime (see the module docs), built on first use.
/// It lives for the rest of the process, so it is never dropped from inside
/// an async context.
fn runtime() -> io::Result<&'static Runtime> {
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("walletd-pipe-io")
        .enable_io()
        .enable_time()
        .build()?;
    // A concurrent first use may have won: its runtime is kept, this one
    // dropped (outside any async context).
    Ok(RUNTIME.get_or_init(|| rt))
}

/// The listening pipe.
#[derive(Debug)]
pub struct PipeServer {
    listener: AsyncListener<pipe_mode::Bytes, pipe_mode::Bytes>,
    rt: &'static Runtime,
    name: String,
    sid: String,
}

impl PipeServer {
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Creates the pipe of `sid` (see the module docs). Fails closed: a
/// malformed SID, a descriptor that cannot be built, a runtime that cannot
/// start or a name already taken is an error, and nothing listens.
pub fn bind(sid: &str) -> io::Result<PipeServer> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_owned());
    let name = pipe_name_for_sid(sid).ok_or_else(|| bad("malformed user SID"))?;
    let sddl = pipe_sddl(sid).ok_or_else(|| bad("malformed user SID"))?;
    let wide = U16CString::from_str(&sddl).map_err(|_| bad("SDDL holds a NUL"))?;
    let sd = SecurityDescriptor::deserialize(&wide)?;
    let rt = runtime()?;
    // The first instance (`FILE_FLAG_FIRST_PIPE_INSTANCE`) and every later
    // one share these options, the descriptor included.
    let _in_runtime = rt.enter();
    let listener = PipeListenerOptions::new()
        .path(name.as_str())
        .mode(PipeMode::Bytes)
        .accept_remote(false)
        .input_buffer_size_hint(PIPE_BUFFER)
        .output_buffer_size_hint(PIPE_BUFFER)
        .security_descriptor(Some(sd))
        .create_tokio_duplex::<pipe_mode::Bytes>()?;
    Ok(PipeServer { listener, rt, name, sid: sid.to_owned() })
}

#[derive(Debug)]
struct Shared {
    pipe: AsyncPipe<pipe_mode::Bytes>,
    rt: &'static Runtime,
    /// `true` once [`IpcStream::close`] ran: every read or write in flight
    /// returns at once, every later one fails.
    closed: watch::Sender<bool>,
    read_deadline: Mutex<Option<Duration>>,
    write_deadline: Mutex<Option<Duration>>,
}

impl Shared {
    fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Runs one pipe operation on the runtime, bounded by `deadline`
    /// (`TimedOut`) and ended early by [`IpcStream::close`]
    /// (`ConnectionAborted`).
    fn run<T>(&self, deadline: Option<Duration>, op: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let mut closed = self.closed.subscribe();
        if *closed.borrow_and_update() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.rt.block_on(async move {
            let bounded = async {
                match deadline {
                    Some(d) => {
                        tokio::time::timeout(d, op).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                    }
                    None => op.await,
                }
            };
            tokio::select! {
                r = bounded => r,
                _ = closed.wait_for(|c| *c) => Err(io::ErrorKind::ConnectionAborted.into()),
            }
        })
    }
}

fn get(m: &Mutex<Option<Duration>>) -> Option<Duration> {
    *m.lock().unwrap_or_else(|p| p.into_inner())
}

fn set(m: &Mutex<Option<Duration>>, d: Option<Duration>) {
    *m.lock().unwrap_or_else(|p| p.into_inner()) = d;
}

/// One accepted connection. Every clone shares the pipe, its deadlines
/// (as the clones of a Unix socket share its timeouts) and its close
/// signal.
#[derive(Debug)]
pub struct PipeConn {
    shared: Arc<Shared>,
    sid: String,
}

impl PipeConn {
    fn new(pipe: AsyncPipe<pipe_mode::Bytes>, rt: &'static Runtime, sid: String) -> Self {
        let shared = Shared {
            pipe,
            rt,
            closed: watch::Sender::new(false),
            read_deadline: Mutex::new(None),
            write_deadline: Mutex::new(None),
        };
        PipeConn { shared: Arc::new(shared), sid }
    }
}

impl Read for PipeConn {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let s = &*self.shared;
        s.run(get(&s.read_deadline), async {
            let mut pipe = &s.pipe;
            pipe.read(out).await
        })
    }
}

impl Write for PipeConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let s = &*self.shared;
        let r = s.run(get(&s.write_deadline), async {
            let mut pipe = &s.pipe;
            pipe.write(buf).await
        });
        if matches!(&r, Err(e) if e.kind() == io::ErrorKind::TimedOut) {
            // A client that does not drain its pipe in time is gone: the
            // connection ends for every handle (the server closes it too).
            self.close();
        }
        r
    }

    fn flush(&mut self) -> io::Result<()> {
        // Each write hands its bytes to the kernel; there is no user-space
        // buffer to push.
        if self.shared.is_closed() { Err(io::ErrorKind::ConnectionAborted.into()) } else { Ok(()) }
    }
}

impl IpcStream for PipeConn {
    fn try_clone_stream(&self) -> io::Result<Self> {
        Ok(PipeConn { shared: self.shared.clone(), sid: self.sid.clone() })
    }

    fn close(&self) {
        // No flush-on-drop thread: the handle closes with the last clone.
        self.shared.pipe.assume_flushed();
        self.shared.closed.send_replace(true);
    }

    fn set_read_deadline(&self, d: Option<Duration>) -> io::Result<()> {
        set(&self.shared.read_deadline, d);
        Ok(())
    }

    fn set_write_deadline(&self, d: Option<Duration>) -> io::Result<()> {
        set(&self.shared.write_deadline, d);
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

    /// Waits for the next client. Nothing is started for it here: the
    /// server's capacity check runs before any per-connection work.
    fn accept_next(&self) -> io::Result<PipeConn> {
        let pipe = self.rt.block_on(self.listener.accept())?;
        Ok(PipeConn::new(pipe, self.rt, self.sid.clone()))
    }

    fn wake(path: &Path) {
        let _ = DuplexPipeStream::<pipe_mode::Bytes>::connect_by_path(path);
    }
}

#[cfg(test)]
mod tests {
    //! Run on Windows only (`cargo test --lib transport::windows`): a real
    //! pipe under a test-only name, the walletd server side against a plain
    //! client.
    use std::time::Instant;

    use super::*;

    fn pair(tag: &str) -> (PipeServer, PipeConn, DuplexPipeStream<pipe_mode::Bytes>) {
        let sid = match expected_user().unwrap() {
            PeerUser::Sid(s) => s,
            PeerUser::Uid(_) => unreachable!(),
        };
        let rt = runtime().unwrap();
        let name = format!(r"\\.\pipe\parnote-walletd-test-{tag}-{}", std::process::id());
        let sddl = pipe_sddl(&sid).unwrap();
        let sd = SecurityDescriptor::deserialize(&U16CString::from_str(&sddl).unwrap()).unwrap();
        let _in = rt.enter();
        let listener = PipeListenerOptions::new()
            .path(name.as_str())
            .mode(PipeMode::Bytes)
            .accept_remote(false)
            .input_buffer_size_hint(PIPE_BUFFER)
            .output_buffer_size_hint(PIPE_BUFFER)
            .security_descriptor(Some(sd))
            .create_tokio_duplex::<pipe_mode::Bytes>()
            .unwrap();
        drop(_in);
        let server = PipeServer { listener, rt, name: name.clone(), sid };
        let client = std::thread::spawn(move || DuplexPipeStream::<pipe_mode::Bytes>::connect_by_path(name.as_str()));
        let conn = server.accept_next().unwrap();
        (server, conn, client.join().unwrap().unwrap())
    }

    /// M3-04: a read pending on the connection never holds a response back.
    #[test]
    fn a_pending_read_never_blocks_a_write() {
        let (_srv, conn, mut client) = pair("rw");
        let mut reader = conn.try_clone_stream().unwrap();
        let blocked = std::thread::spawn(move || {
            let mut b = [0u8; 4];
            reader.read(&mut b).map(|n| b[..n].to_vec())
        });
        std::thread::sleep(Duration::from_millis(200));
        let mut w = conn.try_clone_stream().unwrap();
        w.set_write_deadline(Some(Duration::from_secs(2))).unwrap();
        w.write_all(b"pong").unwrap();
        let mut got = [0u8; 4];
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"pong");
        client.write_all(b"ping").unwrap();
        assert_eq!(blocked.join().unwrap().unwrap(), b"ping");
    }

    /// M3-10: `close` wakes a blocked read and disconnects the client.
    #[test]
    fn close_wakes_a_blocked_read_and_disconnects_the_client() {
        let (_srv, conn, mut client) = pair("close");
        let mut reader = conn.try_clone_stream().unwrap();
        let blocked = std::thread::spawn(move || {
            let mut b = [0u8; 4];
            reader.read(&mut b).map(|_| ())
        });
        std::thread::sleep(Duration::from_millis(200));
        let t = Instant::now();
        conn.close();
        let e = blocked.join().unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
        assert!(t.elapsed() < Duration::from_secs(2));
        drop(conn);
        let mut b = [0u8; 1];
        // EOF (interprocess maps a broken pipe to `Ok(0)`) or an error: gone.
        assert!(!matches!(client.read(&mut b), Ok(n) if n > 0));
    }

    /// After `close`, every handle fails at once, reads and writes alike.
    #[test]
    fn a_closed_connection_refuses_every_handle() {
        let (_srv, conn, _client) = pair("closed");
        let (mut r, mut w) = (conn.try_clone_stream().unwrap(), conn.try_clone_stream().unwrap());
        conn.close();
        assert_eq!(r.read(&mut [0u8; 1]).unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(w.write(b"x").unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(w.flush().unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    }

    /// M3-10: a client that never drains its pipe makes the write fail by
    /// its deadline instead of holding the writer thread.
    #[test]
    fn a_stalled_client_hits_the_write_deadline() {
        let (_srv, conn, _client) = pair("stall");
        let mut w = conn.try_clone_stream().unwrap();
        w.set_write_deadline(Some(Duration::from_millis(500))).unwrap();
        let chunk = vec![0u8; 64 * 1024];
        let t = Instant::now();
        let mut failed = None;
        for _ in 0..64 {
            if let Err(e) = w.write_all(&chunk) {
                failed = Some(e.kind());
                break;
            }
        }
        assert_eq!(failed, Some(io::ErrorKind::TimedOut));
        assert!(t.elapsed() < Duration::from_secs(10));
        // The connection is closed for every handle after the timeout.
        let mut r = conn.try_clone_stream().unwrap();
        assert_eq!(r.read(&mut [0u8; 1]).unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    }
}
