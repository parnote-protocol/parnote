// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unix domain socket transport (Linux and macOS).
//!
//! The socket is created inside a `0700` directory owned by walletd's user
//! and set to `0600` right after `bind`; the directory already keeps every
//! other user out during that instant, so no process-wide `umask` change is
//! needed. A stale socket left by a crashed walletd is removed only after a
//! connection attempt to it fails; a live one makes the new instance refuse
//! to start.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use super::{PeerError, PeerIdentity, PeerUser};
use crate::paths::ensure_private_dir;

/// walletd's own effective user: the only one allowed to connect.
pub fn expected_user() -> PeerUser {
    PeerUser::Uid(nix::unistd::geteuid().as_raw())
}

/// Reads the peer's credentials from the kernel.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn peer_identity(s: &UnixStream) -> Result<PeerIdentity, PeerError> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    let c = getsockopt(s, PeerCredentials).map_err(|e| PeerError::Unavailable(e.to_string()))?;
    let pid = c.pid();
    let exe = if pid > 0 { fs::read_link(format!("/proc/{pid}/exe")).ok() } else { None };
    Ok(PeerIdentity { user: PeerUser::Uid(c.uid()), pid: (pid > 0).then_some(i64::from(pid)), exe })
}

/// Reads the peer's credentials from the kernel (`LOCAL_PEERCRED`, plus
/// `LOCAL_PEERPID` for the audit log).
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn peer_identity(s: &UnixStream) -> Result<PeerIdentity, PeerError> {
    use nix::sys::socket::{
        getsockopt,
        sockopt::{LocalPeerCred, LocalPeerPid},
    };
    let c = getsockopt(s, LocalPeerCred).map_err(|e| PeerError::Unavailable(e.to_string()))?;
    let pid = getsockopt(s, LocalPeerPid).ok().filter(|p| *p > 0).map(i64::from);
    Ok(PeerIdentity { user: PeerUser::Uid(c.uid()), pid, exe: None })
}

/// Other Unix systems: no supported credential query, so every peer is
/// refused (fail closed).
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
pub fn peer_identity(_s: &UnixStream) -> Result<PeerIdentity, PeerError> {
    Err(PeerError::Unavailable("no peer credential query on this platform".into()))
}

/// Binds the walletd socket at `sock` (see the module docs).
pub fn bind(sock: &Path) -> io::Result<UnixListener> {
    let dir = sock.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    ensure_private_dir(dir)?;
    match fs::symlink_metadata(sock) {
        Ok(md) if md.file_type().is_socket() => {
            if UnixStream::connect(sock).is_ok() {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, "another walletd is serving this socket"));
            }
            fs::remove_file(sock)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", sock.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let l = UnixListener::bind(sock)?;
    fs::set_permissions(sock, fs::Permissions::from_mode(0o600))?;
    let mode = fs::symlink_metadata(sock)?.permissions().mode() & 0o777;
    if mode != 0o600 {
        let _ = fs::remove_file(sock);
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("socket mode {mode:o} is not 0600")));
    }
    Ok(l)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::authorize;

    #[test]
    fn bind_creates_0700_dir_and_0600_socket() {
        let t = tempfile::tempdir().unwrap();
        let sock = t.path().join("run").join("walletd.sock");
        let _l = bind(&sock).unwrap();
        assert_eq!(fs::metadata(sock.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn live_socket_blocks_a_second_instance_and_stale_one_is_replaced() {
        let t = tempfile::tempdir().unwrap();
        let sock = t.path().join("run").join("walletd.sock");
        let l = bind(&sock).unwrap();
        assert_eq!(bind(&sock).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(l);
        // The file is still there, but nobody listens: stale, replaced.
        assert!(sock.exists());
        let _l2 = bind(&sock).unwrap();
    }

    #[test]
    fn refuses_a_non_socket_at_the_path() {
        let t = tempfile::tempdir().unwrap();
        let run = t.path().join("run");
        ensure_private_dir(&run).unwrap();
        let sock = run.join("walletd.sock");
        fs::write(&sock, b"x").unwrap();
        assert_eq!(bind(&sock).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn refuses_a_loose_runtime_dir() {
        let t = tempfile::tempdir().unwrap();
        let run = t.path().join("run");
        fs::create_dir(&run).unwrap();
        fs::set_permissions(&run, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(bind(&run.join("walletd.sock")).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn kernel_reports_our_own_uid_and_pid_for_a_same_user_peer() {
        let (a, _b) = UnixStream::pair().unwrap();
        let p = peer_identity(&a).unwrap();
        assert!(authorize(&p, &expected_user()).is_ok());
        #[cfg(target_os = "linux")]
        {
            assert_eq!(p.pid, Some(i64::from(std::process::id())));
            assert_eq!(p.exe.as_deref(), std::env::current_exe().ok().as_deref());
        }
        // The same peer is refused when walletd expects anyone else.
        let PeerUser::Uid(me) = expected_user() else { unreachable!() };
        assert!(authorize(&p, &PeerUser::Uid(me.wrapping_add(1))).is_err());
    }
}
