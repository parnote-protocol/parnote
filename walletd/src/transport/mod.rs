// SPDX-License-Identifier: AGPL-3.0-or-later
//! Platform transports and peer authentication (WP1).
//!
//! | Platform | Endpoint | Peer check |
//! | :--- | :--- | :--- |
//! | Linux | `~/.local/share/parnote/run/walletd.sock` (dir `0700`, socket `0600`) | `SO_PEERCRED` `uid` must equal walletd's effective `uid`; `pid` and `/proc/<pid>/exe` logged |
//! | macOS | same path | `LOCAL_PEERCRED` `uid` match; `LOCAL_PEERPID` logged |
//! | Windows | `\\.\pipe\parnote-walletd-<user SID>` | DACL for the current user SID only (enforced by the kernel at open), `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`; client `pid` logged |
//!
//! Every platform produces a [`PeerIdentity`] and runs the same
//! [`authorize`] rule. The executable path is an audit signal only:
//! same-user processes are not a security boundary; the out-of-band
//! confirmer is.

use std::path::PathBuf;

use serde_json::{Value, json};

#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

/// Who is on the other end of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Unix `uid`; on Windows the user SID string.
    pub user: PeerUser,
    pub pid: Option<i64>,
    /// Audit only.
    pub exe: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerUser {
    Uid(u32),
    Sid(String),
}

impl PeerIdentity {
    pub fn audit_json(&self) -> Value {
        let user = match &self.user {
            PeerUser::Uid(u) => json!({"uid": u}),
            PeerUser::Sid(s) => json!({"sid": s}),
        };
        json!({"user": user, "pid": self.pid, "exe": self.exe.as_ref().map(|p| p.display().to_string())})
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerError {
    /// The peer runs as another user.
    UserMismatch { expected: PeerUser, got: PeerUser },
    /// The OS could not tell who the peer is: refused (fail closed).
    Unavailable(String),
}

impl core::fmt::Display for PeerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PeerError::UserMismatch { expected, got } => write!(f, "peer user {got:?} is not {expected:?}"),
            PeerError::Unavailable(e) => write!(f, "peer credentials unavailable: {e}"),
        }
    }
}

impl std::error::Error for PeerError {}

/// The one authorization rule: same user, nothing else.
pub fn authorize(peer: &PeerIdentity, expected: &PeerUser) -> Result<(), PeerError> {
    if &peer.user == expected {
        Ok(())
    } else {
        Err(PeerError::UserMismatch { expected: expected.clone(), got: peer.user.clone() })
    }
}

/// The Windows pipe name for a user SID (pure, tested on every platform).
/// Only `S-` SIDs of digits and dashes are accepted, so the name cannot
/// escape the `parnote-walletd-` prefix.
pub fn pipe_name_for_sid(sid: &str) -> Option<String> {
    let ok = sid.starts_with("S-1-")
        && sid.len() <= 184
        && sid[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
        && !sid.ends_with('-')
        && !sid.contains("--");
    ok.then(|| format!(r"\\.\pipe\parnote-walletd-{sid}"))
}

/// The SDDL of walletd's pipe: owned by the user SID, a protected DACL (no
/// inherited entry) with one entry granting `GENERIC_ALL` to that SID. No
/// `Everyone`, no `Administrators`, no `SYSTEM`. `None` for a malformed SID.
pub fn pipe_sddl(sid: &str) -> Option<String> {
    pipe_name_for_sid(sid)?;
    Some(format!("O:{sid}G:{sid}D:P(A;;GA;;;{sid})"))
}

/// The user SID in `whoami /user /fo csv /nh` output (`"DOMAIN\user","S-1-..."`):
/// exactly one record, its last field a well-formed SID.
pub fn parse_whoami_sid(out: &str) -> Option<String> {
    let mut lines = out.lines().map(str::trim).filter(|l| !l.is_empty());
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let field = line.rsplit(',').next()?.trim().strip_prefix('"')?.strip_suffix('"')?;
    pipe_name_for_sid(field).map(|_| field.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_sddl_grants_the_user_only() {
        let sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let d = pipe_sddl(sid).unwrap();
        assert_eq!(d, format!("O:{sid}G:{sid}D:P(A;;GA;;;{sid})"));
        // One ACE, protected, for the user SID: never a well-known group.
        assert_eq!(d.matches("(A;").count(), 1);
        for wide in ["WD", "BA", "SY", "AU", "AN", "IU"] {
            assert!(!d.contains(&format!(";;;{wide})")), "{wide}");
        }
        assert_eq!(pipe_sddl("S-1-5-21)(A;;GA;;;WD"), None);
        assert_eq!(pipe_sddl(""), None);
    }

    #[test]
    fn whoami_output_parsing() {
        let sid = "S-1-5-21-1004336348-1177238915-682003330-512";
        assert_eq!(parse_whoami_sid(&format!("\"host\\user\",\"{sid}\"\r\n")).as_deref(), Some(sid));
        assert_eq!(parse_whoami_sid(&format!("\"a,b\\c\",\"{sid}\"")).as_deref(), Some(sid));
        assert_eq!(parse_whoami_sid(""), None);
        assert_eq!(parse_whoami_sid("\"host\\user\",\"S-1-5-21-x\""), None);
        assert_eq!(parse_whoami_sid(&format!("\"u\",\"{sid}\"\n\"v\",\"{sid}\"")), None);
        assert_eq!(parse_whoami_sid(&format!("\"u\",{sid}")), None);
    }

    fn peer(u: PeerUser) -> PeerIdentity {
        PeerIdentity { user: u, pid: Some(42), exe: Some(PathBuf::from("/usr/bin/parnote-studio")) }
    }

    #[test]
    fn authorize_same_user_only() {
        assert!(authorize(&peer(PeerUser::Uid(1000)), &PeerUser::Uid(1000)).is_ok());
        assert_eq!(
            authorize(&peer(PeerUser::Uid(0)), &PeerUser::Uid(1000)),
            Err(PeerError::UserMismatch { expected: PeerUser::Uid(1000), got: PeerUser::Uid(0) })
        );
        assert!(authorize(&peer(PeerUser::Uid(1001)), &PeerUser::Uid(1000)).is_err());
        let me = PeerUser::Sid("S-1-5-21-1-2-3-1001".into());
        assert!(authorize(&peer(me.clone()), &me).is_ok());
        assert!(authorize(&peer(PeerUser::Sid("S-1-5-18".into())), &me).is_err());
        // A uid never matches a SID, whatever the digits.
        assert!(authorize(&peer(PeerUser::Uid(1001)), &PeerUser::Sid("1001".into())).is_err());
    }

    #[test]
    fn executable_path_does_not_grant_access() {
        let mut p = peer(PeerUser::Uid(7));
        p.exe = Some(PathBuf::from("/usr/bin/parnote-studio"));
        assert!(authorize(&p, &PeerUser::Uid(8)).is_err());
    }

    #[test]
    fn pipe_names() {
        assert_eq!(
            pipe_name_for_sid("S-1-5-21-3623811015-3361044348-30300820-1013").as_deref(),
            Some(r"\\.\pipe\parnote-walletd-S-1-5-21-3623811015-3361044348-30300820-1013")
        );
        for bad in ["", "S-1-", "S-1-5-", "S-1-5--1", r"S-1-5\..\x", "S-1-5-21 ", "X-1-5", "S-1-5-a"] {
            assert_eq!(pipe_name_for_sid(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn audit_json_shape() {
        let v = peer(PeerUser::Uid(1000)).audit_json();
        assert_eq!(v["user"]["uid"], 1000);
        assert_eq!(v["pid"], 42);
    }
}
