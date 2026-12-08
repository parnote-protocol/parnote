// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows named-pipe transport: design and interface (WP1).
//!
//! The pipe is `\\.\pipe\parnote-walletd-<user SID>` ([`super::pipe_name_for_sid`]).
//! The server creates its first instance with:
//!
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a squatter that created the name
//!   first makes walletd refuse to start instead of sharing the name;
//! - `PIPE_REJECT_REMOTE_CLIENTS`, so SMB clients are refused by the kernel;
//! - `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE`, carrying the same `u32`
//!   big-endian framing as the Unix socket;
//! - a `SECURITY_ATTRIBUTES` whose DACL grants `GENERIC_READ |
//!   GENERIC_WRITE` to the current user SID only (no `Everyone`, no
//!   `Administrators` write, no inheritance).
//!
//! Each accepted client yields a [`PeerIdentity`] from
//! `GetNamedPipeClientProcessId` (logged) and the client token's user SID
//! (`ImpersonateNamedPipeClient` + `OpenThreadToken` + `GetTokenInformation(TokenUser)`,
//! then `RevertToSelf`), checked by the shared [`super::authorize`] rule.
//!
//! The Win32 calls need `unsafe` FFI, which this crate forbids today; they
//! land together with the Studio Win32 client edges (WP4) behind a reviewed
//! `windows-sys` module. Until then this transport fails closed: [`bind`]
//! refuses, so walletd never listens on Windows with weaker checks.

use std::io;

use super::{PeerError, PeerIdentity, PeerUser};

/// Flags the pipe server must use (documentation and the WP4 implementation).
pub const REQUIRED_FLAGS: [&str; 4] = [
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "PIPE_TYPE_BYTE | PIPE_READMODE_BYTE",
    "DACL: current user SID only",
];

/// The current user's SID, from the process token. Not available until the
/// Win32 module lands: refused.
pub fn expected_user() -> Result<PeerUser, PeerError> {
    Err(PeerError::Unavailable("windows token query lands with WP4".into()))
}

/// Peer identity of a connected client. Not available yet: refused.
pub fn peer_identity() -> Result<PeerIdentity, PeerError> {
    Err(PeerError::Unavailable("windows peer query lands with WP4".into()))
}

/// Binds the pipe. Fails closed until the Win32 module lands.
pub fn bind(_pipe_name: &str) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "walletd named-pipe server lands with WP4; refusing to listen"))
}
