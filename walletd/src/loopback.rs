// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one non-Tor socket in walletd: a TCP connection to the local host's
//! own loopback interface, for the user's `zephyr-wallet-rpc` processes.
//!
//! The functions take a port and nothing else: the address is always the
//! constant `127.0.0.1` or `::1`, so no caller can name another host and no
//! byte ever leaves the machine. Every other outbound connection goes
//! through [`crate::tor::NetMonitor`] (the crate's source scan test allows
//! `TcpStream` in this file only).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

/// Connect timeout of a loopback connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Read and write timeout: `zephyr-wallet-rpc` can take minutes to refresh
/// or sweep an ephemeral wallet.
pub const IO_TIMEOUT: Duration = Duration::from_secs(300);

/// Which loopback address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loopback {
    V4,
    V6,
}

impl Loopback {
    fn addr(self, port: u16) -> SocketAddr {
        match self {
            Loopback::V4 => SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Loopback::V6 => SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        }
    }

    pub const fn host(self) -> &'static str {
        match self {
            Loopback::V4 => "127.0.0.1",
            Loopback::V6 => "[::1]",
        }
    }
}

/// Connects to `port` on the loopback interface.
pub fn connect(lb: Loopback, port: u16) -> io::Result<TcpStream> {
    if port == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "port must be non-zero"));
    }
    let addr = lb.addr(port);
    debug_assert!(addr.ip().is_loopback());
    let s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    s.set_read_timeout(Some(IO_TIMEOUT))?;
    s.set_write_timeout(Some(IO_TIMEOUT))?;
    s.set_nodelay(true)?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_addresses_exist() {
        assert!(Loopback::V4.addr(1).ip().is_loopback());
        assert!(Loopback::V6.addr(1).ip().is_loopback());
        assert_eq!(connect(Loopback::V4, 0).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
