// SPDX-License-Identifier: MIT OR Apache-2.0
//! The single error type of the SDK core.

use alloc::string::String;
use core::fmt;

/// Every fallible SDK operation returns this error. Variants are coarse on
/// purpose: callers branch on the class (retry, renegotiate, refuse, abort),
/// and the `String` carries the human-readable detail.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Malformed input bytes, lengths or encodings.
    Encoding(String),
    /// A cryptographic check failed (point, scalar, proof, signature, AEAD).
    Crypto(String),
    /// A normative rule of the frozen specification refuses the action.
    Refused(String),
    /// The action is not allowed yet; retry later (window not open, quorum not reached).
    NotYet(String),
    /// Transport, HTTP status or JSON-RPC error.
    Rpc(String),
    /// No endpoint is eligible for the request (capability, circuit breaker, budget).
    NoEndpoint(String),
    /// Fewer than the required independent operators agreed.
    Quorum(String),
    /// Mirror data does not reproduce the on-chain sync accumulator.
    Mirror(String),
    /// Write-ahead log storage or integrity failure. Always fail closed.
    Wal(String),
    /// Target-chain wallet error.
    Wallet(String),
    /// The swap must be renegotiated with fresh terms and salts (Gate 2 audit `A-P2-1`).
    Renegotiate(String),
    /// Prover or witness generation error.
    Prover(String),
    /// Configuration error (pins, endpoints, feature flags).
    Config(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (k, m) = match self {
            Error::Encoding(m) => ("encoding", m),
            Error::Crypto(m) => ("crypto", m),
            Error::Refused(m) => ("refused", m),
            Error::NotYet(m) => ("not yet", m),
            Error::Rpc(m) => ("rpc", m),
            Error::NoEndpoint(m) => ("no endpoint", m),
            Error::Quorum(m) => ("quorum", m),
            Error::Mirror(m) => ("mirror", m),
            Error::Wal(m) => ("wal", m),
            Error::Wallet(m) => ("wallet", m),
            Error::Renegotiate(m) => ("renegotiate", m),
            Error::Prover(m) => ("prover", m),
            Error::Config(m) => ("config", m),
        };
        write!(f, "{k}: {m}")
    }
}

impl core::error::Error for Error {}

/// SDK result alias.
pub type Result<T> = core::result::Result<T, Error>;

/// Strips userinfo, path, query string, and fragment from a URL so error
/// strings never leak RPC API keys or credentials (`Fable S2 L-8`).
pub fn redact_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(u) => match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => alloc::format!("{}://{h}:{p}/<redacted>", u.scheme()),
            (Some(h), None) => alloc::format!("{}://{h}/<redacted>", u.scheme()),
            _ => "<redacted-url>".into(),
        },
        Err(_) => "<redacted-url>".into(),
    }
}

/// Replaces occurrences of `raw_url` (and its normalized form) in `msg` with
/// its redacted `scheme://host[:port]/<redacted>` form (`Fable S2 L-8`).
pub fn scrub_url_in_err(msg: String, raw_url: &str) -> String {
    if raw_url.is_empty() {
        return msg;
    }
    let redacted = redact_url(raw_url);
    let mut out = msg.replace(raw_url, &redacted);
    if let Ok(parsed) = url::Url::parse(raw_url) {
        let norm = parsed.as_str();
        if norm != raw_url {
            out = out.replace(norm, &redacted);
        }
    }
    out
}

/// Shorthand constructors used throughout the crate.
macro_rules! err {
    ($kind:ident, $($arg:tt)*) => {
        $crate::error::Error::$kind(alloc::format!($($arg)*))
    };
}
pub(crate) use err;
