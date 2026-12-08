// SPDX-License-Identifier: AGPL-3.0-or-later
//! Typed, machine-readable wire error codes.
//!
//! Every failure that crosses the IPC socket is one [`ErrorCode`] plus a JSON
//! `detail` object. Codes are stable strings; `detail` keys are documented per
//! code in `walletd/README.md`. There are no free-text-only errors.

use serde_json::{Map, Value, json};

/// Stable wire error codes (`{"err":{"code":"E_*","detail":{...}}}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Oversized, empty, non-UTF-8 or non-object frame. The connection closes.
    Frame,
    /// Unsupported protocol version `v`.
    Version,
    /// Unknown method name.
    Method,
    /// Missing, extra or ill-typed request or parameter field.
    Params,
    /// The keystore is locked: no spend can be prepared.
    Locked,
    /// A value is outside the configured policy bounds.
    Bounds,
    /// The firm quote is expired, about to expire, or does not match the request.
    QuoteStale,
    /// Node A and Node B disagree (or are not configured): fail closed.
    NodesDiverged,
    /// Tor is not `READY`: no network call is attempted.
    TorDown,
    /// The quote's timelock windows cannot be met safely.
    Deadline,
    /// The `idem` key was already used by a request that changed state.
    IdempotentReplay,
    /// The intent was not confirmed within its lifetime.
    IntentExpired,
    /// The out-of-band confirmer returned a code that does not match.
    ConfirmMismatch,
    /// The out-of-band confirmer denied or timed out.
    ConfirmDenied,
    /// The referenced intent, swap or receipt does not exist.
    NotFound,
    /// The object exists but is not in a state that allows the operation.
    State,
    /// A bounded table (intents, idempotency keys, connections) is full.
    Capacity,
    /// Tor is `READY` but the maker could not be reached or answered badly.
    MakerUnreachable,
    /// Tor is `READY` but a Zephyr node could not be reached or answered badly.
    NodeUnreachable,
    /// Unexpected internal failure (never a silent fallback).
    Internal,
}

impl ErrorCode {
    /// Every code, in a fixed order (documentation and tests).
    pub const ALL: [ErrorCode; 20] = [
        ErrorCode::Frame,
        ErrorCode::Version,
        ErrorCode::Method,
        ErrorCode::Params,
        ErrorCode::Locked,
        ErrorCode::Bounds,
        ErrorCode::QuoteStale,
        ErrorCode::NodesDiverged,
        ErrorCode::TorDown,
        ErrorCode::Deadline,
        ErrorCode::IdempotentReplay,
        ErrorCode::IntentExpired,
        ErrorCode::ConfirmMismatch,
        ErrorCode::ConfirmDenied,
        ErrorCode::NotFound,
        ErrorCode::State,
        ErrorCode::Capacity,
        ErrorCode::MakerUnreachable,
        ErrorCode::NodeUnreachable,
        ErrorCode::Internal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Frame => "E_FRAME",
            ErrorCode::Version => "E_VERSION",
            ErrorCode::Method => "E_METHOD",
            ErrorCode::Params => "E_PARAMS",
            ErrorCode::Locked => "E_LOCKED",
            ErrorCode::Bounds => "E_BOUNDS",
            ErrorCode::QuoteStale => "E_QUOTE_STALE",
            ErrorCode::NodesDiverged => "E_NODES_DIVERGED",
            ErrorCode::TorDown => "E_TOR_DOWN",
            ErrorCode::Deadline => "E_DEADLINE",
            ErrorCode::IdempotentReplay => "E_IDEMPOTENT_REPLAY",
            ErrorCode::IntentExpired => "E_INTENT_EXPIRED",
            ErrorCode::ConfirmMismatch => "E_CONFIRM_MISMATCH",
            ErrorCode::ConfirmDenied => "E_CONFIRM_DENIED",
            ErrorCode::NotFound => "E_NOT_FOUND",
            ErrorCode::State => "E_STATE",
            ErrorCode::Capacity => "E_CAPACITY",
            ErrorCode::MakerUnreachable => "E_MAKER_UNREACHABLE",
            ErrorCode::NodeUnreachable => "E_NODE_UNREACHABLE",
            ErrorCode::Internal => "E_INTERNAL",
        }
    }
}

impl core::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A wire error: a code plus a JSON object of typed details.
#[derive(Clone, Debug, PartialEq)]
pub struct WireError {
    pub code: ErrorCode,
    pub detail: Map<String, Value>,
}

impl WireError {
    pub fn new(code: ErrorCode) -> Self {
        WireError { code, detail: Map::new() }
    }

    /// Adds one `detail` entry.
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.detail.insert(key.to_owned(), value.into());
        self
    }

    /// `E_PARAMS` naming the offending field and a stable reason token.
    pub fn params(field: &str, reason: &str) -> Self {
        WireError::new(ErrorCode::Params).with("field", field).with("reason", reason)
    }

    /// `E_BOUNDS` naming the field, the reason token and the limit.
    pub fn bounds(field: &str, reason: &str, limit: impl Into<Value>) -> Self {
        WireError::new(ErrorCode::Bounds).with("field", field).with("reason", reason).with("limit", limit)
    }

    pub fn to_json(&self) -> Value {
        json!({"code": self.code.as_str(), "detail": Value::Object(self.detail.clone())})
    }
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} {}", self.code, Value::Object(self.detail.clone()))
    }
}

impl std::error::Error for WireError {}

impl From<ErrorCode> for WireError {
    fn from(code: ErrorCode) -> Self {
        WireError::new(code)
    }
}

pub type WireResult<T> = Result<T, WireError>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn codes_are_unique_upper_snake_and_prefixed() {
        let mut seen = HashSet::new();
        for c in ErrorCode::ALL {
            let s = c.as_str();
            assert!(s.starts_with("E_"), "{s}");
            assert!(s.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'), "{s}");
            assert!(seen.insert(s), "duplicate {s}");
        }
    }

    #[test]
    fn plan_codes_are_present_with_their_exact_spelling() {
        let all: HashSet<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        for want in [
            "E_LOCKED",
            "E_BOUNDS",
            "E_QUOTE_STALE",
            "E_NODES_DIVERGED",
            "E_TOR_DOWN",
            "E_DEADLINE",
            "E_IDEMPOTENT_REPLAY",
            "E_INTENT_EXPIRED",
            "E_FRAME",
        ] {
            assert!(all.contains(want), "{want}");
        }
    }

    #[test]
    fn wire_error_json_shape() {
        let e = WireError::bounds("amount_in", "above_max", "100");
        assert_eq!(
            e.to_json(),
            json!({"code":"E_BOUNDS","detail":{"field":"amount_in","reason":"above_max","limit":"100"}})
        );
    }
}
