// SPDX-License-Identifier: MIT OR Apache-2.0
//! Typed error mapping across the UniFFI boundary.
//!
//! Every `parnote-sdk-core` `#[non_exhaustive]` error variant maps cleanly to
//! a typed `ParnoteError` variant with a safe catch-all arm (`Other`) so future
//! core error variants never panic across FFI.

use parnote_sdk_core::Error as CoreError;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum ParnoteError {
    #[error("encoding: {message}")]
    Encoding { message: String },
    #[error("crypto: {message}")]
    Crypto { message: String },
    #[error("refused: {message}")]
    Refused { message: String },
    #[error("not yet: {message}")]
    NotYet { message: String },
    #[error("rpc: {message}")]
    Rpc { message: String },
    #[error("no endpoint: {message}")]
    NoEndpoint { message: String },
    #[error("quorum: {message}")]
    Quorum { message: String },
    #[error("mirror: {message}")]
    Mirror { message: String },
    #[error("wal: {message}")]
    Wal { message: String },
    #[error("wallet: {message}")]
    Wallet { message: String },
    #[error("renegotiate: {message}")]
    Renegotiate { message: String },
    #[error("prover: {message}")]
    Prover { message: String },
    #[error("config: {message}")]
    Config { message: String },
    #[error("other: {message}")]
    Other { message: String },
}

impl From<CoreError> for ParnoteError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::Encoding(message) => ParnoteError::Encoding { message },
            CoreError::Crypto(message) => ParnoteError::Crypto { message },
            CoreError::Refused(message) => ParnoteError::Refused { message },
            CoreError::NotYet(message) => ParnoteError::NotYet { message },
            CoreError::Rpc(message) => ParnoteError::Rpc { message },
            CoreError::NoEndpoint(message) => ParnoteError::NoEndpoint { message },
            CoreError::Quorum(message) => ParnoteError::Quorum { message },
            CoreError::Mirror(message) => ParnoteError::Mirror { message },
            CoreError::Wal(message) => ParnoteError::Wal { message },
            CoreError::Wallet(message) => ParnoteError::Wallet { message },
            CoreError::Renegotiate(message) => ParnoteError::Renegotiate { message },
            CoreError::Prover(message) => ParnoteError::Prover { message },
            CoreError::Config(message) => ParnoteError::Config { message },
            other => ParnoteError::Other { message: other.to_string() },
        }
    }
}

impl From<ParnoteError> for CoreError {
    fn from(e: ParnoteError) -> Self {
        match e {
            ParnoteError::Encoding { message } => CoreError::Encoding(message),
            ParnoteError::Crypto { message } => CoreError::Crypto(message),
            ParnoteError::Refused { message } => CoreError::Refused(message),
            ParnoteError::NotYet { message } => CoreError::NotYet(message),
            ParnoteError::Rpc { message } => CoreError::Rpc(message),
            ParnoteError::NoEndpoint { message } => CoreError::NoEndpoint(message),
            ParnoteError::Quorum { message } => CoreError::Quorum(message),
            ParnoteError::Mirror { message } => CoreError::Mirror(message),
            ParnoteError::Wal { message } => CoreError::Wal(message),
            ParnoteError::Wallet { message } => CoreError::Wallet(message),
            ParnoteError::Renegotiate { message } => CoreError::Renegotiate(message),
            ParnoteError::Prover { message } => CoreError::Prover(message),
            ParnoteError::Config { message } => CoreError::Config(message),
            ParnoteError::Other { message } => CoreError::Wallet(message),
        }
    }
}

pub type FfiResult<T> = Result<T, ParnoteError>;

/// Runs a closure inside `std::panic::catch_unwind` so no Rust panic can ever
/// unwind across the C/JNI/Swift FFI boundary.
pub(crate) fn guard_ffi<T>(f: impl FnOnce() -> FfiResult<T>) -> FfiResult<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(ParnoteError::Other { message: "internal SDK panic caught at FFI boundary".into() }),
    }
}
