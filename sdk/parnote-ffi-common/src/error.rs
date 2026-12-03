// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared typed error mapping and FFI unwind guard.

use parnote_sdk_core::Error as CoreError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum CommonError {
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

impl From<CoreError> for CommonError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::Encoding(message) => CommonError::Encoding { message },
            CoreError::Crypto(message) => CommonError::Crypto { message },
            CoreError::Refused(message) => CommonError::Refused { message },
            CoreError::NotYet(message) => CommonError::NotYet { message },
            CoreError::Rpc(message) => CommonError::Rpc { message },
            CoreError::NoEndpoint(message) => CommonError::NoEndpoint { message },
            CoreError::Quorum(message) => CommonError::Quorum { message },
            CoreError::Mirror(message) => CommonError::Mirror { message },
            CoreError::Wal(message) => CommonError::Wal { message },
            CoreError::Wallet(message) => CommonError::Wallet { message },
            CoreError::Renegotiate(message) => CommonError::Renegotiate { message },
            CoreError::Prover(message) => CommonError::Prover { message },
            CoreError::Config(message) => CommonError::Config { message },
            other => CommonError::Other { message: other.to_string() },
        }
    }
}

impl From<CommonError> for CoreError {
    fn from(e: CommonError) -> Self {
        match e {
            CommonError::Encoding { message } => CoreError::Encoding(message),
            CommonError::Crypto { message } => CoreError::Crypto(message),
            CommonError::Refused { message } => CoreError::Refused(message),
            CommonError::NotYet { message } => CoreError::NotYet(message),
            CommonError::Rpc { message } => CoreError::Rpc(message),
            CommonError::NoEndpoint { message } => CoreError::NoEndpoint(message),
            CommonError::Quorum { message } => CoreError::Quorum(message),
            CommonError::Mirror { message } => CoreError::Mirror(message),
            CommonError::Wal { message } => CoreError::Wal(message),
            CommonError::Wallet { message } => CoreError::Wallet(message),
            CommonError::Renegotiate { message } => CoreError::Renegotiate(message),
            CommonError::Prover { message } => CoreError::Prover(message),
            CommonError::Config { message } => CoreError::Config(message),
            CommonError::Other { message } => CoreError::Wallet(message),
        }
    }
}

pub type CommonResult<T> = Result<T, CommonError>;

/// Runs a closure inside `std::panic::catch_unwind` so no Rust panic can ever
/// unwind across an FFI boundary.
pub fn guard_ffi<T, E>(f: impl FnOnce() -> Result<T, E>, on_panic: impl FnOnce() -> E) -> Result<T, E> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(on_panic()),
    }
}
