// SPDX-License-Identifier: MIT OR Apache-2.0
//! Typed error mapping across the UniFFI boundary.

use parnote_ffi_common::error::CommonError;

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

impl From<CommonError> for ParnoteError {
    fn from(e: CommonError) -> Self {
        match e {
            CommonError::Encoding { message } => ParnoteError::Encoding { message },
            CommonError::Crypto { message } => ParnoteError::Crypto { message },
            CommonError::Refused { message } => ParnoteError::Refused { message },
            CommonError::NotYet { message } => ParnoteError::NotYet { message },
            CommonError::Rpc { message } => ParnoteError::Rpc { message },
            CommonError::NoEndpoint { message } => ParnoteError::NoEndpoint { message },
            CommonError::Quorum { message } => ParnoteError::Quorum { message },
            CommonError::Mirror { message } => ParnoteError::Mirror { message },
            CommonError::Wal { message } => ParnoteError::Wal { message },
            CommonError::Wallet { message } => ParnoteError::Wallet { message },
            CommonError::Renegotiate { message } => ParnoteError::Renegotiate { message },
            CommonError::Prover { message } => ParnoteError::Prover { message },
            CommonError::Config { message } => ParnoteError::Config { message },
            CommonError::Other { message } => ParnoteError::Other { message },
        }
    }
}

impl From<ParnoteError> for CommonError {
    fn from(e: ParnoteError) -> Self {
        match e {
            ParnoteError::Encoding { message } => CommonError::Encoding { message },
            ParnoteError::Crypto { message } => CommonError::Crypto { message },
            ParnoteError::Refused { message } => CommonError::Refused { message },
            ParnoteError::NotYet { message } => CommonError::NotYet { message },
            ParnoteError::Rpc { message } => CommonError::Rpc { message },
            ParnoteError::NoEndpoint { message } => CommonError::NoEndpoint { message },
            ParnoteError::Quorum { message } => CommonError::Quorum { message },
            ParnoteError::Mirror { message } => CommonError::Mirror { message },
            ParnoteError::Wal { message } => CommonError::Wal { message },
            ParnoteError::Wallet { message } => CommonError::Wallet { message },
            ParnoteError::Renegotiate { message } => CommonError::Renegotiate { message },
            ParnoteError::Prover { message } => CommonError::Prover { message },
            ParnoteError::Config { message } => CommonError::Config { message },
            ParnoteError::Other { message } => CommonError::Other { message },
        }
    }
}

/// Converts unexpected foreign Kotlin/Swift exceptions thrown from UniFFI
/// callback implementations into ordinary `ParnoteError::Other` values so
/// callbacks never panic in Rust or poison `Mutex<SessionInner>` (`P32-F-P2-04`).
impl From<uniffi::UnexpectedUniFFICallbackError> for ParnoteError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        ParnoteError::Other { message: format!("unexpected foreign callback exception: {}", e.reason) }
    }
}

pub type FfiResult<T> = Result<T, ParnoteError>;

/// Runs a closure inside `std::panic::catch_unwind` so no Rust panic can ever
/// unwind across the C/JNI/Swift FFI boundary.
pub(crate) fn guard_ffi<T>(f: impl FnOnce() -> FfiResult<T>) -> FfiResult<T> {
    parnote_ffi_common::error::guard_ffi(f, || ParnoteError::Other {
        message: "internal SDK panic caught at FFI boundary".into(),
    })
}
