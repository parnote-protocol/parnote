// SPDX-License-Identifier: AGPL-3.0-or-later
//! Typed error and alert definitions for `parnote-maker`.

use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpErrorCode {
    InvalidRequest,
    PowInvalid,
    NotFound,
    Conflict,
    RateLimited,
    PriceStale,
    SponsorUnavailable,
    Paused,
    /// One asset paused by the reserve-ratio policy (Phase 3.5b): wire code
    /// `PAUSED` (`503`), with its own public message.
    AssetPaused,
    CapacityExhausted,
    Internal,
}

impl HttpErrorCode {
    pub fn status(self) -> u16 {
        match self {
            HttpErrorCode::InvalidRequest => 400,
            HttpErrorCode::PowInvalid => 401,
            HttpErrorCode::NotFound => 404,
            HttpErrorCode::Conflict => 409,
            HttpErrorCode::RateLimited => 429,
            HttpErrorCode::PriceStale
            | HttpErrorCode::SponsorUnavailable
            | HttpErrorCode::Paused
            | HttpErrorCode::AssetPaused
            | HttpErrorCode::CapacityExhausted => 503,
            HttpErrorCode::Internal => 500,
        }
    }

    pub fn code_str(self) -> &'static str {
        match self {
            HttpErrorCode::InvalidRequest => "INVALID_REQUEST",
            HttpErrorCode::PowInvalid => "POW_INVALID",
            HttpErrorCode::NotFound => "NOT_FOUND",
            HttpErrorCode::Conflict => "CONFLICT",
            HttpErrorCode::RateLimited => "RATE_LIMITED",
            HttpErrorCode::PriceStale => "PRICE_STALE",
            HttpErrorCode::SponsorUnavailable => "SPONSOR_UNAVAILABLE",
            HttpErrorCode::Paused | HttpErrorCode::AssetPaused => "PAUSED",
            HttpErrorCode::CapacityExhausted => "CAPACITY_EXHAUSTED",
            HttpErrorCode::Internal => "INTERNAL",
        }
    }
}

#[derive(Debug)]
pub enum MakerError {
    Config(String),
    LeaseHeld(String),
    Io(String),
    WalRollback {
        swap_id_hex: String,
        reason: String,
    },
    /// Unrecoverable runtime WAL/fsync error requiring process exit for supervisor restart (`R2-M2-P2-02`).
    FatalFsync {
        swap_id_hex: String,
        reason: String,
    },
    Http {
        code: HttpErrorCode,
        message: String,
        retry_after_s: Option<u64>,
    },
    Sdk(String),
    WalletPool(String),
}

impl MakerError {
    pub fn http(code: HttpErrorCode, message: impl Into<String>) -> Self {
        MakerError::Http {
            code,
            message: message.into(),
            retry_after_s: None,
        }
    }

    pub fn rate_limited(message: impl Into<String>, retry_after_s: u64) -> Self {
        MakerError::Http {
            code: HttpErrorCode::RateLimited,
            message: message.into(),
            retry_after_s: Some(retry_after_s),
        }
    }

    /// Returns `503 Service Unavailable` with an explicit `Retry-After` header
    /// (used by `/swap/cosign` when `step()` holds the per-swap session mutex, `Carbon S3 M-4`).
    pub fn busy_retry(message: impl Into<String>, retry_after_s: u64) -> Self {
        MakerError::Http {
            code: HttpErrorCode::CapacityExhausted,
            message: message.into(),
            retry_after_s: Some(retry_after_s),
        }
    }

    pub fn http_status_and_code(&self) -> (u16, &'static str, Option<u64>) {
        match self {
            MakerError::Http {
                code,
                retry_after_s,
                ..
            } => (code.status(), code.code_str(), *retry_after_s),
            MakerError::LeaseHeld(_)
            | MakerError::WalRollback { .. }
            | MakerError::FatalFsync { .. } => (503, "PAUSED", None),
            _ => (500, "INTERNAL", None),
        }
    }

    /// Returns a redacted, safe public message suitable for HTTP error responses
    /// (`M2-P2-08`), never leaking internal filesystem paths, SDK errors, or
    /// wallet internals.
    pub fn public_http_message(&self) -> &'static str {
        match self {
            MakerError::Http { code, .. } => match code {
                HttpErrorCode::InvalidRequest => "invalid request parameters",
                HttpErrorCode::PowInvalid => "proof-of-work or authentication invalid",
                HttpErrorCode::NotFound => "resource not found",
                HttpErrorCode::Conflict => "request state conflict",
                HttpErrorCode::RateLimited => "rate limit exceeded",
                HttpErrorCode::PriceStale => "price quote stale or unavailable",
                HttpErrorCode::SponsorUnavailable => "atomic sponsorship unavailable",
                HttpErrorCode::Paused => "maker temporarily paused for new swaps",
                HttpErrorCode::AssetPaused => {
                    "asset paused: Zephyr reserve ratio below the maker threshold or unavailable"
                }
                HttpErrorCode::CapacityExhausted => "maker capacity temporarily exhausted",
                HttpErrorCode::Internal => "internal server error",
            },
            MakerError::LeaseHeld(_)
            | MakerError::WalRollback { .. }
            | MakerError::FatalFsync { .. } => "maker temporarily paused for new swaps",
            _ => "internal server error",
        }
    }
}

impl fmt::Display for MakerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MakerError::Config(m) => write!(f, "config: {m}"),
            MakerError::LeaseHeld(m) => write!(f, "lease_held: {m}"),
            MakerError::Io(m) => write!(f, "io: {m}"),
            MakerError::WalRollback {
                swap_id_hex,
                reason,
            } => {
                write!(f, "CRITICAL wal_rollback ({swap_id_hex}): {reason}")
            }
            MakerError::FatalFsync {
                swap_id_hex,
                reason,
            } => {
                write!(f, "CRITICAL fatal_fsync ({swap_id_hex}): {reason}")
            }
            MakerError::Http { code, message, .. } => write!(f, "{}: {message}", code.code_str()),
            MakerError::Sdk(m) => write!(f, "sdk: {m}"),
            MakerError::WalletPool(m) => write!(f, "wallet_pool: {m}"),
        }
    }
}

impl std::error::Error for MakerError {}

impl From<parnote_sdk_core::Error> for MakerError {
    fn from(e: parnote_sdk_core::Error) -> Self {
        MakerError::Sdk(e.to_string())
    }
}

impl From<parnote_ffi_common::error::CommonError> for MakerError {
    fn from(e: parnote_ffi_common::error::CommonError) -> Self {
        MakerError::Sdk(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, MakerError>;

/// Critical operator alert emitted by the headless maker runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorAlert {
    WalRollback {
        swap_id_hex: String,
        reason: String,
    },
    ManualConfirmationRequired {
        swap_id_hex: String,
        reason: String,
    },
    MempoolStall {
        swap_id_hex: String,
        elapsed_s: i64,
        double_spend_seen: bool,
    },
    DualDaemonDivergence {
        reason: String,
    },
    KillSwitchEngaged {
        reason: String,
    },
    FsyncFailure {
        swap_id_hex: String,
        reason: String,
    },
    WalletWorkerHung {
        worker_id: usize,
        method: String,
    },
    HousekeepingCorrupt {
        file: String,
        backup: String,
        reason: String,
    },
    RecoveryRetryQueued {
        swap_id_hex: String,
        attempts: u32,
        reason: String,
    },
    AutoPauseEngaged {
        reason: String,
    },
}
