// SPDX-License-Identifier: MIT OR Apache-2.0
//! # `parnote-ffi-frb`
//!
//! Thin, zero-business-logic `flutter_rust_bridge` v2 FFI layer over
//! `parnote-ffi-common` and `parnote-sdk-core` targeting Flutter / Dart mobile
//! wallets (`MIT OR Apache-2.0`, zero `MPL-2.0`).

pub mod api;
pub mod callbacks;
pub mod error;
pub mod session;
pub mod types;

pub use api::*;
pub use callbacks::{
    BurnedKeysStore, CryptoNoteChainWalletCallback, CryptoNoteChainWalletTwoPhaseCallback, FeePayerCallback,
    FrbBurnedKeysStore, FrbClockCallback, FrbFeePayerCallback, FrbHttpTransportCallback, FrbKeyAllocatorStore,
    FrbWalHeadStore, FrbWalletCallback, FrbWalletTwoPhaseCallback, HttpTransportCallback, KeyAllocatorStore,
    MonotonicClockCallback, WalHeadStore,
};
pub use error::{FfiResult, ParnoteError};
pub use session::ParnoteSwapSession;
pub use types::*;
