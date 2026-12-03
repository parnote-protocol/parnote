// SPDX-License-Identifier: MIT OR Apache-2.0
//! # `parnote-ffi-frb`
//!
//! Thin, zero-business-logic `flutter_rust_bridge` v2 FFI layer over
//! `parnote-sdk-core` targeting Flutter / Dart mobile wallets.

pub mod api;
pub mod callbacks;
pub mod error;
mod router_actor;
pub mod session;
mod transport;
pub mod types;
mod wallet_state;

pub use api::*;
