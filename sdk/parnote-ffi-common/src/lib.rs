// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-permissive shared FFI adapter crate (`MIT OR Apache-2.0`) used by both
//! `parnote-ffi-uniffi` and `parnote-ffi-frb` (`P32-C-I-1`).
//!
//! Contains zero `uniffi` and zero `flutter_rust_bridge` dependencies so both
//! FFI bindings share one single implementation with 100% behavioral parity.

pub mod callbacks;
pub mod client;
pub mod clock;
pub mod error;
pub mod router_actor;
pub mod rt;
pub mod session;
pub mod transport;
pub mod types;
pub mod wal_storage;
pub mod wallet_state;

pub use parnote_sdk_core::keys::generate_mnemonic;
pub use types::{
    build_oracle_memo, check_split_address, compute_realized_price_e8, decode_shielded_address,
    default_include_oracle_memo, derive_cryptonote_spend_key_from_mnemonic, derive_external_signer_root,
    derive_external_signer_root_checked, derive_parnote_mnemonic_from_external,
    derive_target_wallet_seed_from_mnemonic, evaluate_lock_verdict, evaluate_lock_verdict_dual,
    external_signer_derivation_message, negotiate_oracle_memo, parse_oracle_memo,
};

/// Validates a WebSocket endpoint URL (`wss://` only, rejecting private hosts
/// unless `allow_private` is set).
pub fn validate_wss_endpoint_url(wss_url: String, allow_private: bool) -> error::CommonResult<()> {
    parnote_sdk_core::rpc::validate_wss_url(&wss_url, allow_private).map_err(error::CommonError::from)
}

/// Returns the semantic version of the underlying Parnote v3 SDK.
pub fn sdk_version() -> String {
    "3.0.0".into()
}

/// Generates a fresh 24-word BIP-39 mnemonic using the OS random source
/// (`crypto.getRandomValues` on `wasm32`).
pub fn generate_mnemonic_24() -> String {
    let m = generate_mnemonic(&mut rt::OsRng);
    m.to_string()
}
