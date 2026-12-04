// SPDX-License-Identifier: MIT OR Apache-2.0
//! # `parnote-ffi-uniffi`
//!
//! Thin, zero-business-logic UniFFI mobile FFI layer over `parnote-ffi-common`
//! and `parnote-sdk-core` targeting Android (Kotlin/Java) and iOS (Swift) wallets.

uniffi::setup_scaffolding!();

pub mod callbacks;
pub mod client;
pub mod error;
pub mod session;
pub mod types;

pub use callbacks::{
    BurnedKeysStore, CryptoNoteChainWalletCallback, CryptoNoteChainWalletTwoPhaseCallback, FeePayerCallback,
    HttpTransportCallback, KeyAllocatorStore, MonotonicClockCallback, WalHeadStore,
};
pub use client::ParnoteClient;
pub use error::{FfiResult, ParnoteError};
pub use session::ParnoteSwapSession;
pub use types::*;

use crate::error::guard_ffi;

/// Returns the crate version of `parnote-ffi-uniffi`.
#[uniffi::export]
pub fn sdk_version() -> String {
    parnote_ffi_common::sdk_version()
}

/// Generates a fresh 24-word English BIP-39 mnemonic using `OsRng`.
#[uniffi::export]
pub fn generate_mnemonic_24() -> String {
    parnote_ffi_common::generate_mnemonic_24()
}

/// One-way ADR-004 bridge from a canonical 32-byte external wallet secret
/// (such as a Zephyr or Monero private spend key) to a deterministic 24-word
/// English BIP-39 mnemonic for Parnote and Solana.
#[uniffi::export]
pub fn derive_parnote_mnemonic_from_external(chain_tag: String, external_secret_32: Vec<u8>) -> FfiResult<String> {
    guard_ffi(move || {
        parnote_ffi_common::derive_parnote_mnemonic_from_external(chain_tag, external_secret_32)
            .map_err(ParnoteError::from)
    })
}

/// Derives a generic 32-byte deterministic target-chain wallet seed from a
/// 24-word Parnote BIP-39 mnemonic and passphrase (ADR-004).
#[uniffi::export]
pub fn derive_target_wallet_seed_from_mnemonic(
    mnemonic: String,
    passphrase: String,
    chain_tag: String,
) -> FfiResult<Vec<u8>> {
    guard_ffi(move || {
        parnote_ffi_common::derive_target_wallet_seed_from_mnemonic(mnemonic, passphrase, chain_tag)
            .map_err(ParnoteError::from)
    })
}

/// Derives a canonical non-zero Ed25519 scalar spend key (`sc_reduce32`) for
/// CryptoNote chains (`"ZPH"`, `"XMR"`) from a 24-word Parnote BIP-39 mnemonic
/// and passphrase (ADR-004).
#[uniffi::export]
pub fn derive_cryptonote_spend_key_from_mnemonic(
    mnemonic: String,
    passphrase: String,
    chain_tag: String,
) -> FfiResult<Vec<u8>> {
    guard_ffi(move || {
        parnote_ffi_common::derive_cryptonote_spend_key_from_mnemonic(mnemonic, passphrase, chain_tag)
            .map_err(ParnoteError::from)
    })
}

/// Returns the exact UTF-8 message an external Solana wallet signs for
/// `derive_external_signer_root`.
#[uniffi::export]
pub fn external_signer_derivation_message(
    wallet_pubkey: String,
    network: FfiNetwork,
    pool_program_id: String,
) -> FfiResult<Vec<u8>> {
    guard_ffi(|| {
        parnote_ffi_common::external_signer_derivation_message(wallet_pubkey, network.into(), pool_program_id)
            .map_err(ParnoteError::from)
    })
}

/// Derives a 64-byte `WalletRoot` from an external Solana wallet's Ed25519
/// signature over `external_signer_derivation_message`.
#[uniffi::export]
pub fn derive_external_signer_root(
    wallet_pubkey: String,
    network: FfiNetwork,
    pool_program_id: String,
    signature_bytes: Vec<u8>,
    passphrase: Option<String>,
    allow_signature_only: bool,
) -> FfiResult<Vec<u8>> {
    guard_ffi(|| {
        parnote_ffi_common::derive_external_signer_root(
            wallet_pubkey,
            network.into(),
            pool_program_id,
            signature_bytes,
            passphrase,
            allow_signature_only,
        )
        .map_err(ParnoteError::from)
    })
}

/// First-setup deterministic signer check (`MIRROR_AND_REGISTRY.md` Section 8.1,
/// `P32-C-P2-2`): verifies two signatures over the derivation message are
/// byte-identical before deriving the 64-byte `WalletRoot`.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn derive_external_signer_root_checked(
    wallet_pubkey: String,
    network: FfiNetwork,
    pool_program_id: String,
    first_signature_bytes: Vec<u8>,
    second_signature_bytes: Vec<u8>,
    passphrase: Option<String>,
    allow_signature_only: bool,
) -> FfiResult<Vec<u8>> {
    guard_ffi(|| {
        parnote_ffi_common::derive_external_signer_root_checked(
            wallet_pubkey,
            network.into(),
            pool_program_id,
            first_signature_bytes,
            second_signature_bytes,
            passphrase,
            allow_signature_only,
        )
        .map_err(ParnoteError::from)
    })
}

/// Decodes and validates a base58 Parnote shielded payment address.
#[uniffi::export]
pub fn decode_shielded_address(address: String) -> FfiResult<FfiDecodedShieldedAddress> {
    guard_ffi(|| parnote_ffi_common::decode_shielded_address(address).map(Into::into).map_err(ParnoteError::from))
}

/// Validates a WebSocket RPC URL against `MIRROR_AND_REGISTRY.md` Section 5.4.
#[uniffi::export]
pub fn validate_wss_endpoint_url(url: String, allow_private: bool) -> FfiResult<()> {
    guard_ffi(|| parnote_ffi_common::validate_wss_endpoint_url(url, allow_private).map_err(ParnoteError::from))
}

/// Validates a CryptoNote `SplitAddress` against its view key and optional spend
/// key (`ESCROW_ED25519.md` Section 9.5, `P32-C-P2-4`).
#[uniffi::export]
pub fn check_split_address(
    split: FfiSplitAddress,
    view_key_hex: String,
    spend_key_hex: Option<String>,
) -> FfiResult<()> {
    guard_ffi(|| {
        parnote_ffi_common::check_split_address(split.into(), view_key_hex, spend_key_hex).map_err(ParnoteError::from)
    })
}

/// Single-trusted-daemon lock verdict evaluation (`ESCROW_ED25519.md` Section
/// 10.2 + `R3-F-P2-03` RingCT v2 `ecdhInfo` wire consistency check).
///
/// **Single-trusted-daemon only:** trusts one daemon for chain facts. Mobile
/// wallets using remote nodes MUST call [`evaluate_lock_verdict_dual`] with
/// two independent daemons (`P32-F-P1-01`).
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_lock_verdict(
    incoming_transfers_json: String,
    daemon_txs_json: String,
    split: FfiSplitAddress,
    view_key_hex: String,
    asset_type: String,
    target_amount: u64,
    target_min_conf: u32,
    bound_tx_hash: Option<String>,
    bound_output_key: Option<String>,
) -> FfiResult<FfiLockVerdict> {
    guard_ffi(|| {
        parnote_ffi_common::evaluate_lock_verdict(
            incoming_transfers_json,
            daemon_txs_json,
            split.into(),
            view_key_hex,
            asset_type,
            target_amount,
            target_min_conf,
            bound_tx_hash,
            bound_output_key,
        )
        .map(Into::into)
        .map_err(ParnoteError::from)
    })
}

/// Dual-daemon lock verdict evaluation (`P32-F-P1-01`, `ESCROW_ED25519.md`
/// Section 10.2 + `R3-F-P2-03` RingCT v2 `ecdhInfo` wire consistency check).
/// Cross-checks two independent daemon `/get_transactions` responses and two
/// `get_block_header_by_height` responses (fork, orphan, confirmation/depth
/// skew `<= 5`, conservative minimum confirmations) inside `parnote-sdk-core`.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_lock_verdict_dual(
    incoming_transfers_json: String,
    daemon_a_txs_response_json: String,
    daemon_b_txs_response_json: String,
    daemon_a_block_headers_json: String,
    daemon_b_block_headers_json: String,
    split: FfiSplitAddress,
    view_key_hex: String,
    asset_type: String,
    target_amount: u64,
    target_min_conf: u32,
    bound_tx_hash: Option<String>,
    bound_output_key: Option<String>,
) -> FfiResult<FfiLockVerdict> {
    guard_ffi(|| {
        parnote_ffi_common::evaluate_lock_verdict_dual(
            incoming_transfers_json,
            daemon_a_txs_response_json,
            daemon_b_txs_response_json,
            daemon_a_block_headers_json,
            daemon_b_block_headers_json,
            split.into(),
            view_key_hex,
            asset_type,
            target_amount,
            target_min_conf,
            bound_tx_hash,
            bound_output_key,
        )
        .map(Into::into)
        .map_err(ParnoteError::from)
    })
}

/// Returns the SDK default for `ADR-005` `include_oracle_memo` (`true`).
#[uniffi::export]
pub fn default_include_oracle_memo() -> bool {
    parnote_ffi_common::default_include_oracle_memo()
}

/// Builds and validates a canonical `PNQ1` memo string snapped to the `50 bps`
/// tick grid (`ORACLE_AND_MEMO.md`).
#[uniffi::export]
pub fn build_oracle_memo(
    terms: FfiSwapTerms,
    escrow_program_id: String,
    deployer_fee_bps: u16,
    raw_bid_e8: u64,
    raw_ask_e8: u64,
) -> FfiResult<FfiOracleMemo> {
    guard_ffi(|| {
        parnote_ffi_common::build_oracle_memo(terms.into(), escrow_program_id, deployer_fee_bps, raw_bid_e8, raw_ask_e8)
            .map(Into::into)
            .map_err(ParnoteError::from)
    })
}

/// Strictly parses a canonical `PNQ1` memo string (`ORACLE_AND_MEMO.md`).
#[uniffi::export]
pub fn parse_oracle_memo(memo_str: String) -> FfiResult<FfiOracleMemo> {
    guard_ffi(|| parnote_ffi_common::parse_oracle_memo(memo_str).map(Into::into).map_err(ParnoteError::from))
}

/// Computes the exact integer-only realized `PRICE_E8` for a swap.
#[uniffi::export]
pub fn compute_realized_price_e8(
    asset_chain_tag: String,
    target_amount: u64,
    payout_amount: u64,
    deployer_fee_bps: u16,
) -> FfiResult<u64> {
    guard_ffi(|| {
        parnote_ffi_common::compute_realized_price_e8(asset_chain_tag, target_amount, payout_amount, deployer_fee_bps)
            .map_err(ParnoteError::from)
    })
}

/// Runs bilateral `ADR-005` 2x2 memo negotiation (`local_opt_in` defaults to
/// `true` when `None`) and validates any negotiated memo against `terms`.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn negotiate_oracle_memo(
    local_opt_in: Option<bool>,
    peer_opt_in: bool,
    memo_str: Option<String>,
    terms: FfiSwapTerms,
    escrow_program_id: String,
    deployer_fee_bps: u16,
) -> FfiResult<FfiOracleMemoConfig> {
    guard_ffi(|| {
        parnote_ffi_common::negotiate_oracle_memo(
            local_opt_in,
            peer_opt_in,
            memo_str,
            terms.into(),
            escrow_program_id,
            deployer_fee_bps,
        )
        .map(Into::into)
        .map_err(ParnoteError::from)
    })
}
