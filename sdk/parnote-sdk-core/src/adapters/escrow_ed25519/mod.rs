// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `parnote-escrow-ed25519` adapter (`ESCROW_ED25519.md`, frozen at
//! `66ba674`): split-key Ed25519 swaps against CryptoNote target chains.
//!
//! - [`escrow`]: `SwapTermsV3`, PDAs, the 12 instruction encoders and the
//!   `EscrowState` decoders.
//! - [`swap`]: the Section 6.4 engine, its WAL record schema, negotiation
//!   checks and seed-only recovery.
//! - [`wallet`]: the `CryptoNoteChainWallet` trait, the reorg-safe lock
//!   predicate and the `wallet2` implementation.
//!
//! The crate root re-exports these three modules as `crate::escrow`,
//! `crate::swap` and `crate::wallet` for convenience.

pub mod escrow;
pub mod swap;
pub mod wallet;

/// The adapter identifier bound into WAL headers and AAD.
pub const ADAPTER_ID: &str = "escrow-ed25519";

/// Key-derivation roles reserved for this adapter (`MIRROR_AND_REGISTRY.md`
/// Section 8.2): `1` = `alice_refund_auth`, `2` = `bob_claim_auth`.
pub const KEY_ROLES: [u32; 2] = [1, 2];

/// The single canonical asset table of this adapter: `asset_chain_tag`, the
/// target-chain wire asset type, the standard-address network prefix, and
/// whether this SDK release enables the asset (`ESCROW_ED25519.md` Section 1:
/// only `zephyr:ZPH` is live-verified).
pub const ASSETS: &[AssetInfo] = &[
    AssetInfo {
        chain_tag: "zephyr:ZPH",
        wire_asset: "ZPH",
        address_prefix: wallet::cryptonote::ZEPHYR_STD_PREFIX,
        enabled: true,
    },
    AssetInfo {
        chain_tag: "zephyr:ZSD",
        wire_asset: "ZSD",
        address_prefix: wallet::cryptonote::ZEPHYR_STD_PREFIX,
        enabled: false,
    },
    AssetInfo {
        chain_tag: "zephyr:ZRS",
        wire_asset: "ZRS",
        address_prefix: wallet::cryptonote::ZEPHYR_STD_PREFIX,
        enabled: false,
    },
    AssetInfo {
        chain_tag: "monero:XMR",
        wire_asset: "XMR",
        address_prefix: wallet::cryptonote::MONERO_STD_PREFIX,
        enabled: false,
    },
];

/// One row of [`ASSETS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssetInfo {
    pub chain_tag: &'static str,
    pub wire_asset: &'static str,
    pub address_prefix: u64,
    pub enabled: bool,
}

/// Looks up an `asset_chain_tag` in [`ASSETS`].
pub fn asset_info(chain_tag: &str) -> Option<&'static AssetInfo> {
    ASSETS.iter().find(|a| a.chain_tag == chain_tag)
}

/// Looks up an asset that this release enables.
pub fn enabled_asset(chain_tag: &str) -> crate::Result<&'static AssetInfo> {
    match asset_info(chain_tag) {
        Some(a) if a.enabled => Ok(a),
        _ => Err(crate::error::Error::Refused(alloc::format!("asset {chain_tag} is not enabled"))),
    }
}

impl crate::adapters::AdapterId for swap::wal::Ed25519WalRecord {
    const ADAPTER_ID: &'static str = ADAPTER_ID;
}
