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
//!
//! **`monero:XMR` gating.** The row is enabled only in builds with the
//! `devnet` feature (Solana Devnet with Monero stagenet, standard-address
//! prefix `24`). A build without `devnet` (every mainnet build) keeps it
//! disabled with the mainnet prefix `18`, so no configuration can open a
//! mainnet `SOL <-> XMR` swap before the stagenet soak and the target-chain
//! verification of `ESCROW_ED25519.md` Section 1. Monero is a single-asset
//! chain: its outputs, `incoming_transfers` and `get_transfers` entries carry
//! no `asset_type`, and its `transfer` / `sweep_all` take no asset fields
//! ([`AssetInfo::single_asset`], [`wallet::lock::asset_field_matches`]).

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
/// whether this SDK release enables the asset.
///
/// Phase 3.5b enables all four Zephyr protocol assets (`ZPH`, `ZSD`, `ZRS`,
/// `ZYS`). They share one chain, one daemon and one standard-address prefix,
/// and differ only in the `tagged_key.asset_type` of an output, which the lock
/// predicate matches exactly (`Neg-2`, [`wallet::lock::failures`]). `ZYS` is
/// not among the Gate 0 reserved tags of `ESCROW_ED25519.md` Section 1; the
/// escrow program is asset-agnostic and stores any 16-byte tag.
/// `monero:XMR` is enabled only in `devnet` builds (Monero stagenet).
pub const ASSETS: &[AssetInfo] = &[
    AssetInfo {
        chain_tag: "zephyr:ZPH",
        wire_asset: "ZPH",
        address_prefix: wallet::cryptonote::ZEPHYR_STD_PREFIX,
        enabled: true,
        single_asset: false,
    },
    AssetInfo {
        chain_tag: "zephyr:ZSD",
        wire_asset: "ZSD",
        address_prefix: wallet::cryptonote::ZEPHYR_STD_PREFIX,
        enabled: true,
        single_asset: false,
    },
    AssetInfo {
        chain_tag: "zephyr:ZRS",
        wire_asset: "ZRS",
        address_prefix: wallet::cryptonote::ZEPHYR_STD_PREFIX,
        enabled: true,
        single_asset: false,
    },
    AssetInfo {
        chain_tag: "zephyr:ZYS",
        wire_asset: "ZYS",
        address_prefix: wallet::cryptonote::ZEPHYR_STD_PREFIX,
        enabled: true,
        single_asset: false,
    },
    AssetInfo {
        chain_tag: "monero:XMR",
        wire_asset: "XMR",
        address_prefix: MONERO_XMR_PREFIX,
        enabled: MONERO_XMR_ENABLED,
        single_asset: true,
    },
];

/// `monero:XMR` is enabled exactly in `devnet` builds (stagenet soak).
pub const MONERO_XMR_ENABLED: bool = cfg!(feature = "devnet");

/// The `monero:XMR` standard-address prefix of this build: stagenet (`24`)
/// in `devnet` builds, mainnet (`18`) otherwise.
pub const MONERO_XMR_PREFIX: u64 = if MONERO_XMR_ENABLED {
    wallet::cryptonote::MONERO_STAGENET_STD_PREFIX
} else {
    wallet::cryptonote::MONERO_STD_PREFIX
};

/// One row of [`ASSETS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssetInfo {
    pub chain_tag: &'static str,
    pub wire_asset: &'static str,
    pub address_prefix: u64,
    pub enabled: bool,
    /// `true` for a single-asset chain (Monero): its wire outputs and wallet
    /// entries carry no `asset_type`, and wallet RPCs take no asset fields.
    pub single_asset: bool,
}

/// Looks up an `asset_chain_tag` in [`ASSETS`].
pub fn asset_info(chain_tag: &str) -> Option<&'static AssetInfo> {
    ASSETS.iter().find(|a| a.chain_tag == chain_tag)
}

/// Looks up the enabled asset whose target-chain wire asset type is exactly
/// `wire_asset` (case-sensitive). Every enabled row has a distinct wire asset.
pub fn enabled_wire_asset(wire_asset: &str) -> Option<&'static AssetInfo> {
    ASSETS.iter().find(|a| a.enabled && a.wire_asset == wire_asset)
}

/// `true` iff `wire_asset` is an enabled single-asset row (`"XMR"` in `devnet` builds).
pub fn is_single_asset_wire(wire_asset: &str) -> bool {
    enabled_wire_asset(wire_asset).is_some_and(|a| a.single_asset)
}

/// The enabled assets of every chain, in table order.
pub fn enabled_assets() -> impl Iterator<Item = &'static AssetInfo> {
    ASSETS.iter().filter(|a| a.enabled)
}

/// The enabled Zephyr protocol assets, in table order.
pub fn enabled_zephyr_assets() -> impl Iterator<Item = &'static AssetInfo> {
    ASSETS.iter().filter(|a| a.enabled && a.chain_tag.starts_with("zephyr:"))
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
