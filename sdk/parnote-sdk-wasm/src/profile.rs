// SPDX-License-Identifier: MIT OR Apache-2.0
//! The pinned Devnet profile of the web wallet.
//!
//! Every value that decides what the wallet trusts is compiled into the
//! `.wasm` (whose SHA-256 the signed build manifest pins): program IDs and
//! ELF hashes, the escrow deployment, the oracle root (via
//! `parnote-oracle-verify`), the directory signer, the build-manifest signer
//! and the default endpoints. The page can add RPC endpoints, never replace a
//! pin. Values match the live Devnet (`GATE3_CHAOS_REPORT.md` Sections 13 to
//! 17); a production profile passes the `ADR-001` Phase 5 review gate first.

use parnote_ffi_common::types::CommonDevnetPinsConfig;
use serde_json::{Value, json};

/// Cluster name used in the Section 8.1 derivation message.
pub const NETWORK: &str = "devnet";

/// `parnote-pool` (`--final`), Devnet.
pub const POOL_PROGRAM_ID: &str = "E7bCK8KNgiTyDQ1aMBSYLN13PqtMRi6U9epGm1FbPiVX";
pub const POOL_ELF_LEN: u32 = 44_048;
pub const POOL_ELF_SHA256: &str = "b7fc96662a4839a55c60bb00aa6312af337f380af013a71903d31b042a6f6a97";
/// `PoolState` PDA of the Devnet pool (display only; the SDK derives it).
pub const POOL_STATE_PDA: &str = "8JQTpyJgEzEi3Z5vVXLLDtEUZGHXLSFJ7wXA3YXrfaHW";

/// Primary escrow adapter (`parnote-escrow-ed25519`, 50 bps, `--final`).
pub const ESCROW_PROGRAM_ID: &str = "DctaTSeR4Mpeo46h13qbo9jVvKeG3oYLFBdmnpsaNkEy";
pub const ESCROW_ELF_LEN: u32 = 53_784;
pub const ESCROW_ELF_SHA256: &str = "bcbb908527114bf0dc66ccab3d2ea6c838a094b150284040c3dfbf73ba2ebf12";
pub const ESCROW_FEE_BPS: u16 = 50;
/// Secondary escrow adapter (100 bps, `--final`), listed for display.
pub const ESCROW2_PROGRAM_ID: &str = "H6ckXLTtyA3CKiZNwNHqYktyWS3NzhbXbzY7biuxte98";
pub const ESCROW2_FEE_BPS: u16 = 100;
/// Devnet deployer fee recipient compiled into both adapters.
pub const DEPLOYER_FEE_RECIPIENT: &str = "AEUEzpf4jVWny16Jhxn8KJKqAtcAWDAoHxkyeJyjJBVc";

/// `DIRECTORY_EXPECTED_PUBKEY` of `directory-dev.parnote.org`.
pub const DIRECTORY_PUBKEY: &str = "CkLMJoAbPg5yLcuaKUVQKwFW573bmGwzwhHRxAP8roaq";

/// Ed25519 key that signs the web build manifest (published Devnet builds).
/// Its secret half never enters a repository.
#[cfg(not(feature = "e2e-local"))]
pub const MANIFEST_SIGNER_PUBKEY: &str = "2sqrNxSPxWFDpkTadTzKjLYgYgB7g87vDBn9Tqcf1waM";

/// Ephemeral test key that signs only the local end-to-end build
/// (`dist-e2e`). A published `.wasm` never trusts it, and an `e2e-local`
/// `.wasm` never trusts the Devnet key, so neither manifest can be replayed
/// against the other build. Its secret half never enters a repository.
#[cfg(feature = "e2e-local")]
pub const MANIFEST_SIGNER_PUBKEY: &str = "4uQDYXkaiBt7tRLg3mScsev1vjdF7L2Vu4FDpZuhhgdo";

/// The `features` value the signed manifest must carry for this `.wasm`
/// (`"none"` in published builds, `"e2e-local"` in the local harness build).
pub const BUILD_FEATURES: &str = if cfg!(feature = "e2e-local") { "e2e-local" } else { "none" };

/// Devnet per-swap payout cap enforced by the web wallet (1 SOL).
pub const DEVNET_SWAP_CAP_LAMPORTS: u64 = 1_000_000_000;

/// Default HTTPS endpoints of the Devnet services.
pub mod endpoints {
    pub const MIRROR: &str = "https://mirror-dev.parnote.org";
    pub const DIRECTORY: &str = "https://directory-dev.parnote.org/parnote-registry.json";
    pub const ORACLE_API: &str = "https://oracle-api-dev.parnote.org";
    pub const MAKER_API: &str = "https://maker-api-dev.parnote.org";
    pub const FAUCET: &str = "https://faucet.parnote.org";
    pub const ZEPHYR_RPC: &str = "https://zph-dev.parnote.org";
    /// The Parnote Solana gateway legs (Bearer token delivered in a header).
    pub const SOL_GATEWAY_A: &str = "https://sol-dev.parnote.org/a";
    pub const SOL_GATEWAY_B: &str = "https://sol-dev.parnote.org/b";
    /// Default Leg 1: the wallet origin's own same-origin proxy to the Parnote
    /// gateway group A (the server adds its token; the browser never holds
    /// one). A path, resolved by the Worker against its own origin
    /// (`https://wallet-dev.parnote.org/rpc/a` in production, the loopback
    /// test origin in the `e2e-local` harness), so both exercise the same
    /// same-origin request.
    pub const SOL_PROXY_PATH: &str = "/rpc/a";
    /// Default Leg 2: the independent second operator on another registrable
    /// domain.
    #[cfg(not(feature = "e2e-local"))]
    pub const SOL_PUBLIC: &str = "https://api.devnet.solana.com";
    /// The `e2e-local` harness replaces Leg 2 with a loopback mock (distinct
    /// host key `localhost`), so the test suite never reaches the live public
    /// Devnet RPC.
    #[cfg(feature = "e2e-local")]
    pub const SOL_PUBLIC: &str = "http://localhost:8413/rpc-b";
}

/// Default Leg 1 operator label (`/rpc/a`, gateway group A: Helius with
/// Alchemy failover).
pub const SOL_PROXY_OPERATOR: &str = "parnote-devnet";
/// Default Leg 2 operator label.
pub const SOL_PUBLIC_OPERATOR: &str = "solana-public";
/// Per-leg client request caps. Leg 1 stays under the proxy's per-IP limit
/// (15 r/s); Leg 2 under the public Devnet RPC's per-IP limit.
pub const SOL_PROXY_RPS: u32 = 12;
pub const SOL_PUBLIC_RPS: u32 = 8;

/// `true` in the local end-to-end build only (loopback RPC legs allowed).
pub const ALLOW_PRIVATE_URLS: bool = cfg!(feature = "e2e-local");

pub fn devnet_pins() -> CommonDevnetPinsConfig {
    CommonDevnetPinsConfig {
        pool_program_id: POOL_PROGRAM_ID.into(),
        pool_elf_len: POOL_ELF_LEN,
        pool_elf_sha256_hex: POOL_ELF_SHA256.into(),
        escrow_program_id: ESCROW_PROGRAM_ID.into(),
        escrow_elf_len: ESCROW_ELF_LEN,
        escrow_elf_sha256_hex: ESCROW_ELF_SHA256.into(),
        deployer_fee_bps: ESCROW_FEE_BPS,
        deployer_fee_recipient: DEPLOYER_FEE_RECIPIENT.into(),
    }
}

/// The default RPC legs: the same-origin proxy (a path the Worker resolves
/// against its origin) plus the independent public Devnet operator. Distinct
/// operators on distinct registrable domains, so a fresh wallet meets the
/// `>= 2` quorum with zero manual entry; the page can add legs, never a token
/// for the proxy.
pub fn default_legs() -> Value {
    json!([
        { "url": endpoints::SOL_PROXY_PATH, "operator_id": SOL_PROXY_OPERATOR, "rps_cap": SOL_PROXY_RPS, "same_origin": true },
        { "url": endpoints::SOL_PUBLIC, "operator_id": SOL_PUBLIC_OPERATOR, "rps_cap": SOL_PUBLIC_RPS, "same_origin": false },
    ])
}

/// The profile as JSON for the UI (public data only).
pub fn profile_json() -> Value {
    json!({
        "name": "devnet",
        "network": NETWORK,
        "e2e_local_build": ALLOW_PRIVATE_URLS,
        "pool": {
            "program_id": POOL_PROGRAM_ID,
            "elf_len": POOL_ELF_LEN,
            "elf_sha256": POOL_ELF_SHA256,
            "pool_state": POOL_STATE_PDA,
        },
        "escrow": {
            "program_id": ESCROW_PROGRAM_ID,
            "elf_len": ESCROW_ELF_LEN,
            "elf_sha256": ESCROW_ELF_SHA256,
            "deployer_fee_bps": ESCROW_FEE_BPS,
            "fee_recipient": DEPLOYER_FEE_RECIPIENT,
            "secondary": { "program_id": ESCROW2_PROGRAM_ID, "deployer_fee_bps": ESCROW2_FEE_BPS },
        },
        "oracle_root_pubkey": parnote_oracle_verify::snapshot::DEV_ROOT_PUBKEY,
        "oracle_genesis_hash": parnote_oracle_verify::snapshot::DEVNET_GENESIS_HASH,
        "directory_pubkey": DIRECTORY_PUBKEY,
        "manifest_signer_pubkey": MANIFEST_SIGNER_PUBKEY,
        "build_features": BUILD_FEATURES,
        "devnet_swap_cap_lamports": DEVNET_SWAP_CAP_LAMPORTS,
        "prover_pk_sha256": parnote_sdk_core::hex::encode(&parnote_sdk_core::prover::pins::DEVNET_PK_ARK_SHA256),
        "endpoints": {
            "mirror": endpoints::MIRROR,
            "directory": endpoints::DIRECTORY,
            "oracle_api": endpoints::ORACLE_API,
            "maker_api": endpoints::MAKER_API,
            "faucet": endpoints::FAUCET,
            "zephyr_rpc": endpoints::ZEPHYR_RPC,
            "sol_gateway_a": endpoints::SOL_GATEWAY_A,
            "sol_gateway_b": endpoints::SOL_GATEWAY_B,
            "sol_public": endpoints::SOL_PUBLIC,
            "sol_proxy_path": endpoints::SOL_PROXY_PATH,
        },
        "default_legs": default_legs(),
        "asset_tags": {
            "adr004_chain_tag": crate::pure::ADR004_CHAIN_TAG_ZPH,
            "escrow_asset_tag": parnote_sdk_core::escrow::AssetChainTag::ZEPHYR_ZPH,
            "swap_enabled": crate::pure::swap_assets().iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            "swap_wire_assets": crate::pure::swap_assets().iter().map(|(_, w)| *w).collect::<Vec<_>>(),
            "view_transfer_only": Vec::<&str>::new(),
        },
    })
}
