// SPDX-License-Identifier: AGPL-3.0-or-later
//! The pinned Devnet profile of the swap executor: the `v0.1.0-devnet-rc2`
//! program IDs and ELF digests (the same values as
//! `sdk/parnote-sdk-wasm/src/profile.rs`), the default maker and the default
//! Solana RPC legs.
//!
//! The SDK verifies each program's ELF length and SHA-256 against the chain
//! before the first swap (`verify_pins`), so a wrong or replaced deployment
//! fails closed. Mainnet has no profile yet: walletd refuses to execute a
//! swap on Mainnet.

use parnote_ffi_common::types::CommonDevnetPinsConfig;
use serde_json::{Value, json};

/// Release tag the pins come from.
pub const RELEASE: &str = "v0.1.0-devnet-rc2";

/// `parnote-pool` (`--final`).
pub const POOL_PROGRAM_ID: &str = "3gwugYbaw7CtD1kHn4vTSo67ePhR28rvEr6JW2SEY1qG";
pub const POOL_ELF_LEN: u32 = 44_056;
pub const POOL_ELF_SHA256: &str = "ac4a73c429f0a5a34fc9cc1ee5bce8846e783f7c76de79abdb8d69828ecd5c73";

/// `parnote-escrow-ed25519`, 50 bps tier (`--final`).
pub const ESCROW_PROGRAM_ID: &str = "BmxMUPLYJKSsPwQtArLHwU29SdELKnvWrcLWAGR7G8mH";
pub const ESCROW_ELF_LEN: u32 = 53_784;
pub const ESCROW_ELF_SHA256: &str = "062bf8c579e8b0742c51ce13ada7bf073bb570aa0152b9c1237f4d032af535ca";
pub const ESCROW_FEE_BPS: u16 = 50;
/// Deployer fee recipient compiled into the adapter.
pub const DEPLOYER_FEE_RECIPIENT: &str = "AEUEzpf4jVWny16Jhxn8KJKqAtcAWDAoHxkyeJyjJBVc";

/// The frozen global address lookup table (`CPI_INTERFACE.md` Section 7).
pub const FROZEN_ALT: &str = "5uSAK9Kvsmq2G1JAdMHx4EAMotpEuKWVdj7FgDq8E7g1";

/// The default Devnet maker (`--network devnet --allow-devnet-https-over-tor`).
pub const DEVNET_MAKER_KEY: &str = "Fy3ebqc8XAYfUe1q5X9ah29aE5rst7KMCjQrYBX3cJBU";
pub const DEVNET_MAKER_HOST: &str = "maker-api-dev.parnote.org";

/// The default Devnet pool mirror (Telemetry).
pub const DEVNET_MIRROR: &str = "https://mirror-dev.parnote.org";

/// The default public Devnet RPC leg. The SDK router needs at least two
/// independent operators; the second leg is the operator's choice
/// (`solana_rpc` in `walletd.json`).
pub const DEVNET_SOLANA_PUBLIC: &str = "https://api.devnet.solana.com";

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

/// The profile for `hello` (public data only).
pub fn to_json() -> Value {
    json!({
        "release": RELEASE,
        "pool_program_id": POOL_PROGRAM_ID,
        "escrow_program_id": ESCROW_PROGRAM_ID,
        "escrow_fee_bps": ESCROW_FEE_BPS,
        "frozen_alt": FROZEN_ALT,
        "devnet_engine": cfg!(feature = "devnet"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use parnote_sdk_core::solana::pubkey::Pubkey;

    #[test]
    fn pins_are_well_formed() {
        for k in [POOL_PROGRAM_ID, ESCROW_PROGRAM_ID, DEPLOYER_FEE_RECIPIENT, FROZEN_ALT, DEVNET_MAKER_KEY] {
            Pubkey::from_base58(k).unwrap();
        }
        for h in [POOL_ELF_SHA256, ESCROW_ELF_SHA256] {
            parnote_sdk_core::hex::decode_n::<32>(h).unwrap();
        }
        assert_eq!(to_json()["frozen_alt"], FROZEN_ALT);
    }
}
