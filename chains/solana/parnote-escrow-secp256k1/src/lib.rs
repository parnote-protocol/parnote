// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-escrow-secp256k1`: the Parnote Taproot Key-Handover atomic swap
//! adapter between native `SOL` and secp256k1 Taproot chains (LTC, BTC)
//! (`spec/ESCROW_SECP256K1.md`, Pinocchio, SBPFv3, deployed `--final`).
//!
//! # Layout
//!
//! | Module | Role | Syscalls |
//! | :--- | :--- | :--- |
//! | [`constants`] | discriminators, seeds, windows, lengths | none |
//! | [`config`] | compile-time `DEPLOYER_FEE_BPS` (`0..=200`) and `DEPLOYER_FEE_RECIPIENT` | none |
//! | [`terms`] | `SwapTermsSecp256k1` (316 B) and `terms_hash` | SHA-256 |
//! | [`curve`] | secp256k1 scalar algebra (pure) and [`curve::Secp256k1Group`] over `sol_secp256k1_recover` | secp256k1 recover |
//! | [`state`] | the state machine, 1-for-1 with `spec/ref-state-machine-pex/src/escrow_secp256k1.rs` | none (pure, trait-abstracted) |
//! | [`layout`] | `EscrowStateFull` (448 B) and `EscrowStateSettled` (312 B) | none |
//! | [`pool_args`] | the `transact` arguments of the two `parnote-pool` CPIs | none |
//! | [`processor`] | account checks, System and `parnote-pool` CPIs, dispatch | yes |
//!
//! There is no `punish` (`0x04` is rejected): Bob holds a unilateral CLTV
//! Tapleaf refund on the target chain. The crate is `forbid(unsafe_code)`,
//! uses no heap, and has no admin key, no pause switch and no upgrade hook.

#![cfg_attr(target_os = "solana", no_std)]
#![forbid(unsafe_code)]

#[cfg(all(feature = "devnet", feature = "mainnet"))]
compile_error!("select only one cluster feature");
#[cfg(not(any(feature = "devnet", feature = "mainnet")))]
compile_error!("select either feature \"devnet\" or \"mainnet\"");

#[cfg(feature = "mainnet")]
const _: () = assert!(
    !parnote_cpi::POOL_PROGRAM_ID_IS_PLACEHOLDER,
    "parnote-escrow-secp256k1: the mainnet build must not use the placeholder POOL_PROGRAM_ID"
);

pub mod config;
pub mod constants;
pub mod curve;
pub mod error;
pub mod layout;
pub mod pool_args;
pub mod processor;
pub mod state;
pub mod terms;

// Phase E `AWS Kani` proof harnesses (`cargo kani` only).
#[cfg(kani)]
mod kani_proofs;

pub use error::SecpEscrowError;
