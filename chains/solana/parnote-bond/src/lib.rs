// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-bond`: the Parnote maker capital bond adapter (`spec/BOND.md`,
//! Pinocchio, SBPFv3, deployed `--final`).
//!
//! # Layout
//!
//! | Module | Role | Syscalls |
//! | :--- | :--- | :--- |
//! | [`cluster`] | flexible bond floor and slot delays of the selected cluster feature | none |
//! | [`config`] | compile-time `DEPLOYER_FEE_BPS` (`0..=200`) and `DEPLOYER_FEE_RECIPIENT` | none |
//! | [`constants`] | discriminators, seeds, lengths, account counts | none |
//! | [`layout`] | the 168-byte `BondState` | none |
//! | [`adapter`] | the 220-byte `adapter_data_hash` preimage | SHA-256 |
//! | [`state`] | the state machine, 1-for-1 with `spec/ref-state-machine-pex/src/bond.rs` | none (pure) |
//! | [`pool_args`] | the `transact` arguments of the two `parnote-pool` CPIs | none |
//! | [`processor`] | account checks, System and `parnote-pool` CPIs, dispatch | yes |
//!
//! The crate is `forbid(unsafe_code)`, uses no heap, and has no admin key, no
//! pause switch and no upgrade hook.

#![cfg_attr(target_os = "solana", no_std)]
#![forbid(unsafe_code)]

#[cfg(all(feature = "devnet", feature = "mainnet"))]
compile_error!("select only one cluster feature");
#[cfg(not(any(feature = "devnet", feature = "mainnet")))]
compile_error!("select either feature \"devnet\" or \"mainnet\"");

// `mainnet` never ships the Devnet placeholder pool program ID. (While
// `parnote-cpi` is frozen with its unprovisioned-mainnet `compile_error!`, a
// `mainnet` build stops there first; this guard stays active afterwards.)
#[cfg(feature = "mainnet")]
const _: () = assert!(
    !parnote_cpi::POOL_PROGRAM_ID_IS_PLACEHOLDER,
    "parnote-bond: the mainnet build must not use the placeholder POOL_PROGRAM_ID"
);

pub mod adapter;
pub mod cluster;
pub mod config;
pub mod constants;
pub mod error;
pub mod layout;
pub mod pool_args;
pub mod processor;
pub mod state;

// Phase E `AWS Kani` proof harnesses (`cargo kani` only).
#[cfg(kani)]
mod kani_proofs;

pub use error::BondError;
