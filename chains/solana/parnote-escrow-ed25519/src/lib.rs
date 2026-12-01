// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-escrow-ed25519`: the Parnote v3 atomic swap adapter between native
//! `SOL` and any CryptoNote-style chain whose spend keys live in the
//! prime-order Ed25519 group (`spec/ESCROW_ED25519.md`, Pinocchio, SBPFv3,
//! deployed `--final`).
//!
//! # Layout
//!
//! | Module | Role | Syscalls |
//! | :--- | :--- | :--- |
//! | [`constants`] | discriminators, seeds, windows, lengths | none |
//! | [`config`] | compile-time `DEPLOYER_FEE_BPS` (`0..=200`) and `DEPLOYER_FEE_RECIPIENT` (ADR-003) | none |
//! | [`terms`] | `SwapTermsV3` (304 B) and `terms_hash` | SHA-256 |
//! | [`curve`] | canonical-encoding and scalar range checks (pure), [`curve::Ed25519Group`] and its syscall implementation | curve25519 (SBPF; host: the validator's `curve25519-dalek` code) |
//! | [`state`] | the state machine, 1-for-1 with `spec/ref-state-machine/src/escrow.rs` | none (pure, trait-abstracted) |
//! | [`layout`] | `EscrowState` full (400 B) and settled (216 B) layouts | none |
//! | [`pool_args`] | the `transact` arguments of the two `parnote-pool` CPIs | none |
//! | [`processor`] | account checks, System and `parnote-pool` CPIs, instruction dispatch | yes |
//!
//! The whole crate is `forbid(unsafe_code)` (the only `unsafe` of the deployed
//! program is inside Pinocchio's entrypoint macros in the program crate).
//! The adapter has no admin key, no pause switch and no upgrade hook. Its only
//! fee is the optional compile-time, success-only `deployer_fee` of ADR-003
//! (reference build: `0` bps). It uses no heap (`no_allocator!` in the program
//! crate); large frames are isolated with `#[inline(never)]`.
//!
//! The deployable SBPF program is the thin `parnote-escrow-ed25519/program`
//! crate (`parnote_escrow_ed25519_program.so`). Keeping this crate an `rlib`
//! lets the program crate be a pure `cdylib` (fat LTO) while host tests, the
//! differential tests and the Phase 2.3 Kani harnesses link this library.
//!
//! # Pool program ID
//!
//! `fund_swap_from_pool` and `settle_to_pool` invoke `parnote_cpi::POOL_PROGRAM_ID`.
//! Build with `--features devnet-test-id` for Devnet, LiteSVM and tests; a build
//! without it is the mainnet build, which stops with a `compile_error!` until
//! Phase 5 pins the mainnet pool program ID in `parnote-cpi`.

#![cfg_attr(target_os = "solana", no_std)]
#![forbid(unsafe_code)]

pub mod config;
pub mod constants;
pub mod curve;
pub mod error;
pub mod layout;
pub mod pool_args;
pub mod processor;
pub mod state;
pub mod terms;

// Phase 2.3 `AWS Kani` proof harnesses (`cargo kani` only).
#[cfg(kani)]
mod kani_proofs;

pub use error::EscrowError;
