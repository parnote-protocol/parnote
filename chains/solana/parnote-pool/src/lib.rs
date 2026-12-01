// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-pool`: the Parnote v3 shielded native `SOL` pool
//! (`spec/PROTOCOL_POOL.md`, Pinocchio, SBPFv3, deployed `--final`).
//!
//! # Layout
//!
//! | Module | Role | Syscalls |
//! | :--- | :--- | :--- |
//! | [`math`] | `< r` check, packing, TVL cap, solvency, ring index | none (pure) |
//! | [`state`] | the state machine, 1-for-1 with `spec/ref-state-machine/src/pool.rs` | none (pure, trait-abstracted) |
//! | [`layout`] | zero-copy `PoolState` (1,144 B) and `RootHistory` (131,072 B) | none |
//! | [`crypto`], [`groth16`], [`bn254`] | Poseidon, SHA-256, alt_bn128 | SBPF only (host: validator reference code) |
//! | [`vk`] | embedded verifying key and the `DEVNET_TEST_ONLY` compile-time blocklist | none |
//! | [`processor`] | account checks, CPIs, instruction dispatch | yes |
//!
//! The pool has no admin key, no pause switch, no fee, no upgrade hook and no
//! swap logic. It uses no heap (`no_allocator!`); large frames are isolated
//! with `#[inline(never)]`.
//!
//! The deployable SBPF program is the thin `parnote-pool/program` crate
//! (`parnote_pool_program.so`), which only declares the Pinocchio entrypoint
//! around [`processor::process_instruction`]. Keeping this crate an `rlib`
//! lets the program crate be a pure `cdylib` (fat LTO) while host tests, the
//! differential tests and the Phase 2.3 Kani harnesses link this library.
//!
//! # Verifying key
//!
//! Build with `--features devnet-test-vk` for Devnet, LiteSVM and tests. A
//! build without it is the mainnet build: it refuses to compile until the
//! Phase 5 ceremony key is provisioned, and rejects the `DEVNET_TEST_ONLY` key
//! at compile time (see [`vk`]).
//!
//! # Unsafe code
//!
//! `unsafe_code` is denied crate-wide. The only permitted exceptions are the
//! scoped `#[allow(unsafe_code)]` items around the syscall FFI ([`bn254`],
//! [`crypto`]) and the alignment-1 zero-copy overlay ([`layout`]). [`math`],
//! [`state`], [`groth16`], [`vk`] and [`processor`] are `forbid(unsafe_code)`.

#![cfg_attr(target_os = "solana", no_std)]
#![deny(unsafe_code)]

pub mod bn254;
pub mod constants;
pub mod crypto;
pub mod error;
pub mod groth16;
pub mod layout;
pub mod math;
pub mod processor;
pub mod state;
pub mod vk;

// Phase 2.3 `AWS Kani` proof harnesses (`cargo kani` only).
#[cfg(kani)]
mod kani_proofs;

pub use error::PoolError;
