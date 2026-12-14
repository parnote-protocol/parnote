// SPDX-License-Identifier: MIT OR Apache-2.0
//! # `parnote-sdk-core`
//!
//! Platform-agnostic client core of Parnote v3: local keys (`ND-24`), the
//! frozen `89 B` note encryption (`ND-25`), the `parnote-pool` and
//! `parnote-escrow-ed25519` wire encoders (identical to the Gate 2 ELFs at
//! `d01e224`), verifiable hybrid mirror sync, a capability-aware
//! multi-operator RPC router, the swap engine with its crash-safe encrypted
//! write-ahead log (`ESCROW_ED25519.md` Section 6.4), seed-only recovery, the
//! `CryptoNoteChainWallet` trait and the Groth16 prover.
//!
//! All platform I/O sits behind [`platform`] traits. The `native` feature
//! (default) adds host implementations; the `wasm` feature builds the same core
//! for `wasm32-unknown-unknown`.
//!
//! | Module | Specification |
//! | :--- | :--- |
//! | [`crypto`] | `PROTOCOL_POOL.md` 2, 9, 10; `ESCROW_ED25519.md` 4, 9 |
//! | [`pool`] | `PROTOCOL_POOL.md` 4 to 12; `CPI_INTERFACE.md` |
//! | [`adapters`] | per-adapter namespaces (`adapters::escrow_ed25519`, `adapters::escrow_secp256k1`) |
//! | [`bond`] | `BOND.md` (`parnote-bond` client) |
//! | [`escrow`] | `ESCROW_ED25519.md` 3, 5, 7, 8, 12 (re-export) |
//! | [`note`] | `PROTOCOL_POOL.md` 13, 14; `MIRROR_AND_REGISTRY.md` 7, 9 |
//! | [`keys`] | `MIRROR_AND_REGISTRY.md` 8 (`ND-24`) |
//! | [`mirror`] | `MIRROR_AND_REGISTRY.md` 2 to 6 |
//! | [`rpc`] | `MIRROR_AND_REGISTRY.md` 5; `ESCROW_ED25519.md` 6.4 item 2 |
//! | [`swap`] | `ESCROW_ED25519.md` 6.4, 10, 11 (re-export) |
//! | [`wal`] | adapter-independent encrypted WAL framing |
//! | [`wallet`] | `ESCROW_ED25519.md` 9.5, 10 (re-export) |
//! | [`prover`] | `PROTOCOL_POOL.md` 7, 13 (Gate 1b architecture) |

#![forbid(unsafe_code)]

extern crate alloc;

pub mod adapters;
pub mod bond;
pub mod consts;
pub mod crypto;
pub mod error;
pub mod hex;
pub mod keys;
pub mod mirror;
pub mod note;
pub mod pins;
pub mod platform;
pub mod pool;
#[cfg(feature = "prover")]
pub mod prover;
pub mod rpc;
pub mod solana;
pub mod wal;

pub use adapters::escrow_ed25519::{escrow, swap, wallet};
pub use error::{Error, Result};
