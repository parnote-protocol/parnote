// SPDX-License-Identifier: MIT OR Apache-2.0
//! Parnote PEX pure-Rust reference state machines (draft, daytime audit input).
//!
//! * [`bond`] models `parnote-bond` (`spec/BOND.md`).
//! * [`escrow_secp256k1`] models `parnote-escrow-secp256k1` (`spec/ESCROW_SECP256K1.md`).
//!
//! Zero external dependencies. Both models move lamports on an indexed
//! account ledger, so caller-chosen accounts may alias one another exactly as
//! they can on chain (aliasing parity). Cryptography is abstracted: the bond
//! model needs none, and the escrow model reaches secp256k1 only through the
//! [`escrow_secp256k1::SecpGroup`] trait.
//!
//! The check order inside every transition is normative for the differential
//! fuzzer: the on-chain pure functions (`parnote-bond/src/state.rs`,
//! `parnote-escrow-secp256k1/src/state.rs`) return the same error for the same
//! input.

#![forbid(unsafe_code)]

pub mod bond;
pub mod escrow_secp256k1;
