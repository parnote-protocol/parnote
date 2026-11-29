// SPDX-License-Identifier: CC0-1.0
//! Parnote v3 pure-Rust reference state machines.
//!
//! * [`pool`] models `parnote-pool` `transact` (PROTOCOL_POOL.md).
//! * [`escrow`] models `parnote-escrow-ed25519` (ESCROW_ED25519.md), including the
//!   2-transaction shielded opening (`create_swap`, `fund_swap_from_pool`), `open_swap_public`,
//!   `close_unfunded`, the window guards, rogue-key rejection and the ADR-003 payout table.
//!
//! Zero external dependencies. Cryptography (Poseidon, SHA-256, Groth16, Ed25519) is
//! abstracted behind traits so the state transitions can be property-tested in
//! isolation; the byte-exact primitives are covered by `spec/ref-vectors`.

#![forbid(unsafe_code)]

pub mod escrow;
pub mod pool;
pub mod toy;
