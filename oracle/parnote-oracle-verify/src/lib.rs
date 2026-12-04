// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-oracle-verify`: zero-unsafe, `wasm32-unknown-unknown`-compatible
//! verifier for `parnote-oracle-v1` signed snapshots, two-tier root -> delegated
//! key chains, `PNQ1` bilateral quote memos, raw Solana transaction decoding,
//! deterministic integer-only aggregation, and 2-RPC standard Solana replay.

#![forbid(unsafe_code)]

pub mod claims;
pub mod engine;
pub mod jcs;
pub mod memo;
pub mod replay;
pub mod snapshot;
pub mod solana_tx;
