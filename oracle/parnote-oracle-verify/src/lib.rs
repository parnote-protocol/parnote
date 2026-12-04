// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-oracle-verify`: zero-unsafe, `wasm32-unknown-unknown`-compatible
//! verifier for `parnote-oracle-v1` signed snapshots, two-tier root -> delegated
//! key chains, `PNQ1` bilateral quote memos, and deterministic 2-RPC replay.

#![forbid(unsafe_code)]

pub mod claims;
pub mod jcs;
pub mod memo;
pub mod replay;
pub mod snapshot;
