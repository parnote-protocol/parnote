// SPDX-License-Identifier: MIT OR Apache-2.0
//! Verifiable hybrid mirror sync (`MIRROR_AND_REGISTRY.md` Sections 2 to 6).
//!
//! Static chunks give fast bootstrap; the direct-RPC tail covers everything
//! after the newest complete chunk; both are replayed through the sync
//! accumulator and accepted only when `>= 2` independent operators report
//! the same `PoolState.sync_accumulator` at `"finalized"`. With every mirror
//! gone the wallet still works: it replays the whole history over RPC.

pub mod chunk;
pub mod registry;
pub mod roots;
pub mod tail;

pub use chunk::{CHUNK_EVENTS, Chunk, ReplayHead, SyncRecord};
