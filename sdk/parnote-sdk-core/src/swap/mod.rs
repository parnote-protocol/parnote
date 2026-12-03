// SPDX-License-Identifier: MIT OR Apache-2.0
//! Swap engine with a crash-safe encrypted WAL (`ESCROW_ED25519.md` Section
//! 6.4), negotiation checks and seed-only recovery (Section 11).

pub mod engine;
pub mod negotiation;
pub mod recovery;
pub mod rules;
pub mod wal;

pub use engine::{Action, Observation, Outcome, Prepared, QuorumObs, SessionParams, SwapSession, TargetObs};
pub use wal::{Role, SecretKind, SwapWal, WalRecord};
