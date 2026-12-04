// SPDX-License-Identifier: MIT OR Apache-2.0
//! Swap engine with a crash-safe encrypted WAL (`ESCROW_ED25519.md` Section
//! 6.4), negotiation checks and seed-only recovery (Section 11).

pub mod engine;
pub mod negotiation;
pub mod oracle_memo;
pub mod recovery;
pub mod rules;
pub mod wal;

pub use engine::{
    Action, InFlight, LockReconcile, Observation, Outcome, OwnOutgoing, Prepared, QuorumHeight, QuorumObs,
    SessionParams, SwapSession, TargetObs, WalState,
};
pub use oracle_memo::{DEFAULT_INCLUDE_ORACLE_MEMO, OracleMemo, OracleMemoConfig};
pub use wal::{Ed25519WalRecord, Role, SecretKind, SwapWal, UserConfirmation, WalRecord};
