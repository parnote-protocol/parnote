// SPDX-License-Identifier: MIT OR Apache-2.0
//! The WAL record schema of the `escrow-ed25519` adapter. The encrypted,
//! hash-chained framing is adapter-independent and lives in [`crate::wal`];
//! this module only defines the records of the Section 6.4 state machine.

use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::escrow::{T0Profile, ix::EscrowIxKind};
pub use crate::wal::{SwapWal, WalHeader, WalSchema};

/// Sensitive string inside a WAL record (e.g. base64 `tx_metadata`), zeroized
/// on drop and redacted in `Debug` output. Serializes as a plain JSON string.
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizedString(pub Zeroizing<String>);

impl ZeroizedString {
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for ZeroizedString {
    fn from(s: String) -> Self {
        ZeroizedString(Zeroizing::new(s))
    }
}

impl From<&str> for ZeroizedString {
    fn from(s: &str) -> Self {
        ZeroizedString(Zeroizing::new(String::from(s)))
    }
}

impl core::ops::Deref for ZeroizedString {
    type Target = str;
    fn deref(&self) -> &str {
        self.0.as_str()
    }
}

impl core::fmt::Debug for ZeroizedString {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "<redacted:{} bytes>", self.0.len())
    }
}

impl Serialize for ZeroizedString {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for ZeroizedString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(|s| ZeroizedString(Zeroizing::new(s)))
    }
}

/// Which party this device plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Role {
    Alice,
    Bob,
}

/// The secret a party broadcasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SecretKind {
    Claim,
    Refund,
}

/// What a [`Ed25519WalRecord::UserConfirmed`] record confirms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum UserConfirmation {
    /// Section 6.4 item 2: a fresh `claim_window + 60` s timer cannot finish
    /// before `t2 - 900`; the user confirmed the refund from `Ready` anyway.
    RefundFromReadyWithoutFullTimer,
}

/// WAL records (the transitions of the Section 6.4 state machine).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Ed25519WalRecord {
    /// First record: agreed terms (308 bytes, hex), role and auth key index.
    Negotiated {
        role: Role,
        terms_hex: String,
        key_index: u32,
        opening: Option<EscrowIxKind>,
        /// The item 10 `t0` profile, re-checked when Bob locks.
        t0_profile: T0Profile,
        /// Restored by seed-only recovery: the recovered-party rules apply for
        /// the whole life of the swap, across every restart.
        recovered: bool,
        /// Set for a session rebuilt from the on-chain state alone: the
        /// authoritative `terms_hash`. The target-chain fields of `terms_hex`
        /// (`target_amount`, `target_min_conf`) are then unknown.
        terms_hash_hex: Option<String>,
        /// `ADR-005`: bilaterally negotiated memo inclusion (persisted before
        /// any signature). Defaults to `false` when loading pre-ADR-005 WALs.
        #[serde(default)]
        include_oracle_memo: bool,
        /// `ADR-005`: exact canonical `PNQ1:...` memo string persisted from
        /// negotiation when `include_oracle_memo == true`.
        #[serde(default)]
        oracle_memo: Option<String>,
        /// Target-chain sweep destination bound at negotiation (`Carbon S2 L-01`).
        #[serde(default)]
        target_destination: Option<String>,
        /// Solana settlement destination (base58) bound at negotiation (`Carbon S2 L-01`).
        #[serde(default)]
        settle_destination: Option<String>,
    },
    /// The chain was observed ahead of this log (a restored or truncated
    /// WAL): the recovered-party rules apply from here on.
    Recovered { reason: String },
    /// `INTENT_TARGET_LOCK` (Bob): written and synced before the target-chain
    /// lock is built or sent.
    IntentTargetLock { address: String, amount: u64 },
    /// Two-phase lock: the signed, not yet relayed transaction metadata
    /// (base64-encoded `tx_metadata` for `wallet-rpc` `relay_tx`). Re-relaying
    /// the same metadata is idempotent (its key images conflict with themselves).
    TargetLockBuilt { tx_hash: String, tx_metadata_b64: ZeroizedString },
    /// The lock transaction hash (relayed, or adopted from the target chain).
    TargetLockSent { tx_hash: String },
    /// Reconciliation found no lock on the target chain, confirmed by the
    /// sending wallet's own history or across several target-chain blocks
    /// (terminal states only).
    LockAbsent,
    /// `SECRET_BROADCAST(kind)`: written and synced before the first send of
    /// `claim(s_b)` / `refund(s_a)`. Irrevocable.
    SecretBroadcast {
        kind: SecretKind,
        /// `SECRET_BROADCAST(claim)`: the on-chain `t_claim_deadline` of the
        /// `Ready` view the first `claim` was decided on, restored on resume
        /// so already-signed `claim` bytes can be rebroadcast (and re-signs
        /// gated) after a restart before any new quorum view. `None` for
        /// `refund` and in WALs written before this field existed
        /// (`#[serde(default)]`); omitted from the encoding when `None`, so
        /// such records keep their exact earlier bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        t_claim_deadline: Option<i64>,
    },
    /// An escrow transaction was signed (written before it is sent): in flight
    /// until finalized or expired. `wire_hex` is the signed transaction, kept
    /// so it can be rebroadcast after a restart.
    TxSigned { kind: EscrowIxKind, sig_hex: String, last_valid_block_height: u64, wire_hex: String },
    /// The transaction was observed in a finalized block (`landed`) or expired.
    TxResolved { sig_hex: String, landed: bool },
    /// `LOCAL_ABORTED` (Bob): written and synced before co-signing `cancel_mutual`.
    LocalAborted,
    /// A terminal status observed at `"finalized"` on `>= 2` RPCs, with the
    /// revealed counterparty scalar when the state carried one.
    TerminalObserved { status: u8, revealed_hex: Option<String> },
    /// The revealed counterparty scalar, captured after the terminal record.
    RevealedObserved { revealed_hex: String },
    /// The user answered an `Action::NeedsUser` request.
    UserConfirmed { what: UserConfirmation },
    /// Target-chain sweep scheduled (jitter `+5..30 min`).
    SweepPlanned { not_before_utc: i64 },
    /// The sweep was broadcast; confirmation is still pending.
    SweepSent { tx_hashes: Vec<String> },
    /// The sweep has a confirmed receipt at the destination.
    SweepConfirmed { tx_hash: String },
    /// This party co-signed an early `close_settled_state`.
    CloseCosigned,
    /// `StateAlreadyExists` on an `Unfunded` state (Gate 2 audit `A-P2-1`): these terms are dead.
    Abandoned { reason: String },
}

/// Short alias kept for the existing API.
pub type WalRecord = Ed25519WalRecord;

impl WalSchema for Ed25519WalRecord {
    const SCHEMA_VERSION: u16 = 1;
}
