// SPDX-License-Identifier: MIT OR Apache-2.0
//! Burned pool key indices (`MIRROR_AND_REGISTRY.md` Section 9.1).
//!
//! Disclosing `sk_j` in an Origin Receipt burns index `j`: every holder of
//! the receipt, and the payer of any later note to `owner_pk_j` (who knows
//! its opening), can spend notes owned by `sk_j`. The wallet therefore:
//!
//! - never issues the address of a burned index again;
//! - never credits a note that arrives on a burned index: such a note is
//!   [`NoteSafety::BurnedUnsafe`] until the wallet has moved it to a fresh key
//!   and that move is finalized (a payment to a burned address is not a payment);
//! - persists the set with the rest of the wallet state ([`BurnedKeys::to_bytes`]).

use alloc::{collections::BTreeSet, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::error::{Result, err};

/// The persisted set of burned pool key indices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnedKeys {
    burned: BTreeSet<u32>,
}

/// Whether a received note may be credited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoteSafety {
    /// A normal note: credit it.
    Credited,
    /// A note on a burned index: show it as unsafe, never credit it, sweep it
    /// to a fresh key at once and credit only the finalized sweep output.
    BurnedUnsafe,
}

impl BurnedKeys {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn burn(&mut self, j: u32) {
        self.burned.insert(j);
    }

    pub fn is_burned(&self, j: u32) -> bool {
        self.burned.contains(&j)
    }

    /// Refuses to issue the address of a burned index.
    pub fn check_issue(&self, j: u32) -> Result<()> {
        if self.is_burned(j) {
            return Err(err!(Refused, "pool key index {j} is burned by a receipt disclosure; never issue it again"));
        }
        Ok(())
    }

    /// The smallest index `>= from` that is not burned.
    pub fn next_unburned(&self, from: u32) -> Option<u32> {
        (from..=u32::MAX).find(|j| !self.is_burned(*j))
    }

    pub fn classify(&self, key_index: u32) -> NoteSafety {
        if self.is_burned(key_index) { NoteSafety::BurnedUnsafe } else { NoteSafety::Credited }
    }

    pub fn indices(&self) -> impl Iterator<Item = u32> + '_ {
        self.burned.iter().copied()
    }

    /// Canonical persistence form (JSON).
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        serde_json::from_slice(b).map_err(|e| err!(Encoding, "burned key set: {e}"))
    }
}
