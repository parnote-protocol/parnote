// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic `claims_root_sha256` hash-chain (`ORACLE_AND_MEMO.md` Section 9.4).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const CLAIMS_DOMAIN_TAG: &[u8] = b"parnote-oracle-claims-v1\x00";

/// One eligible bilateral-memo claim record committed into `claims_root_sha256`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimRecord {
    pub claim_slot: u64,
    pub init_slot: u64,
    pub adapter_program_id_b58: String,
    pub state_pda_b58: String,
    pub asset: String,
    pub payout_lamports: u64,
    pub target_amount: u64,
    pub bid_e8: u64,
    pub ask_e8: u64,
}

impl ClaimRecord {
    pub fn mid_e8(&self) -> u64 {
        ((self.bid_e8 as u128 + self.ask_e8 as u128) / 2) as u64
    }

    pub fn canonical_line(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.claim_slot,
            self.init_slot,
            self.adapter_program_id_b58,
            self.state_pda_b58,
            self.asset,
            self.payout_lamports,
            self.target_amount,
            self.bid_e8,
            self.ask_e8,
            self.mid_e8()
        )
    }
}

/// Computes `claims_root_sha256` as a 64-char lowercase hex string over records
/// sorted lexicographically by `(claim_slot, state_pda_b58, adapter_program_id_b58)`.
pub fn compute_claims_root_sha256(records: &[ClaimRecord]) -> String {
    let mut sorted: Vec<&ClaimRecord> = records.iter().collect();
    sorted.sort_by(|a, b| {
        (
            a.claim_slot,
            a.state_pda_b58.as_str(),
            a.adapter_program_id_b58.as_str(),
        )
            .cmp(&(
                b.claim_slot,
                b.state_pda_b58.as_str(),
                b.adapter_program_id_b58.as_str(),
            ))
    });

    let mut h: [u8; 32] = Sha256::digest(CLAIMS_DOMAIN_TAG).into();
    for rec in sorted {
        let line = rec.canonical_line();
        let bytes = line.as_bytes();
        let mut hasher = Sha256::new();
        hasher.update(h);
        hasher.update((bytes.len() as u32).to_be_bytes());
        hasher.update(bytes);
        h = hasher.finalize().into();
    }
    hex::encode(h)
}
