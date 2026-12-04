// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic 2-RPC replay verifier for `parnote-oracle-v1` snapshots.
//!
//! Fetches finalized claim records over `[window_start_slot, finalized_slot]`
//! from at least two independent finalized Solana RPC endpoints, checks exact
//! byte-for-byte agreement across endpoints, and verifies that the recomputed
//! `claims_root_sha256` and `payload_jcs` match the signed snapshot.

use serde::{Deserialize, Serialize};

use crate::{
    claims::{ClaimRecord, compute_claims_root_sha256},
    jcs::canonical_json,
    memo::ParsedPnq1Memo,
    snapshot::VerifiedSnapshot,
};

/// Abstract finalized Solana RPC source used for independent 2-RPC replay.
pub trait FinalizedReplayRpc {
    fn endpoint_id(&self) -> &str;
    fn fetch_finalized_claims(
        &self,
        window_start_slot: u64,
        finalized_slot: u64,
    ) -> Result<Vec<ClaimRecord>, String>;
    fn fetch_genesis_hash(&self) -> Result<String, String>;
}

/// Summary produced by [`replay_verify_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub sequence: u64,
    pub window_start_slot: u64,
    pub finalized_slot: u64,
    pub rpc_count: usize,
    pub claims_count: usize,
    pub recomputed_claims_root_sha256: String,
    pub snapshot_claims_root_sha256: String,
    pub payload_jcs_sha256: String,
    pub exact_match: bool,
}

/// Replays `[window_start_slot, finalized_slot]` across `>= 2` independent
/// finalized RPC endpoints and verifies exact byte-for-byte parity of:
/// 1. Every finalized claim record across all RPC endpoints
/// 2. `claims_root_sha256` against the signed snapshot
/// 3. Canonical `payload_jcs` reproduction
pub fn replay_verify_snapshot(
    snapshot: &VerifiedSnapshot,
    rpcs: &[&dyn FinalizedReplayRpc],
    expected_genesis_hash: &str,
) -> Result<ReplayReport, String> {
    if rpcs.len() < 2 {
        return Err(format!(
            "deterministic replay requires >= 2 independent finalized RPCs, got {}",
            rpcs.len()
        ));
    }

    let mut baseline_claims: Option<Vec<ClaimRecord>> = None;
    let mut seen_ids = std::collections::BTreeSet::new();

    for rpc in rpcs {
        if !seen_ids.insert(rpc.endpoint_id().to_string()) {
            return Err(format!(
                "duplicate RPC endpoint '{}' in replay set; endpoints must be independent",
                rpc.endpoint_id()
            ));
        }
        let genesis = rpc.fetch_genesis_hash()?;
        if genesis != expected_genesis_hash {
            return Err(format!(
                "RPC '{}' genesis hash '{genesis}' != expected '{expected_genesis_hash}'",
                rpc.endpoint_id()
            ));
        }

        let mut claims =
            rpc.fetch_finalized_claims(snapshot.window_start_slot, snapshot.finalized_slot)?;
        for rec in &claims {
            if rec.claim_slot < snapshot.window_start_slot
                || rec.claim_slot > snapshot.finalized_slot
            {
                return Err(format!(
                    "RPC '{}' returned claim slot {} outside [{}, {}]",
                    rpc.endpoint_id(),
                    rec.claim_slot,
                    snapshot.window_start_slot,
                    snapshot.finalized_slot
                ));
            }
            if rec.claim_slot < rec.init_slot.saturating_add(150) {
                return Err(format!(
                    "claim {} violates claim_slot >= init_slot + 150",
                    rec.state_pda_b58
                ));
            }
            let memo_str = format!(
                "PNQ1:{}:{}:{}:{}",
                rec.asset, rec.state_pda_b58, rec.bid_e8, rec.ask_e8
            );
            let _ = ParsedPnq1Memo::parse(memo_str.as_bytes())?;
        }
        claims.sort_by(|a, b| {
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

        if let Some(ref base) = baseline_claims {
            if *base != claims {
                return Err(format!(
                    "RPC '{}' claim set diverged from baseline RPC",
                    rpc.endpoint_id()
                ));
            }
        } else {
            baseline_claims = Some(claims);
        }
    }

    let claims = baseline_claims.unwrap_or_default();
    let recomputed_root = compute_claims_root_sha256(&claims);
    if recomputed_root != snapshot.claims_root_sha256 {
        return Err(format!(
            "recomputed claims_root_sha256 '{recomputed_root}' != signed snapshot '{}'",
            snapshot.claims_root_sha256
        ));
    }

    // Re-canonicalize payload and verify exact JCS parity
    let recanon = canonical_json(&snapshot.payload)?;
    if recanon != snapshot.payload_jcs {
        return Err("re-canonicalized payload_jcs did not match signed snapshot bytes".into());
    }

    Ok(ReplayReport {
        sequence: snapshot.sequence,
        window_start_slot: snapshot.window_start_slot,
        finalized_slot: snapshot.finalized_slot,
        rpc_count: rpcs.len(),
        claims_count: claims.len(),
        recomputed_claims_root_sha256: recomputed_root,
        snapshot_claims_root_sha256: snapshot.claims_root_sha256.clone(),
        payload_jcs_sha256: snapshot.payload_sha256_hex.clone(),
        exact_match: true,
    })
}
