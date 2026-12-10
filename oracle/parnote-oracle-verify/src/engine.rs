// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared deterministic, integer-only oracle indexing, adapter verification,
//! and anti-wash aggregation engine (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`,
//! `wasm32`-compatible).
//!
//! Shared identically by both `parnote-oracle-verify` (for full 2-RPC replay
//! verification catching any tampered `spot`, `ma`, `sources`, `status`, or
//! `claims_root`) and `parnote-oracle-services` (for live oracle production).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    claims::{ClaimRecord, compute_claims_root_sha256},
    jcs::canonical_json,
    memo::{ParsedPnq1Memo, asset_mapping},
    snapshot::{OracleEnv, SNAPSHOT_DOMAIN, SNAPSHOT_VERSION},
    solana_tx::{
        EscrowTxEvent, FinalizedTx, MIN_CLAIM_DELAY_SLOTS, ObservedProgramData,
        extract_escrow_events_for_accounting,
    },
};

pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
pub const SWAP_CAP_LAMPORTS: u64 = 15 * LAMPORTS_PER_SOL;
pub const BUCKET_CAP_LAMPORTS: u64 = 30 * LAMPORTS_PER_SOL;
pub const BUCKET_SLOTS_15M: u64 = 2_250;
pub const HOURLY_SLOTS: u64 = 9_000;
pub const WINDOW_24H_SLOTS: u64 = 216_000;
pub const WINDOW_4H_SLOTS: u64 = 36_000;
pub const SPOT_SHRINKAGE_SOL_LAMPORTS: u64 = 10 * LAMPORTS_PER_SOL;
/// Cohort-level ceiling across ALL probation adapters combined (`O-06`).
pub const PROBATION_MAX_WEIGHT_BPS: u64 = 2_000;
pub const SOL_DRIFT_THRESHOLD_BPS: u64 = 300;
pub const ADAPTER_DIVERGENCE_THRESHOLD_BPS: u64 = 300;
pub const SPOT_MA_DIVERGENCE_THRESHOLD_BPS: u64 = 500;
/// Hard ceiling on external SOL/USD feed freshness (`O-09`).
pub const MAX_ALLOWED_FEED_AGE_S: i64 = 60;
/// Hard ceiling on future timestamp skew for SOL/USD samples (`O-09`).
pub const MAX_FEED_FUTURE_SKEW_S: i64 = 5;
/// Maximum allowed Pyth slot lag behind finalized_slot (`~60 s` at 400ms/slot, `O-09`).
pub const MAX_PYTH_SLOT_LAG: u64 = 150;
/// Maximum allowed Pyth slot ahead of finalized_slot.
pub const MAX_PYTH_SLOT_AHEAD: u64 = 15;
/// Minimum distinct fresh SOL/USD sources required for `"OK"` status (`O-09`).
pub const MIN_DISTINCT_SOL_USD_SOURCES: usize = 3;

/// The four Zephyr memo assets of `ORACLE_AND_MEMO.md` Section 2, in the sorted
/// order `build_snapshot_payload` emits them. `oracle-collector` tracks all four
/// by default; `XMR` stays reserved behind explicit configuration.
pub const ZEPHYR_ASSETS: [&str; 4] = ["ZPH", "ZRS", "ZSD", "ZYS"];

/// Baseline enabled asset set of the pure indexer and of replay (`O-15`): only
/// `ZPH`, plus whatever a caller or a signed snapshot explicitly lists.
///
/// This MUST stay `{"ZPH"}`. Replay enables exactly this set plus the assets in
/// the signed `payload.assets`, so a snapshot signed by a `ZPH`-only collector
/// keeps replaying byte-for-byte even when its window holds `ZSD`, `ZRS` or `ZYS`
/// swaps (those were not in its `claims_root_sha256`). Widening this default
/// would break replay of every such historical snapshot.
pub fn default_enabled_assets() -> BTreeSet<String> {
    BTreeSet::from(["ZPH".to_string()])
}

/// All four Zephyr assets as an owned set (the `oracle-collector` default).
pub fn zephyr_assets() -> BTreeSet<String> {
    ZEPHYR_ASSETS.iter().map(|a| a.to_string()).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdapterTier {
    Established,
    Probation,
    Informational,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratedAdapter {
    pub adapter_id: String,
    pub program_id: String,
    pub deployer_fee_bps: u16,
    pub upgrade_authority: Option<String>,
    pub elf_sha256: String,
    pub elf_len: usize,
    pub pinned_deploy_slot: u64,
    pub tier: AdapterTier,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratedAdaptersFile {
    pub version: u64,
    pub adapters: Vec<CuratedAdapter>,
}

impl CuratedAdaptersFile {
    /// Canonical `registry_sha256 = SHA256(JCS(oracle-adapters.json))`.
    pub fn registry_sha256(&self) -> Result<String, String> {
        let v: Value =
            serde_json::to_value(self).map_err(|e| format!("serialize adapters: {e}"))?;
        let jcs = canonical_json(&v)?;
        Ok(hex::encode(Sha256::digest(jcs.as_bytes())))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdapterRuntimeStatus {
    Active,
    Probation,
    Informational,
    /// Transient `< 2` RPC failure or RPC disagreement (`O-05`): weight 0 for
    /// current cycle only, non-sticky, no retroactive cutoff.
    Unverified,
    /// Real pin mismatch (`O-04`, `O-05`): persisted until pin/`registry_sha256` updates.
    Quarantined,
}

/// Verified per-adapter runtime status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterHealth {
    pub status: AdapterRuntimeStatus,
    pub observed_deploy_slot: u64,
    pub observed_elf_sha256: String,
    pub observed_upgrade_authority: Option<String>,
    pub quarantine_reason: Option<String>,
    pub quarantine_since_slot: Option<u64>,
    pub pinned_deploy_slot_at_quarantine: Option<u64>,
    /// True ONLY in the cycle where this adapter newly transitioned to `Quarantined` (`O-04`).
    #[serde(default)]
    pub newly_quarantined: bool,
    /// Last finalized slot where this adapter passed full ELF + authority + deploy-slot checks.
    #[serde(default)]
    pub last_verified_clean_slot: Option<u64>,
}

/// Finalized on-chain `Program`/`ProgramData` observation from one RPC leg,
/// distinguishing deterministic on-chain anomalies (closed/missing `ProgramData`,
/// wrong owner, corrupted header) from transient RPC transport failures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProgramDataLeg {
    Present(ObservedProgramData),
    Invalid(String),
}

/// Pure evaluation of one curated adapter's `ProgramData` leg outcomes (used by
/// both `AdapterMonitor` and stateless replay verification).
///
/// - `< 2` non-transient RPC legs or any disagreement across legs -> `Unverified`
///   (non-sticky, weight 0 for current cycle only, no retroactive cutoff).
/// - `>= 2` legs agreeing on `ProgramDataLeg::Invalid(reason)` (e.g., closed
///   `ProgramData` account) -> deterministic `Quarantined` with cutoff
///   `last_verified_clean_slot + 1` (or `0` if never verified clean).
/// - `>= 2` legs agreeing on `ProgramDataLeg::Present(obs)` -> full ELF,
///   trailing slack, `upgrade_authority`, and `pinned_deploy_slot` checks.
pub fn evaluate_adapter_leg_outcomes(
    adapter: &CuratedAdapter,
    observed_legs: &[ProgramDataLeg],
    last_verified_clean_slot: Option<u64>,
    current_finalized_slot: u64,
) -> AdapterHealth {
    let first_present = observed_legs.iter().find_map(|l| match l {
        ProgramDataLeg::Present(o) => Some(o),
        ProgramDataLeg::Invalid(_) => None,
    });

    // O-05: Transient < 2 RPC legs or RPC disagreement -> UNVERIFIED (NOT sticky quarantine!)
    if observed_legs.len() < 2 {
        return AdapterHealth {
            status: AdapterRuntimeStatus::Unverified,
            observed_deploy_slot: first_present.map(|o| o.deploy_slot).unwrap_or(0),
            observed_elf_sha256: first_present
                .map(|o| compute_elf_sha256(o, adapter.elf_len))
                .unwrap_or_else(|| "00".repeat(32)),
            observed_upgrade_authority: first_present.and_then(|o| o.upgrade_authority.clone()),
            quarantine_reason: Some(
                "transient: insufficient finalized RPC legs (< 2) for ProgramData verification"
                    .into(),
            ),
            quarantine_since_slot: None,
            pinned_deploy_slot_at_quarantine: None,
            newly_quarantined: false,
            last_verified_clean_slot,
        };
    }

    let first_leg = &observed_legs[0];
    if observed_legs.iter().skip(1).any(|l| l != first_leg) {
        return AdapterHealth {
            status: AdapterRuntimeStatus::Unverified,
            observed_deploy_slot: first_present.map(|o| o.deploy_slot).unwrap_or(0),
            observed_elf_sha256: first_present
                .map(|o| compute_elf_sha256(o, adapter.elf_len))
                .unwrap_or_else(|| "00".repeat(32)),
            observed_upgrade_authority: first_present.and_then(|o| o.upgrade_authority.clone()),
            quarantine_reason: Some("transient: RPC disagreement on finalized ProgramData".into()),
            quarantine_since_slot: None,
            pinned_deploy_slot_at_quarantine: None,
            newly_quarantined: false,
            last_verified_clean_slot,
        };
    }

    let first = match first_leg {
        ProgramDataLeg::Invalid(reason) => {
            let cutoff = last_verified_clean_slot.map_or(0, |clean| clean.saturating_add(1));
            return AdapterHealth {
                status: AdapterRuntimeStatus::Quarantined,
                observed_deploy_slot: 0,
                observed_elf_sha256: "00".repeat(32),
                observed_upgrade_authority: None,
                quarantine_reason: Some(reason.clone()),
                quarantine_since_slot: Some(cutoff),
                pinned_deploy_slot_at_quarantine: Some(adapter.pinned_deploy_slot),
                newly_quarantined: true,
                last_verified_clean_slot,
            };
        }
        ProgramDataLeg::Present(obs) => obs,
    };

    let obs_sha = compute_elf_sha256(first, adapter.elf_len);
    // O-04: Intra-cycle flip-flop cutoff = min(observed_program_data_slot, last_verified_clean_slot + 1)
    let compute_cutoff = |obs_slot: u64| -> u64 {
        match last_verified_clean_slot {
            Some(clean) => obs_slot.min(clean.saturating_add(1)),
            None => obs_slot,
        }
    };

    let make_quarantined = |reason: String| -> AdapterHealth {
        AdapterHealth {
            status: AdapterRuntimeStatus::Quarantined,
            observed_deploy_slot: first.deploy_slot,
            observed_elf_sha256: obs_sha.clone(),
            observed_upgrade_authority: first.upgrade_authority.clone(),
            quarantine_reason: Some(reason),
            quarantine_since_slot: Some(compute_cutoff(first.deploy_slot)),
            pinned_deploy_slot_at_quarantine: Some(adapter.pinned_deploy_slot),
            newly_quarantined: true,
            last_verified_clean_slot,
        }
    };

    if first.upgrade_authority != adapter.upgrade_authority {
        return make_quarantined(format!(
            "upgrade_authority mismatch: observed {:?} != pinned {:?}",
            first.upgrade_authority, adapter.upgrade_authority
        ));
    }
    if first.elf_with_slack.len() < adapter.elf_len {
        return make_quarantined(format!(
            "ProgramData ELF truncated: {} < {}",
            first.elf_with_slack.len(),
            adapter.elf_len
        ));
    }
    if first.elf_with_slack[adapter.elf_len..]
        .iter()
        .any(|&b| b != 0)
    {
        return make_quarantined("ProgramData trailing slack contains non-zero bytes".into());
    }
    if obs_sha != adapter.elf_sha256 {
        return make_quarantined(format!(
            "ELF SHA-256 mismatch: observed != pinned {}",
            adapter.elf_sha256
        ));
    }
    if first.deploy_slot != adapter.pinned_deploy_slot {
        return make_quarantined(format!(
            "ProgramData.slot changed from pinned {} to {} (possible flip-flop upgrade)",
            adapter.pinned_deploy_slot, first.deploy_slot
        ));
    }

    let status = if adapter.deployer_fee_bps < 10 || adapter.tier == AdapterTier::Informational {
        AdapterRuntimeStatus::Informational
    } else if adapter.tier == AdapterTier::Probation {
        AdapterRuntimeStatus::Probation
    } else {
        AdapterRuntimeStatus::Active
    };

    let new_clean_slot = Some(
        last_verified_clean_slot.map_or(current_finalized_slot, |prev| {
            prev.max(current_finalized_slot)
        }),
    );
    AdapterHealth {
        status,
        observed_deploy_slot: first.deploy_slot,
        observed_elf_sha256: obs_sha,
        observed_upgrade_authority: first.upgrade_authority.clone(),
        quarantine_reason: None,
        quarantine_since_slot: None,
        pinned_deploy_slot_at_quarantine: None,
        newly_quarantined: false,
        last_verified_clean_slot: new_clean_slot,
    }
}

/// Pure evaluation of one curated adapter's present `ProgramData` legs (used by
/// both `AdapterMonitor` and stateless replay verification).
pub fn evaluate_adapter_legs(
    adapter: &CuratedAdapter,
    observed_legs: &[ObservedProgramData],
    last_verified_clean_slot: Option<u64>,
    current_finalized_slot: u64,
) -> AdapterHealth {
    let legs: Vec<ProgramDataLeg> = observed_legs
        .iter()
        .cloned()
        .map(ProgramDataLeg::Present)
        .collect();
    evaluate_adapter_leg_outcomes(
        adapter,
        &legs,
        last_verified_clean_slot,
        current_finalized_slot,
    )
}

pub fn compute_elf_sha256(obs: &ObservedProgramData, elf_len: usize) -> String {
    let slice = if obs.elf_with_slack.len() >= elf_len {
        &obs.elf_with_slack[..elf_len]
    } else {
        &obs.elf_with_slack[..]
    };
    hex::encode(Sha256::digest(slice))
}

/// Output of indexing a finalized slot window `[window_start_slot, finalized_slot]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedWindow {
    pub bilateral_claims: Vec<ClaimRecord>,
    pub eligible_swaps_by_adapter: BTreeMap<(String, String), u64>,
    pub bilateral_swaps_by_adapter: BTreeMap<(String, String), u64>,
    pub one_sided_memo_by_asset: BTreeMap<String, u64>,
    pub rejected_tx_count: u64,
    /// Per-adapter count of claims excluded by retroactive quarantine (used to
    /// scope `DIVERGENT` to affected assets only, `O-04`).
    pub quarantined_excluded_by_adapter_asset: BTreeMap<(String, String), u64>,
}

#[derive(Default)]
struct SwapLifecycle {
    init_slot: Option<u64>,
    terms: Option<crate::solana_tx::IndexedSwapTerms>,
    set_ready_memo: Option<ParsedPnq1Memo>,
    set_ready_signer: Option<String>,
    claim_slot: Option<u64>,
    claim_memo: Option<ParsedPnq1Memo>,
    claim_signer: Option<String>,
}

/// Indexes a stream of finalized transactions over `[window_start_slot, finalized_slot]`:
/// - Enforces `min_payout_lamports`, `claim_slot >= init_slot + 150`, bilateral
///   `set_ready` + `claim` memo matching, `SwapTermsV3` realized-ratio cross-check,
///   and signer key match against `alice_refund_auth`/`bob_claim_auth` (`O-02`).
/// - Counts malformed-memo finalized claims in `eligible_swaps` denominator (`O-11`).
/// - Applies retroactive quarantine cutoffs (`O-04`).
/// - Gates reserved assets (`ZSD`, `ZRS`, `ZYS`, `XMR`) behind `enabled_assets` (`O-15`).
#[allow(clippy::too_many_arguments)]
pub fn index_window_with_assets(
    txs: &[FinalizedTx],
    registered_adapters: &BTreeMap<String, u16>,
    quarantine_cutoffs: &BTreeMap<String, u64>,
    window_start_slot: u64,
    finalized_slot: u64,
    min_payout_lamports: u64,
    enabled_assets: &BTreeSet<String>,
) -> IndexedWindow {
    let mut lifecycles: BTreeMap<(String, String), SwapLifecycle> = BTreeMap::new();
    let mut rejected_tx_count = 0u64;

    for tx in txs {
        if tx.slot > finalized_slot {
            continue;
        }
        let (events, rejected) = extract_escrow_events_for_accounting(tx, registered_adapters);
        if rejected {
            rejected_tx_count += 1;
        }
        for ex in events {
            match ex.event {
                EscrowTxEvent::Init { terms } => {
                    let key = (ex.adapter_program_id, terms.state_pda_b58.clone());
                    let lc = lifecycles.entry(key).or_default();
                    lc.init_slot = Some(lc.init_slot.map_or(ex.slot, |prev| prev.min(ex.slot)));
                    if lc.terms.is_none() {
                        lc.terms = Some(terms);
                    }
                }
                EscrowTxEvent::SetReady {
                    state_pda_b58,
                    signer_b58,
                } => {
                    let key = (ex.adapter_program_id, state_pda_b58);
                    let lc = lifecycles.entry(key).or_default();
                    lc.set_ready_memo = ex.memo;
                    lc.set_ready_signer = signer_b58;
                }
                EscrowTxEvent::Claim {
                    state_pda_b58,
                    signer_b58,
                } => {
                    let key = (ex.adapter_program_id, state_pda_b58);
                    let lc = lifecycles.entry(key).or_default();
                    lc.claim_slot = Some(ex.slot);
                    lc.claim_memo = ex.memo;
                    lc.claim_signer = signer_b58;
                }
                EscrowTxEvent::Other { .. } => {}
            }
        }
    }

    let mut bilateral_claims = Vec::new();
    let mut eligible_swaps_by_adapter: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut bilateral_swaps_by_adapter: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut one_sided_memo_by_asset: BTreeMap<String, u64> = BTreeMap::new();
    let mut quarantined_excluded_by_adapter_asset: BTreeMap<(String, String), u64> =
        BTreeMap::new();

    for ((adapter_pid, state_pda), lc) in lifecycles {
        let (Some(init_slot), Some(terms), Some(claim_slot)) =
            (lc.init_slot, lc.terms, lc.claim_slot)
        else {
            continue;
        };
        if claim_slot < window_start_slot || claim_slot > finalized_slot {
            continue;
        }
        let Some((asset_token, _)) = asset_mapping(&terms.asset_chain_tag) else {
            continue;
        };
        // O-15: Gate reserved assets behind explicit enabled_assets configuration!
        if !enabled_assets.contains(asset_token) {
            continue;
        }
        // O-02: Verify signer auth keys when present from raw Solana tx decode!
        if let (Some(expected_bob), Some(actual_bob)) =
            (&terms.bob_claim_auth_b58, &lc.claim_signer)
            && expected_bob != actual_bob
        {
            rejected_tx_count += 1;
            continue;
        }
        // Retroactive quarantine exclusion (`OR-03`, `O-04`)
        if let Some(&cutoff) = quarantine_cutoffs.get(&adapter_pid)
            && (claim_slot >= cutoff || init_slot >= cutoff)
        {
            *quarantined_excluded_by_adapter_asset
                .entry((adapter_pid, asset_token.to_string()))
                .or_insert(0) += 1;
            continue;
        }
        if terms.payout_amount < min_payout_lamports {
            continue;
        }
        if claim_slot < init_slot.saturating_add(MIN_CLAIM_DELAY_SLOTS) {
            continue;
        }
        let fee_bps = *registered_adapters.get(&adapter_pid).unwrap_or(&0);

        *eligible_swaps_by_adapter
            .entry((adapter_pid.clone(), asset_token.to_string()))
            .or_insert(0) += 1;

        let sr_signer_ok = match (&terms.alice_refund_auth_b58, &lc.set_ready_signer) {
            (Some(exp), Some(act)) => exp == act,
            _ => true,
        };
        let sr_valid = if sr_signer_ok {
            lc.set_ready_memo.as_ref().filter(|m| {
                m.verify_against_terms(
                    &terms.asset_chain_tag,
                    &state_pda,
                    terms.target_amount,
                    terms.payout_amount,
                    fee_bps,
                )
                .is_ok()
            })
        } else {
            None
        };
        let cl_valid = lc.claim_memo.as_ref().filter(|m| {
            m.verify_against_terms(
                &terms.asset_chain_tag,
                &state_pda,
                terms.target_amount,
                terms.payout_amount,
                fee_bps,
            )
            .is_ok()
        });

        match (sr_valid, cl_valid) {
            (Some(sr), Some(cl)) if sr == cl => {
                *bilateral_swaps_by_adapter
                    .entry((adapter_pid.clone(), asset_token.to_string()))
                    .or_insert(0) += 1;
                bilateral_claims.push(ClaimRecord {
                    claim_slot,
                    init_slot,
                    adapter_program_id_b58: adapter_pid,
                    state_pda_b58: state_pda,
                    asset: sr.asset.clone(),
                    payout_lamports: terms.payout_amount,
                    target_amount: terms.target_amount,
                    bid_e8: sr.bid_e8,
                    ask_e8: sr.ask_e8,
                });
            }
            (Some(_), None) | (None, Some(_)) => {
                *one_sided_memo_by_asset
                    .entry(asset_token.to_string())
                    .or_insert(0) += 1;
            }
            (Some(_), Some(_)) => {
                rejected_tx_count += 1;
            }
            (None, None) => {
                if lc.set_ready_memo.is_some() || lc.claim_memo.is_some() {
                    rejected_tx_count += 1;
                }
            }
        }
    }

    bilateral_claims.sort_by(|a, b| {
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

    IndexedWindow {
        bilateral_claims,
        eligible_swaps_by_adapter,
        bilateral_swaps_by_adapter,
        one_sided_memo_by_asset,
        rejected_tx_count,
        quarantined_excluded_by_adapter_asset,
    }
}

/// Convenience wrapper defaulting `enabled_assets` to `{"ZPH"}` (`O-15`).
pub fn index_window(
    txs: &[FinalizedTx],
    registered_adapters: &BTreeMap<String, u16>,
    quarantine_cutoffs: &BTreeMap<String, u64>,
    window_start_slot: u64,
    finalized_slot: u64,
    min_payout_lamports: u64,
) -> IndexedWindow {
    let enabled = default_enabled_assets();
    index_window_with_assets(
        txs,
        registered_adapters,
        quarantine_cutoffs,
        window_start_slot,
        finalized_slot,
        min_payout_lamports,
        &enabled,
    )
}

/// One pure-USD or Pyth `SOL/USD` reference feed sample.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolUsdSample {
    pub source: String,
    pub price_e8: u64,
    pub timestamp: i64,
}

/// Time-aligned `SOL/USD` input snapshot (pure-USD feeds + Pyth on-chain feed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolUsdInput {
    pub feeds: Vec<SolUsdSample>,
    pub pyth_cluster: String,
    pub pyth_price_e8: Option<u64>,
    pub pyth_slot: Option<u64>,
    pub sol_usd_at_last_swap_e8: Option<u64>,
    pub max_feed_age_s: i64,
    /// Optional trade-time `SOL/USD` (`price_e8`) mapped by `claim_slot` (`O-09`).
    /// When present for a swap's `claim_slot`, USD prices use trade-time `SOL/USD`
    /// rather than snapshot-time `SOL/USD`.
    pub trade_time_sol_usd_by_slot: BTreeMap<u64, u64>,
}

/// Parameters for building one canonical `parnote-oracle-v1` snapshot payload.
#[derive(Clone, Debug)]
pub struct SnapshotBuildInput<'a> {
    pub env: OracleEnv,
    pub cluster_genesis_hash: &'a str,
    pub finalized_slot: u64,
    pub finalized_blockhash: &'a str,
    pub window_start_slot: u64,
    pub timestamp: i64,
    pub ttl_s: i64,
    pub sequence: u64,
    pub prev_snapshot_sha256: &'a str,
    pub min_payout_lamports: u64,
    pub adapters_file: &'a CuratedAdaptersFile,
    pub adapter_health: &'a BTreeMap<String, AdapterHealth>,
    /// Trailing 7-day average daily volume (lamports) per `adapter_program_id`.
    pub avg_7d_daily_volume_lamports: &'a BTreeMap<String, u64>,
    pub tracked_assets: &'a [String],
    pub ever_observed_assets: &'a BTreeSet<String>,
    pub indexed: &'a IndexedWindow,
    pub sol_usd: &'a SolUsdInput,
}

/// Exact integer lower-weighted median of `(value, weight)` pairs.
pub fn weighted_median(items: &[(u64, u128)]) -> Option<u64> {
    let mut non_zero: Vec<(u64, u128)> = items.iter().copied().filter(|&(_, w)| w > 0).collect();
    if non_zero.is_empty() {
        return None;
    }
    non_zero.sort_by_key(|&(v, _)| v);
    let total: u128 = non_zero.iter().map(|&(_, w)| w).sum();
    let half = total.div_ceil(2);
    let mut acc: u128 = 0;
    for (v, w) in non_zero {
        acc += w;
        if acc >= half {
            return Some(v);
        }
    }
    None
}

/// Unweighted integer median of a slice of values.
pub fn unweighted_median(vals: &[u64]) -> Option<u64> {
    if vals.is_empty() {
        return None;
    }
    let mut s = vals.to_vec();
    s.sort_unstable();
    let mid = s.len() / 2;
    if s.len() % 2 == 1 {
        Some(s[mid])
    } else {
        Some(((s[mid - 1] as u128 + s[mid] as u128) / 2) as u64)
    }
}

/// Within-adapter 2-tier capped volume-weighted median over a custom price
/// extractor (`15 SOL` swap cap, `30 SOL` per `2,250-slot` 15-minute bucket).
pub fn adapter_two_tier_median_by<F>(claims: &[&ClaimRecord], price_fn: F) -> Option<(u64, u64)>
where
    F: Fn(&ClaimRecord) -> Option<u64>,
{
    if claims.is_empty() {
        return None;
    }
    let mut buckets: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for c in claims {
        let Some(price) = price_fn(c) else {
            continue;
        };
        let bucket_id = c.claim_slot / BUCKET_SLOTS_15M;
        let w_swap = c.payout_lamports.min(SWAP_CAP_LAMPORTS);
        buckets.entry(bucket_id).or_default().push((price, w_swap));
    }
    let mut weighted = Vec::new();
    let mut total_eff: u128 = 0;
    for entries in buckets.values() {
        let bsum: u128 = entries.iter().map(|&(_, w)| w as u128).sum();
        for &(price, w_swap) in entries {
            let w_eff = if bsum > BUCKET_CAP_LAMPORTS as u128 {
                ((w_swap as u128) * (BUCKET_CAP_LAMPORTS as u128)) / bsum
            } else {
                w_swap as u128
            };
            if w_eff > 0 {
                weighted.push((price, w_eff));
                total_eff += w_eff;
            }
        }
    }
    let med = weighted_median(&weighted)?;
    Some((med, total_eff.min(u64::MAX as u128) as u64))
}

/// Within-adapter 2-tier capped volume-weighted median (`15 SOL` swap cap,
/// `30 SOL` per `2,250-slot` 15-minute bucket). Returns `(median_e8, effective_vol_lamports)`.
pub fn adapter_two_tier_median(claims: &[&ClaimRecord]) -> Option<(u64, u64)> {
    adapter_two_tier_median_by(claims, |c| Some(c.mid_e8()))
}

/// Computes `ma_24h` as the integer median of non-empty hourly (`9,000-slot`)
/// bucket medians across `[finalized_slot - 216_000, finalized_slot]`.
pub fn compute_ma_24h_by<F>(
    claims: &[&ClaimRecord],
    finalized_slot: u64,
    price_fn: F,
) -> Option<u64>
where
    F: Fn(&ClaimRecord) -> Option<u64>,
{
    let start = finalized_slot.saturating_sub(WINDOW_24H_SLOTS);
    let mut hourly: BTreeMap<u64, Vec<&ClaimRecord>> = BTreeMap::new();
    for &c in claims {
        if c.claim_slot >= start && c.claim_slot <= finalized_slot {
            hourly
                .entry(c.claim_slot / HOURLY_SLOTS)
                .or_default()
                .push(c);
        }
    }
    let mut hour_meds = Vec::new();
    for bucket in hourly.values() {
        if let Some((m, _)) = adapter_two_tier_median_by(bucket, &price_fn) {
            hour_meds.push(m);
        }
    }
    unweighted_median(&hour_meds)
}

pub fn compute_ma_24h(claims: &[&ClaimRecord], finalized_slot: u64) -> Option<u64> {
    compute_ma_24h_by(claims, finalized_slot, |c| Some(c.mid_e8()))
}

/// Computes `spot` over the trailing `4h` (`36,000` slots) window with `10 SOL`
/// Bayesian shrinkage toward `ma_24h`.
pub fn compute_spot_shrunk_by<F>(
    claims: &[&ClaimRecord],
    finalized_slot: u64,
    ma_24h: Option<u64>,
    price_fn: F,
) -> Option<(u64, u64)>
where
    F: Fn(&ClaimRecord) -> Option<u64>,
{
    let start = finalized_slot.saturating_sub(WINDOW_4H_SLOTS);
    let recent: Vec<&ClaimRecord> = claims
        .iter()
        .copied()
        .filter(|c| c.claim_slot >= start && c.claim_slot <= finalized_slot)
        .collect();
    if let Some((raw_spot, vol_spot)) = adapter_two_tier_median_by(&recent, &price_fn) {
        let shrunk = match ma_24h {
            Some(ma) => {
                let num = (raw_spot as u128) * (vol_spot as u128)
                    + (ma as u128) * (SPOT_SHRINKAGE_SOL_LAMPORTS as u128);
                let den = (vol_spot as u128) + (SPOT_SHRINKAGE_SOL_LAMPORTS as u128);
                u64::try_from(num / den).ok()?
            }
            None => raw_spot,
        };
        Some((shrunk, vol_spot))
    } else {
        ma_24h.map(|ma| (ma, 0))
    }
}

pub fn compute_spot_shrunk(
    claims: &[&ClaimRecord],
    finalized_slot: u64,
    ma_24h: Option<u64>,
) -> Option<(u64, u64)> {
    compute_spot_shrunk_by(claims, finalized_slot, ma_24h, |c| Some(c.mid_e8()))
}

/// Relative bps difference `|a - b| * 10_000 / min(a, b)`.
pub fn divergence_bps(a: u64, b: u64) -> u64 {
    let lo = a.min(b);
    let hi = a.max(b);
    if lo == 0 {
        return 10_000;
    }
    (((hi - lo) as u128) * 10_000 / (lo as u128)).min(u64::MAX as u128) as u64
}

/// Combines time-aligned pure-USD + Pyth `SOL/USD` samples into a canonical JSON
/// block (`O-09` / `M3-P1-02`):
/// - Clamps `max_feed_age_s` to `<= 60 s` and rejects future skew `> 5 s`.
/// - Deduplicates by `source` (keeping the freshest valid sample per source).
/// - Validates Pyth `pyth_slot` freshness against `finalized_slot`.
/// - Requires `>= 3` distinct fresh sources including Pyth for `"OK"`.
pub fn combine_sol_usd(
    input: &SolUsdInput,
    now_utc: i64,
    finalized_slot: u64,
) -> (Option<u64>, String, Value) {
    let max_age = input.max_feed_age_s.clamp(1, MAX_ALLOWED_FEED_AGE_S);

    let pyth_slot_fresh = match input.pyth_slot {
        Some(ps) => {
            finalized_slot.saturating_sub(ps) <= MAX_PYTH_SLOT_LAG
                && ps <= finalized_slot.saturating_add(MAX_PYTH_SLOT_AHEAD)
        }
        None => false,
    };

    // Deduplicate by normalized lowercase source name, keeping the freshest valid sample!
    let mut by_source: BTreeMap<String, SolUsdSample> = BTreeMap::new();
    for s in &input.feeds {
        if s.price_e8 == 0 || s.source.trim().is_empty() {
            continue;
        }
        let age = now_utc.saturating_sub(s.timestamp);
        // Reject stale (> max_age) OR future (> 5s ahead) samples!
        if age > max_age || age < -MAX_FEED_FUTURE_SKEW_S {
            continue;
        }
        let key = s.source.trim().to_ascii_lowercase();
        if key == "pyth" {
            if !pyth_slot_fresh {
                continue;
            }
            if let Some(explicit) = input.pyth_price_e8
                && explicit != s.price_e8
            {
                continue;
            }
        }
        match by_source.get(&key) {
            Some(prev) if prev.timestamp >= s.timestamp => {}
            _ => {
                by_source.insert(key, s.clone());
            }
        }
    }

    let validated_pyth_price_e8 = by_source
        .get("pyth")
        .filter(|_| pyth_slot_fresh)
        .map(|s| s.price_e8);
    let fresh: Vec<&SolUsdSample> = by_source.values().collect();
    let has_fresh_pyth = validated_pyth_price_e8.is_some();
    let prices: Vec<u64> = fresh.iter().map(|s| s.price_e8).collect();
    let median = unweighted_median(&prices);

    let status = if fresh.is_empty() {
        "STALE".to_string()
    } else if fresh.len() >= 2 {
        let min_p = *prices.iter().min().unwrap();
        let max_p = *prices.iter().max().unwrap();
        if divergence_bps(min_p, max_p) > 300 {
            "DIVERGENT".to_string()
        } else if fresh.len() >= MIN_DISTINCT_SOL_USD_SOURCES && has_fresh_pyth {
            "OK".to_string()
        } else {
            "DEGRADED".to_string()
        }
    } else {
        "DEGRADED".to_string()
    };

    let feeds_used: Vec<Value> = fresh
        .iter()
        .map(|s| {
            json!({
                "price_e8": s.price_e8.to_string(),
                "source": s.source,
                "timestamp": s.timestamp,
            })
        })
        .collect();

    let trade_time_sol_usd_by_slot: serde_json::Map<String, Value> = input
        .trade_time_sol_usd_by_slot
        .iter()
        .map(|(slot, price)| (slot.to_string(), json!(price.to_string())))
        .collect();

    let obj = json!({
        "feeds_used": feeds_used,
        "max_feed_age_s": max_age,
        "price_e8": median.map(|p| p.to_string()),
        "pyth_cluster": input.pyth_cluster,
        "pyth_price_e8": validated_pyth_price_e8.map(|p| p.to_string()),
        "pyth_slot": if has_fresh_pyth { input.pyth_slot } else { None },
        "sol_usd_at_last_swap_e8": input.sol_usd_at_last_swap_e8.map(|p| p.to_string()),
        "status": status,
        "trade_time_sol_usd_by_slot": Value::Object(trade_time_sol_usd_by_slot),
    });
    (median, status, obj)
}

/// Converts `asset_per_sol_e8` (`PRICE_E8`) + `sol_usd_e8` (`1e8 USD / SOL`) into
/// `asset_usd_e8` (`1e8 USD / asset`): `floor(sol_usd_e8 * 1e8 / asset_per_sol_e8)`.
/// Returns `None` on zero or `u64` overflow (`O-10`).
pub fn asset_usd_e8(asset_per_sol_e8: u64, sol_usd_e8: u64) -> Option<u64> {
    if asset_per_sol_e8 == 0 || sol_usd_e8 == 0 {
        return None;
    }
    let num = (sol_usd_e8 as u128).checked_mul(100_000_000u128)?;
    let usd = num / (asset_per_sol_e8 as u128);
    if usd == 0 {
        None
    } else {
        u64::try_from(usd).ok()
    }
}

/// Builds the complete canonical unsigned `parnote-oracle-v1` snapshot `payload`
/// (`ORACLE_AND_MEMO.md` Section 9.3, closing `O-04`, `O-05`, `O-06`, `O-09`, `O-10`, `O-15`).
pub fn build_snapshot_payload(input: &SnapshotBuildInput<'_>) -> Result<Value, String> {
    let registry_sha256 = input.adapters_file.registry_sha256()?;
    let claims_root_sha256 = compute_claims_root_sha256(&input.indexed.bilateral_claims);
    let (sol_usd_price, sol_usd_status, sol_usd_json) =
        combine_sol_usd(input.sol_usd, input.timestamp, input.finalized_slot);

    let sol_drift_bps = match (sol_usd_price, input.sol_usd.sol_usd_at_last_swap_e8) {
        (Some(cur), Some(prev)) if prev > 0 => divergence_bps(cur, prev),
        _ => 0,
    };
    let sol_drift_since_last_swap = sol_drift_bps > SOL_DRIFT_THRESHOLD_BPS;

    let mut asset_spots: BTreeMap<String, u64> = BTreeMap::new();
    let mut assets_json = Vec::new();

    let mut sorted_assets: Vec<String> = input.tracked_assets.to_vec();
    sorted_assets.sort();
    sorted_assets.dedup();

    let win_24h_start = input.finalized_slot.saturating_sub(WINDOW_24H_SLOTS);

    for asset in &sorted_assets {
        let asset_claims: Vec<&ClaimRecord> = input
            .indexed
            .bilateral_claims
            .iter()
            .filter(|c| c.asset == *asset)
            .collect();

        struct PerAdapterCalc {
            adapter_id: String,
            program_id: String,
            deployer_fee_bps: u16,
            health: AdapterHealth,
            effective_status: AdapterRuntimeStatus,
            eligible_swaps: u64,
            bilateral_swaps: u64,
            vol_24h: u64,
            avg_7d: u64,
            capped_vol: u64,
            raw_weight: u128,
            spot: Option<u64>,
            ma_24h: Option<u64>,
            spot_usd: Option<u64>,
            ma_24h_usd: Option<u64>,
            spot_vol: u64,
            is_probation: bool,
            weight_bps: u64,
        }

        let mut per_adapter = Vec::new();
        let mut total_eligible_swaps = 0u64;
        let mut total_bilateral_swaps = 0u64;
        let mut newly_quarantined_affecting_asset = false;

        for ad in &input.adapters_file.adapters {
            let health =
                input
                    .adapter_health
                    .get(&ad.program_id)
                    .cloned()
                    .unwrap_or(AdapterHealth {
                        status: AdapterRuntimeStatus::Unverified,
                        observed_deploy_slot: ad.pinned_deploy_slot,
                        observed_elf_sha256: ad.elf_sha256.clone(),
                        observed_upgrade_authority: ad.upgrade_authority.clone(),
                        quarantine_reason: Some("missing adapter health record".into()),
                        quarantine_since_slot: None,
                        pinned_deploy_slot_at_quarantine: None,
                        newly_quarantined: false,
                        last_verified_clean_slot: None,
                    });

            let ad_claims: Vec<&ClaimRecord> = asset_claims
                .iter()
                .copied()
                .filter(|c| c.adapter_program_id_b58 == ad.program_id)
                .collect();
            let ad_claims_24h: Vec<&ClaimRecord> = ad_claims
                .iter()
                .copied()
                .filter(|c| c.claim_slot >= win_24h_start && c.claim_slot <= input.finalized_slot)
                .collect();

            let eligible_swaps = *input
                .indexed
                .eligible_swaps_by_adapter
                .get(&(ad.program_id.clone(), asset.clone()))
                .unwrap_or(&0);
            let bilateral_swaps = *input
                .indexed
                .bilateral_swaps_by_adapter
                .get(&(ad.program_id.clone(), asset.clone()))
                .unwrap_or(&0);
            let excluded_quar = *input
                .indexed
                .quarantined_excluded_by_adapter_asset
                .get(&(ad.program_id.clone(), asset.clone()))
                .unwrap_or(&0);
            total_eligible_swaps += eligible_swaps;
            total_bilateral_swaps += bilateral_swaps;

            // O-04: Raise DIVERGENT ONLY on newly quarantined transitions affecting this asset!
            if health.status == AdapterRuntimeStatus::Quarantined
                && health.newly_quarantined
                && (excluded_quar > 0 || eligible_swaps > 0 || bilateral_swaps > 0)
            {
                newly_quarantined_affecting_asset = true;
            }

            // O-06: Compute vol_24h strictly from bucket-capped effective volume over [finalized_slot - 216_000, finalized_slot]!
            let vol_24h = adapter_two_tier_median(&ad_claims_24h)
                .map(|(_, eff_vol)| eff_vol)
                .unwrap_or(0);
            let avg_7d = *input
                .avg_7d_daily_volume_lamports
                .get(&ad.program_id)
                .unwrap_or(&0);
            let capped_vol = if avg_7d > 0 {
                vol_24h.min(avg_7d.saturating_mul(3))
            } else {
                vol_24h
            };

            // O-06: Treat avg_7d == 0 as PROBATION!
            let effective_status = if health.status == AdapterRuntimeStatus::Active && avg_7d == 0 {
                AdapterRuntimeStatus::Probation
            } else {
                health.status
            };

            let ma = compute_ma_24h(&ad_claims, input.finalized_slot);
            let (spot, spot_vol) = match compute_spot_shrunk(&ad_claims, input.finalized_slot, ma) {
                Some((s, v)) => (Some(s), v),
                None => (None, 0),
            };

            // O-09: Trade-time SOL/USD per swap for USD spot & 24h MA!
            let trade_usd_price = |c: &ClaimRecord| -> Option<u64> {
                let s_usd = input
                    .sol_usd
                    .trade_time_sol_usd_by_slot
                    .get(&c.claim_slot)
                    .copied()
                    .or(sol_usd_price)?;
                asset_usd_e8(c.mid_e8(), s_usd)
            };
            let ma_usd = compute_ma_24h_by(&ad_claims, input.finalized_slot, trade_usd_price);
            let spot_usd =
                compute_spot_shrunk_by(&ad_claims, input.finalized_slot, ma_usd, trade_usd_price)
                    .map(|(s, _)| s);

            let is_weighted = matches!(
                effective_status,
                AdapterRuntimeStatus::Active | AdapterRuntimeStatus::Probation
            ) && ad.deployer_fee_bps >= 10
                && spot.is_some();

            let raw_weight = if is_weighted {
                let fee_num = (ad.deployer_fee_bps.min(50)) as u128;
                ((capped_vol as u128) * fee_num) / 50
            } else {
                0
            };

            per_adapter.push(PerAdapterCalc {
                adapter_id: ad.adapter_id.clone(),
                program_id: ad.program_id.clone(),
                deployer_fee_bps: ad.deployer_fee_bps,
                health,
                effective_status,
                eligible_swaps,
                bilateral_swaps,
                vol_24h,
                avg_7d,
                capped_vol,
                raw_weight,
                spot,
                ma_24h: ma,
                spot_usd,
                ma_24h_usd: ma_usd,
                spot_vol,
                is_probation: effective_status == AdapterRuntimeStatus::Probation,
                weight_bps: 0,
            });
        }

        // O-06: COHORT-LEVEL PROBATION cap (<= 2_000 bps TOTAL across ALL probation adapters combined,
        // and sum(weight_bps) <= 10_000)!
        let total_raw: u128 = per_adapter.iter().map(|p| p.raw_weight).sum();
        if total_raw > 0 {
            let prob_raw_sum: u128 = per_adapter
                .iter()
                .filter(|p| p.is_probation)
                .map(|p| p.raw_weight)
                .sum();
            let non_prob_raw_sum: u128 = per_adapter
                .iter()
                .filter(|p| !p.is_probation)
                .map(|p| p.raw_weight)
                .sum();

            let mut prob_assigned = 0u64;
            if prob_raw_sum > 0 {
                let uncapped_prob_bps = (prob_raw_sum.saturating_mul(10_000))
                    .checked_div(total_raw)
                    .unwrap_or(0)
                    .min(10_000) as u64;
                let prob_cohort_budget = uncapped_prob_bps.min(PROBATION_MAX_WEIGHT_BPS);
                let mut last_prob_idx = None;
                for (i, pa) in per_adapter.iter_mut().enumerate() {
                    if pa.is_probation && pa.raw_weight > 0 {
                        let w = pa
                            .raw_weight
                            .saturating_mul(prob_cohort_budget as u128)
                            .checked_div(prob_raw_sum)
                            .unwrap_or(0) as u64;
                        pa.weight_bps = w;
                        prob_assigned += w;
                        last_prob_idx = Some(i);
                    }
                }
                if let Some(idx) = last_prob_idx {
                    let rem = prob_cohort_budget.saturating_sub(prob_assigned);
                    per_adapter[idx].weight_bps += rem;
                    prob_assigned += rem;
                }
            }

            if non_prob_raw_sum > 0 {
                let remaining = 10_000u64.saturating_sub(prob_assigned);
                let mut non_prob_assigned = 0u64;
                let mut last_idx = None;
                for (i, pa) in per_adapter.iter_mut().enumerate() {
                    if !pa.is_probation && pa.raw_weight > 0 {
                        let w = pa
                            .raw_weight
                            .saturating_mul(remaining as u128)
                            .checked_div(non_prob_raw_sum)
                            .unwrap_or(0) as u64;
                        pa.weight_bps = w;
                        non_prob_assigned += w;
                        last_idx = Some(i);
                    }
                }
                if let Some(idx) = last_idx {
                    per_adapter[idx].weight_bps += remaining.saturating_sub(non_prob_assigned);
                }
            }
        }

        let spot_pairs: Vec<(u64, u128)> = per_adapter
            .iter()
            .filter_map(|p| {
                p.spot
                    .filter(|_| p.weight_bps > 0)
                    .map(|s| (s, p.weight_bps as u128))
            })
            .collect();
        let ma_pairs: Vec<(u64, u128)> = per_adapter
            .iter()
            .filter_map(|p| {
                p.ma_24h
                    .filter(|_| p.weight_bps > 0)
                    .map(|m| (m, p.weight_bps as u128))
            })
            .collect();
        let spot_usd_pairs: Vec<(u64, u128)> = per_adapter
            .iter()
            .filter_map(|p| {
                p.spot_usd
                    .filter(|_| p.weight_bps > 0)
                    .map(|s| (s, p.weight_bps as u128))
            })
            .collect();
        let ma_usd_pairs: Vec<(u64, u128)> = per_adapter
            .iter()
            .filter_map(|p| {
                p.ma_24h_usd
                    .filter(|_| p.weight_bps > 0)
                    .map(|m| (m, p.weight_bps as u128))
            })
            .collect();

        let agg_spot = weighted_median(&spot_pairs);
        let agg_ma = weighted_median(&ma_pairs);
        let agg_spot_usd = weighted_median(&spot_usd_pairs);
        let agg_ma_usd = weighted_median(&ma_usd_pairs);

        let adapter_div_bps = if spot_pairs.len() >= 2 {
            let mn = spot_pairs.iter().map(|&(p, _)| p).min().unwrap();
            let mx = spot_pairs.iter().map(|&(p, _)| p).max().unwrap();
            divergence_bps(mn, mx)
        } else {
            0
        };
        let spot_vs_ma_div_bps = match (agg_spot, agg_ma) {
            (Some(s), Some(m)) => divergence_bps(s, m),
            _ => 0,
        };

        let one_sided = *input
            .indexed
            .one_sided_memo_by_asset
            .get(asset)
            .unwrap_or(&0);
        let memo_coverage_bps = if total_eligible_swaps > 0 {
            ((total_bilateral_swaps as u128 * 10_000) / (total_eligible_swaps as u128)) as u64
        } else {
            0
        };

        let active_spot_vol: u64 = per_adapter
            .iter()
            .filter(|p| p.weight_bps > 0)
            .map(|p| p.spot_vol)
            .fold(0u64, u64::saturating_add);
        let cost_to_move_sol_lamports =
            (active_spot_vol / 2).saturating_add(SPOT_SHRINKAGE_SOL_LAMPORTS / 2);

        let ever_seen = input.ever_observed_assets.contains(asset) || total_bilateral_swaps > 0;
        let (status, out_spot_sol, out_ma_sol, out_spot_usd, out_ma_usd) = if !ever_seen {
            ("UNINITIALIZED", None, None, None, None)
        } else if agg_spot.is_none() || agg_ma.is_none() {
            ("STALE", None, None, None, None)
        } else if adapter_div_bps > ADAPTER_DIVERGENCE_THRESHOLD_BPS
            || spot_vs_ma_div_bps > SPOT_MA_DIVERGENCE_THRESHOLD_BPS
            || newly_quarantined_affecting_asset
        {
            ("DIVERGENT", agg_spot, agg_ma, agg_spot_usd, agg_ma_usd)
        } else if (total_eligible_swaps >= 4 && memo_coverage_bps < 5_000)
            || sol_usd_status != "OK"
            || sol_drift_since_last_swap
        {
            ("DEGRADED", agg_spot, agg_ma, agg_spot_usd, agg_ma_usd)
        } else {
            ("OK", agg_spot, agg_ma, agg_spot_usd, agg_ma_usd)
        };

        if let Some(sp) = out_spot_sol {
            asset_spots.insert(asset.clone(), sp);
        }

        let sources_json: Vec<Value> = per_adapter
            .iter()
            .map(|p| {
                let st_str = match p.effective_status {
                    AdapterRuntimeStatus::Active => "ACTIVE",
                    AdapterRuntimeStatus::Probation => "PROBATION",
                    AdapterRuntimeStatus::Informational => "INFORMATIONAL",
                    AdapterRuntimeStatus::Unverified => "UNVERIFIED",
                    AdapterRuntimeStatus::Quarantined => "QUARANTINED",
                };
                json!({
                    "adapter_id": p.adapter_id,
                    "avg_7d_daily_volume_lamports": p.avg_7d.to_string(),
                    "bilateral_memo_swaps": p.bilateral_swaps,
                    "capped_volume_lamports": p.capped_vol.to_string(),
                    "deployer_fee_bps": p.deployer_fee_bps,
                    "elf_sha256": p.health.observed_elf_sha256,
                    "eligible_swaps": p.eligible_swaps,
                    "ma_24h_sol_e8": p.ma_24h.map(|v| v.to_string()),
                    "program_data_slot": p.health.observed_deploy_slot,
                    "program_id": p.program_id,
                    "quarantine_reason": p.health.quarantine_reason,
                    "quarantine_since_slot": p.health.quarantine_since_slot,
                    "spot_sol_e8": p.spot.map(|v| v.to_string()),
                    "status": st_str,
                    "upgrade_authority": p.health.observed_upgrade_authority,
                    "volume_24h_lamports": p.vol_24h.to_string(),
                    "weight_applied_bps": p.weight_bps,
                })
            })
            .collect();

        assets_json.push(json!({
            "adapter_divergence_bps": adapter_div_bps,
            "asset": asset,
            "bilateral_memo_swap_count": total_bilateral_swaps,
            "cost_to_move_sol_lamports": cost_to_move_sol_lamports.to_string(),
            "eligible_swap_count": total_eligible_swaps,
            "ma_24h_sol_e8": out_ma_sol.map(|v| v.to_string()),
            "ma_24h_usd_e8": out_ma_usd.map(|v| v.to_string()),
            "memo_coverage_bps": memo_coverage_bps,
            "one_sided_memo_count": one_sided,
            "sol_drift_bps": sol_drift_bps,
            "sol_drift_since_last_swap": sol_drift_since_last_swap,
            "sources": sources_json,
            "spot_sol_e8": out_spot_sol.map(|v| v.to_string()),
            "spot_usd_e8": out_spot_usd.map(|v| v.to_string()),
            "spot_vs_ma_divergence_bps": spot_vs_ma_div_bps,
            "status": status,
        }));
    }

    // O-10: Deterministic cross-rates with checked u64::try_from (publishing null on overflow).
    let mut cross_rates = Vec::new();
    let active_keys: Vec<(&String, &u64)> = asset_spots.iter().collect();
    for i in 0..active_keys.len() {
        for j in (i + 1)..active_keys.len() {
            let (a, &pa) = active_keys[i];
            let (b, &pb) = active_keys[j];
            if pa > 0 && pb > 0 {
                let rate_opt = (pb as u128)
                    .checked_mul(100_000_000u128)
                    .map(|n| n / (pa as u128))
                    .and_then(|v| u64::try_from(v).ok());
                cross_rates.push(json!({
                    "base": a,
                    "quote": b,
                    "rate_e8": rate_opt.map(|r| r.to_string()),
                }));
            }
        }
    }

    let expires_at = input
        .timestamp
        .checked_add(input.ttl_s)
        .ok_or_else(|| "timestamp + ttl_s overflow".to_string())?;

    Ok(json!({
        "assets": assets_json,
        "claims_root_sha256": claims_root_sha256,
        "cluster_genesis_hash": input.cluster_genesis_hash,
        "cross_rates": cross_rates,
        "domain": SNAPSHOT_DOMAIN,
        "env": input.env.as_str(),
        "expires_at": expires_at,
        "finalized_blockhash": input.finalized_blockhash,
        "finalized_slot": input.finalized_slot,
        "min_payout_lamports": input.min_payout_lamports.to_string(),
        "prev_snapshot_sha256": input.prev_snapshot_sha256,
        "registry_sha256": registry_sha256,
        "sequence": input.sequence,
        "sol_usd": sol_usd_json,
        "timestamp": input.timestamp,
        "version": SNAPSHOT_VERSION,
        "window_start_slot": input.window_start_slot,
    }))
}
