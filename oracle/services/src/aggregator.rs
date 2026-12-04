// SPDX-License-Identifier: AGPL-3.0-or-later
//! Anti-wash integer-only oracle aggregator (`ORACLE_AND_MEMO.md` Section 9.5).
//!
//! Zero floating-point arithmetic:
//! - Within-adapter 2-tier capped volume-weighted median (`15 SOL` swap cap,
//!   `30 SOL` per deterministic `2,250-slot` 15-minute bucket)
//! - Cross-adapter fee scaling (`< 10 bps` = `INFORMATIONAL` weight `0`,
//!   `>= 10 bps` scaled `min(fee_bps, 50) / 50`, trailing-7d `3x` surge cap,
//!   `PROBATION` capped at `2,000 bps` = `0.20` with proportional redistribution)
//! - Dual `spot` (`4h` / `36,000` slots, `10 SOL` Bayesian shrinkage toward `ma_24h`)
//!   and `ma_24h` (median of non-empty hourly `9,000-slot` bucket medians over `216,000` slots)
//! - Time-aligned pure-USD + Pyth `SOL/USD` feed combiner (recording `pyth_cluster`,
//!   `pyth_slot`, `pyth_price_e8`, `feeds_used`)
//! - Cross-rates, `cost_to_move_sol_lamports`, `sol_drift_since_last_swap`, and
//!   status state machine (`UNINITIALIZED` / `STALE` with `null` prices / `DIVERGENT` / `DEGRADED` / `OK`)

use std::collections::{BTreeMap, BTreeSet};

use parnote_oracle_verify::{
    claims::{ClaimRecord, compute_claims_root_sha256},
    snapshot::{OracleEnv, SNAPSHOT_DOMAIN, SNAPSHOT_VERSION},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    adapters::{AdapterHealth, AdapterRuntimeStatus, CuratedAdaptersFile},
    indexer::IndexedWindow,
};

pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
pub const SWAP_CAP_LAMPORTS: u64 = 15 * LAMPORTS_PER_SOL;
pub const BUCKET_CAP_LAMPORTS: u64 = 30 * LAMPORTS_PER_SOL;
pub const BUCKET_SLOTS_15M: u64 = 2_250;
pub const HOURLY_SLOTS: u64 = 9_000;
pub const WINDOW_24H_SLOTS: u64 = 216_000;
pub const WINDOW_4H_SLOTS: u64 = 36_000;
pub const SPOT_SHRINKAGE_SOL_LAMPORTS: u64 = 10 * LAMPORTS_PER_SOL;
pub const PROBATION_MAX_WEIGHT_BPS: u64 = 2_000;
pub const SOL_DRIFT_THRESHOLD_BPS: u64 = 300;
pub const ADAPTER_DIVERGENCE_THRESHOLD_BPS: u64 = 300;
pub const SPOT_MA_DIVERGENCE_THRESHOLD_BPS: u64 = 500;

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
    /// Assets known to the oracle (so `UNINITIALIZED` / `STALE` assets still appear with `null` prices).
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

/// Within-adapter 2-tier capped volume-weighted median (`15 SOL` swap cap,
/// `30 SOL` per `2,250-slot` 15-minute bucket). Returns `(median_e8, effective_vol_lamports)`.
pub fn adapter_two_tier_median(claims: &[&ClaimRecord]) -> Option<(u64, u64)> {
    if claims.is_empty() {
        return None;
    }
    let mut buckets: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for c in claims {
        let bucket_id = c.claim_slot / BUCKET_SLOTS_15M;
        let w_swap = c.payout_lamports.min(SWAP_CAP_LAMPORTS);
        buckets
            .entry(bucket_id)
            .or_default()
            .push((c.mid_e8(), w_swap));
    }
    let mut weighted = Vec::new();
    let mut total_eff: u128 = 0;
    for entries in buckets.values() {
        let bsum: u128 = entries.iter().map(|&(_, w)| w as u128).sum();
        for &(mid, w_swap) in entries {
            let w_eff = if bsum > BUCKET_CAP_LAMPORTS as u128 {
                ((w_swap as u128) * (BUCKET_CAP_LAMPORTS as u128)) / bsum
            } else {
                w_swap as u128
            };
            if w_eff > 0 {
                weighted.push((mid, w_eff));
                total_eff += w_eff;
            }
        }
    }
    let med = weighted_median(&weighted)?;
    Some((med, total_eff.min(u64::MAX as u128) as u64))
}

/// Computes `ma_24h` as the integer median of non-empty hourly (`9,000-slot`)
/// bucket medians across `[finalized_slot - 216_000, finalized_slot]`.
pub fn compute_ma_24h(claims: &[&ClaimRecord], finalized_slot: u64) -> Option<u64> {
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
        if let Some((m, _)) = adapter_two_tier_median(bucket) {
            hour_meds.push(m);
        }
    }
    unweighted_median(&hour_meds)
}

/// Computes `spot` over the trailing `4h` (`36,000` slots) window with `10 SOL`
/// Bayesian shrinkage toward `ma_24h`.
pub fn compute_spot_shrunk(
    claims: &[&ClaimRecord],
    finalized_slot: u64,
    ma_24h: Option<u64>,
) -> Option<(u64, u64)> {
    let start = finalized_slot.saturating_sub(WINDOW_4H_SLOTS);
    let recent: Vec<&ClaimRecord> = claims
        .iter()
        .copied()
        .filter(|c| c.claim_slot >= start && c.claim_slot <= finalized_slot)
        .collect();
    if let Some((raw_spot, vol_spot)) = adapter_two_tier_median(&recent) {
        let shrunk = match ma_24h {
            Some(ma) => {
                let num = (raw_spot as u128) * (vol_spot as u128)
                    + (ma as u128) * (SPOT_SHRINKAGE_SOL_LAMPORTS as u128);
                let den = (vol_spot as u128) + (SPOT_SHRINKAGE_SOL_LAMPORTS as u128);
                (num / den) as u64
            }
            None => raw_spot,
        };
        Some((shrunk, vol_spot))
    } else {
        ma_24h.map(|ma| (ma, 0))
    }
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

/// Combines time-aligned pure-USD + Pyth `SOL/USD` samples into a canonical JSON block.
pub fn combine_sol_usd(input: &SolUsdInput, now_utc: i64) -> (Option<u64>, String, Value) {
    let mut fresh: Vec<&SolUsdSample> = input
        .feeds
        .iter()
        .filter(|s| s.price_e8 > 0 && (now_utc - s.timestamp).abs() <= input.max_feed_age_s)
        .collect();
    fresh.sort_by(|a, b| a.source.cmp(&b.source));

    let prices: Vec<u64> = fresh.iter().map(|s| s.price_e8).collect();
    let median = unweighted_median(&prices);

    let status = if fresh.len() >= 2 {
        let min_p = *prices.iter().min().unwrap();
        let max_p = *prices.iter().max().unwrap();
        if divergence_bps(min_p, max_p) > 300 {
            "DIVERGENT".to_string()
        } else {
            "OK".to_string()
        }
    } else if fresh.len() == 1 {
        "DEGRADED".to_string()
    } else {
        "STALE".to_string()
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

    let obj = json!({
        "feeds_used": feeds_used,
        "price_e8": median.map(|p| p.to_string()),
        "pyth_cluster": input.pyth_cluster,
        "pyth_price_e8": input.pyth_price_e8.map(|p| p.to_string()),
        "pyth_slot": input.pyth_slot,
        "status": status,
    });
    (median, status, obj)
}

/// Converts `asset_per_sol_e8` (`PRICE_E8`) + `sol_usd_e8` (`1e8 USD / SOL`) into
/// `asset_usd_e8` (`1e8 USD / asset`): `floor(sol_usd_e8 * 1e8 / asset_per_sol_e8)`.
pub fn asset_usd_e8(asset_per_sol_e8: u64, sol_usd_e8: u64) -> Option<u64> {
    if asset_per_sol_e8 == 0 || sol_usd_e8 == 0 {
        return None;
    }
    let num = (sol_usd_e8 as u128) * 100_000_000u128;
    let usd = num / (asset_per_sol_e8 as u128);
    if usd == 0 { None } else { Some(usd as u64) }
}

/// Builds the complete canonical unsigned `parnote-oracle-v1` snapshot `payload`
/// (`ORACLE_AND_MEMO.md` Section 9.3).
pub fn build_snapshot_payload(input: &SnapshotBuildInput<'_>) -> Result<Value, String> {
    let registry_sha256 = input.adapters_file.registry_sha256()?;
    let claims_root_sha256 = compute_claims_root_sha256(&input.indexed.bilateral_claims);
    let (sol_usd_price, sol_usd_status, sol_usd_json) =
        combine_sol_usd(input.sol_usd, input.timestamp);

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

    for asset in &sorted_assets {
        let asset_claims: Vec<&ClaimRecord> = input
            .indexed
            .bilateral_claims
            .iter()
            .filter(|c| c.asset == *asset)
            .collect();

        // Compute per-adapter stats & raw weights
        struct PerAdapterCalc {
            adapter_id: String,
            program_id: String,
            deployer_fee_bps: u16,
            health: AdapterHealth,
            eligible_swaps: u64,
            bilateral_swaps: u64,
            vol_24h: u64,
            avg_7d: u64,
            capped_vol: u64,
            raw_weight: u128,
            spot: Option<u64>,
            ma_24h: Option<u64>,
            spot_vol: u64,
            is_probation: bool,
            weight_bps: u64,
        }

        let mut per_adapter = Vec::new();
        let mut total_eligible_swaps = 0u64;
        let mut total_bilateral_swaps = 0u64;
        let mut any_quarantined = false;

        for ad in &input.adapters_file.adapters {
            let health =
                input
                    .adapter_health
                    .get(&ad.program_id)
                    .cloned()
                    .unwrap_or(AdapterHealth {
                        status: AdapterRuntimeStatus::Quarantined,
                        observed_deploy_slot: ad.pinned_deploy_slot,
                        observed_elf_sha256: ad.elf_sha256.clone(),
                        observed_upgrade_authority: ad.upgrade_authority.clone(),
                        quarantine_reason: Some("missing adapter health record".into()),
                        quarantine_since_slot: Some(0),
                        pinned_deploy_slot_at_quarantine: Some(ad.pinned_deploy_slot),
                    });
            if health.status == AdapterRuntimeStatus::Quarantined {
                any_quarantined = true;
            }

            let ad_claims: Vec<&ClaimRecord> = asset_claims
                .iter()
                .copied()
                .filter(|c| c.adapter_program_id_b58 == ad.program_id)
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
            total_eligible_swaps += eligible_swaps;
            total_bilateral_swaps += bilateral_swaps;

            let vol_24h: u64 = ad_claims
                .iter()
                .map(|c| c.payout_lamports)
                .fold(0u64, u64::saturating_add);
            let avg_7d = *input
                .avg_7d_daily_volume_lamports
                .get(&ad.program_id)
                .unwrap_or(&0);
            let capped_vol = if avg_7d > 0 {
                vol_24h.min(avg_7d.saturating_mul(3))
            } else {
                vol_24h
            };

            let ma = compute_ma_24h(&ad_claims, input.finalized_slot);
            let (spot, spot_vol) = match compute_spot_shrunk(&ad_claims, input.finalized_slot, ma) {
                Some((s, v)) => (Some(s), v),
                None => (None, 0),
            };

            let is_weighted = matches!(
                health.status,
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
                eligible_swaps,
                bilateral_swaps,
                vol_24h,
                avg_7d,
                capped_vol,
                raw_weight,
                spot,
                ma_24h: ma,
                spot_vol,
                is_probation: false,
                weight_bps: 0,
            });
        }
        for pa in &mut per_adapter {
            pa.is_probation = pa.health.status == AdapterRuntimeStatus::Probation;
        }

        // Normalize cross-adapter weights to 10_000 bps with PROBATION <= 2_000 bps cap!
        let total_raw: u128 = per_adapter.iter().map(|p| p.raw_weight).sum();
        if total_raw > 0 {
            let mut prob_sum = 0u64;
            let mut non_prob_raw: u128 = 0;
            for pa in &mut per_adapter {
                if pa.raw_weight == 0 {
                    continue;
                }
                if pa.is_probation {
                    let w = ((pa.raw_weight * 10_000).checked_div(total_raw).unwrap_or(0) as u64)
                        .min(PROBATION_MAX_WEIGHT_BPS);
                    pa.weight_bps = w;
                    prob_sum += w;
                } else {
                    non_prob_raw += pa.raw_weight;
                }
            }
            if non_prob_raw > 0 {
                let remaining = 10_000u64.saturating_sub(prob_sum);
                let mut assigned = 0u64;
                let mut last_idx = None;
                for (i, pa) in per_adapter.iter_mut().enumerate() {
                    if !pa.is_probation && pa.raw_weight > 0 {
                        let w = (pa.raw_weight * (remaining as u128))
                            .checked_div(non_prob_raw)
                            .unwrap_or(0) as u64;
                        pa.weight_bps = w;
                        assigned += w;
                        last_idx = Some(i);
                    }
                }
                if let Some(idx) = last_idx {
                    per_adapter[idx].weight_bps += remaining.saturating_sub(assigned);
                }
            }
        }

        // Aggregate spot and ma_24h across weighted adapters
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

        let agg_spot = weighted_median(&spot_pairs);
        let agg_ma = weighted_median(&ma_pairs);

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

        // Cost to move the spot median: half of active weighted 4h volume + 10 SOL shrinkage prior
        let active_spot_vol: u64 = per_adapter
            .iter()
            .filter(|p| p.weight_bps > 0)
            .map(|p| p.spot_vol)
            .fold(0u64, u64::saturating_add);
        let cost_to_move_sol_lamports =
            (active_spot_vol / 2).saturating_add(SPOT_SHRINKAGE_SOL_LAMPORTS / 2);

        // Status state machine (`UNINITIALIZED` / `STALE` with `null` prices / `DIVERGENT` / `DEGRADED` / `OK`)
        let ever_seen = input.ever_observed_assets.contains(asset) || total_bilateral_swaps > 0;
        let (status, out_spot_sol, out_ma_sol) = if !ever_seen {
            ("UNINITIALIZED", None, None)
        } else if agg_spot.is_none() || agg_ma.is_none() {
            ("STALE", None, None)
        } else if adapter_div_bps > ADAPTER_DIVERGENCE_THRESHOLD_BPS
            || spot_vs_ma_div_bps > SPOT_MA_DIVERGENCE_THRESHOLD_BPS
            || any_quarantined
        {
            ("DIVERGENT", agg_spot, agg_ma)
        } else if (total_eligible_swaps >= 4 && memo_coverage_bps < 5_000)
            || sol_usd_status != "OK"
            || sol_drift_since_last_swap
        {
            ("DEGRADED", agg_spot, agg_ma)
        } else {
            ("OK", agg_spot, agg_ma)
        };

        if let Some(sp) = out_spot_sol {
            asset_spots.insert(asset.clone(), sp);
        }

        let out_spot_usd =
            out_spot_sol.and_then(|s| sol_usd_price.and_then(|u| asset_usd_e8(s, u)));
        let out_ma_usd = out_ma_sol.and_then(|m| sol_usd_price.and_then(|u| asset_usd_e8(m, u)));

        let sources_json: Vec<Value> = per_adapter
            .iter()
            .map(|p| {
                let st_str = match p.health.status {
                    AdapterRuntimeStatus::Active => "ACTIVE",
                    AdapterRuntimeStatus::Probation => "PROBATION",
                    AdapterRuntimeStatus::Informational => "INFORMATIONAL",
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

    // Deterministic cross-rates across all pairs of active assets (e.g. ZPH/XMR)
    let mut cross_rates = Vec::new();
    let active_keys: Vec<(&String, &u64)> = asset_spots.iter().collect();
    for i in 0..active_keys.len() {
        for j in (i + 1)..active_keys.len() {
            let (a, &pa) = active_keys[i];
            let (b, &pb) = active_keys[j];
            if pa > 0 && pb > 0 {
                // b per 1 a = (pb * 1e8) / pa
                let rate_e8 = ((pb as u128) * 100_000_000u128 / (pa as u128)) as u64;
                cross_rates.push(json!({
                    "base": a,
                    "quote": b,
                    "rate_e8": rate_e8.to_string(),
                }));
            }
        }
    }

    Ok(json!({
        "assets": assets_json,
        "claims_root_sha256": claims_root_sha256,
        "cluster_genesis_hash": input.cluster_genesis_hash,
        "cross_rates": cross_rates,
        "domain": SNAPSHOT_DOMAIN,
        "env": input.env.as_str(),
        "expires_at": input.timestamp + input.ttl_s,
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
