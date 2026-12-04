// SPDX-License-Identifier: AGPL-3.0-or-later
//! Anti-wash integer-only oracle aggregator (`ORACLE_AND_MEMO.md` Section 9.5,
//! `O-04`, `O-06`, `O-09`, `O-10`, `O-15`).
//!
//! Directly re-exports the pure deterministic integer-only aggregator from
//! `parnote-oracle-verify::engine` so live snapshot generation and independent
//! 2-RPC replay verification are bit-for-bit identical.

pub use parnote_oracle_verify::engine::{
    ADAPTER_DIVERGENCE_THRESHOLD_BPS, BUCKET_CAP_LAMPORTS, BUCKET_SLOTS_15M, HOURLY_SLOTS,
    LAMPORTS_PER_SOL, MAX_ALLOWED_FEED_AGE_S, MAX_FEED_FUTURE_SKEW_S, MAX_PYTH_SLOT_AHEAD,
    MAX_PYTH_SLOT_LAG, MIN_DISTINCT_SOL_USD_SOURCES, PROBATION_MAX_WEIGHT_BPS,
    SOL_DRIFT_THRESHOLD_BPS, SPOT_MA_DIVERGENCE_THRESHOLD_BPS, SPOT_SHRINKAGE_SOL_LAMPORTS,
    SWAP_CAP_LAMPORTS, SnapshotBuildInput, SolUsdInput, SolUsdSample, WINDOW_4H_SLOTS,
    WINDOW_24H_SLOTS, adapter_two_tier_median, adapter_two_tier_median_by, asset_usd_e8,
    build_snapshot_payload, combine_sol_usd, compute_ma_24h, compute_ma_24h_by,
    compute_spot_shrunk, compute_spot_shrunk_by, divergence_bps, unweighted_median,
    weighted_median,
};
