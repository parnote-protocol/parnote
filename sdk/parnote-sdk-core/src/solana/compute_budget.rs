// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tight compute-unit limits and bounded priority fees.
//!
//! SIMD-0553 charges for requested compute units, so the SDK never relies on
//! the implicit `200,000` per instruction or the `1,400,000` maximum: every
//! transaction carries an explicit `SetComputeUnitLimit` equal to the simulated
//! consumption plus a small headroom, and the priority fee comes from a bounded
//! percentile of `getRecentPrioritizationFees`.

use alloc::vec::Vec;

use crate::{
    consts::{CU_HEADROOM_PCT, CU_MAX_REQUEST},
    error::{Result, err},
    solana::{message::Instruction, pubkey::well_known},
};

/// `SetComputeUnitLimit(units)`.
pub fn set_compute_unit_limit(units: u32) -> Instruction {
    let mut data = alloc::vec![0x02];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: well_known::compute_budget(), accounts: Vec::new(), data }
}

/// `SetComputeUnitPrice(micro_lamports)`.
pub fn set_compute_unit_price(micro_lamports: u64) -> Instruction {
    let mut data = alloc::vec![0x03];
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction { program_id: well_known::compute_budget(), accounts: Vec::new(), data }
}

/// The limit to request for a simulated consumption: `ceil(units * (100 + pct) / 100)`
/// with `pct` in `10..=15`. Rejects zero consumption and anything that would
/// need the protocol maximum.
pub fn tight_limit(simulated_units: u64, headroom_pct: u64) -> Result<u32> {
    if !(10..=15).contains(&headroom_pct) {
        return Err(err!(Config, "compute headroom must be 10..=15 %"));
    }
    if simulated_units == 0 {
        return Err(err!(Refused, "simulation reported zero compute units"));
    }
    let lim = (simulated_units * (100 + headroom_pct)).div_ceil(100);
    if lim >= CU_MAX_REQUEST as u64 {
        return Err(err!(Refused, "compute request {lim} would reach the 1,400,000 maximum"));
    }
    Ok(lim as u32)
}

/// [`tight_limit`] with the default `12 %` headroom.
pub fn default_limit(simulated_units: u64) -> Result<u32> {
    tight_limit(simulated_units, CU_HEADROOM_PCT)
}

/// Bounds for the priority fee.
#[derive(Clone, Copy, Debug)]
pub struct PriorityFeePolicy {
    /// Percentile of the non-zero recent fees (0 to 100).
    pub percentile: u8,
    /// Hard cap on the price, micro-lamports per CU.
    pub max_micro_lamports_per_cu: u64,
    /// Hard cap on the total priority fee in lamports for one transaction.
    pub max_total_lamports: u64,
}

impl Default for PriorityFeePolicy {
    fn default() -> Self {
        PriorityFeePolicy { percentile: 75, max_micro_lamports_per_cu: 100_000, max_total_lamports: 50_000 }
    }
}

/// Picks a bounded unit price from `getRecentPrioritizationFees` samples
/// (micro-lamports per CU) for a transaction requesting `cu_limit` units.
pub fn choose_unit_price(samples: &[u64], cu_limit: u32, policy: &PriorityFeePolicy) -> u64 {
    let mut v: Vec<u64> = samples.iter().copied().filter(|x| *x > 0).collect();
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    let p = policy.percentile.min(100) as usize;
    let idx = ((v.len() - 1) * p).div_ceil(100);
    let mut price = v[idx].min(policy.max_micro_lamports_per_cu);
    // total = price * cu_limit / 1e6 lamports, capped.
    let total = (price as u128 * cu_limit as u128).div_ceil(1_000_000);
    if total > policy.max_total_lamports as u128 && cu_limit > 0 {
        price = ((policy.max_total_lamports as u128 * 1_000_000) / cu_limit as u128) as u64;
    }
    price
}

/// Prepends the compute-budget instructions to `ixs`.
pub fn with_budget(ixs: &[Instruction], cu_limit: u32, unit_price: u64) -> Vec<Instruction> {
    let mut out = alloc::vec![set_compute_unit_limit(cu_limit)];
    if unit_price > 0 {
        out.push(set_compute_unit_price(unit_price));
    }
    out.extend_from_slice(ixs);
    out
}
