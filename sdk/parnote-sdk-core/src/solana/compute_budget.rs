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
    let lim = (simulated_units as u128 * (100 + headroom_pct as u128)).div_ceil(100);
    if lim >= CU_MAX_REQUEST as u128 {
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

/// Fixed compute limit of the small escrow instructions whose landing is
/// deadline-critical (`claim`, `refund`, `punish`: two accounts, no CPI;
/// Gate 2 measured ~3,393-3,543 CU). A fixed, generous limit replaces a
/// single-endpoint simulation, which a lying endpoint could under-report so
/// that every attempt lands and fails.
pub const DEADLINE_IX_CU_LIMIT: u32 = 20_000;

/// Fixed compute limit for `set_ready` without a memo (worst-case low PDA bump
/// plus non-zero `claim_stipend` SystemProgram transfer CPI; LiteSVM ELF gate
/// measured 2,832 CU with `SetComputeUnitLimit` + `SetComputeUnitPrice`).
pub const SET_READY_CU_LIMIT: u32 = 20_000;

/// Conservative extra compute budget for a `<= 90 B`, 0-account top-level SPL
/// Memo v2 instruction (`ORACLE_AND_MEMO.md` Section 3.1; LiteSVM measured
/// +287 CU; conservative headroom covers up to ~8,000 CU legacy Memo v2 builds).
pub const ORACLE_MEMO_EXTRA_CU: u32 = 15_000;

/// Fixed compute limit for a memo-bearing `claim` transaction
/// (`DEADLINE_IX_CU_LIMIT + ORACLE_MEMO_EXTRA_CU`).
pub const DEADLINE_IX_WITH_MEMO_CU_LIMIT: u32 = DEADLINE_IX_CU_LIMIT + ORACLE_MEMO_EXTRA_CU;

/// Fixed compute limit for a memo-bearing `set_ready` transaction
/// (`SET_READY_CU_LIMIT + ORACLE_MEMO_EXTRA_CU`; LiteSVM ELF gate measured
/// 3,119 CU with max-90-byte `PNQ1` memo and `claim_stipend` transfer CPI).
pub const SET_READY_WITH_MEMO_CU_LIMIT: u32 = SET_READY_CU_LIMIT + ORACLE_MEMO_EXTRA_CU;

/// Hard ceiling of a deadline-aware priority fee as a share of the payout
/// (basis points): an urgent reveal never spends more than `2 %` of the swap.
pub const URGENT_FEE_MAX_BPS: u64 = 200;
/// Absolute ceiling of a deadline-aware priority fee: `0.05 SOL`.
pub const URGENT_FEE_MAX_LAMPORTS: u64 = 50_000_000;

impl PriorityFeePolicy {
    /// Deadline-aware escalation for secret-carrying and deadline-bound
    /// transactions (`ESCROW_ED25519.md` Section 6.4 item 5). Each re-signed
    /// attempt doubles the caps from the default, and the caps grow further as
    /// the deadline approaches, up to `min(2 % of payout, 0.05 SOL)` in total
    /// (never below the default cap). `secs_left = None` (no agreed clock)
    /// counts as urgent.
    pub fn deadline_aware(payout_amount: u64, secs_left: Option<i64>, attempt: u32) -> Self {
        let base = PriorityFeePolicy::default();
        let ceiling = (payout_amount as u128 * URGENT_FEE_MAX_BPS as u128 / 10_000)
            .min(URGENT_FEE_MAX_LAMPORTS as u128)
            .max(base.max_total_lamports as u128) as u64;
        let urgency: u32 = match secs_left {
            None => 8,
            Some(s) if s <= 120 => 8,
            Some(s) if s <= 300 => 6,
            Some(s) if s <= 900 => 4,
            Some(s) if s <= 1_800 => 2,
            Some(_) => 0,
        };
        let shift = attempt.saturating_add(urgency).min(20);
        let total = (base.max_total_lamports as u128) << shift;
        let per_cu = (base.max_micro_lamports_per_cu as u128) << shift;
        PriorityFeePolicy {
            percentile: if urgency > 0 || attempt > 0 { 95 } else { base.percentile },
            max_micro_lamports_per_cu: per_cu.min(u64::MAX as u128) as u64,
            max_total_lamports: total.min(ceiling as u128) as u64,
        }
    }

    /// Payout-relative hard total priority-fee ceiling (`min(2 % of payout, 0.05 SOL)`).
    pub fn payout_relative_total_cap(payout_amount: u64) -> u64 {
        (payout_amount as u128 * URGENT_FEE_MAX_BPS as u128 / 10_000).min(URGENT_FEE_MAX_LAMPORTS as u128) as u64
    }

    /// The unit price that spends exactly the total cap at `cu_limit` (the
    /// floor of an escalated retry when recent fee samples are unavailable).
    pub fn cap_price(&self, cu_limit: u32) -> u64 {
        if cu_limit == 0 {
            return 0;
        }
        let p = (self.max_total_lamports as u128 * 1_000_000) / cu_limit as u128;
        p.min(self.max_micro_lamports_per_cu as u128) as u64
    }
}

/// Resolves the scaled [`PriorityFeePolicy`] for a memo-bearing `claim` so it
/// NEVER bids less per CU than the memo-less variant (`M1-P2-02`).
///
/// Scales `base_policy.max_total_lamports` by `ceil(with_memo_cu / base_cu)`.
/// If the scaled total budget would exceed the payout-relative total fee cap
/// (`min(2 % of payout, 0.05 SOL)`) or `max_available_total_lamports`, returns
/// `None` so the caller omits the memo on this attempt instead of lowering the
/// per-CU priority price.
pub fn claim_memo_fee_policy(
    base_policy: &PriorityFeePolicy,
    payout_amount: u64,
    base_cu: u32,
    with_memo_cu: u32,
    max_available_total_lamports: Option<u64>,
) -> Option<PriorityFeePolicy> {
    if base_cu == 0 || with_memo_cu < base_cu {
        return None;
    }
    let payout_cap = PriorityFeePolicy::payout_relative_total_cap(payout_amount) as u128;
    let effective_cap = match max_available_total_lamports {
        Some(avail) => payout_cap.min(avail as u128),
        None => payout_cap,
    };
    let scaled_total =
        (base_policy.max_total_lamports as u128).checked_mul(with_memo_cu as u128)?.div_ceil(base_cu as u128);
    if scaled_total > effective_cap {
        return None;
    }
    Some(PriorityFeePolicy {
        percentile: base_policy.percentile,
        max_micro_lamports_per_cu: base_policy.max_micro_lamports_per_cu,
        max_total_lamports: u64::try_from(scaled_total).ok()?,
    })
}

/// Computes the per-CU priority unit price for a candidate memo-bearing `claim`
/// against `base_cu` (`DEADLINE_IX_CU_LIMIT`) so a memo-bearing `claim` NEVER
/// bids less per CU than the memo-less variant (`M1-P2-02`).
///
/// Returns `(unit_price, keep_memo)`. If scaling the total fee budget to
/// `with_memo_cu` (or the actual total fee at `unit_price * with_memo_cu`)
/// would exceed the payout-relative total fee cap or `max_available_total_lamports`,
/// returns `(unit_price, false)` so the caller drops the memo and keeps
/// `unit_price` at `base_cu`.
pub fn choose_unit_price_claim_with_memo(
    samples: &[u64],
    base_cu: u32,
    with_memo_cu: u32,
    base_policy: &PriorityFeePolicy,
    payout_amount: u64,
    escalated: bool,
    max_available_total_lamports: Option<u64>,
) -> (u64, bool) {
    let unit_price = choose_unit_price_urgent(samples, base_cu, base_policy, escalated);
    let Some(scaled) =
        claim_memo_fee_policy(base_policy, payout_amount, base_cu, with_memo_cu, max_available_total_lamports)
    else {
        return (unit_price, false);
    };
    let memo_total = (unit_price as u128 * with_memo_cu as u128).div_ceil(1_000_000);
    if memo_total > scaled.max_total_lamports as u128 {
        return (unit_price, false);
    }
    (unit_price, true)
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

/// [`choose_unit_price`] with a non-zero escalated retry floor
/// (`policy.cap_price(cu_limit)`) when `escalated` is `true`, so empty or
/// zero fee samples from an idle account or hostile endpoint never suppress
/// priority-fee escalation on deadline-bound retries.
pub fn choose_unit_price_urgent(samples: &[u64], cu_limit: u32, policy: &PriorityFeePolicy, escalated: bool) -> u64 {
    let sampled = choose_unit_price(samples, cu_limit, policy);
    if escalated { sampled.max(policy.cap_price(cu_limit)) } else { sampled }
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

/// Prepends `[SetComputeUnitLimit, SetComputeUnitPrice]` unconditionally (even
/// when `unit_price == 0`) so memo-bearing transactions preserve the canonical
/// 4-instruction order `[setComputeUnitLimit, setComputeUnitPrice, escrow_ix,
/// spl_memo_v2_ix]` (`ORACLE_AND_MEMO.md` Section 3.1).
pub fn with_budget_explicit_price(ixs: &[Instruction], cu_limit: u32, unit_price: u64) -> Vec<Instruction> {
    let mut out = alloc::vec![set_compute_unit_limit(cu_limit), set_compute_unit_price(unit_price)];
    out.extend_from_slice(ixs);
    out
}
