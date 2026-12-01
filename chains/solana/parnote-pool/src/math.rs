// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure arithmetic of `parnote-pool` (no syscalls, no accounts, no panics).
//!
//! Every function here mirrors one function or expression of the reference
//! model `spec/ref-state-machine/src/pool.rs` and is a Phase 2.3 Kani target.

#![forbid(unsafe_code)]

use crate::constants::{R_BN254_BE, TVL_END, TVL_RAMP_S, TVL_START};
use crate::error::PoolError;

pub use parnote_cpi::{pack_amounts, unpack_amounts};

/// `u256_be(x) < R_BN254` (ref `is_canonical_fr`).
#[inline]
pub fn is_canonical_fr(x: &[u8; 32]) -> bool {
    // Lexicographic order of equal-length big-endian byte strings is numeric order.
    x.as_slice() < R_BN254_BE.as_slice()
}

/// `true` iff all seven public inputs are canonical (`PROTOCOL_POOL.md` Section 5.2.3 step 6).
#[inline]
pub fn all_canonical(publics: &[[u8; 32]; 7]) -> bool {
    publics.iter().all(is_canonical_fr)
}

/// `cap(now)` (`PROTOCOL_POOL.md` Section 8, ref `tvl_cap`).
///
/// `now - deploy_ts` is computed in `i128`, the interpolation in `u128`, and
/// the division rounds down.
pub fn tvl_cap(deploy_ts: i64, now_ts: i64) -> u64 {
    let elapsed = now_ts as i128 - deploy_ts as i128;
    if elapsed <= 0 {
        return TVL_START;
    }
    if elapsed >= TVL_RAMP_S as i128 {
        return u64::MAX;
    }
    // 0 < elapsed < TVL_RAMP_S, so the product is < 9.9e12 * 7.8e6 < 2^127 and the
    // quotient is < TVL_END - TVL_START.
    let span = (TVL_END - TVL_START) as u128;
    (TVL_START as u128 + span * elapsed as u128 / TVL_RAMP_S as u128) as u64
}

/// The cap applies only to net deposits: `new_tvl <= tracked_tvl` is always allowed.
#[inline]
pub fn tvl_cap_allows(deploy_ts: i64, now_ts: i64, tracked_tvl: u64, new_tvl: u64) -> bool {
    new_tvl <= tracked_tvl || new_tvl <= tvl_cap(deploy_ts, now_ts)
}

/// Step 12 accounting result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Solvency {
    /// `tracked_tvl + public_in - public_out - fee`.
    pub new_tvl: u64,
    /// `vault + public_in - public_out - fee`, from the live vault balance.
    pub new_vault: u64,
}

/// `PROTOCOL_POOL.md` Section 5.2.3 step 12, in exact integers and in the
/// reference order: TVL underflow, TVL cap (net deposits only), vault
/// shortfall, rent floor.
#[allow(clippy::too_many_arguments)]
pub fn solvency(
    tracked_tvl: u64,
    vault_lamports: u64,
    vault_rent_floor: u64,
    public_in: u64,
    public_out: u64,
    fee: u64,
    deploy_ts: i64,
    now_ts: i64,
) -> Result<Solvency, PoolError> {
    let outflow = public_out as u128 + fee as u128;
    let new_tvl = (tracked_tvl as u128 + public_in as u128).checked_sub(outflow).ok_or(PoolError::Insolvent)?;
    if new_tvl > u64::MAX as u128 {
        return Err(PoolError::TvlCapExceeded);
    }
    let new_tvl = new_tvl as u64;
    if !tvl_cap_allows(deploy_ts, now_ts, tracked_tvl, new_tvl) {
        return Err(PoolError::TvlCapExceeded);
    }
    let new_vault = (vault_lamports as u128 + public_in as u128).checked_sub(outflow).ok_or(PoolError::Insolvent)?;
    if new_vault < new_tvl as u128 + vault_rent_floor as u128 {
        return Err(PoolError::Insolvent);
    }
    if new_vault > u64::MAX as u128 {
        return Err(PoolError::ArithmeticOverflow);
    }
    Ok(Solvency { new_tvl, new_vault: new_vault as u64 })
}

/// Rent shortfall of a system-owned nullifier PDA: `max(0, rent_min_0 - lamports)`.
#[inline]
pub fn rent_shortfall(rent_min_0: u64, lamports: u64) -> u64 {
    rent_min_0.saturating_sub(lamports)
}

/// Step 8: commitments versus tree capacity.
///
/// Below capacity both commitments MUST be non-zero; at capacity (terminal
/// exit) both MUST be zero. Returns `Ok(terminal)`.
pub fn check_commitments(next_leaf_index: u64, cm_0: &[u8; 32], cm_1: &[u8; 32]) -> Result<bool, PoolError> {
    let terminal = next_leaf_index == crate::constants::TREE_CAPACITY;
    let zero = [0u8; 32];
    let ok = if terminal { *cm_0 == zero && *cm_1 == zero } else { *cm_0 != zero && *cm_1 != zero };
    if ok { Ok(terminal) } else { Err(PoolError::BadCommitments) }
}

/// Root history ring update rule (ref `push_root`): same slot overwrites
/// `root_head`, a later slot advances it. Returns `(new_head, new_last_slot)`.
#[inline]
pub fn next_root_head(root_head: u16, last_root_slot: u64, slot: u64) -> (u16, u64) {
    if slot > last_root_slot {
        let head = ((root_head as usize + 1) & (crate::constants::ROOT_HISTORY_LEN - 1)) as u16;
        (head, slot)
    } else {
        (root_head, last_root_slot)
    }
}
