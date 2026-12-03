// SPDX-License-Identifier: MIT OR Apache-2.0
//! The normative SDK signing rules of `ESCROW_ED25519.md` Section 6.4 as pure
//! predicates. Every "not before" condition uses `now_lo`, every "not after"
//! condition uses `now_hi`. The clock vetoes bind only the **initial**
//! broadcast of a secret; once `SECRET_BROADCAST(kind)` is durable, retries
//! are governed by [`claim_retry_allowed`] / [`refund_retry_allowed`] alone.

use crate::{
    consts::*,
    error::{Result, err},
    escrow::ix::EscrowIxKind,
    solana::message::Message,
    solana::pubkey::{Pubkey, well_known},
};

/// The `>= 2`-operator `"finalized"` clock pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clocks {
    pub now_lo: i64,
    pub now_hi: i64,
}

/// Item 2(c): `|now - device_utc| <= 120` for both `now_lo` and `now_hi`.
pub fn clock_sane(c: &Clocks, device_utc: i64) -> bool {
    c.now_hi - c.now_lo <= SDK_RPC_CLOCK_SPREAD_MAX
        && (c.now_lo - device_utc).abs() <= SDK_CLOCK_SKEW_MAX
        && (c.now_hi - device_utc).abs() <= SDK_CLOCK_SKEW_MAX
}

/// Item 3: Bob's first `claim(s_b)` only while `now_hi <= tcd - 600`.
pub fn initial_claim_allowed(c: &Clocks, tcd: i64) -> bool {
    c.now_hi <= tcd.saturating_sub(SDK_CLAIM_CUTOFF)
}

/// Item 4 (from `Ready`) plus the item 2 monotonic timer: `tcd + 60 <= now_lo`,
/// `now_hi <= t2 - 900`, and `claim_window + 60` s elapsed on a local
/// monotonic timer started when `Ready` was first observed.
pub fn initial_refund_from_ready_allowed(
    c: &Clocks,
    tcd: i64,
    t2: i64,
    claim_window: u32,
    timer_elapsed_ms: u64,
) -> bool {
    tcd.saturating_add(SDK_REFUND_START_DELAY) <= c.now_lo
        && c.now_hi <= t2.saturating_sub(SDK_REFUND_CUTOFF)
        && timer_elapsed_ms >= (claim_window as u64 + SDK_REFUND_START_DELAY as u64) * 1000
}

/// The item 2 timer rule: interactive confirmation is needed only when a fresh
/// timer started now cannot complete before the refund cutoff.
pub fn fresh_timer_needs_user(c: &Clocks, claim_window: u32, t2: i64) -> bool {
    c.now_hi.saturating_add(claim_window as i64 + SDK_REFUND_START_DELAY) > t2.saturating_sub(SDK_REFUND_CUTOFF)
}

/// Item 4 (from `Open`) with item 9: `t0 <= now_lo`, `now_hi <= t2 - 900`, and
/// no qualifying lock visible while `now_lo <= t_ready_deadline`.
pub fn initial_refund_from_open_allowed(
    c: &Clocks,
    t0: i64,
    t_ready_deadline: i64,
    t2: i64,
    lock_visible: bool,
) -> bool {
    if lock_visible && c.now_lo <= t_ready_deadline {
        return false;
    }
    t0 <= c.now_lo && c.now_hi <= t2.saturating_sub(SDK_REFUND_CUTOFF)
}

/// Item 5: after `SECRET_BROADCAST(claim)` Bob retries until `tcd` (or `>= 2`
/// RPCs report a terminal state). `now_lo = None` means fewer than two RPCs
/// answered: keep retrying.
pub fn claim_retry_allowed(now_lo: Option<i64>, tcd: i64) -> bool {
    now_lo.is_none_or(|lo| lo < tcd)
}

/// Item 5: after `SECRET_BROADCAST(refund)` Alice retries until `t2`.
pub fn refund_retry_allowed(now_lo: Option<i64>, t2: i64) -> bool {
    now_lo.is_none_or(|lo| lo < t2)
}

/// Item 6: Bob locks only while `Open` and `now_hi <= t0 - 300`.
pub fn lock_allowed(c: &Clocks, t0: i64) -> bool {
    c.now_hi <= t0.saturating_sub(SDK_LOCK_CUTOFF)
}

/// Item 8: `set_ready` only while `now_hi <= t_ready_deadline`.
pub fn set_ready_window_open(c: &Clocks, t_ready_deadline: i64) -> bool {
    c.now_hi <= t_ready_deadline
}

/// Item 5 "in flight": signed and neither observed in a `"finalized"` block
/// nor expired (`"finalized"` block height above its `lastValidBlockHeight`).
pub fn still_in_flight(finalized_block_height: Option<u64>, last_valid_block_height: u64, landed: bool) -> bool {
    !landed && finalized_block_height.is_none_or(|h| h <= last_valid_block_height)
}

/// Item 7: Bob's lock is provably dead when a conflicting spend of its
/// inputs back to himself has `>= max(10, target_min_conf)` daemon confirmations.
pub fn lock_provably_dead(conflicting_self_spend_confirmations: Option<u64>, target_min_conf: u32) -> bool {
    conflicting_self_spend_confirmations.is_some_and(|c| c >= CANCEL_CONFLICT_MIN_CONF.max(target_min_conf) as u64)
}

/// Items 7 and 12(c): message inspection before co-signing. The message must
/// contain exactly one instruction of `kind` for this swap's escrow program
/// and state account, optionally `ComputeBudget` instructions, nothing else
/// (no `AdvanceNonceAccount`, no nonce account), and use the blockhash the
/// party fetched itself.
pub fn inspect_cosign_message(
    msg: &Message,
    kind: EscrowIxKind,
    escrow_program: &Pubkey,
    state: &Pubkey,
    own_blockhash: &[u8; 32],
) -> Result<()> {
    if msg.recent_blockhash != *own_blockhash {
        return Err(err!(Refused, "message blockhash is not the one this party fetched"));
    }
    let keys = msg.account_keys();
    let key = |i: u8| keys.get(i as usize).map(|k| k.0).ok_or_else(|| err!(Refused, "bad account index"));
    let cb = well_known::compute_budget();
    let mut found = 0;
    for ix in &msg.instructions {
        let p = key(ix.program_id_index)?;
        if p == cb {
            match ix.data.first() {
                Some(0x02) | Some(0x03) => continue,
                _ => return Err(err!(Refused, "unexpected ComputeBudget instruction")),
            }
        }
        if p != *escrow_program {
            return Err(err!(Refused, "foreign instruction for program {p}"));
        }
        let disc = ix.data.first().copied().ok_or_else(|| err!(Refused, "empty escrow instruction"))?;
        if EscrowIxKind::from_disc(disc) != Some(kind) || ix.data.len() != 1 {
            return Err(err!(Refused, "escrow instruction is not exactly {kind:?}"));
        }
        if ix.accounts.first().map(|i| key(*i)).transpose()? != Some(*state) {
            return Err(err!(Refused, "instruction targets another escrow state"));
        }
        found += 1;
    }
    if found != 1 {
        return Err(err!(Refused, "message must contain exactly one {kind:?} instruction, found {found}"));
    }
    if msg.lookups.as_ref().is_some_and(|l| !l.is_empty()) {
        return Err(err!(Refused, "co-signed messages carry no lookup tables"));
    }
    Ok(())
}
