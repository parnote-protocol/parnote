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

fn abs_diff_le(a: i64, b: i64, max: i64) -> bool {
    a.abs_diff(b) <= max as u64
}

/// Item 2(c): `|now - device_utc| <= 120` for both `now_lo` and `now_hi`
/// (checked arithmetic: RPC-supplied clocks never overflow).
pub fn clock_sane(c: &Clocks, device_utc: i64) -> bool {
    c.now_lo <= c.now_hi
        && abs_diff_le(c.now_hi, c.now_lo, SDK_RPC_CLOCK_SPREAD_MAX)
        && abs_diff_le(c.now_lo, device_utc, SDK_CLOCK_SKEW_MAX)
        && abs_diff_le(c.now_hi, device_utc, SDK_CLOCK_SKEW_MAX)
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
    refund_from_ready_window(c, tcd, t2)
        && timer_elapsed_ms >= (claim_window as u64 + SDK_REFUND_START_DELAY as u64) * 1000
}

/// Item 4 (from `Ready`) without the monotonic timer: `tcd + 60 <= now_lo`
/// and `now_hi <= t2 - 900`. Used after the user confirmed a refund whose
/// fresh timer cannot finish before the cutoff (item 2).
pub fn refund_from_ready_window(c: &Clocks, tcd: i64, t2: i64) -> bool {
    tcd.saturating_add(SDK_REFUND_START_DELAY) <= c.now_lo && c.now_hi <= t2.saturating_sub(SDK_REFUND_CUTOFF)
}

/// Generalized item 2 timer rule (`P32-F-P2-03` / `R2-P32-C-P2-1`): returns
/// `true` whenever the unelapsed portion of the monotonic `Ready` refund timer
/// `(claim_window + 60) * 1000 - elapsed_ms` cannot finish before `t2 - 900`,
/// catching both fresh restarts and OS sleep lag on subsequent ticks.
pub fn remaining_timer_needs_user(c: &Clocks, claim_window: u32, t2: i64, elapsed_ms: u64) -> bool {
    let required_ms = (claim_window as u64 + SDK_REFUND_START_DELAY as u64).saturating_mul(1000);
    let remaining_ms = required_ms.saturating_sub(elapsed_ms);
    if remaining_ms == 0 {
        return false;
    }
    let remaining_s = i64::try_from(remaining_ms.div_ceil(1000)).unwrap_or(i64::MAX);
    c.now_hi.saturating_add(remaining_s) > t2.saturating_sub(SDK_REFUND_CUTOFF)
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
/// nor expired. Expiry needs the `>= 2`-operator finalized block height
/// (`min` over the agreeing legs) above `lastValidBlockHeight` **and** an
/// escrow state read whose context slot is at or after the height read
/// (`state_min_slot >= height_max_slot`), so a landing that happened before
/// expiry is visible in that state (the causal barrier against torn reads).
pub fn still_in_flight(
    quorum_min_height: Option<u64>,
    height_max_slot: Option<u64>,
    state_min_slot: Option<u64>,
    last_valid_block_height: u64,
    landed: bool,
) -> bool {
    if landed {
        return false;
    }
    let expired = match (quorum_min_height, height_max_slot, state_min_slot) {
        (Some(h), Some(hs), Some(ss)) => h > last_valid_block_height && ss >= hs,
        _ => false,
    };
    !expired
}

/// Slack above `finalized_height + 150` tolerated for a `lastValidBlockHeight`
/// returned with a blockhash (a blockhash fetched at `"confirmed"` runs ahead
/// of `"finalized"` by about 32 blocks).
pub const LVBH_SLACK_BLOCKS: u64 = 64;

/// `mark_signed` bound: `lastValidBlockHeight <= finalized_height + 150 + slack`.
/// An inflated value would keep a dropped transaction "in flight" forever.
pub fn lvbh_plausible(last_valid_block_height: u64, finalized_height_at_signing: u64) -> bool {
    last_valid_block_height
        <= finalized_height_at_signing.saturating_add(BLOCKHASH_VALID_BLOCKS).saturating_add(LVBH_SLACK_BLOCKS)
}

/// Item 7: Bob's lock is provably dead when a conflicting spend of its
/// inputs back to himself has `>= max(10, target_min_conf)` daemon confirmations.
pub fn lock_provably_dead(conflicting_self_spend_confirmations: Option<u64>, target_min_conf: u32) -> bool {
    conflicting_self_spend_confirmations.is_some_and(|c| c >= CANCEL_CONFLICT_MIN_CONF.max(target_min_conf) as u64)
}

/// The keys and limits of one co-sign inspection.
#[derive(Clone, Copy, Debug)]
pub struct CosignContext<'a> {
    pub kind: EscrowIxKind,
    pub escrow_program: &'a Pubkey,
    pub state: &'a Pubkey,
    pub alice_refund_auth: &'a Pubkey,
    pub bob_claim_auth: &'a Pubkey,
    /// The co-signing party's own auth key.
    pub own_auth: &'a Pubkey,
    /// The blockhash this party fetched itself.
    pub own_blockhash: &'a [u8; 32],
    /// Ceiling on the priority fee the message may carry, lamports.
    pub max_fee_lamports: u64,
}

/// `SetComputeUnitLimit` ceiling in a co-signed message.
pub const COSIGN_MAX_CU_LIMIT: u32 = 50_000;
/// Default per-instruction compute limit when no `SetComputeUnitLimit` is present.
const DEFAULT_IX_CU: u128 = 200_000;

/// Items 7 and 12(c): message inspection before co-signing a
/// counterparty-initiated `cancel_mutual` or early `close_settled_state`.
///
/// - the header satisfies the Solana invariants (malformed input never panics);
/// - the message uses the blockhash this party fetched and no lookup tables;
/// - the fee payer is **not** this party's auth key (the initiator pays);
/// - every static key is one of: the fee payer, the state, the two auth keys,
///   the escrow program, the `ComputeBudget` program;
/// - exactly one escrow instruction of `kind`, one data byte, accounts exactly
///   `[state, alice_refund_auth, bob_claim_auth]`;
/// - at most one `SetComputeUnitLimit` (5 bytes, no accounts, `<= 50,000`) and
///   at most one `SetComputeUnitPrice` (9 bytes, no accounts), with a total
///   priority fee `ceil(limit * price / 1e6) <= max_fee_lamports`;
/// - nothing else (no `AdvanceNonceAccount`, no nonce account, no transfer).
pub fn inspect_cosign_message(msg: &Message, cx: &CosignContext<'_>) -> Result<()> {
    msg.validate_header()?;
    if msg.recent_blockhash != *cx.own_blockhash {
        return Err(err!(Refused, "message blockhash is not the one this party fetched"));
    }
    if msg.lookups.as_ref().is_some_and(|l| !l.is_empty())
        || !msg.loaded_writable.is_empty()
        || !msg.loaded_readonly.is_empty()
    {
        return Err(err!(Refused, "co-signed messages carry no lookup tables"));
    }
    let payer = *msg.static_keys.first().ok_or_else(|| err!(Refused, "message has no fee payer"))?;
    if payer == *cx.own_auth {
        return Err(err!(Refused, "the co-signer must never be the fee payer of a counterparty request"));
    }
    let cb = well_known::compute_budget();
    let memo_prog = well_known::spl_memo_v2();
    let allowed = [payer, *cx.state, *cx.alice_refund_auth, *cx.bob_claim_auth, *cx.escrow_program, cb];
    let mut seen: alloc::vec::Vec<Pubkey> = alloc::vec::Vec::new();
    for k in &msg.static_keys {
        if *k == memo_prog {
            return Err(err!(
                Refused,
                "oracle memo is strictly forbidden on co-signed cancel_mutual or close_settled_state"
            ));
        }
        if !allowed.contains(k) {
            return Err(err!(Refused, "unexpected account {k} in a co-signed message"));
        }
        if seen.contains(k) {
            return Err(err!(Refused, "duplicate account {k} in a co-signed message"));
        }
        seen.push(*k);
    }
    if !msg.signers().contains(cx.own_auth) {
        return Err(err!(Refused, "this party's auth key is not a required signer"));
    }
    let keys = &msg.static_keys;
    let key = |i: u8| keys.get(i as usize).copied().ok_or_else(|| err!(Refused, "bad account index"));
    let (mut found, mut cu_limit, mut cu_price) = (0, None::<u32>, None::<u64>);
    for ix in &msg.instructions {
        let p = key(ix.program_id_index)?;
        if p == cb {
            if !ix.accounts.is_empty() {
                return Err(err!(Refused, "ComputeBudget instruction with accounts"));
            }
            match (ix.data.first(), ix.data.len()) {
                (Some(0x02), 5) if cu_limit.is_none() => {
                    let v = u32::from_le_bytes(ix.data[1..5].try_into().expect("4"));
                    if v > COSIGN_MAX_CU_LIMIT {
                        return Err(err!(Refused, "compute limit {v} above {COSIGN_MAX_CU_LIMIT}"));
                    }
                    cu_limit = Some(v);
                }
                (Some(0x03), 9) if cu_price.is_none() => {
                    cu_price = Some(u64::from_le_bytes(ix.data[1..9].try_into().expect("8")));
                }
                _ => return Err(err!(Refused, "unexpected or repeated ComputeBudget instruction")),
            }
            continue;
        }
        if p == memo_prog {
            return Err(err!(
                Refused,
                "oracle memo is strictly forbidden on co-signed cancel_mutual or close_settled_state"
            ));
        }
        if p != *cx.escrow_program {
            return Err(err!(Refused, "foreign instruction for program {p}"));
        }
        let disc = ix.data.first().copied().ok_or_else(|| err!(Refused, "empty escrow instruction"))?;
        if EscrowIxKind::from_disc(disc) != Some(cx.kind) || ix.data.len() != 1 {
            return Err(err!(Refused, "escrow instruction is not exactly {:?}", cx.kind));
        }
        let accs = ix.accounts.iter().map(|i| key(*i)).collect::<Result<alloc::vec::Vec<_>>>()?;
        if accs != [*cx.state, *cx.alice_refund_auth, *cx.bob_claim_auth] {
            return Err(err!(
                Refused,
                "escrow instruction accounts are not [state, alice_refund_auth, bob_claim_auth]"
            ));
        }
        found += 1;
    }
    if found != 1 {
        return Err(err!(Refused, "message must contain exactly one {:?} instruction, found {found}", cx.kind));
    }
    let limit = cu_limit.map(|v| v as u128).unwrap_or(DEFAULT_IX_CU);
    let fee = (limit * cu_price.unwrap_or(0) as u128).div_ceil(1_000_000);
    if fee > cx.max_fee_lamports as u128 {
        return Err(err!(Refused, "priority fee {fee} lamports above the {} lamport ceiling", cx.max_fee_lamports));
    }
    Ok(())
}

/// `ADR-005` / `ORACLE_AND_MEMO.md` Section 7 item 3: returns `true` iff the
/// `claim(s_b)` transaction may attach `spl_memo_v2_ix`.
///
/// Strictly omits the memo on ANY re-sign (`attempt > 0` or
/// `secret_already_broadcast`), whenever `quorum_clocks` or `t_claim_deadline`
/// is unavailable, or whenever `now_hi > t_claim_deadline - 900`.
pub fn claim_memo_allowed(
    clocks: Option<&Clocks>,
    t_claim_deadline: Option<i64>,
    attempt: u32,
    secret_already_broadcast: bool,
) -> bool {
    if attempt > 0 || secret_already_broadcast {
        return false;
    }
    match (clocks, t_claim_deadline) {
        (Some(c), Some(tcd)) => c.now_hi <= tcd.saturating_sub(crate::swap::oracle_memo::CLAIM_MEMO_CUTOFF_S),
        _ => false,
    }
}

/// `ADR-005` / `ORACLE_AND_MEMO.md` Section 7 item 4: returns
/// `(attach_memo, escalate_fee)` for `set_ready`.
///
/// Attempt 0 uses the normal fee policy and attaches the memo when enabled.
/// On re-signs (`attempt > 0`) near `t_ready_deadline`
/// (`now_hi > t_ready_deadline - 900` or clocks unavailable), fee escalation is
/// enabled and the memo is dropped so swap liveness dominates.
pub fn set_ready_memo_and_escalation(clocks: Option<&Clocks>, t_ready_deadline: i64, attempt: u32) -> (bool, bool) {
    if attempt == 0 {
        return (true, false);
    }
    match clocks {
        Some(c) if c.now_hi <= t_ready_deadline.saturating_sub(crate::swap::oracle_memo::SET_READY_MEMO_CUTOFF_S) => {
            (true, false)
        }
        _ => (false, true),
    }
}
