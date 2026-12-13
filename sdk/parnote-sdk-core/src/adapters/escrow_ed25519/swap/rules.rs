// SPDX-License-Identifier: MIT OR Apache-2.0
//! The normative SDK signing rules of `ESCROW_ED25519.md` Section 6.4 as pure
//! predicates. Every "not before" condition uses `now_lo`, every "not after"
//! condition uses `now_hi`. The clock vetoes bind only the **initial**
//! broadcast of a secret; once `SECRET_BROADCAST(kind)` is durable, re-signs
//! are governed by [`claim_retry_allowed`] / [`refund_retry_allowed`] alone
//! and rebroadcasts of identical bytes by [`claim_rebroadcast_allowed`] /
//! [`refund_rebroadcast_allowed`].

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

/// RPC quorum clock spread check only (`now_lo <= now_hi` and
/// `now_hi - now_lo <= SDK_RPC_CLOCK_SPREAD_MAX`). Used for active-swap
/// recovery/exit (`refund`, `cancel_mutual`) where local wall-clock skew
/// (`|wall_utc - solana_clock| > 120s`) MUST NEVER block exiting an active swap.
pub fn rpc_clock_spread_ok(c: &Clocks) -> bool {
    c.now_lo <= c.now_hi && abs_diff_le(c.now_hi, c.now_lo, SDK_RPC_CLOCK_SPREAD_MAX)
}

/// Item 2(c): `|now - device_utc| <= 120` for both `now_lo` and `now_hi`
/// (checked arithmetic: RPC-supplied clocks never overflow).
/// Enforced for new risk entry (quoting, `open`, `set_ready`, `lock`);
/// NEVER blocks active-swap recovery/exit.
pub fn clock_sane(c: &Clocks, device_utc: i64) -> bool {
    rpc_clock_spread_ok(c)
        && abs_diff_le(c.now_lo, device_utc, SDK_CLOCK_SKEW_MAX)
        && abs_diff_le(c.now_hi, device_utc, SDK_CLOCK_SKEW_MAX)
}

/// Direction-aware policy minimum `t2` offset (seconds from negotiation time):
/// `72h` (`259_200` s) when Maker = Alice, `7d` (`604_800` s) when Taker = Alice,
/// and ALWAYS at least `MIN_REFUND_WINDOW` (`86_400` s) above
/// `t_ready_deadline + claim_window`.
pub fn min_t2_offset_for_policy(
    maker_is_alice: bool,
    t0_offset_s: i64,
    target_min_conf: u32,
    claim_window_s: u32,
) -> i64 {
    let ready_span = (target_min_conf as i64).saturating_mul(READY_DEADLINE_SECS_PER_CONF).max(READY_DEADLINE_MIN_S);
    let floor =
        t0_offset_s.saturating_add(ready_span).saturating_add(claim_window_s as i64).saturating_add(MIN_REFUND_WINDOW);
    let policy_default = if maker_is_alice { POLICY_T2_MAKER_ALICE_S } else { POLICY_T2_TAKER_ALICE_S };
    policy_default.max(floor)
}

/// Direction-aware policy `claim_window` (`ESCROW_ED25519.md` Section 5.1):
/// `2h` (`7_200` s) when Maker = Alice (`ZphToSol`, the taker is Bob), `30m`
/// (`1_800` s, `SDK_CLAIM_WINDOW_FLOOR`) when Taker = Alice (`SolToZph`).
pub const fn policy_claim_window(maker_is_alice: bool) -> u32 {
    if maker_is_alice { POLICY_CLAIM_WINDOW_MAKER_ALICE_S } else { POLICY_CLAIM_WINDOW_TAKER_ALICE_S }
}

/// Effective `punish` cutoff for `ed25519` auto-refund:
/// `(now_hi <= t2 - 900) || (last_restart_slot > 0 && current_slot + 2_250 < last_restart_slot + 216_000)`.
/// Allows safe auto-refund during the 24h post-restart grace window even when
/// `now >= t2`, without leaking `s_a` into a front-runnable race once `punish` is live.
pub fn refund_before_effective_punish(
    now_hi: i64,
    t2: i64,
    current_slot: Option<u64>,
    last_restart_slot: Option<u64>,
) -> bool {
    if now_hi <= t2.saturating_sub(SDK_REFUND_CUTOFF) {
        return true;
    }
    matches!(
        (current_slot, last_restart_slot),
        (Some(slot), Some(lrs))
            if lrs > 0
                && slot.saturating_add(SDK_PUNISH_GRACE_SLOT_MARGIN)
                    < lrs.saturating_add(RESTART_PUNISH_GRACE_SLOTS)
    )
}

/// `true` iff `punish` is enabled on chain (`now_lo >= t2` and any post-restart
/// grace delay of `216_000` slots has elapsed).
///
/// Fails CLOSED: an unknown `last_restart_slot` (`None`: not observed, or the
/// quorum legs disagreed) returns `false`, because the program would reject
/// `punish` with `RestartGraceActive` inside the grace window and an unknown
/// value cannot rule that out. `Some(0)` (no restart since genesis) enables
/// `punish` at `t2`.
pub fn punish_enabled(now_lo: i64, t2: i64, current_slot: u64, last_restart_slot: Option<u64>) -> bool {
    if now_lo < t2 {
        return false;
    }
    match last_restart_slot {
        None => false,
        Some(0) => true,
        Some(lrs) => current_slot >= lrs.saturating_add(RESTART_PUNISH_GRACE_SLOTS),
    }
}

/// Item 3 (quorum half of the **initial** `claim(s_b)` gate): `now_hi <= tcd - 600`
/// (`SDK_CLAIM_CUTOFF`). The caller pairs it with [`claim_wall_clock_ok`] (the
/// local wall-clock half), the slot-stall veto and the RPC clock spread check.
pub fn initial_claim_allowed(c: &Clocks, tcd: i64) -> bool {
    c.now_hi <= tcd.saturating_sub(SDK_CLAIM_CUTOFF)
}

/// Item 3 (wall-clock half of the **initial** `claim(s_b)` gate):
/// `local_wall_utc < t_claim_deadline - 600` (`SDK_CLAIM_CUTOFF`), so a frozen
/// Solana clock during a halt never lets a first `claim` be signed inside the
/// final `600` s. Re-signs after `SECRET_BROADCAST(claim)` are governed by
/// [`claim_retry_allowed`] (`120` s) and rebroadcasts by
/// [`claim_rebroadcast_allowed`] (`tcd`).
pub fn claim_wall_clock_ok(device_utc: i64, tcd: i64) -> bool {
    device_utc < tcd.saturating_sub(SDK_CLAIM_CUTOFF)
}

/// Item 4 (from `Ready`) plus the item 2 monotonic timer: `tcd + 60 <= now_lo`,
/// effective punish cutoff holds, and `claim_window + 60` s elapsed on a local
/// monotonic timer started when `Ready` was first observed.
pub fn initial_refund_from_ready_allowed(
    c: &Clocks,
    tcd: i64,
    t2: i64,
    claim_window: u32,
    timer_elapsed_ms: u64,
) -> bool {
    initial_refund_from_ready_allowed_with_restart(c, tcd, t2, claim_window, timer_elapsed_ms, None, None)
}

/// [`initial_refund_from_ready_allowed`] with post-restart `LastRestartSlot` grace awareness.
pub fn initial_refund_from_ready_allowed_with_restart(
    c: &Clocks,
    tcd: i64,
    t2: i64,
    claim_window: u32,
    timer_elapsed_ms: u64,
    current_slot: Option<u64>,
    last_restart_slot: Option<u64>,
) -> bool {
    refund_from_ready_window_with_restart(c, tcd, t2, current_slot, last_restart_slot)
        && timer_elapsed_ms >= (claim_window as u64 + SDK_REFUND_START_DELAY as u64) * 1000
}

/// Item 4 (from `Ready`) without the monotonic timer: `tcd + 60 <= now_lo`
/// and `now_hi <= t2 - 900`. Used after the user confirmed a refund whose
/// fresh timer cannot finish before the cutoff (item 2).
pub fn refund_from_ready_window(c: &Clocks, tcd: i64, t2: i64) -> bool {
    refund_from_ready_window_with_restart(c, tcd, t2, None, None)
}

/// [`refund_from_ready_window`] with post-restart `LastRestartSlot` grace awareness.
pub fn refund_from_ready_window_with_restart(
    c: &Clocks,
    tcd: i64,
    t2: i64,
    current_slot: Option<u64>,
    last_restart_slot: Option<u64>,
) -> bool {
    tcd.saturating_add(SDK_REFUND_START_DELAY) <= c.now_lo
        && refund_before_effective_punish(c.now_hi, t2, current_slot, last_restart_slot)
}

/// Generalized item 2 timer rule (`P32-F-P2-03` / `R2-P32-C-P2-1`): returns
/// `true` whenever the unelapsed portion of the monotonic `Ready` refund timer
/// `(claim_window + 60) * 1000 - elapsed_ms` cannot finish before the effective
/// punish cutoff, catching both fresh restarts and OS sleep lag on subsequent ticks.
pub fn remaining_timer_needs_user(c: &Clocks, claim_window: u32, t2: i64, elapsed_ms: u64) -> bool {
    remaining_timer_needs_user_with_restart(c, claim_window, t2, elapsed_ms, None, None)
}

/// [`remaining_timer_needs_user`] with post-restart `LastRestartSlot` grace awareness.
pub fn remaining_timer_needs_user_with_restart(
    c: &Clocks,
    claim_window: u32,
    t2: i64,
    elapsed_ms: u64,
    current_slot: Option<u64>,
    last_restart_slot: Option<u64>,
) -> bool {
    let required_ms = (claim_window as u64 + SDK_REFUND_START_DELAY as u64).saturating_mul(1000);
    let remaining_ms = required_ms.saturating_sub(elapsed_ms);
    if remaining_ms == 0 {
        return false;
    }
    let remaining_s = i64::try_from(remaining_ms.div_ceil(1000)).unwrap_or(i64::MAX);
    // If post-restart grace is active with enough slot headroom for the remaining timer
    // (~2.5 slots/s -> remaining_s * 3 conservative bound), auto-refund can still finish safely.
    if let (Some(slot), Some(lrs)) = (current_slot, last_restart_slot)
        && lrs > 0
    {
        let remaining_slots = u64::try_from(remaining_s).unwrap_or(u64::MAX).saturating_mul(3);
        if slot.saturating_add(remaining_slots).saturating_add(SDK_PUNISH_GRACE_SLOT_MARGIN)
            < lrs.saturating_add(RESTART_PUNISH_GRACE_SLOTS)
        {
            return false;
        }
    }
    c.now_hi.saturating_add(remaining_s) > t2.saturating_sub(SDK_REFUND_CUTOFF)
}

/// Item 4 (from `Open`) with item 9: `t0 <= now_lo`, effective punish cutoff, and
/// no qualifying lock visible while `now_lo <= t_ready_deadline`.
pub fn initial_refund_from_open_allowed(
    c: &Clocks,
    t0: i64,
    t_ready_deadline: i64,
    t2: i64,
    lock_visible: bool,
) -> bool {
    initial_refund_from_open_allowed_with_restart(c, t0, t_ready_deadline, t2, lock_visible, None, None)
}

/// [`initial_refund_from_open_allowed`] with post-restart `LastRestartSlot` grace awareness.
pub fn initial_refund_from_open_allowed_with_restart(
    c: &Clocks,
    t0: i64,
    t_ready_deadline: i64,
    t2: i64,
    lock_visible: bool,
    current_slot: Option<u64>,
    last_restart_slot: Option<u64>,
) -> bool {
    if lock_visible && c.now_lo <= t_ready_deadline {
        return false;
    }
    t0 <= c.now_lo && refund_before_effective_punish(c.now_hi, t2, current_slot, last_restart_slot)
}

/// Item 5 re-sign gate shared by `claim(s_b)` and `refund(s_a)`.
///
/// A secret-carrying transaction that lands at or after its on-chain deadline
/// fails, yet still publishes the secret in a block, where the counterparty can
/// read it and also take the other side (`claim` after `tcd`: Alice refunds and
/// sweeps; `refund` after `t2`: Bob punishes and sweeps). A Solana blockhash
/// keeps a signed transaction landable for `BLOCKHASH_VALID_BLOCKS = 150`
/// blocks, about 60 s nominal and about 90 s under slow slots. The `120` s
/// cutoff covers that lifetime plus the roughly `13` s lag of the
/// `"finalized"` clock behind the tip, so no transaction signed under this
/// gate can land at or after `deadline`.
///
/// Fails closed: with a quorum clock the "not after" bound uses `now_hi`
/// (Section 6.4 convention); without one (fewer than two RPCs answered) only
/// the device clock is left, so it must be before the cutoff by the full
/// `SDK_CLOCK_SKEW_MAX` margin. The device clock never extends the window when
/// a quorum clock exists, so local skew alone never stops an early retry.
pub fn secret_resign_allowed(now_hi: Option<i64>, device_utc: i64, deadline: i64, cutoff_s: i64) -> bool {
    let cutoff = deadline.saturating_sub(cutoff_s);
    match now_hi {
        Some(hi) => hi < cutoff,
        None => device_utc.saturating_add(SDK_CLOCK_SKEW_MAX) < cutoff,
    }
}

/// Item 5: after `SECRET_BROADCAST(claim)` Bob re-signs `claim(s_b)` with a
/// fresh blockhash only while BOTH the quorum clock clears
/// `tcd - SDK_CLAIM_RETRY_CUTOFF` (`hi < tcd - 120`; without a quorum clock
/// the device clock must clear it by the extra `SDK_CLOCK_SKEW_MAX` margin, as
/// in [`secret_resign_allowed`]) AND the local wall clock does
/// (`local_wall_utc < tcd - 120`), so a frozen cluster clock during a halt can
/// never allow a late `claim` re-sign. This mirrors [`refund_retry_allowed`].
/// The `600` s `SDK_CLAIM_CUTOFF` binds only the initial broadcast: once
/// `s_b` is public, abandoning re-signs early only hands Alice a free option.
/// An unknown `tcd` (no `Ready` view and no persisted deadline) refuses.
pub fn claim_retry_allowed(now_hi: Option<i64>, device_utc: i64, tcd: Option<i64>) -> bool {
    tcd.is_some_and(|tcd| {
        device_utc < tcd.saturating_sub(SDK_CLAIM_RETRY_CUTOFF)
            && secret_resign_allowed(now_hi, device_utc, tcd, SDK_CLAIM_RETRY_CUTOFF)
    })
}

/// Item 5: after `SECRET_BROADCAST(refund)` Alice re-signs `refund(s_a)` with
/// a fresh blockhash only before `t2 - SDK_REFUND_RETRY_CUTOFF`, or while the
/// post-restart punish grace has sufficient slot headroom.
pub fn refund_retry_allowed(now_hi: Option<i64>, device_utc: i64, t2: i64) -> bool {
    refund_retry_allowed_with_restart(now_hi, device_utc, t2, None, None)
}

/// [`refund_retry_allowed`] with post-restart `LastRestartSlot` grace awareness.
pub fn refund_retry_allowed_with_restart(
    now_hi: Option<i64>,
    device_utc: i64,
    t2: i64,
    current_slot: Option<u64>,
    last_restart_slot: Option<u64>,
) -> bool {
    if let (Some(slot), Some(lrs)) = (current_slot, last_restart_slot)
        && lrs > 0
        && slot.saturating_add(SDK_PUNISH_GRACE_SLOT_MARGIN) < lrs.saturating_add(RESTART_PUNISH_GRACE_SLOTS)
    {
        return true;
    }
    secret_resign_allowed(now_hi, device_utc, t2, SDK_REFUND_RETRY_CUTOFF)
}

/// Item 5: identical signed bytes of an earlier `claim(s_b)` (all signed
/// before the re-sign cutoff) may be rebroadcast while `now_lo < tcd` (when a
/// quorum clock is known) AND `local_wall_utc < tcd`, matching
/// [`refund_rebroadcast_allowed`].
pub fn claim_rebroadcast_allowed(now_lo: Option<i64>, device_utc: i64, tcd: i64) -> bool {
    now_lo.is_none_or(|lo| lo < tcd) && device_utc < tcd
}

/// Item 5: identical signed bytes of an earlier `refund(s_a)` may be
/// rebroadcast until `t2`, or while the post-restart punish grace is active.
pub fn refund_rebroadcast_allowed(now_lo: Option<i64>, t2: i64) -> bool {
    refund_rebroadcast_allowed_with_restart(now_lo, t2, None, None)
}

/// [`refund_rebroadcast_allowed`] with post-restart `LastRestartSlot` grace awareness.
pub fn refund_rebroadcast_allowed_with_restart(
    now_lo: Option<i64>,
    t2: i64,
    current_slot: Option<u64>,
    last_restart_slot: Option<u64>,
) -> bool {
    if let (Some(slot), Some(lrs)) = (current_slot, last_restart_slot)
        && lrs > 0
        && slot < lrs.saturating_add(RESTART_PUNISH_GRACE_SLOTS)
    {
        return true;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    const TCD: i64 = 1_000_000;
    const T2: i64 = 2_000_000;

    /// The initial `claim(s_b)` gate keeps the `600` s cutoff on both clocks.
    #[test]
    fn initial_claim_keeps_600s_cutoff() {
        assert_eq!(SDK_CLAIM_CUTOFF, 600);
        let c = |hi: i64| Clocks { now_lo: hi - 5, now_hi: hi };
        assert!(initial_claim_allowed(&c(TCD - 600), TCD));
        assert!(!initial_claim_allowed(&c(TCD - 599), TCD));
        assert!(claim_wall_clock_ok(TCD - 601, TCD));
        assert!(!claim_wall_clock_ok(TCD - 600, TCD));
    }

    /// `claim` re-signs after `SECRET_BROADCAST(claim)` use `SDK_CLAIM_RETRY_CUTOFF`
    /// (`120` s) on both the quorum clock and the local wall clock.
    #[test]
    fn claim_resign_allowed_until_retry_cutoff() {
        assert_eq!(SDK_CLAIM_RETRY_CUTOFF, 120);
        for hi in [TCD - 1_200, TCD - 600, TCD - 599, TCD - 121] {
            assert!(claim_retry_allowed(Some(hi), hi, Some(TCD)), "now_hi = tcd - {}", TCD - hi);
        }
        // Inside the old 600 s band the re-sign is still allowed (no early abandonment of a public s_b).
        assert!(claim_retry_allowed(Some(TCD - 300), TCD - 300, Some(TCD)));
        // Local wall clock at or past tcd - 120 aborts even if the quorum clock is lagged (halt protection).
        assert!(!claim_retry_allowed(Some(TCD - 900), TCD - 120, Some(TCD)));
        assert!(!claim_retry_allowed(Some(TCD - 900), TCD + 10_000, Some(TCD)));
        // No quorum: the device clock must clear the 120 s cutoff by SDK_CLOCK_SKEW_MAX.
        let last_ok = TCD - SDK_CLAIM_RETRY_CUTOFF - SDK_CLOCK_SKEW_MAX - 1;
        assert!(claim_retry_allowed(None, last_ok, Some(TCD)));
        assert!(!claim_retry_allowed(None, last_ok + 1, Some(TCD)));
    }

    /// Every `claim` re-sign inside `[tcd - 120, tcd)` (and after) is refused.
    #[test]
    fn claim_resign_refused_inside_final_window() {
        for hi in [TCD - 120, TCD - 119, TCD - 1, TCD, TCD + 1, i64::MAX] {
            assert!(!claim_retry_allowed(Some(hi), TCD - 10_000, Some(TCD)), "now_hi = {hi}");
        }
        let first_refused = TCD - SDK_CLAIM_RETRY_CUTOFF - SDK_CLOCK_SKEW_MAX;
        for d in [first_refused, first_refused + 1, TCD - 1, TCD, i64::MAX] {
            assert!(!claim_retry_allowed(None, d, Some(TCD)), "device_utc = {d}");
        }
        // Unknown tcd (no `Ready` view and no persisted deadline) fails closed.
        assert!(!claim_retry_allowed(Some(0), 0, None));
        assert!(!claim_retry_allowed(None, 0, None));
        // Saturating arithmetic: an extreme deadline never wraps into "allowed".
        assert!(!claim_retry_allowed(Some(i64::MIN), i64::MIN, Some(i64::MIN)));
    }

    /// `claim` rebroadcasts of identical bytes continue until `tcd` on both clocks.
    #[test]
    fn claim_rebroadcast_stops_at_tcd() {
        assert!(claim_rebroadcast_allowed(Some(TCD - 1), TCD - 1, TCD));
        assert!(claim_rebroadcast_allowed(Some(TCD - 600), TCD - 600, TCD));
        assert!(claim_rebroadcast_allowed(None, TCD - 1, TCD));
        assert!(!claim_rebroadcast_allowed(Some(TCD), TCD - 10, TCD));
        assert!(!claim_rebroadcast_allowed(Some(TCD - 10), TCD, TCD));
        assert!(!claim_rebroadcast_allowed(None, TCD, TCD));
    }

    /// `punish_enabled` fails closed on an unknown `last_restart_slot`.
    #[test]
    fn punish_enabled_fails_closed_on_unknown_restart_slot() {
        assert!(!punish_enabled(T2 + 10_000, T2, 1_000_000, None));
        assert!(punish_enabled(T2, T2, 1, Some(0)));
        assert!(!punish_enabled(T2 - 1, T2, 1, Some(0)));
        let lrs = 500_000u64;
        assert!(!punish_enabled(T2 + 10_000, T2, lrs + RESTART_PUNISH_GRACE_SLOTS - 1, Some(lrs)));
        assert!(punish_enabled(T2 + 10_000, T2, lrs + RESTART_PUNISH_GRACE_SLOTS, Some(lrs)));
        assert!(!punish_enabled(T2, T2, u64::MAX - 1, Some(u64::MAX)));
    }

    /// Effective punish cutoff allows auto-refund past `t2` during post-restart grace
    /// (`last_restart_slot > 0 && current_slot + 2_250 < last_restart_slot + 216_000`).
    #[test]
    fn effective_punish_cutoff_and_post_restart_grace() {
        let lrs = 500_000u64;
        // Past t2, without restart grace: blocked.
        assert!(!refund_before_effective_punish(T2 + 3_600, T2, Some(lrs), Some(0)));
        assert!(!refund_before_effective_punish(T2 + 3_600, T2, None, None));
        // Past t2, inside post-restart grace with >= 2_250 slots remaining: allowed.
        assert!(refund_before_effective_punish(
            T2 + 3_600,
            T2,
            Some(lrs + RESTART_PUNISH_GRACE_SLOTS - SDK_PUNISH_GRACE_SLOT_MARGIN - 1),
            Some(lrs)
        ));
        // At exact margin boundary: blocked (avoid leaking s_a into front-runnable punish race).
        assert!(!refund_before_effective_punish(
            T2 + 3_600,
            T2,
            Some(lrs + RESTART_PUNISH_GRACE_SLOTS - SDK_PUNISH_GRACE_SLOT_MARGIN),
            Some(lrs)
        ));
        // Policy minimum t2 helper.
        assert_eq!(min_t2_offset_for_policy(true, 900, 10, 1_800), POLICY_T2_MAKER_ALICE_S);
        assert_eq!(min_t2_offset_for_policy(false, 3_600, 10, 1_800), POLICY_T2_TAKER_ALICE_S);
    }

    /// The same gate protects `refund(s_a)` against a failed landing after `t2`.
    #[test]
    fn refund_resign_cutoff_mirrors_claim() {
        assert_eq!(SDK_REFUND_RETRY_CUTOFF, 120);
        assert!(refund_retry_allowed(Some(T2 - 121), 0, T2));
        assert!(refund_retry_allowed(Some(T2 - 900), T2 + 10_000, T2));
        for hi in [T2 - 120, T2 - 1, T2] {
            assert!(!refund_retry_allowed(Some(hi), 0, T2), "now_hi = {hi}");
        }
        assert!(refund_retry_allowed(None, T2 - 241, T2));
        assert!(!refund_retry_allowed(None, T2 - 240, T2));
        assert!(refund_rebroadcast_allowed(Some(T2 - 1), T2));
        assert!(!refund_rebroadcast_allowed(Some(T2), T2));
    }
}
