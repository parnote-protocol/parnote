// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `"finalized"` multi-operator chain view of `ESCROW_ED25519.md`
//! Section 6.4 item 2: `EscrowState`, `Sysvar::Clock` and
//! `Sysvar::LastRestartSlot` read together with one `getMultipleAccounts` at
//! `"finalized"` from `>= 2` distinct operators (and distinct hosts),
//! byte-identical state and identical `last_restart_slot`, clock spread
//! `<= 30 s`, `now_lo` / `now_hi` the extremes.

use alloc::{collections::BTreeSet, string::String, vec::Vec};

use serde_json::{Value, json};

use crate::{
    consts::{SDK_QUORUM_MIN, SDK_RPC_CLOCK_SPREAD_MAX},
    error::{Result, err},
    platform::{Clock, HttpTransport},
    rpc::{QuorumLeg, Router, host_key},
    solana::pubkey::{Pubkey, well_known},
};

/// The agreed view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedView {
    /// `None` if the account does not exist (or is not owned by the expected program).
    pub data: Option<Vec<u8>>,
    pub now_lo: i64,
    pub now_hi: i64,
    /// Lowest context slot over the agreeing legs.
    pub min_slot: u64,
    /// `LastRestartSlot::last_restart_slot` read in the same
    /// `getMultipleAccounts` call (same context slot as the state and the
    /// clock) and agreed by the same legs. `None` when the legs were not asked
    /// for it (a two-entry answer) or the sysvar account does not exist.
    pub last_restart_slot: Option<u64>,
    pub operators: Vec<String>,
    /// Operators whose leg disagreed with the chosen subset (diagnostics).
    pub dissenters: Vec<String>,
}

/// Unix timestamp of a `Clock` sysvar account (offset 32 of 40 bytes).
pub fn clock_unix_timestamp(data: &[u8]) -> Result<i64> {
    if data.len() != 40 {
        return Err(err!(Rpc, "Clock sysvar must be 40 bytes"));
    }
    Ok(i64::from_le_bytes(data[32..40].try_into().expect("8")))
}

/// `LastRestartSlot::last_restart_slot` of a `getMultipleAccounts` entry:
/// `None` for a missing account; an error unless the account is owned by the
/// sysvar owner (`Sysvar1111111111111111111111111111111111111`) and its data
/// is exactly `8` bytes (the sibling `Clock` decoder requires exactly `40`).
pub fn last_restart_slot_entry(v: &Value) -> Result<Option<u64>> {
    match decode_account(v)? {
        None => Ok(None),
        Some((data, owner, _)) => {
            if owner.0 != crate::escrow::ix::SYSVAR_OWNER {
                return Err(err!(Rpc, "LastRestartSlot sysvar is not owned by the sysvar owner"));
            }
            if data.len() != 8 {
                return Err(err!(Rpc, "LastRestartSlot sysvar must be 8 bytes"));
            }
            Ok(Some(u64::from_le_bytes(data[..8].try_into().expect("8"))))
        }
    }
}

pub(crate) fn decode_account(v: &Value) -> Result<Option<(Vec<u8>, Pubkey, u64)>> {
    if v.is_null() {
        return Ok(None);
    }
    let owner = Pubkey::from_base58(v.get("owner").and_then(Value::as_str).ok_or_else(|| err!(Rpc, "no owner"))?)?;
    let lamports = v.get("lamports").and_then(Value::as_u64).ok_or_else(|| err!(Rpc, "no lamports"))?;
    let d = v.get("data").and_then(|d| d.get(0)).and_then(Value::as_str).ok_or_else(|| err!(Rpc, "no data"))?;
    if v.get("data").and_then(|d| d.get(1)).and_then(Value::as_str) != Some("base64") {
        return Err(err!(Rpc, "account data is not base64"));
    }
    Ok(Some((base64_decode(d)?, owner, lamports)))
}

/// `true` when the legs come from `>= 2` distinct operators and `>= 2`
/// distinct host keys.
pub fn diverse(legs: &[&QuorumLeg]) -> bool {
    let ops: BTreeSet<&str> = legs.iter().map(|l| l.operator_id.as_str()).collect();
    let hosts: BTreeSet<String> = legs.iter().filter_map(|l| host_key(&l.url).ok()).collect();
    ops.len() >= SDK_QUORUM_MIN && hosts.len() >= SDK_QUORUM_MIN
}

/// Picks the largest subset of items (by distinct operators) that agree on a
/// key and whose `metric` values lie within `spread`, with `>= 2` distinct
/// operators and hosts. Equal-size disagreeing sets (whether across different
/// keys or across disjoint metric windows for the same key) fail closed.
/// One leg keyed for agreement: `(agreement key, metric, leg)`.
pub(crate) type Item<'a, K> = (K, i128, &'a QuorumLeg);

pub(crate) fn largest_agreeing<'a, 'b, K: PartialEq + Clone>(
    items: &'b [Item<'a, K>],
    spread: i128,
) -> Result<(K, Vec<&'b Item<'a, K>>)> {
    let mut best: Option<(K, Vec<&Item<'a, K>>, usize)> = None;
    let mut tie = false;
    let mut keys: Vec<K> = Vec::new();
    for (k, _, _) in items {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }
    for k in keys {
        let mut group: Vec<&Item<'a, K>> = items.iter().filter(|(kk, _, _)| *kk == k).collect();
        group.sort_by_key(|(_, m, _)| *m);
        // Sliding window over the metric; track all max-size diverse windows to detect
        // equal-size disjoint metric splits within the same key (e.g. 2-vs-2 clocks/heights).
        let mut max_n = 0usize;
        let mut best_wins: Vec<(Vec<&Item<'a, K>>, BTreeSet<&str>)> = Vec::new();
        for i in 0..group.len() {
            let w: Vec<_> = group[i..].iter().copied().take_while(|(_, m, _)| m - group[i].1 <= spread).collect();
            let legs: Vec<&QuorumLeg> = w.iter().map(|x| x.2).collect();
            if !diverse(&legs) {
                continue;
            }
            let ops: BTreeSet<&str> = w.iter().map(|x| x.2.operator_id.as_str()).collect();
            let n = ops.len();
            if n > max_n {
                max_n = n;
                best_wins.clear();
                best_wins.push((w, ops));
            } else if n == max_n {
                best_wins.push((w, ops));
            }
        }
        if best_wins.is_empty() {
            continue;
        }
        let key_tie =
            best_wins.iter().enumerate().any(|(i, (_, a))| best_wins[i + 1..].iter().any(|(_, b)| a.is_disjoint(b)));
        let w = best_wins.swap_remove(0).0;
        match &best {
            Some((_, _, bn)) if max_n == *bn => tie = true,
            Some((_, _, bn)) if max_n < *bn => {}
            _ => {
                best = Some((k, w, max_n));
                tie = key_tie;
            }
        }
    }
    match best {
        Some(_) if tie => Err(err!(Quorum, "two disagreeing quorums of equal size")),
        Some((k, w, _)) => Ok((k, w)),
        None => Err(err!(Quorum, "no >= 2 distinct-operator, distinct-host legs agree")),
    }
}

/// Builds the view from quorum legs of
/// `getMultipleAccounts([account, Clock, LastRestartSlot])` (or the two-entry
/// `[account, Clock]` form, whose `last_restart_slot` is `None`): the largest
/// set of `>= 2` distinct-operator, distinct-host legs that agree byte for
/// byte on the account and exactly on `last_restart_slot`, with clocks within
/// `30 s`. One lagging or hostile leg is reported as a dissenter instead of
/// vetoing the view; a leg whose `LastRestartSlot` entry is malformed (wrong
/// owner or not exactly `8` bytes) is excluded.
pub fn view_from_legs(legs: &[QuorumLeg], expected_owner: &Pubkey) -> Result<FinalizedView> {
    view_from_legs_at(legs, expected_owner, None)
}

/// [`view_from_legs`] enforcing `context.slot >= min_context_slot` on each leg
/// **before** subset selection, so a single lagging or hostile leg returning
/// `slot = 0` or omitting `context.slot` is excluded rather than poisoning the
/// agreeing quorum.
pub fn view_from_legs_at(
    legs: &[QuorumLeg],
    expected_owner: &Pubkey,
    min_context_slot: Option<u64>,
) -> Result<FinalizedView> {
    type Key = (Option<Vec<u8>>, Option<u64>);
    let mut items: Vec<(Key, i128, &QuorumLeg)> = Vec::new();
    let mut slots: Vec<u64> = Vec::new();
    let mut malformed: Vec<String> = Vec::new();
    for l in legs {
        let parsed = (|| -> Result<(Key, i64, u64)> {
            let slot = l
                .result
                .get("context")
                .and_then(|c| c.get("slot"))
                .and_then(Value::as_u64)
                .ok_or_else(|| err!(Rpc, "no context slot"))?;
            if min_context_slot.is_some_and(|min| slot < min) {
                return Err(err!(Quorum, "leg slot {slot} is below required minContextSlot"));
            }
            let vals = l.result.get("value").and_then(Value::as_array).ok_or_else(|| err!(Rpc, "no value array"))?;
            if vals.len() != 2 && vals.len() != 3 {
                return Err(err!(Rpc, "getMultipleAccounts returned {} entries", vals.len()));
            }
            let acc = decode_account(&vals[0])?.and_then(|(d, o, _)| (o == *expected_owner).then_some(d));
            let clock = decode_account(&vals[1])?.ok_or_else(|| err!(Rpc, "no Clock sysvar"))?;
            let lrs = match vals.get(2) {
                Some(v) => last_restart_slot_entry(v)?,
                None => None,
            };
            Ok(((acc, lrs), clock_unix_timestamp(&clock.0)?, slot))
        })();
        match parsed {
            Ok((acc, ts, slot)) => {
                items.push((acc, ts as i128, l));
                slots.push(slot);
            }
            Err(_) => malformed.push(l.operator_id.clone()),
        }
    }
    let ((data, last_restart_slot), win) = largest_agreeing(&items, SDK_RPC_CLOCK_SPREAD_MAX as i128)?;
    let lo = win.iter().map(|x| x.1).min().unwrap_or(0) as i64;
    let hi = win.iter().map(|x| x.1).max().unwrap_or(0) as i64;
    let chosen: BTreeSet<&str> = win.iter().map(|x| x.2.operator_id.as_str()).collect();
    let min_slot = items
        .iter()
        .zip(&slots)
        .filter(|((_, _, l), _)| win.iter().any(|w| core::ptr::eq(w.2, *l)))
        .map(|(_, s)| *s)
        .min()
        .unwrap_or(0);
    let mut dissenters: Vec<String> =
        legs.iter().map(|l| l.operator_id.clone()).filter(|o| !chosen.contains(o.as_str())).collect();
    dissenters.sort();
    dissenters.dedup();
    let _ = malformed;
    Ok(FinalizedView {
        data,
        now_lo: lo,
        now_hi: hi,
        min_slot,
        last_restart_slot,
        operators: chosen.into_iter().map(String::from).collect(),
        dissenters,
    })
}

/// The bytes of the first account of `getMultipleAccounts` legs agreed by the
/// largest set of `>= 2` distinct-operator, distinct-host legs (no clock):
/// used for recovery candidates and pin checks. `None` = absent or foreign owner.
pub fn account_from_legs(legs: &[QuorumLeg], expected_owner: &Pubkey) -> Result<Option<Vec<u8>>> {
    let mut items: Vec<(Option<Vec<u8>>, i128, &QuorumLeg)> = Vec::new();
    for l in legs {
        if let Ok(acc) = decode_account(&l.result["value"][0]) {
            items.push((acc.and_then(|(d, o, _)| (o == *expected_owner).then_some(d)), 0, l));
        }
    }
    largest_agreeing(&items, 0).map(|(d, _)| d)
}

/// The `>= 2`-operator finalized block height (from `getEpochInfo`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuorumHeightView {
    pub min_block_height: u64,
    pub max_block_height: u64,
    /// Highest `absoluteSlot` over the agreeing legs (the causal barrier).
    pub max_slot: u64,
}

/// Legs further apart than this many blocks never agree on a height.
pub const HEIGHT_SPREAD_MAX: u64 = 75;
/// Legs further apart than this many slots never agree on a causal slot
/// (eliminates a single hostile leg poisoning `max_slot = u64::MAX`).
pub const SLOT_SPREAD_MAX: u64 = 150;

/// The largest set of `>= 2` distinct-operator, distinct-host `getEpochInfo`
/// legs whose `blockHeight` values lie within [`HEIGHT_SPREAD_MAX`] **and**
/// whose `absoluteSlot` values lie within [`SLOT_SPREAD_MAX`]. Equal-size
/// disjoint splits fail closed.
pub fn height_from_legs(legs: &[QuorumLeg]) -> Result<QuorumHeightView> {
    let mut entries: Vec<(i128, i128, &QuorumLeg)> = Vec::new();
    for l in legs {
        let h = l.result.get("blockHeight").and_then(Value::as_u64);
        let s = l.result.get("absoluteSlot").and_then(Value::as_u64);
        if let (Some(h), Some(s)) = (h, s) {
            entries.push((h as i128, s as i128, l));
        }
    }
    let hs = HEIGHT_SPREAD_MAX as i128;
    let ss = SLOT_SPREAD_MAX as i128;
    let mut max_n = 0usize;
    type HeightEntry<'a> = (i128, i128, &'a QuorumLeg);
    let mut best_wins: Vec<(Vec<&HeightEntry<'_>>, BTreeSet<&str>)> = Vec::new();
    for &(h0, _, _) in &entries {
        for &(_, s0, _) in &entries {
            let w: Vec<_> =
                entries.iter().filter(|&&(h, s, _)| h >= h0 && h - h0 <= hs && s >= s0 && s - s0 <= ss).collect();
            let qlegs: Vec<&QuorumLeg> = w.iter().map(|x| x.2).collect();
            if !diverse(&qlegs) {
                continue;
            }
            let ops: BTreeSet<&str> = w.iter().map(|x| x.2.operator_id.as_str()).collect();
            let n = ops.len();
            if n > max_n {
                max_n = n;
                best_wins.clear();
                best_wins.push((w, ops));
            } else if n == max_n {
                best_wins.push((w, ops));
            }
        }
    }
    if best_wins.is_empty() {
        return Err(err!(Quorum, "no >= 2 distinct-operator, distinct-host legs agree on height and slot"));
    }
    let tie = best_wins.iter().enumerate().any(|(i, (_, a))| best_wins[i + 1..].iter().any(|(_, b)| a.is_disjoint(b)));
    if tie {
        return Err(err!(Quorum, "two disagreeing height quorums of equal size"));
    }
    let win = &best_wins[0].0;
    Ok(QuorumHeightView {
        min_block_height: win.iter().map(|x| x.0).min().unwrap_or(0) as u64,
        max_block_height: win.iter().map(|x| x.0).max().unwrap_or(0) as u64,
        max_slot: win.iter().map(|x| x.1).max().unwrap_or(0) as u64,
    })
}

/// Signatures `>= 2` distinct-operator, distinct-host legs of
/// `getSignatureStatuses` report as finalized without error.
pub fn landed_from_legs(legs: &[QuorumLeg], sigs: &[[u8; 64]]) -> Vec<[u8; 64]> {
    sigs.iter()
        .enumerate()
        .filter(|(i, _)| {
            let ok: Vec<&QuorumLeg> = legs
                .iter()
                .filter(|l| {
                    let s = &l.result["value"][*i];
                    !s.is_null()
                        && s.get("confirmationStatus").and_then(Value::as_str) == Some("finalized")
                        && s["err"].is_null()
                })
                .collect();
            diverse(&ok)
        })
        .map(|(_, s)| *s)
        .collect()
}

impl<T: HttpTransport, C: Clock> Router<T, C> {
    /// Fresh `"finalized"` quorum read of one account plus the `Clock` sysvar.
    pub async fn finalized_view(&self, account: &Pubkey, expected_owner: &Pubkey) -> Result<FinalizedView> {
        self.finalized_view_at(account, expected_owner, None).await
    }

    /// [`Router::finalized_view`] with `minContextSlot`: every leg must answer
    /// at or after `min_context_slot` (the causal barrier after a height read).
    ///
    /// `LastRestartSlot` rides in the **same** `getMultipleAccounts` call as
    /// the account and `Clock` (zero extra round trips, one context slot per
    /// leg, no extra token-bucket cost), so the restart grace an engine
    /// decision uses is exactly the one of the state and clock it reads.
    pub async fn finalized_view_at(
        &self,
        account: &Pubkey,
        expected_owner: &Pubkey,
        min_context_slot: Option<u64>,
    ) -> Result<FinalizedView> {
        let mut cfg = json!({"commitment": "finalized", "encoding": "base64"});
        if let Some(s) = min_context_slot {
            cfg["minContextSlot"] = json!(s);
        }
        let params = json!([
            [
                account.to_base58(),
                well_known::sysvar_clock().to_base58(),
                well_known::sysvar_last_restart_slot().to_base58()
            ],
            cfg
        ]);
        let legs = self.quorum_call("getMultipleAccounts", params, SDK_QUORUM_MIN).await?;
        view_from_legs_at(&legs, expected_owner, min_context_slot)
    }

    /// The quorum finalized block height (`getEpochInfo` at `"finalized"`).
    pub async fn quorum_height(&self) -> Result<QuorumHeightView> {
        let legs = self.quorum_call("getEpochInfo", json!([{"commitment": "finalized"}]), SDK_QUORUM_MIN).await?;
        height_from_legs(&legs)
    }

    /// Height first, then the escrow view at a context slot at or after the
    /// height read: the ordered pair the swap engine needs for expiry.
    pub async fn observe_escrow(
        &self,
        account: &Pubkey,
        expected_owner: &Pubkey,
    ) -> Result<(QuorumHeightView, FinalizedView)> {
        let h = self.quorum_height().await?;
        let v = self.finalized_view_at(account, expected_owner, Some(h.max_slot)).await?;
        Ok((h, v))
    }

    /// Signatures `>= 2` distinct operators report as finalized.
    pub async fn quorum_landed(&self, sigs: &[[u8; 64]]) -> Result<Vec<[u8; 64]>> {
        if sigs.is_empty() {
            return Ok(Vec::new());
        }
        let list: Vec<String> = sigs.iter().map(|s| bs58::encode(s).into_string()).collect();
        let legs = self
            .quorum_call("getSignatureStatuses", json!([list, {"searchTransactionHistory": true}]), SDK_QUORUM_MIN)
            .await?;
        Ok(landed_from_legs(&legs, sigs))
    }

    /// Same quorum on raw keys (pin checks, recovery): every leg, distinct
    /// operators **and** distinct hosts.
    pub async fn quorum_accounts(&self, keys: &[Pubkey]) -> Result<Vec<QuorumLeg>> {
        let ks: Vec<String> = keys.iter().map(|k| k.to_base58()).collect();
        self.quorum_call(
            "getMultipleAccounts",
            json!([ks, {"commitment": "finalized", "encoding": "base64"}]),
            SDK_QUORUM_MIN,
        )
        .await
    }

    /// Quorum finalized `Sysvar::Clock` timestamp bounds `(now_lo, now_hi)`
    /// agreed across `>= 2` distinct operators and hosts within
    /// `SDK_RPC_CLOCK_SPREAD_MAX` (`P32-F-P2-08`, `P32-F-I-05`).
    pub async fn quorum_clocks(&self) -> Result<(i64, i64)> {
        let legs = self.quorum_accounts(&[well_known::sysvar_clock()]).await?;
        let mut items: Vec<((), i128, &QuorumLeg)> = Vec::new();
        for l in &legs {
            if let Ok(Some((data, _, _))) = decode_account(&l.result["value"][0])
                && let Ok(ts) = clock_unix_timestamp(&data)
            {
                items.push(((), ts as i128, l));
            }
        }
        let (_, win) = largest_agreeing(&items, SDK_RPC_CLOCK_SPREAD_MAX as i128)?;
        let lo = win.iter().map(|x| x.1).min().unwrap_or(0) as i64;
        let hi = win.iter().map(|x| x.1).max().unwrap_or(0) as i64;
        Ok((lo, hi))
    }

    /// Quorum-verified lamport balances for `keys` via [`Self::quorum_accounts`]
    /// (`P32-F-P2-07`), never querying untrusted registry nodes.
    ///
    /// For each key, selects the highest lamport amount supported by at least
    /// `SDK_QUORUM_MIN` (`2`) distinct operators and distinct hosts (for 2
    /// operators: `min(a, b)`; for 3 operators: the median), preventing both a
    /// single lying endpoint from inflating a balance (bypass) and a single
    /// lying endpoint out of 3+ from zeroing a balance (veto).
    pub async fn quorum_balances(&self, keys: &[Pubkey]) -> Result<Vec<u64>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let legs = self.quorum_accounts(keys).await?;
        let mut out = Vec::with_capacity(keys.len());
        for i in 0..keys.len() {
            let mut per_leg: Vec<(u64, &QuorumLeg)> = Vec::new();
            for l in &legs {
                let Some(vals) = l.result.get("value").and_then(Value::as_array) else { continue };
                let Some(v) = vals.get(i) else { continue };
                if let Ok(acc) = decode_account(v) {
                    let lamports = acc.map_or(0, |(_, _, lam)| lam);
                    per_leg.push((lamports, l));
                }
            }
            let all_legs: Vec<&QuorumLeg> = per_leg.iter().map(|(_, l)| *l).collect();
            if !diverse(&all_legs) {
                return Err(err!(
                    Quorum,
                    "fewer than {SDK_QUORUM_MIN} distinct operators answered balance for key {i}"
                ));
            }
            // Sort descending by lamports and pick the highest balance `b` such
            // that the subset of legs reporting `>= b` is diverse (>= 2 distinct
            // operators and hosts).
            per_leg.sort_by_key(|a| core::cmp::Reverse(a.0));
            let mut chosen = 0u64;
            for idx in 0..per_leg.len() {
                let subset: Vec<&QuorumLeg> = per_leg[..=idx].iter().map(|(_, l)| *l).collect();
                if diverse(&subset) {
                    chosen = per_leg[idx].0;
                    break;
                }
            }
            out.push(chosen);
        }
        Ok(out)
    }

    /// Quorum-verified `LastRestartSlot::last_restart_slot` (`SysvarLastRestartS1ot...`,
    /// 8-byte LE `u64`, SIMD-0047) across `>= 2` distinct operators and hosts.
    /// Standalone read for callers without an escrow view; the swap engine
    /// takes it from [`Router::finalized_view_at`] instead. Each leg must
    /// carry the account owned by the sysvar owner with exactly `8` bytes
    /// (the same validation as [`last_restart_slot_entry`]).
    pub async fn quorum_last_restart_slot(&self) -> Result<u64> {
        let legs = self.quorum_accounts(&[well_known::sysvar_last_restart_slot()]).await?;
        let mut items: Vec<(u64, i128, &QuorumLeg)> = Vec::new();
        for l in &legs {
            if let Ok(Some(slot)) = last_restart_slot_entry(&l.result["value"][0]) {
                items.push((slot, 0, l));
            }
        }
        let (slot, _) = largest_agreeing(&items, 0)?;
        Ok(slot)
    }

    /// Quorum-verified unpayable flag for `DEPLOYER_FEE_RECIPIENT` (`BOND-D7`:
    /// `executable || owner != SYSTEM_PROGRAM_ID`).
    pub async fn quorum_fee_recipient_unpayable(&self, dfr: &Pubkey) -> Result<bool> {
        let legs = self.quorum_accounts(&[*dfr]).await?;
        let mut items: Vec<(bool, i128, &QuorumLeg)> = Vec::new();
        for l in &legs {
            let Some(vals) = l.result.get("value").and_then(Value::as_array) else { continue };
            let Some(v) = vals.first() else { continue };
            if v.is_null() {
                items.push((false, 0, l));
            } else if let Some(owner_str) = v.get("owner").and_then(Value::as_str)
                && let Ok(owner) = Pubkey::from_base58(owner_str)
            {
                let executable = v.get("executable").and_then(Value::as_bool).unwrap_or(false);
                let unpayable = executable || owner != well_known::SYSTEM_PROGRAM;
                items.push((unpayable, 0, l));
            }
        }
        let (unpayable, _) = largest_agreeing(&items, 0)?;
        Ok(unpayable)
    }

    /// Quorum-verified unpayable flags (`executable || owner == SYSVAR_OWNER`)
    /// for `keys` via [`Self::quorum_accounts`] (Track 1 `ESCROW_ED25519.md`
    /// Sections 5.4, 6.5, 7.1-7.3).
    pub async fn quorum_accounts_unpayable(&self, keys: &[Pubkey]) -> Result<Vec<bool>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let legs = self.quorum_accounts(keys).await?;
        accounts_unpayable_from_legs(&legs, keys.len())
    }
}

/// Decodes quorum-agreed `is_account_unpayable(executable, owner)` booleans for
/// `count` keys from `getMultipleAccounts` legs.
pub fn accounts_unpayable_from_legs(legs: &[QuorumLeg], count: usize) -> Result<Vec<bool>> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut items: Vec<(bool, i128, &QuorumLeg)> = Vec::new();
        for l in legs {
            let Some(vals) = l.result.get("value").and_then(Value::as_array) else { continue };
            let Some(v) = vals.get(i) else { continue };
            if v.is_null() {
                items.push((false, 0, l));
            } else if let Some(owner_str) = v.get("owner").and_then(Value::as_str)
                && let Ok(owner) = Pubkey::from_base58(owner_str)
            {
                let executable = v.get("executable").and_then(Value::as_bool).unwrap_or(false);
                let unpayable = crate::escrow::ix::is_account_unpayable(executable, &owner.0);
                items.push((unpayable, 0, l));
            }
        }
        let (unpayable, _) = largest_agreeing(&items, 0)?;
        out.push(unpayable);
    }
    Ok(out)
}

/// Standard base64 decoding (RFC 4648, padding required).
pub fn base64_decode(s: &str) -> Result<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    }
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return Err(err!(Encoding, "base64 length"));
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (ci, chunk) in b.chunks(4).enumerate() {
        let last = ci == b.len() / 4 - 1;
        let pad = chunk.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err(err!(Encoding, "base64 padding"));
        }
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            let v = if i >= 4 - pad { 0 } else { val(*c).ok_or_else(|| err!(Encoding, "base64 digit"))? };
            n = (n << 6) | v;
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Ok(out)
}

/// Standard base64 encoding with padding.
pub fn base64_encode(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}
