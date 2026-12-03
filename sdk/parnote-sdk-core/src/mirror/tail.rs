// SPDX-License-Identifier: MIT OR Apache-2.0
//! Direct-RPC tail sync (`MIRROR_AND_REGISTRY.md` Section 4): reconstructs
//! `transact` events from finalized transactions, both top-level and inside
//! CPI `meta.innerInstructions`, and verifies the replayed head against
//! `PoolState.sync_accumulator` read from `>= 2` operators.

use alloc::{collections::BTreeSet, string::String, vec::Vec};

use serde_json::Value;

use crate::{
    consts::{POOL_STATE_LEN, SDK_QUORUM_MIN, TREE_CAPACITY},
    error::{Result, err},
    mirror::chunk::{ReplayHead, SyncRecord},
    note::receipt::TransactEvent,
    platform::{Clock, HttpTransport},
    pool::{PoolState, TransactArgs, TransactLocation, sync_step_raw},
    rpc::{QuorumLeg, Router, host_key, quorum::base64_decode},
    solana::{message::decode_transaction, pubkey::Pubkey},
};

/// Default per-call signature cap for bounded mobile/FFI tail sync (`P32-F-P2-05`).
pub const DEFAULT_SYNC_TAIL_MAX_SIGNATURES: usize = 256;

/// `(program_id_index, account indices, data)` of one inner instruction.
type InnerIx = (u8, Vec<u8>, Vec<u8>);

/// One `transact` found in a transaction, with its account keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundTransact {
    pub location: TransactLocation,
    pub args: TransactArgs,
    /// The 10 account keys of the `transact` instruction, in frozen order.
    pub accounts: Vec<Pubkey>,
}

fn idx8(v: u64, what: &str) -> Result<u8> {
    u8::try_from(v).map_err(|_| err!(Rpc, "{what} {v} exceeds 255"))
}

/// Parses every pool `transact` of a `getTransaction` (encoding `base64`,
/// `maxSupportedTransactionVersion = 1`: legacy, v0 and v1) result, in execution order: for each
/// top-level instruction `i`, the instruction itself if it is a `transact`,
/// then the `transact`s among its inner instructions. A failed transaction
/// yields nothing.
pub fn parse_transacts(tx_result: &Value, pool_program: &Pubkey) -> Result<(u64, [u8; 64], Vec<FoundTransact>)> {
    let slot = tx_result.get("slot").and_then(Value::as_u64).ok_or_else(|| err!(Rpc, "no slot"))?;
    let meta = tx_result.get("meta").ok_or_else(|| err!(Rpc, "no meta"))?;
    let raw = tx_result
        .get("transaction")
        .and_then(|t| t.get(0))
        .and_then(Value::as_str)
        .ok_or_else(|| err!(Rpc, "transaction is not base64-encoded"))?;
    let tx = decode_transaction(&base64_decode(raw)?)?;
    let sig = *tx.signatures.first().ok_or_else(|| err!(Rpc, "unsigned transaction"))?;
    if !meta.get("err").is_none_or(Value::is_null) {
        return Ok((slot, sig, Vec::new()));
    }
    let mut keys = tx.static_keys.clone();
    let la = meta.get("loadedAddresses");
    for part in ["writable", "readonly"] {
        if let Some(arr) = la.and_then(|l| l.get(part)).and_then(Value::as_array) {
            for k in arr {
                keys.push(Pubkey::from_base58(k.as_str().ok_or_else(|| err!(Rpc, "bad loaded address"))?)?);
            }
        }
    }
    // Legacy and v1 messages carry no lookups, so they load no addresses.
    let lookup_count: usize = tx.lookups.iter().map(|l| l.writable.len() + l.readonly.len()).sum();
    if keys.len() != tx.static_keys.len() + lookup_count {
        return Err(err!(Rpc, "loadedAddresses do not match the message lookups"));
    }
    let key_at = |i: u8| keys.get(i as usize).copied().ok_or_else(|| err!(Rpc, "account index {i} out of range"));
    let mut inner_by_index: Vec<(u8, Vec<InnerIx>)> = Vec::new();
    if let Some(inner) = meta.get("innerInstructions").and_then(Value::as_array) {
        for set in inner {
            let idx =
                idx8(set.get("index").and_then(Value::as_u64).ok_or_else(|| err!(Rpc, "inner index"))?, "inner index")?;
            let mut list = Vec::new();
            for ix in set.get("instructions").and_then(Value::as_array).into_iter().flatten() {
                let pidx =
                    ix.get("programIdIndex").and_then(Value::as_u64).ok_or_else(|| err!(Rpc, "programIdIndex"))?;
                let accs: Vec<u8> = ix
                    .get("accounts")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .map(|x| idx8(x.as_u64().ok_or_else(|| err!(Rpc, "account index"))?, "account index"))
                            .collect::<Result<Vec<u8>>>()
                    })
                    .transpose()?
                    .unwrap_or_default();
                let data = bs58::decode(ix.get("data").and_then(Value::as_str).unwrap_or(""))
                    .into_vec()
                    .map_err(|e| err!(Rpc, "inner data: {e}"))?;
                list.push((idx8(pidx, "programIdIndex")?, accs, data));
            }
            inner_by_index.push((idx, list));
        }
    }
    let mut out = Vec::new();
    let mut push = |loc: TransactLocation, accs: &[u8], data: &[u8]| -> Result<()> {
        if data.first() != Some(&0x01) {
            return Ok(());
        }
        if accs.len() != 10 {
            return Err(err!(Mirror, "transact with {} accounts", accs.len()));
        }
        let args = TransactArgs::decode(data)?;
        let accounts = accs.iter().map(|i| key_at(*i)).collect::<Result<Vec<_>>>()?;
        out.push(FoundTransact { location: loc, args, accounts });
        Ok(())
    };
    for (i, ix) in tx.instructions.iter().enumerate() {
        let index = idx8(i as u64, "instruction index")?;
        if key_at(ix.program_id_index)? == *pool_program {
            push(TransactLocation::TopLevel { index }, &ix.accounts, &ix.data)?;
        }
        if let Some((_, list)) = inner_by_index.iter().find(|(k, _)| *k as usize == i) {
            for (j, (pidx, accs, data)) in list.iter().enumerate() {
                if key_at(*pidx)? == *pool_program {
                    let inner_index = idx8(j as u64, "inner instruction index")?;
                    push(TransactLocation::Inner { outer_index: index, inner_index }, accs, data)?;
                }
            }
        }
    }
    Ok((slot, sig, out))
}

/// Turns found `transact`s into sync records, advancing `head`.
pub fn records_from(
    head: &mut ReplayHead,
    slot: u64,
    sig: [u8; 64],
    found: &[FoundTransact],
) -> Result<Vec<SyncRecord>> {
    let mut out = Vec::new();
    for f in found {
        let a = &f.args;
        let inserted = head.next_leaf_index < TREE_CAPACITY;
        let r = SyncRecord {
            slot,
            signature: sig,
            inserted,
            leaf_idx: if inserted { head.next_leaf_index } else { TREE_CAPACITY },
            cm_0: a.cm_0,
            cm_1: a.cm_1,
            nf_0: a.nf_0,
            nf_1: a.nf_1,
            ct_0: a.ct_0,
            ct_1: a.ct_1,
            acc_after: sync_step_raw(&head.acc, inserted, &a.cm_0, &a.cm_1, &a.nf_0, &a.nf_1, &a.ct_0, &a.ct_1),
        };
        head.apply(&r)?;
        out.push(r);
    }
    Ok(out)
}

/// The receipt-verifier view of found `transact`s.
pub fn events_from(sig: [u8; 64], slot: u64, first_leaf: u64, found: &[FoundTransact]) -> Vec<TransactEvent> {
    let mut leaf = first_leaf;
    found
        .iter()
        .map(|f| {
            let a = &f.args;
            let inserted = leaf < TREE_CAPACITY;
            let e = TransactEvent {
                signature: sig,
                slot,
                leaf_idx: inserted.then_some(leaf),
                cm: [a.cm_0, a.cm_1],
                nf: [a.nf_0, a.nf_1],
                ct: [a.ct_0, a.ct_1],
                public_in: a.public_in,
                public_out: a.public_out,
                fee: a.fee,
                depositor: (a.public_in > 0).then(|| f.accounts[6]),
                recipient: (a.public_out > 0).then(|| f.accounts[7]),
            };
            if inserted {
                leaf += 2;
            }
            e
        })
        .collect()
}

/// One operator's `"finalized"` `PoolState.sync_accumulator` observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccObservation {
    pub operator_id: String,
    pub url: String,
    pub slot: u64,
    pub acc: [u8; 32],
    pub next_leaf_index: u64,
}

/// Parses quorum legs of `getMultipleAccounts([pool_state])`, skipping any
/// single malformed leg so one hostile or broken operator never vetoes the
/// agreeing quorum.
pub fn observations_from_legs(legs: &[QuorumLeg], pool_program: &Pubkey) -> Result<Vec<AccObservation>> {
    let out: Vec<AccObservation> = legs
        .iter()
        .filter_map(|l| {
            let slot = l.result.get("context")?.get("slot")?.as_u64()?;
            let (data, owner, _) = crate::rpc::quorum::decode_account(&l.result["value"][0]).ok()??;
            if owner != *pool_program || data.len() != POOL_STATE_LEN {
                return None;
            }
            let s = PoolState::decode(&data).ok()?;
            Some(AccObservation {
                operator_id: l.operator_id.clone(),
                url: l.url.clone(),
                slot,
                acc: s.sync_accumulator,
                next_leaf_index: s.next_leaf_index,
            })
        })
        .collect();
    if out.is_empty() && !legs.is_empty() {
        return Err(err!(Rpc, "no valid PoolState observation in quorum legs"));
    }
    Ok(out)
}

/// How much of the replayed history the observations authenticate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verified {
    /// `>= 2` distinct operators (and hosts) report exactly the replayed head.
    Head,
    /// Only the first `n` records are authenticated by `>= 2` distinct
    /// operators and hosts (`0`: nothing beyond the start); fetch newer
    /// observations or more tail and retry.
    Prefix(usize),
}

/// Verifies replayed `records` (starting from `start`) against observations,
/// harmonizing `MIRROR_AND_REGISTRY.md` Section 4.3 item 3 with Section 5.4:
///
/// - `Head` needs `>= 2` distinct operators and hosts at the final accumulator;
///   `Prefix(p)` is the largest `p < n` supported by `>= 2` distinct operators
///   and hosts. One hostile or lagging leg never vetoes an agreeing quorum.
/// - `Err(Error::Mirror)` is raised when `>= 2` distinct-operator, distinct-host
///   observations contradict the replayed history at or before `last_slot` (the
///   slot of the last replayed record, or `start.last_slot` for an empty tail),
///   OR when no `>= 2` diverse prefix is supported and contradicting
///   observations tie or outnumber matching ones.
pub fn verify_head(start: &ReplayHead, records: &[SyncRecord], obs: &[AccObservation]) -> Result<Verified> {
    verify_head_at(start, records, obs, 0)
}

fn verify_head_at(
    start: &ReplayHead,
    records: &[SyncRecord],
    obs: &[AccObservation],
    covered_slot: u64,
) -> Result<Verified> {
    let mut accs = Vec::with_capacity(records.len() + 1);
    accs.push(start.acc);
    for r in records {
        accs.push(r.acc_after);
    }
    let n = records.len();
    let last_slot = records.last().map_or(start.last_slot, |r| r.slot).max(covered_slot);
    let mut matched: Vec<(usize, &AccObservation)> = Vec::new();
    let mut contradicting: Vec<&AccObservation> = Vec::new();
    for o in obs {
        match accs.iter().rposition(|a| *a == o.acc) {
            Some(p) => matched.push((p, o)),
            None => {
                // Ahead of our tail is only possible for a later slot.
                if o.slot <= last_slot {
                    contradicting.push(o);
                }
            }
        }
    }
    let diverse_count = |list: &[&AccObservation]| -> usize {
        let ops: BTreeSet<&str> = list.iter().map(|o| o.operator_id.as_str()).collect();
        let hosts: BTreeSet<String> = list.iter().filter_map(|o| host_key(&o.url).ok()).collect();
        ops.len().min(hosts.len())
    };
    let contra_n = diverse_count(&contradicting);
    if contra_n >= SDK_QUORUM_MIN {
        return Err(err!(Mirror, "{contra_n} distinct operators report an accumulator matching no replayed prefix"));
    }
    let matched_at =
        |p: usize| -> Vec<&AccObservation> { matched.iter().filter(|(k, _)| *k == p).map(|(_, o)| *o).collect() };
    let matched_ge =
        |p: usize| -> Vec<&AccObservation> { matched.iter().filter(|(k, _)| *k >= p).map(|(_, o)| *o).collect() };
    if diverse_count(&matched_at(n)) >= SDK_QUORUM_MIN {
        return Ok(Verified::Head);
    }
    if let Some(p) = (0..n).rev().find(|&p| diverse_count(&matched_ge(p)) >= SDK_QUORUM_MIN) {
        return Ok(Verified::Prefix(p));
    }
    let matched_n = diverse_count(&matched_ge(0));
    if contra_n > 0 && contra_n >= matched_n {
        return Err(err!(Mirror, "operator {} accumulator matches no replayed prefix", contradicting[0].operator_id));
    }
    Ok(Verified::Prefix(0))
}

impl<T: HttpTransport, C: Clock> Router<T, C> {
    /// `"finalized"` `PoolState` accumulator from `>= 2` operators (never cached).
    pub async fn accumulator_observations(
        &self,
        pool_program: &Pubkey,
        pool_state: &Pubkey,
    ) -> Result<Vec<AccObservation>> {
        let legs = self.quorum_accounts(&[*pool_state]).await?;
        observations_from_legs(&legs, pool_program)
    }

    async fn tail_signatures_tracked(
        &self,
        pool_state: &Pubkey,
        until_signature: Option<&str>,
        skip_registry: bool,
    ) -> Result<(Vec<(String, u64)>, BTreeSet<usize>)> {
        let mut sigs: Vec<(String, u64, bool)> = Vec::new();
        let mut eps: BTreeSet<usize> = BTreeSet::new();
        let mut before: Option<String> = None;
        loop {
            let (page, ep_idx) = self
                .signatures_for_address_tracked(pool_state, before.as_deref(), until_signature, 1000, skip_registry)
                .await?;
            eps.insert(ep_idx);
            let n = page.len();
            before = page.last().map(|p| p.0.clone());
            sigs.extend(page);
            if n < 1000 {
                break;
            }
        }
        sigs.reverse();
        Ok((sigs.into_iter().filter(|s| s.2).map(|s| (s.0, s.1)).collect(), eps))
    }

    /// The successful tail signatures after `until_signature`, oldest first.
    pub async fn tail_signatures(&self, pool_state: &Pubkey, until_signature: Option<&str>) -> Result<Vec<String>> {
        self.tail_signatures_tracked(pool_state, until_signature, false)
            .await
            .map(|(s, _)| s.into_iter().map(|(sig, _)| sig).collect())
    }

    /// Streams the tail one verified transaction at a time (bounded memory).
    pub async fn tail_for_each(
        &self,
        pool_state: &Pubkey,
        until_signature: Option<&str>,
        mut f: impl FnMut(&str, Value) -> Result<()>,
    ) -> Result<()> {
        for s in self.tail_signatures(pool_state, until_signature).await? {
            let v = self.finalized_transaction(&s).await?;
            f(&s, v)?;
        }
        Ok(())
    }

    /// Evicts every cached tail transaction after an accumulator mismatch,
    /// so the replay fetches them again (from another endpoint once the
    /// breaker of the lying one opens).
    pub fn evict_tail(&self, signatures: &[String]) -> usize {
        signatures.iter().filter(|s| self.evict_transaction(s)).count()
    }

    /// Tail sync end to end: stream the finalized tail after
    /// `until_signature`, replay it from `start`, and verify the result
    /// against fresh two-operator accumulator observations.
    ///
    /// Equivalent to [`Self::sync_tail_bounded`] with `max_signatures = None`.
    pub async fn sync_tail(
        &self,
        pool_program: &Pubkey,
        pool_state: &Pubkey,
        start: &ReplayHead,
        until_signature: Option<&str>,
    ) -> Result<(ReplayHead, Vec<SyncRecord>, Verified)> {
        self.sync_tail_bounded(pool_program, pool_state, start, until_signature, None).await
    }

    /// Bounded tail sync (`P32-F-P2-05`): like [`Self::sync_tail`], with an
    /// optional `max_signatures` per-call cap so one sync job cannot monopolize
    /// a shared router worker indefinitely. When more finalized signatures
    /// remain after `max_signatures`, returns `Verified::Prefix(...)` cleanly.
    ///
    /// Transactions are cached only after `parse_transacts` and `verify_head`
    /// succeed. On a tampered `meta` or accumulator mismatch (`Error::Mirror`,
    /// `Error::Rpc`, `Error::Encoding`), the serving bulk endpoint's circuit
    /// breaker is tripped immediately, cached tail entries are evicted, and
    /// subsequent passes prefer non-registry bulk endpoints (up to 4 passes).
    pub async fn sync_tail_bounded(
        &self,
        pool_program: &Pubkey,
        pool_state: &Pubkey,
        start: &ReplayHead,
        until_signature: Option<&str>,
        max_signatures: Option<usize>,
    ) -> Result<(ReplayHead, Vec<SyncRecord>, Verified)> {
        if max_signatures == Some(0) {
            return Err(err!(Refused, "max_signatures must be >= 1 when specified"));
        }
        struct SavedPrefix {
            head: ReplayHead,
            records: Vec<SyncRecord>,
            verified: Verified,
            fetched: Vec<(String, Value, usize)>,
            sig_eps: BTreeSet<usize>,
            sig_set: BTreeSet<String>,
            first_pass_min_ahead_slot: u64,
            head_slot: u64,
            records_len: usize,
        }

        let cache_verified = |fetched: Vec<(String, Value, usize)>, verified: Verified, total_recs: usize| {
            let verified_recs = match verified {
                Verified::Head => total_recs,
                Verified::Prefix(p) => p,
            };
            for (s, v, end_rec) in fetched {
                if matches!(verified, Verified::Head) || (verified_recs > 0 && end_rec <= verified_recs) {
                    self.cache_put(Self::tx_cache_key(&s), v);
                }
            }
        };

        let mut last_err = None;
        let mut saved_prefix: Option<SavedPrefix> = None;
        for pass in 0..4u32 {
            // Prefer user-configured non-registry bulk endpoints on retry passes
            // when any non-registry bulk endpoint is available. When retrying
            // after a saved pass-0 registry prefix, never loop back to registry
            // endpoints if non-registry candidates are exhausted.
            let non_reg_available = !self.candidates_filtered(crate::rpc::Route::Bulk, true).is_empty();
            if saved_prefix.is_some() && !non_reg_available {
                break;
            }
            let skip_registry = saved_prefix.is_some() || (pass > 0 && non_reg_available);
            let (mut sigs, sig_eps) =
                match self.tail_signatures_tracked(pool_state, until_signature, skip_registry).await {
                    Ok(v) => v,
                    Err(e @ (crate::Error::Rpc(_) | crate::Error::Encoding(_) | crate::Error::NoEndpoint(_))) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => return Err(e),
                };
            let truncated = if let Some(cap) = max_signatures
                && sigs.len() > cap
            {
                sigs.truncate(cap);
                true
            } else {
                false
            };
            let mut tx_eps: BTreeSet<usize> = BTreeSet::new();
            let mut fetched: Vec<(String, Value, usize)> = Vec::new();
            let covered_slot = sigs.iter().map(|(_, sl)| *sl).max().unwrap_or(start.last_slot);
            enum AttemptErr {
                Bulk(crate::Error),
                Quorum(crate::Error),
            }
            let attempt = async {
                let mut head = *start;
                let mut records = Vec::new();
                for (s, sig_slot) in &sigs {
                    let (v, ep_opt) =
                        self.fetch_finalized_transaction(s, skip_registry, false).await.map_err(AttemptErr::Bulk)?;
                    if let Some(ep) = ep_opt {
                        tx_eps.insert(ep);
                    }
                    if v.is_null() {
                        return Err(AttemptErr::Bulk(err!(Mirror, "finalized transaction {s} missing from bulk node")));
                    }
                    if !v.pointer("/meta/err").is_none_or(Value::is_null) {
                        return Err(AttemptErr::Bulk(err!(
                            Mirror,
                            "finalized transaction {s} reports meta.err despite err=null signature"
                        )));
                    }
                    let (slot, sig, found) = parse_transacts(&v, pool_program).map_err(AttemptErr::Bulk)?;
                    if slot != *sig_slot {
                        return Err(AttemptErr::Bulk(err!(
                            Mirror,
                            "finalized transaction {s} slot {slot} != signature slot {sig_slot}"
                        )));
                    }
                    records.extend(records_from(&mut head, slot, sig, &found).map_err(AttemptErr::Bulk)?);
                    if ep_opt.is_some() {
                        fetched.push((s.clone(), v, records.len()));
                    }
                }
                // R3-F-I-04: quorum read errors (including `observations_from_legs`)
                // originate in the quorum layer and must NOT penalize bulk endpoints.
                let obs = self.accumulator_observations(pool_program, pool_state).await.map_err(AttemptErr::Quorum)?;
                let mut verified = verify_head_at(start, &records, &obs, covered_slot).map_err(AttemptErr::Bulk)?;
                if truncated && matches!(verified, Verified::Head) {
                    verified = Verified::Prefix(records.len());
                }
                Ok::<_, AttemptErr>((head, records, verified, obs))
            }
            .await;
            match attempt {
                Ok((head, records, verified, obs)) => {
                    let head_slot = covered_slot.max(head.last_slot);
                    let min_ahead_slot =
                        obs.iter().filter(|o| o.slot > head_slot && o.acc != head.acc).map(|o| o.slot).min();
                    if pass == 0
                        && !skip_registry
                        && !truncated
                        && let Some(first_pass_min_ahead_slot) = min_ahead_slot
                        && matches!(verified, Verified::Prefix(_))
                        && sig_eps.iter().any(|&ep| self.is_registry_endpoint(ep))
                        && !self.candidates_filtered(crate::rpc::Route::Bulk, true).is_empty()
                    {
                        let records_len = records.len();
                        let sig_set: BTreeSet<String> = sigs.into_iter().map(|(s, _)| s).collect();
                        saved_prefix = Some(SavedPrefix {
                            head,
                            records,
                            verified,
                            fetched,
                            sig_eps,
                            sig_set,
                            first_pass_min_ahead_slot,
                            head_slot,
                            records_len,
                        });
                        continue;
                    }
                    if let Some(prev) = saved_prefix {
                        // R3-F-I-04: penalize the pass-0 registry bulk endpoint
                        // ONLY when the non-registry retry discovers a signature
                        // at `slot <= first_pass_min_ahead_slot` that the registry
                        // endpoint provably omitted (not merely newer slots).
                        let provably_omitted = sigs
                            .iter()
                            .any(|(s, sl)| *sl <= prev.first_pass_min_ahead_slot && !prev.sig_set.contains(s));
                        if provably_omitted {
                            for ep in prev.sig_eps {
                                if self.is_registry_endpoint(ep) && !sig_eps.contains(&ep) {
                                    self.penalize_endpoint(ep);
                                }
                            }
                        } else if prev.records_len > records.len() || prev.head_slot > head_slot {
                            cache_verified(prev.fetched, prev.verified, prev.records.len());
                            return Ok((prev.head, prev.records, prev.verified));
                        }
                    }
                    cache_verified(fetched, verified, records.len());
                    return Ok((head, records, verified));
                }
                Err(AttemptErr::Bulk(
                    e @ (crate::Error::Mirror(_) | crate::Error::Rpc(_) | crate::Error::Encoding(_)),
                )) => {
                    for ep in tx_eps {
                        self.penalize_endpoint(ep);
                    }
                    if matches!(e, crate::Error::Mirror(_)) {
                        for ep in sig_eps {
                            self.penalize_endpoint(ep);
                        }
                    }
                    let sig_only: Vec<String> = sigs.into_iter().map(|(s, _)| s).collect();
                    self.evict_tail(&sig_only);
                    last_err = Some(e);
                }
                Err(AttemptErr::Quorum(e)) if saved_prefix.is_some() => {
                    last_err = Some(e);
                }
                Err(AttemptErr::Quorum(e)) => return Err(e),
                Err(AttemptErr::Bulk(e @ (crate::Error::NoEndpoint(_) | crate::Error::Quorum(_))))
                    if saved_prefix.is_some() =>
                {
                    last_err = Some(e);
                }
                Err(AttemptErr::Bulk(e)) => return Err(e),
            }
        }
        if let Some(prev) = saved_prefix {
            cache_verified(prev.fetched, prev.verified, prev.records.len());
            return Ok((prev.head, prev.records, prev.verified));
        }
        Err(last_err.unwrap_or_else(|| err!(Mirror, "tail sync failed")))
    }

    /// Fetches the tail after `until_signature` (exclusive, the last event of
    /// the newest complete chunk) for the pool-state address, oldest first.
    pub async fn tail_transactions(&self, pool_state: &Pubkey, until_signature: Option<&str>) -> Result<Vec<Value>> {
        let mut sigs: Vec<(String, u64, bool)> = Vec::new();
        let mut before: Option<String> = None;
        loop {
            let page = self.signatures_for_address(pool_state, before.as_deref(), until_signature, 1000).await?;
            let n = page.len();
            before = page.last().map(|p| p.0.clone());
            sigs.extend(page);
            if n < 1000 {
                break;
            }
        }
        // RPC order is newest first (descending slot, then descending
        // position inside a slot): reverse to execution order.
        sigs.reverse();
        let mut out = Vec::new();
        for (s, _, ok) in sigs {
            if ok {
                out.push(self.finalized_transaction(&s).await?);
            }
        }
        Ok(out)
    }
}
