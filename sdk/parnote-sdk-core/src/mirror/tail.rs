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

/// Parses every pool `transact` of a `getTransaction` (encoding `base64`,
/// `maxSupportedTransactionVersion = 0`) result, in execution order: for each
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
    let lookup_count: usize = tx.lookups.iter().map(|l| l.writable.len() + l.readonly.len()).sum();
    if keys.len() != tx.static_keys.len() + lookup_count {
        return Err(err!(Rpc, "loadedAddresses do not match the message lookups"));
    }
    let key_at = |i: u8| keys.get(i as usize).copied().ok_or_else(|| err!(Rpc, "account index {i} out of range"));
    let mut inner_by_index: Vec<(u8, Vec<InnerIx>)> = Vec::new();
    if let Some(inner) = meta.get("innerInstructions").and_then(Value::as_array) {
        for set in inner {
            let idx = set.get("index").and_then(Value::as_u64).ok_or_else(|| err!(Rpc, "inner index"))? as u8;
            let mut list = Vec::new();
            for ix in set.get("instructions").and_then(Value::as_array).into_iter().flatten() {
                let pidx =
                    ix.get("programIdIndex").and_then(Value::as_u64).ok_or_else(|| err!(Rpc, "programIdIndex"))?;
                let accs: Vec<u8> = ix
                    .get("accounts")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|x| x.as_u64().map(|v| v as u8)).collect())
                    .unwrap_or_default();
                let data = bs58::decode(ix.get("data").and_then(Value::as_str).unwrap_or(""))
                    .into_vec()
                    .map_err(|e| err!(Rpc, "inner data: {e}"))?;
                list.push((pidx as u8, accs, data));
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
        if key_at(ix.program_id_index)? == *pool_program {
            push(TransactLocation::TopLevel { index: i as u8 }, &ix.accounts, &ix.data)?;
        }
        if let Some((_, list)) = inner_by_index.iter().find(|(k, _)| *k as usize == i) {
            for (j, (pidx, accs, data)) in list.iter().enumerate() {
                if key_at(*pidx)? == *pool_program {
                    push(TransactLocation::Inner { outer_index: i as u8, inner_index: j as u8 }, accs, data)?;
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

/// Parses quorum legs of `getMultipleAccounts([pool_state])`.
pub fn observations_from_legs(legs: &[QuorumLeg], pool_program: &Pubkey) -> Result<Vec<AccObservation>> {
    legs.iter()
        .map(|l| {
            let slot = l.result["context"]["slot"].as_u64().ok_or_else(|| err!(Rpc, "no context slot"))?;
            let (data, owner, _) = crate::rpc::quorum::decode_account(&l.result["value"][0])?
                .ok_or_else(|| err!(Rpc, "PoolState missing"))?;
            if owner != *pool_program || data.len() != POOL_STATE_LEN {
                return Err(err!(Rpc, "PoolState owner or size mismatch"));
            }
            let s = PoolState::decode(&data)?;
            Ok(AccObservation {
                operator_id: l.operator_id.clone(),
                url: l.url.clone(),
                slot,
                acc: s.sync_accumulator,
                next_leaf_index: s.next_leaf_index,
            })
        })
        .collect()
}

/// How much of the replayed history the observations authenticate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verified {
    /// `>= 2` distinct operators (and hosts) report exactly the replayed head.
    Head,
    /// Observations lag: they authenticate only the first `n` records; fetch
    /// newer observations or more tail and retry.
    Prefix(usize),
}

/// Verifies replayed `records` (starting from `start`) against observations.
/// A mismatch with every observation fails closed (missed or forged event).
pub fn verify_head(start: &ReplayHead, records: &[SyncRecord], obs: &[AccObservation]) -> Result<Verified> {
    // Accumulator after each prefix length 0..=n.
    let mut accs = Vec::with_capacity(records.len() + 1);
    accs.push(start.acc);
    for r in records {
        accs.push(r.acc_after);
    }
    let head = *accs.last().expect("non-empty");
    let mut head_ops = BTreeSet::new();
    let mut head_hosts = BTreeSet::new();
    let mut best_prefix: Option<usize> = None;
    for o in obs {
        if o.acc == head {
            head_ops.insert(o.operator_id.clone());
            head_hosts.insert(host_key(&o.url));
            continue;
        }
        match accs.iter().position(|a| *a == o.acc) {
            Some(p) => best_prefix = Some(best_prefix.map_or(p, |b: usize| b.min(p))),
            None => {
                // Either the observation is ahead of our tail (more events
                // exist) or someone forged history. Ahead is only possible if
                // the observer saw a later slot than our last record.
                let last_slot = records.last().map(|r| r.slot).unwrap_or(0);
                if o.slot <= last_slot {
                    return Err(err!(Mirror, "operator {} accumulator matches no replayed prefix", o.operator_id));
                }
            }
        }
    }
    if head_ops.len() >= SDK_QUORUM_MIN && head_hosts.len() >= SDK_QUORUM_MIN {
        return Ok(Verified::Head);
    }
    Ok(Verified::Prefix(best_prefix.unwrap_or(0)))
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
