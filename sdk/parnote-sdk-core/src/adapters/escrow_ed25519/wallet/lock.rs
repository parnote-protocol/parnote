// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reorg-safe lock predicate (`ESCROW_ED25519.md` Section 10.2, KS2 Finding 8).
//!
//! Chain facts come from daemon `/get_transactions`, never from a reused
//! view-only `wallet2` (which keeps stale `confirmations`, `unlocked` and
//! `block_height` across a reorg). Every missing field rejects.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::Value;

use crate::{
    error::{Result, err},
    wallet::{LockVerdict, cryptonote::parse_tx_extra},
};

/// Every fact about one candidate output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputFacts {
    pub tx_hash: String,
    pub output_key: String,
    pub amount: Option<u64>,
    pub wallet_asset_type: Option<String>,
    pub wallet_subaddr_index: Option<(u64, u64)>,
    pub wallet_frozen: Option<bool>,
    pub wallet_unlocked: Option<bool>,
    /// Daemon facts (fail closed when absent).
    pub daemon_in_pool: Option<bool>,
    pub daemon_double_spend_seen: Option<bool>,
    pub daemon_block_height: Option<u64>,
    pub daemon_confirmations: Option<u64>,
    /// From the raw transaction.
    pub unlock_time: Option<u64>,
    /// Number of `vout` entries whose key equals `output_key`.
    pub wire_key_matches: usize,
    /// `tagged_key.asset_type` of the unique matching `vout`.
    pub wire_asset_type: Option<String>,
    /// Outputs of this transaction that pay the split address (from `wallet2`).
    pub outputs_to_split_in_tx: usize,
    /// `tx_extra` parsed cleanly.
    pub extra_ok: bool,
}

/// The predicate: an empty list means the output qualifies.
pub fn failures(f: &OutputFacts, asset: &str, target_amount: u64, min_conf: u32) -> Vec<String> {
    let mut v = Vec::new();
    if f.daemon_in_pool != Some(false) {
        v.push("daemon in_pool is not Some(false)".into());
    }
    if f.daemon_double_spend_seen != Some(false) {
        v.push("daemon double_spend_seen is not Some(false)".into());
    }
    if f.daemon_block_height.is_none_or(|h| h == 0) {
        v.push("daemon block_height missing or 0".into());
    }
    if f.daemon_confirmations.is_none_or(|c| c < min_conf as u64) {
        v.push(alloc::format!("daemon confirmations below {min_conf}"));
    }
    if f.unlock_time != Some(0) {
        v.push("unlock_time != 0".into());
    }
    if f.wire_key_matches != 1 {
        v.push(alloc::format!("output key matches {} vout entries", f.wire_key_matches));
    }
    if f.wire_asset_type.as_deref() != Some(asset) {
        v.push(alloc::format!("wire asset_type is not exactly {asset:?}"));
    }
    if f.wallet_asset_type.as_deref() != Some(asset) {
        v.push(alloc::format!("wallet asset_type is not exactly {asset:?}"));
    }
    if f.amount.is_none_or(|a| a < target_amount) {
        v.push("amount below target_amount".into());
    }
    if f.wallet_subaddr_index != Some((0, 0)) {
        v.push("subaddr_index != (0, 0)".into());
    }
    if f.wallet_frozen != Some(false) {
        v.push("output frozen or unknown".into());
    }
    if f.wallet_unlocked != Some(true) {
        v.push("wallet2 reports the output locked".into());
    }
    if f.outputs_to_split_in_tx != 1 {
        v.push(alloc::format!("{} outputs to the split address in this tx", f.outputs_to_split_in_tx));
    }
    if !f.extra_ok {
        v.push("tx_extra malformed".into());
    }
    v
}

/// The "lock visible" input of item 9: in the mempool or below `min_conf`,
/// with daemon `double_spend_seen == Some(false)`, and otherwise well-formed.
pub fn is_pending_lock(f: &OutputFacts, asset: &str, target_amount: u64) -> bool {
    f.daemon_double_spend_seen == Some(false)
        && f.unlock_time == Some(0)
        && f.wire_key_matches == 1
        && f.wire_asset_type.as_deref() == Some(asset)
        && f.wallet_asset_type.as_deref() == Some(asset)
        && f.amount.is_some_and(|a| a >= target_amount)
        && f.wallet_subaddr_index == Some((0, 0))
        && f.wallet_frozen == Some(false)
        && f.outputs_to_split_in_tx == 1
        && f.extra_ok
}

fn subaddr(v: &Value) -> Option<(u64, u64)> {
    Some((v.get("major")?.as_u64()?, v.get("minor")?.as_u64()?))
}

/// Builds facts from `wallet2` `incoming_transfers` (`transfer_type = "all"`)
/// entries and daemon `/get_transactions` (`decode_as_json = true`) entries.
pub fn collect_facts(incoming: &[Value], daemon_txs: &[Value]) -> Result<Vec<OutputFacts>> {
    let mut out = Vec::new();
    for o in incoming {
        let tx_hash = o
            .get("tx_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| err!(Wallet, "incoming transfer without tx_hash"))?;
        let output_key =
            o.get("pubkey").and_then(Value::as_str).ok_or_else(|| err!(Wallet, "incoming transfer without pubkey"))?;
        let mut f = OutputFacts {
            tx_hash: tx_hash.to_string(),
            output_key: output_key.to_string(),
            amount: o.get("amount").and_then(Value::as_u64),
            wallet_asset_type: o.get("asset_type").and_then(Value::as_str).map(String::from),
            wallet_subaddr_index: o.get("subaddr_index").and_then(subaddr),
            wallet_frozen: o.get("frozen").and_then(Value::as_bool),
            wallet_unlocked: o.get("unlocked").and_then(Value::as_bool),
            daemon_in_pool: None,
            daemon_double_spend_seen: None,
            daemon_block_height: None,
            daemon_confirmations: None,
            unlock_time: None,
            wire_key_matches: 0,
            wire_asset_type: None,
            outputs_to_split_in_tx: incoming
                .iter()
                .filter(|x| x.get("tx_hash").and_then(Value::as_str) == Some(tx_hash))
                .count(),
            extra_ok: false,
        };
        let entry = daemon_txs.iter().find(|t| t.get("tx_hash").and_then(Value::as_str) == Some(tx_hash));
        if let Some(e) = entry {
            f.daemon_in_pool = e.get("in_pool").and_then(Value::as_bool);
            f.daemon_double_spend_seen = e.get("double_spend_seen").and_then(Value::as_bool);
            if f.daemon_in_pool == Some(false) {
                f.daemon_block_height = e.get("block_height").and_then(Value::as_u64);
                f.daemon_confirmations = e.get("confirmations").and_then(Value::as_u64);
            }
            if let Some(js) = e.get("as_json").and_then(Value::as_str) {
                let dec: Value = serde_json::from_str(js).map_err(|e| err!(Wallet, "as_json: {e}"))?;
                f.unlock_time = dec.get("unlock_time").and_then(Value::as_u64);
                let matches: Vec<&Value> = dec
                    .get("vout")
                    .and_then(Value::as_array)
                    .map(|v| {
                        v.iter()
                            .filter(|vo| {
                                vo.pointer("/target/tagged_key/key").and_then(Value::as_str) == Some(output_key)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                f.wire_key_matches = matches.len();
                if matches.len() == 1 {
                    f.wire_asset_type =
                        matches[0].pointer("/target/tagged_key/asset_type").and_then(Value::as_str).map(String::from);
                }
                let extra: Option<Vec<u8>> = dec.get("extra").and_then(Value::as_array).and_then(|a| {
                    a.iter().map(|x| x.as_u64().and_then(|b| u8::try_from(b).ok())).collect::<Option<Vec<u8>>>()
                });
                // Section 10.2 item 6: padding followed by data is flagged, never accepted.
                f.extra_ok = extra.is_some_and(|x| parse_tx_extra(&x).is_ok_and(|t| !t.padding_followed_by_data));
            }
        }
        out.push(f);
    }
    Ok(out)
}

/// The verdict over every candidate output (a bound `(tx_hash, key)` restricts the set).
///
/// Groups outputs per `tx_hash` first so unrelated 1-unit dust or malformed
/// transactions (`amount < target_amount`, wrong asset, bad `tx_extra`, or
/// multiple outputs in one tx) cannot grief a valid lock into `Rejected`.
/// Rejects if `>= 2` distinct *qualifying* (`>= target_amount`, single-output,
/// valid asset/extra/unlock_time) transactions pay the split address (double-lock
/// protection), or if zero qualifying transactions exist alongside junk.
pub fn verdict(
    facts: &[OutputFacts],
    asset: &str,
    target_amount: u64,
    min_conf: u32,
    bound: Option<&(String, String)>,
) -> LockVerdict {
    let cands: Vec<&OutputFacts> =
        facts.iter().filter(|f| bound.is_none_or(|(t, k)| &f.tx_hash == t && &f.output_key == k)).collect();
    if cands.is_empty() {
        return LockVerdict::NotFound;
    }
    let mut by_tx: BTreeMap<&str, Vec<&OutputFacts>> = BTreeMap::new();
    for f in &cands {
        by_tx.entry(f.tx_hash.as_str()).or_default().push(f);
    }
    let mut confirmed: Vec<&OutputFacts> = Vec::new();
    let mut pending: Vec<&OutputFacts> = Vec::new();
    let mut reasons = Vec::new();
    for (tx_hash, group) in &by_tx {
        if group.len() != 1 {
            reasons.push(alloc::format!("{tx_hash}: {} outputs to the split address in this tx", group.len()));
            continue;
        }
        let f = group[0];
        let fl = failures(f, asset, target_amount, min_conf);
        if fl.is_empty() {
            confirmed.push(f);
        } else if is_pending_lock(f, asset, target_amount) {
            pending.push(f);
        } else {
            reasons.push(alloc::format!("{tx_hash}: {}", fl.join("; ")));
        }
    }
    let qualifying_count = confirmed.len() + pending.len();
    if bound.is_none() && qualifying_count > 1 {
        return LockVerdict::Rejected {
            reasons: alloc::vec![alloc::format!(
                "{qualifying_count} distinct qualifying transactions pay the split address"
            )],
        };
    }
    if let Some(f) = confirmed.first() {
        return LockVerdict::Confirmed {
            tx_hash: f.tx_hash.clone(),
            output_key: f.output_key.clone(),
            amount: f.amount.unwrap_or(0),
        };
    }
    if let Some(p) = pending.first() {
        return LockVerdict::Pending { tx_hash: p.tx_hash.clone(), confirmations: p.daemon_confirmations.unwrap_or(0) };
    }
    LockVerdict::Rejected { reasons }
}

/// The item 9 input for a mempool entry of the view wallet (`get_transfers`
/// `"pool"`), checked against the daemon's own copy of the transaction: the
/// daemon reports it (`in_pool == true` or mined) with
/// `double_spend_seen == false`, `unlock_time == 0`, a clean `tx_extra`
/// (padding followed by data rejects), the exact wire asset tag on at least
/// one output, the wallet entry's exact asset tag, `amount >= target_amount`,
/// subaddress `(0, 0)`, and exactly one view-wallet entry for this
/// transaction. A transaction with `unlock_time = u64::MAX` or a malformed
/// extra can therefore never hold Alice's refund hostage.
pub fn is_pending_pool_lock(
    entry: &Value,
    pool_entries: &[Value],
    daemon_txs: &[Value],
    asset: &str,
    target_amount: u64,
) -> bool {
    let Some(txid) = entry.get("txid").and_then(Value::as_str) else { return false };
    if pool_entries.iter().filter(|p| p.get("txid").and_then(Value::as_str) == Some(txid)).count() != 1 {
        return false;
    }
    if entry.get("asset_type").and_then(Value::as_str) != Some(asset)
        || entry.get("amount").and_then(Value::as_u64).is_none_or(|a| a < target_amount)
        || entry.get("subaddr_index").and_then(subaddr) != Some((0, 0))
        || entry.get("double_spend_seen").and_then(Value::as_bool) != Some(false)
    {
        return false;
    }
    let Some(d) = daemon_txs.iter().find(|t| t.get("tx_hash").and_then(Value::as_str) == Some(txid)) else {
        return false;
    };
    if d.get("double_spend_seen").and_then(Value::as_bool) != Some(false) {
        return false;
    }
    let Some(js) = d.get("as_json").and_then(Value::as_str) else { return false };
    let Ok(dec) = serde_json::from_str::<Value>(js) else { return false };
    if dec.get("unlock_time").and_then(Value::as_u64) != Some(0) {
        return false;
    }
    let extra: Option<Vec<u8>> = dec
        .get("extra")
        .and_then(Value::as_array)
        .and_then(|a| a.iter().map(|x| x.as_u64().and_then(|b| u8::try_from(b).ok())).collect::<Option<Vec<u8>>>());
    if !extra.is_some_and(|x| parse_tx_extra(&x).is_ok_and(|t| !t.padding_followed_by_data)) {
        return false;
    }
    dec.get("vout").and_then(Value::as_array).is_some_and(|v| {
        v.iter().any(|vo| vo.pointer("/target/tagged_key/asset_type").and_then(Value::as_str) == Some(asset))
    })
}
