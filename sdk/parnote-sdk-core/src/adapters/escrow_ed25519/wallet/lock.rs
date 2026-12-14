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

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_TABLE,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::Identity,
};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

/// Maximum permitted confirmation/depth skew between primary and secondary
/// target-chain daemons before failing closed.
pub const MAX_DAEMON_CONF_SKEW: u64 = 5;

use crate::{
    crypto::ed25519::{decode_checked, h_s, keccak256},
    error::{Result, err},
    hex,
    wallet::{
        LockVerdict,
        cryptonote::{TxExtra, parse_tx_extra, write_varint},
    },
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
    /// Wire RingCT v2 (`rct_signatures.ecdhInfo[vout].amount`) consistency
    /// check against the daemon-agreed `as_json` (`R3-F-P2-03`, `P32-F-P2-01`):
    /// `Some(true)` = decrypted wire `ecdhInfo` amount matched `amount`,
    /// `Some(false)` = mismatch, absent `ecdhInfo` on a non-coinbase tx, or
    /// undecryptable (fails closed),
    /// `None` = not evaluated (no view context provided).
    ///
    /// Note: this checks wire consistency between the view wallet and the
    /// daemon-agreed `ecdhInfo` field; it does not verify Pedersen commitments
    /// (`outPk`) and operates alongside normative trusted-daemon / dual-daemon
    /// verification.
    pub wire_amount_ok: Option<bool>,
}

/// `true` when `expected_asset_type` is the exact wire asset type of an asset
/// this SDK enables (`"ZPH"`, `"ZSD"`, `"ZRS"`, `"ZYS"`). The lock predicate
/// fails closed for any other value (empty, lowercase, padded, unknown), so a
/// caller can never weaken `Neg-2` by passing an asset the table does not know.
pub fn is_enabled_wire_asset(expected_asset_type: &str) -> bool {
    crate::adapters::escrow_ed25519::enabled_wire_asset(expected_asset_type).is_some()
}

/// The asset rule of `Neg-2` for one observed `asset_type` field (wire
/// `tagged_key.asset_type` or a `wallet2` entry's `asset_type`): on a
/// multi-asset chain (Zephyr) the field MUST equal `expected` exactly; on a
/// single-asset chain (Monero, [`super::super::AssetInfo::single_asset`]) the
/// field MUST be absent, so an output of a multi-asset chain (which always
/// carries a tag) can never satisfy a Monero swap and vice versa.
pub fn asset_field_matches(observed: Option<&str>, expected: &str) -> bool {
    if crate::adapters::escrow_ed25519::is_single_asset_wire(expected) {
        observed.is_none()
    } else {
        is_enabled_wire_asset(expected) && observed == Some(expected)
    }
}

/// The asset rule for one daemon `vout` (`as_json`): a tagged output key is
/// present and its asset field satisfies [`asset_field_matches`].
fn vout_asset_matches(vo: &Value, expected: &str) -> bool {
    vo.pointer("/target/tagged_key/key").and_then(Value::as_str).is_some()
        && asset_field_matches(vo.pointer("/target/tagged_key/asset_type").and_then(Value::as_str), expected)
}

/// The predicate: an empty list means the output qualifies.
///
/// `asset` is the swap's expected wire asset type (`Neg-2`): both the
/// on-chain `tagged_key.asset_type` and the wallet's `asset_type` must equal
/// it exactly, and it must itself be an enabled wire asset. A `zephyr:ZSD`
/// swap therefore accepts only `ZSD` outputs and rejects `ZPH`, `ZRS` and
/// `ZYS` outputs paid to the same split address, and symmetrically for every
/// other Zephyr asset.
pub fn failures(f: &OutputFacts, asset: &str, target_amount: u64, min_conf: u32) -> Vec<String> {
    let mut v = Vec::new();
    if !is_enabled_wire_asset(asset) {
        v.push(alloc::format!("expected asset_type {asset:?} is not an enabled wire asset"));
    }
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
    if !asset_field_matches(f.wire_asset_type.as_deref(), asset) {
        v.push(alloc::format!("wire asset_type is not exactly {asset:?}"));
    }
    if !asset_field_matches(f.wallet_asset_type.as_deref(), asset) {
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
    if f.wire_amount_ok == Some(false) {
        v.push("wire RingCT amount mismatch or undecryptable".into());
    }
    v
}

/// The "lock visible" input of item 9: in the mempool or below `min_conf`,
/// with daemon `double_spend_seen == Some(false)`, and otherwise well-formed.
pub fn is_pending_lock(f: &OutputFacts, asset: &str, target_amount: u64) -> bool {
    is_enabled_wire_asset(asset)
        && f.daemon_double_spend_seen == Some(false)
        && f.unlock_time == Some(0)
        && f.wire_key_matches == 1
        && asset_field_matches(f.wire_asset_type.as_deref(), asset)
        && asset_field_matches(f.wallet_asset_type.as_deref(), asset)
        && f.amount.is_some_and(|a| a >= target_amount)
        && f.wallet_subaddr_index == Some((0, 0))
        && f.wallet_frozen == Some(false)
        && f.outputs_to_split_in_tx == 1
        && f.extra_ok
        && f.wire_amount_ok != Some(false)
}

/// Decrypts a CryptoNote RingCT v2 / Zephyr 8-byte encrypted output amount
/// (`rct_signatures.ecdhInfo[vout].amount`) using view secret `v`, transaction
/// public key `R`, and `vout_index`:
///
/// `shared = Hs(8 * v * R || varint(vout_index))`
/// `amount_le = enc_amount_8 ^ Keccak256("amount" || shared)[0..8]`
pub fn decrypt_rct_v2_amount(
    view_key: &Scalar,
    tx_pubkey: &[u8; 32],
    vout_index: usize,
    enc_amount_hex: &str,
) -> Option<u64> {
    let r_pt = CompressedEdwardsY(*tx_pubkey).decompress()?;
    let deriv_pt = (r_pt * view_key).mul_by_cofactor();
    if deriv_pt == EdwardsPoint::identity() {
        return None;
    }
    let deriv = Zeroizing::new(deriv_pt.compress().to_bytes());
    let mut idx_bytes = Vec::with_capacity(10);
    write_varint(&mut idx_bytes, vout_index as u64);
    let mut hs = h_s(&[&deriv[..], &idx_bytes]);
    let mask = Zeroizing::new(keccak256(&[b"amount", hs.as_bytes()]));
    hs.zeroize();
    let enc: [u8; 8] = hex::decode_n(enc_amount_hex).ok()?;
    let mut plain = [0u8; 8];
    for i in 0..8 {
        plain[i] = enc[i] ^ mask[i];
    }
    Some(u64::from_le_bytes(plain))
}

/// Performs the RingCT v2 wire consistency check on
/// `rct_signatures.ecdhInfo[vout_index].amount` against `expected_amount`
/// using the candidate pubkeys in `tx_extra` (`0x01` and `0x04[vout_index]`)
/// whose one-time output key reproduces `output_key_hex == Hs(8*v*R || vout)*G + S`.
///
/// Treats absent `rct_signatures.ecdhInfo` on non-coinbase transactions
/// (`unlock_time == 0`) as `Some(false)` (fail-closed, `P32-F-P2-01`).
/// Returns `Some(true)` if present and decrypted amount matches
/// `expected_amount`, `Some(false)` on any mismatch, missing/malformed entry,
/// or absent `ecdhInfo` when `unlock_time == 0`, and `None` only when
/// `ecdhInfo` is absent on a non-zero `unlock_time` transaction.
fn verify_wire_rct_amount(
    dec: &Value,
    vout_index: usize,
    output_key_hex: &str,
    expected_amount: u64,
    tx_extra: &TxExtra,
    view_key: &Scalar,
    split_spend: &[u8; 32],
) -> Option<bool> {
    let Some(ecdh_val) = dec.pointer("/rct_signatures/ecdhInfo") else {
        // P32-F-P2-01: non-coinbase transactions (`unlock_time == 0`) must carry
        // `rct_signatures.ecdhInfo`; fail closed when absent.
        return if dec.get("unlock_time").and_then(Value::as_u64) == Some(0) { Some(false) } else { None };
    };
    let Some(ecdh_arr) = ecdh_val.as_array() else {
        return Some(false);
    };
    let Some(enc_hex) = ecdh_arr.get(vout_index).and_then(|e| e.get("amount")).and_then(Value::as_str) else {
        return Some(false);
    };
    let Ok(out_key_bytes): Result<[u8; 32]> = hex::decode_n(output_key_hex) else {
        return Some(false);
    };
    let Some(s_pt) = decode_checked(split_spend) else {
        return Some(false);
    };
    let mut idx_bytes = Vec::with_capacity(10);
    write_varint(&mut idx_bytes, vout_index as u64);
    for r_bytes in tx_extra.tx_pubkeys.iter().chain(tx_extra.additional_pubkeys.get(vout_index)) {
        let Some(r_pt) = CompressedEdwardsY(*r_bytes).decompress() else {
            continue;
        };
        let deriv_pt = (r_pt * view_key).mul_by_cofactor();
        if deriv_pt == EdwardsPoint::identity() {
            continue;
        }
        let deriv = Zeroizing::new(deriv_pt.compress().to_bytes());
        let mut hs = h_s(&[&deriv[..], &idx_bytes]);
        let derived_pub = (ED25519_BASEPOINT_TABLE * &hs + s_pt).compress().to_bytes();
        if derived_pub != out_key_bytes {
            hs.zeroize();
            continue;
        }
        let mask = Zeroizing::new(keccak256(&[b"amount", hs.as_bytes()]));
        hs.zeroize();
        let Ok(enc): Result<[u8; 8]> = hex::decode_n(enc_hex) else {
            return Some(false);
        };
        let mut plain = [0u8; 8];
        for i in 0..8 {
            plain[i] = enc[i] ^ mask[i];
        }
        return Some(u64::from_le_bytes(plain) == expected_amount);
    }
    Some(false)
}

fn subaddr(v: &Value) -> Option<(u64, u64)> {
    Some((v.get("major")?.as_u64()?, v.get("minor")?.as_u64()?))
}

/// Builds facts from `wallet2` `incoming_transfers` (`transfer_type = "all"`)
/// entries and daemon `/get_transactions` (`decode_as_json = true`) entries.
pub fn collect_facts(incoming: &[Value], daemon_txs: &[Value]) -> Result<Vec<OutputFacts>> {
    collect_facts_verified(incoming, daemon_txs, None)
}

/// Like [`collect_facts`], and when `view_ctx` (`Some((view_key, split_spend))`)
/// is supplied and `rct_signatures.ecdhInfo` is present in daemon `as_json`,
/// independently decrypts the RingCT v2 wire amount (`R3-F-P2-03`) and sets
/// `wire_amount_ok = Some(false)` on any mismatch or undecryptable entry.
pub fn collect_facts_verified(
    incoming: &[Value],
    daemon_txs: &[Value],
    view_ctx: Option<(&Scalar, &[u8; 32])>,
) -> Result<Vec<OutputFacts>> {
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
            wire_amount_ok: None,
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
                let matches: Vec<(usize, &Value)> = dec
                    .get("vout")
                    .and_then(Value::as_array)
                    .map(|v| {
                        v.iter()
                            .enumerate()
                            .filter(|(_, vo)| {
                                vo.pointer("/target/tagged_key/key").and_then(Value::as_str) == Some(output_key)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                f.wire_key_matches = matches.len();
                if matches.len() == 1 {
                    f.wire_asset_type =
                        matches[0].1.pointer("/target/tagged_key/asset_type").and_then(Value::as_str).map(String::from);
                }
                let extra: Option<Vec<u8>> = dec.get("extra").and_then(Value::as_array).and_then(|a| {
                    a.iter().map(|x| x.as_u64().and_then(|b| u8::try_from(b).ok())).collect::<Option<Vec<u8>>>()
                });
                // Section 10.2 item 6: padding followed by data is flagged, never accepted.
                let parsed_extra = extra.and_then(|x| parse_tx_extra(&x).ok()).filter(|t| !t.padding_followed_by_data);
                f.extra_ok = parsed_extra.is_some();
                if let (Some((vk, spend)), Some(tx_extra)) = (view_ctx, parsed_extra.as_ref())
                    && matches.len() == 1
                {
                    if let Some(expected_amt) = f.amount {
                        f.wire_amount_ok =
                            verify_wire_rct_amount(&dec, matches[0].0, output_key, expected_amt, tx_extra, vk, spend);
                    } else if dec.pointer("/rct_signatures/ecdhInfo").is_some() || f.unlock_time == Some(0) {
                        f.wire_amount_ok = Some(false);
                    }
                }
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
    if !is_enabled_wire_asset(asset) {
        return LockVerdict::Rejected {
            reasons: alloc::vec![alloc::format!("expected asset_type {asset:?} is not an enabled wire asset")],
        };
    }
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
    is_pending_pool_lock_verified(entry, pool_entries, daemon_txs, asset, target_amount, None)
}

/// Like [`is_pending_pool_lock`], additionally verifying the RingCT v2 wire
/// amount from `rct_signatures.ecdhInfo` against `entry.amount` whenever
/// `view_ctx` is supplied and `ecdhInfo` is present in daemon `as_json`.
pub fn is_pending_pool_lock_verified(
    entry: &Value,
    pool_entries: &[Value],
    daemon_txs: &[Value],
    asset: &str,
    target_amount: u64,
    view_ctx: Option<(&Scalar, &[u8; 32])>,
) -> bool {
    if !is_enabled_wire_asset(asset) {
        return false;
    }
    let Some(txid) = entry.get("txid").and_then(Value::as_str) else { return false };
    if pool_entries.iter().filter(|p| p.get("txid").and_then(Value::as_str) == Some(txid)).count() != 1 {
        return false;
    }
    let Some(wallet_amount) = entry.get("amount").and_then(Value::as_u64) else { return false };
    if !asset_field_matches(entry.get("asset_type").and_then(Value::as_str), asset)
        || wallet_amount < target_amount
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
    let Some(parsed_extra) = extra.and_then(|x| parse_tx_extra(&x).ok()).filter(|t| !t.padding_followed_by_data) else {
        return false;
    };
    let Some(vouts) = dec.get("vout").and_then(Value::as_array) else { return false };
    if let Some((vk, spend)) = view_ctx {
        return vouts.iter().enumerate().any(|(idx, vo)| {
            vout_asset_matches(vo, asset)
                && vo.pointer("/target/tagged_key/key").and_then(Value::as_str).is_some_and(|key_hex| {
                    verify_wire_rct_amount(&dec, idx, key_hex, wallet_amount, &parsed_extra, vk, spend) == Some(true)
                })
        });
    }
    vouts.iter().any(|vo| vout_asset_matches(vo, asset))
}

/// Validates a daemon `/get_transactions` JSON response: requires
/// `status == "OK"`, `untrusted != true`, and (when `expected_hashes` is
/// supplied) that every returned `tx_hash` was requested (`P32-F-P1-01`).
pub fn parse_daemon_txs_response(resp: &Value, expected_hashes: Option<&[String]>, label: &str) -> Result<Vec<Value>> {
    if resp.get("status").and_then(Value::as_str) != Some("OK") {
        return Err(err!(Wallet, "{label}: get_transactions status is not OK"));
    }
    if resp.get("untrusted").and_then(Value::as_bool) == Some(true) {
        return Err(err!(Wallet, "{label}: answer from an untrusted (bootstrap) daemon"));
    }
    let txs = resp.get("txs").and_then(Value::as_array).cloned().unwrap_or_default();
    if let Some(hashes) = expected_hashes {
        for t in &txs {
            let h = t.get("tx_hash").and_then(Value::as_str).unwrap_or("");
            if !hashes.iter().any(|x| x == h) {
                return Err(err!(Wallet, "{label}: returned a transaction that was not requested"));
            }
        }
    }
    Ok(txs)
}

/// Validates a daemon `get_block_header_by_height` JSON response (accepting
/// either the bare `result` object or a full JSON-RPC envelope): requires
/// `status == "OK"`, `untrusted != true`, `orphan_status == false`, non-empty
/// block `hash`, and `u64` `depth`, returning `(hash, depth, optional_height)`
/// (`P32-F-P1-01`).
pub fn parse_block_header_response(
    resp: &Value,
    expected_height: Option<u64>,
    label: &str,
) -> Result<(String, u64, Option<u64>)> {
    let body = resp.get("result").filter(|r| r.is_object()).unwrap_or(resp);
    if body.get("status").and_then(Value::as_str) != Some("OK") {
        return Err(err!(Wallet, "{label}: get_block_header_by_height status is not OK"));
    }
    if body.get("untrusted").and_then(Value::as_bool) == Some(true) {
        return Err(err!(Wallet, "{label}: get_block_header_by_height from an untrusted daemon"));
    }
    let hdr = body.get("block_header").ok_or_else(|| err!(Wallet, "{label}: missing block_header"))?;
    if hdr.get("orphan_status").and_then(Value::as_bool) != Some(false) {
        return Err(err!(Wallet, "{label}: block is orphaned or orphan_status missing"));
    }
    let header_height = hdr.get("height").and_then(Value::as_u64);
    if let (Some(want), Some(got)) = (expected_height, header_height)
        && got != want
    {
        return Err(err!(Wallet, "{label}: block_header height {got} != expected {want}"));
    }
    let hash = hdr
        .get("hash")
        .and_then(Value::as_str)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| err!(Wallet, "{label}: missing block hash"))?;
    let depth = hdr.get("depth").and_then(Value::as_u64).ok_or_else(|| err!(Wallet, "{label}: missing block depth"))?;
    Ok((hash.to_string(), depth, header_height))
}

/// Pure dual-daemon cross-check over already-parsed transaction arrays and
/// pre-validated per-height `(block_hash, depth)` header maps (`P32-F-P1-01`):
///
/// - Identical transaction count and sorted `[tx_hash, in_pool, block_height,
///   double_spend_seen, as_hex, as_json]`.
/// - For mined transactions (`in_pool == false`): requires `confirmations` on
///   both daemons within [`MAX_DAEMON_CONF_SKEW`], positive `block_height`,
///   matching non-orphan block `hash` in `headers_a` and `headers_b`, bounded
///   `depth` skew `<= MAX_DAEMON_CONF_SKEW`, and replaces returned
///   `confirmations` with conservative
///   `min(conf_a, conf_b, min(depth_a, depth_b) + 1)`.
pub fn cross_check_daemon_txs_with_headers(
    txs_a: &[Value],
    txs_b: &[Value],
    headers_a: &BTreeMap<u64, (String, u64)>,
    headers_b: &BTreeMap<u64, (String, u64)>,
) -> Result<Vec<Value>> {
    if txs_a.len() != txs_b.len() {
        return Err(err!(Wallet, "the two daemons returned different transaction counts"));
    }
    let mut a = txs_a.to_vec();
    let mut b = txs_b.to_vec();
    a.sort_by_key(|x| x.get("tx_hash").and_then(Value::as_str).unwrap_or("").to_string());
    b.sort_by_key(|x| x.get("tx_hash").and_then(Value::as_str).unwrap_or("").to_string());

    for (ea, eb) in a.iter_mut().zip(b.iter()) {
        let proj = |t: &Value| {
            json!([
                t.get("tx_hash"),
                t.get("in_pool"),
                t.get("block_height"),
                t.get("double_spend_seen"),
                t.get("as_hex"),
                t.get("as_json"),
            ])
        };
        if proj(ea) != proj(eb) {
            return Err(err!(Wallet, "the two daemons disagree on the transaction facts"));
        }
        if ea.get("in_pool").and_then(Value::as_bool) == Some(false) {
            let ca = ea
                .get("confirmations")
                .and_then(Value::as_u64)
                .ok_or_else(|| err!(Wallet, "primary daemon omitted confirmations for mined tx"))?;
            let cb = eb
                .get("confirmations")
                .and_then(Value::as_u64)
                .ok_or_else(|| err!(Wallet, "secondary daemon omitted confirmations for mined tx"))?;
            if ca.abs_diff(cb) > MAX_DAEMON_CONF_SKEW {
                return Err(err!(
                    Wallet,
                    "daemon confirmation skew exceeds {}: primary {ca}, secondary {cb}",
                    MAX_DAEMON_CONF_SKEW
                ));
            }
            let bh = ea
                .get("block_height")
                .and_then(Value::as_u64)
                .filter(|h| *h > 0)
                .ok_or_else(|| err!(Wallet, "mined tx missing positive block_height"))?;
            let (ha, da) = headers_a
                .get(&bh)
                .ok_or_else(|| err!(Wallet, "primary daemon missing block header for height {bh}"))?;
            let (hb, db) = headers_b
                .get(&bh)
                .ok_or_else(|| err!(Wallet, "secondary daemon missing block header for height {bh}"))?;
            if ha != hb {
                return Err(err!(Wallet, "the two daemons disagree on block hash at height {bh} (fork detected)"));
            }
            if da.abs_diff(*db) > MAX_DAEMON_CONF_SKEW {
                return Err(err!(
                    Wallet,
                    "daemon block depth skew exceeds {} at height {bh}: {da} vs {db}",
                    MAX_DAEMON_CONF_SKEW
                ));
            }
            let min_depth = (*da).min(*db);
            let conservative_conf = ca.min(cb).min(min_depth.saturating_add(1));
            ea["confirmations"] = json!(conservative_conf);
        }
    }
    Ok(a)
}

/// Pure dual-daemon cross-check directly from raw `/get_transactions` and
/// `get_block_header_by_height` JSON responses from two independent daemons
/// (`P32-F-P1-01`). Used by mobile FFI `evaluate_lock_verdict_dual`.
pub fn cross_check_dual_daemon_responses(
    txs_resp_a: &Value,
    txs_resp_b: &Value,
    header_resps_a: &[Value],
    header_resps_b: &[Value],
    expected_hashes: Option<&[String]>,
) -> Result<Vec<Value>> {
    let txs_a = parse_daemon_txs_response(txs_resp_a, expected_hashes, "primary daemon")?;
    let txs_b = parse_daemon_txs_response(txs_resp_b, expected_hashes, "secondary daemon")?;

    let mut mined_heights: Vec<u64> = txs_a
        .iter()
        .filter(|t| t.get("in_pool").and_then(Value::as_bool) == Some(false))
        .filter_map(|t| t.get("block_height").and_then(Value::as_u64).filter(|h| *h > 0))
        .collect();
    mined_heights.sort_unstable();
    mined_heights.dedup();
    let single_height = (mined_heights.len() == 1).then(|| mined_heights[0]);

    let build_headers = |resps: &[Value], label: &str| -> Result<BTreeMap<u64, (String, u64)>> {
        let mut map = BTreeMap::new();
        for r in resps {
            let (hash, depth, opt_h) = parse_block_header_response(r, None, label)?;
            let h = match opt_h {
                Some(h) => h,
                None if resps.len() == 1 => {
                    single_height.ok_or_else(|| err!(Wallet, "{label}: block_header missing height"))?
                }
                None => return Err(err!(Wallet, "{label}: block_header missing height")),
            };
            if let Some((prev_hash, prev_depth)) = map.insert(h, (hash.clone(), depth))
                && (prev_hash != hash || prev_depth != depth)
            {
                return Err(err!(Wallet, "{label}: conflicting duplicate block_header for height {h}"));
            }
        }
        Ok(map)
    };

    let headers_a = build_headers(header_resps_a, "primary daemon")?;
    let headers_b = build_headers(header_resps_b, "secondary daemon")?;
    cross_check_daemon_txs_with_headers(&txs_a, &txs_b, &headers_a, &headers_b)
}
