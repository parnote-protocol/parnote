// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Section 10.2 lock verdict for a browser swap (`W-2`).
//!
//! On mobile the lock check reads a view-only `wallet-rpc` wallet
//! (`incoming_transfers`: one entry per output, with its one-time key) and
//! the daemons' raw `/get_transactions` answers. The browser Zephyr library
//! reports a view-only wallet's history per transaction and per subaddress
//! (hash, amount, asset, account and subaddress index, lock state), without
//! output keys. [`incoming_from_history`] rebuilds the `incoming_transfers`
//! entries from that history and the daemon's `decode_as_json` transaction:
//! an output belongs to the split address exactly when its one-time key is
//! `Hs(8 v R || i) G + S` for a transaction public key `R` (`0x01`, or the
//! `0x04` key of output `i`). The rebuilt entries then go through the same
//! `ffi-common` evaluation as mobile (`evaluate_lock_verdict` for one daemon,
//! `evaluate_lock_verdict_dual` for two), which re-checks the wire key, the
//! wire asset (`Neg-2`), the RingCT amount, `unlock_time == 0`, the extra
//! field and the depth.
//!
//! The Devnet runs a single Zephyr daemon (the recorded single-zephyrd
//! Devnet waiver): the verdict then trusts that one daemon for depth and
//! pool state, as `evaluate_lock_verdict` documents.

use parnote_ffi_common::types::{
    CommonLockVerdict, CommonSplitAddress, evaluate_lock_verdict, evaluate_lock_verdict_dual, scalar_from_hex,
};
use parnote_sdk_core::{
    crypto::ed25519::{decode_checked, h_s, mul_base},
    hex,
    wallet::{
        cryptonote::{StdAddress, parse_tx_extra, write_varint},
        lock::decrypt_rct_v2_amount,
    },
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// The split address `(prefix, S, V)` of a standard address string.
pub fn split_of(address: &str) -> Result<CommonSplitAddress, String> {
    let d = StdAddress::decode(address).map_err(|e| format!("split address: {e}"))?;
    Ok(CommonSplitAddress {
        prefix: d.prefix,
        spend_hex: hex::encode(&d.spend),
        view_hex: hex::encode(&d.view),
        address: address.into(),
    })
}

fn extra_bytes(dec: &Value) -> Option<Vec<u8>> {
    dec.get("extra")?.as_array()?.iter().map(|x| x.as_u64().and_then(|b| u8::try_from(b).ok())).collect()
}

/// The vout indices (with their one-time keys and decrypted amounts) of a
/// decoded transaction that pay the split address.
pub fn outputs_to_split(
    dec: &Value,
    split: &CommonSplitAddress,
    view_key_hex: &str,
) -> Result<Vec<(usize, String, Option<u64>)>, String> {
    let vk = scalar_from_hex(view_key_hex).map_err(|e| e.to_string())?;
    let spend: [u8; 32] = hex::decode_n(&split.spend_hex).map_err(|_| "split spend key")?;
    let s_pt = decode_checked(&spend).ok_or("split spend key fails the point check")?;
    if hex::encode(&mul_base(&vk)) != split.view_hex {
        return Err("the view key does not match the split address".into());
    }
    let Some(extra) = extra_bytes(dec).and_then(|x| parse_tx_extra(&x).ok()) else {
        return Ok(Vec::new());
    };
    let vouts = dec.get("vout").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut out = Vec::new();
    for (i, vo) in vouts.iter().enumerate() {
        let Some(key_hex) = vo.pointer("/target/tagged_key/key").and_then(Value::as_str) else {
            continue;
        };
        let mut idx = Vec::with_capacity(10);
        write_varint(&mut idx, i as u64);
        for r in extra.tx_pubkeys.iter().chain(extra.additional_pubkeys.get(i)) {
            let Some(r_pt) = decode_checked(r) else {
                continue;
            };
            let deriv = Zeroizing::new((r_pt * vk).mul_by_cofactor().compress().to_bytes());
            let hs = h_s(&[&deriv[..], &idx]);
            let Some(p) = decode_checked(&mul_base(&hs)) else {
                continue;
            };
            if hex::encode(&(p + s_pt).compress().to_bytes()) == key_hex {
                let amount = dec
                    .pointer("/rct_signatures/ecdhInfo")
                    .and_then(Value::as_array)
                    .and_then(|a| a.get(i))
                    .and_then(|e| e.get("amount"))
                    .and_then(Value::as_str)
                    .and_then(|enc| decrypt_rct_v2_amount(&vk, r, i, enc));
                out.push((i, key_hex.to_string(), amount));
                break;
            }
        }
    }
    Ok(out)
}

/// Rebuilds `wallet-rpc` `incoming_transfers` entries for the split address.
///
/// `history`: `[{ "hash", "is_locked", "incoming": [{ "amount", "asset",
/// "account_index", "subaddress_index" }] }]` (the browser wallet's history,
/// as the Worker maps it); `daemon_txs`: the daemon's `txs` entries.
pub fn incoming_from_history(
    history: &Value,
    daemon_txs: &[Value],
    split: &CommonSplitAddress,
    view_key_hex: &str,
) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for tx in history.as_array().ok_or("history must be an array")? {
        let hash = tx.get("hash").and_then(Value::as_str).ok_or("history entry without hash")?;
        let incoming: Vec<&Value> =
            tx.get("incoming").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default();
        if incoming.is_empty() {
            continue;
        }
        let Some(entry) = daemon_txs.iter().find(|t| t.get("tx_hash").and_then(Value::as_str) == Some(hash)) else {
            continue;
        };
        let Some(dec) =
            entry.get("as_json").and_then(Value::as_str).and_then(|s| serde_json::from_str::<Value>(s).ok())
        else {
            continue;
        };
        let outs = outputs_to_split(&dec, split, view_key_hex)?;
        let first = incoming[0];
        let wallet_amount = if incoming.len() == 1 {
            first.get("amount").and_then(|a| a.as_str().and_then(|s| s.parse::<u64>().ok()).or_else(|| a.as_u64()))
        } else {
            None
        };
        for (n, (_, key, wire_amount)) in outs.iter().enumerate() {
            let amount = if outs.len() == 1 { wallet_amount.or(*wire_amount) } else { *wire_amount };
            let src = incoming.get(n).copied().unwrap_or(first);
            out.push(json!({
                "tx_hash": hash,
                "pubkey": key,
                "amount": amount,
                "asset_type": src.get("asset").and_then(Value::as_str),
                "subaddr_index": {
                    "major": src.get("account_index").and_then(Value::as_u64).unwrap_or(u64::MAX),
                    "minor": src.get("subaddress_index").and_then(Value::as_u64).unwrap_or(u64::MAX),
                },
                "frozen": false,
                "unlocked": !tx.get("is_locked").and_then(Value::as_bool).unwrap_or(true),
            }));
        }
    }
    Ok(out)
}

/// The verdict as the Worker's observation JSON (`TargetView` format).
pub fn verdict_json(v: &CommonLockVerdict) -> Value {
    match v {
        CommonLockVerdict::NotFound => json!({ "verdict": "not_found" }),
        CommonLockVerdict::Pending { tx_hash, confirmations } => {
            json!({ "verdict": "pending", "tx_hash": tx_hash, "confirmations": confirmations })
        }
        CommonLockVerdict::Confirmed { tx_hash, output_key, amount } => {
            json!({ "verdict": "confirmed", "tx_hash": tx_hash, "output_key": output_key, "amount": amount.to_string() })
        }
        CommonLockVerdict::Rejected { reasons } => json!({ "verdict": "rejected", "reasons": reasons }),
    }
}

fn txs_of(resp: &Value, label: &str) -> Result<Vec<Value>, String> {
    if resp.get("status").and_then(Value::as_str) != Some("OK") {
        return Err(format!("{label}: get_transactions status is not OK"));
    }
    if resp.get("untrusted").and_then(Value::as_bool) == Some(true) {
        return Err(format!("{label}: the daemon answered untrusted"));
    }
    Ok(resp.get("txs").and_then(Value::as_array).cloned().unwrap_or_default())
}

/// The Section 10.2 verdict for an observation plan. `daemon_b` and the
/// headers are present only with a second independent daemon.
#[allow(clippy::too_many_arguments)]
pub fn lock_verdict(
    plan: &Value,
    view_key_hex: &str,
    history: &Value,
    daemon_a: &Value,
    daemon_b: Option<&Value>,
    headers_a: &str,
    headers_b: &str,
) -> Result<Value, String> {
    let address = plan.get("split_address").and_then(Value::as_str).ok_or("plan.split_address")?;
    let asset = plan.get("asset").and_then(Value::as_str).ok_or("plan.asset")?;
    let amount =
        crate::pure::parse_u64_amount(plan.get("target_amount").and_then(Value::as_str).ok_or("plan.target_amount")?)?;
    let min_conf = u32::try_from(plan.get("min_conf").and_then(Value::as_u64).ok_or("plan.min_conf")?)
        .map_err(|_| "plan.min_conf")?;
    let bound_tx = plan.get("bound_tx_hash").and_then(Value::as_str).map(String::from);
    let bound_key = plan.get("bound_output_key").and_then(Value::as_str).map(String::from);
    let split = split_of(address)?;
    let txs_a = txs_of(daemon_a, "daemon A")?;
    let incoming = incoming_from_history(history, &txs_a, &split, view_key_hex)?;
    let incoming_json = Value::Array(incoming).to_string();
    let v = match daemon_b {
        None => evaluate_lock_verdict(
            incoming_json,
            Value::Array(txs_a).to_string(),
            split,
            view_key_hex.into(),
            asset.into(),
            amount,
            min_conf,
            bound_tx,
            bound_key,
        ),
        Some(b) => evaluate_lock_verdict_dual(
            incoming_json,
            daemon_a.to_string(),
            b.to_string(),
            headers_a.into(),
            headers_b.into(),
            split,
            view_key_hex.into(),
            asset.into(),
            amount,
            min_conf,
            bound_tx,
            bound_key,
        ),
    }
    .map_err(|e| e.to_string())?;
    Ok(verdict_json(&v))
}
