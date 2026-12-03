// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `"finalized"` multi-operator chain view of `ESCROW_ED25519.md`
//! Section 6.4 item 2: `EscrowState` and `Sysvar::Clock` read together with
//! one `getMultipleAccounts` at `"finalized"` from `>= 2` distinct operators
//! (and distinct hosts), byte-identical state, clock spread `<= 30 s`,
//! `now_lo` / `now_hi` the extremes.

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
    pub min_slot: u64,
    pub operators: Vec<String>,
}

/// Unix timestamp of a `Clock` sysvar account (offset 32 of 40 bytes).
pub fn clock_unix_timestamp(data: &[u8]) -> Result<i64> {
    if data.len() != 40 {
        return Err(err!(Rpc, "Clock sysvar must be 40 bytes"));
    }
    Ok(i64::from_le_bytes(data[32..40].try_into().expect("8")))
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

/// Builds the view from quorum legs of `getMultipleAccounts([account, Clock])`.
pub fn view_from_legs(legs: &[QuorumLeg], expected_owner: &Pubkey) -> Result<FinalizedView> {
    let ops: BTreeSet<&str> = legs.iter().map(|l| l.operator_id.as_str()).collect();
    let hosts: BTreeSet<String> = legs.iter().map(|l| host_key(&l.url)).collect();
    if ops.len() < SDK_QUORUM_MIN || hosts.len() < SDK_QUORUM_MIN {
        return Err(err!(Quorum, "need >= 2 distinct operators and hosts, got {} / {}", ops.len(), hosts.len()));
    }
    let mut data: Option<Option<Vec<u8>>> = None;
    let (mut lo, mut hi, mut min_slot) = (i64::MAX, i64::MIN, u64::MAX);
    for l in legs {
        let slot = l.result.get("context").and_then(|c| c.get("slot")).and_then(Value::as_u64).unwrap_or(0);
        let vals = l.result.get("value").and_then(Value::as_array).ok_or_else(|| err!(Rpc, "no value array"))?;
        if vals.len() != 2 {
            return Err(err!(Rpc, "getMultipleAccounts returned {} entries", vals.len()));
        }
        let acc = decode_account(&vals[0])?.and_then(|(d, o, _)| (o == *expected_owner).then_some(d));
        let clock = decode_account(&vals[1])?.ok_or_else(|| err!(Rpc, "no Clock sysvar"))?;
        let ts = clock_unix_timestamp(&clock.0)?;
        lo = lo.min(ts);
        hi = hi.max(ts);
        min_slot = min_slot.min(slot);
        match &data {
            None => data = Some(acc),
            Some(prev) if *prev == acc => {}
            Some(_) => return Err(err!(Quorum, "operators disagree on the account bytes")),
        }
    }
    if hi - lo > SDK_RPC_CLOCK_SPREAD_MAX {
        return Err(err!(Quorum, "RPC clock spread {} s exceeds 30 s", hi - lo));
    }
    Ok(FinalizedView {
        data: data.flatten(),
        now_lo: lo,
        now_hi: hi,
        min_slot,
        operators: ops.into_iter().map(String::from).collect(),
    })
}

impl<T: HttpTransport, C: Clock> Router<T, C> {
    /// Fresh `"finalized"` quorum read of one account plus the `Clock` sysvar.
    pub async fn finalized_view(&self, account: &Pubkey, expected_owner: &Pubkey) -> Result<FinalizedView> {
        let params = json!([
            [account.to_base58(), well_known::sysvar_clock().to_base58()],
            {"commitment": "finalized", "encoding": "base64"}
        ]);
        let legs = self.quorum_call("getMultipleAccounts", params, SDK_QUORUM_MIN).await?;
        view_from_legs(&legs, expected_owner)
    }

    /// Same quorum on raw keys (used by pin checks): returns every leg.
    pub async fn quorum_accounts(&self, keys: &[Pubkey]) -> Result<Vec<QuorumLeg>> {
        let ks: Vec<String> = keys.iter().map(|k| k.to_base58()).collect();
        self.quorum_call(
            "getMultipleAccounts",
            json!([ks, {"commitment": "finalized", "encoding": "base64"}]),
            SDK_QUORUM_MIN,
        )
        .await
    }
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
