// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-registry.json` (`MIRROR_AND_REGISTRY.md` Section 5) and
//! `MakerAnnouncementV1` (Section 6).
//!
//! The registry is a signed JSON document. Its signature covers
//! `"parnote-registry-v1" || JCS(body)`, where `body` is the document without
//! `signature` and JCS is RFC 8785 restricted to integers (floats are
//! rejected). It can confirm, never override, the SDK-pinned program IDs and
//! ELF hashes.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    vec::Vec,
};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use serde_json::Value;

use crate::{
    error::{Result, err},
    rpc::{Caps, Endpoint, host_key},
    solana::pubkey::Pubkey,
};

pub const REGISTRY_TAG: &[u8] = b"parnote-registry-v1";
pub const ANNOUNCEMENT_TAG: &[u8] = b"parnote-maker-announcement-v1";
/// Self-reported node metrics older than this are ignored.
pub const MAX_NODE_AGE_S: i64 = 3_600;

/// RFC 8785 canonical JSON for integer-only documents.
pub fn canonical_json(v: &Value) -> Result<String> {
    let mut s = String::new();
    write_canonical(v, &mut s)?;
    Ok(s)
}

fn write_canonical(v: &Value, s: &mut String) -> Result<()> {
    match v {
        Value::Null => s.push_str("null"),
        Value::Bool(b) => s.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                s.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                s.push_str(&u.to_string());
            } else {
                return Err(err!(Encoding, "floats are not allowed in signed registry documents"));
            }
        }
        Value::String(t) => write_string(t, s),
        Value::Array(a) => {
            s.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                write_canonical(x, s)?;
            }
            s.push(']');
        }
        Value::Object(o) => {
            // JCS sorts by UTF-16 code units; keys are restricted to ASCII so byte order matches.
            let mut keys: Vec<&String> = o.keys().collect();
            if keys.iter().any(|k| !k.is_ascii()) {
                return Err(err!(Encoding, "non-ASCII object key"));
            }
            keys.sort();
            s.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                write_string(k, s);
                s.push(':');
                write_canonical(&o[*k], s)?;
            }
            s.push('}');
        }
    }
    Ok(())
}

fn write_string(t: &str, s: &mut String) {
    s.push('"');
    for c in t.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\u{08}' => s.push_str("\\b"),
            '\u{0c}' => s.push_str("\\f"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 0x20 => s.push_str(&alloc::format!("\\u{:04x}", c as u32)),
            c => s.push(c),
        }
    }
    s.push('"');
}

/// One community node of the registry `mirrors` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryNode {
    pub id: String,
    pub operator_id: String,
    /// `"rpc"` (Solana JSON-RPC) or `"chunks"` (static mirror chunks).
    pub kind: String,
    pub url: String,
    pub capabilities: Vec<String>,
    pub rps_avg_60s: u32,
    pub rps_cap: u32,
    pub budget_remaining_pct: u8,
    pub latency_ms: u32,
    pub checked_at: i64,
}

/// A verified registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    pub sequence: u64,
    pub expires_at: i64,
    pub pinned: BTreeMap<String, (Pubkey, [u8; 32])>,
    pub makers: Vec<Vec<u8>>,
    pub nodes: Vec<RegistryNode>,
    pub external_adapters_enabled: bool,
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).ok_or_else(|| err!(Encoding, "registry field {k} missing"))
}

fn u(v: &Value, k: &str) -> Result<u64> {
    v.get(k).and_then(Value::as_u64).ok_or_else(|| err!(Encoding, "registry field {k} missing"))
}

/// Verifies signature, anti-rollback (`sequence > highest_seen` or equal to
/// it for a re-read) and expiry, then parses the document.
pub fn verify_registry(doc: &Value, signer: &Pubkey, highest_seen: u64, now_utc: i64) -> Result<Registry> {
    let obj = doc.as_object().ok_or_else(|| err!(Encoding, "registry is not an object"))?;
    let sig_hex = s(doc, "signature")?;
    let mut body = obj.clone();
    body.remove("signature");
    let mut msg = REGISTRY_TAG.to_vec();
    msg.extend_from_slice(canonical_json(&Value::Object(body))?.as_bytes());
    let sig: [u8; 64] = crate::hex::decode_n(sig_hex)?;
    VerifyingKey::from_bytes(&signer.0)
        .map_err(|e| err!(Crypto, "registry key: {e}"))?
        .verify(&msg, &Signature::from_bytes(&sig))
        .map_err(|_| err!(Crypto, "registry signature does not verify"))?;
    if u(doc, "version")? != 1 {
        return Err(err!(Encoding, "unsupported registry version"));
    }
    let sequence = u(doc, "sequence")?;
    let expires_at = doc.get("expires_at").and_then(Value::as_i64).ok_or_else(|| err!(Encoding, "expires_at"))?;
    if sequence < highest_seen {
        return Err(err!(Refused, "registry rollback: sequence {sequence} < {highest_seen}"));
    }
    if expires_at <= now_utc {
        return Err(err!(Refused, "registry expired"));
    }
    let mut pinned = BTreeMap::new();
    if let Some(p) = doc.get("pinned").and_then(Value::as_object) {
        for (name, e) in p {
            pinned.insert(
                name.clone(),
                (Pubkey::from_base58(s(e, "program_id")?)?, crate::hex::decode_n(s(e, "elf_sha256")?)?),
            );
        }
    }
    let makers = doc
        .get("makers")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|m| crate::rpc::quorum::base64_decode(s(m, "announcement")?)).collect::<Result<Vec<_>>>())
        .transpose()?
        .unwrap_or_default();
    let nodes = doc
        .get("mirrors")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|n| {
                    Ok(RegistryNode {
                        id: s(n, "id")?.into(),
                        operator_id: s(n, "operator_id")?.into(),
                        kind: s(n, "kind")?.into(),
                        url: s(n, "url")?.into(),
                        capabilities: n
                            .get("capabilities")
                            .and_then(Value::as_array)
                            .map(|c| c.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                            .unwrap_or_default(),
                        rps_avg_60s: u(n, "rps_avg_60s")? as u32,
                        rps_cap: u(n, "rps_cap")? as u32,
                        budget_remaining_pct: u(n, "budget_remaining_pct")?.min(100) as u8,
                        latency_ms: u(n, "latency_ms")? as u32,
                        checked_at: n
                            .get("checked_at")
                            .and_then(Value::as_i64)
                            .ok_or_else(|| err!(Encoding, "checked_at"))?,
                    })
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    let external_adapters_enabled = doc.get("external_adapters_enabled").and_then(Value::as_bool).unwrap_or(false);
    Ok(Registry { sequence, expires_at, pinned, makers, nodes, external_adapters_enabled })
}

/// Selection weight of a node, in parts per million. Self-reported numbers
/// are clamped (a node cannot advertise its way to all traffic): capacity
/// headroom, remaining budget, latency and freshness each scale the weight,
/// and the result is capped at 4x the median weight by [`select_weighted`].
pub fn node_weight(n: &RegistryNode, now_utc: i64) -> u64 {
    let age = now_utc - n.checked_at;
    if !(0..=MAX_NODE_AGE_S).contains(&age) || n.rps_cap == 0 {
        return 0;
    }
    let cap = n.rps_cap.min(500) as u64;
    let used = (n.rps_avg_60s as u64).min(cap);
    let headroom = (cap - used) * 1_000 / cap; // 0..=1000
    let budget = n.budget_remaining_pct.min(100) as u64 * 10; // 0..=1000
    let latency = 1_000_000 / (1_000 + n.latency_ms.min(10_000) as u64); // 1000 at 0 ms, 500 at 1 s
    let fresh = if age <= 600 { 1_000 } else { 1_000 - (age as u64 - 600) * 1_000 / (MAX_NODE_AGE_S as u64 - 600) };
    headroom * budget / 1_000 * latency / 1_000 * fresh / 1_000
}

/// Weighted random choice of up to `n` nodes without replacement, with at
/// most one node per operator and per host (anti-Sybil diversity).
pub fn select_weighted<R: RngCore + CryptoRng>(
    nodes: &[RegistryNode],
    n: usize,
    now_utc: i64,
    rng: &mut R,
) -> Vec<RegistryNode> {
    let mut w: Vec<u64> = nodes.iter().map(|x| node_weight(x, now_utc)).collect();
    let mut sorted: Vec<u64> = w.iter().copied().filter(|x| *x > 0).collect();
    sorted.sort_unstable();
    if let Some(med) = sorted.get(sorted.len() / 2).copied() {
        for x in &mut w {
            *x = (*x).min(med.saturating_mul(4));
        }
    }
    let mut out = Vec::new();
    let mut ops = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    while out.len() < n {
        let total: u64 = w.iter().sum();
        if total == 0 {
            break;
        }
        let mut pick = rng.next_u64() % total;
        let mut chosen = 0usize;
        for (i, x) in w.iter().enumerate() {
            if pick < *x {
                chosen = i;
                break;
            }
            pick -= *x;
        }
        let node = &nodes[chosen];
        w[chosen] = 0;
        if ops.insert(node.operator_id.clone()) && hosts.insert(host_key(&node.url)) {
            out.push(node.clone());
        }
    }
    out
}

/// Converts registry RPC nodes into router endpoints (registry nodes never
/// get the `quorum` tag unless `allow_quorum`: quorum operators should be
/// configured by the user, not only discovered).
pub fn endpoints_from_nodes(nodes: &[RegistryNode], allow_quorum: bool) -> Result<Vec<Endpoint>> {
    nodes
        .iter()
        .filter(|n| n.kind == "rpc")
        .map(|n| {
            let tags: Vec<&str> =
                n.capabilities.iter().map(String::as_str).filter(|t| allow_quorum || *t != "quorum").collect();
            Ok(Endpoint {
                url: n.url.clone(),
                wss_url: None,
                operator_id: n.operator_id.clone(),
                caps: Caps::parse(&tags)?,
                rps_cap: n.rps_cap.clamp(1, 500),
                daily_budget: None,
                monthly_budget: None,
            })
        })
        .collect()
}

/// `MakerAnnouncementV1` (Section 6), canonical length-prefixed little-endian encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakerAnnouncement {
    pub maker_key: Pubkey,
    pub endpoints: Vec<String>,
    pub assets: Vec<[u8; 16]>,
    pub escrow_program_id: Pubkey,
    pub deployer_fee_bps: u16,
    pub min_payout: u64,
    pub max_payout: u64,
    pub exposure_cap: u64,
    /// `(direction, t0_offset, claim_window, t2_offset)`; direction 0 = maker is Alice, 1 = maker is Bob.
    pub timelock_profiles: Vec<(u8, u32, u32, u32)>,
    /// `(max_payout_inclusive, min_conf)` bands.
    pub conf_tiers: Vec<(u64, u32)>,
    pub pow_bits: u8,
    pub sequence: u64,
    pub expires_at: i64,
}

fn put_str(b: &mut Vec<u8>, s: &str) {
    b.extend_from_slice(&(s.len() as u16).to_le_bytes());
    b.extend_from_slice(s.as_bytes());
}

impl MakerAnnouncement {
    /// The signed body (everything but the signature).
    pub fn body(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(1u8);
        b.extend_from_slice(&self.maker_key.0);
        b.push(self.endpoints.len() as u8);
        for e in &self.endpoints {
            put_str(&mut b, e);
        }
        b.push(self.assets.len() as u8);
        for a in &self.assets {
            b.extend_from_slice(a);
        }
        b.extend_from_slice(&self.escrow_program_id.0);
        b.extend_from_slice(&self.deployer_fee_bps.to_le_bytes());
        b.extend_from_slice(&self.min_payout.to_le_bytes());
        b.extend_from_slice(&self.max_payout.to_le_bytes());
        b.extend_from_slice(&self.exposure_cap.to_le_bytes());
        b.push(self.timelock_profiles.len() as u8);
        for (d, t0, cw, t2) in &self.timelock_profiles {
            b.push(*d);
            b.extend_from_slice(&t0.to_le_bytes());
            b.extend_from_slice(&cw.to_le_bytes());
            b.extend_from_slice(&t2.to_le_bytes());
        }
        b.push(self.conf_tiers.len() as u8);
        for (p, c) in &self.conf_tiers {
            b.extend_from_slice(&p.to_le_bytes());
            b.extend_from_slice(&c.to_le_bytes());
        }
        b.push(self.pow_bits);
        b.extend_from_slice(&self.sequence.to_le_bytes());
        b.extend_from_slice(&self.expires_at.to_le_bytes());
        b
    }

    pub fn sign(&self, key: &ed25519_dalek::SigningKey) -> Result<Vec<u8>> {
        use ed25519_dalek::Signer;
        if Pubkey(key.verifying_key().to_bytes()) != self.maker_key {
            return Err(err!(Refused, "signing key is not maker_key"));
        }
        let body = self.body();
        let mut msg = ANNOUNCEMENT_TAG.to_vec();
        msg.extend_from_slice(&body);
        let mut out = body;
        out.extend_from_slice(&key.sign(&msg).to_bytes());
        Ok(out)
    }

    /// Verifies a signed announcement against the SDK pins and the clock.
    pub fn verify(bytes: &[u8], escrow_program: &Pubkey, deployer_fee_bps: u16, now_utc: i64) -> Result<Self> {
        if bytes.len() < 64 + 1 {
            return Err(err!(Encoding, "announcement too short"));
        }
        let (body, sig) = bytes.split_at(bytes.len() - 64);
        let a = Self::decode_body(body)?;
        let mut msg = ANNOUNCEMENT_TAG.to_vec();
        msg.extend_from_slice(body);
        VerifyingKey::from_bytes(&a.maker_key.0)
            .map_err(|e| err!(Crypto, "maker key: {e}"))?
            .verify(&msg, &Signature::from_bytes(&sig.try_into().expect("64")))
            .map_err(|_| err!(Crypto, "announcement signature does not verify"))?;
        if a.escrow_program_id != *escrow_program || a.deployer_fee_bps != deployer_fee_bps {
            return Err(err!(Refused, "announcement names another escrow deployment or fee"));
        }
        if a.expires_at <= now_utc {
            return Err(err!(Refused, "announcement expired"));
        }
        Ok(a)
    }

    fn decode_body(b: &[u8]) -> Result<Self> {
        let mut i = 0usize;
        let mut take = |n: usize| -> Result<&[u8]> {
            let s = b.get(i..i + n).ok_or_else(|| err!(Encoding, "announcement truncated"))?;
            i += n;
            Ok(s)
        };
        if take(1)?[0] != 1 {
            return Err(err!(Encoding, "announcement version"));
        }
        let maker_key = Pubkey(take(32)?.try_into().expect("32"));
        let ne = take(1)?[0] as usize;
        let mut endpoints = Vec::new();
        for _ in 0..ne {
            let l = u16::from_le_bytes(take(2)?.try_into().expect("2")) as usize;
            endpoints.push(String::from_utf8(take(l)?.to_vec()).map_err(|_| err!(Encoding, "endpoint utf-8"))?);
        }
        let na = take(1)?[0] as usize;
        let mut assets = Vec::new();
        for _ in 0..na {
            assets.push(take(16)?.try_into().expect("16"));
        }
        let escrow_program_id = Pubkey(take(32)?.try_into().expect("32"));
        let deployer_fee_bps = u16::from_le_bytes(take(2)?.try_into().expect("2"));
        let rd = |s: &[u8]| u64::from_le_bytes(s.try_into().expect("8"));
        let min_payout = rd(take(8)?);
        let max_payout = rd(take(8)?);
        let exposure_cap = rd(take(8)?);
        let np = take(1)?[0] as usize;
        let mut timelock_profiles = Vec::new();
        for _ in 0..np {
            let d = take(1)?[0];
            let r4 = |s: &[u8]| u32::from_le_bytes(s.try_into().expect("4"));
            timelock_profiles.push((d, r4(take(4)?), r4(take(4)?), r4(take(4)?)));
        }
        let nc = take(1)?[0] as usize;
        let mut conf_tiers = Vec::new();
        for _ in 0..nc {
            let p = rd(take(8)?);
            conf_tiers.push((p, u32::from_le_bytes(take(4)?.try_into().expect("4"))));
        }
        let pow_bits = take(1)?[0];
        let sequence = rd(take(8)?);
        let expires_at = rd(take(8)?) as i64;
        if i != b.len() {
            return Err(err!(Encoding, "trailing bytes in announcement"));
        }
        Ok(MakerAnnouncement {
            maker_key,
            endpoints,
            assets,
            escrow_program_id,
            deployer_fee_bps,
            min_payout,
            max_payout,
            exposure_cap,
            timelock_profiles,
            conf_tiers,
            pow_bits,
            sequence,
            expires_at,
        })
    }
}
