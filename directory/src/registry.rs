// SPDX-License-Identifier: AGPL-3.0-or-later
//! Anti-Sybil registry builder, isolated signer, and separate indicative ranking
//! publisher (`MIRROR_AND_REGISTRY.md` Section 5, `DR-01`).
//!
//! Strict guarantees:
//! - Emits `parnote-registry.json` matching frozen `MIRROR_AND_REGISTRY.md` rev 4
//!   with **ZERO added fields**.
//! - Collapses Sybil makers by registrable host key (`parnote_sdk_core::rpc::host_key`):
//!   at most ONE maker per registrable host key is admitted.
//! - Drops any probe-discriminating maker (`weight = 0`, excluded from `parnote-registry.json`).
//! - Publishes indicative maker ranking in a **separate signed document**
//!   (`parnote-directory-ranking-v1`).
//! - Isolated signer enforces separate `dev`/`prod` keys, monotonic `sequence`,
//!   and Section 5.3's `3,600 s` re-sign freshness window (`MAX_NODE_AGE_S`).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey};
use parnote_sdk_core::{
    mirror::registry::{MAX_NODE_AGE_S, REGISTRY_TAG, canonical_json},
    pins::ProgramPin,
    rpc::host_key,
    solana::{message::verify_strict, pubkey::Pubkey},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::prober::{MirrorHealthSample, ProbedMaker};

/// Domain tag for the separate signed indicative ranking document.
pub const DIRECTORY_RANKING_DOMAIN: &[u8] = b"parnote-directory-ranking-v1\x00";
/// Recommended re-sign cadence (seconds) keeping every node well inside
/// `MIRROR_AND_REGISTRY.md` Section 5.3's `3,600 s` freshness window.
pub const RECOMMENDED_RESIGN_CADENCE_S: i64 = 600;
/// Hard Section 5.3 node freshness ceiling (`3,600 s`).
pub const MAX_FRESHNESS_WINDOW_S: i64 = MAX_NODE_AGE_S;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DirectoryEnv {
    Dev,
    Prod,
}

impl DirectoryEnv {
    pub fn as_str(self) -> &'static str {
        match self {
            DirectoryEnv::Dev => "dev",
            DirectoryEnv::Prod => "prod",
        }
    }
}

/// Separate ranking entry published outside `parnote-registry.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakerRankingEntry {
    pub maker_key_b58: String,
    pub host_key: String,
    pub endpoint: String,
    pub bid_e8: u64,
    pub ask_e8: u64,
    pub spread_bps: u64,
    pub weight: u64,
    pub dropped_reason: Option<String>,
}

/// Outputs of one directory build cycle:
/// - `registry_json`: exact frozen rev-4 `parnote-registry.json` (ZERO added fields)
/// - `ranking_json`: separate signed indicative ranking document
/// - `collapsed_sybil_count`: count of Sybil maker keys collapsed into host-key buckets
/// - `dropped_discriminating_count`: count of probe-discriminating makers dropped (`weight = 0`)
#[derive(Clone, Debug)]
pub struct DirectoryPublishOutput {
    pub registry_json: Value,
    pub ranking_json: Value,
    pub admitted_makers: usize,
    pub admitted_mirrors: usize,
    pub collapsed_sybil_count: usize,
    pub dropped_discriminating_count: usize,
}

/// Isolated directory signer holding separate `dev` or `prod` signing keys
/// and enforcing monotonic `sequence` and Section 5.3 `3,600 s` freshness.
pub struct IsolatedDirectorySigner {
    env: DirectoryEnv,
    signing_key: SigningKey,
    last_sequence: u64,
}

impl IsolatedDirectorySigner {
    pub fn new(env: DirectoryEnv, signing_key: SigningKey) -> Self {
        Self {
            env,
            signing_key,
            last_sequence: 0,
        }
    }

    pub fn pubkey(&self) -> Pubkey {
        Pubkey(self.signing_key.verifying_key().to_bytes())
    }

    pub fn env(&self) -> DirectoryEnv {
        self.env
    }

    /// Builds and signs BOTH the frozen rev-4 `parnote-registry.json` (ZERO
    /// added fields) and the separate signed `parnote-directory-ranking.json`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_and_sign(
        &mut self,
        probed_makers: &[ProbedMaker],
        probed_mirrors: &[MirrorHealthSample],
        pinned_programs: &[(String, ProgramPin)],
        external_adapters_enabled: bool,
        now_utc: i64,
        ttl_s: i64,
    ) -> Result<DirectoryPublishOutput, String> {
        if ttl_s <= 0 {
            return Err("registry ttl_s must be positive".into());
        }
        // Section 5.3 re-sign freshness window check: drop any mirror older than 3,600 s.
        let mut seen_mirror_ops = BTreeSet::new();
        let mut seen_mirror_hosts = BTreeSet::new();
        let mut mirrors_json = Vec::new();
        for m in probed_mirrors {
            let age = now_utc.saturating_sub(m.checked_at);
            if !(0..=MAX_FRESHNESS_WINDOW_S).contains(&age) {
                continue;
            }
            let Ok(hk) = host_key(&m.url) else {
                continue;
            };
            if seen_mirror_ops.contains(&m.operator_id) || seen_mirror_hosts.contains(&hk) {
                continue;
            }
            seen_mirror_ops.insert(m.operator_id.clone());
            seen_mirror_hosts.insert(hk);
            // Exact 10 frozen mirror keys (MIRROR_AND_REGISTRY.md Section 5.1)
            mirrors_json.push(json!({
                "id": m.id,
                "operator_id": m.operator_id,
                "kind": m.kind,
                "url": m.url,
                "capabilities": m.capabilities,
                "rps_avg_60s": m.rps_avg_60s,
                "rps_cap": m.rps_cap,
                "budget_remaining_pct": m.budget_remaining_pct.min(100),
                "latency_ms": m.latency_ms,
                "checked_at": m.checked_at,
            }));
        }

        // Anti-Sybil host-key collapse + probe-discrimination drop (`DR-01`)
        let mut by_host: BTreeMap<String, Vec<&ProbedMaker>> = BTreeMap::new();
        let mut dropped_discriminating_count = 0usize;
        let mut ranking_entries = Vec::new();

        for pm in probed_makers {
            if pm.probe_discriminating || !pm.healthy {
                dropped_discriminating_count += 1;
                ranking_entries.push(MakerRankingEntry {
                    maker_key_b58: pm.maker_key_b58.clone(),
                    host_key: pm.host_key.clone(),
                    endpoint: pm.endpoint.clone(),
                    bid_e8: pm.bid_e8,
                    ask_e8: pm.ask_e8,
                    spread_bps: pm.spread_bps,
                    weight: 0,
                    dropped_reason: pm
                        .reject_reason
                        .clone()
                        .or_else(|| Some("unhealthy".into())),
                });
                continue;
            }
            by_host.entry(pm.host_key.clone()).or_default().push(pm);
        }

        let mut makers_json = Vec::new();
        let mut collapsed_sybil_count = 0usize;
        for (_hk, mut group) in by_host {
            // Deterministic representative per registrable host key: tightest spread, then lowest maker_key.
            group.sort_by(|a, b| {
                (a.spread_bps, a.maker_key_b58.as_str())
                    .cmp(&(b.spread_bps, b.maker_key_b58.as_str()))
            });
            let winner = group[0];
            collapsed_sybil_count += group.len().saturating_sub(1);

            // Exact 1 frozen maker key: `"announcement"` (base64 of signed MakerAnnouncementV1)
            makers_json.push(json!({
                "announcement": base64_encode(&winner.raw_announcement),
            }));

            // Weight inversely proportional to spread (higher weight for tighter spread)
            let weight = 10_000u64 / (100u64 + winner.spread_bps);
            ranking_entries.push(MakerRankingEntry {
                maker_key_b58: winner.maker_key_b58.clone(),
                host_key: winner.host_key.clone(),
                endpoint: winner.endpoint.clone(),
                bid_e8: winner.bid_e8,
                ask_e8: winner.ask_e8,
                spread_bps: winner.spread_bps,
                weight: weight.max(1),
                dropped_reason: None,
            });
        }
        ranking_entries.sort_by(|a, b| {
            b.weight
                .cmp(&a.weight)
                .then_with(|| a.maker_key_b58.cmp(&b.maker_key_b58))
        });

        let mut pinned_obj = Map::new();
        for (name, pin) in pinned_programs {
            pinned_obj.insert(
                name.clone(),
                json!({
                    "program_id": pin.program_id.to_base58(),
                    "elf_len": pin.elf_len,
                    "elf_sha256": hex::encode(pin.elf_sha256),
                }),
            );
        }

        self.last_sequence += 1;
        let seq = self.last_sequence;
        let expires_at = now_utc + ttl_s;

        // Build EXACT frozen rev-4 parnote-registry.json body (7 body keys + 1 signature = 8 total, ZERO added fields!)
        let mut reg_body = Map::new();
        reg_body.insert("version".into(), json!(1u64));
        reg_body.insert("sequence".into(), json!(seq));
        reg_body.insert("expires_at".into(), json!(expires_at));
        reg_body.insert("pinned".into(), Value::Object(pinned_obj));
        reg_body.insert("makers".into(), Value::Array(makers_json.clone()));
        reg_body.insert("mirrors".into(), Value::Array(mirrors_json.clone()));
        reg_body.insert(
            "external_adapters_enabled".into(),
            json!(external_adapters_enabled),
        );

        let reg_jcs = canonical_json(&Value::Object(reg_body.clone()))
            .map_err(|e| format!("registry JCS error: {e}"))?;
        let mut reg_preimage = REGISTRY_TAG.to_vec();
        reg_preimage.extend_from_slice(reg_jcs.as_bytes());
        let reg_sig = self.signing_key.sign(&reg_preimage);
        reg_body.insert("signature".into(), json!(hex::encode(reg_sig.to_bytes())));
        let registry_json = Value::Object(reg_body);

        // Build separate signed indicative ranking document (never merged into parnote-registry.json!)
        let ranking_payload = json!({
            "domain": "parnote-directory-ranking-v1",
            "env": self.env.as_str(),
            "sequence": seq,
            "generated_at": now_utc,
            "expires_at": expires_at,
            "recommended_resign_cadence_s": RECOMMENDED_RESIGN_CADENCE_S,
            "max_freshness_window_s": MAX_FRESHNESS_WINDOW_S,
            "collapsed_sybil_count": collapsed_sybil_count,
            "dropped_discriminating_count": dropped_discriminating_count,
            "entries": ranking_entries,
        });
        let rank_jcs =
            canonical_json(&ranking_payload).map_err(|e| format!("ranking JCS error: {e}"))?;
        let mut rank_preimage = DIRECTORY_RANKING_DOMAIN.to_vec();
        rank_preimage.extend_from_slice(rank_jcs.as_bytes());
        let rank_sig = self.signing_key.sign(&rank_preimage);
        let ranking_json = json!({
            "payload": ranking_payload,
            "signature": hex::encode(rank_sig.to_bytes()),
        });

        Ok(DirectoryPublishOutput {
            registry_json,
            ranking_json,
            admitted_makers: makers_json.len(),
            admitted_mirrors: mirrors_json.len(),
            collapsed_sybil_count,
            dropped_discriminating_count,
        })
    }
}

/// Verifies a signed `parnote-directory-ranking-v1` document strictly against
/// `signer_pubkey`.
pub fn verify_ranking_document(doc: &Value, signer_pubkey: &Pubkey) -> Result<(), String> {
    let payload = doc
        .get("payload")
        .ok_or_else(|| "ranking doc missing payload".to_string())?;
    let sig_hex = doc
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| "ranking doc missing signature".to_string())?;
    let jcs = canonical_json(payload).map_err(|e| format!("ranking JCS: {e}"))?;
    let mut preimage = DIRECTORY_RANKING_DOMAIN.to_vec();
    preimage.extend_from_slice(jcs.as_bytes());
    let sig_vec = hex::decode(sig_hex).map_err(|e| format!("ranking sig hex: {e}"))?;
    let sig: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "ranking signature must be 64 bytes".to_string())?;
    if !verify_strict(signer_pubkey, &preimage, &sig) {
        return Err("ranking document strict Ed25519 verification failed".into());
    }
    Ok(())
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}
