// SPDX-License-Identifier: AGPL-3.0-or-later
//! Active prober for makers and community mirrors.
//!
//! Maker probes:
//! - `GET /announcement`: verifies signed `MakerAnnouncementV1` against SDK pins
//! - `GET /quote/indicative`: verifies strict Ed25519 signature over integer-only JCS
//! - `POST /swap/init?probe=1`: dry-run liveness probe consuming zero key indices
//! - Dual-identity anti-discrimination check: compares directory probe response
//!   against an independent anonymous client probe; any maker that discriminates
//!   between probes and normal clients is immediately marked `probe_discriminating = true`
//!   and dropped (`weight = 0`).
//!
//! Mirror probes:
//! - `GET /health`: verifies `sync_accumulator` parity against on-chain `PoolState`.

use parnote_sdk_core::{
    mirror::registry::{MakerAnnouncement, canonical_json},
    rpc::{host_key, validate_endpoint_url},
    solana::{message::verify_strict, pubkey::Pubkey},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const INDICATIVE_QUOTE_DOMAIN: &[u8] = b"parnote-indicative-quote-v1\x00";
/// Maximum allowed discrepancy (in bps) between directory-probe quote and
/// anonymous-probe quote before flagging a maker as probe-discriminating.
pub const MAX_PROBE_DISCRIMINATION_BPS: u64 = 50;

/// Probe transport abstraction (allows deterministic testing and live HTTP).
pub trait DirectoryProbeTransport {
    /// `GET <endpoint>/announcement` -> raw signed `MakerAnnouncementV1` bytes.
    fn get_announcement(&self, endpoint: &str, anonymous: bool) -> Result<Vec<u8>, String>;
    /// `GET <endpoint>/quote/indicative` -> parsed JSON document `{payload, signature}`.
    fn get_indicative_quote(&self, endpoint: &str, anonymous: bool) -> Result<Value, String>;
    /// `POST <endpoint>/swap/init?probe=1` -> true iff dry-run probe succeeded without error.
    fn post_dry_run_probe(&self, endpoint: &str, anonymous: bool) -> Result<bool, String>;
    /// `GET <mirror_url>/health` -> mirror health snapshot including `sync_accumulator`.
    fn get_mirror_health(&self, mirror_url: &str) -> Result<MirrorHealthSample, String>;
}

/// Live HTTP transport using `ureq`.
pub struct UreqDirectoryTransport;

impl DirectoryProbeTransport for UreqDirectoryTransport {
    fn get_announcement(&self, endpoint: &str, anonymous: bool) -> Result<Vec<u8>, String> {
        let url = format!("{}/announcement", endpoint.trim_end_matches('/'));
        let ua = if anonymous {
            "Mozilla/5.0"
        } else {
            "parnote-directory/3.0"
        };
        let v: Value = ureq::get(&url)
            .set("User-Agent", ua)
            .call()
            .map_err(|e| format!("GET {url}: {e}"))?
            .into_json()
            .map_err(|e| format!("parse {url}: {e}"))?;
        let hex_str = v
            .get("announcement_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing announcement_hex".to_string())?;
        hex::decode(hex_str).map_err(|e| format!("bad announcement_hex: {e}"))
    }

    fn get_indicative_quote(&self, endpoint: &str, anonymous: bool) -> Result<Value, String> {
        let url = format!("{}/quote/indicative", endpoint.trim_end_matches('/'));
        let ua = if anonymous {
            "Mozilla/5.0"
        } else {
            "parnote-directory/3.0"
        };
        ureq::get(&url)
            .set("User-Agent", ua)
            .call()
            .map_err(|e| format!("GET {url}: {e}"))?
            .into_json()
            .map_err(|e| format!("parse {url}: {e}"))
    }

    fn post_dry_run_probe(&self, endpoint: &str, anonymous: bool) -> Result<bool, String> {
        let url = format!("{}/swap/init?probe=1", endpoint.trim_end_matches('/'));
        let ua = if anonymous {
            "Mozilla/5.0"
        } else {
            "parnote-directory/3.0"
        };
        let v: Value = ureq::post(&url)
            .set("User-Agent", ua)
            .send_bytes(b"{}")
            .map_err(|e| format!("POST {url}: {e}"))?
            .into_json()
            .map_err(|e| format!("parse {url}: {e}"))?;
        Ok(v.get("probe").and_then(Value::as_bool) == Some(true))
    }

    fn get_mirror_health(&self, mirror_url: &str) -> Result<MirrorHealthSample, String> {
        let url = format!("{}/health", mirror_url.trim_end_matches('/'));
        ureq::get(&url)
            .call()
            .map_err(|e| format!("GET {url}: {e}"))?
            .into_json()
            .map_err(|e| format!("parse {url}: {e}"))
    }
}

/// Verified outcome of probing one candidate maker endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbedMaker {
    pub endpoint: String,
    pub host_key: String,
    pub maker_key_b58: String,
    pub raw_announcement: Vec<u8>,
    pub announcement: MakerAnnouncement,
    pub bid_e8: u64,
    pub ask_e8: u64,
    pub spread_bps: u64,
    pub probe_discriminating: bool,
    pub healthy: bool,
    pub reject_reason: Option<String>,
}

/// Health response returned by a community mirror (`GET /health`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorHealthSample {
    pub id: String,
    pub operator_id: String,
    pub kind: String,
    pub url: String,
    pub capabilities: Vec<String>,
    pub rps_avg_60s: u32,
    pub rps_cap: u32,
    pub budget_remaining_pct: u8,
    pub latency_ms: u32,
    pub checked_at: i64,
    /// Hex-encoded 32-byte `sync_accumulator` reported by the mirror.
    pub sync_accumulator_hex: String,
}

/// Verifies a signed `GET /quote/indicative` JSON document strictly against
/// `maker_key` using integer-only JCS and RFC 8032 strict Ed25519.
pub fn verify_indicative_quote(doc: &Value, maker_key: &Pubkey) -> Result<(u64, u64), String> {
    let payload = doc
        .get("payload")
        .ok_or_else(|| "indicative quote missing payload".to_string())?;
    let sig_hex = doc
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| "indicative quote missing signature".to_string())?;
    let jcs = canonical_json(payload).map_err(|e| format!("indicative quote JCS: {e}"))?;
    let mut preimage = Vec::with_capacity(INDICATIVE_QUOTE_DOMAIN.len() + jcs.len());
    preimage.extend_from_slice(INDICATIVE_QUOTE_DOMAIN);
    preimage.extend_from_slice(jcs.as_bytes());
    let sig_vec = hex::decode(sig_hex).map_err(|e| format!("indicative quote sig hex: {e}"))?;
    let sig: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "indicative quote signature must be 64 bytes".to_string())?;
    if !verify_strict(maker_key, &preimage, &sig) {
        return Err("indicative quote Ed25519 strict verification failed".into());
    }
    let bid_e8 = parse_u64_str_or_num(payload.get("bid_e8"))
        .ok_or_else(|| "indicative quote missing bid_e8".to_string())?;
    let ask_e8 = parse_u64_str_or_num(payload.get("ask_e8"))
        .ok_or_else(|| "indicative quote missing ask_e8".to_string())?;
    if bid_e8 == 0 || ask_e8 < bid_e8 {
        return Err("indicative quote invalid bid/ask".into());
    }
    Ok((bid_e8, ask_e8))
}

fn parse_u64_str_or_num(v: Option<&Value>) -> Option<u64> {
    let v = v?;
    if let Some(u) = v.as_u64() {
        Some(u)
    } else {
        v.as_str()?.parse::<u64>().ok()
    }
}

fn bps_diff(a: u64, b: u64) -> u64 {
    let lo = a.min(b);
    let hi = a.max(b);
    if lo == 0 {
        return 10_000;
    }
    (((hi - lo) as u128) * 10_000 / (lo as u128)).min(u64::MAX as u128) as u64
}

/// Probes one candidate maker endpoint using both a directory probe identity
/// and an anonymous client identity to catch probe discrimination (`DR-01`).
pub fn probe_maker(
    transport: &dyn DirectoryProbeTransport,
    endpoint: &str,
    escrow_program: &Pubkey,
    deployer_fee_bps: u16,
    now_utc: i64,
    allow_private_urls: bool,
) -> Result<ProbedMaker, String> {
    validate_endpoint_url(endpoint, allow_private_urls)
        .map_err(|e| format!("invalid maker endpoint '{endpoint}': {e}"))?;
    let hk = host_key(endpoint).map_err(|e| format!("host_key('{endpoint}'): {e}"))?;

    // 1. Directory probe announcement + quote + dry-run init?probe=1
    let raw_dir = transport.get_announcement(endpoint, false)?;
    let ann_dir = MakerAnnouncement::verify_with(
        &raw_dir,
        escrow_program,
        deployer_fee_bps,
        now_utc,
        allow_private_urls,
    )
    .map_err(|e| format!("announcement verify failed: {e}"))?;

    let q_dir = transport.get_indicative_quote(endpoint, false)?;
    let (bid_dir, ask_dir) = verify_indicative_quote(&q_dir, &ann_dir.maker_key)?;
    let dry_dir = transport.post_dry_run_probe(endpoint, false)?;
    if !dry_dir {
        return Err("POST /swap/init?probe=1 did not acknowledge probe=true".into());
    }

    // 2. Anonymous probe anti-discrimination cross-check!
    let mut discriminating = false;
    let mut reject_reason = None;

    match (
        transport.get_announcement(endpoint, true),
        transport.get_indicative_quote(endpoint, true),
        transport.post_dry_run_probe(endpoint, true),
    ) {
        (Ok(raw_anon), Ok(q_anon), Ok(true)) => {
            if raw_anon != raw_dir {
                discriminating = true;
                reject_reason =
                    Some("probe discrimination: announcement differs for anonymous client".into());
            } else if let Ok((bid_anon, ask_anon)) =
                verify_indicative_quote(&q_anon, &ann_dir.maker_key)
            {
                if bps_diff(bid_dir, bid_anon) > MAX_PROBE_DISCRIMINATION_BPS
                    || bps_diff(ask_dir, ask_anon) > MAX_PROBE_DISCRIMINATION_BPS
                {
                    discriminating = true;
                    reject_reason = Some(format!(
                        "probe discrimination: quote differs between directory ({bid_dir}/{ask_dir}) and anonymous ({bid_anon}/{ask_anon})"
                    ));
                }
            } else {
                discriminating = true;
                reject_reason =
                    Some("probe discrimination: invalid quote for anonymous client".into());
            }
        }
        _ => {
            discriminating = true;
            reject_reason =
                Some("probe discrimination: maker failed or refused anonymous client probe".into());
        }
    }

    let spread_bps = (((ask_dir - bid_dir) as u128) * 10_000 / (bid_dir as u128)) as u64;

    Ok(ProbedMaker {
        endpoint: endpoint.to_string(),
        host_key: hk,
        maker_key_b58: ann_dir.maker_key.to_base58(),
        raw_announcement: raw_dir,
        announcement: ann_dir,
        bid_e8: bid_dir,
        ask_e8: ask_dir,
        spread_bps,
        probe_discriminating: discriminating,
        healthy: !discriminating,
        reject_reason,
    })
}

/// Probes a community mirror and verifies its `sync_accumulator` matches the
/// on-chain `PoolState.sync_accumulator` byte-for-byte.
pub fn probe_mirror(
    transport: &dyn DirectoryProbeTransport,
    mirror_url: &str,
    expected_pool_sync_accumulator: &[u8; 32],
    allow_private_urls: bool,
) -> Result<MirrorHealthSample, String> {
    validate_endpoint_url(mirror_url, allow_private_urls)
        .map_err(|e| format!("invalid mirror url '{mirror_url}': {e}"))?;
    let mut sample = transport.get_mirror_health(mirror_url)?;
    validate_endpoint_url(&sample.url, allow_private_urls)
        .map_err(|e| format!("invalid reported mirror url '{}': {e}", sample.url))?;
    let reported = hex::decode(&sample.sync_accumulator_hex)
        .map_err(|e| format!("bad mirror sync_accumulator_hex: {e}"))?;
    if reported.as_slice() != expected_pool_sync_accumulator {
        return Err(format!(
            "mirror '{}' sync_accumulator mismatch against on-chain PoolState",
            sample.id
        ));
    }
    // Section 5.3: strip scarce/user-only capabilities (`quorum`, `gpa`, `private`).
    sample
        .capabilities
        .retain(|c| c != "quorum" && c != "gpa" && c != "private");
    Ok(sample)
}
