// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integer-only pricing, tick snapping, signed `GET /quote/indicative`, and
//! canonical `MakerAnnouncementV1` encoding (`MIRROR_AND_REGISTRY.md` Section 6,
//! `spec/MAKER_API.md` Sections 2-4, `spec/ORACLE_AND_MEMO.md`).

use ed25519_dalek::{Signer, SigningKey};
use parnote_sdk_core::{
    consts::{SDK_CLAIM_WINDOW_FLOOR, SDK_T0_FLOOR, SDK_T0_FLOOR_MAKER_BOB},
    escrow::{AssetChainTag, deployer_fee},
    mirror::registry::MakerAnnouncement,
    solana::pubkey::Pubkey,
    swap::oracle_memo::{
        MAX_SPREAD_BPS, asset_memo_info, realized_price_e8, round_half_even, snap_ask, snap_bid,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    config::MakerConfig,
    error::{HttpErrorCode, MakerError, Result},
    jcs::to_jcs_string,
};

pub const INDICATIVE_QUOTE_DOMAIN: &[u8] = b"parnote-indicative-quote-v1\x00";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapDirection {
    /// Taker sends SOL (Alice), Maker sends ZPH (Bob).
    SolToZph,
    /// Taker sends ZPH (Bob), Maker sends SOL (Alice).
    ZphToSol,
}

impl SwapDirection {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "sol_to_zph" => Ok(SwapDirection::SolToZph),
            "zph_to_sol" => Ok(SwapDirection::ZphToSol),
            other => Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("unsupported direction {other:?}; expected 'sol_to_zph' or 'zph_to_sol'"),
            )),
        }
    }
}

/// Snapshot of upstream reference price (`1e8`-scaled ZPH per 1 SOL, integer-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferenceFeed {
    pub mid_price_e8: u64,
    pub updated_at_utc: i64,
}

/// Computed two-sided tick-snapped quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnappedQuote {
    pub bid_e8: u64,
    pub ask_e8: u64,
    pub price_e8: u64,
    pub payout_amount: u64,
    pub target_amount: u64,
    pub deployer_fee_lamports: u64,
}

/// Computes bid/ask snapped to the `50 bps` tick grid from `feed`, failing
/// closed with `503 PRICE_STALE` when the feed exceeds `cfg.max_feed_age_s`.
pub fn compute_bid_ask(
    cfg: &MakerConfig,
    feed: Option<ReferenceFeed>,
    now_utc: i64,
) -> Result<(u64, u64)> {
    let f = feed.ok_or_else(|| {
        MakerError::http(
            HttpErrorCode::PriceStale,
            "no reference price feed available",
        )
    })?;
    let age = now_utc.saturating_sub(f.updated_at_utc);
    if age < 0 || age > cfg.max_feed_age_s {
        return Err(MakerError::http(
            HttpErrorCode::PriceStale,
            format!(
                "reference feed age {age}s exceeds max_feed_age {}s",
                cfg.max_feed_age_s
            ),
        ));
    }
    let mid = f.mid_price_e8 as u128;
    let hs = cfg.half_spread_bps as u128;
    let raw_bid = ((mid * (10_000 - hs)) / 10_000).max(1) as u64;
    let raw_ask = ((mid * (10_000 + hs)).div_ceil(10_000)).max(raw_bid as u128) as u64;
    let bid_e8 = snap_bid(raw_bid)?;
    let ask_e8 = snap_ask(raw_ask)?;
    if ((ask_e8.saturating_sub(bid_e8)) as u128) * 10_000 > (bid_e8 as u128) * MAX_SPREAD_BPS {
        return Err(MakerError::http(
            HttpErrorCode::PriceStale,
            "snapped spread exceeds 500 bps",
        ));
    }
    Ok((bid_e8, ask_e8))
}

/// Computes integer-only quote amounts for `direction` given `payout_amount`
/// (or `target_amount`), respecting `DEPLOYER_FEE_BPS` and `min/max_payout`.
pub fn price_swap(
    cfg: &MakerConfig,
    feed: Option<ReferenceFeed>,
    now_utc: i64,
    asset_chain_tag: &str,
    direction: SwapDirection,
    payout_amount: Option<u64>,
    target_amount: Option<u64>,
) -> Result<SnappedQuote> {
    if asset_chain_tag != "zephyr:ZPH" {
        return Err(MakerError::http(
            HttpErrorCode::InvalidRequest,
            format!("unsupported asset {asset_chain_tag:?}; only 'zephyr:ZPH' is enabled"),
        ));
    }
    let (_, decimals) = asset_memo_info(asset_chain_tag)?;
    let (bid_e8, ask_e8) = compute_bid_ask(cfg, feed, now_utc)?;
    let side_price_e8 = match direction {
        SwapDirection::SolToZph => bid_e8,
        SwapDirection::ZphToSol => ask_e8,
    };

    let scale = 10u128.pow((17 - decimals) as u32); // 10^5 for ZPH (decimals=12)

    let (payout, target) = match (payout_amount, target_amount) {
        (Some(p), None) => {
            if p < cfg.min_payout_lamports || p > cfg.max_payout_lamports {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    format!(
                        "payout_amount {p} outside [{}..={}]",
                        cfg.min_payout_lamports, cfg.max_payout_lamports
                    ),
                ));
            }
            let df = deployer_fee(p, cfg.deployer_fee_bps)? as u128;
            let sol_twice = (p as u128) * 2 + df;
            // Solve realized_price_e8 ~= side_price_e8:
            // target = round_half_even(side_price_e8 * sol_twice, 2 * scale)
            let t = round_half_even((side_price_e8 as u128) * sol_twice, 2 * scale)?;
            let t_u64 = u64::try_from(t).map_err(|_| {
                MakerError::http(HttpErrorCode::InvalidRequest, "target_amount overflow")
            })?;
            (p, t_u64)
        }
        (None, Some(t)) => {
            if t == 0 {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "target_amount must be > 0",
                ));
            }
            // Approx payout from t * 2 * scale / (side_price_e8 * (2 + bps/10_000))
            let num = (t as u128) * 2 * scale * 10_000;
            let den = (side_price_e8 as u128) * (20_000 + cfg.deployer_fee_bps as u128);
            let p = round_half_even(num, den)?;
            let p_u64 = u64::try_from(p).map_err(|_| {
                MakerError::http(HttpErrorCode::InvalidRequest, "payout_amount overflow")
            })?;
            if p_u64 < cfg.min_payout_lamports || p_u64 > cfg.max_payout_lamports {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    format!(
                        "derived payout_amount {p_u64} outside [{}..={}]",
                        cfg.min_payout_lamports, cfg.max_payout_lamports
                    ),
                ));
            }
            (p_u64, t)
        }
        _ => {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "provide exactly one of payout_amount or target_amount",
            ));
        }
    };

    let df = deployer_fee(payout, cfg.deployer_fee_bps)?;
    let _ = realized_price_e8(target, payout, decimals, cfg.deployer_fee_bps)?;
    Ok(SnappedQuote {
        bid_e8,
        ask_e8,
        price_e8: side_price_e8,
        payout_amount: payout,
        target_amount: target,
        deployer_fee_lamports: df,
    })
}

/// Checks whether a taker's requested `(payout_amount, target_amount)` is still
/// within `cfg.quote_tolerance_bps` of the live side price (`MK-14`).
pub fn check_quote_tolerance(
    cfg: &MakerConfig,
    feed: Option<ReferenceFeed>,
    now_utc: i64,
    direction: SwapDirection,
    payout_amount: u64,
    target_amount: u64,
) -> Result<(u64, u64)> {
    let (bid_e8, ask_e8) = compute_bid_ask(cfg, feed, now_utc)?;
    let realized = realized_price_e8(target_amount, payout_amount, 12, cfg.deployer_fee_bps)?;
    let ref_side = match direction {
        SwapDirection::SolToZph => bid_e8,
        SwapDirection::ZphToSol => ask_e8,
    };
    let diff = realized.abs_diff(ref_side) as u128;
    let max_diff = ((ref_side as u128) * (cfg.quote_tolerance_bps as u128)) / 10_000;
    if diff > max_diff {
        return Err(MakerError::http(
            HttpErrorCode::PriceStale,
            format!(
                "requested realized price {realized} drifted beyond {} bps tolerance from current side {ref_side}",
                cfg.quote_tolerance_bps
            ),
        ));
    }
    Ok((bid_e8, ask_e8))
}

/// Builds and signs `GET /quote/indicative` (`SOL/ZPH` ONLY, zero floats,
/// domain `b"parnote-indicative-quote-v1\x00"`, `env` + `cluster_genesis_hash`
/// bound).
pub fn build_signed_indicative_quote(
    cfg: &MakerConfig,
    maker_sk: &SigningKey,
    feed: Option<ReferenceFeed>,
    now_utc: i64,
) -> Result<Value> {
    let (bid_e8, ask_e8) = compute_bid_ask(cfg, feed, now_utc)?;
    let maker_key_b58 = bs58::encode(maker_sk.verifying_key().to_bytes()).into_string();
    let payload = json!({
        "ask_e8": ask_e8.to_string(),
        "asset": "zephyr:ZPH",
        "bid_e8": bid_e8.to_string(),
        "cluster_genesis_hash": cfg.cluster_genesis_hash,
        "deployer_fee_bps": cfg.deployer_fee_bps,
        "domain": "parnote-indicative-quote-v1",
        "env": cfg.env,
        "escrow_program_id": cfg.escrow_program_id,
        "expires_at": now_utc.saturating_add(60),
        "maker_key": maker_key_b58,
        "max_payout_lamports": cfg.max_payout_lamports.to_string(),
        "min_payout_lamports": cfg.min_payout_lamports.to_string(),
        "timestamp": now_utc,
    });
    let jcs = to_jcs_string(&payload)?;
    let mut preimage = Vec::with_capacity(INDICATIVE_QUOTE_DOMAIN.len() + jcs.len());
    preimage.extend_from_slice(INDICATIVE_QUOTE_DOMAIN);
    preimage.extend_from_slice(jcs.as_bytes());
    let sig = maker_sk.sign(&preimage).to_bytes();
    Ok(json!({
        "payload": payload,
        "signature": hex::encode(sig),
    }))
}

/// Builds and signs a canonical `MakerAnnouncementV1` matching
/// `MIRROR_AND_REGISTRY.md` Section 6.
pub fn build_signed_announcement(
    cfg: &MakerConfig,
    maker_sk: &SigningKey,
    sequence: u64,
    now_utc: i64,
    ttl_s: i64,
) -> Result<(MakerAnnouncement, Vec<u8>)> {
    let escrow_program_id = Pubkey::from_base58(&cfg.escrow_program_id)?;
    let maker_key = Pubkey(maker_sk.verifying_key().to_bytes());
    let max_conf = cfg
        .conf_tiers
        .iter()
        .map(|c| c.confirmations)
        .max()
        .unwrap_or(60);
    let ready_span = max_conf.saturating_mul(240).max(3_600);
    let alice_t0 = SDK_T0_FLOOR as u32;
    let bob_t0 = SDK_T0_FLOOR_MAKER_BOB as u32;
    let cw = SDK_CLAIM_WINDOW_FLOOR;
    let alice_t2 = alice_t0
        .saturating_add(ready_span)
        .saturating_add(cw)
        .saturating_add(7_200);
    let bob_t2 = bob_t0
        .saturating_add(ready_span)
        .saturating_add(cw)
        .saturating_add(7_200);

    let ann = MakerAnnouncement {
        maker_key,
        endpoints: cfg.announced_endpoints.clone(),
        assets: vec![AssetChainTag::new("zephyr:ZPH")?.0],
        escrow_program_id,
        deployer_fee_bps: cfg.deployer_fee_bps,
        min_payout: cfg.min_payout_lamports,
        max_payout: cfg.max_payout_lamports,
        exposure_cap: cfg.exposure_cap_lamports,
        timelock_profiles: vec![(0, alice_t0, cw, alice_t2), (1, bob_t0, cw, bob_t2)],
        conf_tiers: cfg
            .conf_tiers
            .iter()
            .map(|c| (c.max_payout_lamports, c.confirmations))
            .collect(),
        pow_bits: cfg.pow_bits,
        sequence,
        expires_at: now_utc.saturating_add(ttl_s.max(300)),
    };
    let body = ann.body()?;
    let mut preimage = Vec::with_capacity(29 + body.len());
    preimage.extend_from_slice(b"parnote-maker-announcement-v1");
    preimage.extend_from_slice(&body);
    let sig = maker_sk.sign(&preimage).to_bytes();
    let mut wire = body;
    wire.extend_from_slice(&sig);
    Ok((ann, wire))
}
