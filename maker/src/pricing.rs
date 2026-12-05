// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integer-only pricing, tick snapping, signed `GET /quote/indicative`, and
//! canonical `MakerAnnouncementV1` encoding (`MIRROR_AND_REGISTRY.md` Section 6,
//! `spec/MAKER_API.md` Sections 2-4, `spec/ORACLE_AND_MEMO.md`).

use ed25519_dalek::{Signer, SigningKey};
use parnote_sdk_core::{
    consts::{SDK_CLAIM_WINDOW_FLOOR, SDK_T0_FLOOR, SDK_T0_FLOOR_MAKER_BOB},
    escrow::{AssetChainTag, deployer_fee},
    mirror::registry::MakerAnnouncement,
    solana::{message::verify_strict, pubkey::Pubkey},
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
pub const MAKER_QUOTE_DOMAIN: &[u8] = b"parnote-maker-quote-v1\x00";

/// Maker-signed quote echo sent back on `POST /swap/init` (`M2-P1-07`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedQuoteEcho {
    pub quote_id: String,
    pub direction: String,
    pub asset: String,
    pub bid_e8: String,
    pub ask_e8: String,
    pub price_e8: String,
    pub payout_amount: String,
    pub target_amount: String,
    pub expires_at: i64,
    pub signature_hex: String,
}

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

    pub fn as_str(self) -> &'static str {
        match self {
            SwapDirection::SolToZph => "sol_to_zph",
            SwapDirection::ZphToSol => "zph_to_sol",
        }
    }
}

/// Snapshot of upstream reference price (`1e8`-scaled ZPH per 1 SOL, integer-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferenceFeed {
    pub mid_price_e8: u64,
    pub updated_at_utc: i64,
}

/// Consecutive, mutually consistent over-cap samples that confirm a genuine
/// reference price regime shift (`W-20`).
pub const FEED_REGIME_CONFIRM_SAMPLES: u8 = 3;
/// Maximum distance of a sample from the pending regime-shift candidate, in
/// `bps` of the candidate, for the sample to count as consistent (`W-20`).
pub const FEED_REGIME_CONSISTENCY_BPS: u64 = 200;

/// A pending regime-shift candidate: an in-band sample that exceeded the
/// single-sample jump cap, plus the number of consecutive consistent samples
/// seen so far (`W-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingRegimeShift {
    pub candidate_e8: u64,
    pub count: u8,
    pub first_seen_utc: i64,
}

/// How an accepted reference sample was accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedUpdate {
    /// Within the single-sample jump cap (or the previous sample is old).
    Accepted,
    /// Over the jump cap, but confirmed by `samples` consecutive consistent
    /// samples (`W-20`).
    RegimeShiftConfirmed {
        from_e8: u64,
        to_e8: u64,
        samples: u8,
        first_seen_utc: i64,
    },
}

/// Result of [`apply_reference_feed_sample`]: the accepted feed (or the
/// rejection) and the regime-shift candidate to carry into the next sample.
#[derive(Debug)]
pub struct FeedStep {
    pub result: Result<(ReferenceFeed, FeedUpdate)>,
    pub pending: Option<PendingRegimeShift>,
}

/// Outcome of the bounds and jump checks on one sample.
enum SampleCheck {
    /// Passes every check.
    Within,
    /// Passes the hard checks but exceeds the single-sample jump cap.
    Jump { from_e8: u64, msg: String },
}

fn check_reference_sample(
    cfg: &MakerConfig,
    prev: Option<ReferenceFeed>,
    mid_price_e8: u64,
    updated_at_utc: i64,
) -> Result<SampleCheck> {
    if mid_price_e8 == 0
        || mid_price_e8 < cfg.min_reference_price_e8
        || mid_price_e8 > cfg.max_reference_price_e8
    {
        return Err(MakerError::http(
            HttpErrorCode::PriceStale,
            format!(
                "reference feed mid_price_e8={mid_price_e8} outside sanity band [{}..={}]",
                cfg.min_reference_price_e8, cfg.max_reference_price_e8
            ),
        ));
    }
    if updated_at_utc <= 0 {
        return Err(MakerError::http(
            HttpErrorCode::PriceStale,
            "reference feed timestamp must be positive",
        ));
    }
    if let Some(p) = prev {
        if updated_at_utc < p.updated_at_utc {
            return Err(MakerError::http(
                HttpErrorCode::PriceStale,
                "reference feed timestamp regressed",
            ));
        }
        // Check single-sample jump when previous sample is recent (<= 600 s).
        if updated_at_utc.saturating_sub(p.updated_at_utc) <= 600 && p.mid_price_e8 > 0 {
            let diff = mid_price_e8.abs_diff(p.mid_price_e8) as u128;
            let jump_num = diff
                .checked_mul(10_000)
                .ok_or_else(|| MakerError::http(HttpErrorCode::PriceStale, "jump overflow"))?;
            let max_num = (p.mid_price_e8 as u128)
                .checked_mul(cfg.max_feed_jump_bps as u128)
                .ok_or_else(|| MakerError::http(HttpErrorCode::PriceStale, "jump cap overflow"))?;
            if jump_num > max_num {
                return Ok(SampleCheck::Jump {
                    from_e8: p.mid_price_e8,
                    msg: format!(
                        "reference feed single-sample jump from {} to {} exceeds {} bps",
                        p.mid_price_e8, mid_price_e8, cfg.max_feed_jump_bps
                    ),
                });
            }
        }
    }
    Ok(SampleCheck::Within)
}

/// Validates a new reference price sample against bounds and jump guards (`M2-P2-09`).
///
/// Stateless: every over-cap sample is rejected. The live daemon uses
/// [`apply_reference_feed_sample`], which also confirms sustained regime shifts.
pub fn validate_reference_feed_update(
    cfg: &MakerConfig,
    prev: Option<ReferenceFeed>,
    mid_price_e8: u64,
    updated_at_utc: i64,
) -> Result<ReferenceFeed> {
    match check_reference_sample(cfg, prev, mid_price_e8, updated_at_utc)? {
        SampleCheck::Within => Ok(ReferenceFeed {
            mid_price_e8,
            updated_at_utc,
        }),
        SampleCheck::Jump { msg, .. } => Err(MakerError::http(HttpErrorCode::PriceStale, msg)),
    }
}

/// `true` when `x` lies within `bps` of `anchor` (`|x - anchor| <= anchor * bps / 10_000`).
fn within_bps(x: u64, anchor: u64, bps: u64) -> bool {
    (x.abs_diff(anchor) as u128) * 10_000 <= (anchor as u128) * (bps as u128)
}

/// Applies one reference sample with single-sample spike protection and
/// consecutive-sample regime-shift confirmation (`M2-P2-09`, `W-20`).
///
/// - A sample that fails the sanity band or timestamp checks is rejected and
///   clears any pending candidate.
/// - A sample within the jump cap of the last accepted price is accepted and
///   clears any pending candidate.
/// - A sample over the jump cap is rejected and becomes (or extends) the
///   pending candidate. It extends the candidate only when it lies within
///   [`FEED_REGIME_CONSISTENCY_BPS`] of it; otherwise it replaces it with a
///   fresh count of 1. The [`FEED_REGIME_CONFIRM_SAMPLES`]-th consecutive
///   consistent sample is accepted as the new price.
///
/// One or two outlier samples therefore never move the price, and an
/// oscillating or wildly noisy feed never confirms, but a genuine sustained
/// move larger than the cap can no longer latch the maker in `PRICE_STALE`.
pub fn apply_reference_feed_sample(
    cfg: &MakerConfig,
    prev: Option<ReferenceFeed>,
    pending: Option<PendingRegimeShift>,
    mid_price_e8: u64,
    updated_at_utc: i64,
) -> FeedStep {
    let feed = ReferenceFeed {
        mid_price_e8,
        updated_at_utc,
    };
    match check_reference_sample(cfg, prev, mid_price_e8, updated_at_utc) {
        Err(e) => FeedStep {
            result: Err(e),
            pending: None,
        },
        Ok(SampleCheck::Within) => FeedStep {
            result: Ok((feed, FeedUpdate::Accepted)),
            pending: None,
        },
        Ok(SampleCheck::Jump { from_e8, msg }) => {
            let next = match pending {
                Some(p)
                    if within_bps(mid_price_e8, p.candidate_e8, FEED_REGIME_CONSISTENCY_BPS) =>
                {
                    PendingRegimeShift {
                        count: p.count.saturating_add(1),
                        ..p
                    }
                }
                _ => PendingRegimeShift {
                    candidate_e8: mid_price_e8,
                    count: 1,
                    first_seen_utc: updated_at_utc,
                },
            };
            if next.count >= FEED_REGIME_CONFIRM_SAMPLES {
                FeedStep {
                    result: Ok((
                        feed,
                        FeedUpdate::RegimeShiftConfirmed {
                            from_e8,
                            to_e8: mid_price_e8,
                            samples: next.count,
                            first_seen_utc: next.first_seen_utc,
                        },
                    )),
                    pending: None,
                }
            } else {
                FeedStep {
                    result: Err(MakerError::http(
                        HttpErrorCode::PriceStale,
                        format!(
                            "{msg} (regime-shift candidate {} sample {}/{})",
                            next.candidate_e8, next.count, FEED_REGIME_CONFIRM_SAMPLES
                        ),
                    )),
                    pending: Some(next),
                }
            }
        }
    }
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
    if f.mid_price_e8 == 0
        || f.mid_price_e8 < cfg.min_reference_price_e8
        || f.mid_price_e8 > cfg.max_reference_price_e8
    {
        return Err(MakerError::http(
            HttpErrorCode::PriceStale,
            "reference feed mid price out of sanity bounds",
        ));
    }
    let age = now_utc.checked_sub(f.updated_at_utc).ok_or_else(|| {
        MakerError::http(
            HttpErrorCode::PriceStale,
            "reference feed timestamp overflow",
        )
    })?;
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
    let bid_num = mid
        .checked_mul(10_000u128.saturating_sub(hs))
        .ok_or_else(|| MakerError::http(HttpErrorCode::PriceStale, "bid math overflow"))?;
    let ask_num = mid
        .checked_mul(10_000u128 + hs)
        .ok_or_else(|| MakerError::http(HttpErrorCode::PriceStale, "ask math overflow"))?;
    let raw_bid = u64::try_from((bid_num / 10_000).max(1))
        .map_err(|_| MakerError::http(HttpErrorCode::PriceStale, "bid u64 overflow"))?;
    let raw_ask = u64::try_from(ask_num.div_ceil(10_000).max(raw_bid as u128))
        .map_err(|_| MakerError::http(HttpErrorCode::PriceStale, "ask u64 overflow"))?;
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
            let sol_twice = (p as u128)
                .checked_mul(2)
                .and_then(|v| v.checked_add(df))
                .ok_or_else(|| {
                    MakerError::http(HttpErrorCode::InvalidRequest, "sol_twice overflow")
                })?;
            let num = (side_price_e8 as u128)
                .checked_mul(sol_twice)
                .ok_or_else(|| {
                    MakerError::http(HttpErrorCode::InvalidRequest, "target numerator overflow")
                })?;
            let t = round_half_even(num, 2 * scale)?;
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
            let num = (t as u128).checked_mul(2 * scale * 10_000).ok_or_else(|| {
                MakerError::http(HttpErrorCode::InvalidRequest, "payout numerator overflow")
            })?;
            let den = (side_price_e8 as u128)
                .checked_mul(20_000 + cfg.deployer_fee_bps as u128)
                .ok_or_else(|| {
                    MakerError::http(HttpErrorCode::InvalidRequest, "payout denominator overflow")
                })?;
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

#[allow(clippy::too_many_arguments)]
fn signed_quote_preimage(
    cfg: &MakerConfig,
    maker_key_b58: &str,
    quote_id: &str,
    direction: &str,
    asset: &str,
    bid_e8: &str,
    ask_e8: &str,
    price_e8: &str,
    payout_amount: &str,
    target_amount: &str,
    expires_at: i64,
) -> Result<Vec<u8>> {
    let payload = json!({
        "ask_e8": ask_e8,
        "asset": asset,
        "bid_e8": bid_e8,
        "cluster_genesis_hash": cfg.cluster_genesis_hash,
        "deployer_fee_bps": cfg.deployer_fee_bps,
        "direction": direction,
        "env": cfg.env,
        "escrow_program_id": cfg.escrow_program_id,
        "expires_at": expires_at,
        "maker_key": maker_key_b58,
        "payout_amount": payout_amount,
        "price_e8": price_e8,
        "quote_id": quote_id,
        "target_amount": target_amount,
    });
    let jcs = to_jcs_string(&payload)?;
    let mut preimage = Vec::with_capacity(MAKER_QUOTE_DOMAIN.len() + jcs.len());
    preimage.extend_from_slice(MAKER_QUOTE_DOMAIN);
    preimage.extend_from_slice(jcs.as_bytes());
    Ok(preimage)
}

/// Signs a `GET /quote` response with the maker's Ed25519 key (`M2-P1-07`).
#[allow(clippy::too_many_arguments)]
pub fn sign_quote(
    cfg: &MakerConfig,
    maker_sk: &SigningKey,
    quote_id: &str,
    direction: SwapDirection,
    asset: &str,
    snapped: &SnappedQuote,
    expires_at: i64,
) -> Result<SignedQuoteEcho> {
    let maker_key_b58 = bs58::encode(maker_sk.verifying_key().to_bytes()).into_string();
    let bid_s = snapped.bid_e8.to_string();
    let ask_s = snapped.ask_e8.to_string();
    let price_s = snapped.price_e8.to_string();
    let payout_s = snapped.payout_amount.to_string();
    let target_s = snapped.target_amount.to_string();
    let preimage = signed_quote_preimage(
        cfg,
        &maker_key_b58,
        quote_id,
        direction.as_str(),
        asset,
        &bid_s,
        &ask_s,
        &price_s,
        &payout_s,
        &target_s,
        expires_at,
    )?;
    let sig = maker_sk.sign(&preimage).to_bytes();
    Ok(SignedQuoteEcho {
        quote_id: quote_id.to_string(),
        direction: direction.as_str().to_string(),
        asset: asset.to_string(),
        bid_e8: bid_s,
        ask_e8: ask_s,
        price_e8: price_s,
        payout_amount: payout_s,
        target_amount: target_s,
        expires_at,
        signature_hex: hex::encode(sig),
    })
}

/// Verifies an echoed maker-signed quote strictly (`M2-P1-07`).
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_quote(
    cfg: &MakerConfig,
    maker_pk: &Pubkey,
    echo: &SignedQuoteEcho,
    direction: SwapDirection,
    asset: &str,
    payout_amount: u64,
    target_amount: u64,
    now_utc: i64,
) -> Result<()> {
    if echo.expires_at < now_utc {
        return Err(MakerError::http(
            HttpErrorCode::PriceStale,
            "signed quote expired",
        ));
    }
    if echo.direction != direction.as_str()
        || echo.asset != asset
        || echo.payout_amount != payout_amount.to_string()
        || echo.target_amount != target_amount.to_string()
    {
        return Err(MakerError::http(
            HttpErrorCode::InvalidRequest,
            "signed quote fields do not match swap/init request",
        ));
    }
    let sig_vec = hex::decode(&echo.signature_hex).map_err(|_| {
        MakerError::http(
            HttpErrorCode::InvalidRequest,
            "malformed signed quote signature_hex",
        )
    })?;
    let sig: [u8; 64] = sig_vec.try_into().map_err(|_| {
        MakerError::http(
            HttpErrorCode::InvalidRequest,
            "signed quote signature must be 64 bytes",
        )
    })?;
    let maker_key_b58 = maker_pk.to_base58();
    let preimage = signed_quote_preimage(
        cfg,
        &maker_key_b58,
        &echo.quote_id,
        &echo.direction,
        &echo.asset,
        &echo.bid_e8,
        &echo.ask_e8,
        &echo.price_e8,
        &echo.payout_amount,
        &echo.target_amount,
        echo.expires_at,
    )?;
    if !verify_strict(maker_pk, &preimage, &sig) {
        return Err(MakerError::http(
            HttpErrorCode::InvalidRequest,
            "signed quote Ed25519 verification failed",
        ));
    }
    Ok(())
}

/// Enforces strictly one-sided price protection (`M2-P1-07`):
/// - Without a verified maker-signed quote (`signed_quote_verified == false`),
///   adverse drift tolerance is `0 bps` (accepts ONLY prices equal to or better
///   for the maker than the live snapped side price, within 1 atomic unit of
///   rounding).
/// - With a verified maker-signed quote (`signed_quote_verified == true`),
///   adverse drift is strictly bounded by `cfg.quote_tolerance_bps <= cfg.half_spread_bps`
///   so a taker can NEVER cross the maker's mid price.
/// - Large stale favorable moves (`> 200 bps` from current snapped side) are also
///   rejected `503 PRICE_STALE` so quotes from a major market move refresh cleanly.
pub fn check_quote_tolerance(
    cfg: &MakerConfig,
    feed: Option<ReferenceFeed>,
    now_utc: i64,
    direction: SwapDirection,
    payout_amount: u64,
    target_amount: u64,
    signed_quote_verified: bool,
) -> Result<(u64, u64)> {
    let (bid_e8, ask_e8) = compute_bid_ask(cfg, feed, now_utc)?;
    let realized = realized_price_e8(target_amount, payout_amount, 12, cfg.deployer_fee_bps)?;
    let adverse_tol_bps: u128 = if signed_quote_verified {
        cfg.quote_tolerance_bps.min(cfg.half_spread_bps) as u128
    } else {
        0
    };

    match direction {
        SwapDirection::SolToZph => {
            // Maker pays ZPH, receives SOL: higher ZPH/SOL (`realized > bid_e8`) is ADVERSE to maker!
            if realized > bid_e8 {
                let adverse = (realized - bid_e8) as u128;
                // Allow 1 unit of integer rounding noise when adverse_tol_bps == 0
                let max_adverse = if adverse_tol_bps == 0 {
                    1
                } else {
                    ((bid_e8 as u128) * adverse_tol_bps) / 10_000
                };
                if adverse > max_adverse {
                    return Err(MakerError::http(
                        HttpErrorCode::PriceStale,
                        format!(
                            "adverse sol_to_zph price {realized} exceeds bid {bid_e8} by more than {adverse_tol_bps} bps"
                        ),
                    ));
                }
            } else {
                // Favorable to maker; reject only if quote is wildly stale (> 200 bps away)
                let fav = (bid_e8 - realized) as u128;
                if fav * 10_000 > (bid_e8 as u128) * 200 {
                    return Err(MakerError::http(
                        HttpErrorCode::PriceStale,
                        "quoted price drifted > 200 bps from current market",
                    ));
                }
            }
        }
        SwapDirection::ZphToSol => {
            // Maker receives ZPH, pays SOL: lower ZPH/SOL (`realized < ask_e8`) is ADVERSE to maker!
            if realized < ask_e8 {
                let adverse = (ask_e8 - realized) as u128;
                let max_adverse = if adverse_tol_bps == 0 {
                    1
                } else {
                    ((ask_e8 as u128) * adverse_tol_bps) / 10_000
                };
                if adverse > max_adverse {
                    return Err(MakerError::http(
                        HttpErrorCode::PriceStale,
                        format!(
                            "adverse zph_to_sol price {realized} below ask {ask_e8} by more than {adverse_tol_bps} bps"
                        ),
                    ));
                }
            } else {
                let fav = (realized - ask_e8) as u128;
                if fav * 10_000 > (ask_e8 as u128) * 200 {
                    return Err(MakerError::http(
                        HttpErrorCode::PriceStale,
                        "quoted price drifted > 200 bps from current market",
                    ));
                }
            }
        }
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
