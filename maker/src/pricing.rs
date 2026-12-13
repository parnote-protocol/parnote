// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integer-only pricing, tick snapping, signed `GET /quote/indicative`, and
//! canonical `MakerAnnouncementV1` encoding (`MIRROR_AND_REGISTRY.md` Section 6,
//! `spec/MAKER_API.md` Sections 2-4, `spec/ORACLE_AND_MEMO.md`).

use ed25519_dalek::{Signer, SigningKey};
use parnote_sdk_core::{
    consts::{SDK_T0_FLOOR, SDK_T0_FLOOR_MAKER_BOB},
    escrow::{AssetChainTag, deployer_fee},
    mirror::registry::MakerAnnouncement,
    solana::{message::verify_strict, pubkey::Pubkey},
    swap::oracle_memo::{
        MAX_SPREAD_BPS, asset_memo_info, prev_tick, realized_price_e8, round_half_even, snap_ask,
        snap_bid,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    config::{MAX_EFFECTIVE_HALF_SPREAD_BPS, MakerConfig, ZPH_ASSET},
    error::{HttpErrorCode, MakerError, Result},
    jcs::to_jcs_string,
};

pub const INDICATIVE_QUOTE_DOMAIN: &[u8] = b"parnote-indicative-quote-v1\x00";
pub const MAKER_QUOTE_DOMAIN: &[u8] = b"parnote-maker-quote-v1\x00";
pub const REFERENCE_FEED_DOMAIN: &[u8] = b"parnote-reference-feed-v1\x00";

/// The only reference-feed fields covered by the Ed25519 signature (audit
/// `O-F4`): the integer and string fields the maker actually consumes. The
/// float `*_usd` display fields are never signed (JCS refuses floats), so a
/// real `maker-feed` document with them still verifies.
pub const REFERENCE_FEED_SIGNED_FIELDS: [&str; 6] = [
    "asset",
    "mid_price_e8",
    "reserve_ratio_bps",
    "updated_at_utc",
    "pr_timestamp",
    "pr_height",
];

/// `REFERENCE_FEED_DOMAIN || JCS({k: doc[k] for k in REFERENCE_FEED_SIGNED_FIELDS if k in doc})`.
/// Every signed field present must be a string, an integer, or `null`.
/// `services/maker-feed/maker_feed.py` builds the identical preimage.
pub fn reference_feed_signing_preimage(
    doc: &serde_json::Map<String, Value>,
) -> std::result::Result<Vec<u8>, String> {
    let mut signed = serde_json::Map::new();
    for k in REFERENCE_FEED_SIGNED_FIELDS {
        let Some(v) = doc.get(k) else { continue };
        let ok = match v {
            Value::String(_) | Value::Null => true,
            Value::Number(n) => n.is_i64() || n.is_u64(),
            _ => false,
        };
        if !ok {
            return Err(format!(
                "signed reference feed field {k} must be a string, an integer, or null"
            ));
        }
        signed.insert(k.to_string(), v.clone());
    }
    let jcs = to_jcs_string(&Value::Object(signed))
        .map_err(|e| format!("canonicalize reference feed: {e}"))?;
    let mut preimage = Vec::with_capacity(REFERENCE_FEED_DOMAIN.len() + jcs.len());
    preimage.extend_from_slice(REFERENCE_FEED_DOMAIN);
    preimage.extend_from_slice(jcs.as_bytes());
    Ok(preimage)
}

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

/// Swap direction. The wire names are historical: `zph` stands for the
/// swap's target asset (`asset`), which since Phase 3.5b may be any served
/// Zephyr asset (`ZPH`, `ZSD`, `ZRS`, `ZYS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapDirection {
    /// Taker sends SOL (Alice), Maker sends the target asset (Bob).
    SolToZph,
    /// Taker sends the target asset (Bob), Maker sends SOL (Alice).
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

/// Snapshot of upstream reference price (`1e8`-scaled target-asset units per
/// 1 SOL, integer-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferenceFeed {
    pub mid_price_e8: u64,
    pub updated_at_utc: i64,
}

/// Status of one asset's quotes under the reserve-ratio policy (Phase 3.5b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetQuoteStatus {
    /// Extra half-spread on top of `half_spread_bps`.
    pub extra_half_spread_bps: u16,
    /// `"OK"` or `"RESERVE_RATIO_WIDENED"`.
    pub status: &'static str,
    /// Last observed Zephyr reserve ratio in bps, if any.
    pub reserve_ratio_bps: Option<u64>,
}

impl AssetQuoteStatus {
    /// No policy applies.
    pub const OK: AssetQuoteStatus = AssetQuoteStatus {
        extra_half_spread_bps: 0,
        status: "OK",
        reserve_ratio_bps: None,
    };
}

/// Applies the optional reserve-ratio policy to `asset` (Phase 3.5b): an
/// uncovered asset is `OK`; a covered asset pauses (`503 PAUSED`) when the
/// reserve ratio is unknown or below `pause_below_bps`, and widens its
/// half-spread by `extra_half_spread_bps` below `widen_below_bps`.
pub fn reserve_ratio_gate(
    cfg: &MakerConfig,
    asset: &str,
    reserve_ratio_bps: Option<u64>,
) -> Result<AssetQuoteStatus> {
    let ok = AssetQuoteStatus {
        reserve_ratio_bps,
        ..AssetQuoteStatus::OK
    };
    let Some(p) = cfg
        .reserve_ratio_policy
        .as_ref()
        .filter(|p| p.assets.iter().any(|a| a == asset))
    else {
        return Ok(ok);
    };
    let Some(rr) = reserve_ratio_bps else {
        return Err(MakerError::http(
            HttpErrorCode::AssetPaused,
            format!("{asset} quotes paused: Zephyr reserve ratio unavailable"),
        ));
    };
    if rr < p.pause_below_bps {
        return Err(MakerError::http(
            HttpErrorCode::AssetPaused,
            format!(
                "{asset} quotes paused: Zephyr reserve ratio {rr} bps is below the pause threshold {} bps",
                p.pause_below_bps
            ),
        ));
    }
    if rr < p.widen_below_bps {
        return Ok(AssetQuoteStatus {
            extra_half_spread_bps: p.extra_half_spread_bps,
            status: "RESERVE_RATIO_WIDENED",
            reserve_ratio_bps,
        });
    }
    Ok(ok)
}

/// One validated maker-feed document (`GET <reference_feed_url>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferenceDoc {
    pub mid_price_e8: u64,
    pub reserve_ratio_bps: Option<u64>,
    /// The document's own data time (unix seconds, audit R1 Fable `P2-2`):
    /// `updated_at_utc`, the time of the spot price that sets the price
    /// level, else `pr_timestamp`. The block-granular pricing-record rates
    /// (`pr_timestamp`, about one block per 120 s) only convert between
    /// Zephyr assets, and the feed itself bounds their age.
    pub data_utc: Option<i64>,
    /// Optional Zephyr daemon pricing record timestamp (`pr_timestamp`), validated
    /// independently against `cfg.max_pr_age_secs` (`SVC-D-03`).
    pub pr_timestamp: Option<i64>,
}

/// The feed sample time of a fetched document: its own data time, clamped to
/// the fetch time against future clock skew, so a stale upstream can never
/// pass `max_feed_age_s` as fresh. Only a document without any timestamp
/// (a legacy feed) falls back to the fetch time.
pub fn feed_sample_utc(doc: &ReferenceDoc, fetched_at_utc: i64) -> i64 {
    doc.data_utc
        .map_or(fetched_at_utc, |d| d.min(fetched_at_utc))
}

/// Parses `YYYY-MM-DDTHH:MM:SSZ` (UTC) into unix seconds.
fn parse_utc_z(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = &s[r];
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())?
    };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&mo)
        || d < 1
        || d > dim[(mo - 1) as usize]
        || h > 23
        || mi > 59
        || se > 59
    {
        return None;
    }
    // Days from civil (proleptic Gregorian), Howard Hinnant's algorithm.
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3_600 + mi * 60 + se)
}

fn u64_field(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
}

/// Parses a reference-feed document for `expected_asset` (Phase 3.5b). The
/// document must echo `"asset": expected_asset`; only `zephyr:ZPH` may omit
/// it (the pre-3.5b `/mid` schema). An echo of another asset, a missing or
/// zero `mid_price_e8`, or a malformed `reserve_ratio_bps` is rejected, so a
/// feed URL that points at the wrong asset can never price a swap.
pub fn parse_reference_doc(
    doc: &Value,
    expected_asset: &str,
) -> std::result::Result<ReferenceDoc, String> {
    match doc.get("asset") {
        Some(Value::String(a)) if a == expected_asset => {}
        None if expected_asset == ZPH_ASSET => {}
        Some(other) => {
            return Err(format!(
                "feed document is for asset {other}, expected {expected_asset}"
            ));
        }
        None => {
            return Err(format!(
                "feed document does not name its asset (expected {expected_asset})"
            ));
        }
    }
    let mid = doc
        .get("mid_price_e8")
        .and_then(u64_field)
        .filter(|m| *m > 0)
        .ok_or_else(|| "feed document has no positive integer mid_price_e8".to_string())?;
    let rr = match doc.get("reserve_ratio_bps") {
        None | Some(Value::Null) => None,
        Some(v) => Some(u64_field(v).ok_or_else(|| "malformed reserve_ratio_bps".to_string())?),
    };
    let updated = match doc.get("updated_at_utc") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => {
            Some(parse_utc_z(t).ok_or_else(|| "malformed updated_at_utc".to_string())?)
        }
        Some(v) => Some(
            v.as_i64()
                .filter(|t| *t > 0)
                .ok_or_else(|| "malformed updated_at_utc".to_string())?,
        ),
    };
    let pr_ts = match doc.get("pr_timestamp") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_i64()
                .filter(|t| *t > 0)
                .ok_or_else(|| "malformed pr_timestamp".to_string())?,
        ),
    };
    let data_utc = updated.or(pr_ts);
    Ok(ReferenceDoc {
        mid_price_e8: mid,
        reserve_ratio_bps: rr,
        data_utc,
        pr_timestamp: pr_ts,
    })
}

/// Parses a reference feed document, optionally verifies its pinned Ed25519
/// signature over [`reference_feed_signing_preimage`] (audit `O-F4`), and
/// enforces `pr_timestamp` freshness against `max_pr_age_secs` (`SVC-D-03`).
/// A signed feed must carry its own data time (`updated_at_utc` or
/// `pr_timestamp`, both signed), so an old signed document can never be
/// replayed as fresh.
pub fn parse_and_verify_reference_doc(
    doc: &Value,
    expected_asset: &str,
    signing_pk: Option<&Pubkey>,
    now_utc: i64,
    max_pr_age_secs: i64,
) -> std::result::Result<ReferenceDoc, String> {
    if let Some(pk) = signing_pk {
        let obj = doc
            .as_object()
            .ok_or_else(|| "signed reference feed must be a JSON object".to_string())?;
        let sig_hex = obj
            .get("signature_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing reference feed signature_hex".to_string())?;
        let sig_bytes = hex::decode(sig_hex)
            .map_err(|_| "malformed reference feed signature_hex".to_string())?;
        let sig: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "reference feed signature_hex must be 64 bytes".to_string())?;
        let preimage = reference_feed_signing_preimage(obj)?;
        if !verify_strict(pk, &preimage, &sig) {
            return Err("reference feed Ed25519 signature verification failed".to_string());
        }
    }
    let parsed = parse_reference_doc(doc, expected_asset)?;
    if signing_pk.is_some() && parsed.data_utc.is_none() {
        return Err(
            "signed reference feed must carry a signed data time (updated_at_utc or pr_timestamp)"
                .to_string(),
        );
    }
    if let Some(pr_ts) = parsed.pr_timestamp {
        if pr_ts > now_utc.saturating_add(60) {
            return Err(format!(
                "reference feed pr_timestamp {pr_ts} is in the future (now={now_utc})"
            ));
        }
        let pr_age = now_utc.saturating_sub(pr_ts);
        if pr_age > max_pr_age_secs {
            return Err(format!(
                "reference feed pr_timestamp age {pr_age}s exceeds max_pr_age_secs {max_pr_age_secs}s"
            ));
        }
    }
    Ok(parsed)
}

/// Rejects an asset this maker does not serve (`400 INVALID_REQUEST`).
pub fn require_served_asset(cfg: &MakerConfig, asset: &str) -> Result<()> {
    if cfg.serves_asset(asset) {
        return Ok(());
    }
    let served: Vec<String> = cfg
        .effective_assets()
        .into_iter()
        .map(|a| a.chain_tag)
        .collect();
    Err(MakerError::http(
        HttpErrorCode::InvalidRequest,
        format!(
            "unsupported asset {asset:?}; this maker serves {}",
            served.join(", ")
        ),
    ))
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
    /// Upstream sample time of the latest counted sample: a repeated poll of
    /// the same cached upstream timestamp never advances `count`.
    pub last_seen_utc: i64,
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
    asset: &str,
    prev: Option<ReferenceFeed>,
    mid_price_e8: u64,
    updated_at_utc: i64,
) -> Result<SampleCheck> {
    let (lo, hi) = cfg.reference_price_bounds(asset);
    if mid_price_e8 == 0 || mid_price_e8 < lo || mid_price_e8 > hi {
        return Err(MakerError::http(
            HttpErrorCode::PriceStale,
            format!(
                "reference feed mid_price_e8={mid_price_e8} outside the {asset} sanity band [{lo}..={hi}]"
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
            let hard_max_num = (p.mid_price_e8 as u128)
                .checked_mul(cfg.max_regime_shift_bps as u128)
                .ok_or_else(|| {
                    MakerError::http(HttpErrorCode::PriceStale, "regime shift ceiling overflow")
                })?;
            if jump_num > hard_max_num {
                return Err(MakerError::http(
                    HttpErrorCode::PriceStale,
                    format!(
                        "reference feed jump from {} to {} exceeds hard regime-shift ceiling {} bps (manual intervention required)",
                        p.mid_price_e8, mid_price_e8, cfg.max_regime_shift_bps
                    ),
                ));
            }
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
    match check_reference_sample(cfg, ZPH_ASSET, prev, mid_price_e8, updated_at_utc)? {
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
    asset: &str,
    prev: Option<ReferenceFeed>,
    pending: Option<PendingRegimeShift>,
    mid_price_e8: u64,
    updated_at_utc: i64,
) -> FeedStep {
    let feed = ReferenceFeed {
        mid_price_e8,
        updated_at_utc,
    };
    match check_reference_sample(cfg, asset, prev, mid_price_e8, updated_at_utc) {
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
                        count: p
                            .count
                            .saturating_add(u8::from(updated_at_utc > p.last_seen_utc)),
                        last_seen_utc: p.last_seen_utc.max(updated_at_utc),
                        ..p
                    }
                }
                _ => PendingRegimeShift {
                    candidate_e8: mid_price_e8,
                    count: 1,
                    first_seen_utc: updated_at_utc,
                    last_seen_utc: updated_at_utc,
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
    compute_bid_ask_ext(cfg, ZPH_ASSET, feed, now_utc, 0)
}

/// [`compute_bid_ask`] with `extra_half_spread_bps` added to
/// `cfg.half_spread_bps` (the reserve-ratio widening, Phase 3.5b). The
/// effective half-spread is clamped to [`MAX_EFFECTIVE_HALF_SPREAD_BPS`], so
/// the snapped spread stays within `500 bps` and a widened quote never fails
/// with `PRICE_STALE`; should snapping still exceed the cap, the ask steps
/// down one tick (never below the mid) before giving up (audit R1 `P1-05`).
pub fn compute_bid_ask_ext(
    cfg: &MakerConfig,
    asset: &str,
    feed: Option<ReferenceFeed>,
    now_utc: i64,
    extra_half_spread_bps: u16,
) -> Result<(u64, u64)> {
    let f = feed.ok_or_else(|| {
        MakerError::http(
            HttpErrorCode::PriceStale,
            "no reference price feed available",
        )
    })?;
    let (lo, hi) = cfg.reference_price_bounds(asset);
    if f.mid_price_e8 == 0 || f.mid_price_e8 < lo || f.mid_price_e8 > hi {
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
    let hs = (cfg.half_spread_bps as u128 + extra_half_spread_bps as u128)
        .min(MAX_EFFECTIVE_HALF_SPREAD_BPS as u128);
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
    let mut ask_e8 = snap_ask(raw_ask)?;
    let over_cap = |ask: u64| {
        ((ask.saturating_sub(bid_e8)) as u128) * 10_000 > (bid_e8 as u128) * MAX_SPREAD_BPS
    };
    if over_cap(ask_e8)
        && let Ok(lower) = prev_tick(ask_e8)
        && lower as u128 >= mid
    {
        ask_e8 = lower;
    }
    if over_cap(ask_e8) {
        return Err(MakerError::http(
            HttpErrorCode::PriceStale,
            "snapped spread exceeds 500 bps",
        ));
    }
    Ok((bid_e8, ask_e8))
}

/// Computes integer-only quote amounts for `direction` given `payout_amount`
/// (or `target_amount`), respecting `DEPLOYER_FEE_BPS` and `min/max_payout`.
/// `feed` must be the reference feed of `asset_chain_tag` (a served asset).
#[allow(clippy::too_many_arguments)]
pub fn price_swap(
    cfg: &MakerConfig,
    feed: Option<ReferenceFeed>,
    now_utc: i64,
    asset_chain_tag: &str,
    direction: SwapDirection,
    payout_amount: Option<u64>,
    target_amount: Option<u64>,
    extra_half_spread_bps: u16,
) -> Result<SnappedQuote> {
    require_served_asset(cfg, asset_chain_tag)?;
    let (_, decimals) = asset_memo_info(asset_chain_tag)?;
    let (bid_e8, ask_e8) =
        compute_bid_ask_ext(cfg, asset_chain_tag, feed, now_utc, extra_half_spread_bps)?;
    let side_price_e8 = match direction {
        SwapDirection::SolToZph => bid_e8,
        SwapDirection::ZphToSol => ask_e8,
    };

    let scale = 10u128.pow((17 - decimals) as u32); // 10^5 for every Zephyr asset (decimals = 12)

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
#[allow(clippy::too_many_arguments)]
pub fn check_quote_tolerance(
    cfg: &MakerConfig,
    feed: Option<ReferenceFeed>,
    now_utc: i64,
    asset_chain_tag: &str,
    direction: SwapDirection,
    payout_amount: u64,
    target_amount: u64,
    signed_quote_verified: bool,
    extra_half_spread_bps: u16,
) -> Result<(u64, u64)> {
    require_served_asset(cfg, asset_chain_tag)?;
    let (_, decimals) = asset_memo_info(asset_chain_tag)?;
    let (bid_e8, ask_e8) =
        compute_bid_ask_ext(cfg, asset_chain_tag, feed, now_utc, extra_half_spread_bps)?;
    let realized = realized_price_e8(target_amount, payout_amount, decimals, cfg.deployer_fee_bps)?;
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

/// Builds and signs `GET /quote/indicative` for one served asset (zero
/// floats, domain `b"parnote-indicative-quote-v1\x00"`, `env` +
/// `cluster_genesis_hash` bound). `feed` must be the feed of `asset`. The
/// payload carries `asset_status` and, when known, `reserve_ratio_bps`.
pub fn build_signed_indicative_quote(
    cfg: &MakerConfig,
    maker_sk: &SigningKey,
    asset: &str,
    feed: Option<ReferenceFeed>,
    status: AssetQuoteStatus,
    now_utc: i64,
) -> Result<Value> {
    require_served_asset(cfg, asset)?;
    let (bid_e8, ask_e8) =
        compute_bid_ask_ext(cfg, asset, feed, now_utc, status.extra_half_spread_bps)?;
    let maker_key_b58 = bs58::encode(maker_sk.verifying_key().to_bytes()).into_string();
    let mut payload = json!({
        "ask_e8": ask_e8.to_string(),
        "asset": asset,
        "asset_status": status.status,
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
    if let Some(rr) = status.reserve_ratio_bps {
        payload["reserve_ratio_bps"] = json!(rr.to_string());
    }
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
    // Direction-aware claim windows (`ESCROW_ED25519.md` Section 5.1): profile 0
    // (maker Alice) 2 h, profile 1 (maker Bob, taker Alice) 30 min.
    let alice_cw = parnote_sdk_core::swap::rules::policy_claim_window(true);
    let bob_cw = parnote_sdk_core::swap::rules::policy_claim_window(false);
    let alice_t2 = (parnote_sdk_core::consts::POLICY_T2_MAKER_ALICE_S as u32).max(
        alice_t0
            .saturating_add(ready_span)
            .saturating_add(alice_cw)
            .saturating_add(parnote_sdk_core::consts::MIN_REFUND_WINDOW as u32),
    );
    let bob_t2 = (parnote_sdk_core::consts::POLICY_T2_TAKER_ALICE_S as u32).max(
        bob_t0
            .saturating_add(ready_span)
            .saturating_add(bob_cw)
            .saturating_add(parnote_sdk_core::consts::MIN_REFUND_WINDOW as u32),
    );

    let ann = MakerAnnouncement {
        maker_key,
        endpoints: cfg.announced_endpoints.clone(),
        assets: cfg
            .effective_assets()
            .iter()
            .map(|a| AssetChainTag::new(&a.chain_tag).map(|t| t.0))
            .collect::<parnote_sdk_core::Result<Vec<_>>>()?,
        escrow_program_id,
        deployer_fee_bps: cfg.deployer_fee_bps,
        min_payout: cfg.min_payout_lamports,
        max_payout: cfg.max_payout_lamports,
        exposure_cap: cfg.exposure_cap_lamports,
        timelock_profiles: vec![
            (0, alice_t0, alice_cw, alice_t2),
            (1, bob_t0, bob_cw, bob_t2),
        ],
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

#[cfg(test)]
mod p35b_tests {
    use serde_json::json;

    use super::*;
    use crate::config::{AssetConfig, ReserveRatioPolicy};

    fn cfg() -> MakerConfig {
        let mut c = MakerConfig::dev_default(
            "/tmp/p35b-d".into(),
            "/tmp/p35b-h".into(),
            "11111111111111111111111111111112".into(),
            10,
        );
        c.assets = ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]
            .iter()
            .map(|t| AssetConfig {
                chain_tag: (*t).into(),
                reference_feed_url: None,
                hot_floor_atomic: None,
                min_reference_price_e8: None,
                max_reference_price_e8: None,
            })
            .collect();
        c
    }

    #[test]
    fn reference_doc_must_echo_its_asset() {
        let zsd = json!({"asset": "zephyr:ZSD", "mid_price_e8": "13000000000", "reserve_ratio_bps": 54959});
        assert_eq!(
            parse_reference_doc(&zsd, "zephyr:ZSD").unwrap(),
            ReferenceDoc {
                mid_price_e8: 13_000_000_000,
                reserve_ratio_bps: Some(54_959),
                data_utc: None,
                pr_timestamp: None,
            }
        );
        for other in ["zephyr:ZPH", "zephyr:ZRS", "zephyr:ZYS"] {
            assert!(parse_reference_doc(&zsd, other).is_err(), "{other}");
        }
        // The pre-3.5b `/mid` schema (no `asset`) is accepted for ZPH only.
        let legacy = json!({"mid_price_e8": "5000000000", "pair": "ZPH per SOL (1e8)"});
        assert_eq!(
            parse_reference_doc(&legacy, "zephyr:ZPH")
                .unwrap()
                .mid_price_e8,
            5_000_000_000
        );
        for t in ["zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"] {
            assert!(parse_reference_doc(&legacy, t).is_err(), "{t}");
        }
        for bad in [
            json!({"asset": "zephyr:ZSD", "mid_price_e8": "0"}),
            json!({"asset": "zephyr:ZSD", "mid_price_e8": 1.5}),
            json!({"asset": "zephyr:ZSD", "mid_price_e8": "-3"}),
            json!({"asset": "zephyr:ZSD"}),
            json!({"asset": "zephyr:ZSD", "mid_price_e8": "1", "reserve_ratio_bps": "x"}),
            json!({"asset": ["zephyr:ZSD"], "mid_price_e8": "1"}),
        ] {
            assert!(parse_reference_doc(&bad, "zephyr:ZSD").is_err(), "{bad}");
        }
        let null_rr = json!({"asset": "zephyr:ZSD", "mid_price_e8": 7, "reserve_ratio_bps": null});
        assert_eq!(
            parse_reference_doc(&null_rr, "zephyr:ZSD")
                .unwrap()
                .reserve_ratio_bps,
            None
        );
    }

    /// Phase 3.5b audit R1 `P1-05`: a widened quote never exceeds the
    /// `500 bps` snapped-spread cap and never fails with `PRICE_STALE`, across
    /// the tick grid, including a combined half-spread above the clamp
    /// (`150 + 75`, a config that validation now refuses) and the boundary.
    #[test]
    fn widened_spread_stays_within_500_bps_after_snapping() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut checked = 0u32;
        for (hs, extra) in [(150u16, 75u16), (150, 40), (25, 165), (190, 0), (0, 190)] {
            let mut c = cfg();
            c.half_spread_bps = hs;
            c.quote_tolerance_bps = 0;
            c.reserve_ratio_policy = Some(ReserveRatioPolicy {
                widen_below_bps: 40_000,
                extra_half_spread_bps: extra,
                pause_below_bps: 30_000,
                assets: vec!["zephyr:ZSD".into()],
            });
            let status = reserve_ratio_gate(&c, "zephyr:ZSD", Some(35_000)).unwrap();
            assert_eq!(status.status, "RESERVE_RATIO_WIDENED");
            let mut mid = c.min_reference_price_e8.max(1_000);
            while mid <= c.max_reference_price_e8 {
                let feed = Some(ReferenceFeed {
                    mid_price_e8: mid,
                    updated_at_utc: 1_000,
                });
                let q = build_signed_indicative_quote(&c, &sk, "zephyr:ZSD", feed, status, 1_000)
                    .unwrap_or_else(|e| panic!("hs {hs} + {extra} at mid {mid}: {e}"));
                assert_eq!(q["payload"]["asset_status"], "RESERVE_RATIO_WIDENED");
                let bid: u128 = q["payload"]["bid_e8"].as_str().unwrap().parse().unwrap();
                let ask: u128 = q["payload"]["ask_e8"].as_str().unwrap().parse().unwrap();
                assert!(
                    (ask - bid) * 10_000 <= bid * 500,
                    "hs {hs} + {extra} at mid {mid}: bid {bid} ask {ask}"
                );
                assert!(bid <= mid as u128 && ask >= mid as u128, "mid {mid}");
                checked += 1;
                // About 1,100 mids per decade: every phase of the 50 bps grid.
                mid = mid + mid / 487 + 1;
            }
        }
        assert!(checked > 10_000, "{checked}");
    }

    /// Audit R1 Fable `P2-2`: the feed sample time is the document's own
    /// data time (clamped against future skew), not the fetch time.
    #[test]
    fn feed_sample_time_is_the_document_data_time() {
        assert_eq!(parse_utc_z("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc_z("2026-12-06T09:00:00Z"), Some(1_796_547_600));
        assert_eq!(parse_utc_z("2024-02-29T23:59:59Z"), Some(1_709_251_199));
        for bad in [
            "2026-12-06 09:00:00Z",
            "2026-12-06T09:00:00",
            "2025-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-06T24:00:00Z",
            "+026-12-06T09:00:00Z",
        ] {
            assert_eq!(parse_utc_z(bad), None, "{bad}");
        }
        let now = 1_796_547_600;
        let doc = |extra: Value| {
            let mut d = json!({"asset": "zephyr:ZSD", "mid_price_e8": "13000000000"});
            for (k, v) in extra.as_object().unwrap() {
                d[k] = v.clone();
            }
            parse_reference_doc(&d, "zephyr:ZSD")
        };
        // A 300 s old upstream stays 300 s old: it fails `max_feed_age_s = 30`.
        let stale =
            doc(json!({"updated_at_utc": "2026-12-06T08:55:00Z", "pr_timestamp": now - 100}))
                .unwrap();
        assert_eq!(feed_sample_utc(&stale, now), now - 300);
        let c = cfg();
        let feed = Some(ReferenceFeed {
            mid_price_e8: 13_000_000_000,
            updated_at_utc: feed_sample_utc(&stale, now),
        });
        assert!(compute_bid_ask_ext(&c, "zephyr:ZSD", feed, now, 0).is_err());
        // Future skew is clamped to the fetch time.
        let ahead = doc(json!({"updated_at_utc": "2026-12-06T09:05:00Z"})).unwrap();
        assert_eq!(feed_sample_utc(&ahead, now), now);
        // `pr_timestamp` only stands in when `updated_at_utc` is absent.
        let pr_only = doc(json!({"pr_timestamp": now - 7})).unwrap();
        assert_eq!(feed_sample_utc(&pr_only, now), now - 7);
        // A legacy document without timestamps falls back to the fetch time.
        let legacy = doc(json!({})).unwrap();
        assert_eq!(feed_sample_utc(&legacy, now), now);
        for bad in [
            json!({"updated_at_utc": "yesterday"}),
            json!({"updated_at_utc": -5}),
            json!({"pr_timestamp": "1"}),
            json!({"pr_timestamp": 0}),
        ] {
            assert!(doc(bad.clone()).is_err(), "{bad}");
        }
    }

    /// Audit R1 Carbon `P2-02`: per-asset reference price bounds override the
    /// global band and default to it.
    #[test]
    fn per_asset_reference_price_bounds() {
        let mut c = cfg();
        c.assets[1].min_reference_price_e8 = Some(1_000_000_000);
        c.assets[1].max_reference_price_e8 = Some(2_000_000_000);
        assert_eq!(
            c.reference_price_bounds("zephyr:ZSD"),
            (1_000_000_000, 2_000_000_000)
        );
        assert_eq!(
            c.reference_price_bounds("zephyr:ZRS"),
            (c.min_reference_price_e8, c.max_reference_price_e8)
        );
        let f = |mid| {
            Some(ReferenceFeed {
                mid_price_e8: mid,
                updated_at_utc: 1_000,
            })
        };
        assert!(compute_bid_ask_ext(&c, "zephyr:ZSD", f(1_500_000_000), 1_000, 0).is_ok());
        assert!(compute_bid_ask_ext(&c, "zephyr:ZSD", f(2_500_000_000), 1_000, 0).is_err());
        assert!(compute_bid_ask_ext(&c, "zephyr:ZRS", f(2_500_000_000), 1_000, 0).is_ok());
        let s = apply_reference_feed_sample(&c, "zephyr:ZSD", None, None, 2_500_000_000, 1_000);
        assert!(s.result.is_err());
        let s = apply_reference_feed_sample(&c, "zephyr:ZRS", None, None, 2_500_000_000, 1_000);
        assert!(s.result.is_ok());
        c.assets[1].min_reference_price_e8 = Some(3_000_000_000);
        assert!(c.validate_assets().is_err(), "min above max is refused");
    }

    /// `W-20`: repeated polls of the same cached upstream timestamp never
    /// advance a pending regime-shift candidate, so they cannot confirm it.
    #[test]
    fn w20_repeated_upstream_timestamp_never_confirms() {
        let c = cfg();
        let prev = Some(ReferenceFeed {
            mid_price_e8: 5_000_000_000,
            updated_at_utc: 1_000,
        });
        let mut pending = None;
        for _ in 0..10 {
            let s =
                apply_reference_feed_sample(&c, "zephyr:ZPH", prev, pending, 5_600_000_000, 1_010);
            assert!(s.result.is_err(), "a repeated sample never confirms");
            pending = s.pending;
        }
        assert_eq!(pending.map(|p| p.count), Some(1));
        let s = apply_reference_feed_sample(&c, "zephyr:ZPH", prev, pending, 5_600_000_000, 1_020);
        assert!(s.result.is_err());
        let s =
            apply_reference_feed_sample(&c, "zephyr:ZPH", prev, s.pending, 5_600_000_000, 1_030);
        assert!(matches!(
            s.result,
            Ok((_, FeedUpdate::RegimeShiftConfirmed { samples: 3, .. }))
        ));
    }

    #[test]
    fn reserve_ratio_gate_thresholds() {
        let mut c = cfg();
        assert_eq!(
            reserve_ratio_gate(&c, "zephyr:ZSD", None).unwrap().status,
            "OK"
        );
        c.reserve_ratio_policy = Some(ReserveRatioPolicy {
            widen_below_bps: 40_000,
            extra_half_spread_bps: 75,
            pause_below_bps: 30_000,
            assets: vec!["zephyr:ZSD".into()],
        });
        assert!(reserve_ratio_gate(&c, "zephyr:ZSD", None).is_err());
        assert!(reserve_ratio_gate(&c, "zephyr:ZSD", Some(29_999)).is_err());
        let w = reserve_ratio_gate(&c, "zephyr:ZSD", Some(30_000)).unwrap();
        assert_eq!(
            (w.status, w.extra_half_spread_bps),
            ("RESERVE_RATIO_WIDENED", 75)
        );
        let w = reserve_ratio_gate(&c, "zephyr:ZSD", Some(39_999)).unwrap();
        assert_eq!(w.status, "RESERVE_RATIO_WIDENED");
        let ok = reserve_ratio_gate(&c, "zephyr:ZSD", Some(40_000)).unwrap();
        assert_eq!(
            (ok.status, ok.extra_half_spread_bps, ok.reserve_ratio_bps),
            ("OK", 0, Some(40_000))
        );
        // Uncovered assets ignore the ratio entirely.
        assert_eq!(
            reserve_ratio_gate(&c, "zephyr:ZRS", Some(1))
                .unwrap()
                .status,
            "OK"
        );
    }

    #[test]
    fn price_swap_scales_every_zephyr_asset_and_refuses_unserved() {
        let c = cfg();
        let feed = Some(ReferenceFeed {
            mid_price_e8: 13_000_000_000,
            updated_at_utc: 1_000,
        });
        for asset in ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"] {
            let q = price_swap(
                &c,
                feed,
                1_000,
                asset,
                SwapDirection::SolToZph,
                Some(1_000_000_000),
                None,
                0,
            )
            .unwrap();
            // ~130 units (12 decimals) per SOL at the bid.
            assert!(
                q.target_amount > 125_000_000_000_000 && q.target_amount < 131_000_000_000_000,
                "{asset}: {q:?}"
            );
        }
        for bad in ["monero:XMR", "zephyr:ZEPH", "zephyr:zsd"] {
            assert!(
                price_swap(
                    &c,
                    feed,
                    1_000,
                    bad,
                    SwapDirection::SolToZph,
                    Some(1_000_000_000),
                    None,
                    0
                )
                .is_err()
            );
        }
        let wide = price_swap(
            &c,
            feed,
            1_000,
            "zephyr:ZSD",
            SwapDirection::SolToZph,
            Some(1_000_000_000),
            None,
            100,
        )
        .unwrap();
        let base = price_swap(
            &c,
            feed,
            1_000,
            "zephyr:ZSD",
            SwapDirection::SolToZph,
            Some(1_000_000_000),
            None,
            0,
        )
        .unwrap();
        assert!(wide.bid_e8 < base.bid_e8 && wide.ask_e8 > base.ask_e8);
    }

    /// `SVC-D-03`: jumps exceeding `max_regime_shift_bps` (default 25%) are
    /// never auto-accepted even after 3+ consecutive consistent samples.
    #[test]
    fn svc_d03_hard_regime_shift_ceiling_blocks_spoofed_jump() {
        let c = cfg();
        let prev = Some(ReferenceFeed {
            mid_price_e8: 5_000_000_000,
            updated_at_utc: 1_000,
        });
        // 99% downward spoofed jump (9_900 bps > 2_500 bps ceiling).
        let mut pending = None;
        for i in 1..=5 {
            let s = apply_reference_feed_sample(
                &c,
                "zephyr:ZPH",
                prev,
                pending,
                50_000_000,
                1_000 + i * 10,
            );
            assert!(
                s.result.is_err(),
                "sample {i}: 99% spoofed jump must never confirm"
            );
            assert!(
                s.pending.is_none(),
                "hard ceiling must not accumulate pending shift"
            );
            pending = s.pending;
        }
        // 30% upward jump (3_000 bps > 2_500 bps ceiling) also blocked.
        let s = apply_reference_feed_sample(&c, "zephyr:ZPH", prev, None, 6_500_000_000, 1_010);
        assert!(s.result.is_err());
        assert!(s.pending.is_none());
    }

    /// `SVC-D-03`: stale `pr_timestamp` is rejected independently of `updated_at_utc`,
    /// and Ed25519 signed feed verification enforces canonical JSON signatures.
    #[test]
    fn svc_d03_pr_timestamp_staleness_and_signed_feed_verification() {
        let now = 1_765_011_600i64;
        let stale_pr = json!({
            "asset": "zephyr:ZSD",
            "mid_price_e8": "6163750004",
            "updated_at_utc": "2026-12-06T09:00:00Z",
            "pr_timestamp": now - 301
        });
        assert!(parse_and_verify_reference_doc(&stale_pr, "zephyr:ZSD", None, now, 300).is_err());

        let fresh_pr = json!({
            "asset": "zephyr:ZSD",
            "mid_price_e8": "6163750004",
            "updated_at_utc": "2026-12-06T09:00:00Z",
            "pr_timestamp": now - 60
        });
        assert!(parse_and_verify_reference_doc(&fresh_pr, "zephyr:ZSD", None, now, 300).is_ok());

        // Signed feed verification.
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let pk = Pubkey(sk.verifying_key().to_bytes());
        assert!(
            parse_and_verify_reference_doc(&fresh_pr, "zephyr:ZSD", Some(&pk), now, 300).is_err(),
            "missing signature must fail when signing_pk is configured"
        );
        let preimage = reference_feed_signing_preimage(fresh_pr.as_object().unwrap()).unwrap();
        let sig_hex = hex::encode(sk.sign(&preimage).to_bytes());
        let mut signed = fresh_pr.clone();
        signed["signature_hex"] = Value::String(sig_hex);
        assert!(parse_and_verify_reference_doc(&signed, "zephyr:ZSD", Some(&pk), now, 300).is_ok());
        signed["mid_price_e8"] = Value::String("6163750005".into());
        assert!(
            parse_and_verify_reference_doc(&signed, "zephyr:ZSD", Some(&pk), now, 300).is_err(),
            "tampered payload must fail Ed25519 signature check"
        );

        // Audit `O-F4`: only the integer/string fields are signed, so the float
        // `*_usd` display fields of a real maker-feed document never break JCS,
        // and an unsigned display field may change without breaking the signature.
        let mut with_floats = fresh_pr.clone();
        with_floats["zeph_usd"] = json!(0.0794);
        with_floats["sol_usd"] = json!(61.6375);
        let preimage = reference_feed_signing_preimage(with_floats.as_object().unwrap()).unwrap();
        with_floats["signature_hex"] = Value::String(hex::encode(sk.sign(&preimage).to_bytes()));
        assert!(
            parse_and_verify_reference_doc(&with_floats, "zephyr:ZSD", Some(&pk), now, 300).is_ok()
        );
        with_floats["sol_usd"] = json!(70.5);
        assert!(
            parse_and_verify_reference_doc(&with_floats, "zephyr:ZSD", Some(&pk), now, 300).is_ok(),
            "an unsigned display field is outside the signature"
        );
        with_floats["pr_timestamp"] = json!(now - 59);
        assert!(
            parse_and_verify_reference_doc(&with_floats, "zephyr:ZSD", Some(&pk), now, 300)
                .is_err(),
            "a signed integer field is covered"
        );
        // A float in a signed field is refused (never silently dropped).
        let mut float_mid = fresh_pr.clone();
        float_mid["mid_price_e8"] = json!(61.5);
        assert!(reference_feed_signing_preimage(float_mid.as_object().unwrap()).is_err());
        // A signed feed without any data time is refused.
        let no_time = json!({"asset": "zephyr:ZSD", "mid_price_e8": "6163750004"});
        let preimage = reference_feed_signing_preimage(no_time.as_object().unwrap()).unwrap();
        let mut no_time_signed = no_time.clone();
        no_time_signed["signature_hex"] = Value::String(hex::encode(sk.sign(&preimage).to_bytes()));
        let err =
            parse_and_verify_reference_doc(&no_time_signed, "zephyr:ZSD", Some(&pk), now, 300)
                .unwrap_err();
        assert!(err.contains("data time"), "{err}");

        // Cleartext .onion feed without signing pubkey is rejected.
        let mut c = cfg();
        c.reference_feed_url = Some("http://feedexample234567.onion/mid/ZPH".into());
        assert!(c.validate().is_err());
        c.reference_feed_signing_pubkey_hex = Some(hex::encode(pk.0));
        assert!(c.validate().is_ok());
    }

    /// Audit `O-F4` cross-language vector: a document signed by
    /// `parnote-devnet/services/maker-feed/maker_feed.py` (`signed()`, seed
    /// `0x42` x 32) verifies here byte for byte, float display fields included.
    #[test]
    fn o_f4_maker_feed_python_signature_vector_verifies() {
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let pk = Pubkey(sk.verifying_key().to_bytes());
        assert_eq!(
            hex::encode(pk.0),
            "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"
        );
        let doc = json!({
            "asset": "zephyr:ZSD",
            "mid_price_e8": "6163750004",
            "updated_at_utc": "2026-12-06T09:00:00Z",
            "pr_timestamp": 1_765_011_540i64,
            "reserve_ratio_bps": 52_000,
            "pr_height": 635_280,
            "zeph_usd": 0.0794,
            "sol_usd": 61.6375,
            "zsd_usd": 1.0001,
            "pair": "ZSD per SOL (1e8)",
            "source": "x",
            "signature_hex": "c8836e79cc89797c53cc61448594dbd276e3f05b9fac75b900e716166d8d20127b6a4098b5443189006dd8dda4bf6abea9b7bcae6cff141e869768a9b059740f"
        });
        let preimage = reference_feed_signing_preimage(doc.as_object().unwrap()).unwrap();
        assert_eq!(
            preimage,
            b"parnote-reference-feed-v1\x00{\"asset\":\"zephyr:ZSD\",\"mid_price_e8\":\"6163750004\",\"pr_height\":635280,\"pr_timestamp\":1765011540,\"reserve_ratio_bps\":52000,\"updated_at_utc\":\"2026-12-06T09:00:00Z\"}"
        );
        let now = 1_765_011_600i64;
        let parsed =
            parse_and_verify_reference_doc(&doc, "zephyr:ZSD", Some(&pk), now, 300).unwrap();
        assert_eq!(parsed.mid_price_e8, 6_163_750_004);
        assert_eq!(parsed.reserve_ratio_bps, Some(52_000));
    }

    /// v2.3 clock-halt hardening: maker announcements must advertise the
    /// direction-aware policy floors (72 h Maker=Alice, 7 d Taker=Alice),
    /// never the bare on-chain 24 h refund floor.
    #[test]
    fn v23_announcement_enforces_direction_aware_t2_policy() {
        let c = cfg();
        let sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let (ann, _) = build_signed_announcement(&c, &sk, 1, 1_796_350_000, 3_600).unwrap();
        let alice_t2 = ann.timelock_profiles[0].3;
        let bob_t2 = ann.timelock_profiles[1].3;
        assert!(
            alice_t2 as i64 >= parnote_sdk_core::consts::POLICY_T2_MAKER_ALICE_S,
            "alice_t2_offset_s ({alice_t2}) must be >= 72 h"
        );
        assert!(
            bob_t2 as i64 >= parnote_sdk_core::consts::POLICY_T2_TAKER_ALICE_S,
            "bob_t2_offset_s ({bob_t2}) must be >= 7 d"
        );
        assert!(bob_t2 > alice_t2);
        // Direction-aware claim windows: profile 0 (maker Alice) 2 h, profile 1 30 min.
        assert_eq!(ann.timelock_profiles[0].2, 7_200);
        assert_eq!(ann.timelock_profiles[1].2, 1_800);
    }
}
