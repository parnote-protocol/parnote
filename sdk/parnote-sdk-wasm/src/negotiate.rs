// SPDX-License-Identifier: MIT OR Apache-2.0
//! Taker side of the maker HTTP API (`spec/MAKER_API.md` Sections 3, 5, 6)
//! for the browser swap session (`W-2`).
//!
//! The Worker performs the HTTP requests itself (abortable `fetch`); this
//! module builds every request body and checks every response before the
//! Worker acts on it:
//!
//! - [`check_quote`]: a `GET /quote` answer for exactly the requested
//!   direction, asset and amount, on the pinned escrow deployment, with a
//!   single-use PoW challenge bound to the echoed maker-signed quote
//!   (`SignedQuoteEcho.quote_id == pow.nonce_hex`, `Fable S3 L7`), and
//!   within the user-approved [`PriceBounds`] (`W2-01`): the maker cannot
//!   swap a lowball or inflated binding quote for the indicative price the
//!   user saw;
//! - [`init_body`]: the `POST /swap/init` body and its Section 5.1
//!   `request_hash = SHA256(JCS(body))` (integer-only RFC 8785 JCS, [`jcs`]);
//! - [`solve_maker_pow`]: the Section 5.1 maker proof of work, in bounded
//!   chunks the Worker schedules as low-priority jobs;
//! - [`check_init`]: the `/swap/init` answer: `terms_hex` decodes, carries the
//!   taker's own offer and authority in its role's slots, the quoted amounts,
//!   asset, stipend, depth and claim window (again within the user-approved
//!   price bounds), and its `swap_id_hex` and `state_pda` are the ones the
//!   terms derive on the pinned escrow program.
//!
//! Both checks also bind the timelocks, as `walletd` does: the quote's
//! `t2_offset_s` must reach the direction-aware policy minimum
//! (`rules::min_t2_offset_for_policy`: `72h` Maker = Alice, `7d` Taker =
//! Alice, never below `t_ready_deadline + claim_window + MIN_REFUND_WINDOW`,
//! `86_400` s) and its `claim_window_s` the `SDK_CLAIM_WINDOW_FLOOR`
//! (`1_800` s); the signed terms must then sit at the quoted offsets from the
//! negotiation time ([`check_timelocks`]), with `t_ready_deadline` anchored to
//! `t0_offset_s + ready_span` so a maker cannot stretch it towards `t2`.
//!
//! The quorum-clock profile floors, the counterparty proofs of knowledge and
//! the memo are then checked by `ffi-common` (`check_agreed_terms`,
//! `open_swap_session`), exactly as on mobile.

use parnote_ffi_common::types::CommonSwapTerms;
use parnote_sdk_core::{escrow::SwapTerms, hex, solana::pubkey::Pubkey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::profile;

/// Section 5.1 PoW domain.
pub const POW_DOMAIN: &[u8] = b"parnote-pow-v1";

/// Highest `pow_bits` the browser accepts from a maker (about 2^24 hashes on
/// average: tens of seconds in a Worker). A maker asking more is refused
/// before any work starts.
pub const MAX_MAKER_POW_BITS: u64 = 24;

/// How much earlier than the quoted offsets a timelock may fall (clock skew
/// between the browser and the maker), as in `walletd`.
pub const TIMELOCK_SKEW_S: i64 = 300;
/// How much later than the quoted offsets a timelock may fall (the maker's
/// negotiation lifetime, lock margin and the proof-of-work time), as in `walletd`.
pub const TIMELOCK_SLACK_S: i64 = 1_800;
/// Longest `t2_offset_s` accepted (30 days), as in `walletd`.
pub const MAX_T2_OFFSET_S: u64 = 30 * 24 * 3_600;

/// The two swap directions of the maker API: `sol_to_zph` (taker is Alice,
/// sends `SOL`) and `zph_to_sol` (taker is Bob, sends the Zephyr asset).
pub fn taker_role(direction: &str) -> Result<&'static str, String> {
    match direction {
        "sol_to_zph" => Ok("alice"),
        "zph_to_sol" => Ok("bob"),
        _ => Err(format!("direction {direction:?} must be sol_to_zph or zph_to_sol")),
    }
}

/// The taker's `T0Profile` for a direction (the maker's role decides the
/// floor: a maker Bob locks only `>= 3600 s` before `t0`).
pub fn taker_t0_profile(direction: &str) -> Result<&'static str, String> {
    Ok(match taker_role(direction)? {
        "alice" => "maker_bob",
        _ => "standard",
    })
}

// ------------------------------------------------------------------ JCS ----

/// Integer-only RFC 8785 JSON Canonicalization Scheme
/// (`MIRROR_AND_REGISTRY.md` Section 5.2): object members sorted by the
/// UTF-16 code units of their names, no whitespace, strings escaped as
/// ECMAScript `JSON.stringify` does, and every number a `u64` or `i64`
/// (a float anywhere is refused).
pub fn jcs(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    jcs_into(v, &mut out)?;
    Ok(out)
}

fn jcs_into(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else {
                return Err("JSON floats are not allowed (integer-only JCS)".into());
            }
        }
        // serde_json escapes exactly `"`, `\`, `\b \f \n \r \t` and the other
        // C0 controls as lowercase `\u00xx`, which is RFC 8785's rule.
        Value::String(s) => out.push_str(&serde_json::to_string(s).map_err(|e| e.to_string())?),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_into(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).map_err(|e| e.to_string())?);
                out.push(':');
                jcs_into(&m[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Section 5.1 `request_hash`: SHA-256 over the JCS of `body` with only
/// `pow.solution_hex` removed.
pub fn request_hash(body: &Value) -> Result<[u8; 32], String> {
    let mut stripped = body.clone();
    if let Some(p) = stripped.get_mut("pow").and_then(Value::as_object_mut) {
        p.remove("solution_hex");
    }
    Ok(Sha256::digest(jcs(&stripped)?.as_bytes()).into())
}

// -------------------------------------------------------------- helpers ----

fn digits_u64(v: Option<&Value>, what: &str) -> Result<u64, String> {
    let s = v.and_then(Value::as_str).ok_or_else(|| format!("{what} must be a decimal string"))?;
    crate::pure::parse_u64_amount(s).map_err(|e| format!("{what}: {e}"))
}

fn uint(v: Option<&Value>, what: &str) -> Result<u64, String> {
    v.and_then(Value::as_u64).ok_or_else(|| format!("{what} must be a non-negative integer"))
}

fn hex_str<const N: usize>(v: Option<&Value>, what: &str) -> Result<String, String> {
    let s = v.and_then(Value::as_str).ok_or_else(|| format!("{what} missing"))?;
    let lower = s.to_ascii_lowercase();
    hex::decode_n::<N>(&lower).map_err(|_| format!("{what} must be {} hex characters", 2 * N))?;
    Ok(lower)
}

fn pubkey(v: Option<&Value>, what: &str) -> Result<Pubkey, String> {
    let s = v.and_then(Value::as_str).ok_or_else(|| format!("{what} missing"))?;
    Pubkey::from_base58(s).map_err(|e| format!("{what}: {e}"))
}

fn short_text(v: Option<&Value>, what: &str, max: usize) -> Result<String, String> {
    let s = v.and_then(Value::as_str).ok_or_else(|| format!("{what} missing"))?;
    if s.is_empty() || s.len() > max || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("{what} is not a short printable token"));
    }
    Ok(s.into())
}

fn reject_floats(v: &Value) -> Result<(), String> {
    match v {
        Value::Number(n) if n.is_f64() => Err("the maker answered a JSON float".into()),
        Value::Array(a) => a.iter().try_for_each(reject_floats),
        Value::Object(m) => m.values().try_for_each(reject_floats),
        _ => Ok(()),
    }
}

// --------------------------------------------------------- price bounds ----

/// The price bounds the user approved before `Start swap` (`W2-01`): the
/// page derives them from the indicative quote it displayed, with an
/// explicit slippage tolerance, and every binding quote and every set of
/// signed terms must stay inside them.
///
/// - `sol_to_zph` (taker Alice sends `SOL`, receives the target asset):
///   `min_target_amount` is required, and a quote or terms below it are
///   refused (a maker answering `target_amount = 1` gets nothing);
/// - `zph_to_sol` (taker Bob sends the target asset, receives `SOL`):
///   `max_target_amount` is required, and a quote or terms above it are
///   refused (a maker cannot ask the whole unlocked balance for dust);
/// - in both directions `claim_stipend` may not exceed
///   `max_claim_stipend`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PriceBounds {
    pub min_target_amount: Option<u64>,
    pub max_target_amount: Option<u64>,
    pub max_claim_stipend: u64,
}

fn opt_digits(v: Option<&Value>, what: &str) -> Result<Option<u64>, String> {
    match v {
        None | Some(Value::Null) => Ok(None),
        some => digits_u64(some, what).map(Some),
    }
}

impl PriceBounds {
    /// Parses `{ min_target_amount, max_target_amount,
    /// max_claim_stipend_lamports }` (decimal strings; the target bounds may
    /// be absent or `null`, the stipend bound may not).
    pub fn parse(v: &Value) -> Result<Self, String> {
        if !v.is_object() {
            return Err("the price bounds must be a JSON object".into());
        }
        Ok(Self {
            min_target_amount: opt_digits(v.get("min_target_amount"), "min_target_amount")?,
            max_target_amount: opt_digits(v.get("max_target_amount"), "max_target_amount")?,
            max_claim_stipend: digits_u64(v.get("max_claim_stipend_lamports"), "max_claim_stipend_lamports")?,
        })
    }

    /// The bounds as JSON (the shape [`PriceBounds::parse`] reads).
    pub fn to_json(&self) -> Value {
        json!({
            "min_target_amount": self.min_target_amount.map(|v| v.to_string()),
            "max_target_amount": self.max_target_amount.map(|v| v.to_string()),
            "max_claim_stipend_lamports": self.max_claim_stipend.to_string(),
        })
    }

    /// Refuses a `target_amount` or `claim_stipend` outside the bounds, and
    /// bounds that do not protect the taker's own side of `direction`.
    pub fn check(&self, direction: &str, target_amount: u64, claim_stipend: u64) -> Result<(), String> {
        match taker_role(direction)? {
            "alice" if self.min_target_amount.unwrap_or(0) == 0 => {
                return Err("a sol_to_zph swap needs a positive user-approved min_target_amount".into());
            }
            "bob" if self.max_target_amount.is_none() => {
                return Err("a zph_to_sol swap needs a user-approved max_target_amount".into());
            }
            _ => {}
        }
        if let Some(min) = self.min_target_amount
            && target_amount < min
        {
            return Err(format!(
                "target_amount {target_amount} is below the user-approved minimum {min} (price bound, W2-01)"
            ));
        }
        if let Some(max) = self.max_target_amount
            && target_amount > max
        {
            return Err(format!(
                "target_amount {target_amount} is above the user-approved maximum {max} (price bound, W2-01)"
            ));
        }
        if claim_stipend > self.max_claim_stipend {
            return Err(format!(
                "claim_stipend {claim_stipend} lamports is above the user-approved maximum {} (price bound, W2-01)",
                self.max_claim_stipend
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- quote ----

/// What the taker asked `GET /quote` for, and the price bounds the user
/// approved for it.
#[derive(Debug, Clone)]
pub struct QuoteRequest {
    pub direction: String,
    pub asset: String,
    pub payout_amount: u64,
    pub bounds: PriceBounds,
}

/// Checks a `GET /quote` answer (`spec/MAKER_API.md` Section 3) against the
/// request, its user-approved price bounds and the pinned deployment, and
/// returns the normalized quote the later steps use (amounts as decimal
/// strings, the bounds carried along for [`check_init`]).
pub fn check_quote(raw: &Value, req: &QuoteRequest, now_utc: i64) -> Result<Value, String> {
    reject_floats(raw)?;
    taker_role(&req.direction)?;
    let wire = crate::pure::swap_assets()
        .into_iter()
        .find(|(t, _)| *t == req.asset)
        .map(|(_, w)| w)
        .ok_or_else(|| format!("asset {:?} is not a swap asset of this build", req.asset))?;
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    if s("direction") != Some(req.direction.as_str()) {
        return Err(format!("the quote is for direction {:?}, not {}", s("direction"), req.direction));
    }
    if s("asset") != Some(req.asset.as_str()) {
        return Err(format!("the quote is for asset {:?}, not {} (Neg-2)", s("asset"), req.asset));
    }
    match s("asset_status") {
        None | Some("OK") | Some("RESERVE_RATIO_WIDENED") => {}
        Some(other) => return Err(format!("the maker reports asset status {other:?}")),
    }
    if s("escrow_program_id") != Some(profile::ESCROW_PROGRAM_ID) {
        return Err("the maker quotes another escrow program than the pinned deployment".into());
    }
    if uint(raw.get("deployer_fee_bps"), "deployer_fee_bps")? != u64::from(profile::ESCROW_FEE_BPS) {
        return Err("the maker quotes another deployer fee than the pinned deployment".into());
    }
    let payout = digits_u64(raw.get("payout_amount"), "payout_amount")?;
    if payout != req.payout_amount {
        return Err(format!("the quote pays {payout} lamports, not the requested {}", req.payout_amount));
    }
    if !crate::pure::devnet_swap_cap_ok(payout) {
        return Err(format!("{payout} lamports exceed the Devnet per-swap cap"));
    }
    let target = digits_u64(raw.get("target_amount"), "target_amount")?;
    if target == 0 {
        return Err("the quote has target_amount 0".into());
    }
    let stipend = digits_u64(raw.get("claim_stipend_lamports"), "claim_stipend_lamports")?;
    req.bounds.check(&req.direction, target, stipend)?;
    let min_conf = uint(raw.get("target_min_conf"), "target_min_conf")?;
    if min_conf == 0 || min_conf > 1_000 {
        return Err(format!("target_min_conf {min_conf} is out of range"));
    }
    let claim_window = uint(raw.get("claim_window_s"), "claim_window_s")?;
    if claim_window < u64::from(parnote_sdk_core::consts::SDK_CLAIM_WINDOW_FLOOR) {
        return Err("claim_window_s below the 1,800 s floor".into());
    }
    let t0_offset = uint(raw.get("t0_offset_s"), "t0_offset_s")?;
    let t2_offset = uint(raw.get("t2_offset_s"), "t2_offset_s")?;
    let maker_is_alice = taker_role(&req.direction)? == "bob";
    let min_t2_offset = parnote_sdk_core::swap::rules::min_t2_offset_for_policy(
        maker_is_alice,
        i64::try_from(t0_offset).unwrap_or(i64::MAX),
        u32::try_from(min_conf).unwrap_or(u32::MAX),
        u32::try_from(claim_window).unwrap_or(u32::MAX),
    ) as u64;
    if t2_offset < min_t2_offset {
        return Err(format!("t2_offset_s {t2_offset} is below the policy minimum {min_t2_offset}"));
    }
    if t2_offset > MAX_T2_OFFSET_S {
        return Err(format!("t2_offset_s {t2_offset} is above {MAX_T2_OFFSET_S}"));
    }
    let expires_at = raw.get("expires_at").and_then(Value::as_i64).ok_or("expires_at missing")?;
    if expires_at <= now_utc {
        return Err("the quote has expired".into());
    }
    let maker_key = pubkey(raw.get("maker_key"), "maker_key")?;
    let pc = raw.get("pow_challenge").ok_or("pow_challenge missing")?;
    let nonce = hex_str::<16>(pc.get("nonce_hex"), "pow_challenge.nonce_hex")?;
    let bits = uint(pc.get("pow_bits"), "pow_challenge.pow_bits")?;
    if bits > MAX_MAKER_POW_BITS {
        return Err(format!("the maker asks {bits} PoW bits (the browser accepts at most {MAX_MAKER_POW_BITS})"));
    }
    if pc.get("maker_key").and_then(Value::as_str).is_some_and(|k| k != maker_key.to_base58()) {
        return Err("pow_challenge.maker_key differs from maker_key".into());
    }
    let quote_id = hex_str::<16>(raw.get("quote_id"), "quote_id")?;
    if quote_id != nonce {
        return Err("quote_id is not the PoW nonce (single-use binding)".into());
    }
    let echo = raw.get("signed_quote").filter(|v| v.is_object()).ok_or("signed_quote missing")?;
    let echo_id = echo.get("quote_id").and_then(Value::as_str).map(str::to_ascii_lowercase);
    if echo_id.as_deref() != Some(nonce.as_str()) {
        return Err("signed_quote.quote_id is not bound to the PoW nonce".into());
    }
    Ok(json!({
        "direction": req.direction,
        "asset": req.asset,
        "wire_asset": wire,
        "role": taker_role(&req.direction)?,
        "t0_profile": taker_t0_profile(&req.direction)?,
        "quote_id": quote_id,
        "signed_quote": echo,
        "maker_key": maker_key.to_base58(),
        "payout_amount": payout.to_string(),
        "target_amount": target.to_string(),
        "claim_stipend": stipend.to_string(),
        "target_min_conf": min_conf,
        "claim_window": claim_window,
        "t0_offset_s": t0_offset,
        "t2_offset_s": t2_offset,
        "negotiated_at": now_utc,
        "bid_e8": s("bid_e8"),
        "ask_e8": s("ask_e8"),
        "include_oracle_memo_default": raw.get("include_oracle_memo_default").and_then(Value::as_bool).unwrap_or(true),
        "pow_nonce_hex": nonce,
        "pow_bits": bits,
        "expires_at": expires_at,
        "bounds": req.bounds.to_json(),
    }))
}

// ----------------------------------------------------------------- init ----

/// The taker's own contribution to `/swap/init`.
#[derive(Debug, Clone)]
pub struct TakerOffer {
    pub auth: String,
    pub spend_pub_hex: String,
    pub view_pub_hex: String,
    pub salt_hex: String,
    pub zeph_height_hint: u64,
    pub include_oracle_memo: bool,
}

/// The `POST /swap/init` body (without `pow.solution_hex`) and its
/// Section 5.1 `request_hash`.
pub fn init_body(quote: &Value, offer: &TakerOffer) -> Result<(Value, [u8; 32]), String> {
    let q = |k: &str| quote.get(k).cloned().ok_or_else(|| format!("checked quote lacks {k}"));
    pubkey(Some(&json!(offer.auth)), "taker_auth_pubkey")?;
    let mut o = Map::new();
    o.insert("quote_id".into(), q("quote_id")?);
    o.insert("signed_quote".into(), q("signed_quote")?);
    o.insert("direction".into(), q("direction")?);
    o.insert("asset".into(), q("asset")?);
    o.insert("payout_amount".into(), q("payout_amount")?);
    o.insert("target_amount".into(), q("target_amount")?);
    // The browser opens only public escrows (`open_swap_public`); for
    // `zph_to_sol` the maker opens, with the same public opening.
    o.insert("opening".into(), json!("open_swap_public"));
    o.insert("taker_auth_pubkey".into(), json!(offer.auth));
    o.insert(
        "taker_offer".into(),
        json!({
            "spend_pub_hex": hex_str::<32>(Some(&json!(offer.spend_pub_hex)), "spend_pub_hex")?,
            "view_pub_hex": hex_str::<32>(Some(&json!(offer.view_pub_hex)), "view_pub_hex")?,
            "salt_hex": hex_str::<16>(Some(&json!(offer.salt_hex)), "salt_hex")?,
        }),
    );
    o.insert("zeph_height_hint".into(), json!(offer.zeph_height_hint));
    o.insert("include_oracle_memo".into(), json!(offer.include_oracle_memo));
    o.insert("pow".into(), json!({ "nonce_hex": q("pow_nonce_hex")? }));
    let body = Value::Object(o);
    let h = request_hash(&body)?;
    Ok((body, h))
}

fn leading_zero_bits(d: &[u8]) -> u32 {
    let mut z = 0;
    for b in d {
        if *b == 0 {
            z += 8;
        } else {
            return z + b.leading_zeros();
        }
    }
    z
}

/// Section 5.1 digest of one candidate solution.
pub fn maker_pow_digest(maker_key: &[u8; 32], nonce: &[u8; 16], request_hash: &[u8; 32], solution: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(POW_DOMAIN)
        .chain_update(maker_key)
        .chain_update(nonce)
        .chain_update(request_hash)
        .chain_update(solution)
        .finalize()
        .into()
}

/// The first 8-byte little-endian counter in `[start, start + max_iters)`
/// whose Section 5.1 digest has `bits` leading zero bits, as hex.
pub fn solve_maker_pow(
    maker_key_b58: &str,
    nonce_hex: &str,
    request_hash_hex: &str,
    bits: u32,
    start: u64,
    max_iters: u64,
) -> Result<Option<String>, String> {
    if u64::from(bits) > MAX_MAKER_POW_BITS {
        return Err(format!("pow_bits {bits} above {MAX_MAKER_POW_BITS}"));
    }
    let key = Pubkey::from_base58(maker_key_b58).map_err(|e| format!("maker_key: {e}"))?.0;
    let nonce: [u8; 16] = hex::decode_n(nonce_hex).map_err(|_| "nonce_hex must be 32 hex characters")?;
    let rh: [u8; 32] = hex::decode_n(request_hash_hex).map_err(|_| "request_hash must be 64 hex characters")?;
    let base = Sha256::new().chain_update(POW_DOMAIN).chain_update(key).chain_update(nonce).chain_update(rh);
    let end = start.saturating_add(max_iters);
    let mut n = start;
    while n < end {
        let sol = n.to_le_bytes();
        let d = base.clone().chain_update(sol).finalize();
        if leading_zero_bits(&d) >= bits {
            return Ok(Some(hex::encode(&sol)));
        }
        n += 1;
    }
    Ok(None)
}

/// `t_ready_deadline - t0` coupling: `max(READY_DEADLINE_MIN_S, target_min_conf
/// * READY_DEADLINE_SECS_PER_CONF)` seconds (the maker's and
/// `rules::min_t2_offset_for_policy`'s `ready_span`).
pub fn ready_span_s(target_min_conf: u64) -> u64 {
    use parnote_sdk_core::consts::{READY_DEADLINE_MIN_S, READY_DEADLINE_SECS_PER_CONF};
    (READY_DEADLINE_MIN_S as u64).max(target_min_conf.saturating_mul(READY_DEADLINE_SECS_PER_CONF as u64))
}

/// The signed terms' timelocks against the checked quote's offsets, from the
/// negotiation time the quote was checked at (`walletd`'s `check_timelocks`):
///
/// - `claim_window >= SDK_CLAIM_WINDOW_FLOOR` (`1_800` s);
/// - `t0` and `t2` within `[-TIMELOCK_SKEW_S, +TIMELOCK_SLACK_S]` of
///   `negotiated_at + t0_offset_s` and `negotiated_at + t2_offset_s`;
/// - `t0 < t_ready_deadline <= negotiated_at + t0_offset_s + ready_span +
///   TIMELOCK_SLACK_S` (anchored to `t0`, never to `t2 - claim_window`);
/// - `t_ready_deadline + claim_window + MIN_REFUND_WINDOW <= t2`.
pub fn check_timelocks(t: &CommonSwapTerms, quote: &Value) -> Result<(), String> {
    let at = quote.get("negotiated_at").and_then(Value::as_i64).ok_or("checked quote lacks negotiated_at")?;
    let qu = |k: &str| quote.get(k).and_then(Value::as_u64).ok_or_else(|| format!("checked quote lacks {k}"));
    let (t0_offset, t2_offset, min_conf) = (qu("t0_offset_s")?, qu("t2_offset_s")?, qu("target_min_conf")?);
    if t.claim_window < parnote_sdk_core::consts::SDK_CLAIM_WINDOW_FLOOR {
        return Err("the terms carry a claim window below the 1,800 s floor".into());
    }
    let off = |o: u64| at.saturating_add(i64::try_from(o).unwrap_or(i64::MAX));
    let within = |v: i64, a: i64| v >= a.saturating_sub(TIMELOCK_SKEW_S) && v <= a.saturating_add(TIMELOCK_SLACK_S);
    if !within(t.t0, off(t0_offset)) {
        return Err("the terms carry a t0 outside the quoted offset".into());
    }
    let ready_at = off(t0_offset.saturating_add(ready_span_s(min_conf)));
    if t.t_ready_deadline <= t.t0
        || t.t_ready_deadline < off(t0_offset).saturating_sub(TIMELOCK_SKEW_S)
        || t.t_ready_deadline > ready_at.saturating_add(TIMELOCK_SLACK_S)
    {
        return Err("the terms carry a t_ready_deadline outside the quoted offsets".into());
    }
    if !within(t.t2, off(t2_offset)) {
        return Err("the terms carry a t2 outside the quoted offset".into());
    }
    if t.t2
        < t.t_ready_deadline
            .saturating_add(i64::from(t.claim_window))
            .saturating_add(parnote_sdk_core::consts::MIN_REFUND_WINDOW)
    {
        return Err("the terms leave less than MIN_REFUND_WINDOW (86,400 s) after the claim window".into());
    }
    Ok(())
}

/// Checks a `/swap/init` answer against the checked quote and the taker's
/// own offer; returns the agreed terms (ffi-common JSON names) and the
/// public negotiation fields.
pub fn check_init(raw: &Value, quote: &Value, offer: &TakerOffer) -> Result<Value, String> {
    reject_floats(raw)?;
    let terms_hex = raw.get("terms_hex").and_then(Value::as_str).ok_or("terms_hex missing")?;
    let bytes = hex::decode(&terms_hex.to_ascii_lowercase()).map_err(|_| "terms_hex is not hex")?;
    let core = SwapTerms::from_bytes(&bytes).map_err(|e| format!("terms_hex: {e}"))?;
    let prog = Pubkey::from_base58(profile::ESCROW_PROGRAM_ID).map_err(|e| e.to_string())?;
    let addrs = core.addresses(&prog);
    let t = CommonSwapTerms::from_core(&core);
    let swap_id = hex_str::<32>(raw.get("swap_id_hex"), "swap_id_hex")?;
    if swap_id != hex::encode(&addrs.terms_hash) {
        return Err("swap_id_hex is not the terms hash of terms_hex".into());
    }
    if raw.get("state_pda").and_then(Value::as_str) != Some(addrs.state.to_base58().as_str()) {
        return Err("state_pda is not the escrow state the terms derive".into());
    }
    let qs = |k: &str| quote.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let qu = |k: &str| quote.get(k).and_then(Value::as_u64).unwrap_or_default();
    if t.asset_chain_tag != qs("asset") {
        return Err(format!("the terms carry asset {}, not {} (Neg-2)", t.asset_chain_tag, qs("asset")));
    }
    if t.payout_amount.to_string() != qs("payout_amount") || t.target_amount.to_string() != qs("target_amount") {
        return Err("the terms do not carry the quoted amounts".into());
    }
    if t.claim_stipend.to_string() != qs("claim_stipend") {
        return Err("the terms do not carry the quoted claim stipend".into());
    }
    // The signed terms are what the escrow enforces: they must sit inside
    // the user-approved bounds themselves, not only through the quote.
    let bounds = PriceBounds::parse(quote.get("bounds").ok_or("checked quote lacks the user-approved price bounds")?)?;
    bounds.check(&qs("direction"), t.target_amount, t.claim_stipend)?;
    if u64::from(t.target_min_conf) != qu("target_min_conf") || u64::from(t.claim_window) != qu("claim_window") {
        return Err("the terms do not carry the quoted depth and claim window".into());
    }
    check_timelocks(&t, quote)?;
    let role = quote.get("role").and_then(Value::as_str).ok_or("checked quote lacks role")?;
    let (auth, s, u, salt) = match role {
        "alice" => (&t.alice_refund_auth, &t.s_a_hex, &t.u_a_hex, &t.alice_salt_hex),
        _ => (&t.bob_claim_auth, &t.s_b_hex, &t.u_b_hex, &t.bob_salt_hex),
    };
    if *auth != offer.auth
        || *s != offer.spend_pub_hex.to_ascii_lowercase()
        || *u != offer.view_pub_hex.to_ascii_lowercase()
        || *salt != offer.salt_hex.to_ascii_lowercase()
    {
        return Err("the terms do not carry the taker's own keys, salt and authority in its role".into());
    }
    if t.zeph_height_hint > offer.zeph_height_hint {
        return Err("the terms carry a target height hint above the taker's tip".into());
    }
    let include = raw.get("include_oracle_memo").and_then(Value::as_bool).ok_or("include_oracle_memo missing")?;
    if include && !offer.include_oracle_memo {
        return Err("the maker turned the oracle memo on although the taker opted out".into());
    }
    let memo = match raw.get("oracle_memo") {
        None | Some(Value::Null) => None,
        Some(Value::String(m)) if m.len() <= 200 => Some(m.clone()),
        _ => return Err("oracle_memo must be a short string or null".into()),
    };
    if include != memo.is_some() {
        return Err("oracle_memo must be present exactly when include_oracle_memo is true".into());
    }
    let poks = raw.get("maker_poks").ok_or("maker_poks missing")?;
    let spend_pok = hex_str::<64>(poks.get("spend_pok_hex"), "maker_poks.spend_pok_hex")?;
    let view_pok = hex_str::<64>(poks.get("view_pok_hex"), "maker_poks.view_pok_hex")?;
    let token = short_text(raw.get("session_token"), "session_token", 512)?;
    Ok(json!({
        "swap_id_hex": swap_id,
        "state_pda": addrs.state.to_base58(),
        "terms": crate::swap::terms_json(&t),
        "role": role,
        "t0_profile": quote.get("t0_profile"),
        "direction": quote.get("direction"),
        "include_oracle_memo": include,
        "oracle_memo": memo,
        "maker_poks": { "spend_pok_hex": spend_pok, "view_pok_hex": view_pok },
        "session_token": token,
    }))
}

/// The `POST /swap/confirm` body (Section 6).
pub fn confirm_body(swap_id_hex: &str, session_token: &str, poks: &Value) -> Result<Value, String> {
    let id = hex_str::<32>(Some(&json!(swap_id_hex)), "swap_id_hex")?;
    let token = short_text(Some(&json!(session_token)), "session_token", 512)?;
    Ok(json!({
        "swap_id_hex": id,
        "session_token": token,
        "taker_poks": {
            "spend_pok_hex": hex_str::<64>(poks.get("spend_pok_hex"), "spend_pok_hex")?,
            "view_pok_hex": hex_str::<64>(poks.get("view_pok_hex"), "view_pok_hex")?,
        },
    }))
}
