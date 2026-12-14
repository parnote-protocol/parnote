// SPDX-License-Identifier: AGPL-3.0-or-later
//! The taker side of the maker HTTP API (`MAKER_API.md` Sections 3, 5, 6)
//! for the swap executor, checked against the summary the user confirmed
//! out of band.
//!
//! Ported from `sdk/parnote-sdk-wasm/src/negotiate.rs` (`MIT OR
//! Apache-2.0`, same authors) with one tightening: walletd does not take
//! price bounds from a page, it requires the quote and the signed terms to
//! carry exactly the amounts, stipend, fee, depth and claim window of the
//! confirmed `summary` (whose digest the user approved). Every failure is a
//! stable reason token.
//!
//! The signed terms are also bound to what the user approved in time and
//! price, before anything is signed or funded:
//!
//! - Timelocks: `t0` and `t2` must sit at the confirmed `t0_offset_s` and
//!   `t2_offset_s` from the negotiation time, and `t_ready_deadline` at most
//!   at `t0_offset_s + ready_span` (`ready_span = max(READY_DEADLINE_MIN_S,
//!   target_min_conf * READY_DEADLINE_SECS_PER_CONF)`, the coupling the
//!   maker and `rules::min_t2_offset_for_policy` use), no earlier than
//!   [`TIMELOCK_SKEW_S`] before and no later than [`TIMELOCK_SLACK_S`] after
//!   (the maker adds its negotiation lifetime and lock margin, under 20
//!   minutes by default). A maker can therefore not stretch the windows that
//!   lock the taker's funds (in particular not `t_ready_deadline` towards
//!   `t2 - claim_window - MIN_REFUND_WINDOW` under a long policy `t2`). The
//!   claim window is at least `SDK_CLAIM_WINDOW_FLOOR` (`1_800` s), above the
//!   bare on-chain `MIN_CLAIM_WINDOW` (`1_200` s).
//! - Price: the terms' output may fall short of the confirmed `quoted_out`,
//!   and their input exceed `amount_in`, by at most `max_slippage_bps` in
//!   total, and the output never below `min_out`. (The exact-equality check
//!   that follows is stricter still; the slippage bound stays as a second,
//!   independent line.)
//!
//! Flow: [`check_quote`] (the firm quote fetched at `swap.prepare`), then
//! [`init_body`] and [`solve_pow`] for `POST /swap/init`, then
//! [`check_init`] on its answer, then [`confirm_body`] for `POST
//! /swap/confirm` once `check_agreed_terms` passed.

use parnote_ffi_common::types::{CommonPartyPoks, CommonSwapTerms};
use parnote_sdk_core::escrow::SwapTerms;
use parnote_sdk_core::hex;
use parnote_sdk_core::solana::pubkey::Pubkey;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::jcs::to_jcs;
use crate::profile;

/// Section 5.1 PoW domain.
pub const POW_DOMAIN: &[u8] = b"parnote-pow-v1";
/// Highest `pow_bits` walletd accepts (about 2^24 hashes on average).
pub const MAX_POW_BITS: u64 = 24;
/// How much earlier than the confirmed offsets a timelock may fall (clock
/// skew between walletd and the maker).
pub const TIMELOCK_SKEW_S: i64 = 300;
/// How much later than the confirmed offsets a timelock may fall.
pub const TIMELOCK_SLACK_S: i64 = 1800;

type R<T> = Result<T, String>;

fn tok(s: &str) -> String {
    s.to_owned()
}

fn dec(v: Option<&Value>, what: &str) -> R<u64> {
    let s = v.and_then(Value::as_str).ok_or_else(|| format!("{what}_not_decimal_string"))?;
    crate::proto::parse_dec_u64(s).ok_or_else(|| format!("{what}_not_decimal_string"))
}

fn uint(v: Option<&Value>, what: &str) -> R<u64> {
    v.and_then(crate::frame::as_u64).ok_or_else(|| format!("{what}_not_integer"))
}

fn hex_n<const N: usize>(v: Option<&Value>, what: &str) -> R<String> {
    let s = v.and_then(Value::as_str).ok_or_else(|| format!("{what}_missing"))?;
    let lower = s.to_ascii_lowercase();
    hex::decode_n::<N>(&lower).map_err(|_| format!("{what}_not_hex"))?;
    Ok(lower)
}

fn reject_floats(v: &Value) -> R<()> {
    match v {
        Value::Number(n) if n.is_f64() => Err(tok("json_float")),
        Value::Array(a) => a.iter().try_for_each(reject_floats),
        Value::Object(m) => m.values().try_for_each(reject_floats),
        _ => Ok(()),
    }
}

fn sum_str<'a>(summary: &'a Value, k: &str) -> &'a str {
    summary.get(k).and_then(Value::as_str).unwrap_or("")
}

fn sum_u64(summary: &Value, k: &str) -> u64 {
    summary.get(k).and_then(Value::as_u64).unwrap_or(u64::MAX)
}

/// A firm quote checked for execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedQuote {
    pub direction: String,
    pub asset: String,
    /// `alice` (`sol_to_zph`) or `bob` (`zph_to_sol`).
    pub role: &'static str,
    pub quote_id: String,
    pub signed_quote: Value,
    pub maker_key: String,
    pub payout_amount: u64,
    pub target_amount: u64,
    pub claim_stipend: u64,
    pub target_min_conf: u64,
    pub claim_window: u64,
    pub include_oracle_memo_default: bool,
    pub pow_nonce_hex: String,
    pub pow_bits: u64,
    pub expires_at: u64,
    /// The confirmed timelock offsets (seconds from negotiation).
    pub t0_offset_s: u64,
    pub t2_offset_s: u64,
    /// The confirmed amounts and slippage bound.
    pub amount_in: u64,
    pub quoted_out: u64,
    pub min_out: u64,
    pub max_slippage_bps: u64,
}

/// Checks the raw `GET /quote` answer against the confirmed `summary` and
/// the pinned deployment `cx`, including the maker's Ed25519 signature over
/// the `signed_quote` echo with the confirmed (pinned) maker key
/// ([`crate::quote::verify_signed_quote`], `Razzer R2 N3`), before anything
/// is signed or funded.
pub fn check_quote(raw: &Value, summary: &Value, now_utc: u64, cx: &crate::quote::QuoteSigContext) -> R<CheckedQuote> {
    reject_floats(raw)?;
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    let direction = sum_str(summary, "direction").to_owned();
    let role = match direction.as_str() {
        "sol_to_zph" => "alice",
        "zph_to_sol" => "bob",
        _ => return Err(tok("summary_direction")),
    };
    if s("direction") != Some(direction.as_str()) {
        return Err(tok("quote_direction_mismatch"));
    }
    let asset = sum_str(summary, "pair").to_owned();
    if s("asset") != Some(asset.as_str()) || crate::zephyr::wire_asset(&asset).is_none() {
        return Err(tok("quote_asset_mismatch"));
    }
    match s("asset_status") {
        None | Some("OK") | Some("RESERVE_RATIO_WIDENED") => {}
        Some(_) => return Err(tok("quote_asset_status")),
    }
    if s("escrow_program_id") != Some(profile::ESCROW_PROGRAM_ID) {
        return Err(tok("quote_escrow_program_not_pinned"));
    }
    if uint(raw.get("deployer_fee_bps"), "deployer_fee_bps")? != u64::from(profile::ESCROW_FEE_BPS)
        || sum_u64(summary, "deployer_fee_bps") != u64::from(profile::ESCROW_FEE_BPS)
    {
        return Err(tok("quote_fee_tier_not_pinned"));
    }
    let payout = dec(raw.get("payout_amount"), "payout_amount")?;
    let target = dec(raw.get("target_amount"), "target_amount")?;
    let stipend = dec(raw.get("claim_stipend_lamports"), "claim_stipend_lamports")?;
    let fee = dec(raw.get("deployer_fee_lamports"), "deployer_fee_lamports")?;
    if payout.to_string() != sum_str(summary, "payout_lamports")
        || target.to_string() != sum_str(summary, "target_amount")
        || stipend.to_string() != sum_str(summary, "claim_stipend_lamports")
        || fee.to_string() != sum_str(summary, "deployer_fee_lamports")
        || target == 0
    {
        return Err(tok("quote_amounts_differ_from_confirmed_summary"));
    }
    let min_conf = uint(raw.get("target_min_conf"), "target_min_conf")?;
    let claim_window = uint(raw.get("claim_window_s"), "claim_window_s")?;
    if min_conf != sum_u64(summary, "target_min_conf")
        || claim_window != sum_u64(summary, "claim_window_s")
        || min_conf == 0
        || min_conf > 1_000
    {
        return Err(tok("quote_depth_or_window_differs_from_confirmed_summary"));
    }
    if claim_window < u64::from(parnote_sdk_core::consts::SDK_CLAIM_WINDOW_FLOOR) {
        return Err(tok("quote_claim_window_below_sdk_floor"));
    }
    let t0_offset_s = uint(raw.get("t0_offset_s"), "t0_offset_s")?;
    let t2_offset_s = uint(raw.get("t2_offset_s"), "t2_offset_s")?;
    let min_t2_offset_s = parnote_sdk_core::swap::rules::min_t2_offset_for_policy(
        role == "bob",
        i64::try_from(t0_offset_s).unwrap_or(i64::MAX),
        u32::try_from(min_conf).unwrap_or(u32::MAX),
        u32::try_from(claim_window).unwrap_or(u32::MAX),
    ) as u64;
    if t0_offset_s != sum_u64(summary, "t0_offset_s")
        || t2_offset_s != sum_u64(summary, "t2_offset_s")
        || t2_offset_s < min_t2_offset_s
        || t2_offset_s > 30 * 24 * 3600
    {
        return Err(tok("quote_timelocks_differ_from_confirmed_summary"));
    }
    let sum_dec = |k: &str| crate::proto::parse_dec_u64(sum_str(summary, k)).ok_or_else(|| format!("summary_{k}"));
    let amount_in = sum_dec("amount_in")?;
    let quoted_out = sum_dec("quoted_out")?;
    let min_out = sum_dec("min_out")?;
    let max_slippage_bps = sum_u64(summary, "max_slippage_bps");
    if amount_in == 0 || quoted_out == 0 || min_out == 0 || min_out > quoted_out || max_slippage_bps > 10_000 {
        return Err(tok("summary_amounts_or_slippage"));
    }
    let expires_at = uint(raw.get("expires_at"), "expires_at")?;
    if expires_at <= now_utc {
        return Err(tok("quote_expired_before_execution"));
    }
    let maker_key = s("maker_key").ok_or_else(|| tok("maker_key_missing"))?;
    Pubkey::from_base58(maker_key).map_err(|_| tok("maker_key_not_base58"))?;
    if maker_key != sum_str(summary, "maker_id") {
        return Err(tok("quote_maker_differs_from_confirmed_summary"));
    }
    let pc = raw.get("pow_challenge").ok_or_else(|| tok("pow_challenge_missing"))?;
    let nonce = hex_n::<16>(pc.get("nonce_hex"), "pow_nonce")?;
    let bits = uint(pc.get("pow_bits"), "pow_bits")?;
    if bits > MAX_POW_BITS {
        return Err(tok("pow_bits_above_limit"));
    }
    if pc.get("maker_key").and_then(Value::as_str).is_some_and(|k| k != maker_key) {
        return Err(tok("pow_maker_key_mismatch"));
    }
    let quote_id = hex_n::<16>(raw.get("quote_id"), "quote_id")?;
    if quote_id != nonce {
        return Err(tok("quote_id_not_pow_nonce"));
    }
    if quote_id != sum_str(summary, "firm_quote_id") {
        return Err(tok("quote_id_differs_from_confirmed_summary"));
    }
    let echo = raw.get("signed_quote").filter(|v| v.is_object()).ok_or_else(|| tok("signed_quote_missing"))?;
    if echo.get("quote_id").and_then(Value::as_str).map(str::to_ascii_lowercase).as_deref() != Some(nonce.as_str()) {
        return Err(tok("signed_quote_not_bound_to_pow_nonce"));
    }
    crate::quote::verify_signed_quote(raw, maker_key, cx).map_err(tok)?;
    Ok(CheckedQuote {
        direction,
        asset,
        role,
        quote_id,
        signed_quote: echo.clone(),
        maker_key: maker_key.to_owned(),
        payout_amount: payout,
        target_amount: target,
        claim_stipend: stipend,
        target_min_conf: min_conf,
        claim_window,
        include_oracle_memo_default: raw.get("include_oracle_memo_default").and_then(Value::as_bool).unwrap_or(true),
        pow_nonce_hex: nonce,
        pow_bits: bits,
        expires_at,
        t0_offset_s,
        t2_offset_s,
        amount_in,
        quoted_out,
        min_out,
        max_slippage_bps,
    })
}

/// `t_ready_deadline - t0` coupling: `max(READY_DEADLINE_MIN_S, target_min_conf
/// * READY_DEADLINE_SECS_PER_CONF)` seconds (the maker's and
/// `rules::min_t2_offset_for_policy`'s `ready_span`).
pub fn ready_span_s(target_min_conf: u64) -> u64 {
    use parnote_sdk_core::consts::{READY_DEADLINE_MIN_S, READY_DEADLINE_SECS_PER_CONF};
    (READY_DEADLINE_MIN_S as u64).max(target_min_conf.saturating_mul(READY_DEADLINE_SECS_PER_CONF as u64))
}

/// The terms' timelocks against the confirmed offsets (module docs).
pub fn check_timelocks(t: &CommonSwapTerms, q: &CheckedQuote, now_utc: i64) -> R<()> {
    let off = |o: u64| now_utc.saturating_add(i64::try_from(o).unwrap_or(i64::MAX));
    let within = |v: i64, at: i64| v >= at.saturating_sub(TIMELOCK_SKEW_S) && v <= at.saturating_add(TIMELOCK_SLACK_S);
    if !within(t.t0, off(q.t0_offset_s)) {
        return Err(tok("terms_t0_outside_confirmed_offset"));
    }
    if t.claim_window < parnote_sdk_core::consts::SDK_CLAIM_WINDOW_FLOOR {
        return Err(tok("terms_claim_window_below_sdk_floor"));
    }
    let ready_at = off(q.t0_offset_s.saturating_add(ready_span_s(q.target_min_conf)));
    if t.t_ready_deadline <= t.t0
        || t.t_ready_deadline < off(q.t0_offset_s).saturating_sub(TIMELOCK_SKEW_S)
        || t.t_ready_deadline > ready_at.saturating_add(TIMELOCK_SLACK_S)
    {
        return Err(tok("terms_t_ready_deadline_outside_confirmed_offsets"));
    }
    if !within(t.t2, off(q.t2_offset_s)) {
        return Err(tok("terms_t2_outside_confirmed_offset"));
    }
    if t.t2
        < t.t_ready_deadline
            .saturating_add(i64::from(t.claim_window))
            .saturating_add(parnote_sdk_core::consts::MIN_REFUND_WINDOW)
    {
        return Err(tok("terms_windows_not_disjoint"));
    }
    Ok(())
}

/// The terms' price against the confirmed quote and `max_slippage_bps`
/// (module docs).
pub fn check_slippage(t: &CommonSwapTerms, q: &CheckedQuote) -> R<()> {
    let (got_in, got_out) = match q.role {
        "alice" => (t.payout_amount, t.target_amount),
        _ => (t.target_amount, t.payout_amount),
    };
    if got_out < q.min_out {
        return Err(tok("terms_output_below_min_out"));
    }
    let bps = |num: u64, den: u64| -> u128 { (u128::from(num) * 10_000).div_ceil(u128::from(den.max(1))) };
    let short = bps(q.quoted_out.saturating_sub(got_out), q.quoted_out);
    let over = bps(got_in.saturating_sub(q.amount_in), q.amount_in);
    if short + over > u128::from(q.max_slippage_bps) {
        return Err(tok("terms_slippage_exceeds_max_slippage_bps"));
    }
    Ok(())
}

/// The taker's own contribution to `/swap/init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakerOffer {
    pub auth: String,
    pub spend_pub_hex: String,
    pub view_pub_hex: String,
    pub salt_hex: String,
    pub zeph_height_hint: u64,
    pub include_oracle_memo: bool,
}

/// Section 5.1 `request_hash`: SHA-256 over the JCS of `body` without
/// `pow.solution_hex`.
pub fn request_hash(body: &Value) -> R<[u8; 32]> {
    let mut stripped = body.clone();
    if let Some(p) = stripped.get_mut("pow").and_then(Value::as_object_mut) {
        p.remove("solution_hex");
    }
    let c = to_jcs(&stripped).map_err(|_| tok("jcs"))?;
    Ok(Sha256::digest(c.as_bytes()).into())
}

/// The `POST /swap/init` body (without `pow.solution_hex`) and its hash.
pub fn init_body(q: &CheckedQuote, o: &TakerOffer) -> R<(Value, [u8; 32])> {
    Pubkey::from_base58(&o.auth).map_err(|_| tok("taker_auth_not_base58"))?;
    let mut m = Map::new();
    m.insert("quote_id".into(), json!(q.quote_id));
    m.insert("signed_quote".into(), q.signed_quote.clone());
    m.insert("direction".into(), json!(q.direction));
    m.insert("asset".into(), json!(q.asset));
    m.insert("payout_amount".into(), json!(q.payout_amount.to_string()));
    m.insert("target_amount".into(), json!(q.target_amount.to_string()));
    m.insert("opening".into(), json!("open_swap_public"));
    m.insert("taker_auth_pubkey".into(), json!(o.auth));
    m.insert(
        "taker_offer".into(),
        json!({
            "spend_pub_hex": hex_n::<32>(Some(&json!(o.spend_pub_hex)), "spend_pub")?,
            "view_pub_hex": hex_n::<32>(Some(&json!(o.view_pub_hex)), "view_pub")?,
            "salt_hex": hex_n::<16>(Some(&json!(o.salt_hex)), "salt")?,
        }),
    );
    m.insert("zeph_height_hint".into(), json!(o.zeph_height_hint));
    m.insert("include_oracle_memo".into(), json!(o.include_oracle_memo));
    m.insert("pow".into(), json!({"nonce_hex": q.pow_nonce_hex}));
    let body = Value::Object(m);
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
pub fn pow_digest(maker_key: &[u8; 32], nonce: &[u8; 16], rh: &[u8; 32], solution: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(POW_DOMAIN)
        .chain_update(maker_key)
        .chain_update(nonce)
        .chain_update(rh)
        .chain_update(solution)
        .finalize()
        .into()
}

/// The first 8-byte little-endian counter whose digest has `bits` leading
/// zero bits, as 16 hex characters (searches at most `64 * 2^bits`).
pub fn solve_pow(maker_key_b58: &str, nonce_hex: &str, rh: &[u8; 32], bits: u64) -> R<String> {
    if bits > MAX_POW_BITS {
        return Err(tok("pow_bits_above_limit"));
    }
    let key = Pubkey::from_base58(maker_key_b58).map_err(|_| tok("maker_key_not_base58"))?.0;
    let nonce: [u8; 16] = hex::decode_n(nonce_hex).map_err(|_| tok("pow_nonce_not_hex"))?;
    let base = Sha256::new().chain_update(POW_DOMAIN).chain_update(key).chain_update(nonce).chain_update(rh);
    let limit = 64u64 << bits;
    for n in 0..limit {
        let sol = n.to_le_bytes();
        let d = base.clone().chain_update(sol).finalize();
        if u64::from(leading_zero_bits(&d)) >= bits {
            return Ok(hex::encode(&sol));
        }
    }
    Err(tok("pow_not_found"))
}

/// The agreed terms and negotiation fields of a checked `/swap/init` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreed {
    pub swap_id_hex: String,
    pub state_pda: String,
    pub terms: CommonSwapTerms,
    pub include_oracle_memo: bool,
    pub oracle_memo: Option<String>,
    pub maker_poks: CommonPartyPoks,
    pub session_token: String,
}

/// Checks the `/swap/init` answer against the checked quote and the offer,
/// at negotiation time `now_utc` (seconds).
pub fn check_init(raw: &Value, q: &CheckedQuote, o: &TakerOffer, now_utc: i64) -> R<Agreed> {
    reject_floats(raw)?;
    let terms_hex = raw.get("terms_hex").and_then(Value::as_str).ok_or_else(|| tok("terms_hex_missing"))?;
    let bytes = hex::decode(&terms_hex.to_ascii_lowercase()).map_err(|_| tok("terms_hex_not_hex"))?;
    let core = SwapTerms::from_bytes(&bytes).map_err(|_| tok("terms_hex_not_swap_terms"))?;
    let prog = Pubkey::from_base58(profile::ESCROW_PROGRAM_ID).map_err(|_| tok("pin"))?;
    let addrs = core.addresses(&prog);
    let t = CommonSwapTerms::from_core(&core);
    let swap_id = hex_n::<32>(raw.get("swap_id_hex"), "swap_id_hex")?;
    if swap_id != hex::encode(&addrs.terms_hash) {
        return Err(tok("swap_id_not_terms_hash"));
    }
    if raw.get("state_pda").and_then(Value::as_str) != Some(addrs.state.to_base58().as_str()) {
        return Err(tok("state_pda_not_derived_from_terms"));
    }
    if t.asset_chain_tag != q.asset {
        return Err(tok("terms_asset_mismatch"));
    }
    check_slippage(&t, q)?;
    check_timelocks(&t, q, now_utc)?;
    if t.payout_amount != q.payout_amount || t.target_amount != q.target_amount || t.claim_stipend != q.claim_stipend {
        return Err(tok("terms_amounts_differ_from_confirmed_summary"));
    }
    if u64::from(t.target_min_conf) != q.target_min_conf || u64::from(t.claim_window) != q.claim_window {
        return Err(tok("terms_depth_or_window_differ_from_confirmed_summary"));
    }
    let (auth, s, u, salt) = match q.role {
        "alice" => (&t.alice_refund_auth, &t.s_a_hex, &t.u_a_hex, &t.alice_salt_hex),
        _ => (&t.bob_claim_auth, &t.s_b_hex, &t.u_b_hex, &t.bob_salt_hex),
    };
    if *auth != o.auth
        || *s != o.spend_pub_hex.to_ascii_lowercase()
        || *u != o.view_pub_hex.to_ascii_lowercase()
        || *salt != o.salt_hex.to_ascii_lowercase()
    {
        return Err(tok("terms_do_not_carry_taker_keys"));
    }
    if t.zeph_height_hint > o.zeph_height_hint {
        return Err(tok("terms_height_hint_above_taker_tip"));
    }
    let include =
        raw.get("include_oracle_memo").and_then(Value::as_bool).ok_or_else(|| tok("include_oracle_memo_missing"))?;
    if include && !o.include_oracle_memo {
        return Err(tok("maker_forced_oracle_memo"));
    }
    let memo = match raw.get("oracle_memo") {
        None | Some(Value::Null) => None,
        Some(Value::String(m)) if m.len() <= 200 => Some(m.clone()),
        _ => return Err(tok("oracle_memo_bad")),
    };
    if include != memo.is_some() {
        return Err(tok("oracle_memo_presence_mismatch"));
    }
    let poks = raw.get("maker_poks").ok_or_else(|| tok("maker_poks_missing"))?;
    let maker_poks = CommonPartyPoks {
        spend_pok_hex: hex_n::<64>(poks.get("spend_pok_hex"), "maker_spend_pok")?,
        view_pok_hex: hex_n::<64>(poks.get("view_pok_hex"), "maker_view_pok")?,
    };
    let token = raw.get("session_token").and_then(Value::as_str).ok_or_else(|| tok("session_token_missing"))?;
    if token.is_empty() || token.len() > 512 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(tok("session_token_bad"));
    }
    Ok(Agreed {
        swap_id_hex: swap_id,
        state_pda: addrs.state.to_base58(),
        terms: t,
        include_oracle_memo: include,
        oracle_memo: memo,
        maker_poks,
        session_token: token.to_owned(),
    })
}

/// The `POST /swap/confirm` body (Section 6).
pub fn confirm_body(a: &Agreed, poks: &CommonPartyPoks) -> R<Value> {
    Ok(json!({
        "swap_id_hex": a.swap_id_hex,
        "session_token": a.session_token,
        "taker_poks": {
            "spend_pok_hex": hex_n::<64>(Some(&json!(poks.spend_pok_hex)), "spend_pok")?,
            "view_pok_hex": hex_n::<64>(Some(&json!(poks.view_pok_hex)), "view_pok")?,
        },
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The signing test maker (`crate::quote::test_maker_sk`).
    pub const MAKER: &str = crate::quote::TEST_MAKER_KEY;

    fn dev() -> crate::quote::QuoteSigContext {
        crate::quote::QuoteSigContext::for_network(crate::config::Network::Devnet).unwrap()
    }

    /// [`super::check_quote`] with the pinned Devnet context.
    fn check_quote(raw: &Value, summary: &Value, now_utc: u64) -> R<CheckedQuote> {
        super::check_quote(raw, summary, now_utc, &dev())
    }
    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    pub fn summary() -> Value {
        json!({
            "direction": "sol_to_zph", "pair": "zephyr:ZPH", "maker_id": MAKER,
            "payout_lamports": "1000000000", "target_amount": "49786400422025",
            "claim_stipend_lamports": "5000000", "deployer_fee_lamports": "5000000",
            "deployer_fee_bps": 50, "target_min_conf": 10, "claim_window_s": 1800,
            "firm_quote_id": NONCE, "t0_offset_s": 3600, "t2_offset_s": 604800,
            "amount_in": "1000000000", "quoted_out": "49786400422025", "min_out": "49000000000000",
            "max_slippage_bps": 100,
        })
    }

    pub fn raw_quote() -> Value {
        let mut r = json!({
            "asset": "zephyr:ZPH", "asset_status": "OK", "claim_stipend_lamports": "5000000",
            "claim_window_s": 1800, "deployer_fee_bps": 50, "deployer_fee_lamports": "5000000",
            "direction": "sol_to_zph", "escrow_program_id": profile::ESCROW_PROGRAM_ID,
            "expires_at": 1_796_350_120u64, "include_oracle_memo_default": true, "maker_key": MAKER,
            "payout_amount": "1000000000",
            "pow_challenge": {"expires_at": 1_796_350_120u64, "maker_key": MAKER, "nonce_hex": NONCE, "pow_bits": 8},
            "quote_id": NONCE, "t0_offset_s": 3600, "t2_offset_s": 604800,
            "target_amount": "49786400422025", "target_min_conf": 10
        });
        crate::quote::sign_test_quote(&mut r, &crate::quote::test_maker_sk());
        r
    }

    #[test]
    fn quote_must_match_the_confirmed_summary_exactly() {
        let q = check_quote(&raw_quote(), &summary(), 1_796_350_000).unwrap();
        assert_eq!((q.role, q.pow_bits, q.payout_amount), ("alice", 8, 1_000_000_000));
        for (k, v, want) in [
            ("target_amount", json!("1"), "quote_amounts_differ_from_confirmed_summary"),
            ("escrow_program_id", json!(profile::POOL_PROGRAM_ID), "quote_escrow_program_not_pinned"),
            ("deployer_fee_bps", json!(100), "quote_fee_tier_not_pinned"),
            ("quote_id", json!("ff".repeat(16)), "quote_id_not_pow_nonce"),
            ("claim_window_s", json!(600), "quote_depth_or_window_differs_from_confirmed_summary"),
            ("asset", json!("zephyr:ZSD"), "quote_asset_mismatch"),
            ("signed_quote", json!({"quote_id": "00".repeat(16)}), "signed_quote_not_bound_to_pow_nonce"),
        ] {
            let mut r = raw_quote();
            r[k] = v;
            assert_eq!(check_quote(&r, &summary(), 1_796_350_000).unwrap_err(), want, "{k}");
        }
        assert_eq!(check_quote(&raw_quote(), &summary(), 1_796_350_120).unwrap_err(), "quote_expired_before_execution");
        // Razzer R2 N3: the executor re-verifies the maker's signature over the
        // echo before anything is signed or funded.
        let mut r = raw_quote();
        r["signed_quote"]["signature_hex"] = json!("00".repeat(64));
        assert_eq!(check_quote(&r, &summary(), 1_796_350_000).unwrap_err(), "signed_quote_signature_invalid");
        let mut r = raw_quote();
        r["signed_quote"]["price_e8"] = json!("1");
        assert_eq!(check_quote(&r, &summary(), 1_796_350_000).unwrap_err(), "signed_quote_signature_invalid");
        let mut r = raw_quote();
        r["signed_quote"].as_object_mut().unwrap().remove("signature_hex");
        assert_eq!(check_quote(&r, &summary(), 1_796_350_000).unwrap_err(), "signed_quote_bad_signature");
        let mut r = raw_quote();
        r["pow_challenge"]["pow_bits"] = json!(25);
        assert_eq!(check_quote(&r, &summary(), 1).unwrap_err(), "pow_bits_above_limit");
        let mut r = raw_quote();
        r["x"] = json!(1.5);
        assert_eq!(check_quote(&r, &summary(), 1).unwrap_err(), "json_float");
    }

    #[test]
    fn pow_solution_verifies_and_hash_ignores_the_solution() {
        let q = check_quote(&raw_quote(), &summary(), 1).unwrap();
        let o = TakerOffer {
            auth: MAKER.into(),
            spend_pub_hex: "11".repeat(32),
            view_pub_hex: "22".repeat(32),
            salt_hex: "33".repeat(16),
            zeph_height_hint: 500,
            include_oracle_memo: false,
        };
        let (mut body, h) = init_body(&q, &o).unwrap();
        let sol = solve_pow(MAKER, NONCE, &h, 8).unwrap();
        let key = Pubkey::from_base58(MAKER).unwrap().0;
        let nonce: [u8; 16] = hex::decode_n(NONCE).unwrap();
        let s: [u8; 8] = hex::decode_n(&sol).unwrap();
        assert!(leading_zero_bits(&pow_digest(&key, &nonce, &h, &s)) >= 8);
        body["pow"]["solution_hex"] = json!(sol);
        assert_eq!(request_hash(&body).unwrap(), h);
        assert_eq!(body["opening"], "open_swap_public");
        assert_eq!(body["taker_offer"]["salt_hex"], "33".repeat(16));
    }

    #[test]
    fn init_answer_with_garbage_terms_is_refused() {
        let q = check_quote(&raw_quote(), &summary(), 1).unwrap();
        let o = TakerOffer {
            auth: MAKER.into(),
            spend_pub_hex: "11".repeat(32),
            view_pub_hex: "22".repeat(32),
            salt_hex: "33".repeat(16),
            zeph_height_hint: 500,
            include_oracle_memo: false,
        };
        assert_eq!(check_init(&json!({}), &q, &o, 1).unwrap_err(), "terms_hex_missing");
        assert_eq!(check_init(&json!({"terms_hex": "abcd"}), &q, &o, 1).unwrap_err(), "terms_hex_not_swap_terms");
    }

    const NOW: i64 = 1_796_350_000;

    fn offer() -> TakerOffer {
        TakerOffer {
            auth: MAKER.into(),
            spend_pub_hex: "11".repeat(32),
            view_pub_hex: "22".repeat(32),
            salt_hex: "33".repeat(16),
            zeph_height_hint: 500,
            include_oracle_memo: false,
        }
    }

    /// Honest terms as the maker builds them: `t0` = now + floor + TTL 45 +
    /// 120 + lock margin 600, `t_ready_deadline` = t0 + ready span + 60,
    /// `t2` = t_ready_deadline + claim window + refund window + 60.
    fn terms() -> SwapTerms {
        let maker = Pubkey::from_base58("4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4").unwrap();
        let t0 = NOW + 3600 + 45 + 120 + 600;
        let ready = 3600 + 60;
        let t_ready = t0 + ready;
        SwapTerms {
            asset_chain_tag: parnote_sdk_core::escrow::AssetChainTag::new("zephyr:ZPH").unwrap(),
            alice_refund_auth: Pubkey::from_base58(MAKER).unwrap(),
            bob_claim_auth: maker,
            S_a: [0x11; 32],
            S_b: [0x44; 32],
            U_a: [0x22; 32],
            U_b: [0x55; 32],
            alice_salt: [0x33; 16],
            bob_salt: [0x66; 16],
            zeph_height_hint: 400,
            payout_amount: 1_000_000_000,
            claim_stipend: 5_000_000,
            target_amount: 49_786_400_422_025,
            t0,
            t_ready_deadline: t_ready,
            t2: t_ready + 1800 + 604_800 + 60,
            claim_window: 1800,
            target_min_conf: 10,
            integrator_id: 0,
        }
    }

    fn init_answer(t: &SwapTerms) -> Value {
        let prog = Pubkey::from_base58(profile::ESCROW_PROGRAM_ID).unwrap();
        let a = t.addresses(&prog);
        json!({
            "terms_hex": hex::encode(&t.to_bytes()),
            "swap_id_hex": hex::encode(&a.terms_hash),
            "state_pda": a.state.to_base58(),
            "include_oracle_memo": false,
            "oracle_memo": null,
            "maker_poks": {"spend_pok_hex": "77".repeat(64), "view_pok_hex": "88".repeat(64)},
            "session_token": "tok",
        })
    }

    fn quote_with_offsets(t0: u64, t2: u64) -> CheckedQuote {
        let mut s = summary();
        s["t0_offset_s"] = json!(t0);
        s["t2_offset_s"] = json!(t2);
        let mut r = raw_quote();
        r["t0_offset_s"] = json!(t0);
        r["t2_offset_s"] = json!(t2);
        check_quote(&r, &s, 1).unwrap()
    }

    #[test]
    fn honest_terms_pass_and_timelock_tampering_is_refused() {
        // Offsets as the maker quotes them for these terms: t0 = 3600,
        // t2 = 3600 + 3600 (ready span) + 1800 + 7200.
        let q = quote_with_offsets(3600, 3600 + 3600 + 1800 + 604_800);
        let a = check_init(&init_answer(&terms()), &q, &offer(), NOW).unwrap();
        assert_eq!(a.terms.t2, terms().t2);
        assert_eq!(a.terms.integrator_id, 0);
        // A maker-chosen opaque integrator_id is carried as agreed, never validated.
        let ti = SwapTerms { integrator_id: u32::MAX, ..terms() };
        assert_eq!(check_init(&init_answer(&ti), &q, &offer(), NOW).unwrap().terms.integrator_id, u32::MAX);
        // Each timelock pushed past the slack (locking funds longer than
        // confirmed) or pulled before the skew is refused before signing.
        for (field, delta, want) in [
            ("t0", TIMELOCK_SLACK_S + 1_000, "terms_t0_outside_confirmed_offset"),
            ("t0", -(TIMELOCK_SKEW_S + 1_000), "terms_t0_outside_confirmed_offset"),
            ("ready", TIMELOCK_SLACK_S + 8_000, "terms_t_ready_deadline_outside_confirmed_offsets"),
            ("t2", 86_400, "terms_t2_outside_confirmed_offset"),
            ("t2", -(TIMELOCK_SKEW_S + 2_000), "terms_t2_outside_confirmed_offset"),
        ] {
            let mut t = terms();
            match field {
                "t0" => t.t0 += delta,
                "ready" => t.t_ready_deadline += delta,
                _ => t.t2 += delta,
            }
            if field == "ready" {
                t.t2 += delta;
            }
            let e = check_init(&init_answer(&t), &q, &offer(), NOW).unwrap_err();
            assert!(e == want || (field == "ready" && e.starts_with("terms_t")), "{field} {delta}: {e}");
        }
        // The same terms negotiated an hour later than claimed: refused.
        assert_eq!(
            check_init(&init_answer(&terms()), &q, &offer(), NOW - 3600).unwrap_err(),
            "terms_t0_outside_confirmed_offset"
        );
        // A quote whose offsets differ from the confirmed summary: refused.
        let mut r = raw_quote();
        r["t2_offset_s"] = json!(99_999);
        assert_eq!(check_quote(&r, &summary(), 1).unwrap_err(), "quote_timelocks_differ_from_confirmed_summary");
    }

    /// P2-2: `t_ready_deadline` is anchored to `t0_offset_s + ready_span`
    /// (not `t2_offset_s - claim_window`), so a maker cannot stretch it towards
    /// `t2` under the 7-day policy `t2`, while every other timelock stays valid.
    #[test]
    fn ready_deadline_is_anchored_to_t0_plus_ready_span() {
        let t2_off = 3600 + 3600 + 1800 + 604_800;
        let q = quote_with_offsets(3600, t2_off);
        assert_eq!(ready_span_s(10), 3_600);
        assert_eq!(ready_span_s(60), 14_400);
        // The honest deadline (t0 + ready span + 60 + maker slack) passes.
        assert!(check_init(&init_answer(&terms()), &q, &offer(), NOW).is_ok());
        // Exactly at the bound: off(t0_offset + ready_span) + TIMELOCK_SLACK_S.
        let bound = NOW + 3600 + 3600 + TIMELOCK_SLACK_S;
        let mut t = terms();
        t.t_ready_deadline = bound;
        assert!(check_init(&init_answer(&t), &q, &offer(), NOW).is_ok());
        t.t_ready_deadline = bound + 1;
        assert_eq!(
            check_init(&init_answer(&t), &q, &offer(), NOW).unwrap_err(),
            "terms_t_ready_deadline_outside_confirmed_offsets"
        );
        // The stretch the old `t2_offset_s - claim_window` anchor allowed (~7 days, with
        // `t2` and the refund window still valid) is refused.
        let mut t = terms();
        t.t_ready_deadline = t.t2 - i64::from(t.claim_window) - parnote_sdk_core::consts::MIN_REFUND_WINDOW;
        assert!(t.t_ready_deadline > bound + 400_000);
        assert_eq!(
            check_init(&init_answer(&t), &q, &offer(), NOW).unwrap_err(),
            "terms_t_ready_deadline_outside_confirmed_offsets"
        );
    }

    /// P2-8/P2-9: a quote or terms with a claim window below
    /// `SDK_CLAIM_WINDOW_FLOOR` (`1_800` s), such as the bare on-chain
    /// `MIN_CLAIM_WINDOW` (`1_200` s), is refused off-chain.
    #[test]
    fn claim_window_below_sdk_floor_is_refused() {
        let mut s = summary();
        let mut r = raw_quote();
        s["claim_window_s"] = json!(1_200);
        r["claim_window_s"] = json!(1_200);
        crate::quote::sign_test_quote(&mut r, &crate::quote::test_maker_sk());
        assert_eq!(check_quote(&r, &s, 1).unwrap_err(), "quote_claim_window_below_sdk_floor");
        s["claim_window_s"] = json!(1_799);
        r["claim_window_s"] = json!(1_799);
        crate::quote::sign_test_quote(&mut r, &crate::quote::test_maker_sk());
        assert_eq!(check_quote(&r, &s, 1).unwrap_err(), "quote_claim_window_below_sdk_floor");
        // Terms carrying a sub-floor claim window (whatever the quote said) are refused.
        let q = quote_with_offsets(3600, 3600 + 3600 + 1800 + 604_800);
        let mut t = CommonSwapTerms::from_core(&terms());
        t.claim_window = 1_200;
        assert_eq!(check_timelocks(&t, &q, NOW).unwrap_err(), "terms_claim_window_below_sdk_floor");
    }

    #[test]
    fn slippage_above_the_confirmed_bound_is_refused() {
        let q = quote_with_offsets(3600, 3600 + 3600 + 1800 + 604_800);
        // 1 bps short: within max_slippage_bps (100), but the exact-equality
        // check still refuses it.
        let mut t = terms();
        t.target_amount = 49_786_400_422_025 - 4_978_640_042;
        assert!(check_slippage(&CommonSwapTerms::from_core(&t), &q).is_ok());
        assert_eq!(
            check_init(&init_answer(&t), &q, &offer(), NOW).unwrap_err(),
            "terms_amounts_differ_from_confirmed_summary"
        );
        // 101 bps short of the quote, still above min_out: slippage refused.
        let mut t = terms();
        t.target_amount = 49_786_400_422_025 / 10_000 * (10_000 - 101);
        assert!(t.target_amount >= 49_000_000_000_000);
        assert_eq!(
            check_init(&init_answer(&t), &q, &offer(), NOW).unwrap_err(),
            "terms_slippage_exceeds_max_slippage_bps"
        );
        // A larger input for the same output counts against the bound too.
        let mut t = terms();
        t.payout_amount = 1_020_000_000;
        assert_eq!(
            check_slippage(&CommonSwapTerms::from_core(&t), &q).unwrap_err(),
            "terms_slippage_exceeds_max_slippage_bps"
        );
        // Below min_out: refused whatever the slippage.
        let mut t = terms();
        t.target_amount = 48_000_000_000_000;
        assert_eq!(check_slippage(&CommonSwapTerms::from_core(&t), &q).unwrap_err(), "terms_output_below_min_out");
    }
}
