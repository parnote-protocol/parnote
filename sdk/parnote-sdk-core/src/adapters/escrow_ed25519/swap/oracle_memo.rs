// SPDX-License-Identifier: MIT OR Apache-2.0
//! `ADR-005` bilateral on-chain SPL Memo v2 quote commitment (`PNQ1`).
//!
//! Pure integer-only implementation of `spec/ORACLE_AND_MEMO.md` Sections 2-7:
//! - Canonical `PNQ1:<ASSET>:<STATE_PDA_B58>:<BID_E8>:<ASK_E8>` encoding (`<= 90 B`)
//! - Exact integer-only `50 bps` logarithmic tick grid (`6,077` ticks)
//! - Exact fee-adjusted `PRICE_E8` formula (`round_half_even`, zero floats)
//! - `SwapTermsV3` realized-ratio cross-check (`[prev_tick(bid), next_tick(ask)]`)
//! - Bilateral opt-in negotiation (`default = true`, attached only when both opt in)

use alloc::{format, string::String, vec::Vec};

use crate::{
    consts::MAX_DEPLOYER_FEE_BPS,
    error::{Result, err},
    escrow::SwapTerms,
    solana::{
        message::Instruction,
        pubkey::{Pubkey, well_known},
    },
};

/// Default bilateral opt-in preference across SDKs (`ADR-005`).
pub const DEFAULT_INCLUDE_ORACLE_MEMO: bool = true;

/// Literal wire prefix for version-1 bilateral quote memos.
pub const PNQ1_PREFIX: &str = "PNQ1";

/// Minimum representable `PRICE_E8` (`0.00000001`).
pub const MIN_PRICE_E8: u64 = 1;

/// Maximum representable `PRICE_E8` (`9_999_999.99999999`, 15 decimal digits).
pub const MAX_PRICE_E8: u64 = 999_999_999_999_999;

/// Anchor tick `T(0) = 1.00000000` in `E8`.
pub const ANCHOR_TICK_E8: u64 = 100_000_000;

/// Maximum bid/ask spread in basis points (`5.00%`).
pub const MAX_SPREAD_BPS: u128 = 500;

/// Hard maximum byte length of a `PNQ1` memo payload.
pub const MAX_MEMO_BYTES: usize = 90;

/// Omit oracle memo on initial `claim(s_b)` whenever `now_hi > tcd - 900`.
pub const CLAIM_MEMO_CUTOFF_S: i64 = 900;

/// Drop memo and allow fee escalation on `set_ready` re-signs whenever
/// `now_hi > t_ready_deadline - 900`.
pub const SET_READY_MEMO_CUTOFF_S: i64 = 900;

/// Maps an escrow `asset_chain_tag` (`SwapTermsV3.asset_chain_tag`) to its
/// canonical `PNQ1` memo asset token and target-chain decimal places
/// (`ORACLE_AND_MEMO.md` Section 2).
pub fn asset_memo_info(asset_chain_tag: &str) -> Result<(&'static str, u8)> {
    match asset_chain_tag {
        "zephyr:ZPH" => Ok(("ZPH", 12)),
        "zephyr:ZSD" => Ok(("ZSD", 12)),
        "zephyr:ZRS" => Ok(("ZRS", 12)),
        "zephyr:ZYS" => Ok(("ZYS", 12)),
        "monero:XMR" => Ok(("XMR", 12)),
        other => Err(err!(Refused, "unsupported asset_chain_tag for oracle memo: {other}")),
    }
}

/// Constructs the global integer-only `50 bps` logarithmic tick grid
/// (`ORACLE_AND_MEMO.md` Section 5).
pub fn build_tick_grid() -> Vec<u64> {
    let mut down = Vec::with_capacity(3_000);
    let mut t = ANCHOR_TICK_E8;
    while t > MIN_PRICE_E8 {
        let nxt = (t - 1).min(((t as u128 * 200 + 100) / 201) as u64);
        if nxt < MIN_PRICE_E8 {
            break;
        }
        down.push(nxt);
        t = nxt;
    }
    down.reverse();

    let mut grid = down;
    grid.push(ANCHOR_TICK_E8);
    let mut t = ANCHOR_TICK_E8;
    loop {
        let nxt = (t as u128 * 201 + 100) / 200;
        if nxt > MAX_PRICE_E8 as u128 {
            break;
        }
        let nxt_u64 = nxt as u64;
        debug_assert!(nxt_u64 > t);
        grid.push(nxt_u64);
        t = nxt_u64;
    }
    grid
}

#[cfg(feature = "native")]
fn with_grid<R>(f: impl FnOnce(&[u64]) -> R) -> R {
    use std::sync::OnceLock;
    static GRID: OnceLock<Vec<u64>> = OnceLock::new();
    f(GRID.get_or_init(build_tick_grid).as_slice())
}

#[cfg(not(feature = "native"))]
fn with_grid<R>(f: impl FnOnce(&[u64]) -> R) -> R {
    let g = build_tick_grid();
    f(&g)
}

/// Returns `true` iff `price_e8` is an exact member of the global `50 bps`
/// logarithmic tick grid.
pub fn is_on_tick(price_e8: u64) -> bool {
    with_grid(|g| g.binary_search(&price_e8).is_ok())
}

/// Snaps a raw `PRICE_E8` downward to the largest canonical tick `<= raw`.
pub fn snap_bid(raw_e8: u64) -> Result<u64> {
    if !(MIN_PRICE_E8..=MAX_PRICE_E8).contains(&raw_e8) {
        return Err(err!(Refused, "bid price_e8 {raw_e8} out of bounds"));
    }
    with_grid(|g| match g.binary_search(&raw_e8) {
        Ok(i) => Ok(g[i]),
        Err(0) => Err(err!(Refused, "bid price_e8 {raw_e8} below minimum tick")),
        Err(i) => Ok(g[i - 1]),
    })
}

/// Snaps a raw `PRICE_E8` upward to the smallest canonical tick `>= raw`.
pub fn snap_ask(raw_e8: u64) -> Result<u64> {
    if !(MIN_PRICE_E8..=MAX_PRICE_E8).contains(&raw_e8) {
        return Err(err!(Refused, "ask price_e8 {raw_e8} out of bounds"));
    }
    with_grid(|g| match g.binary_search(&raw_e8) {
        Ok(i) => Ok(g[i]),
        Err(i) if i < g.len() => Ok(g[i]),
        Err(_) => Err(err!(Refused, "ask price_e8 {raw_e8} exceeds maximum tick")),
    })
}

/// Returns the canonical tick immediately below `tick_e8` (or `MIN_PRICE_E8` at
/// the bottom of the grid). Rejects values not on the tick grid.
pub fn prev_tick(tick_e8: u64) -> Result<u64> {
    with_grid(|g| {
        let i =
            g.binary_search(&tick_e8).map_err(|_| err!(Refused, "price {tick_e8} is not on the 50 bps tick grid"))?;
        Ok(g[i.saturating_sub(1)])
    })
}

/// Returns the canonical tick immediately above `tick_e8` (or the top tick at the
/// upper boundary). Rejects values not on the tick grid.
pub fn next_tick(tick_e8: u64) -> Result<u64> {
    with_grid(|g| {
        let i =
            g.binary_search(&tick_e8).map_err(|_| err!(Refused, "price {tick_e8} is not on the 50 bps tick grid"))?;
        Ok(g[(i + 1).min(g.len() - 1)])
    })
}

/// Exact integer ties-to-even division `round_half_even(num / den)`.
pub fn round_half_even(num: u128, den: u128) -> Result<u128> {
    if den == 0 {
        return Err(err!(Refused, "division by zero in realized_price_e8"));
    }
    let q = num / den;
    let r = num % den;
    let twice_r = r.checked_mul(2).ok_or_else(|| err!(Refused, "overflow in round_half_even"))?;
    let rounded = if twice_r > den {
        q.checked_add(1)
    } else if twice_r < den {
        Some(q)
    } else if q & 1 == 1 {
        q.checked_add(1)
    } else {
        Some(q)
    };
    rounded.ok_or_else(|| err!(Refused, "overflow in round_half_even"))
}

/// Computes the exact integer-only realized `PRICE_E8` for a swap
/// (`ORACLE_AND_MEMO.md` Section 4).
pub fn realized_price_e8(
    target_amount: u64,
    payout_amount: u64,
    target_decimals: u8,
    deployer_fee_bps: u16,
) -> Result<u64> {
    if target_amount == 0 || payout_amount == 0 {
        return Err(err!(Refused, "target_amount and payout_amount must be > 0"));
    }
    if deployer_fee_bps > MAX_DEPLOYER_FEE_BPS {
        return Err(err!(Refused, "deployer_fee_bps {deployer_fee_bps} exceeds {MAX_DEPLOYER_FEE_BPS}"));
    }
    let deployer_fee = (payout_amount as u128 * deployer_fee_bps as u128) / 10_000;
    let sol_twice = (payout_amount as u128)
        .checked_mul(2)
        .and_then(|v| v.checked_add(deployer_fee))
        .ok_or_else(|| err!(Refused, "overflow computing fee-adjusted SOL basis"))?;

    let (num, den) = if target_decimals <= 17 {
        let scale = 10u128.pow((17 - target_decimals) as u32);
        let n = (target_amount as u128)
            .checked_mul(2)
            .and_then(|v| v.checked_mul(scale))
            .ok_or_else(|| err!(Refused, "overflow computing realized_price_e8 numerator"))?;
        (n, sol_twice)
    } else {
        let scale = 10u128
            .checked_pow((target_decimals - 17) as u32)
            .ok_or_else(|| err!(Refused, "unsupported target_decimals {target_decimals}"))?;
        let n = (target_amount as u128)
            .checked_mul(2)
            .ok_or_else(|| err!(Refused, "overflow computing realized_price_e8 numerator"))?;
        let d = sol_twice
            .checked_mul(scale)
            .ok_or_else(|| err!(Refused, "overflow computing realized_price_e8 denominator"))?;
        (n, d)
    };

    let p = round_half_even(num, den)?;
    if p < MIN_PRICE_E8 as u128 || p > MAX_PRICE_E8 as u128 {
        return Err(err!(Refused, "realized price_e8 {p} out of representable bounds"));
    }
    Ok(p as u64)
}

fn parse_canonical_uint(s: &str) -> Result<u64> {
    if s.is_empty() || s.len() > 15 {
        return Err(err!(Encoding, "PNQ1 integer length out of range 1..=15"));
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'0' {
        return Err(err!(Encoding, "PNQ1 integer must not have leading zero"));
    }
    if !bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(err!(Encoding, "PNQ1 integer contains non-digit byte"));
    }
    let v: u64 = s.parse().map_err(|_| err!(Encoding, "PNQ1 integer parse error"))?;
    if !(MIN_PRICE_E8..=MAX_PRICE_E8).contains(&v) {
        return Err(err!(Encoding, "PNQ1 integer {v} out of range"));
    }
    Ok(v)
}

/// Validated `PNQ1` bilateral quote memo (`ORACLE_AND_MEMO.md` Section 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleMemo {
    pub asset: String,
    pub state_pda: Pubkey,
    pub bid_e8: u64,
    pub ask_e8: u64,
}

impl OracleMemo {
    /// Constructs and validates a canonical `OracleMemo`.
    pub fn new(asset: impl Into<String>, state_pda: Pubkey, bid_e8: u64, ask_e8: u64) -> Result<Self> {
        let asset = asset.into();
        if asset.is_empty() || asset.len() > 8 || !asset.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
            return Err(err!(Encoding, "PNQ1 asset token must be 1..=8 uppercase ASCII [A-Z0-9]"));
        }
        if !(MIN_PRICE_E8..=MAX_PRICE_E8).contains(&bid_e8) || !(MIN_PRICE_E8..=MAX_PRICE_E8).contains(&ask_e8) {
            return Err(err!(Refused, "PNQ1 bid/ask out of bounds"));
        }
        if bid_e8 > ask_e8 {
            return Err(err!(Refused, "PNQ1 bid_e8 ({bid_e8}) exceeds ask_e8 ({ask_e8})"));
        }
        if !is_on_tick(bid_e8) || !is_on_tick(ask_e8) {
            return Err(err!(Refused, "PNQ1 bid/ask must lie on the canonical 50 bps tick grid"));
        }
        let spread_lhs = ((ask_e8 - bid_e8) as u128) * 10_000;
        let spread_rhs = (bid_e8 as u128) * MAX_SPREAD_BPS;
        if spread_lhs > spread_rhs {
            return Err(err!(Refused, "PNQ1 spread exceeds 500 bps maximum"));
        }
        let memo = OracleMemo { asset, state_pda, bid_e8, ask_e8 };
        if memo.encode().len() > MAX_MEMO_BYTES {
            return Err(err!(Encoding, "PNQ1 encoded memo exceeds {MAX_MEMO_BYTES} bytes"));
        }
        Ok(memo)
    }

    /// Encodes as canonical ASCII `PNQ1:<ASSET>:<STATE_PDA_B58>:<BID_E8>:<ASK_E8>`.
    pub fn encode(&self) -> String {
        format!("{PNQ1_PREFIX}:{}:{}:{}:{}", self.asset, self.state_pda.to_base58(), self.bid_e8, self.ask_e8)
    }

    /// Strictly parses and validates raw memo instruction bytes.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_MEMO_BYTES {
            return Err(err!(Encoding, "PNQ1 memo length {} outside 1..={MAX_MEMO_BYTES}", raw.len()));
        }
        if !raw.iter().all(|b| (0x21..=0x7e).contains(b)) {
            return Err(err!(Encoding, "PNQ1 memo contains non-printable, whitespace, or non-ASCII byte"));
        }
        let text = core::str::from_utf8(raw).map_err(|_| err!(Encoding, "PNQ1 memo is not valid UTF-8"))?;
        let mut parts = text.split(':');
        let prefix = parts.next().ok_or_else(|| err!(Encoding, "missing PNQ1 prefix"))?;
        let asset = parts.next().ok_or_else(|| err!(Encoding, "missing PNQ1 asset"))?;
        let pda_b58 = parts.next().ok_or_else(|| err!(Encoding, "missing PNQ1 state_pda"))?;
        let bid_s = parts.next().ok_or_else(|| err!(Encoding, "missing PNQ1 bid_e8"))?;
        let ask_s = parts.next().ok_or_else(|| err!(Encoding, "missing PNQ1 ask_e8"))?;
        if parts.next().is_some() {
            return Err(err!(Encoding, "PNQ1 memo must contain exactly 5 colon-separated fields"));
        }
        if prefix != PNQ1_PREFIX {
            return Err(err!(Encoding, "invalid PNQ1 prefix"));
        }
        let state_pda = Pubkey::from_base58(pda_b58)?;
        if state_pda.to_base58() != pda_b58 {
            return Err(err!(Encoding, "non-canonical base58 state_pda in PNQ1 memo"));
        }
        let bid_e8 = parse_canonical_uint(bid_s)?;
        let ask_e8 = parse_canonical_uint(ask_s)?;
        Self::new(asset, state_pda, bid_e8, ask_e8)
    }

    /// Cross-checks this memo against `SwapTermsV3`, its expected `EscrowState`
    /// PDA, and the adapter's compile-time `deployer_fee_bps`
    /// (`ORACLE_AND_MEMO.md` Section 6). Returns the realized `PRICE_E8`.
    pub fn validate_against_terms(
        &self,
        terms: &SwapTerms,
        expected_state_pda: &Pubkey,
        deployer_fee_bps: u16,
    ) -> Result<u64> {
        let (expected_asset, decimals) = asset_memo_info(terms.asset_chain_tag.as_str())?;
        if self.asset != expected_asset {
            return Err(err!(
                Refused,
                "PNQ1 asset {} does not match terms asset_chain_tag {} (expected {expected_asset})",
                self.asset,
                terms.asset_chain_tag.as_str()
            ));
        }
        if self.state_pda != *expected_state_pda {
            return Err(err!(Refused, "PNQ1 state_pda does not match escrow state PDA"));
        }
        let realized = realized_price_e8(terms.target_amount, terms.payout_amount, decimals, deployer_fee_bps)?;
        let lo = prev_tick(self.bid_e8)?;
        let hi = next_tick(self.ask_e8)?;
        if realized < lo || realized > hi {
            return Err(err!(
                Refused,
                "realized swap ratio {realized} lies outside [bid - 1_tick, ask + 1_tick] = [{lo}, {hi}]"
            ));
        }
        Ok(realized)
    }

    /// Builds the top-level 0-account SPL Memo v2 instruction.
    pub fn to_instruction(&self) -> Instruction {
        Instruction { program_id: well_known::spl_memo_v2(), accounts: Vec::new(), data: self.encode().into_bytes() }
    }
}

/// Bilaterally negotiated oracle memo configuration persisted in `SwapWal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleMemoConfig {
    pub include_oracle_memo: bool,
    pub memo: Option<String>,
}

impl OracleMemoConfig {
    /// Disabled memo configuration (neither party attaches a memo).
    pub fn disabled() -> Self {
        OracleMemoConfig { include_oracle_memo: false, memo: None }
    }

    /// Bilateral 2x2 negotiation matrix (`ORACLE_AND_MEMO.md` Section 7 item 1).
    ///
    /// - When BOTH `local_opt_in` and `peer_opt_in` are `true`, `memo_str` MUST
    ///   be `Some(s)` and pass `OracleMemo::parse` + `validate_against_terms`.
    /// - When EITHER party opts out, `memo_str` MUST be `None` (rejecting any
    ///   unilateral memo attempt) and the returned config disables memos.
    pub fn negotiate(
        local_opt_in: bool,
        peer_opt_in: bool,
        memo_str: Option<&str>,
        terms: &SwapTerms,
        expected_state_pda: &Pubkey,
        deployer_fee_bps: u16,
    ) -> Result<Self> {
        let agreed = local_opt_in && peer_opt_in;
        if !agreed {
            if memo_str.is_some() {
                return Err(err!(Refused, "unilateral oracle memo is forbidden when either party opted out"));
            }
            return Ok(Self::disabled());
        }
        let raw = memo_str
            .ok_or_else(|| err!(Refused, "bilateral include_oracle_memo=true requires a canonical PNQ1 memo"))?;
        let parsed = OracleMemo::parse(raw.as_bytes())?;
        parsed.validate_against_terms(terms, expected_state_pda, deployer_fee_bps)?;
        Ok(OracleMemoConfig { include_oracle_memo: true, memo: Some(parsed.encode()) })
    }

    /// Validates an already-negotiated `(include_oracle_memo, memo)` pair
    /// against `terms` and `expected_state_pda` (used at session creation and
    /// resume).
    pub fn from_negotiated(
        include_oracle_memo: bool,
        memo_str: Option<&str>,
        terms: &SwapTerms,
        expected_state_pda: &Pubkey,
        deployer_fee_bps: u16,
    ) -> Result<Self> {
        Self::negotiate(include_oracle_memo, include_oracle_memo, memo_str, terms, expected_state_pda, deployer_fee_bps)
    }
}
