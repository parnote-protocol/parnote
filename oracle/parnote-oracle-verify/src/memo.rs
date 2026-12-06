// SPDX-License-Identifier: MIT OR Apache-2.0
//! Normative `PNQ1` bilateral quote memo parser, integer-only `50 bps`
//! logarithmic tick grid, fee-adjusted `PRICE_E8` formula, and `SwapTermsV3`
//! realized-ratio cross-check (`ORACLE_AND_MEMO.md` Sections 2 to 6).

use std::sync::OnceLock;

pub const MAX_MEMO_LEN: usize = 90;
pub const MIN_PRICE_E8: u64 = 1;
pub const MAX_PRICE_E8: u64 = 999_999_999_999_999;
pub const TICK_ANCHOR_E8: u64 = 100_000_000;
pub const MAX_SPREAD_BPS: u128 = 500;
pub const MAX_DEPLOYER_FEE_BPS: u16 = 200;

/// Canonical SPL Memo v2 program ID (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`).
pub const SPL_MEMO_V2_PROGRAM_ID: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

/// Maps an escrow `asset_chain_tag` to `(memo_asset, target_decimals)`.
pub fn asset_mapping(asset_chain_tag: &str) -> Option<(&'static str, u8)> {
    match asset_chain_tag {
        "zephyr:ZPH" => Some(("ZPH", 12)),
        "zephyr:ZSD" => Some(("ZSD", 12)),
        "zephyr:ZRS" => Some(("ZRS", 12)),
        "zephyr:ZYS" => Some(("ZYS", 12)),
        "monero:XMR" => Some(("XMR", 12)),
        _ => None,
    }
}

/// Global canonical integer-only `50 bps` logarithmic tick grid (`6,077` ticks).
pub fn tick_grid() -> &'static [u64] {
    static GRID: OnceLock<Vec<u64>> = OnceLock::new();
    GRID.get_or_init(|| {
        let mut down = Vec::new();
        let mut cur = TICK_ANCHOR_E8;
        while cur > MIN_PRICE_E8 {
            let step = ((cur as u128 * 200 + 100) / 201) as u64;
            let prev = step.min(cur - 1);
            if prev < MIN_PRICE_E8 {
                break;
            }
            down.push(prev);
            cur = prev;
        }
        down.reverse();
        let mut grid = down;
        grid.push(TICK_ANCHOR_E8);
        cur = TICK_ANCHOR_E8;
        loop {
            let next = ((cur as u128 * 201 + 100) / 200) as u64;
            if next > MAX_PRICE_E8 {
                break;
            }
            grid.push(next);
            cur = next;
        }
        grid
    })
}

pub fn is_valid_tick(v: u64) -> bool {
    tick_grid().binary_search(&v).is_ok()
}

pub fn snap_bid(raw: u64) -> Result<u64, String> {
    if !(MIN_PRICE_E8..=MAX_PRICE_E8).contains(&raw) {
        return Err(format!("raw price {raw} out of [1, {MAX_PRICE_E8}]"));
    }
    let g = tick_grid();
    match g.binary_search(&raw) {
        Ok(i) => Ok(g[i]),
        Err(i) => Ok(g[i.saturating_sub(1)]),
    }
}

pub fn snap_ask(raw: u64) -> Result<u64, String> {
    if !(MIN_PRICE_E8..=MAX_PRICE_E8).contains(&raw) {
        return Err(format!("raw price {raw} out of [1, {MAX_PRICE_E8}]"));
    }
    let g = tick_grid();
    match g.binary_search(&raw) {
        Ok(i) => Ok(g[i]),
        Err(i) => {
            if i < g.len() {
                Ok(g[i])
            } else {
                Err(format!("raw price {raw} exceeds maximum grid tick"))
            }
        }
    }
}

pub fn prev_tick(t: u64) -> Result<u64, String> {
    let g = tick_grid();
    let idx = g
        .binary_search(&t)
        .map_err(|_| format!("price {t} is not on the 50 bps tick grid"))?;
    Ok(if idx > 0 { g[idx - 1] } else { g[0] })
}

pub fn next_tick(t: u64) -> Result<u64, String> {
    let g = tick_grid();
    let idx = g
        .binary_search(&t)
        .map_err(|_| format!("price {t} is not on the 50 bps tick grid"))?;
    Ok(if idx + 1 < g.len() {
        g[idx + 1]
    } else {
        g[g.len() - 1]
    })
}

/// Exact ties-to-even integer division (`round_half_even(num, den)`).
pub fn round_half_even(num: u128, den: u128) -> Result<u128, String> {
    if den == 0 {
        return Err("division by zero".into());
    }
    let q = num / den;
    let r = num % den;
    let two_r = r
        .checked_mul(2)
        .ok_or_else(|| "overflow in 2*r".to_string())?;
    if two_r > den {
        Ok(q + 1)
    } else if two_r < den {
        Ok(q)
    } else {
        Ok(q + (q & 1))
    }
}

/// Fee-adjusted realized `PRICE_E8` (`ORACLE_AND_MEMO.md` Section 4).
pub fn realized_price_e8(
    target_amount: u64,
    payout_amount: u64,
    target_decimals: u8,
    deployer_fee_bps: u16,
) -> Result<u64, String> {
    if target_amount == 0 || payout_amount == 0 {
        return Err("target_amount and payout_amount must be > 0".into());
    }
    if deployer_fee_bps > MAX_DEPLOYER_FEE_BPS {
        return Err(format!(
            "deployer_fee_bps {deployer_fee_bps} exceeds {MAX_DEPLOYER_FEE_BPS}"
        ));
    }
    let deployer_fee = (payout_amount as u128)
        .checked_mul(deployer_fee_bps as u128)
        .ok_or_else(|| "deployer_fee overflow".to_string())?
        / 10_000;
    let sol_twice = (payout_amount as u128)
        .checked_mul(2)
        .and_then(|v| v.checked_add(deployer_fee))
        .ok_or_else(|| "sol_twice overflow".to_string())?;

    let (num, den) = if target_decimals <= 17 {
        let scale = 10u128.pow((17 - target_decimals) as u32);
        let n = (target_amount as u128)
            .checked_mul(2)
            .and_then(|v| v.checked_mul(scale))
            .ok_or_else(|| "realized_price_e8 num overflow".to_string())?;
        (n, sol_twice)
    } else {
        let scale = 10u128.pow((target_decimals - 17) as u32);
        let n = (target_amount as u128)
            .checked_mul(2)
            .ok_or_else(|| "realized_price_e8 num overflow".to_string())?;
        let d = sol_twice
            .checked_mul(scale)
            .ok_or_else(|| "realized_price_e8 den overflow".to_string())?;
        (n, d)
    };

    let price = round_half_even(num, den)?;
    if price < MIN_PRICE_E8 as u128 || price > MAX_PRICE_E8 as u128 {
        return Err(format!("realized_price_e8 {price} out of valid bounds"));
    }
    Ok(price as u64)
}

/// Parsed, validated `PNQ1` memo (`ORACLE_AND_MEMO.md` Section 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPnq1Memo {
    pub asset: String,
    pub state_pda_b58: String,
    pub state_pda_bytes: [u8; 32],
    pub bid_e8: u64,
    pub ask_e8: u64,
}

impl ParsedPnq1Memo {
    pub fn mid_e8(&self) -> u64 {
        ((self.bid_e8 as u128 + self.ask_e8 as u128) / 2) as u64
    }

    pub fn encode(&self) -> String {
        format!(
            "PNQ1:{}:{}:{}:{}",
            self.asset, self.state_pda_b58, self.bid_e8, self.ask_e8
        )
    }

    /// Strict parser rejecting any non-ASCII, whitespace, >90 B, leading zeros,
    /// non-canonical base58, off-tick prices, inverted bid/ask, or >500 bps spread.
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        if raw.is_empty() || raw.len() > MAX_MEMO_LEN {
            return Err(format!(
                "PNQ1 memo length {} out of 1..={MAX_MEMO_LEN}",
                raw.len()
            ));
        }
        if !raw.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
            return Err("PNQ1 memo must be strict printable non-whitespace 7-bit ASCII".into());
        }
        let s = std::str::from_utf8(raw).map_err(|_| "PNQ1 not UTF-8".to_string())?;
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 5 {
            return Err(format!(
                "PNQ1 expected 5 colon-delimited fields, got {}",
                parts.len()
            ));
        }
        if parts[0] != "PNQ1" {
            return Err(format!("PNQ1 invalid prefix '{}'", parts[0]));
        }
        let asset = parts[1];
        if asset.is_empty()
            || asset.len() > 8
            || !asset
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(format!("PNQ1 invalid asset token '{asset}'"));
        }
        let pda_str = parts[2];
        if !(32..=44).contains(&pda_str.len()) {
            return Err("PNQ1 STATE_PDA_B58 length out of 32..=44".into());
        }
        let pda_vec = bs58::decode(pda_str)
            .into_vec()
            .map_err(|e| format!("PNQ1 invalid base58 PDA: {e}"))?;
        let state_pda_bytes: [u8; 32] = pda_vec
            .try_into()
            .map_err(|_| "PNQ1 STATE_PDA must decode to 32 bytes".to_string())?;
        if bs58::encode(state_pda_bytes).into_string() != pda_str {
            return Err("PNQ1 STATE_PDA_B58 is not canonical base58".into());
        }

        let bid_e8 = parse_canonical_price_e8(parts[3])?;
        let ask_e8 = parse_canonical_price_e8(parts[4])?;
        if bid_e8 > ask_e8 {
            return Err("PNQ1 bid_e8 > ask_e8".into());
        }
        if !is_valid_tick(bid_e8) || !is_valid_tick(ask_e8) {
            return Err("PNQ1 bid_e8 or ask_e8 is not on canonical 50 bps tick grid".into());
        }
        let spread_lhs = ((ask_e8 - bid_e8) as u128) * 10_000;
        let spread_rhs = (bid_e8 as u128) * MAX_SPREAD_BPS;
        if spread_lhs > spread_rhs {
            return Err("PNQ1 spread exceeds 500 bps".into());
        }

        Ok(Self {
            asset: asset.to_string(),
            state_pda_b58: pda_str.to_string(),
            state_pda_bytes,
            bid_e8,
            ask_e8,
        })
    }

    /// Verifies `SwapTermsV3` realized-ratio cross-check (`ORACLE_AND_MEMO.md` Section 6).
    pub fn verify_against_terms(
        &self,
        asset_chain_tag: &str,
        expected_state_pda_b58: &str,
        target_amount: u64,
        payout_amount: u64,
        deployer_fee_bps: u16,
    ) -> Result<u64, String> {
        let (mapped_asset, decimals) = asset_mapping(asset_chain_tag)
            .ok_or_else(|| format!("unsupported asset_chain_tag '{asset_chain_tag}'"))?;
        if self.asset != mapped_asset {
            return Err(format!(
                "memo asset '{}' does not match mapped '{}'",
                self.asset, mapped_asset
            ));
        }
        if self.state_pda_b58 != expected_state_pda_b58 {
            return Err(format!(
                "memo STATE_PDA '{}' does not match expected '{}'",
                self.state_pda_b58, expected_state_pda_b58
            ));
        }
        let realized = realized_price_e8(target_amount, payout_amount, decimals, deployer_fee_bps)?;
        let lo = prev_tick(self.bid_e8)?;
        let hi = next_tick(self.ask_e8)?;
        if realized < lo || realized > hi {
            return Err(format!(
                "realized_price_e8 {realized} outside [prev_tick(bid)={lo}, next_tick(ask)={hi}]"
            ));
        }
        Ok(realized)
    }
}

fn parse_canonical_price_e8(s: &str) -> Result<u64, String> {
    if s.is_empty() || s.len() > 15 {
        return Err(format!("price token '{s}' must be 1..=15 digits"));
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(format!("price token '{s}' has leading zero or non-digit"));
    }
    let v: u64 = s
        .parse()
        .map_err(|e| format!("price token '{s}' parse error: {e}"))?;
    if !(MIN_PRICE_E8..=MAX_PRICE_E8).contains(&v) {
        return Err(format!("price {v} out of range"));
    }
    Ok(v)
}

#[cfg(test)]
mod asset_mapping_tests {
    use super::asset_mapping;

    /// `ORACLE_AND_MEMO.md` Section 2 (Phase 3.5b): every Zephyr asset maps to
    /// its exact memo token with 12 decimals; unknown spellings map to nothing.
    #[test]
    fn zephyr_assets_map_to_exact_memo_tokens() {
        for a in ["ZPH", "ZSD", "ZRS", "ZYS"] {
            assert_eq!(asset_mapping(&format!("zephyr:{a}")), Some((a, 12)));
        }
        assert_eq!(asset_mapping("monero:XMR"), Some(("XMR", 12)));
        for bad in ["zephyr:zys", "zephyr:ZEPH", "ZYS", "zephyr:ZYS ", ""] {
            assert_eq!(asset_mapping(bad), None, "{bad:?}");
        }
    }
}
