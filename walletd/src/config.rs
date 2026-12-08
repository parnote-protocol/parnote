// SPDX-License-Identifier: AGPL-3.0-or-later
//! Explicit policy bounds. Every limit `swap.prepare` enforces lives here,
//! is reported in `E_BOUNDS` / `E_DEADLINE` details, and can be set only by
//! the local operator (`walletd.json`), never over IPC.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Fixed intent lifetime: an unconfirmed intent expires after `120 s`.
pub const INTENT_TTL_MS: u64 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Devnet,
    Mainnet,
}

impl Network {
    pub const fn as_str(self) -> &'static str {
        match self {
            Network::Devnet => "devnet",
            Network::Mainnet => "mainnet",
        }
    }
}

/// A maker's onion service endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakerEndpoint {
    /// `<56 base32>.onion`.
    pub host: String,
    pub port: u16,
}

/// Inclusive amount range in the input asset's base units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmountRange {
    pub min: u64,
    pub max: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    pub network: Network,
    /// Escrow `asset_chain_tag` values a `pair` may name (`MAKER_API.md` 4.1).
    pub served_assets: Vec<String>,
    /// `sol_to_zph`: `amount_in` in lamports.
    pub sol_in: AmountRange,
    /// `zph_to_sol`: `amount_in` in the asset's atomic units.
    pub asset_in: AmountRange,
    /// Cap on the caller's `max_slippage_bps`.
    pub max_slippage_bps: u64,
    /// A firm quote must stay valid at least this long after `swap.prepare`.
    pub quote_min_remaining_ms: u64,
    /// Smallest acceptable `t0_offset_s` (ready deadline) in a firm quote.
    pub min_t0_offset_s: u64,
    /// Smallest acceptable `claim_window_s` in a firm quote.
    pub min_claim_window_s: u64,
    /// Largest Node A / Node B height difference still treated as agreement.
    pub max_node_height_skew: u64,
    /// Most intents in `prepared` at once.
    pub max_prepared_intents: usize,
    /// Known makers: `maker_key` (base58) to onion endpoint.
    pub makers: BTreeMap<String, MakerEndpoint>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            network: Network::Devnet,
            served_assets: ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"].map(String::from).to_vec(),
            // 0.01 SOL to 100 SOL (the guarded-launch starting cap).
            sol_in: AmountRange { min: 10_000_000, max: 100_000_000_000 },
            // 0.001 to 100,000 units at 12 decimals.
            asset_in: AmountRange { min: 1_000_000_000, max: 100_000_000_000_000_000 },
            max_slippage_bps: 300,
            quote_min_remaining_ms: 15_000,
            min_t0_offset_s: 1_800,
            min_claim_window_s: 600,
            max_node_height_skew: 2,
            max_prepared_intents: 8,
            makers: BTreeMap::new(),
        }
    }
}

impl Policy {
    /// Loads `walletd.json`; unknown keys are an error.
    pub fn load(path: &Path) -> Result<Self, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let p: Policy = serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.sol_in.min == 0 || self.sol_in.min > self.sol_in.max {
            return Err("sol_in must satisfy 0 < min <= max".into());
        }
        if self.asset_in.min == 0 || self.asset_in.min > self.asset_in.max {
            return Err("asset_in must satisfy 0 < min <= max".into());
        }
        if self.max_slippage_bps > 10_000 {
            return Err("max_slippage_bps must be <= 10000".into());
        }
        if self.max_prepared_intents == 0 || self.max_prepared_intents > 64 {
            return Err("max_prepared_intents must be in 1..=64".into());
        }
        for (k, ep) in &self.makers {
            if bs58::decode(k).into_vec().map(|v| v.len()) != Ok(32) {
                return Err(format!("maker key {k} is not base58 of 32 bytes"));
            }
            if !crate::tor::is_v3_onion(&ep.host) || ep.port == 0 {
                return Err(format!("maker {k} endpoint must be a v3 onion host with a non-zero port"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_valid() {
        Policy::default().validate().unwrap();
    }

    #[test]
    fn rejects_clear_net_maker_endpoints_and_unknown_keys() {
        let mut p = Policy::default();
        p.makers.insert(
            "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4".into(),
            MakerEndpoint { host: "maker.example.com".into(), port: 443 },
        );
        assert!(p.validate().is_err());
        assert!(serde_json::from_str::<Policy>(r#"{"surprise":1}"#).is_err());
    }
}
