// SPDX-License-Identifier: AGPL-3.0-or-later
//! Explicit policy bounds. Every limit `swap.prepare` enforces lives here,
//! is reported in `E_BOUNDS` / `E_DEADLINE` details, and can be set only by
//! the local operator (`walletd.json`), never over IPC.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::endpoint::Endpoint;
use crate::tor::NetPolicy;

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

/// Devnet default Node A, used only under `--allow-devnet-https-over-tor`.
pub const DEVNET_NODE_A: &str = "https://zph-dev.parnote.org";
/// Devnet default Node B, used only under `--allow-devnet-https-over-tor`.
pub const DEVNET_NODE_B: &str = "https://zph-dev-b.parnote.org";

/// A maker's endpoint: a v3 onion service (plaintext HTTP inside the onion
/// circuit), or, only on Devnet with `--allow-devnet-https-over-tor`, a DNS
/// name reached with TLS through a Tor exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakerEndpoint {
    /// `<56 base32>.onion`, or a DNS name (Devnet HTTPS over Tor only).
    pub host: String,
    /// `0` or absent: `80` for onion hosts, `443` for DNS names.
    #[serde(default)]
    pub port: u16,
}

impl MakerEndpoint {
    pub fn endpoint(&self, net: NetPolicy) -> Result<Endpoint, String> {
        Endpoint::from_host(&self.host, self.port, net.allows_https())
    }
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
    /// Known makers: `maker_key` (base58) to endpoint.
    pub makers: BTreeMap<String, MakerEndpoint>,
    /// Zephyr Node A URL (`http://<onion>[:port]`, or `https://<dns>[:port]`
    /// on Devnet with `--allow-devnet-https-over-tor`).
    pub zephyr_node_a: Option<String>,
    /// Zephyr Node B URL, same forms; must differ from Node A.
    pub zephyr_node_b: Option<String>,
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
            zephyr_node_a: None,
            zephyr_node_b: None,
        }
    }
}

impl Policy {
    /// Loads `walletd.json`; unknown keys are an error. Endpoints depend on
    /// the command line (`--network`, `--allow-devnet-https-over-tor`), so the
    /// caller finishes with [`Policy::validate_with`].
    pub fn load(path: &Path) -> Result<Self, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let p: Policy = serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
        p.validate_bounds()?;
        Ok(p)
    }

    /// The onion-only validation (every check, endpoints included).
    pub fn validate(&self) -> Result<(), String> {
        self.validate_with(NetPolicy::OnionOnly)
    }

    /// Every check, with endpoints validated against `net`. HTTPS over Tor is
    /// refused unless the network is Devnet.
    pub fn validate_with(&self, net: NetPolicy) -> Result<(), String> {
        self.validate_bounds()?;
        if net.allows_https() && self.network != Network::Devnet {
            return Err("--allow-devnet-https-over-tor is valid only with --network devnet".into());
        }
        self.maker_endpoints(net)?;
        self.node_endpoints(net)?;
        Ok(())
    }

    /// Every maker's endpoint, validated against `net`.
    pub fn maker_endpoints(&self, net: NetPolicy) -> Result<BTreeMap<String, Endpoint>, String> {
        let mut out = BTreeMap::new();
        for (k, ep) in &self.makers {
            if bs58::decode(k).into_vec().map(|v| v.len()) != Ok(32) {
                return Err(format!("maker key {k} is not base58 of 32 bytes"));
            }
            let e = ep.endpoint(net).map_err(|e| format!("maker {k}: {e}"))?;
            out.insert(k.clone(), e);
        }
        Ok(out)
    }

    /// Node A and Node B, or `None` when unconfigured (walletd then fails
    /// closed with `E_NODES_DIVERGED` `unconfigured`). The Devnet defaults
    /// fill in only under HTTPS over Tor on Devnet. Exactly one configured
    /// node, or the same endpoint twice, is a configuration error.
    pub fn node_endpoints(&self, net: NetPolicy) -> Result<Option<(Endpoint, Endpoint)>, String> {
        let defaults = net.allows_https() && self.network == Network::Devnet;
        let pick = |v: &Option<String>, d: &str| v.clone().or_else(|| defaults.then(|| d.to_owned()));
        let (a, b) = (pick(&self.zephyr_node_a, DEVNET_NODE_A), pick(&self.zephyr_node_b, DEVNET_NODE_B));
        match (a, b) {
            (None, None) => Ok(None),
            (Some(a), Some(b)) => {
                let ea = Endpoint::parse_url(&a, net.allows_https()).map_err(|e| format!("zephyr_node_a: {e}"))?;
                let eb = Endpoint::parse_url(&b, net.allows_https()).map_err(|e| format!("zephyr_node_b: {e}"))?;
                if ea == eb {
                    return Err("zephyr_node_a and zephyr_node_b must be two different nodes".into());
                }
                Ok(Some((ea, eb)))
            }
            _ => Err("zephyr_node_a and zephyr_node_b must be configured together".into()),
        }
    }

    /// The checks that do not depend on the network flags.
    pub fn validate_bounds(&self) -> Result<(), String> {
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

    const KEY: &str = "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4";
    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    #[test]
    fn https_makers_need_devnet_and_the_flag() {
        let mut p = Policy::default();
        p.makers.insert(KEY.into(), MakerEndpoint { host: "maker-api-dev.parnote.org".into(), port: 0 });
        assert!(p.validate().is_err());
        p.validate_with(NetPolicy::DevnetHttpsOverTor).unwrap();
        let eps = p.maker_endpoints(NetPolicy::DevnetHttpsOverTor).unwrap();
        assert_eq!(eps[KEY].url(), "https://maker-api-dev.parnote.org");
        // Mainnet never accepts the flag, even with onion-only makers.
        p.network = Network::Mainnet;
        assert!(p.validate_with(NetPolicy::DevnetHttpsOverTor).unwrap_err().contains("devnet"));
        p.makers.insert(KEY.into(), MakerEndpoint { host: ONION.into(), port: 0 });
        p.validate().unwrap();
        assert_eq!(p.maker_endpoints(NetPolicy::OnionOnly).unwrap()[KEY].port, 80);
        // The port may be omitted in the file.
        let m: MakerEndpoint = serde_json::from_str(&format!(r#"{{"host":"{ONION}"}}"#)).unwrap();
        assert_eq!(m.port, 0);
    }

    #[test]
    fn node_endpoints_defaults_and_pairing() {
        let mut p = Policy::default();
        // Devnet without the flag: no defaults, unconfigured.
        assert_eq!(p.node_endpoints(NetPolicy::OnionOnly).unwrap(), None);
        // Devnet with the flag: the two Devnet daemons.
        let (a, b) = p.node_endpoints(NetPolicy::DevnetHttpsOverTor).unwrap().unwrap();
        assert_eq!((a.url(), b.url()), (DEVNET_NODE_A.to_owned(), DEVNET_NODE_B.to_owned()));
        // Explicit onion nodes work everywhere.
        p.zephyr_node_a = Some(format!("http://{ONION}:18081"));
        assert!(p.node_endpoints(NetPolicy::OnionOnly).unwrap_err().contains("together"));
        p.zephyr_node_b = Some(format!("http://{ONION}:18082"));
        p.network = Network::Mainnet;
        let (a, b) = p.node_endpoints(NetPolicy::OnionOnly).unwrap().unwrap();
        assert_eq!((a.port, b.port), (18081, 18082));
        // Mainnet has no defaults and refuses https.
        p.zephyr_node_b = Some(DEVNET_NODE_B.into());
        assert!(p.node_endpoints(NetPolicy::OnionOnly).is_err());
        p.zephyr_node_b = None;
        assert!(p.node_endpoints(NetPolicy::OnionOnly).is_err());
        // The same node twice is not two nodes.
        p.zephyr_node_b = p.zephyr_node_a.clone();
        assert!(p.node_endpoints(NetPolicy::OnionOnly).unwrap_err().contains("different"));
    }
}
