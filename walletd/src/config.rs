// SPDX-License-Identifier: AGPL-3.0-or-later
//! Explicit policy bounds. Every limit `swap.prepare` enforces lives here,
//! is reported in `E_BOUNDS` / `E_DEADLINE` details, and can be set only by
//! the local operator (`walletd.json`), never over IPC.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::endpoint::Endpoint;
use crate::engine::SolanaRpc;
use crate::profile;
use crate::tor::NetPolicy;

/// A secret string of `walletd.json` (an RPC bearer token, a wallet RPC
/// login): held in a buffer wiped on drop, never printed by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(Zeroizing::new(s.into()))
    }

    /// The secret itself, for the one place that sends it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Secret(Zeroizing::new(String::deserialize(d)?)))
    }
}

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

/// The target chain this walletd instance swaps against. One instance serves
/// one chain: Zephyr (four assets) or Monero (`monero:XMR`, stagenet soak).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetChain {
    #[default]
    Zephyr,
    /// Monero stagenet: `devnet` builds only, `network = "devnet"` only, the
    /// operator's `monero-wallet-rpc` pair in the `zephyr_wallet_rpc` fields
    /// and two explicit `monerod` nodes in `zephyr_node_a` / `zephyr_node_b`
    /// (no Zephyr defaults, no embedded wallet).
    Monero,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    pub network: Network,
    /// The target chain (`"zephyr"` by default).
    pub target_chain: TargetChain,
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
    /// Smallest acceptable `claim_window_s` in a firm quote (never effectively
    /// below `SDK_CLAIM_WINDOW_FLOOR`, `1_800` s).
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
    /// On Devnet with `--allow-devnet-https-over-tor`, add the default Devnet
    /// maker (`profile::DEVNET_MAKER_KEY` at `https://maker-api-dev.parnote.org`)
    /// unless `makers` already names that key (an explicit entry wins).
    pub devnet_default_maker: bool,
    /// The maker `maker.market` uses when Studio names none (must be in
    /// `makers`); defaults to the Devnet maker when that one is added.
    pub default_maker: Option<String>,
    /// Solana RPC legs of the swap engine (at least two distinct
    /// `operator_id`s to execute). Devnet with the HTTPS flag adds
    /// `https://api.devnet.solana.com` when empty.
    pub solana_rpc: Vec<SolanaRpc>,
    /// Pool mirror for Telemetry (`GET /health`); Devnet with the HTTPS flag
    /// defaults to `https://mirror-dev.parnote.org`.
    pub mirror_url: Option<String>,
    /// The operator's `zephyr-wallet-rpc`: `http://127.0.0.1:<port>` (or
    /// `[::1]`, `localhost`) or `http://<onion>[:port]`.
    pub zephyr_wallet_rpc: Option<String>,
    /// A second, loopback-only `zephyr-wallet-rpc` for ephemeral split
    /// wallets (required with `zephyr_wallet_rpc`).
    pub zephyr_ephemeral_wallet_rpc: Option<String>,
    /// `user:password` for `--rpc-login` on both loopback wallet RPCs.
    pub zephyr_wallet_rpc_login: Option<Secret>,
    /// Pause between engine steps while a swap waits, seconds (`2..=120`).
    pub swap_step_interval_s: u64,
    /// The embedded Zephyr wallet's first scan starts at this height (`0`:
    /// from genesis). Only read when no `zephyr_wallet_rpc` is configured.
    pub zephyr_restore_height: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            network: Network::Devnet,
            target_chain: TargetChain::Zephyr,
            served_assets: ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"].map(String::from).to_vec(),
            // 0.01 SOL to 100 SOL (the guarded-launch starting cap).
            sol_in: AmountRange { min: 10_000_000, max: 100_000_000_000 },
            // 0.001 to 100,000 units at 12 decimals.
            asset_in: AmountRange { min: 1_000_000_000, max: 100_000_000_000_000_000 },
            max_slippage_bps: 300,
            quote_min_remaining_ms: 15_000,
            min_t0_offset_s: 1_800,
            min_claim_window_s: 1_800,
            max_node_height_skew: 2,
            max_prepared_intents: 8,
            makers: BTreeMap::new(),
            zephyr_node_a: None,
            zephyr_node_b: None,
            devnet_default_maker: true,
            default_maker: None,
            solana_rpc: Vec::new(),
            mirror_url: None,
            zephyr_wallet_rpc: None,
            zephyr_ephemeral_wallet_rpc: None,
            zephyr_wallet_rpc_login: None,
            swap_step_interval_s: 10,
            zephyr_restore_height: 0,
        }
    }
}

/// A wallet RPC URL: loopback (`Some(port)`) or onion (`None`).
pub fn wallet_rpc_target(url: &str, loopback_only: bool) -> Result<Option<u16>, String> {
    let u = url::Url::parse(url).map_err(|e| format!("{url}: {e}"))?;
    if u.scheme() != "http" || !u.username().is_empty() || u.password().is_some() || u.query().is_some() {
        return Err(format!("{url}: must be http://127.0.0.1:<port> or http://<onion>[:port], without credentials"));
    }
    if !matches!(u.path(), "" | "/") {
        return Err(format!("{url}: no path (walletd appends /json_rpc)"));
    }
    let port = u.port();
    match u.host() {
        Some(url::Host::Ipv4(a)) if a.octets() == [127, 0, 0, 1] => {}
        Some(url::Host::Ipv6(a)) if a.is_loopback() => {}
        Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {}
        Some(url::Host::Domain(d)) if !loopback_only && crate::tor::is_v3_onion(&d.to_ascii_lowercase()) => {
            return Ok(None);
        }
        _ => {
            return Err(format!(
                "{url}: wallet RPC must be loopback{}",
                if loopback_only { "" } else { " or a v3 onion service" }
            ));
        }
    }
    match port {
        Some(p) if p != 0 => Ok(Some(p)),
        _ => Err(format!("{url}: an explicit non-zero port is required")),
    }
}

impl Policy {
    /// Loads `walletd.json`; unknown keys are an error. The file is opened
    /// once without following a symlink and must be a regular `0600` file of
    /// this user, at most 64 KiB ([`crate::paths::read_private_file`]): it can
    /// hold RPC credentials. Endpoints depend on the command line
    /// (`--network`, `--allow-devnet-https-over-tor`), so the caller finishes
    /// with [`Policy::validate_with`].
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = crate::paths::read_private_file(path, crate::paths::MAX_PRIVATE_FILE)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let p: Policy = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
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
        self.validate_target_chain()?;
        if net.allows_https() && self.network != Network::Devnet {
            return Err("--allow-devnet-https-over-tor is valid only with --network devnet".into());
        }
        let makers = self.maker_endpoints(net)?;
        self.node_endpoints(net)?;
        if let Some(d) = &self.default_maker
            && !makers.contains_key(d)
        {
            return Err(format!("default_maker {d} is not in makers"));
        }
        for e in &self.solana_rpc {
            if e.operator_id.is_empty() || e.operator_id.len() > 64 || e.rps_cap == 0 {
                return Err("solana_rpc: operator_id must be 1 to 64 characters and rps_cap > 0".into());
            }
            let url = url::Url::parse(&e.url).map_err(|x| format!("solana_rpc {}: {x}", e.url))?;
            let ok = match (url.scheme(), url.host()) {
                ("https", Some(url::Host::Domain(d))) => net.allows_https() && Endpoint::https(d, 443, true).is_ok(),
                ("http", Some(url::Host::Domain(d))) => crate::tor::is_v3_onion(&d.to_ascii_lowercase()),
                _ => false,
            };
            if !ok {
                return Err(format!(
                    "solana_rpc {}: must be http://<onion> or, on Devnet with --allow-devnet-https-over-tor, https://<dns name>",
                    e.url
                ));
            }
        }
        if let Some(m) = &self.mirror_url {
            Endpoint::parse_url(m, net.allows_https()).map_err(|e| format!("mirror_url: {e}"))?;
        }
        match (&self.zephyr_wallet_rpc, &self.zephyr_ephemeral_wallet_rpc) {
            (None, None) => {}
            (Some(w), Some(e)) => {
                wallet_rpc_target(w, false).map_err(|x| format!("zephyr_wallet_rpc: {x}"))?;
                wallet_rpc_target(e, true).map_err(|x| format!("zephyr_ephemeral_wallet_rpc: {x}"))?;
                if w.trim_end_matches('/') == e.trim_end_matches('/') {
                    return Err("zephyr_wallet_rpc and zephyr_ephemeral_wallet_rpc must be two processes".into());
                }
            }
            _ => return Err("zephyr_wallet_rpc and zephyr_ephemeral_wallet_rpc must be configured together".into()),
        }
        if let Some(l) = &self.zephyr_wallet_rpc_login {
            crate::http::Credentials::parse(l.expose()).map_err(|e| format!("zephyr_wallet_rpc_login: {e}"))?;
        }
        if !(2..=120).contains(&self.swap_step_interval_s) {
            return Err("swap_step_interval_s must be in 2..=120".into());
        }
        Ok(())
    }

    /// Fills the Devnet defaults that need HTTPS over Tor: the default maker,
    /// the public Solana RPC leg and the mirror. Explicit values win.
    pub fn apply_devnet_defaults(&mut self, net: NetPolicy) {
        if !(net.allows_https() && self.network == Network::Devnet) {
            return;
        }
        if self.devnet_default_maker {
            self.makers
                .entry(profile::DEVNET_MAKER_KEY.to_owned())
                .or_insert_with(|| MakerEndpoint { host: profile::DEVNET_MAKER_HOST.to_owned(), port: 0 });
            if self.default_maker.is_none() {
                self.default_maker = Some(profile::DEVNET_MAKER_KEY.to_owned());
            }
        }
        if self.solana_rpc.is_empty() {
            self.solana_rpc.push(SolanaRpc {
                url: profile::DEVNET_SOLANA_PUBLIC.into(),
                operator_id: "solana-public".into(),
                rps_cap: 8,
                bearer_token: None,
            });
        }
        if self.mirror_url.is_none() {
            self.mirror_url = Some(profile::DEVNET_MIRROR.into());
        }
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
        let defaults =
            net.allows_https() && self.network == Network::Devnet && self.target_chain == TargetChain::Zephyr;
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

    /// Served assets belong to the target chain; `monero:XMR` needs a `devnet`
    /// build (the SDK enables it nowhere else), `network = "devnet"`, the
    /// wallet RPC pair and both nodes, and is the only served asset.
    pub fn validate_target_chain(&self) -> Result<(), String> {
        if self.served_assets.is_empty() {
            return Err("served_assets must not be empty".into());
        }
        for a in &self.served_assets {
            let ok = match self.target_chain {
                TargetChain::Zephyr => a.starts_with("zephyr:") && crate::zephyr::wire_asset(a).is_some(),
                TargetChain::Monero => a == "monero:XMR" && crate::zephyr::wire_asset(a).is_some(),
            };
            if !ok {
                return Err(format!(
                    "served_assets entry {a:?} is not an enabled asset of target_chain {:?}",
                    self.target_chain
                ));
            }
        }
        if self.target_chain == TargetChain::Monero {
            if self.network != Network::Devnet {
                return Err("target_chain monero is a stagenet soak: network must be devnet".into());
            }
            if self.served_assets.len() != 1 {
                return Err("target_chain monero serves exactly monero:XMR".into());
            }
            if self.zephyr_wallet_rpc.is_none()
                || self.zephyr_ephemeral_wallet_rpc.is_none()
                || self.zephyr_node_a.is_none()
                || self.zephyr_node_b.is_none()
            {
                return Err("target_chain monero needs the monero-wallet-rpc pair (zephyr_wallet_rpc, zephyr_ephemeral_wallet_rpc) and two monerod nodes (zephyr_node_a, zephyr_node_b)".into());
            }
        }
        Ok(())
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
mod target_chain_tests {
    use super::*;

    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    fn monero() -> Policy {
        Policy {
            target_chain: TargetChain::Monero,
            served_assets: vec!["monero:XMR".into()],
            zephyr_wallet_rpc: Some("http://127.0.0.1:38083".into()),
            zephyr_ephemeral_wallet_rpc: Some("http://127.0.0.1:38084".into()),
            zephyr_node_a: Some(format!("http://{ONION}:38081")),
            zephyr_node_b: Some(format!("http://{ONION}:38089")),
            ..Policy::default()
        }
    }

    #[test]
    fn zephyr_default_and_asset_membership() {
        let p = Policy::default();
        assert_eq!(p.target_chain, TargetChain::Zephyr);
        assert!(p.validate_target_chain().is_ok());
        let mut x = Policy::default();
        x.served_assets.push("monero:XMR".into());
        assert!(x.validate_target_chain().unwrap_err().contains("monero:XMR"), "XMR on a Zephyr instance");
        x.served_assets = vec![];
        assert!(x.validate_target_chain().is_err());
        let v: Policy = serde_json::from_value(serde_json::json!({"target_chain": "monero"})).unwrap();
        assert_eq!(v.target_chain, TargetChain::Monero);
    }

    #[test]
    fn monero_stagenet_gating() {
        let p = monero();
        assert_eq!(p.validate_target_chain().is_ok(), cfg!(feature = "devnet"), "devnet builds only");
        if cfg!(feature = "devnet") {
            let mut m = monero();
            m.network = Network::Mainnet;
            assert!(m.validate_target_chain().unwrap_err().contains("devnet"));
            let mut m = monero();
            m.served_assets.push("zephyr:ZPH".into());
            assert!(m.validate_target_chain().is_err());
            let mut m = monero();
            m.zephyr_node_b = None;
            assert!(m.validate_target_chain().unwrap_err().contains("monerod"));
            let mut m = monero();
            m.zephyr_wallet_rpc = None;
            assert!(m.validate_target_chain().is_err(), "no embedded Monero wallet");
            // No Zephyr Devnet node defaults are ever applied to a Monero instance.
            let mut m = monero();
            m.zephyr_node_a = None;
            m.zephyr_node_b = None;
            assert_eq!(m.node_endpoints(NetPolicy::DevnetHttpsOverTor).unwrap(), None);
        }
    }
}

#[cfg(test)]
mod m25_tests {
    use super::*;

    #[test]
    fn devnet_defaults_add_the_maker_rpc_and_mirror_and_keep_overrides() {
        let mut p = Policy::default();
        p.apply_devnet_defaults(NetPolicy::OnionOnly);
        assert!(p.makers.is_empty() && p.default_maker.is_none() && p.solana_rpc.is_empty());
        p.apply_devnet_defaults(NetPolicy::DevnetHttpsOverTor);
        assert_eq!(p.makers[profile::DEVNET_MAKER_KEY].host, "maker-api-dev.parnote.org");
        assert_eq!(p.default_maker.as_deref(), Some(profile::DEVNET_MAKER_KEY));
        assert_eq!(p.solana_rpc[0].url, "https://api.devnet.solana.com");
        assert_eq!(p.mirror_url.as_deref(), Some("https://mirror-dev.parnote.org"));
        p.validate_with(NetPolicy::DevnetHttpsOverTor).unwrap();
        // An explicit walletd.json entry for the same key wins.
        let mut p = Policy::default();
        p.makers.insert(
            profile::DEVNET_MAKER_KEY.into(),
            MakerEndpoint { host: "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion".into(), port: 8080 },
        );
        p.apply_devnet_defaults(NetPolicy::DevnetHttpsOverTor);
        assert_eq!(p.makers[profile::DEVNET_MAKER_KEY].port, 8080);
        // Opt-out, and Mainnet never gets defaults.
        let mut p = Policy { devnet_default_maker: false, ..Policy::default() };
        p.apply_devnet_defaults(NetPolicy::DevnetHttpsOverTor);
        assert!(p.makers.is_empty());
        let mut p = Policy { network: Network::Mainnet, ..Policy::default() };
        p.apply_devnet_defaults(NetPolicy::DevnetHttpsOverTor);
        assert!(p.makers.is_empty() && p.mirror_url.is_none());
    }

    #[test]
    fn wallet_rpc_urls_are_loopback_or_onion() {
        assert_eq!(wallet_rpc_target("http://127.0.0.1:18083", false), Ok(Some(18083)));
        assert_eq!(wallet_rpc_target("http://[::1]:18084/", true), Ok(Some(18084)));
        let onion = "http://pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:18083";
        assert_eq!(wallet_rpc_target(onion, false), Ok(None));
        for bad in [
            "http://10.0.0.2:18083",
            "https://127.0.0.1:18083",
            "http://127.0.0.1",
            "http://127.0.0.1:18083/json_rpc",
            "http://u:p@127.0.0.1:18083",
            "http://wallet.example.org:18083",
        ] {
            assert!(wallet_rpc_target(bad, false).is_err(), "{bad}");
        }
        assert!(wallet_rpc_target(onion, true).is_err(), "ephemeral RPC must be loopback");
        let mut p = Policy { zephyr_wallet_rpc: Some("http://127.0.0.1:18083".into()), ..Policy::default() };
        assert!(p.validate().unwrap_err().contains("together"));
        p.zephyr_ephemeral_wallet_rpc = Some("http://127.0.0.1:18083/".into());
        assert!(p.validate().unwrap_err().contains("two processes"));
        p.zephyr_ephemeral_wallet_rpc = Some("http://127.0.0.1:18084".into());
        p.validate().unwrap();
        p.default_maker = Some("x".into());
        assert!(p.validate().unwrap_err().contains("default_maker"));
    }

    #[test]
    fn solana_rpc_legs_must_route_through_tor() {
        let leg = |u: &str| SolanaRpc { url: u.into(), operator_id: "op".into(), rps_cap: 8, bearer_token: None };
        let mut p = Policy { solana_rpc: vec![leg("https://api.devnet.solana.com")], ..Policy::default() };
        assert!(p.validate().is_err(), "https needs the Devnet flag");
        p.validate_with(NetPolicy::DevnetHttpsOverTor).unwrap();
        for bad in ["http://api.devnet.solana.com", "https://127.0.0.1:8899", "http://localhost:8899"] {
            p.solana_rpc = vec![leg(bad)];
            assert!(p.validate_with(NetPolicy::DevnetHttpsOverTor).is_err(), "{bad}");
        }
        let j = r#"{"solana_rpc":[{"url":"https://api.devnet.solana.com","operator_id":"a","surprise":1}]}"#;
        assert!(serde_json::from_str::<Policy>(j).is_err());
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
