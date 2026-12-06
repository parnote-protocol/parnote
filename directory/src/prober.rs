// SPDX-License-Identifier: AGPL-3.0-or-later
//! Active prober for makers and community mirrors (`D-01..D-06`, `M3-P1-05`, `DR-01`).
//!
//! Maker probes:
//! - `GET /announcement`: verifies signed `MakerAnnouncementV1` against SDK pins
//!   AND verifies that the probed `endpoint` is explicitly bound in `announcement.endpoints` (`D-03`).
//! - `GET /quote/indicative`: verifies strict Ed25519 signature over integer-only JCS
//!   and enforces ALL `MAKER_API.md` Section 4 invariants (`domain`, `version`, `env`,
//!   `cluster_genesis_hash`, `escrow_program_id`, `deployer_fee_bps`, `asset == "zephyr:ZPH"`,
//!   `maker_key`, `expires_at > now_utc`, 50 bps tick-grid membership via
//!   `parnote_oracle_verify::memo::is_valid_tick`, spread `<= 500 bps`, string encoding) (`D-02`).
//! - `GET /quote`: stateless quote comparison against indicative quote and between
//!   directory & anonymous identities (`DR-01`).
//! - `POST /swap/init?probe=1`: dry-run liveness probe consuming zero key indices.
//! - Dual-identity anti-discrimination check with optional `--anon-proxy` (HTTP or
//!   Tor `socks5://`/`socks5h://` egress) + randomized jitter (`50..=250 ms`).
//!
//! Mirror probes:
//! - `GET /health`: aligned strictly to `MAKER_API.md` Section 8 (`version`, `slot`,
//!   `next_leaf_index`, `pool_program_id`, `sync_accumulator_hex`, `rps_avg_60s`,
//!   `rps_cap`, `budget_remaining_pct`, `checked_at`).
//! - Identity fields (`id`, `operator_id`, `kind`, `url`, `capabilities`) are sourced
//!   STRICTLY from operator config (`OperatorMirrorConfig`) to prevent mirror squatting (`D-01`).
//! - `latency_ms` and `checked_at` are measured locally; `sync_accumulator` and
//!   `next_leaf_index` are verified against quorum on-chain `PoolState` read from
//!   `>= 2` distinct-host Solana RPCs.

use std::{
    collections::BTreeSet,
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use base64::Engine as _;
use parnote_oracle_verify::memo::{MAX_SPREAD_BPS, is_valid_tick};
use parnote_sdk_core::{
    mirror::registry::{MakerAnnouncement, canonical_json},
    pool::{PoolState, pool_state_pda},
    rpc::{host_key, validate_endpoint_url},
    solana::{message::verify_strict, pubkey::Pubkey},
};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::rpc_auth::{RpcEndpoint, redact_url};

pub const INDICATIVE_QUOTE_DOMAIN: &[u8] = b"parnote-indicative-quote-v1\x00";
/// Maximum allowed discrepancy (in bps) between directory-probe quote and
/// anonymous-probe (or stateless `/quote`) before flagging probe discrimination.
pub const MAX_PROBE_DISCRIMINATION_BPS: u64 = 50;
/// Hard response size ceiling for every directory HTTP probe (`64 KiB`, `D-04`).
pub const MAX_RESPONSE_BYTES: usize = 65_536;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const OVERALL_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_QUOTE_FUTURE_SKEW_S: i64 = 60;

/// Strict policy applied when validating a maker's signed `GET /quote/indicative` (`D-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndicativeQuotePolicy {
    pub expected_env: String,
    pub expected_cluster_genesis_hash: String,
    pub expected_escrow_program_id: Pubkey,
    pub expected_deployer_fee_bps: u16,
    pub now_utc: i64,
}

/// Operator-controlled mirror identity config (`D-01` anti-squatting).
///
/// Mirrors CANNOT self-declare `id`, `operator_id`, `kind`, `url`, or
/// `capabilities` in their untrusted `/health` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorMirrorConfig {
    pub id: String,
    pub operator_id: String,
    pub kind: String,
    pub url: String,
    pub capabilities: Vec<String>,
}

/// Raw `GET /health` JSON payload returned by a community mirror (`MAKER_API.md` Section 8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorHealthSample {
    pub version: u32,
    pub slot: u64,
    pub next_leaf_index: u64,
    pub pool_program_id: String,
    pub sync_accumulator_hex: String,
    pub rps_avg_60s: u32,
    pub rps_cap: u32,
    pub budget_remaining_pct: u8,
    pub checked_at: i64,
}

/// Verified mirror observation combining operator-controlled identity fields with
/// locally measured `latency_ms` / `checked_at` and quorum-verified pool sync state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbedMirror {
    pub id: String,
    pub operator_id: String,
    pub kind: String,
    pub url: String,
    pub capabilities: Vec<String>,
    pub rps_avg_60s: u32,
    pub rps_cap: u32,
    pub budget_remaining_pct: u8,
    pub latency_ms: u32,
    pub checked_at: i64,
    pub slot: u64,
    pub next_leaf_index: u64,
    pub sync_accumulator_hex: String,
}

/// Quorum-verified on-chain `PoolState` snapshot (`>= 2` distinct-host RPCs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumPoolState {
    pub pool_program_id: Pubkey,
    pub sync_accumulator: [u8; 32],
    pub next_leaf_index: u64,
}

/// Minimal standard Solana JSON-RPC trait for quorum `PoolState` reads (`D-01`).
pub trait PoolStateRpc {
    fn endpoint_url(&self) -> &str;
    /// Credential-free endpoint name for errors and logs (defaults to the
    /// redacted `scheme://host[:port]/<redacted>` form of `endpoint_url`).
    fn display_url(&self) -> String {
        redact_url(self.endpoint_url())
    }
    /// `getAccountInfo(pubkey, {commitment: "finalized", encoding: "base64"})` -> `Some((owner_b58, data))`.
    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String>;
}

/// Returns `true` if `ip` belongs to a loopback, RFC1918 private, link-local,
/// CGNAT, benchmarking, multicast, unspecified, documentation, ULA, or reserved
/// address block that clearnet directory probes must never connect to.
pub fn is_disallowed_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        // CGNAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // IETF protocol assignments 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // Benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // Future/reserved 240.0.0.0/4
        || o[0] >= 240
}

fn is_disallowed_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4);
    }
    let seg = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_disallowed_ipv4(v4);
    }
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // ULA fc00::/7
        || (seg[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (seg[0] & 0xffc0) == 0xfe80
        // Documentation 2001:db8::/32
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
}

/// Connect-time DNS resolver rejecting private/loopback/link-local/CGNAT/ULA
/// IP addresses unless `allow_private` is explicitly enabled (anti-DNS-rebinding).
#[derive(Clone, Copy, Debug)]
pub struct PublicIpResolver {
    pub allow_private: bool,
}

impl ureq::Resolver for PublicIpResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                ErrorKind::AddrNotAvailable,
                format!("host '{netloc}' resolved to no addresses"),
            ));
        }
        if !self.allow_private {
            for addr in &addrs {
                if is_disallowed_public_ip(addr.ip()) {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "resolved IP {} for '{netloc}' is non-public (SSRF blocked)",
                            addr.ip()
                        ),
                    ));
                }
            }
        }
        Ok(addrs)
    }
}

/// Live `ureq` Solana JSON-RPC client for quorum `PoolState` reads. A configured
/// `#bearer=<token>` fragment is stripped from the wire URL and delivered only as
/// an `Authorization: Bearer` header (`C-P1-01`); errors name the endpoint only
/// in redacted form.
pub struct UreqPoolStateRpc {
    endpoint: RpcEndpoint,
    agent: ureq::Agent,
}

impl UreqPoolStateRpc {
    pub fn new(url: &str) -> Result<Self, String> {
        let endpoint = RpcEndpoint::parse(url)?;
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(CONNECT_TIMEOUT)
            .timeout_read(READ_TIMEOUT)
            .timeout(OVERALL_TIMEOUT)
            .build();
        Ok(Self { endpoint, agent })
    }
}

impl PoolStateRpc for UreqPoolStateRpc {
    fn endpoint_url(&self) -> &str {
        self.endpoint.wire_url()
    }

    fn display_url(&self) -> String {
        self.endpoint.redacted().to_string()
    }

    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String> {
        let red = self.endpoint.redacted();
        let resp = self
            .endpoint
            .post(&self.agent)
            .set("content-type", "application/json")
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getAccountInfo",
                "params": [pubkey_b58, { "commitment": "finalized", "encoding": "base64" }],
            }))
            .map_err(|e| format!("RPC getAccountInfo: {}", self.endpoint.describe_error(&e)))?;
        let raw_bytes = read_body_capped(resp.into_reader(), MAX_RESPONSE_BYTES)?;
        let v: Value = serde_json::from_slice(&raw_bytes)
            .map_err(|e| format!("RPC {red} getAccountInfo JSON: {e}"))?;
        if let Some(err) = v.get("error")
            && !err.is_null()
        {
            return Err(format!("RPC {red} getAccountInfo error: {err}"));
        }
        let Some(val) = v
            .get("result")
            .and_then(|r| r.get("value"))
            .filter(|val| !val.is_null())
        else {
            return Ok(None);
        };
        let owner = val
            .get("owner")
            .and_then(Value::as_str)
            .ok_or_else(|| "getAccountInfo missing owner".to_string())?
            .to_string();
        let data_b64 = val
            .get("data")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .ok_or_else(|| "getAccountInfo missing base64 data".to_string())?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(data_b64)
            .map_err(|e| format!("getAccountInfo base64: {e}"))?;
        Ok(Some((owner, raw)))
    }
}

/// Reads finalized `PoolState` from `>= 2` Solana RPCs with distinct registrable
/// `host_key`s and verifies exact byte-for-byte agreement on
/// `(sync_accumulator, next_leaf_index)` (`D-01`).
///
/// Retries briefly if RPCs temporarily straddle a freshly finalized pool
/// transaction (different `next_leaf_index`), while failing immediately on any
/// `sync_accumulator` contradiction at the same `next_leaf_index`.
pub fn fetch_quorum_pool_state(
    rpcs: &[&dyn PoolStateRpc],
    pool_program_id: &Pubkey,
) -> Result<QuorumPoolState, String> {
    fetch_quorum_pool_state_with_retries(rpcs, pool_program_id, 3, Duration::from_millis(250))
}

pub fn fetch_quorum_pool_state_with_retries(
    rpcs: &[&dyn PoolStateRpc],
    pool_program_id: &Pubkey,
    max_attempts: usize,
    retry_delay: Duration,
) -> Result<QuorumPoolState, String> {
    if rpcs.len() < 2 {
        return Err(format!(
            "quorum PoolState read requires >= 2 independent RPCs, got {}",
            rpcs.len()
        ));
    }
    let pool_pda = pool_state_pda(pool_program_id).0.to_base58();
    let expected_owner = pool_program_id.to_base58();

    let mut seen_hks = BTreeSet::new();
    for rpc in rpcs {
        let shown = rpc.display_url();
        let hk = host_key(rpc.endpoint_url()).map_err(|e| {
            format!(
                "host_key('{shown}'): {}",
                e.to_string().replace(rpc.endpoint_url(), &shown)
            )
        })?;
        if !seen_hks.insert(hk.clone()) {
            return Err(format!(
                "PoolState quorum RPCs share registrable host_key '{hk}'"
            ));
        }
    }

    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        let mut agreed: Option<([u8; 32], u64)> = None;
        let mut leaf_skew: Option<String> = None;
        for rpc in rpcs {
            let shown = rpc.display_url();
            let (owner, raw) = rpc
                .get_account_info_raw(&pool_pda)?
                .ok_or_else(|| format!("RPC '{}' missing PoolState {pool_pda}", shown))?;
            if owner != expected_owner {
                return Err(format!(
                    "RPC '{}' PoolState owner '{owner}' != '{expected_owner}'",
                    shown
                ));
            }
            let state = PoolState::decode(&raw)
                .map_err(|e| format!("RPC '{}' PoolState decode: {e}", shown))?;
            let obs = (state.sync_accumulator, state.next_leaf_index);
            if let Some(prev) = agreed {
                if prev != obs {
                    if prev.1 == obs.1 {
                        // Same next_leaf_index with conflicting accumulator is a hard contradiction.
                        return Err(format!(
                            "RPC '{}' PoolState diverged from quorum baseline",
                            shown
                        ));
                    }
                    leaf_skew = Some(format!(
                        "RPC '{}' PoolState diverged from quorum baseline (next_leaf_index {} vs {})",
                        shown, obs.1, prev.1
                    ));
                    break;
                }
            } else {
                agreed = Some(obs);
            }
        }
        if let Some(skew_err) = leaf_skew {
            if attempt + 1 < attempts {
                if !retry_delay.is_zero() {
                    thread::sleep(retry_delay);
                }
                continue;
            }
            return Err(skew_err);
        }
        let (sync_accumulator, next_leaf_index) =
            agreed.ok_or_else(|| "no PoolState observations".to_string())?;
        return Ok(QuorumPoolState {
            pool_program_id: *pool_program_id,
            sync_accumulator,
            next_leaf_index,
        });
    }
    Err("no PoolState observations".to_string())
}

/// Probe transport abstraction (allows deterministic testing and live HTTP/SOCKS5).
pub trait DirectoryProbeTransport {
    /// `GET <endpoint>/announcement` -> raw signed `MakerAnnouncementV1` bytes.
    fn get_announcement(&self, endpoint: &str, anonymous: bool) -> Result<Vec<u8>, String>;
    /// `GET <endpoint>/quote/indicative` -> parsed JSON document `{payload, signature}`.
    fn get_indicative_quote(&self, endpoint: &str, anonymous: bool) -> Result<Value, String>;
    /// `GET <endpoint>/quote?direction=sol_to_zph&asset=zephyr:ZPH&payout_amount=1000000000`
    /// -> stateless quote JSON (`DR-01`, `MAKER_API.md` Section 3).
    fn get_stateless_quote(&self, endpoint: &str, anonymous: bool) -> Result<Value, String>;
    /// `POST <endpoint>/swap/init?probe=1` -> true iff dry-run probe succeeded without error.
    fn post_dry_run_probe(&self, endpoint: &str, anonymous: bool) -> Result<bool, String>;
    /// `GET <mirror_url>/health` -> `MAKER_API.md` Section 8 health payload.
    fn get_mirror_health(&self, mirror_url: &str) -> Result<MirrorHealthSample, String>;
}

enum AnonEgress {
    Direct(ureq::Agent),
    Socks5 {
        proxy_addr: String,
        tls_config: Arc<ClientConfig>,
    },
}

/// Live HTTP transport with explicit connect/read/overall timeouts, hard `64 KiB`
/// response body cap, optional `--anon-proxy` (HTTP or Tor `socks5://`/`socks5h://`
/// egress), and randomized jitter for anonymous probes (`D-04`, `DR-01`).
pub struct UreqDirectoryTransport {
    dir_agent: ureq::Agent,
    anon_egress: AnonEgress,
    jitter_enabled: bool,
}

impl Default for UreqDirectoryTransport {
    fn default() -> Self {
        Self::new(None, false).expect("default transport build")
    }
}

impl UreqDirectoryTransport {
    /// Builds a hardened transport with `allow_private_urls = false` (clearnet
    /// probes enforce `.redirects(0)` and connect-time [`PublicIpResolver`]).
    pub fn new(anon_proxy: Option<&str>, jitter_enabled: bool) -> Result<Self, String> {
        Self::new_with_policy(anon_proxy, jitter_enabled, false)
    }

    /// Builds a hardened transport. `anon_proxy` accepts `http://host:port`,
    /// `https://host:port`, `socks5://host:port`, or `socks5h://host:port` (Tor).
    /// Clearnet agents always enforce `.redirects(0)` and [`PublicIpResolver`].
    pub fn new_with_policy(
        anon_proxy: Option<&str>,
        jitter_enabled: bool,
        allow_private_urls: bool,
    ) -> Result<Self, String> {
        let dir_agent = ureq::AgentBuilder::new()
            .redirects(0)
            .resolver(PublicIpResolver {
                allow_private: allow_private_urls,
            })
            .timeout_connect(CONNECT_TIMEOUT)
            .timeout_read(READ_TIMEOUT)
            .timeout(OVERALL_TIMEOUT)
            .build();

        let anon_egress = match anon_proxy {
            None => AnonEgress::Direct(
                ureq::AgentBuilder::new()
                    .redirects(0)
                    .resolver(PublicIpResolver {
                        allow_private: allow_private_urls,
                    })
                    .timeout_connect(CONNECT_TIMEOUT)
                    .timeout_read(READ_TIMEOUT)
                    .timeout(OVERALL_TIMEOUT)
                    .build(),
            ),
            Some(proxy_url) => {
                let parsed = Url::parse(proxy_url)
                    .map_err(|e| format!("invalid --anon-proxy '{proxy_url}': {e}"))?;
                match parsed.scheme() {
                    "socks5" | "socks5h" => {
                        let host = parsed
                            .host_str()
                            .ok_or_else(|| "SOCKS5 proxy URL missing host".to_string())?;
                        let port = parsed.port().unwrap_or(9050);
                        let mut roots = RootCertStore::empty();
                        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                        let tls_config = ClientConfig::builder()
                            .with_root_certificates(roots)
                            .with_no_client_auth();
                        AnonEgress::Socks5 {
                            proxy_addr: format!("{host}:{port}"),
                            tls_config: Arc::new(tls_config),
                        }
                    }
                    "http" | "https" => {
                        let proxy = ureq::Proxy::new(proxy_url)
                            .map_err(|e| format!("configure HTTP proxy '{proxy_url}': {e}"))?;
                        AnonEgress::Direct(
                            ureq::AgentBuilder::new()
                                .redirects(0)
                                .proxy(proxy)
                                .timeout_connect(CONNECT_TIMEOUT)
                                .timeout_read(READ_TIMEOUT)
                                .timeout(OVERALL_TIMEOUT)
                                .build(),
                        )
                    }
                    other => {
                        return Err(format!(
                            "unsupported --anon-proxy scheme '{other}' (expected http, https, socks5, socks5h)"
                        ));
                    }
                }
            }
        };

        Ok(Self {
            dir_agent,
            anon_egress,
            jitter_enabled,
        })
    }

    fn reject_onion_on_clearnet(url: &str) -> Result<(), String> {
        if let Ok(parsed) = Url::parse(url)
            && let Some(h) = parsed.host_str()
            && h.trim_end_matches('.')
                .to_ascii_lowercase()
                .ends_with(".onion")
        {
            return Err(format!(
                "refusing .onion URL '{url}' on clearnet transport (use --anon-proxy socks5h://...)"
            ));
        }
        Ok(())
    }

    fn maybe_jitter(&self, anonymous: bool) {
        if anonymous && self.jitter_enabled {
            let mut b = [0u8; 1];
            let _ = getrandom::getrandom(&mut b);
            // 50..=250 ms randomized anti-correlation jitter
            let ms = 50u64 + ((b[0] as u64) % 201);
            thread::sleep(Duration::from_millis(ms));
        }
    }

    fn http_get_json(&self, url: &str, anonymous: bool) -> Result<Value, String> {
        self.maybe_jitter(anonymous);
        let ua = if anonymous {
            "Mozilla/5.0"
        } else {
            "parnote-directory/3.0"
        };
        let bytes = if anonymous {
            match &self.anon_egress {
                AnonEgress::Direct(agent) => {
                    Self::reject_onion_on_clearnet(url)?;
                    let resp = agent
                        .get(url)
                        .set("User-Agent", ua)
                        .call()
                        .map_err(|e| format!("GET {url}: {e}"))?;
                    if (300..400).contains(&resp.status()) {
                        return Err(format!("GET {url}: redirects forbidden (HTTP {})", resp.status()));
                    }
                    read_body_capped(resp.into_reader(), MAX_RESPONSE_BYTES)?
                }
                AnonEgress::Socks5 {
                    proxy_addr,
                    tls_config,
                } => socks5_http_request(proxy_addr, tls_config, "GET", url, ua, None)?,
            }
        } else {
            Self::reject_onion_on_clearnet(url)?;
            let resp = self
                .dir_agent
                .get(url)
                .set("User-Agent", ua)
                .call()
                .map_err(|e| format!("GET {url}: {e}"))?;
            if (300..400).contains(&resp.status()) {
                return Err(format!("GET {url}: redirects forbidden (HTTP {})", resp.status()));
            }
            read_body_capped(resp.into_reader(), MAX_RESPONSE_BYTES)?
        };
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {url}: {e}"))
    }

    fn http_post_json(&self, url: &str, body: &[u8], anonymous: bool) -> Result<Value, String> {
        self.maybe_jitter(anonymous);
        let ua = if anonymous {
            "Mozilla/5.0"
        } else {
            "parnote-directory/3.0"
        };
        let bytes = if anonymous {
            match &self.anon_egress {
                AnonEgress::Direct(agent) => {
                    Self::reject_onion_on_clearnet(url)?;
                    let resp = agent
                        .post(url)
                        .set("User-Agent", ua)
                        .set("Content-Type", "application/json")
                        .send_bytes(body)
                        .map_err(|e| format!("POST {url}: {e}"))?;
                    if (300..400).contains(&resp.status()) {
                        return Err(format!("POST {url}: redirects forbidden (HTTP {})", resp.status()));
                    }
                    read_body_capped(resp.into_reader(), MAX_RESPONSE_BYTES)?
                }
                AnonEgress::Socks5 {
                    proxy_addr,
                    tls_config,
                } => socks5_http_request(proxy_addr, tls_config, "POST", url, ua, Some(body))?,
            }
        } else {
            Self::reject_onion_on_clearnet(url)?;
            let resp = self
                .dir_agent
                .post(url)
                .set("User-Agent", ua)
                .set("Content-Type", "application/json")
                .send_bytes(body)
                .map_err(|e| format!("POST {url}: {e}"))?;
            if (300..400).contains(&resp.status()) {
                return Err(format!("POST {url}: redirects forbidden (HTTP {})", resp.status()));
            }
            read_body_capped(resp.into_reader(), MAX_RESPONSE_BYTES)?
        };
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {url}: {e}"))
    }
}

/// Reads up to `max_bytes` from `reader`, failing closed if the body exceeds `max_bytes`.
pub fn read_body_capped<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("HTTP body read error: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("HTTP response exceeded {max_bytes}-byte cap"));
    }
    Ok(buf)
}

fn remaining_until(deadline: Instant) -> Result<Duration, String> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err("SOCKS5 probe exceeded overall deadline".into());
    }
    Ok(rem)
}

fn apply_socket_deadline(tcp: &TcpStream, deadline: Instant) -> Result<Duration, String> {
    let rem = remaining_until(deadline)?.min(READ_TIMEOUT);
    tcp.set_read_timeout(Some(rem))
        .map_err(|e| format!("SOCKS5 set_read_timeout: {e}"))?;
    tcp.set_write_timeout(Some(rem))
        .map_err(|e| format!("SOCKS5 set_write_timeout: {e}"))?;
    Ok(rem)
}

fn read_body_capped_with_deadline<R: Read>(
    reader: &mut R,
    tcp_for_timeout: &TcpStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let rem = remaining_until(deadline)?.min(READ_TIMEOUT);
        tcp_for_timeout
            .set_read_timeout(Some(rem))
            .map_err(|e| format!("SOCKS5 set_read_timeout: {e}"))?;
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_bytes {
                    return Err(format!("HTTP response exceeded {max_bytes}-byte cap"));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("HTTP body read error: {e}")),
        }
    }
    Ok(buf)
}

/// Decodes an RFC 9112 `Transfer-Encoding: chunked` HTTP/1.1 body within `max_bytes`.
pub fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked body: missing chunk size CRLF".into());
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf_rel])
            .map_err(|_| "malformed chunked body: non-UTF8 size line".to_string())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        if hex_size.is_empty() || !hex_size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("malformed chunk size '{hex_size}'"));
        }
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| "chunk size overflow".to_string())?;
        pos += crlf_rel + 2;
        if chunk_len == 0 {
            // Optional trailer headers followed by terminating CRLF (or immediate CRLF).
            if raw[pos..].starts_with(b"\r\n")
                || raw[pos..].windows(4).any(|w| w == b"\r\n\r\n")
            {
                return Ok(out);
            }
            return Err("malformed chunked body: missing terminating CRLF".into());
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(format!("chunked HTTP body exceeded {max_bytes}-byte cap"));
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| "chunk bounds overflow".to_string())?;
        if end.saturating_add(2) > raw.len() || &raw[end..end + 2] != b"\r\n" {
            return Err("malformed chunked body: truncated chunk or missing CRLF".into());
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
}

/// Parses a raw HTTP/1.0 or HTTP/1.1 response received over SOCKS5, verifying
/// status code `2xx`, decoding `Transfer-Encoding: chunked` when present, and
/// enforcing `MAX_RESPONSE_BYTES`.
pub fn parse_socks5_http_response(raw_resp: &[u8], url_str: &str) -> Result<Vec<u8>, String> {
    let split = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response over SOCKS5".to_string())?;
    let header_str = std::str::from_utf8(&raw_resp[..split])
        .map_err(|_| "non-UTF-8 HTTP headers over SOCKS5".to_string())?;
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line over SOCKS5".to_string())?;
    let mut status_parts = status_line.split_whitespace();
    let proto = status_parts.next().unwrap_or("");
    if proto != "HTTP/1.1" && proto != "HTTP/1.0" {
        return Err(format!("unsupported HTTP protocol '{proto}' over SOCKS5"));
    }
    let status_code = status_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "missing HTTP status over SOCKS5".to_string())?;
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP {status_code} over SOCKS5 for {url_str}"));
    }

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        {
            is_chunked = true;
        }
    }

    let resp_body = &raw_resp[split + 4..];
    if is_chunked {
        decode_chunked_body(resp_body, MAX_RESPONSE_BYTES)
    } else {
        if resp_body.len() > MAX_RESPONSE_BYTES {
            return Err(format!(
                "HTTP response over SOCKS5 exceeded {MAX_RESPONSE_BYTES}-byte cap"
            ));
        }
        Ok(resp_body.to_vec())
    }
}

/// Pure-Rust RFC 1928 SOCKS5 (`socks5h` remote DNS domain resolution) HTTP
/// client supporting both plaintext HTTP (`.onion` / loopback) and HTTPS
/// (`rustls`), bounded by a single total [`Instant`] deadline and supporting
/// both `HTTP/1.0` and `HTTP/1.1` chunked responses.
fn socks5_http_request(
    proxy_addr: &str,
    tls_config: &Arc<ClientConfig>,
    method: &str,
    url_str: &str,
    user_agent: &str,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    socks5_http_request_with_timeout(
        proxy_addr,
        tls_config,
        method,
        url_str,
        user_agent,
        body,
        OVERALL_TIMEOUT,
    )
}

/// Exposed for deterministic deadline tests.
pub fn socks5_http_request_with_timeout(
    proxy_addr: &str,
    tls_config: &Arc<ClientConfig>,
    method: &str,
    url_str: &str,
    user_agent: &str,
    body: Option<&[u8]>,
    overall_timeout: Duration,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + overall_timeout;
    let parsed = Url::parse(url_str).map_err(|e| format!("parse URL '{url_str}': {e}"))?;
    let is_tls = match parsed.scheme() {
        "https" => true,
        "http" => false,
        other => return Err(format!("unsupported URL scheme '{other}'")),
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL missing host".to_string())?;
    if host.len() > 255 {
        return Err("SOCKS5 target hostname exceeds 255 bytes".into());
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let default_port = if is_tls { 443 } else { 80 };
    let host_header = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };

    let sock_addr = proxy_addr
        .to_socket_addrs()
        .map_err(|e| format!("resolve SOCKS5 proxy {proxy_addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("SOCKS5 proxy {proxy_addr} resolved to no address"))?;
    let connect_budget = remaining_until(deadline)?.min(CONNECT_TIMEOUT);
    let mut tcp = TcpStream::connect_timeout(&sock_addr, connect_budget)
        .map_err(|e| format!("connect SOCKS5 {proxy_addr}: {e}"))?;
    apply_socket_deadline(&tcp, deadline)?;

    // RFC 1928 greeting: VER=5, NMETHODS=1, METHOD=0x00 (NO AUTH)
    tcp.write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("SOCKS5 greeting write: {e}"))?;
    apply_socket_deadline(&tcp, deadline)?;
    let mut greet_resp = [0u8; 2];
    tcp.read_exact(&mut greet_resp)
        .map_err(|e| format!("SOCKS5 greeting read: {e}"))?;
    if greet_resp != [0x05, 0x00] {
        return Err(format!("SOCKS5 auth negotiation failed: {greet_resp:?}"));
    }

    // RFC 1928 CONNECT with ATYP=0x03 (DOMAINNAME -> remote DNS via proxy/Tor)
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    apply_socket_deadline(&tcp, deadline)?;
    tcp.write_all(&req)
        .map_err(|e| format!("SOCKS5 CONNECT write: {e}"))?;

    apply_socket_deadline(&tcp, deadline)?;
    let mut hdr = [0u8; 4];
    tcp.read_exact(&mut hdr)
        .map_err(|e| format!("SOCKS5 CONNECT reply: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT rejected (rep={})", hdr[1]));
    }
    apply_socket_deadline(&tcp, deadline)?;
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            tcp.read_exact(&mut skip)
                .map_err(|e| format!("SOCKS5 ipv4 tail: {e}"))?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l)
                .map_err(|e| format!("SOCKS5 domain len: {e}"))?;
            let mut skip = vec![0u8; (l[0] as usize) + 2];
            tcp.read_exact(&mut skip)
                .map_err(|e| format!("SOCKS5 domain tail: {e}"))?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            tcp.read_exact(&mut skip)
                .map_err(|e| format!("SOCKS5 ipv6 tail: {e}"))?;
        }
        atyp => return Err(format!("SOCKS5 unknown ATYP {atyp}")),
    }

    // Use HTTP/1.0 with explicit Host header so honest HTTP/1.1 proxies avoid
    // chunked transfer encoding by default, while still decoding HTTP/1.1
    // chunked responses cleanly in `parse_socks5_http_response`.
    let body_bytes = body.unwrap_or(&[]);
    let mut http_req = format!(
        "{method} {path_and_query} HTTP/1.0\r\n\
         Host: {host_header}\r\n\
         User-Agent: {user_agent}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n"
    );
    if !body_bytes.is_empty() || method == "POST" {
        http_req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    http_req.push_str("\r\n");

    let tcp_for_timeout = tcp
        .try_clone()
        .map_err(|e| format!("SOCKS5 socket clone: {e}"))?;
    let raw_resp = if is_tls {
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| format!("TLS ServerName '{host}': {e}"))?;
        let conn = ClientConnection::new(Arc::clone(tls_config), server_name)
            .map_err(|e| format!("TLS ClientConnection: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        apply_socket_deadline(&tcp_for_timeout, deadline)?;
        tls.write_all(http_req.as_bytes())
            .map_err(|e| format!("SOCKS5 TLS write headers: {e}"))?;
        if !body_bytes.is_empty() {
            apply_socket_deadline(&tcp_for_timeout, deadline)?;
            tls.write_all(body_bytes)
                .map_err(|e| format!("SOCKS5 TLS write body: {e}"))?;
        }
        apply_socket_deadline(&tcp_for_timeout, deadline)?;
        tls.flush().map_err(|e| format!("SOCKS5 TLS flush: {e}"))?;
        read_body_capped_with_deadline(
            &mut tls,
            &tcp_for_timeout,
            MAX_RESPONSE_BYTES + 8192,
            deadline,
        )?
    } else {
        apply_socket_deadline(&tcp_for_timeout, deadline)?;
        tcp.write_all(http_req.as_bytes())
            .map_err(|e| format!("SOCKS5 HTTP write headers: {e}"))?;
        if !body_bytes.is_empty() {
            apply_socket_deadline(&tcp_for_timeout, deadline)?;
            tcp.write_all(body_bytes)
                .map_err(|e| format!("SOCKS5 HTTP write body: {e}"))?;
        }
        apply_socket_deadline(&tcp_for_timeout, deadline)?;
        tcp.flush().map_err(|e| format!("SOCKS5 HTTP flush: {e}"))?;
        read_body_capped_with_deadline(
            &mut tcp,
            &tcp_for_timeout,
            MAX_RESPONSE_BYTES + 8192,
            deadline,
        )?
    };

    parse_socks5_http_response(&raw_resp, url_str)
}

impl DirectoryProbeTransport for UreqDirectoryTransport {
    fn get_announcement(&self, endpoint: &str, anonymous: bool) -> Result<Vec<u8>, String> {
        let url = format!("{}/announcement", endpoint.trim_end_matches('/'));
        let v = self.http_get_json(&url, anonymous)?;
        let hex_str = v
            .get("announcement_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing announcement_hex".to_string())?;
        hex::decode(hex_str).map_err(|e| format!("bad announcement_hex: {e}"))
    }

    fn get_indicative_quote(&self, endpoint: &str, anonymous: bool) -> Result<Value, String> {
        let url = format!("{}/quote/indicative", endpoint.trim_end_matches('/'));
        self.http_get_json(&url, anonymous)
    }

    fn get_stateless_quote(&self, endpoint: &str, anonymous: bool) -> Result<Value, String> {
        let url = format!(
            "{}/quote?direction=sol_to_zph&asset=zephyr:ZPH&payout_amount=1000000000",
            endpoint.trim_end_matches('/')
        );
        self.http_get_json(&url, anonymous)
    }

    fn post_dry_run_probe(&self, endpoint: &str, anonymous: bool) -> Result<bool, String> {
        let url = format!("{}/swap/init?probe=1", endpoint.trim_end_matches('/'));
        let v = self.http_post_json(&url, b"{}", anonymous)?;
        Ok(v.get("probe").and_then(Value::as_bool) == Some(true))
    }

    fn get_mirror_health(&self, mirror_url: &str) -> Result<MirrorHealthSample, String> {
        let url = format!("{}/health", mirror_url.trim_end_matches('/'));
        let v = self.http_get_json(&url, false)?;
        serde_json::from_value(v).map_err(|e| format!("parse {url} MirrorHealthSample: {e}"))
    }
}

/// Verified outcome of probing one candidate maker endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbedMaker {
    pub endpoint: String,
    pub host_key: String,
    pub all_endpoint_host_keys: Vec<String>,
    pub maker_key_b58: String,
    pub raw_announcement: Vec<u8>,
    pub announcement_expires_at: i64,
    pub bid_e8: u64,
    pub ask_e8: u64,
    pub spread_bps: u64,
    pub probe_discriminating: bool,
    pub healthy: bool,
    pub reject_reason: Option<String>,
}

fn parse_canonical_u64_string(v: Option<&Value>, field: &str) -> Result<u64, String> {
    let s = v
        .and_then(Value::as_str)
        .ok_or_else(|| format!("indicative quote '{field}' must be a base-10 string"))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(format!(
            "indicative quote '{field}' invalid integer string '{s}'"
        ));
    }
    s.parse::<u64>()
        .map_err(|_| format!("indicative quote '{field}' overflows u64"))
}

/// Verifies a signed `GET /quote/indicative` JSON document strictly against
/// `maker_key` and EVERY `MAKER_API.md` Section 4 rule (`D-02`):
/// - integer-only JCS (zero floats) & strict RFC 8032 Ed25519 signature
/// - `domain == "parnote-indicative-quote-v1"`, optional `version == 1`
/// - `env`, `cluster_genesis_hash`, `escrow_program_id`, `deployer_fee_bps` match policy
/// - `asset == "zephyr:ZPH"` and `maker_key == maker_key.to_base58()`
/// - `expires_at > now_utc` and `timestamp <= now_utc + 60`
/// - `bid_e8` & `ask_e8` strictly encoded as canonical base-10 JSON strings
/// - `is_valid_tick(bid_e8)` & `is_valid_tick(ask_e8)` (`50 bps` tick grid)
/// - `0 < bid_e8 <= ask_e8` and spread `<= 500 bps`
pub fn verify_indicative_quote_strict(
    doc: &Value,
    maker_key: &Pubkey,
    policy: &IndicativeQuotePolicy,
) -> Result<(u64, u64), String> {
    let payload = doc
        .get("payload")
        .ok_or_else(|| "indicative quote missing payload".to_string())?;
    let pay_obj = payload
        .as_object()
        .ok_or_else(|| "indicative quote payload must be object".to_string())?;
    let sig_hex = doc
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| "indicative quote missing signature".to_string())?;
    let jcs = canonical_json(payload).map_err(|e| format!("indicative quote JCS: {e}"))?;
    let mut preimage = Vec::with_capacity(INDICATIVE_QUOTE_DOMAIN.len() + jcs.len());
    preimage.extend_from_slice(INDICATIVE_QUOTE_DOMAIN);
    preimage.extend_from_slice(jcs.as_bytes());
    let sig_vec = hex::decode(sig_hex).map_err(|e| format!("indicative quote sig hex: {e}"))?;
    let sig: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "indicative quote signature must be 64 bytes".to_string())?;
    if !verify_strict(maker_key, &preimage, &sig) {
        return Err("indicative quote Ed25519 strict verification failed".into());
    }

    if pay_obj.get("domain").and_then(Value::as_str) != Some("parnote-indicative-quote-v1") {
        return Err("indicative quote invalid domain".into());
    }
    if let Some(ver) = pay_obj.get("version")
        && ver.as_u64() != Some(1)
    {
        return Err("indicative quote unsupported version (expected 1)".into());
    }
    let env = pay_obj
        .get("env")
        .and_then(Value::as_str)
        .ok_or_else(|| "indicative quote missing env".to_string())?;
    if env != policy.expected_env {
        return Err(format!(
            "indicative quote env '{env}' != expected '{}'",
            policy.expected_env
        ));
    }
    let genesis = pay_obj
        .get("cluster_genesis_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "indicative quote missing cluster_genesis_hash".to_string())?;
    if genesis != policy.expected_cluster_genesis_hash {
        return Err(format!(
            "indicative quote cluster_genesis_hash '{genesis}' != expected '{}'",
            policy.expected_cluster_genesis_hash
        ));
    }
    let esc_b58 = pay_obj
        .get("escrow_program_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "indicative quote missing escrow_program_id".to_string())?;
    if esc_b58 != policy.expected_escrow_program_id.to_base58() {
        return Err("indicative quote escrow_program_id mismatch".into());
    }
    let fee_bps = pay_obj
        .get("deployer_fee_bps")
        .and_then(Value::as_u64)
        .ok_or_else(|| "indicative quote missing deployer_fee_bps".to_string())?;
    if fee_bps != policy.expected_deployer_fee_bps as u64 {
        return Err(format!(
            "indicative quote deployer_fee_bps {fee_bps} != expected {}",
            policy.expected_deployer_fee_bps
        ));
    }
    if pay_obj.get("asset").and_then(Value::as_str) != Some("zephyr:ZPH") {
        return Err("indicative quote asset must be 'zephyr:ZPH'".into());
    }
    let reported_mk = pay_obj
        .get("maker_key")
        .and_then(Value::as_str)
        .ok_or_else(|| "indicative quote missing maker_key".to_string())?;
    if reported_mk != maker_key.to_base58() {
        return Err("indicative quote maker_key mismatch".into());
    }
    let expires_at = pay_obj
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or_else(|| "indicative quote missing expires_at".to_string())?;
    if expires_at <= policy.now_utc {
        return Err(format!(
            "indicative quote expired ({expires_at} <= {})",
            policy.now_utc
        ));
    }
    if let Some(ts) = pay_obj.get("timestamp").and_then(Value::as_i64)
        && ts > policy.now_utc.saturating_add(MAX_QUOTE_FUTURE_SKEW_S)
    {
        return Err(format!("indicative quote timestamp {ts} too far in future"));
    }

    let bid_e8 = parse_canonical_u64_string(pay_obj.get("bid_e8"), "bid_e8")?;
    let ask_e8 = parse_canonical_u64_string(pay_obj.get("ask_e8"), "ask_e8")?;
    if bid_e8 == 0 || ask_e8 < bid_e8 {
        return Err("indicative quote invalid bid/ask ordering".into());
    }
    if !is_valid_tick(bid_e8) || !is_valid_tick(ask_e8) {
        return Err(format!(
            "indicative quote bid_e8={bid_e8}/ask_e8={ask_e8} not on 50 bps tick grid"
        ));
    }
    let spread_lhs = ((ask_e8 - bid_e8) as u128) * 10_000;
    let spread_rhs = (bid_e8 as u128) * MAX_SPREAD_BPS;
    if spread_lhs > spread_rhs {
        return Err("indicative quote spread exceeds 500 bps".into());
    }
    Ok((bid_e8, ask_e8))
}

fn parse_stateless_quote_bid_ask(
    doc: &Value,
    maker_key: &Pubkey,
    policy: &IndicativeQuotePolicy,
) -> Result<(u64, u64), String> {
    let obj = doc
        .as_object()
        .ok_or_else(|| "stateless quote must be JSON object".to_string())?;
    if obj.get("asset").and_then(Value::as_str) != Some("zephyr:ZPH") {
        return Err("stateless quote asset mismatch".into());
    }
    if obj.get("maker_key").and_then(Value::as_str) != Some(maker_key.to_base58().as_str()) {
        return Err("stateless quote maker_key mismatch".into());
    }
    if obj.get("escrow_program_id").and_then(Value::as_str)
        != Some(policy.expected_escrow_program_id.to_base58().as_str())
    {
        return Err("stateless quote escrow_program_id mismatch".into());
    }
    if obj.get("deployer_fee_bps").and_then(Value::as_u64)
        != Some(policy.expected_deployer_fee_bps as u64)
    {
        return Err("stateless quote deployer_fee_bps mismatch".into());
    }
    let exp = obj
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or_else(|| "stateless quote missing expires_at".to_string())?;
    if exp <= policy.now_utc {
        return Err("stateless quote expired".into());
    }
    let bid = parse_canonical_u64_string(obj.get("bid_e8"), "bid_e8")?;
    let ask = parse_canonical_u64_string(obj.get("ask_e8"), "ask_e8")?;
    if bid == 0 || ask < bid || !is_valid_tick(bid) || !is_valid_tick(ask) {
        return Err("stateless quote invalid bid/ask ticks".into());
    }
    Ok((bid, ask))
}

fn bps_diff(a: u64, b: u64) -> u64 {
    let lo = a.min(b);
    let hi = a.max(b);
    if lo == 0 {
        return 10_000;
    }
    (((hi - lo) as u128) * 10_000 / (lo as u128)).min(u64::MAX as u128) as u64
}

fn normalize_endpoint(ep: &str) -> String {
    ep.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Probes one candidate maker endpoint using both a directory probe identity
/// and an anonymous client identity (`GET /announcement`, `GET /quote/indicative`,
/// stateless `GET /quote`, and `POST /swap/init?probe=1`) to catch proxy endpoint
/// spoofing and probe discrimination (`D-02`, `D-03`, `DR-01`).
pub fn probe_maker(
    transport: &dyn DirectoryProbeTransport,
    endpoint: &str,
    quote_policy: &IndicativeQuotePolicy,
    allow_private_urls: bool,
) -> Result<ProbedMaker, String> {
    validate_endpoint_url(endpoint, allow_private_urls)
        .map_err(|e| format!("invalid maker endpoint '{endpoint}': {e}"))?;
    let hk = host_key(endpoint).map_err(|e| format!("host_key('{endpoint}'): {e}"))?;

    // 1. Directory probe announcement + D-03 endpoint binding check!
    let raw_dir = transport.get_announcement(endpoint, false)?;
    let ann_dir = MakerAnnouncement::verify_with(
        &raw_dir,
        &quote_policy.expected_escrow_program_id,
        quote_policy.expected_deployer_fee_bps,
        quote_policy.now_utc,
        allow_private_urls,
    )
    .map_err(|e| format!("announcement verify failed: {e}"))?;

    let norm_ep = normalize_endpoint(endpoint);
    if !ann_dir
        .endpoints
        .iter()
        .any(|e| normalize_endpoint(e) == norm_ep)
    {
        return Err(format!(
            "probed endpoint '{endpoint}' is not bound in signed MakerAnnouncementV1.endpoints"
        ));
    }

    let mut all_hks = BTreeSet::new();
    all_hks.insert(hk.clone());
    for ep in &ann_dir.endpoints {
        let ep_hk = host_key(ep).map_err(|e| format!("announcement endpoint host_key: {e}"))?;
        all_hks.insert(ep_hk);
    }

    // 2. Strict indicative quote + stateless GET /quote + dry-run probe=1
    let q_dir = transport.get_indicative_quote(endpoint, false)?;
    let (bid_dir, ask_dir) =
        verify_indicative_quote_strict(&q_dir, &ann_dir.maker_key, quote_policy)?;

    let sq_dir = transport.get_stateless_quote(endpoint, false)?;
    let (sbid_dir, sask_dir) =
        parse_stateless_quote_bid_ask(&sq_dir, &ann_dir.maker_key, quote_policy)?;

    let dry_dir = transport.post_dry_run_probe(endpoint, false)?;
    if !dry_dir {
        return Err("POST /swap/init?probe=1 did not acknowledge probe=true".into());
    }

    let mut discriminating = false;
    let mut reject_reason = None;

    if bps_diff(bid_dir, sbid_dir) > MAX_PROBE_DISCRIMINATION_BPS
        || bps_diff(ask_dir, sask_dir) > MAX_PROBE_DISCRIMINATION_BPS
    {
        discriminating = true;
        reject_reason = Some(format!(
            "probe discrimination: /quote/indicative ({bid_dir}/{ask_dir}) diverges from stateless /quote ({sbid_dir}/{sask_dir})"
        ));
    }

    // 3. Anonymous probe anti-discrimination cross-check!
    if !discriminating {
        match (
            transport.get_announcement(endpoint, true),
            transport.get_indicative_quote(endpoint, true),
            transport.get_stateless_quote(endpoint, true),
            transport.post_dry_run_probe(endpoint, true),
        ) {
            (Ok(raw_anon), Ok(q_anon), Ok(sq_anon), Ok(true)) => {
                if raw_anon != raw_dir {
                    discriminating = true;
                    reject_reason = Some(
                        "probe discrimination: announcement differs for anonymous client".into(),
                    );
                } else {
                    match (
                        verify_indicative_quote_strict(&q_anon, &ann_dir.maker_key, quote_policy),
                        parse_stateless_quote_bid_ask(&sq_anon, &ann_dir.maker_key, quote_policy),
                    ) {
                        (Ok((bid_anon, ask_anon)), Ok((sbid_anon, sask_anon))) => {
                            if bps_diff(bid_dir, bid_anon) > MAX_PROBE_DISCRIMINATION_BPS
                                || bps_diff(ask_dir, ask_anon) > MAX_PROBE_DISCRIMINATION_BPS
                                || bps_diff(sbid_dir, sbid_anon) > MAX_PROBE_DISCRIMINATION_BPS
                                || bps_diff(sask_dir, sask_anon) > MAX_PROBE_DISCRIMINATION_BPS
                                || bps_diff(bid_dir, sbid_anon) > MAX_PROBE_DISCRIMINATION_BPS
                                || bps_diff(ask_dir, sask_anon) > MAX_PROBE_DISCRIMINATION_BPS
                            {
                                discriminating = true;
                                reject_reason = Some(format!(
                                    "probe discrimination: quote differs between directory ({bid_dir}/{ask_dir}) and anonymous ({bid_anon}/{ask_anon}, stateless {sbid_anon}/{sask_anon})"
                                ));
                            }
                        }
                        _ => {
                            discriminating = true;
                            reject_reason = Some(
                                "probe discrimination: invalid quote for anonymous client".into(),
                            );
                        }
                    }
                }
            }
            _ => {
                discriminating = true;
                reject_reason = Some(
                    "probe discrimination: maker failed or refused anonymous client probe".into(),
                );
            }
        }
    }

    let spread_bps = (((ask_dir - bid_dir) as u128) * 10_000 / (bid_dir as u128)) as u64;

    Ok(ProbedMaker {
        endpoint: endpoint.to_string(),
        host_key: hk,
        all_endpoint_host_keys: all_hks.into_iter().collect(),
        maker_key_b58: ann_dir.maker_key.to_base58(),
        raw_announcement: raw_dir,
        announcement_expires_at: ann_dir.expires_at,
        bid_e8: bid_dir,
        ask_e8: ask_dir,
        spread_bps,
        probe_discriminating: discriminating,
        healthy: !discriminating,
        reject_reason,
    })
}

/// Probes a community mirror configured by the directory operator (`D-01`):
/// - Validates `cfg.url` with `validate_endpoint_url(..., allow_private_urls)`
/// - Sources `id`, `operator_id`, `kind`, `url`, `capabilities` STRICTLY from `cfg`
///   (completely preventing mirror squatting via untrusted `/health` fields)
/// - Measures `latency_ms` and sets `checked_at = now_utc` locally
/// - Verifies `version == 1`, `pool_program_id`, `next_leaf_index`, and
///   `sync_accumulator_hex` against the quorum-verified `PoolState`
/// - Strips scarce/user-only capabilities (`quorum`, `gpa`, `private`)
pub fn probe_mirror(
    transport: &dyn DirectoryProbeTransport,
    cfg: &OperatorMirrorConfig,
    expected_pool: &QuorumPoolState,
    now_utc: i64,
    allow_private_urls: bool,
) -> Result<ProbedMirror, String> {
    if cfg.id.trim().is_empty() || cfg.operator_id.trim().is_empty() {
        return Err("operator mirror config requires non-empty id and operator_id".into());
    }
    validate_endpoint_url(&cfg.url, allow_private_urls)
        .map_err(|e| format!("invalid mirror url '{}': {e}", cfg.url))?;

    let started = Instant::now();
    let sample = transport.get_mirror_health(&cfg.url)?;
    let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;

    if sample.version != 1 {
        return Err(format!(
            "mirror '{}' unsupported /health version {} (expected 1)",
            cfg.id, sample.version
        ));
    }
    let expected_pool_b58 = expected_pool.pool_program_id.to_base58();
    if sample.pool_program_id != expected_pool_b58 {
        return Err(format!(
            "mirror '{}' pool_program_id '{}' != expected '{}'",
            cfg.id, sample.pool_program_id, expected_pool_b58
        ));
    }
    if sample.next_leaf_index != expected_pool.next_leaf_index {
        return Err(format!(
            "mirror '{}' next_leaf_index {} != quorum on-chain {}",
            cfg.id, sample.next_leaf_index, expected_pool.next_leaf_index
        ));
    }
    let reported = hex::decode(&sample.sync_accumulator_hex)
        .map_err(|e| format!("bad mirror sync_accumulator_hex: {e}"))?;
    if reported.as_slice() != expected_pool.sync_accumulator {
        return Err(format!(
            "mirror '{}' sync_accumulator mismatch against quorum on-chain PoolState",
            cfg.id
        ));
    }

    // Section 5.3: strip scarce/user-only capabilities (`quorum`, `gpa`, `private`).
    let mut capabilities = cfg.capabilities.clone();
    capabilities.retain(|c| c != "quorum" && c != "gpa" && c != "private");

    Ok(ProbedMirror {
        id: cfg.id.clone(),
        operator_id: cfg.operator_id.clone(),
        kind: cfg.kind.clone(),
        url: cfg.url.clone(),
        capabilities,
        rps_avg_60s: sample.rps_avg_60s,
        rps_cap: sample.rps_cap,
        budget_remaining_pct: sample.budget_remaining_pct.min(100),
        latency_ms,
        checked_at: now_utc,
        slot: sample.slot,
        next_leaf_index: sample.next_leaf_index,
        sync_accumulator_hex: hex::encode(expected_pool.sync_accumulator),
    })
}

/// Probes a mirror while tolerating normal pool activity between the quorum
/// `PoolState` snapshot and the mirror's `/health` poll:
/// - If the mirror reports a `next_leaf_index` ahead of `expected_pool`, re-fetches
///   the quorum `PoolState` so an honest mirror that synced a newly finalized tx
///   is never dropped.
/// - If the mirror is briefly behind `expected_pool` (e.g., mid-poll-cycle), retries
///   up to `max_retries` times with `retry_delay`.
/// - Any `version`, `pool_program_id`, or `sync_accumulator` contradiction at the
///   same `next_leaf_index` is rejected immediately without retrying.
#[allow(clippy::too_many_arguments)]
pub fn probe_mirror_with_quorum_refresh(
    transport: &dyn DirectoryProbeTransport,
    cfg: &OperatorMirrorConfig,
    rpcs: &[&dyn PoolStateRpc],
    pool_program_id: &Pubkey,
    expected_pool: &mut QuorumPoolState,
    now_utc: i64,
    allow_private_urls: bool,
    max_retries: usize,
    retry_delay: Duration,
) -> Result<ProbedMirror, String> {
    if cfg.id.trim().is_empty() || cfg.operator_id.trim().is_empty() {
        return Err("operator mirror config requires non-empty id and operator_id".into());
    }
    validate_endpoint_url(&cfg.url, allow_private_urls)
        .map_err(|e| format!("invalid mirror url '{}': {e}", cfg.url))?;

    let attempts = max_retries.saturating_add(1);
    for attempt in 0..attempts {
        let started = Instant::now();
        let sample = transport.get_mirror_health(&cfg.url)?;
        let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;

        if sample.version != 1 {
            return Err(format!(
                "mirror '{}' unsupported /health version {} (expected 1)",
                cfg.id, sample.version
            ));
        }
        let expected_pool_b58 = expected_pool.pool_program_id.to_base58();
        if sample.pool_program_id != expected_pool_b58 {
            return Err(format!(
                "mirror '{}' pool_program_id '{}' != expected '{}'",
                cfg.id, sample.pool_program_id, expected_pool_b58
            ));
        }
        let reported = hex::decode(&sample.sync_accumulator_hex)
            .map_err(|e| format!("bad mirror sync_accumulator_hex: {e}"))?;

        if sample.next_leaf_index > expected_pool.next_leaf_index {
            // Honest mirror synced ahead of our earlier quorum snapshot: refresh quorum PoolState!
            if let Ok(fresh) =
                fetch_quorum_pool_state_with_retries(rpcs, pool_program_id, 2, retry_delay)
            {
                *expected_pool = fresh;
            }
        }

        if sample.next_leaf_index == expected_pool.next_leaf_index {
            if reported.as_slice() != expected_pool.sync_accumulator {
                return Err(format!(
                    "mirror '{}' sync_accumulator mismatch against quorum on-chain PoolState",
                    cfg.id
                ));
            }
            let mut capabilities = cfg.capabilities.clone();
            capabilities.retain(|c| c != "quorum" && c != "gpa" && c != "private");
            return Ok(ProbedMirror {
                id: cfg.id.clone(),
                operator_id: cfg.operator_id.clone(),
                kind: cfg.kind.clone(),
                url: cfg.url.clone(),
                capabilities,
                rps_avg_60s: sample.rps_avg_60s,
                rps_cap: sample.rps_cap,
                budget_remaining_pct: sample.budget_remaining_pct.min(100),
                latency_ms,
                checked_at: now_utc,
                slot: sample.slot,
                next_leaf_index: sample.next_leaf_index,
                sync_accumulator_hex: hex::encode(expected_pool.sync_accumulator),
            });
        }

        if attempt + 1 < attempts {
            if !retry_delay.is_zero() {
                thread::sleep(retry_delay);
            }
            continue;
        }
        return Err(format!(
            "mirror '{}' next_leaf_index {} != quorum on-chain {}",
            cfg.id, sample.next_leaf_index, expected_pool.next_leaf_index
        ));
    }
    Err(format!("mirror '{}' probe exhausted retries", cfg.id))
}

#[cfg(test)]
mod bearer_rpc_tests {
    use super::{PoolStateRpc, UreqPoolStateRpc};
    use crate::rpc_auth::test_support::{closed_port_url, serve_once};

    #[test]
    fn pool_state_rpc_sends_bearer_header_and_strips_fragment() {
        let (base, h) = serve_once(200, r#"{"jsonrpc":"2.0","id":1,"result":{"value":null}}"#);
        let rpc = UreqPoolStateRpc::new(&format!("{base}/a#bearer=secret-tok")).expect("new");
        assert_eq!(rpc.endpoint_url(), format!("{base}/a"));
        assert!(rpc.get_account_info_raw("x").expect("ok").is_none());
        let head = h.join().expect("join");
        assert_eq!(head.lines().next(), Some("POST /a HTTP/1.1"));
        assert!(
            head.lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer secret-tok"))
        );
    }

    #[test]
    fn pool_state_rpc_errors_do_not_leak_token() {
        let (base, h) = serve_once(403, "{}");
        let rpc = UreqPoolStateRpc::new(&format!("{base}/a#bearer=secret-tok")).expect("new");
        let e = rpc.get_account_info_raw("x").expect_err("403");
        h.join().expect("join");
        assert!(
            e.contains("403") && !e.contains("secret-tok") && !e.contains("/a"),
            "{e}"
        );
        let rpc = UreqPoolStateRpc::new(&format!("{}/a#bearer=secret-tok", closed_port_url()))
            .expect("new");
        let e = rpc.get_account_info_raw("x").expect_err("refused");
        assert!(!e.contains("secret-tok"), "{e}");
        assert!(UreqPoolStateRpc::new("https://h.example/a#bearer=").is_err());
    }
}
