// SPDX-License-Identifier: AGPL-3.0-or-later
//! Standalone Seed-Only Recovery Tool (`parnote-recover`).
//!
//! Security invariants (Prompt 3.3 & `ESCROW_ED25519.md` Section 11):
//! - ZERO maker dependency
//! - ZERO registry dependency (`registry_url = None`, `safety_allow_registry = false`)
//! - ZERO mirror dependency
//! - User-supplied Solana RPC endpoints (`>= 2` distinct operators by SDK `host_key`)
//!   and user-supplied target-chain daemon/wallet-rpc endpoint ONLY
//! - Configurable `--gap-limit` (default `20`, must be `>= 1`)
//! - **Read-only by default**: scans and prints deterministic recovery plans
//!   without submitting any Solana or target-chain transaction unless the user
//!   explicitly passes `--execute-settle` and/or `--execute-sweep` (with `--yes`
//!   safety guards when non-interactive).
//! - **Honest execution (`C-01` / `M2-P0-01`)**: NEVER reports `executed: true`
//!   unless a transaction was actually signed, broadcast, and verified!

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs::DirBuilder,
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use curve25519_dalek::scalar::Scalar;
use parnote_ffi_common::{
    callbacks::{
        HostClockCallback, HostHttpTransportCallback, HostWalletCallback,
        HostWalletTwoPhaseCallback,
    },
    client::CommonClient,
    error::{CommonError, CommonResult},
    types::{
        CommonBuiltLock, CommonClientConfig, CommonDevnetPinsConfig, CommonEndpointConfig,
        CommonFoundSwap, CommonHttpHeader, CommonLockCheckRequest, CommonLockReceipt,
        CommonLockVerdict, CommonOwnOutgoing, CommonRecoverSwapParams, CommonRecoveryPlan,
        CommonResumeSwapParams, CommonRole, CommonSplitAddress, CommonSwapAction,
        CommonSweepReceipt, CommonSweepRequest, CommonT0Profile,
    },
};
use parnote_sdk_core::{
    adapters::escrow_ed25519::{
        enabled_zephyr_assets,
        wallet::wallet2::{Wallet2, Wallet2Config},
    },
    consts::{SDK_CLAIM_WINDOW_FLOOR, SDK_HINT_RESCAN_MARGIN, SDK_QUORUM_MIN, SDK_REFUND_CUTOFF},
    escrow::{
        Status,
        ix::{self as eix, EscrowDeployment},
        state::EscrowState,
    },
    keys::{DEFAULT_GAP_LIMIT, address},
    platform::{
        block_on,
        native::{OsRng, PublicIpResolver, UreqTransport, is_public_ip},
    },
    rpc::{
        QuorumLeg, host_key,
        quorum::{HEIGHT_SPREAD_MAX, accounts_unpayable_from_legs},
        validate_endpoint_url,
    },
    solana::{
        build::{TxParams, unsigned},
        pubkey::{Pubkey, well_known},
    },
    wallet::{CryptoNoteChainWallet, LockCheckRequest, OwnOutgoing, SweepRequest},
};
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    adr004::parse_wallet_root_secret,
    hygiene::WalletDirLock,
    output::{CliError, CliResult, FundMoveActual, FundMoveGuards},
    rpc_auth::{RpcEndpoint, redact_url},
};

/// Cluster selector (`C-02`): defaults to `devnet` with explicit pins; `mainnet`
/// fails closed cleanly until Phase 5 finalized pins are published.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecoveryCluster {
    #[default]
    Devnet,
    Mainnet,
}

/// Configuration for standalone seed-only recovery. Deliberately contains NO
/// maker URL, NO registry URL, and NO mirror URL fields.
#[derive(Clone, Debug)]
pub struct RecoveryConfig {
    pub cluster: RecoveryCluster,
    pub rpc_urls: Vec<String>,
    pub target_daemon_url: String,
    /// Secondary independent target-chain daemon URL (`Carbon S2 M-03`).
    /// Required whenever `--execute-sweep` is set unless
    /// `unsafe_single_target_daemon` is explicitly enabled.
    pub second_target_daemon_url: Option<String>,
    /// Explicit operator opt-in allowing `--execute-sweep` with a single target daemon.
    pub unsafe_single_target_daemon: bool,
    pub target_wallet_rpc_url: Option<String>,
    /// Dedicated ephemeral `zephyr-wallet-rpc` URL strictly disjoint from
    /// `target_wallet_rpc_url` and `target_daemon_url` (`R2-M2-P1-01`).
    /// Required whenever `--execute-sweep` or live recovery is executed.
    pub ephemeral_wallet_rpc_url: Option<String>,
    /// Durable `0700` `flock`-locked wallet directory (`N-C1 / N-C2`).
    /// Required when executing `CommonRecoveryPlan::Live` so recovery WALs and
    /// `.head` files persist inside `<wallet_dir>/recovery_wals/`.
    pub wallet_dir: Option<PathBuf>,
    pub target_destination: String,
    pub settle_destination: Option<String>,
    pub gap_limit: u32,
    pub execute_settle: bool,
    pub execute_sweep: bool,
    /// Drive `CommonRecoveryPlan::Live` in a deadline-bounded wait/step loop (`N-C2`).
    pub follow: bool,
    /// Deadline in seconds for the `--follow` loop (`Some(0)` = single step).
    ///
    /// `None` selects the per-plan default of [`effective_follow_max_wait_secs`]:
    /// `claim_window + 120` s (at least `1,920` s) for a recovered `Ready` plan,
    /// so the SDK's fresh `claim_window + 60` s refund timer can complete, and
    /// [`FOLLOW_DEFAULT_MAX_WAIT_SECS`] otherwise. Only the refunding party's
    /// `Ready` default is capped at `t2 - 900 - now` (floored at the default);
    /// an explicit value is honored as given (`Round-3 N-C1`, `C-P2-01`).
    pub max_wait_secs: Option<u64>,
    /// Poll interval in milliseconds between `--follow` steps.
    pub follow_poll_ms: u64,
    /// Finalized quorum polling timeout in seconds (`R2-M2-P1-03`).
    pub confirm_timeout_secs: u64,
    /// Initial poll interval in milliseconds for finalized quorum polling.
    pub confirm_poll_ms: u64,
    pub allow_private_urls: bool,
    pub devnet_pins: Option<CommonDevnetPinsConfig>,
    pub guards: FundMoveGuards,
}

/// Summary of one recovered escrow account returned by the scan/execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryItemReport {
    pub role: String,
    pub key_index: u32,
    pub state_address: String,
    pub status: String,
    pub asset_chain_tag: String,
    /// Opaque `integrator_id` decoded from the escrow account (`0` = none).
    #[serde(default)]
    pub integrator_id: u32,
    pub planned_action: String,
    pub executed: bool,
    pub tx_hashes: Vec<String>,
    pub execution_note: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wal_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Number of recovered-party `step` calls driven for a live plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_steps: Option<u32>,
}

/// `WalRecord::Recovered` reason recorded when `parnote-recover` resumes a
/// recovery WAL.
pub const RECOVERY_RESUME_REASON: &str = "parnote-recover resumed a recovery WAL";

/// `--follow` deadline for live plans that are not in `Ready` (seconds).
pub const FOLLOW_DEFAULT_MAX_WAIT_SECS: u64 = 300;
/// Margin added to `claim_window` for the `Ready` default (`claim_window + 60`
/// s SDK timer plus `60` s of polling and confirmation slack).
pub const FOLLOW_READY_MARGIN_SECS: u64 = 120;
/// Continuous zero-progress `step` error span tolerated by `--follow` before
/// the item fails (`C-P2-01`): the budget is time-based, so fast polling never
/// exhausts it after a handful of transient RPC errors. Normal `Wait` ticks are
/// never counted, and any successful step resets it (`Round-3 N-C1`).
pub const FOLLOW_STEP_ERROR_BUDGET_MS: u64 = 60_000;

/// Time-based `--follow` step-error budget (`C-P2-01`). Fed with elapsed
/// milliseconds from the (injectable) follow clock, so it is deterministic.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FollowErrorBudget {
    first_error_ms: Option<u64>,
    consecutive: u32,
}

impl FollowErrorBudget {
    /// A successful step ends the error streak.
    pub fn on_success(&mut self) {
        self.first_error_ms = None;
        self.consecutive = 0;
    }

    /// Records a step error at `elapsed_ms`; returns `true` once errors have
    /// persisted continuously for at least [`FOLLOW_STEP_ERROR_BUDGET_MS`].
    pub fn on_error(&mut self, elapsed_ms: u64) -> bool {
        self.consecutive = self.consecutive.saturating_add(1);
        let first = *self.first_error_ms.get_or_insert(elapsed_ms);
        elapsed_ms.saturating_sub(first) >= FOLLOW_STEP_ERROR_BUDGET_MS
    }

    /// Number of consecutive error ticks in the current streak.
    pub fn consecutive(&self) -> u32 {
        self.consecutive
    }

    /// Length of the current error streak in milliseconds at `elapsed_ms`.
    pub fn streak_ms(&self, elapsed_ms: u64) -> u64 {
        self.first_error_ms
            .map_or(0, |first| elapsed_ms.saturating_sub(first))
    }
}

/// Effective `--follow` deadline in seconds for one live plan (`Round-3 N-C1`,
/// `C-P2-01`).
///
/// - `requested == Some(0)` always means a single step.
/// - An explicit `requested == Some(secs)` is honored as given: the operator
///   chose the deadline, so it is never cut off at `t2 - 900`.
/// - A recovered `Ready` escrow defaults to `max(claim_window, 1,800) + 120`
///   s (`>= 1,920` s). For the refunding party (`own_spend_ok == true`) that
///   default is capped at `t2 - 900 - now_utc` (no refund from `Ready` is
///   possible past it) but never below [`FOLLOW_DEFAULT_MAX_WAIT_SECS`], so
///   the deadline shrinks continuously and has no jump at the cutoff. A
///   recovered Bob plan (`own_spend_ok == false`) is never capped.
/// - Every other plan defaults to [`FOLLOW_DEFAULT_MAX_WAIT_SECS`].
pub fn effective_follow_max_wait_secs(
    requested: Option<u64>,
    state: Option<&EscrowState>,
    own_spend_ok: bool,
    now_utc: i64,
) -> u64 {
    if let Some(secs) = requested {
        return secs;
    }
    let Some(EscrowState::Full(full)) = state else {
        return FOLLOW_DEFAULT_MAX_WAIT_SECS;
    };
    if full.status != Status::Ready {
        return FOLLOW_DEFAULT_MAX_WAIT_SECS;
    }
    let ready_default =
        u64::from(full.claim_window.max(SDK_CLAIM_WINDOW_FLOOR)) + FOLLOW_READY_MARGIN_SECS;
    if !own_spend_ok {
        return ready_default;
    }
    let ceiling = full
        .t2
        .saturating_sub(SDK_REFUND_CUTOFF)
        .saturating_sub(now_utc);
    let ceiling = u64::try_from(ceiling.max(0)).unwrap_or(0);
    ready_default.min(ceiling.max(FOLLOW_DEFAULT_MAX_WAIT_SECS))
}

/// Monotonic time source of the `--follow` deadline: the injected host clock
/// when one is supplied (deterministic tests, mobile hosts), else `Instant`.
struct FollowClock {
    host: Option<Arc<dyn HostClockCallback>>,
    host_start_ms: Option<u64>,
    start: Instant,
}

impl FollowClock {
    fn start(host: Option<Arc<dyn HostClockCallback>>) -> Self {
        let host_start_ms = host.as_ref().and_then(|h| h.monotonic_ms().ok());
        Self {
            host,
            host_start_ms,
            start: Instant::now(),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        if let (Some(h), Some(start)) = (&self.host, self.host_start_ms)
            && let Ok(now) = h.monotonic_ms()
        {
            return now.saturating_sub(start);
        }
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

fn host_device_utc(host: Option<&Arc<dyn HostClockCallback>>) -> i64 {
    if let Some(h) = host
        && let Ok(t) = h.device_utc()
    {
        return t;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Full structured report returned by `parnote-recover`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub mode: String,
    pub cluster: String,
    pub escrow_program_id: String,
    pub deployer_fee_bps: u16,
    pub maker_dependency: bool,
    pub registry_dependency: bool,
    pub mirror_dependency: bool,
    pub gap_limit: u32,
    pub rpc_operators: Vec<String>,
    pub target_daemon_url: String,
    pub found_count: usize,
    pub failed_count: usize,
    pub items: Vec<RecoveryItemReport>,
}

/// Returns `true` strictly for loopback, RFC 1918 private IPv4, RFC 4193 IPv6,
/// or `.onion` hosts (`C-09`). Public clearnet domains NEVER return `true`.
fn is_loopback_rfc1918_or_onion(parsed: &Url) -> bool {
    match parsed.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback() || ip.is_private(),
        Some(Host::Ipv6(ip)) => {
            let s = ip.segments();
            ip.is_loopback() || (s[0] & 0xfe00) == 0xfc00
        }
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost") || d.ends_with(".onion")
        }
        None => false,
    }
}

/// Validates a recovery endpoint URL (`C-09`):
/// - Delegates canonical parsing + userinfo/fragment checks to SDK
///   `validate_endpoint_url` & `host_key`.
/// - Even when `allow_private_urls` is `true`, plain `http://` is permitted
///   STRICTLY for loopback, RFC 1918, or `.onion` hosts (public clearnet hosts
///   MUST ALWAYS use `https://`).
pub fn validate_recovery_url(raw: &str, allow_private_urls: bool) -> CliResult<String> {
    validate_endpoint_url(raw, allow_private_urls).map_err(|e| {
        CliError::safety_veto("INVALID_RECOVERY_URL", format!("URL '{raw}' rejected: {e}"))
    })?;
    let parsed = Url::parse(raw)
        .map_err(|e| CliError::usage("INVALID_RPC_URL", format!("invalid URL '{raw}': {e}")))?;
    if parsed.scheme() == "http" && !is_loopback_rfc1918_or_onion(&parsed) {
        return Err(CliError::safety_veto(
            "INSECURE_PUBLIC_HTTP",
            format!(
                "URL '{raw}' uses plain http:// on a non-private host (http:// is allowed only for loopback, RFC 1918, or .onion)"
            ),
        ));
    }
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(CliError::safety_veto(
            "INSECURE_RPC_SCHEME",
            format!("URL '{raw}' must use https:// (or http:// on loopback/RFC 1918/.onion)"),
        ));
    }
    host_key(raw)
        .map_err(|e| CliError::safety_veto("INVALID_RPC_HOST", format!("URL '{raw}': {e}")))
}

/// Validates that at least 2 distinct-operator (by SDK `host_key`) user-supplied
/// Solana RPC URLs were given (`C-09`).
pub fn build_recovery_endpoints(
    rpc_urls: &[String],
    allow_private_urls: bool,
) -> CliResult<Vec<CommonEndpointConfig>> {
    if rpc_urls.len() < 2 {
        return Err(CliError::usage(
            "INSUFFICIENT_RPC_ENDPOINTS",
            "seed-only recovery requires at least 2 distinct-operator user-supplied --rpc endpoints",
        ));
    }
    let mut seen_host_keys = BTreeSet::new();
    let mut out = Vec::with_capacity(rpc_urls.len());
    for (idx, raw) in rpc_urls.iter().enumerate() {
        // C-P1-01: `#bearer=<token>` is stripped from the wire URL and handed to
        // the SDK as `bearer_token` (sent only as `Authorization: Bearer`).
        let ep = RpcEndpoint::parse(raw).map_err(|e| CliError::usage("INVALID_RPC_URL", e))?;
        let hk = validate_recovery_url(ep.wire_url(), allow_private_urls).map_err(|mut e| {
            e.message = ep.scrub(&e.message);
            e
        })?;
        seen_host_keys.insert(hk.clone());
        out.push(CommonEndpointConfig {
            url: ep.wire_url().to_string(),
            wss_url: None,
            operator_id: format!("user-op-{idx}-{hk}"),
            caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
            rps_cap: 50,
            daily_budget: None,
            monthly_budget: None,
            bearer_token: ep.bearer_token().map(ToString::to_string),
        });
    }
    if seen_host_keys.len() < 2 {
        return Err(CliError::safety_veto(
            "DUPLICATE_RPC_OPERATORS",
            "seed-only recovery requires at least 2 distinct registrable-host Solana RPC endpoints",
        ));
    }
    Ok(out)
}

/// Maximum JSON-RPC response body size (1 MiB) for recovery RPC calls (`Fable S2 L-2`).
const MAX_RECOVERY_RPC_RESP_BYTES: usize = 1_048_576;
/// Maximum response body size (4 MiB) for ephemeral wallet-rpc calls (`Fable S2 L-2`).
const MAX_EPHEMERAL_WALLET_RESP_BYTES: usize = 4 * 1024 * 1024;

/// Solana JSON-RPC `POST` to one configured URL. A `#bearer=<token>` fragment
/// is stripped from the wire URL and sent only as `Authorization: Bearer`
/// (`C-P1-01`); errors name the endpoint only in redacted form. Disables
/// redirects and enforces `PublicIpResolver` (`Carbon S2 H-03`) and hard body
/// length rejection (`Fable S2 L-2`).
fn post_json_rpc_with_policy(
    url: &str,
    transport: Option<&Arc<dyn HostHttpTransportCallback>>,
    req: &Value,
    allow_private: bool,
) -> CliResult<Value> {
    let ep = RpcEndpoint::parse(url).map_err(|e| CliError::usage("INVALID_RPC_URL", e))?;
    let red = ep.redacted();
    let body = serde_json::to_vec(req)
        .map_err(|e| CliError::rpc_quorum("RPC_ENCODE_ERROR", e.to_string()))?;
    let resp_bytes = if let Some(tp) = transport {
        let mut headers = vec![CommonHttpHeader {
            name: "content-type".into(),
            value: "application/json".into(),
        }];
        if let Some(h) = ep.authorization_header() {
            headers.push(CommonHttpHeader {
                name: "authorization".into(),
                value: h.as_str().to_string(),
            });
        }
        let resp = tp
            .post(ep.wire_url().to_string(), headers, body)
            .map_err(|e| CliError::rpc_quorum("RPC_TRANSPORT_ERROR", ep.scrub(&e.to_string())))?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(CliError::rpc_quorum(
                "RPC_HTTP_ERROR",
                format!("RPC {red} returned HTTP {}", resp.status),
            ));
        }
        if resp.body.len() > MAX_RECOVERY_RPC_RESP_BYTES {
            return Err(CliError::rpc_quorum(
                "RPC_RESPONSE_TOO_LARGE",
                format!("RPC {red} response exceeded {MAX_RECOVERY_RPC_RESP_BYTES} byte cap"),
            ));
        }
        resp.body
    } else {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .resolver(PublicIpResolver { allow_private })
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(15))
            .timeout(Duration::from_secs(20))
            .build();
        let resp = ep
            .post(&agent)
            .set("content-type", "application/json")
            .send_bytes(&body)
            .map_err(|e| {
                CliError::rpc_quorum("RPC_HTTP_ERROR", format!("RPC {}", ep.describe_error(&e)))
            })?;
        if resp.status() < 200 || resp.status() >= 300 {
            return Err(CliError::rpc_quorum(
                "RPC_HTTP_ERROR",
                format!("RPC {red} returned HTTP {}", resp.status()),
            ));
        }
        let mut out = Vec::new();
        std::io::Read::take(resp.into_reader(), (MAX_RECOVERY_RPC_RESP_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .map_err(|e| CliError::rpc_quorum("RPC_READ_ERROR", e.to_string()))?;
        if out.len() > MAX_RECOVERY_RPC_RESP_BYTES {
            return Err(CliError::rpc_quorum(
                "RPC_RESPONSE_TOO_LARGE",
                format!("RPC {red} response exceeded {MAX_RECOVERY_RPC_RESP_BYTES} byte cap"),
            ));
        }
        out
    };
    let parsed: Value = serde_json::from_slice(&resp_bytes)
        .map_err(|e| CliError::rpc_quorum("RPC_JSON_ERROR", e.to_string()))?;
    if let Some(err) = parsed.get("error")
        && !err.is_null()
    {
        return Err(CliError::rpc_quorum(
            "RPC_METHOD_ERROR",
            format!("RPC {red} error: {err}"),
        ));
    }
    Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
}

#[cfg(test)]
fn post_json_rpc(
    url: &str,
    transport: Option<&Arc<dyn HostHttpTransportCallback>>,
    req: &Value,
) -> CliResult<Value> {
    post_json_rpc_with_policy(url, transport, req, true)
}

/// Fetches a finalized recent blockhash across distinct-operator RPCs,
/// requiring at least `SDK_QUORUM_MIN` (`2`) distinct operators (by `host_key`)
/// to respond with valid finalized blockhashes whose mandatory `u64`
/// `lastValidBlockHeight` values agree within `HEIGHT_SPREAD_MAX`
/// (`Fable S2 M-1`, `O-F6`). Prefers a
/// blockhash agreed by `>= 2` distinct operators when available.
fn fetch_recent_blockhash(
    rpc_urls: &[String],
    transport: Option<&Arc<dyn HostHttpTransportCallback>>,
    allow_private: bool,
) -> CliResult<[u8; 32]> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getLatestBlockhash",
        "params": [{ "commitment": "finalized" }],
    });
    let mut last_err = None;
    let mut seen_ops: BTreeSet<String> = BTreeSet::new();
    let mut answers: Vec<([u8; 32], u64)> = Vec::new();
    for url in rpc_urls {
        let wire = RpcEndpoint::parse(url)
            .map(|ep| ep.wire_url().to_string())
            .unwrap_or_else(|_| url.clone());
        let op_key = host_key(&wire).unwrap_or(wire);
        if !seen_ops.insert(op_key) {
            continue;
        }
        match post_json_rpc_with_policy(url, transport, &req, allow_private) {
            Ok(res) => {
                if let Some(val) = res.get("value")
                    && let Some(bh_str) = val.get("blockhash").and_then(Value::as_str)
                    && let Ok(bytes) = bs58::decode(bh_str).into_vec()
                    && bytes.len() == 32
                {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&bytes);
                    if out != [0u8; 32] {
                        // `O-F6`: `lastValidBlockHeight` is mandatory and must be a
                        // JSON `u64`; a response lacking it never counts toward quorum.
                        if let Some(lvbh) = val.get("lastValidBlockHeight").and_then(Value::as_u64)
                        {
                            answers.push((out, lvbh));
                            continue;
                        }
                        last_err = Some(CliError::rpc_quorum(
                            "INVALID_LAST_VALID_BLOCK_HEIGHT",
                            format!(
                                "RPC {} returned a blockhash without a u64 lastValidBlockHeight",
                                redact_url(url)
                            ),
                        ));
                        continue;
                    }
                }
                last_err = Some(CliError::rpc_quorum(
                    "INVALID_BLOCKHASH",
                    format!("RPC {} returned invalid blockhash", redact_url(url)),
                ));
            }
            Err(e) => last_err = Some(e),
        }
    }
    if answers.len() < SDK_QUORUM_MIN {
        return Err(last_err.unwrap_or_else(|| {
            CliError::rpc_quorum(
                "BLOCKHASH_QUORUM_UNAVAILABLE",
                format!(
                    "only {} of {SDK_QUORUM_MIN} distinct-operator RPCs returned a valid finalized blockhash",
                    answers.len()
                ),
            )
        }));
    }
    // Prefer any blockhash returned identically by >= 2 distinct operators.
    for i in 0..answers.len() {
        if answers[i + 1..].iter().any(|(bh, _)| *bh == answers[i].0) {
            return Ok(answers[i].0);
        }
    }
    // Otherwise require agreeing lastValidBlockHeight within HEIGHT_SPREAD_MAX
    // across at least 2 distinct operators (every answer carries a u64 LVBH).
    for i in 0..answers.len() {
        for j in (i + 1)..answers.len() {
            let (h1, h2) = (answers[i].1, answers[j].1);
            if h1.abs_diff(h2) <= HEIGHT_SPREAD_MAX {
                return Ok(if h1 <= h2 { answers[i].0 } else { answers[j].0 });
            }
        }
    }
    Err(CliError::rpc_quorum(
        "BLOCKHASH_QUORUM_DIVERGED",
        "distinct-operator RPC finalized blockhashes diverged beyond HEIGHT_SPREAD_MAX",
    ))
}

/// Queries `deployer_fee_recipient` account metadata (`executable || owner == SYSVAR_OWNER`)
/// across distinct-operator Solana RPCs (Track 1 T1.5).
fn query_deployer_fee_recipient_unpayable(
    rpc_urls: &[String],
    transport: Option<&Arc<dyn HostHttpTransportCallback>>,
    dfr: &Pubkey,
    allow_private: bool,
) -> bool {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getMultipleAccounts",
        "params": [[dfr.to_base58()], { "commitment": "finalized", "encoding": "base64" }],
    });
    let mut legs = Vec::new();
    let mut seen_ops: BTreeSet<String> = BTreeSet::new();
    for (idx, url) in rpc_urls.iter().enumerate() {
        let wire = RpcEndpoint::parse(url)
            .map(|ep| ep.wire_url().to_string())
            .unwrap_or_else(|_| url.clone());
        let op_key = host_key(&wire).unwrap_or_else(|_| wire.clone());
        if !seen_ops.insert(op_key.clone()) {
            continue;
        }
        if let Ok(res) = post_json_rpc_with_policy(url, transport, &req, allow_private) {
            legs.push(QuorumLeg {
                operator_id: format!("recover-op-{idx}-{op_key}"),
                url: wire,
                result: res,
            });
        }
    }
    accounts_unpayable_from_legs(&legs, 1)
        .ok()
        .and_then(|v| v.first().copied())
        .unwrap_or(false)
}

fn normalize_rpc_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Polls `getSignatureStatuses` across all configured distinct-operator Solana
/// RPCs with bounded backoff until at least `SDK_QUORUM_MIN` (`2`) distinct
/// operators (by `host_key`) report `confirmationStatus == "finalized"` and
/// `err == null` (`R2-M2-P1-03`).
///
/// NEVER accepts a single `"confirmed"` RPC. Returns immediately on poll 1 when
/// already finalized across `>= 2` distinct operators.
pub fn confirm_signature_on_rpcs(
    rpc_urls: &[String],
    transport: Option<&Arc<dyn HostHttpTransportCallback>>,
    sig_b58: &str,
    timeout: Duration,
    initial_poll_interval: Duration,
) -> CliResult<()> {
    confirm_signature_on_rpcs_with_policy(
        rpc_urls,
        transport,
        sig_b58,
        timeout,
        initial_poll_interval,
        false,
    )
}

/// Like [`confirm_signature_on_rpcs`] with explicit `allow_private` SSRF resolver policy.
pub fn confirm_signature_on_rpcs_with_policy(
    rpc_urls: &[String],
    transport: Option<&Arc<dyn HostHttpTransportCallback>>,
    sig_b58: &str,
    timeout: Duration,
    initial_poll_interval: Duration,
    allow_private: bool,
) -> CliResult<()> {
    let distinct_hosts: BTreeSet<String> = rpc_urls
        .iter()
        .map(|url| {
            let wire = RpcEndpoint::parse(url)
                .map(|ep| ep.wire_url().to_string())
                .unwrap_or_else(|_| url.clone());
            host_key(&wire).unwrap_or(wire)
        })
        .collect();
    if distinct_hosts.len() < SDK_QUORUM_MIN {
        return Err(CliError::safety_veto(
            "DUPLICATE_RPC_OPERATORS",
            format!(
                "confirm_signature_on_rpcs requires at least {SDK_QUORUM_MIN} distinct-host Solana RPC operators (got {})",
                distinct_hosts.len()
            ),
        ));
    }
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getSignatureStatuses",
        "params": [[sig_b58], { "searchTransactionHistory": true }],
    });
    let deadline = Instant::now() + timeout;
    let mut backoff = initial_poll_interval.max(Duration::from_millis(1));
    let max_backoff = Duration::from_secs(2).max(backoff);
    let mut last_err: Option<CliError> = None;

    loop {
        let mut finalized_ops: BTreeSet<String> = BTreeSet::new();
        for url in rpc_urls {
            let wire = RpcEndpoint::parse(url)
                .map(|ep| ep.wire_url().to_string())
                .unwrap_or_else(|_| url.clone());
            let op_key = host_key(&wire).unwrap_or(wire);
            match post_json_rpc_with_policy(url, transport, &req, allow_private) {
                Ok(res) => {
                    let status_opt = res
                        .get("value")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .filter(|v| !v.is_null());
                    if let Some(st) = status_opt {
                        if let Some(tx_err) = st.get("err")
                            && !tx_err.is_null()
                        {
                            return Err(CliError::rpc_quorum(
                                "SETTLE_TX_FAILED_ON_CHAIN",
                                format!("transaction {sig_b58} failed on chain: {tx_err}"),
                            ));
                        }
                        let cs = st
                            .get("confirmationStatus")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if cs == "finalized" {
                            finalized_ops.insert(op_key);
                        }
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        if finalized_ops.len() >= SDK_QUORUM_MIN {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(last_err.unwrap_or_else(|| {
                CliError::rpc_quorum(
                    "SETTLE_TX_UNFINALIZED",
                    format!(
                        "transaction {sig_b58} did not reach finalized quorum ({}/{}) within {}s",
                        finalized_ops.len(),
                        SDK_QUORUM_MIN,
                        timeout.as_secs()
                    ),
                )
            }));
        }
        let sleep_for = backoff.min(deadline.saturating_duration_since(now));
        if !sleep_for.is_zero() {
            std::thread::sleep(sleep_for);
        }
        backoff = backoff.saturating_mul(2).min(max_backoff);
    }
}

fn post_ephemeral_wallet_rpc_raw(
    ephemeral_base_url: &str,
    resolver: &RecoveryScopedResolver,
    timeout: Duration,
    method: &str,
    payload: Zeroizing<Vec<u8>>,
) -> CommonResult<Value> {
    let url = format!("{}/json_rpc", ephemeral_base_url.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .resolver(resolver.clone())
        .timeout_connect(timeout.min(Duration::from_secs(10)))
        .timeout_read(timeout)
        .timeout(timeout)
        .build();
    let resp = agent
        .post(&url)
        .set("content-type", "application/json")
        .send_bytes(&payload)
        .map_err(|e| CommonError::Wallet {
            message: format!("ephemeral wallet RPC {method} HTTP error: {e}"),
        })?;
    let mut out = Vec::new();
    std::io::Read::take(
        resp.into_reader(),
        (MAX_EPHEMERAL_WALLET_RESP_BYTES + 1) as u64,
    )
    .read_to_end(&mut out)
    .map_err(|e| CommonError::Wallet {
        message: format!("ephemeral wallet RPC {method} read error: {e}"),
    })?;
    if out.len() > MAX_EPHEMERAL_WALLET_RESP_BYTES {
        return Err(CommonError::Wallet {
            message: format!(
                "ephemeral wallet RPC {method} response exceeded {MAX_EPHEMERAL_WALLET_RESP_BYTES} byte cap"
            ),
        });
    }
    let v: Value = serde_json::from_slice(&out).map_err(|e| CommonError::Wallet {
        message: format!("ephemeral wallet RPC {method} JSON error: {e}"),
    })?;
    if let Some(err) = v.get("error")
        && !err.is_null()
    {
        return Err(CommonError::Wallet {
            message: format!("ephemeral wallet RPC {method} error: {err}"),
        });
    }
    Ok(v.get("result").cloned().unwrap_or(Value::Null))
}

fn post_ephemeral_wallet_rpc(
    ephemeral_base_url: &str,
    resolver: &RecoveryScopedResolver,
    timeout: Duration,
    id: u64,
    method: &str,
    params: Value,
) -> CommonResult<Value> {
    let body = Zeroizing::new(
        serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|e| CommonError::Encoding {
            message: e.to_string(),
        })?,
    );
    post_ephemeral_wallet_rpc_raw(ephemeral_base_url, resolver, timeout, method, body)
}

/// Returns the `host:port` authority that `ureq` passes to
/// [`ureq::Resolver::resolve`] for `raw` (`host_str` keeps IPv6 brackets and
/// lowercases domains; the port defaults per scheme).
fn resolver_authority(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some(format!("{host}:{port}"))
}

/// Connect-time, authority-scoped DNS policy for [`LiveRecoveryWallet2`]
/// (`O-F6`). It runs on every connection, so a DNS rebind between the
/// constructor's pre-check and the actual connect cannot reach a private IP:
/// - `public_authorities` (`daemon_url`, `second_daemon_url`): when
///   `enforce_public`, every resolved address must pass [`is_public_ip`].
/// - `local_authorities` (`wallet_rpc_url`, `ephemeral_wallet_rpc_url`): may
///   additionally resolve to loopback; other non-public addresses are refused.
/// - Any other authority: public addresses only when `enforce_public`.
///
/// A daemon authority is always checked as public, even if it is also listed
/// as local. With `enforce_public == false` every address is permitted.
/// Resolution errors and empty answers always fail closed.
#[derive(Clone, Debug)]
pub struct RecoveryScopedResolver {
    local_authorities: BTreeSet<String>,
    public_authorities: BTreeSet<String>,
    enforce_public: bool,
}

impl RecoveryScopedResolver {
    /// Builds a resolver from the configured URLs (unparsable URLs are simply
    /// not listed, so they fall back to the strict default policy).
    pub fn new<'a>(
        local_urls: impl IntoIterator<Item = &'a str>,
        public_urls: impl IntoIterator<Item = &'a str>,
        enforce_public: bool,
    ) -> Self {
        Self {
            local_authorities: local_urls
                .into_iter()
                .filter_map(resolver_authority)
                .collect(),
            public_authorities: public_urls
                .into_iter()
                .filter_map(resolver_authority)
                .collect(),
            enforce_public,
        }
    }

    /// Applies the scoped policy to already-resolved addresses for `netloc`.
    pub fn check(&self, netloc: &str, addrs: &[std::net::SocketAddr]) -> std::io::Result<()> {
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("host '{netloc}' resolved to no addresses"),
            ));
        }
        if !self.enforce_public {
            return Ok(());
        }
        let key = netloc.trim().to_ascii_lowercase();
        let loopback_ok =
            !self.public_authorities.contains(&key) && self.local_authorities.contains(&key);
        for a in addrs {
            let ip = a.ip();
            if is_public_ip(ip) || (loopback_ok && ip.is_loopback()) {
                continue;
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "resolved non-public IP {ip} for '{netloc}' is forbidden (DNS rebinding blocked)"
                ),
            ));
        }
        Ok(())
    }
}

impl ureq::Resolver for RecoveryScopedResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
        let addrs: Vec<std::net::SocketAddr> =
            std::net::ToSocketAddrs::to_socket_addrs(netloc)?.collect();
        self.check(netloc, &addrs)?;
        Ok(addrs)
    }
}

/// Live `Wallet2` bridge implementing `HostWalletCallback` +
/// `HostWalletTwoPhaseCallback` against user-supplied `--target-daemon`,
/// optional `--target-wallet-rpc`, and a strictly disjoint
/// `--ephemeral-wallet-rpc` (`R2-M2-P1-01`, `N-C3`).
///
/// Seed-only recovery never locks: `send_to_split_address`,
/// `build_split_lock` and `relay_lock` always refuse (Phase 3.5b audit R1
/// `P1-02`), whatever the asset.
pub struct LiveRecoveryWallet2 {
    wallet: Mutex<Wallet2<UreqTransport>>,
    cfg: Wallet2Config,
    ephemeral_wallet_rpc_url: String,
    timeout: Duration,
    resolver: RecoveryScopedResolver,
}

/// Error returned by every lock-sending method of [`LiveRecoveryWallet2`].
fn recovery_never_locks(method: &str) -> CommonError {
    CommonError::Refused {
        message: format!("parnote-recover never sends a target-chain lock ({method} refused)"),
    }
}

impl LiveRecoveryWallet2 {
    /// Creates a persistent `Wallet2` bridge enforcing strict disjointness
    /// between `ephemeral_wallet_rpc_url`, `target_wallet_rpc_url`, and
    /// `daemon_url` (`R2-M2-P1-01`).
    pub fn new(
        daemon_url: &str,
        target_wallet_rpc_url: Option<&str>,
        ephemeral_wallet_rpc_url: &str,
    ) -> CliResult<Self> {
        Self::new_with_options(
            daemon_url,
            None,
            target_wallet_rpc_url,
            ephemeral_wallet_rpc_url,
            true,
        )
    }

    /// Creates a persistent `Wallet2` bridge with optional secondary daemon
    /// verification (`Carbon S2 M-03`) and DNS-rebinding IP checks (`Carbon S2 H-03`).
    pub fn new_with_options(
        daemon_url: &str,
        second_daemon_url: Option<&str>,
        target_wallet_rpc_url: Option<&str>,
        ephemeral_wallet_rpc_url: &str,
        allow_private_urls: bool,
    ) -> CliResult<Self> {
        let eph_norm = normalize_rpc_url(ephemeral_wallet_rpc_url);
        if eph_norm == normalize_rpc_url(daemon_url) {
            return Err(CliError::safety_veto(
                "EPHEMERAL_WALLET_RPC_NOT_DISJOINT",
                "--ephemeral-wallet-rpc must be strictly disjoint from --target-daemon",
            ));
        }
        if let Some(d2) = second_daemon_url {
            if eph_norm == normalize_rpc_url(d2) {
                return Err(CliError::safety_veto(
                    "EPHEMERAL_WALLET_RPC_NOT_DISJOINT",
                    "--ephemeral-wallet-rpc must be strictly disjoint from --second-target-daemon",
                ));
            }
            if normalize_rpc_url(d2) == normalize_rpc_url(daemon_url) {
                return Err(CliError::safety_veto(
                    "DUPLICATE_TARGET_DAEMON",
                    "--second-target-daemon must be distinct from --target-daemon",
                ));
            }
        }
        if let Some(tw) = target_wallet_rpc_url
            && eph_norm == normalize_rpc_url(tw)
        {
            return Err(CliError::safety_veto(
                "EPHEMERAL_WALLET_RPC_NOT_DISJOINT",
                "--ephemeral-wallet-rpc must be strictly disjoint from --target-wallet-rpc",
            ));
        }
        if !allow_private_urls {
            for u in std::iter::once(daemon_url).chain(second_daemon_url) {
                validate_recovery_url(u, false)?;
                if let Ok(parsed) = Url::parse(u)
                    && let Some(host) = parsed.host_str()
                    && !host.ends_with(".onion")
                {
                    let port = parsed.port_or_known_default().unwrap_or(443);
                    // `O-F6`: fail closed on lookup errors and empty answers.
                    // This is only an early, friendly check: the connect-time
                    // `RecoveryScopedResolver` re-enforces it on every connection.
                    let host = host.trim_start_matches('[').trim_end_matches(']');
                    let addrs: Vec<std::net::SocketAddr> =
                        std::net::ToSocketAddrs::to_socket_addrs(&(host, port))
                            .map_err(|e| {
                                CliError::safety_veto(
                                    "TARGET_DAEMON_DNS_FAILED",
                                    format!(
                                        "target daemon {} DNS lookup failed: {e}",
                                        redact_url(u)
                                    ),
                                )
                            })?
                            .collect();
                    if addrs.is_empty() {
                        return Err(CliError::safety_veto(
                            "TARGET_DAEMON_DNS_FAILED",
                            format!("target daemon {} resolved to no addresses", redact_url(u)),
                        ));
                    }
                    for addr in addrs {
                        if !is_public_ip(addr.ip()) {
                            return Err(CliError::safety_veto(
                                "TARGET_DAEMON_NON_PUBLIC_IP",
                                format!(
                                    "target daemon {} resolved to non-public IP {} while allow_private_urls is false",
                                    redact_url(u),
                                    addr.ip()
                                ),
                            ));
                        }
                    }
                }
            }
        }
        let timeout = Duration::from_secs(30);
        // Never fall back to daemon_url or ephemeral_wallet_rpc_url for sending!
        let send_rpc = target_wallet_rpc_url
            .unwrap_or("http://127.0.0.1:0")
            .to_string();
        let cfg = Wallet2Config {
            daemon_url: daemon_url.to_string(),
            second_daemon_url: second_daemon_url.map(String::from),
            wallet_rpc_url: send_rpc,
            ephemeral_wallet_rpc_url: ephemeral_wallet_rpc_url.to_string(),
            allow_non_loopback_ephemeral_rpc: false,
            asset_type: "ZPH".into(),
        };
        // `O-F6`: loopback is permitted only for the local wallet-rpc authorities;
        // daemon authorities must resolve to public IPs at connect time (unless
        // `allow_private_urls`). UreqTransport keeps `.redirects(0)` and the
        // `MAX_RESP_BYTES + 1` cap.
        let resolver = RecoveryScopedResolver::new(
            [
                cfg.wallet_rpc_url.as_str(),
                cfg.ephemeral_wallet_rpc_url.as_str(),
            ],
            std::iter::once(daemon_url).chain(second_daemon_url),
            !allow_private_urls,
        );
        let wallet = Wallet2::new(
            UreqTransport::with_resolver(timeout, resolver.clone()),
            cfg.clone(),
            &mut OsRng,
        )
        .map_err(|e| {
            CliError::safety_veto(
                "WALLET2_INIT_FAILED",
                format!("failed initializing Wallet2 recovery bridge: {e}"),
            )
        })?;
        Ok(Self {
            wallet: Mutex::new(wallet),
            cfg,
            ephemeral_wallet_rpc_url: ephemeral_wallet_rpc_url.to_string(),
            timeout,
            resolver,
        })
    }
}

fn parse_scalar_hex(h: &str) -> CommonResult<Scalar> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    let decoded = Zeroizing::new(hex::decode(h.trim()).map_err(|_| CommonError::Encoding {
        message: "expected 32-byte scalar hex".into(),
    })?);
    if decoded.len() != 32 {
        return Err(CommonError::Encoding {
            message: "expected 32-byte scalar hex".into(),
        });
    }
    bytes.copy_from_slice(&decoded);
    Ok(Scalar::from_bytes_mod_order(*bytes))
}

impl HostWalletCallback for LiveRecoveryWallet2 {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        let w = self.wallet.lock().map_err(|_| CommonError::Wallet {
            message: "recovery wallet mutex poisoned".into(),
        })?;
        block_on(w.get_chain_tip()).map_err(CommonError::from)
    }

    fn is_chain_paused(&self) -> CommonResult<bool> {
        let w = self.wallet.lock().map_err(|_| CommonError::Wallet {
            message: "recovery wallet mutex poisoned".into(),
        })?;
        block_on(w.is_chain_paused()).map_err(CommonError::from)
    }

    fn get_receive_address(&self) -> CommonResult<String> {
        let w = self.wallet.lock().map_err(|_| CommonError::Wallet {
            message: "recovery wallet mutex poisoned".into(),
        })?;
        block_on(w.get_receive_address()).map_err(CommonError::from)
    }

    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        let w = self.wallet.lock().map_err(|_| CommonError::Wallet {
            message: "recovery wallet mutex poisoned".into(),
        })?;
        block_on(w.estimate_fee(amount)).map_err(CommonError::from)
    }

    fn send_to_split_address(
        &self,
        _split: CommonSplitAddress,
        _asset_type: String,
        _amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        Err(recovery_never_locks("send_to_split_address"))
    }

    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        let w = self.wallet.lock().map_err(|_| CommonError::Wallet {
            message: "recovery wallet mutex poisoned".into(),
        })?;
        let core_req = LockCheckRequest {
            split: req.split.to_core()?,
            view_key: parse_scalar_hex(&req.view_key_hex)?,
            asset_type: req.asset_type.clone(),
            target_amount: req.target_amount,
            target_min_conf: req.target_min_conf,
            zeph_height_hint: req.zeph_height_hint,
            bound: req.bound_tx_hash.clone().zip(req.bound_output_key.clone()),
        };
        let v = block_on(w.check_lock_output(&core_req)).map_err(CommonError::from)?;
        Ok(CommonLockVerdict::from(&v))
    }

    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        let w = self.wallet.lock().map_err(|_| CommonError::Wallet {
            message: "recovery wallet mutex poisoned".into(),
        })?;
        let core_req = SweepRequest {
            split: req.split.to_core()?,
            spend_key: parse_scalar_hex(&req.spend_key_hex)?,
            view_key: parse_scalar_hex(&req.view_key_hex)?,
            asset_type: req.asset_type.clone(),
            restore_height: req.restore_height,
            destination: req.destination.clone(),
        };
        let r = block_on(w.sweep_split_output(&core_req)).map_err(CommonError::from)?;
        Ok(CommonSweepReceipt {
            tx_hashes: r.tx_hashes,
            amount: r.amount,
            fee: r.fee,
            remaining_balance: r.remaining_balance,
        })
    }
}

impl HostWalletTwoPhaseCallback for LiveRecoveryWallet2 {
    fn build_split_lock(
        &self,
        _split: CommonSplitAddress,
        _asset_type: String,
        _amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        Err(recovery_never_locks("build_split_lock"))
    }

    fn relay_lock(&self, _built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        Err(recovery_never_locks("relay_lock"))
    }

    fn own_outgoing_to_split(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
        let _guard = self.wallet.lock().map_err(|_| CommonError::Wallet {
            message: "recovery wallet mutex poisoned".into(),
        })?;
        // Look up the user's own history in the swap's exact asset only
        // (Phase 3.5b audit R1 `P1-01`/`P1-02`); `Wallet2::new` refuses an
        // asset that is not an enabled wire asset.
        let cfg = Wallet2Config {
            asset_type,
            ..self.cfg.clone()
        };
        let w = Wallet2::new(
            UreqTransport::with_timeout(self.timeout, true),
            cfg,
            &mut OsRng,
        )
        .map_err(CommonError::from)?;
        let core_split = split.to_core()?;
        let o = block_on(w.own_outgoing_to_split(&core_split)).map_err(CommonError::from)?;
        Ok(match o {
            OwnOutgoing::NotFound => CommonOwnOutgoing::NotFound,
            OwnOutgoing::Found { tx_hash } => CommonOwnOutgoing::Found { tx_hash },
            OwnOutgoing::Unknown => CommonOwnOutgoing::Unknown,
            _ => CommonOwnOutgoing::Unknown,
        })
    }

    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> CommonResult<Option<String>> {
        let w = self.wallet.lock().map_err(|_| CommonError::Wallet {
            message: "recovery wallet mutex poisoned".into(),
        })?;
        block_on(w.sweep_confirmed(&tx_hashes, min_conf)).map_err(CommonError::from)
    }

    /// Queries incoming ZPH transfers for `split` via an ephemeral view-only
    /// wallet opened on `ephemeral_wallet_rpc_url` (`N-C3`), enabling Bob
    /// recovery to reconstruct full `SwapTerms`.
    fn incoming_amounts_for_split(
        &self,
        split: CommonSplitAddress,
        mut view_secret_hex: String,
        restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        let res = (|| -> CommonResult<Vec<u64>> {
            let core_split = split.to_core()?;
            let mut view_key = parse_scalar_hex(&view_secret_hex)?;
            let check = core_split.check(&view_key, None).map_err(CommonError::from);
            let vk_le_hex = Zeroizing::new(hex::encode(view_key.as_bytes()));
            view_key.zeroize();
            check?;

            // Serialize against any concurrent ephemeral wallet usage on this worker.
            let _guard = self.wallet.lock().map_err(|_| CommonError::Wallet {
                message: "recovery wallet mutex poisoned".into(),
            })?;

            let mut rand_bytes = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(rand_bytes.as_mut());
            // Carbon S2 M-03: pass empty `"filename": ""` so `zephyr-wallet-rpc`
            // keeps the ephemeral recovery view wallet strictly in memory and
            // never writes an unencrypted wallet file to disk.
            let password = Zeroizing::new(hex::encode(&rand_bytes[16..]));
            let scan_height = restore_height.saturating_sub(SDK_HINT_RESCAN_MARGIN);

            let mut gen_json = Zeroizing::new(String::with_capacity(512));
            let _ = write!(
                gen_json,
                r#"{{"jsonrpc":"2.0","id":1,"method":"generate_from_keys","params":{{"filename":"","address":"{}","viewkey":"{}","restore_height":{},"password":"{}","autosave_current":false}}}}"#,
                core_split.address,
                vk_le_hex.as_str(),
                scan_height,
                password.as_str()
            );
            post_ephemeral_wallet_rpc_raw(
                &self.ephemeral_wallet_rpc_url,
                &self.resolver,
                self.timeout,
                "generate_from_keys",
                Zeroizing::new(gen_json.as_bytes().to_vec()),
            )?;

            let query_res = (|| -> CommonResult<Vec<u64>> {
                let verify_addr = |rpc_id: u64| -> CommonResult<()> {
                    let v = post_ephemeral_wallet_rpc(
                        &self.ephemeral_wallet_rpc_url,
                        &self.resolver,
                        self.timeout,
                        rpc_id,
                        "get_address",
                        json!({ "account_index": 0 }),
                    )?;
                    let got = v.get("address").and_then(Value::as_str).unwrap_or("");
                    if got != core_split.address {
                        return Err(CommonError::Wallet {
                            message: "open ephemeral recovery wallet address mismatch".into(),
                        });
                    }
                    Ok(())
                };

                verify_addr(2)?;
                post_ephemeral_wallet_rpc(
                    &self.ephemeral_wallet_rpc_url,
                    &self.resolver,
                    self.timeout,
                    3,
                    "refresh",
                    json!({}),
                )?;
                let inc = post_ephemeral_wallet_rpc(
                    &self.ephemeral_wallet_rpc_url,
                    &self.resolver,
                    self.timeout,
                    4,
                    "incoming_transfers",
                    json!({ "transfer_type": "all", "account_index": 0 }),
                )?;
                let xfers = post_ephemeral_wallet_rpc(
                    &self.ephemeral_wallet_rpc_url,
                    &self.resolver,
                    self.timeout,
                    5,
                    "get_transfers",
                    json!({ "in": true, "pool": true, "account_index": 0 }),
                )?;
                verify_addr(6)?;

                let mut amounts = Vec::new();
                let mut collect_entries = |arr_opt: Option<&Vec<Value>>| {
                    if let Some(entries) = arr_opt {
                        for entry in entries {
                            // Candidate amounts only: any enabled Zephyr asset
                            // (Phase 3.5b). The engine then re-verifies the lock
                            // with `check_lock_output` under the swap's exact
                            // asset (`Neg-2`), so a candidate from another asset
                            // can never be accepted.
                            let asset_ok = match entry.get("asset_type").and_then(Value::as_str) {
                                Some(a) => enabled_zephyr_assets().any(|z| z.wire_asset == a),
                                None => true,
                            };
                            if !asset_ok {
                                continue;
                            }
                            if let Some(amt) = entry.get("amount").and_then(Value::as_u64)
                                && amt > 0
                            {
                                amounts.push(amt);
                            }
                        }
                    }
                };
                collect_entries(inc.get("transfers").and_then(Value::as_array));
                collect_entries(xfers.get("in").and_then(Value::as_array));
                collect_entries(xfers.get("pool").and_then(Value::as_array));
                amounts.sort_unstable();
                amounts.dedup();
                Ok(amounts)
            })();

            let _ = post_ephemeral_wallet_rpc(
                &self.ephemeral_wallet_rpc_url,
                &self.resolver,
                self.timeout,
                7,
                "close_wallet",
                json!({ "autosave_current": false }),
            );
            query_res
        })();
        view_secret_hex.zeroize();
        res
    }
}

fn ensure_recovery_wals_dir(wallet_dir: &Path) -> CliResult<PathBuf> {
    let rec_dir = wallet_dir.join("recovery_wals");
    let mut db = DirBuilder::new();
    db.recursive(true).mode(0o700);
    db.create(&rec_dir).map_err(|e| {
        CliError::safety_veto(
            "RECOVERY_WAL_DIR_CREATE_FAILED",
            format!("cannot create {}: {e}", rec_dir.display()),
        )
    })?;
    let meta = std::fs::symlink_metadata(&rec_dir).map_err(|e| {
        CliError::safety_veto(
            "RECOVERY_WAL_DIR_STAT_FAILED",
            format!("cannot stat {}: {e}", rec_dir.display()),
        )
    })?;
    if !meta.file_type().is_dir() {
        return Err(CliError::safety_veto(
            "RECOVERY_WAL_DIR_NOT_DIR",
            format!("{} must be a real directory", rec_dir.display()),
        ));
    }
    // SAFETY: `geteuid()` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(CliError::safety_veto(
            "RECOVERY_WAL_DIR_BAD_OWNER",
            format!(
                "{} owner uid {} does not match euid {}",
                rec_dir.display(),
                meta.uid(),
                euid
            ),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(CliError::safety_veto(
            "RECOVERY_WAL_DIR_BAD_PERMS",
            format!(
                "{} has insecure mode {:04o}; expected 0700",
                rec_dir.display(),
                meta.mode() & 0o777
            ),
        ));
    }
    Ok(rec_dir)
}

/// Executes standalone seed-only recovery (convenience wrapper using live
/// `Wallet2` against `cfg.target_daemon_url`).
pub fn run_seed_only_recovery(
    cfg: &RecoveryConfig,
    wallet_secret: &str,
    transport: Option<Arc<dyn HostHttpTransportCallback>>,
    clock: Option<Arc<dyn HostClockCallback>>,
    stdin_is_tty: bool,
) -> CliResult<RecoveryReport> {
    run_seed_only_recovery_with_wallet(
        cfg,
        wallet_secret,
        transport,
        clock,
        None,
        None,
        stdin_is_tty,
    )
}

/// Executes standalone seed-only recovery with optional injected
/// `HostWalletCallback` / `HostWalletTwoPhaseCallback` for deterministic
/// testing (`C-01` / `M2-P0-01`, `C-02`, `C-09`).
///
/// Read-only by default; NEVER reports `executed: true` unless a real Solana
/// settlement, target-chain sweep, or live recovered-party transaction actually
/// signed, broadcast, and succeeded.
#[allow(clippy::too_many_arguments)]
pub fn run_seed_only_recovery_with_wallet(
    cfg: &RecoveryConfig,
    wallet_secret: &str,
    transport: Option<Arc<dyn HostHttpTransportCallback>>,
    clock: Option<Arc<dyn HostClockCallback>>,
    wallet_override: Option<Arc<dyn HostWalletCallback>>,
    two_phase_override: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
    stdin_is_tty: bool,
) -> CliResult<RecoveryReport> {
    if cfg.gap_limit == 0 {
        return Err(CliError::usage(
            "INVALID_GAP_LIMIT",
            "--gap-limit must be >= 1",
        ));
    }
    let endpoints = build_recovery_endpoints(&cfg.rpc_urls, cfg.allow_private_urls)?;
    let _ = validate_recovery_url(&cfg.target_daemon_url, cfg.allow_private_urls)?;
    if let Some(wurl) = &cfg.target_wallet_rpc_url {
        let _ = validate_recovery_url(wurl, cfg.allow_private_urls)?;
    }
    if let Some(eph_url) = &cfg.ephemeral_wallet_rpc_url {
        let _ = validate_recovery_url(eph_url, cfg.allow_private_urls)?;
        let eph_norm = normalize_rpc_url(eph_url);
        if eph_norm == normalize_rpc_url(&cfg.target_daemon_url) {
            return Err(CliError::safety_veto(
                "EPHEMERAL_WALLET_RPC_NOT_DISJOINT",
                "--ephemeral-wallet-rpc must be strictly disjoint from --target-daemon",
            ));
        }
        if let Some(wurl) = &cfg.target_wallet_rpc_url
            && eph_norm == normalize_rpc_url(wurl)
        {
            return Err(CliError::safety_veto(
                "EPHEMERAL_WALLET_RPC_NOT_DISJOINT",
                "--ephemeral-wallet-rpc must be strictly disjoint from --target-wallet-rpc",
            ));
        }
    }
    if cfg.execute_sweep && wallet_override.is_none() && cfg.ephemeral_wallet_rpc_url.is_none() {
        return Err(CliError::usage(
            "MISSING_EPHEMERAL_WALLET_RPC",
            "--execute-sweep requires a dedicated --ephemeral-wallet-rpc <URL> strictly disjoint from --target-wallet-rpc and --target-daemon",
        ));
    }

    // Lock durable 0700 wallet directory if provided (required before executing Live plans).
    let _wallet_dir_lock = match &cfg.wallet_dir {
        Some(dir) => Some(WalletDirLock::acquire(dir)?),
        None => None,
    };

    // C-02: Refuse mainnet explicitly until Phase 5 finalized pins exist;
    // require devnet pins on devnet.
    match cfg.cluster {
        RecoveryCluster::Mainnet => {
            if cfg.devnet_pins.is_some() {
                return Err(CliError::usage(
                    "DEVNET_PINS_FORBIDDEN_ON_MAINNET",
                    "--devnet-pins cannot be used with --cluster mainnet",
                ));
            }
        }
        RecoveryCluster::Devnet => {
            if cfg.devnet_pins.is_none() {
                return Err(CliError::usage(
                    "MISSING_DEVNET_PINS",
                    "--cluster devnet requires --devnet-pins <JSON_FILE> (or individual pin flags)",
                ));
            }
        }
    }

    let root = parse_wallet_root_secret(wallet_secret)?;
    // Kept for the `--follow` deadline; the SDK client owns the original handle.
    let follow_host_clock = clock.clone();

    // Strictly ZERO maker, ZERO registry, ZERO mirror configuration!
    let client_cfg = CommonClientConfig {
        endpoints: endpoints.clone(),
        registry_url: None,
        registry_signer_pubkey: None,
        safety_allow_registry: false,
        allow_private_urls: cfg.allow_private_urls,
        http_timeout_ms: 15_000,
        rent_ttl_ms: 60_000,
        max_cache_entries: 128,
        burned_keys_path: None,
        key_allocator_path: None,
    };

    let client = match cfg.cluster {
        RecoveryCluster::Devnet => {
            let pins = cfg.devnet_pins.clone().ok_or_else(|| {
                CliError::usage(
                    "MISSING_DEVNET_PINS",
                    "--cluster devnet requires verified devnet pins",
                )
            })?;
            CommonClient::new_devnet(
                None,
                String::new(),
                Some(root.as_bytes().to_vec()),
                client_cfg,
                pins,
                clock,
                transport.clone(),
                None,
                None,
            )
        }
        RecoveryCluster::Mainnet => CommonClient::new_mainnet(
            None,
            String::new(),
            Some(root.as_bytes().to_vec()),
            client_cfg,
            clock,
            transport.clone(),
            None,
            None,
        ),
    }
    .map_err(|e| CliError::rpc_quorum("RECOVERY_CLIENT_INIT_FAILED", e.to_string()))?;

    // C-02: Read verified escrow program ID & fee disclosure directly from verified pins/client.
    let escrow_prog = match &cfg.devnet_pins {
        Some(p) => p.escrow_program_id.clone(),
        None => {
            let pins = parnote_sdk_core::pins::Pins::mainnet()
                .map_err(|e| CliError::rpc_quorum("MAINNET_PINS_UNAVAILABLE", e.to_string()))?;
            let (esc_pin, _) = pins
                .escrow_ed25519()
                .map_err(|e| CliError::rpc_quorum("MAINNET_PINS_UNAVAILABLE", e.to_string()))?;
            esc_pin.program_id.to_base58()
        }
    };
    let fee_disclosure = client
        .deployer_fee_disclosure(0)
        .map_err(|e| CliError::rpc_quorum("DEPLOYER_FEE_READ_FAILED", e.to_string()))?;
    let fee_bps = fee_disclosure.deployer_fee_bps;
    let esc_pk = Pubkey::from_base58(&escrow_prog)
        .map_err(|e| CliError::safety_veto("INVALID_ESCROW_PROGRAM", e.to_string()))?;
    let fee_rec_pk = if fee_bps == 0 {
        well_known::SYSTEM_PROGRAM
    } else {
        Pubkey::from_base58(&fee_disclosure.deployer_fee_recipient)
            .map_err(|e| CliError::safety_veto("INVALID_FEE_RECIPIENT", e.to_string()))?
    };
    let deployment = EscrowDeployment::new(esc_pk, fee_bps, fee_rec_pk)
        .map_err(|e| CliError::safety_veto("INVALID_DEPLOYMENT", e.to_string()))?;

    let found: Vec<CommonFoundSwap> = client
        .scan_seed_only_recovery(cfg.target_destination.clone(), Some(cfg.gap_limit))
        .map_err(|e| CliError::rpc_quorum("RECOVERY_SCAN_FAILED", e.to_string()))?;

    // Lazily instantiate persistent live Wallet2 ONLY when ephemeral_wallet_rpc_url is provided
    // (and if `--execute-sweep` is set, require `--second-target-daemon` unless
    // `--unsafe-single-target-daemon` is explicitly enabled, `Carbon S2 M-03`).
    let missing_second_daemon = cfg.execute_sweep
        && wallet_override.is_none()
        && cfg.second_target_daemon_url.is_none()
        && !cfg.unsafe_single_target_daemon;
    let live_wallet: Option<Arc<LiveRecoveryWallet2>> = if (cfg.execute_sweep || cfg.execute_settle)
        && wallet_override.is_none()
        && !missing_second_daemon
    {
        match cfg.ephemeral_wallet_rpc_url.as_deref() {
            Some(eph) => Some(Arc::new(LiveRecoveryWallet2::new_with_options(
                &cfg.target_daemon_url,
                cfg.second_target_daemon_url.as_deref(),
                cfg.target_wallet_rpc_url.as_deref(),
                eph,
                cfg.allow_private_urls,
            )?)),
            None => None,
        }
    } else {
        None
    };
    let wallet_cb = || -> CliResult<Arc<dyn HostWalletCallback>> {
        if let Some(w) = &wallet_override {
            Ok(Arc::clone(w))
        } else if missing_second_daemon {
            Err(CliError::usage(
                "MISSING_SECOND_TARGET_DAEMON",
                "--execute-sweep requires --second-target-daemon <URL> for dual-daemon verification (or explicit --unsafe-single-target-daemon)",
            ))
        } else if let Some(lw) = &live_wallet {
            Ok(Arc::clone(lw) as Arc<dyn HostWalletCallback>)
        } else {
            Err(CliError::usage(
                "MISSING_EPHEMERAL_WALLET_RPC",
                "target-chain recovery execution requires a dedicated --ephemeral-wallet-rpc <URL> strictly disjoint from --target-wallet-rpc and --target-daemon",
            ))
        }
    };
    let two_phase_cb = || -> Option<Arc<dyn HostWalletTwoPhaseCallback>> {
        if let Some(tp) = &two_phase_override {
            Some(Arc::clone(tp))
        } else {
            live_wallet
                .as_ref()
                .map(|w| Arc::clone(w) as Arc<dyn HostWalletTwoPhaseCallback>)
        }
    };

    let confirm_timeout = Duration::from_secs(cfg.confirm_timeout_secs.max(1));
    let confirm_poll = Duration::from_millis(cfg.confirm_poll_ms.max(1));
    let read_only = !cfg.execute_settle && !cfg.execute_sweep;
    let mut items = Vec::with_capacity(found.len());
    let mut failed_count: usize = 0;
    let mut any_executed = false;
    let mut any_tx_hashes = false;
    let mut first_err: Option<CliError> = None;

    for item in found {
        let decoded_state = EscrowState::decode(&item.raw_state_bytes).ok();
        let on_chain_payout = match &decoded_state {
            Some(EscrowState::Full(full)) => full.payout_amount,
            _ => 0,
        };

        let mut item_wal_path: Option<String> = None;
        let mut item_error_code: Option<String> = None;
        let mut item_follow_steps: Option<u32> = None;

        let (planned_action, executed, tx_hashes, execution_note) = match &item.plan {
            CommonRecoveryPlan::Sweep { request } => {
                if cfg.execute_sweep {
                    let step_res: CliResult<(Vec<String>, String)> = (|| {
                        // Fable S2 L-1: enforce non-empty, non-self sweep destination and
                        // refuse vacuous `--max-amount 0` on Settled states (where on-chain
                        // payout is unavailable).
                        if request.destination.trim().is_empty()
                            || request.destination.trim() == request.split.address
                        {
                            return Err(CliError::safety_veto(
                                "INVALID_SWEEP_DESTINATION",
                                "target-chain sweep destination must be non-empty and distinct from the split address",
                            ));
                        }
                        if on_chain_payout == 0 && cfg.guards.max_amount == Some(0) {
                            return Err(CliError::safety_veto(
                                "VACUOUS_SWEEP_MAX_AMOUNT",
                                "settled-state sweep cannot be authorized with --max-amount 0",
                            ));
                        }
                        cfg.guards.enforce(
                            &FundMoveActual {
                                amount_lamports: on_chain_payout,
                                escrow_program: escrow_prog.clone(),
                                deployer_fee_bps: fee_bps,
                            },
                            stdin_is_tty,
                        )?;
                        let w = wallet_cb()?;
                        let receipt = w.sweep_split_output(request.clone()).map_err(|e| {
                            CliError::rpc_quorum(
                                "TARGET_SWEEP_EXECUTION_FAILED",
                                format!(
                                    "target-chain sweep failed for {}: {e}",
                                    item.state_address
                                ),
                            )
                        })?;
                        if receipt.tx_hashes.is_empty() {
                            return Err(CliError::rpc_quorum(
                                "TARGET_SWEEP_EMPTY_TX_HASHES",
                                format!(
                                    "target-chain wallet returned zero tx hashes for {}",
                                    item.state_address
                                ),
                            ));
                        }
                        Ok((
                            receipt.tx_hashes.clone(),
                            format!(
                                "broadcast {} target-chain sweep tx(s) -> {}",
                                receipt.tx_hashes.len(),
                                cfg.target_destination
                            ),
                        ))
                    })();
                    match step_res {
                        Ok((hashes, note)) => ("sweep".to_string(), true, hashes, note),
                        Err(e) => {
                            failed_count += 1;
                            item_error_code = Some(e.code.clone());
                            let note = format!("error ({}): {}", e.code, e.message);
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                            ("sweep".to_string(), false, Vec::new(), note)
                        }
                    }
                } else {
                    (
                        "sweep".to_string(),
                        false,
                        Vec::new(),
                        "read-only mode: pass --execute-sweep to broadcast target-chain sweep"
                            .to_string(),
                    )
                }
            }
            CommonRecoveryPlan::Settle => {
                if cfg.execute_settle {
                    let mut broadcast_sig: Option<String> = None;
                    let step_res: CliResult<(Vec<String>, String)> = (|| {
                        let Some(EscrowState::Full(full)) = &decoded_state else {
                            return Err(CliError::safety_veto(
                                "SETTLE_REQUIRES_FULL_STATE",
                                format!(
                                    "cannot execute settle_public on non-full state {}",
                                    item.state_address
                                ),
                            ));
                        };
                        cfg.guards.enforce(
                            &FundMoveActual {
                                amount_lamports: full.payout_amount,
                                escrow_program: escrow_prog.clone(),
                                deployer_fee_bps: fee_bps,
                            },
                            stdin_is_tty,
                        )?;
                        let state_pk = Pubkey::from_base58(&item.state_address).map_err(|e| {
                            CliError::safety_veto("INVALID_STATE_PDA", e.to_string())
                        })?;
                        let addrs = parnote_sdk_core::escrow::SwapAddresses::from_terms_hash(
                            full.terms_hash,
                            &esc_pk,
                        );
                        let vault_pk = addrs.vault;
                        let winner_sk = match item.role {
                            CommonRole::Alice => root.alice_refund_auth(item.key_index),
                            CommonRole::Bob => root.bob_claim_auth(item.key_index),
                        };
                        let winner_pk = address(&winner_sk);
                        let fee_payer_sk = root.solana_main_account();
                        let fee_payer_pk = address(&fee_payer_sk);
                        let dest_pk = match &cfg.settle_destination {
                            Some(d) => Pubkey::from_base58(d).map_err(|e| {
                                CliError::usage("INVALID_SETTLE_DESTINATION", e.to_string())
                            })?,
                            None => fee_payer_pk,
                        };
                        // Track 1 T1.5: query deployer_fee_recipient metadata across quorum
                        // before building settle_public_ex so Refunded/Punished/Cancelled or
                        // executable/sysvar fee recipients always pass read-only AccountMeta.
                        let dfr_unpayable = query_deployer_fee_recipient_unpayable(
                            &cfg.rpc_urls,
                            transport.as_ref(),
                            &deployment.deployer_fee_recipient,
                            cfg.allow_private_urls,
                        );
                        let ix = eix::settle_public_ex(
                            &deployment,
                            &state_pk,
                            &vault_pk,
                            &winner_pk,
                            &dest_pk,
                            &fee_payer_pk,
                            full.status,
                            full.payout_amount,
                            dfr_unpayable,
                        )
                        .map_err(|e| CliError::safety_veto("SETTLE_IX_FAILED", e.to_string()))?;
                        let bh = fetch_recent_blockhash(
                            &cfg.rpc_urls,
                            transport.as_ref(),
                            cfg.allow_private_urls,
                        )?;
                        let mut tx = unsigned(
                            &[ix],
                            &TxParams {
                                fee_payer: fee_payer_pk,
                                recent_blockhash: bh,
                                cu_limit: 60_000,
                                unit_price: 100,
                                tables: Vec::new(),
                            },
                        )
                        .map_err(|e| {
                            CliError::safety_veto("SETTLE_TX_BUILD_FAILED", e.to_string())
                        })?;
                        if winner_pk == fee_payer_pk {
                            tx.sign(&[&fee_payer_sk])
                        } else {
                            tx.sign(&[&fee_payer_sk, &winner_sk])
                        }
                        .map_err(|e| {
                            CliError::safety_veto("SETTLE_TX_SIGN_FAILED", e.to_string())
                        })?;
                        let sig_b58 = bs58::encode(tx.signature()).into_string();
                        let bcast = client.broadcast_transaction(tx.serialize()).map_err(|e| {
                            CliError::rpc_quorum(
                                "SETTLE_BROADCAST_FAILED",
                                format!(
                                    "settle_public broadcast failed for {}: {e}",
                                    item.state_address
                                ),
                            )
                        })?;
                        if bcast.acks.is_empty() || !bcast.mismatched.is_empty() {
                            return Err(CliError::rpc_quorum(
                                "SETTLE_BROADCAST_REJECTED",
                                format!(
                                    "settle_public broadcast acks={} mismatched={} failed={}",
                                    bcast.acks.len(),
                                    bcast.mismatched.len(),
                                    bcast.failed.len()
                                ),
                            ));
                        }
                        broadcast_sig = Some(sig_b58.clone());
                        confirm_signature_on_rpcs_with_policy(
                            &cfg.rpc_urls,
                            transport.as_ref(),
                            &sig_b58,
                            confirm_timeout,
                            confirm_poll,
                            cfg.allow_private_urls,
                        )?;
                        Ok((
                            vec![sig_b58.clone()],
                            format!(
                                "signed, broadcast, and finalized settle_public {sig_b58} -> {}",
                                dest_pk.to_base58()
                            ),
                        ))
                    })();
                    match step_res {
                        Ok((hashes, note)) => ("settle".to_string(), true, hashes, note),
                        Err(e) => {
                            failed_count += 1;
                            item_error_code = Some(e.code.clone());
                            let note = format!("error ({}): {}", e.code, e.message);
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                            let partial = broadcast_sig.into_iter().collect();
                            ("settle".to_string(), false, partial, note)
                        }
                    }
                } else {
                    (
                        "settle".to_string(),
                        false,
                        Vec::new(),
                        "read-only mode: pass --execute-settle to broadcast Solana vault settlement"
                            .to_string(),
                    )
                }
            }
            CommonRecoveryPlan::Live { own_spend_ok, .. } => {
                let plan_label = format!("live(own_spend_ok={own_spend_ok})");
                if cfg.execute_settle || cfg.execute_sweep {
                    let mut collected_hashes: Vec<String> = Vec::new();
                    let mut steps_count: u32 = 0;
                    let steps_taken = &mut steps_count;
                    let step_res: CliResult<(bool, String)> = (|| {
                        cfg.guards.enforce(
                            &FundMoveActual {
                                amount_lamports: on_chain_payout,
                                escrow_program: escrow_prog.clone(),
                                deployer_fee_bps: fee_bps,
                            },
                            stdin_is_tty,
                        )?;
                        // N-C1: NEVER use /tmp for recovery WALs! Require durable 0700 --wallet-dir.
                        let wallet_dir = cfg.wallet_dir.as_deref().ok_or_else(|| {
                            CliError::usage(
                                "MISSING_WALLET_DIR",
                                "executing live recovery requires --wallet-dir <PATH> (mode 0700, flock-locked) so recovery WALs persist durably",
                            )
                        })?;
                        let rec_dir = ensure_recovery_wals_dir(wallet_dir)?;
                        let w = wallet_cb()?;
                        let tp = two_phase_cb();
                        let settle_dest = cfg
                            .settle_destination
                            .clone()
                            .unwrap_or_else(|| client.wallet_public_solana_address());
                        let wal_p = rec_dir.join(format!("{}.wal", item.state_address));
                        let head_p = rec_dir.join(format!("{}.head", item.state_address));
                        let wal_str = wal_p.to_string_lossy().into_owned();
                        let head_str = head_p.to_string_lossy().into_owned();
                        item_wal_path = Some(wal_str.clone());

                        // Resume existing durable WAL if present; otherwise open fresh recovered session.
                        let sess = if wal_p.exists() {
                            let Some(EscrowState::Full(full)) = &decoded_state else {
                                return Err(CliError::safety_veto(
                                    "LIVE_RECOVERY_REQUIRES_FULL_STATE",
                                    format!(
                                        "cannot resume live recovery on non-full state {}",
                                        item.state_address
                                    ),
                                ));
                            };
                            client
                                .resume_swap_session(
                                    CommonResumeSwapParams {
                                        swap_id_hex: hex::encode(full.terms_hash),
                                        wal_path: wal_str.clone(),
                                        head_path: Some(head_str.clone()),
                                        t0_profile: CommonT0Profile::Standard,
                                        target_destination: cfg.target_destination.clone(),
                                        settle_destination: settle_dest,
                                        settle_shielded: false,
                                        forbid_main_account_linkage: Some(false),
                                    },
                                    None,
                                    None,
                                )
                                .and_then(|s| {
                                    // Seed-only recovery acts as the recovered
                                    // party on every resumed WAL, under every
                                    // build (including `native`): the WAL head
                                    // is never trusted to prove the secret
                                    // unpublished (Phase 3.5b audit R1 `P1-02`).
                                    s.adopt_recovered_rules(RECOVERY_RESUME_REASON.into())?;
                                    Ok(s)
                                })
                                .map_err(|e| {
                                    CliError::rpc_quorum(
                                        "LIVE_RECOVERY_RESUME_FAILED",
                                        format!(
                                            "resume_swap_session failed for {}: {e}",
                                            item.state_address
                                        ),
                                    )
                                })?
                        } else {
                            client
                                .recover_swap_session(
                                    CommonRecoverSwapParams {
                                        found: item.clone(),
                                        candidate_amounts: Vec::new(),
                                        max_conf: 200,
                                        t0_profile: CommonT0Profile::Standard,
                                        target_destination: cfg.target_destination.clone(),
                                        settle_destination: settle_dest,
                                        wal_path: Some(wal_str.clone()),
                                        head_path: Some(head_str.clone()),
                                        settle_shielded: false,
                                        forbid_main_account_linkage: Some(false),
                                    },
                                    None,
                                    Some(Arc::clone(&w)),
                                    tp.clone(),
                                    None,
                                )
                                .map_err(|e| {
                                    CliError::rpc_quorum(
                                        "LIVE_RECOVERY_OPEN_FAILED",
                                        format!(
                                            "recover_swap_session failed for {}: {e}",
                                            item.state_address
                                        ),
                                    )
                                })?
                        };

                        // N-C1 / N-C2 / Round-3 N-C1: drive the recovered session until the
                        // --follow deadline (no step cap); only consecutive zero-progress
                        // error ticks are bounded. NEVER delete non-terminal WALs on Wait /
                        // NeedsUser / timeout!
                        let max_wait_secs = effective_follow_max_wait_secs(
                            cfg.max_wait_secs,
                            decoded_state.as_ref(),
                            *own_spend_ok,
                            host_device_utc(follow_host_clock.as_ref()),
                        );
                        let max_wait_ms = max_wait_secs.saturating_mul(1000);
                        let follow_loop = cfg.follow && max_wait_secs > 0;
                        let poll_sleep = Duration::from_millis(cfg.follow_poll_ms.max(1));
                        let follow_clock = FollowClock::start(follow_host_clock.clone());
                        let sleep_until_next = |elapsed_ms: u64| {
                            let remaining =
                                Duration::from_millis(max_wait_ms.saturating_sub(elapsed_ms));
                            let sleep_for = poll_sleep.min(remaining);
                            if !sleep_for.is_zero() {
                                std::thread::sleep(sleep_for);
                            }
                        };
                        let mut error_budget = FollowErrorBudget::default();
                        let mut final_note: String;

                        loop {
                            let step_idx = *steps_taken;
                            *steps_taken = steps_taken.saturating_add(1);
                            let step = match sess.step(Arc::clone(&w), tp.clone()) {
                                Ok(step) => {
                                    error_budget.on_success();
                                    step
                                }
                                Err(e) => {
                                    let elapsed = follow_clock.elapsed_ms();
                                    let exhausted = error_budget.on_error(elapsed);
                                    if !follow_loop || exhausted || elapsed >= max_wait_ms {
                                        return Err(CliError::rpc_quorum(
                                            "LIVE_RECOVERY_STEP_FAILED",
                                            format!(
                                                "recovered session step {step_idx} failed for {} after {} consecutive error tick(s) over {} ms: {e} (WAL preserved at {wal_str})",
                                                item.state_address,
                                                error_budget.consecutive(),
                                                error_budget.streak_ms(elapsed)
                                            ),
                                        ));
                                    }
                                    sleep_until_next(elapsed);
                                    continue;
                                }
                            };
                            if let Some(sig) = step.tx_signature_b58
                                && !collected_hashes.contains(&sig)
                            {
                                collected_hashes.push(sig);
                            }
                            if let Some(ltx) = step.lock_tx_hash
                                && !collected_hashes.contains(&ltx)
                            {
                                collected_hashes.push(ltx);
                            }
                            for sh in step.sweep_tx_hashes {
                                if !collected_hashes.contains(&sh) {
                                    collected_hashes.push(sh);
                                }
                            }

                            match step.action {
                                CommonSwapAction::Done { outcome } => {
                                    final_note = format!(
                                        "recovered-party session completed: {outcome:?} (wal={wal_str})"
                                    );
                                    break;
                                }
                                CommonSwapAction::NeedsUser { reason } => {
                                    final_note = format!(
                                        "needs_user: {reason} (WAL preserved at {wal_str})"
                                    );
                                    break;
                                }
                                CommonSwapAction::Wait { reason } => {
                                    if !follow_loop {
                                        final_note = format!(
                                            "waiting: {reason} (WAL preserved at {wal_str}); re-run with --follow to keep stepping until the --max-wait-secs deadline (default claim_window + 120 s, at least 1920 s, for Ready plans and {FOLLOW_DEFAULT_MAX_WAIT_SECS} s otherwise; the refunding party's Ready default is capped at t2 - 900 - now but never below {FOLLOW_DEFAULT_MAX_WAIT_SECS} s; an explicit value is used as given; 0 = single step)"
                                        );
                                        break;
                                    }
                                    let elapsed = follow_clock.elapsed_ms();
                                    if elapsed >= max_wait_ms {
                                        final_note = format!(
                                            "wait_timeout ({max_wait_secs}s): {reason} (WAL preserved at {wal_str}; re-run with --follow to resume)"
                                        );
                                        break;
                                    }
                                    sleep_until_next(elapsed);
                                }
                                other => {
                                    final_note = format!(
                                        "recovered-party step completed: {other:?} (WAL preserved at {wal_str})"
                                    );
                                    if !follow_loop {
                                        break;
                                    }
                                    let elapsed = follow_clock.elapsed_ms();
                                    if elapsed >= max_wait_ms {
                                        break;
                                    }
                                    sleep_until_next(elapsed);
                                }
                            }
                        }
                        Ok((!collected_hashes.is_empty(), final_note))
                    })();
                    if steps_count > 0 {
                        item_follow_steps = Some(steps_count);
                    }
                    match step_res {
                        Ok((did_exec, note)) => (plan_label, did_exec, collected_hashes, note),
                        Err(e) => {
                            failed_count += 1;
                            item_error_code = Some(e.code.clone());
                            let note = format!("error ({}): {}", e.code, e.message);
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                            (plan_label, false, collected_hashes, note)
                        }
                    }
                } else {
                    (
                        plan_label,
                        false,
                        Vec::new(),
                        "read-only mode: pass --execute-settle/--execute-sweep to step recovered-party session"
                            .to_string(),
                    )
                }
            }
            CommonRecoveryPlan::Nothing => (
                "nothing".to_string(),
                false,
                Vec::new(),
                "no recovery action required".to_string(),
            ),
            CommonRecoveryPlan::Failed { reason } => (
                "failed".to_string(),
                false,
                Vec::new(),
                format!("recovery plan error: {reason}"),
            ),
            CommonRecoveryPlan::Unknown => (
                "unknown".to_string(),
                false,
                Vec::new(),
                "unknown recovery action".to_string(),
            ),
        };
        if executed {
            any_executed = true;
        }
        if !tx_hashes.is_empty() {
            any_tx_hashes = true;
        }
        items.push(RecoveryItemReport {
            role: format!("{:?}", item.role),
            key_index: item.key_index,
            state_address: item.state_address,
            status: format!("{:?}", item.status),
            asset_chain_tag: item.asset_chain_tag,
            integrator_id: item.integrator_id,
            planned_action,
            executed,
            tx_hashes,
            execution_note,
            wal_path: item_wal_path,
            error_code: item_error_code,
            follow_steps: item_follow_steps,
        });
    }

    // R2-M2-P1-03: If at least one item executed or broadcast a tx hash, NEVER
    // discard those tx hashes! Return the full report with failed_count > 0 so
    // callers and operators retain every confirmed/broadcast signature.
    if failed_count > 0
        && !any_executed
        && !any_tx_hashes
        && let Some(err) = first_err
    {
        return Err(err);
    }

    Ok(RecoveryReport {
        mode: if read_only {
            "read_only".to_string()
        } else {
            "execute".to_string()
        },
        cluster: match cfg.cluster {
            RecoveryCluster::Devnet => "devnet".to_string(),
            RecoveryCluster::Mainnet => "mainnet".to_string(),
        },
        escrow_program_id: escrow_prog,
        deployer_fee_bps: fee_bps,
        maker_dependency: false,
        registry_dependency: false,
        mirror_dependency: false,
        gap_limit: cfg.gap_limit,
        rpc_operators: endpoints.iter().map(|e| e.operator_id.clone()).collect(),
        target_daemon_url: cfg.target_daemon_url.clone(),
        found_count: items.len(),
        failed_count,
        items,
    })
}

/// Default gap limit re-exported from `parnote-sdk-core` (`20`).
pub fn default_gap_limit() -> u32 {
    DEFAULT_GAP_LIMIT
}

/// Converts a [`RecoveryReport`] into JSON.
pub fn recovery_report_json(report: &RecoveryReport) -> Value {
    json!(report)
}

#[cfg(test)]
mod follow_error_budget_tests {
    use super::{FOLLOW_STEP_ERROR_BUDGET_MS, FollowErrorBudget};

    #[test]
    fn fast_error_ticks_do_not_exhaust_the_time_budget() {
        let mut b = FollowErrorBudget::default();
        // 1,000 error ticks 1 ms apart (the old 8-tick budget would abort at tick 8).
        for t in 0..1_000u64 {
            assert!(!b.on_error(5_000 + t), "tick {t}");
        }
        assert_eq!(b.consecutive(), 1_000);
        assert_eq!(b.streak_ms(5_999), 999);
    }

    #[test]
    fn sixty_seconds_of_continuous_errors_exhausts_the_budget() {
        let mut b = FollowErrorBudget::default();
        assert!(!b.on_error(10_000));
        assert!(!b.on_error(10_000 + FOLLOW_STEP_ERROR_BUDGET_MS - 1));
        assert!(b.on_error(10_000 + FOLLOW_STEP_ERROR_BUDGET_MS));
    }

    #[test]
    fn a_successful_step_resets_the_streak() {
        let mut b = FollowErrorBudget::default();
        assert!(!b.on_error(0));
        assert!(!b.on_error(59_000));
        b.on_success();
        assert_eq!(b.consecutive(), 0);
        assert!(!b.on_error(61_000), "streak restarts after success");
        assert!(!b.on_error(120_999));
        assert!(b.on_error(121_000));
    }
}

#[cfg(test)]
mod bearer_rpc_tests {
    use super::{build_recovery_endpoints, post_json_rpc};
    use crate::rpc_auth::test_support::{closed_port_url, serve_once};
    use serde_json::json;

    #[test]
    fn post_json_rpc_sends_bearer_header_and_strips_fragment() {
        let (base, h) = serve_once(200, r#"{"jsonrpc":"2.0","id":1,"result":9}"#);
        let v =
            post_json_rpc(&format!("{base}/a#bearer=secret-tok"), None, &json!({})).expect("rpc");
        assert_eq!(v, json!(9));
        let head = h.join().expect("join");
        assert_eq!(head.lines().next(), Some("POST /a HTTP/1.1"));
        assert!(
            head.lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer secret-tok"))
        );
    }

    #[test]
    fn post_json_rpc_errors_do_not_leak_token() {
        let (base, h) = serve_once(403, "{}");
        let e = post_json_rpc(&format!("{base}/a#bearer=secret-tok"), None, &json!({}))
            .expect_err("403");
        h.join().expect("join");
        assert!(
            e.message.contains("403") && !e.message.contains("secret-tok"),
            "{}",
            e.message
        );
        let e = post_json_rpc(
            &format!("{}/a#bearer=secret-tok", closed_port_url()),
            None,
            &json!({}),
        )
        .expect_err("refused");
        assert!(!e.message.contains("secret-tok"), "{}", e.message);
        let e = post_json_rpc(
            "https://h.example/a#bearer=bad secret-tok",
            None,
            &json!({}),
        )
        .expect_err("bad fragment");
        assert!(!e.message.contains("secret-tok"), "{}", e.message);
    }

    #[test]
    fn recovery_endpoints_carry_wire_url_and_bearer_token() {
        let eps = build_recovery_endpoints(
            &[
                "https://sol-dev.parnote.org/a#bearer=secret-tok".into(),
                "https://rpc.second.example".into(),
            ],
            false,
        )
        .expect("endpoints");
        assert_eq!(eps[0].url, "https://sol-dev.parnote.org/a");
        assert_eq!(eps[0].bearer_token.as_deref(), Some("secret-tok"));
        assert!(eps[1].bearer_token.is_none());
        let e = build_recovery_endpoints(
            &[
                "http://sol.example.net/a?api-key=k1#bearer=secret-tok".into(),
                "https://rpc.second.example".into(),
            ],
            false,
        )
        .expect_err("plain http public");
        assert!(
            !e.message.contains("secret-tok") && !e.message.contains("api-key"),
            "{}",
            e.message
        );
    }
}

#[cfg(test)]
mod o_f6_tests {
    use super::{LiveRecoveryWallet2, RecoveryScopedResolver, fetch_recent_blockhash};
    use parnote_ffi_common::{
        callbacks::HostHttpTransportCallback,
        error::CommonResult,
        types::{CommonHttpHeader, CommonHttpResponse},
    };
    use serde_json::{Value, json};
    use std::{
        collections::BTreeMap,
        net::{IpAddr, SocketAddr},
        sync::Arc,
    };

    fn sa(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse::<IpAddr>().unwrap(), port)
    }

    fn resolver(enforce_public: bool) -> RecoveryScopedResolver {
        RecoveryScopedResolver::new(
            ["http://127.0.0.1:18082", "http://localhost:18083/json_rpc"],
            ["https://daemon.example:18089", "https://Daemon2.Example"],
            enforce_public,
        )
    }

    #[test]
    fn scoped_resolver_blocks_rebound_daemon_and_scopes_loopback_to_wallet_rpc() {
        let r = resolver(true);
        // Local wallet-rpc authorities may resolve to loopback (v4 and v6).
        assert!(
            r.check("127.0.0.1:18082", &[sa("127.0.0.1", 18082)])
                .is_ok()
        );
        assert!(
            r.check(
                "localhost:18083",
                &[sa("127.0.0.1", 18083), sa("::1", 18083)]
            )
            .is_ok()
        );
        // ...but never to other private ranges.
        assert!(
            r.check("localhost:18083", &[sa("192.168.1.5", 18083)])
                .is_err()
        );
        // Loopback is scoped to the exact authority (host AND port).
        assert!(r.check("localhost:9999", &[sa("127.0.0.1", 9999)]).is_err());
        // Daemon authorities: public OK; a DNS rebind to any non-public address
        // (even one address among several) is refused at connect time.
        assert!(
            r.check("daemon.example:18089", &[sa("93.184.216.34", 18089)])
                .is_ok()
        );
        for bad in [
            "127.0.0.1",
            "10.0.0.7",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            let e = r
                .check(
                    "daemon.example:18089",
                    &[sa("93.184.216.34", 18089), sa(bad, 18089)],
                )
                .expect_err(bad);
            assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{bad}");
        }
        // Default port + lowercased domain for the second daemon.
        assert!(
            r.check("daemon2.example:443", &[sa("127.0.0.1", 443)])
                .is_err()
        );
        assert!(
            r.check("daemon2.example:443", &[sa("1.1.1.1", 443)])
                .is_ok()
        );
        // Unknown authorities: public only.
        assert!(r.check("other.example:80", &[sa("127.0.0.1", 80)]).is_err());
        assert!(r.check("other.example:80", &[sa("1.1.1.1", 80)]).is_ok());
        // Empty answers always fail closed, even with private URLs allowed.
        assert!(r.check("daemon.example:18089", &[]).is_err());
        assert!(resolver(false).check("daemon.example:18089", &[]).is_err());
        // allow_private_urls: anything goes.
        assert!(
            resolver(false)
                .check("daemon.example:18089", &[sa("10.0.0.7", 18089)])
                .is_ok()
        );
    }

    #[test]
    fn daemon_authority_listed_as_local_is_still_public_only() {
        let r = RecoveryScopedResolver::new(
            ["http://shared.example:8080"],
            ["http://shared.example:8080"],
            true,
        );
        assert!(
            r.check("shared.example:8080", &[sa("127.0.0.1", 8080)])
                .is_err()
        );
    }

    #[test]
    fn scoped_resolver_runs_at_connect_time_via_ureq() {
        // A real ureq connect to a daemon authority that resolves to loopback
        // must fail in the resolver, before any TCP connect.
        let r = resolver(true);
        let agent = ureq::AgentBuilder::new().redirects(0).resolver(r).build();
        let e = agent
            .get("http://localhost:1/")
            .call()
            .expect_err("blocked");
        assert!(e.to_string().contains("forbidden"), "{e}");
    }

    #[test]
    fn daemon_dns_failure_fails_closed() {
        let e = LiveRecoveryWallet2::new_with_options(
            "https://does-not-exist.invalid:18089",
            Some("https://also-not-there.invalid:18089"),
            None,
            "http://127.0.0.1:18082",
            false,
        )
        .err()
        .expect("DNS lookup failure must not allow the URL");
        assert_eq!(e.code, "TARGET_DAEMON_DNS_FAILED", "{}", e.message);
    }

    /// Mock Solana RPC answering `getLatestBlockhash` with a per-host `value`.
    struct BlockhashRpc(BTreeMap<&'static str, Value>);

    impl HostHttpTransportCallback for BlockhashRpc {
        fn get(&self, _url: String, _h: Vec<CommonHttpHeader>) -> CommonResult<CommonHttpResponse> {
            Ok(CommonHttpResponse {
                status: 404,
                retry_after_s: None,
                body: Vec::new(),
            })
        }
        fn post(
            &self,
            url: String,
            _h: Vec<CommonHttpHeader>,
            _b: Vec<u8>,
        ) -> CommonResult<CommonHttpResponse> {
            let value = self
                .0
                .iter()
                .find(|(host, _)| url.contains(*host))
                .map(|(_, v)| v.clone())
                .unwrap_or(Value::Null);
            let body = json!({"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": 1}, "value": value}});
            Ok(CommonHttpResponse {
                status: 200,
                retry_after_s: None,
                body: serde_json::to_vec(&body).unwrap(),
            })
        }
    }

    fn run(values: [(&'static str, Value); 2]) -> super::CliResult<[u8; 32]> {
        let tp: Arc<dyn HostHttpTransportCallback> =
            Arc::new(BlockhashRpc(values.into_iter().collect()));
        fetch_recent_blockhash(
            &[
                "https://rpc-a.example/".into(),
                "https://rpc-b.example/".into(),
            ],
            Some(&tp),
            false,
        )
    }

    #[test]
    fn blockhash_quorum_requires_u64_last_valid_block_height_on_every_answer() {
        let bh = bs58::encode([0x5Au8; 32]).into_string();
        let bh2 = bs58::encode([0x6Bu8; 32]).into_string();
        // Both carry a u64 LVBH -> OK (identical blockhash).
        let ok = run([
            (
                "rpc-a",
                json!({"blockhash": bh, "lastValidBlockHeight": 250u64}),
            ),
            (
                "rpc-b",
                json!({"blockhash": bh, "lastValidBlockHeight": 251u64}),
            ),
        ]);
        assert_eq!(ok.expect("quorum"), [0x5Au8; 32]);
        // Distinct blockhashes with close LVBH -> lower-LVBH hash.
        let ok = run([
            (
                "rpc-a",
                json!({"blockhash": bh, "lastValidBlockHeight": 260u64}),
            ),
            (
                "rpc-b",
                json!({"blockhash": bh2, "lastValidBlockHeight": 258u64}),
            ),
        ]);
        assert_eq!(ok.expect("quorum"), [0x6Bu8; 32]);
        // Missing, null, negative, fractional, string, or > u64 LVBH never counts
        // toward quorum, even when the blockhashes agree.
        for bad in [
            json!({"blockhash": bh}),
            json!({"blockhash": bh, "lastValidBlockHeight": null}),
            json!({"blockhash": bh, "lastValidBlockHeight": -1}),
            json!({"blockhash": bh, "lastValidBlockHeight": 1.5}),
            json!({"blockhash": bh, "lastValidBlockHeight": "250"}),
            serde_json::from_str::<Value>(&format!(
                r#"{{"blockhash":"{bh}","lastValidBlockHeight":18446744073709551616}}"#
            ))
            .unwrap(),
        ] {
            let e = run([
                (
                    "rpc-a",
                    json!({"blockhash": bh, "lastValidBlockHeight": 250u64}),
                ),
                ("rpc-b", bad.clone()),
            ])
            .expect_err("a response without a u64 lastValidBlockHeight must not satisfy quorum");
            assert_eq!(
                e.code, "INVALID_LAST_VALID_BLOCK_HEIGHT",
                "{bad}: {}",
                e.message
            );
        }
        // Previously a (Some, None) pair short-circuited to success; now it fails.
        let e = run([
            (
                "rpc-a",
                json!({"blockhash": bh, "lastValidBlockHeight": 250u64}),
            ),
            ("rpc-b", json!({"blockhash": bh2})),
        ])
        .expect_err("missing LVBH");
        assert_eq!(e.code, "INVALID_LAST_VALID_BLOCK_HEIGHT");
    }
}
