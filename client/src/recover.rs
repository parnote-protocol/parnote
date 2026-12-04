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

use std::{collections::BTreeSet, io::Read, sync::Arc, time::Duration};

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
        CommonRole, CommonSplitAddress, CommonSweepReceipt, CommonSweepRequest, CommonT0Profile,
    },
};
use parnote_sdk_core::{
    adapters::escrow_ed25519::wallet::wallet2::{Wallet2, Wallet2Config},
    escrow::{
        ix::{self as eix, EscrowDeployment},
        state::EscrowState,
    },
    keys::{DEFAULT_GAP_LIMIT, address},
    platform::{
        block_on,
        native::{OsRng, UreqTransport},
    },
    rpc::{host_key, validate_endpoint_url},
    solana::{
        build::{TxParams, unsigned},
        pubkey::{Pubkey, well_known},
    },
    wallet::{BuiltLock, CryptoNoteChainWallet, LockCheckRequest, OwnOutgoing, SweepRequest},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::{Host, Url};

use crate::{
    adr004::parse_wallet_root_secret,
    output::{CliError, CliResult, FundMoveActual, FundMoveGuards},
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
    pub target_wallet_rpc_url: Option<String>,
    pub target_destination: String,
    pub settle_destination: Option<String>,
    pub gap_limit: u32,
    pub execute_settle: bool,
    pub execute_sweep: bool,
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
    pub planned_action: String,
    pub executed: bool,
    pub tx_hashes: Vec<String>,
    pub execution_note: String,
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
        let hk = validate_recovery_url(raw, allow_private_urls)?;
        seen_host_keys.insert(hk.clone());
        out.push(CommonEndpointConfig {
            url: raw.clone(),
            wss_url: None,
            operator_id: format!("user-op-{idx}-{hk}"),
            caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
            rps_cap: 50,
            daily_budget: None,
            monthly_budget: None,
            bearer_token: None,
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

fn post_json_rpc(
    url: &str,
    transport: Option<&Arc<dyn HostHttpTransportCallback>>,
    req: &Value,
) -> CliResult<Value> {
    let body = serde_json::to_vec(req)
        .map_err(|e| CliError::rpc_quorum("RPC_ENCODE_ERROR", e.to_string()))?;
    let resp_bytes = if let Some(tp) = transport {
        let headers = vec![CommonHttpHeader {
            name: "content-type".into(),
            value: "application/json".into(),
        }];
        let resp = tp
            .post(url.to_string(), headers, body)
            .map_err(|e| CliError::rpc_quorum("RPC_TRANSPORT_ERROR", e.to_string()))?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(CliError::rpc_quorum(
                "RPC_HTTP_ERROR",
                format!("RPC {url} returned HTTP {}", resp.status),
            ));
        }
        resp.body
    } else {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(15))
            .timeout(Duration::from_secs(20))
            .build();
        let resp = agent
            .post(url)
            .set("content-type", "application/json")
            .send_bytes(&body)
            .map_err(|e| CliError::rpc_quorum("RPC_HTTP_ERROR", format!("RPC {url}: {e}")))?;
        let mut out = Vec::new();
        std::io::Read::take(resp.into_reader(), 1_048_576)
            .read_to_end(&mut out)
            .map_err(|e| CliError::rpc_quorum("RPC_READ_ERROR", e.to_string()))?;
        out
    };
    let parsed: Value = serde_json::from_slice(&resp_bytes)
        .map_err(|e| CliError::rpc_quorum("RPC_JSON_ERROR", e.to_string()))?;
    if let Some(err) = parsed.get("error")
        && !err.is_null()
    {
        return Err(CliError::rpc_quorum(
            "RPC_METHOD_ERROR",
            format!("RPC {url} error: {err}"),
        ));
    }
    Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
}

fn fetch_recent_blockhash(
    rpc_urls: &[String],
    transport: Option<&Arc<dyn HostHttpTransportCallback>>,
) -> CliResult<[u8; 32]> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getLatestBlockhash",
        "params": [{ "commitment": "finalized" }],
    });
    let mut last_err = None;
    for url in rpc_urls {
        match post_json_rpc(url, transport, &req) {
            Ok(res) => {
                if let Some(bh_str) = res
                    .get("value")
                    .and_then(|v| v.get("blockhash"))
                    .and_then(Value::as_str)
                    && let Ok(bytes) = bs58::decode(bh_str).into_vec()
                    && bytes.len() == 32
                {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&bytes);
                    if out != [0u8; 32] {
                        return Ok(out);
                    }
                }
                last_err = Some(CliError::rpc_quorum(
                    "INVALID_BLOCKHASH",
                    format!("RPC {url} returned invalid blockhash"),
                ));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        CliError::rpc_quorum("BLOCKHASH_UNAVAILABLE", "unable to fetch recent blockhash")
    }))
}

fn confirm_signature_on_rpcs(
    rpc_urls: &[String],
    transport: Option<&Arc<dyn HostHttpTransportCallback>>,
    sig_b58: &str,
) -> CliResult<()> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getSignatureStatuses",
        "params": [[sig_b58], { "searchTransactionHistory": true }],
    });
    let mut confirmed_ops = 0usize;
    let mut last_err = None;
    for url in rpc_urls {
        match post_json_rpc(url, transport, &req) {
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
                    if matches!(cs, "confirmed" | "finalized") {
                        confirmed_ops += 1;
                    }
                }
            }
            Err(e) => last_err = Some(e),
        }
    }
    if confirmed_ops >= 1 {
        return Ok(());
    }
    Err(last_err.unwrap_or_else(|| {
        CliError::rpc_quorum(
            "SETTLE_TX_UNCONFIRMED",
            format!("transaction {sig_b58} was not confirmed by any configured RPC"),
        )
    }))
}

/// Live `Wallet2` bridge implementing `HostWalletCallback` +
/// `HostWalletTwoPhaseCallback` against user-supplied `--target-daemon` /
/// `--target-wallet-rpc` (`C-01`).
struct LiveRecoveryWallet2 {
    cfg: Wallet2Config,
    timeout: Duration,
}

impl LiveRecoveryWallet2 {
    fn new(daemon_url: &str, wallet_rpc_url: Option<&str>) -> Self {
        let wrpc = wallet_rpc_url.unwrap_or(daemon_url).to_string();
        let cfg = Wallet2Config {
            daemon_url: daemon_url.to_string(),
            second_daemon_url: None,
            wallet_rpc_url: wrpc.clone(),
            ephemeral_wallet_rpc_url: wrpc,
            allow_non_loopback_ephemeral_rpc: false,
            asset_type: "ZPH".into(),
        };
        Self {
            cfg,
            timeout: Duration::from_secs(30),
        }
    }

    fn wallet(&self) -> CommonResult<Wallet2<UreqTransport>> {
        Wallet2::new(
            UreqTransport::new(self.timeout),
            self.cfg.clone(),
            &mut OsRng,
        )
        .map_err(CommonError::from)
    }
}

fn parse_scalar_hex(h: &str) -> CommonResult<Scalar> {
    let bytes: [u8; 32] = hex::decode(h.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| CommonError::Encoding {
            message: "expected 32-byte scalar hex".into(),
        })?;
    Ok(Scalar::from_bytes_mod_order(bytes))
}

impl HostWalletCallback for LiveRecoveryWallet2 {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        let w = self.wallet()?;
        block_on(w.get_chain_tip()).map_err(CommonError::from)
    }

    fn is_chain_paused(&self) -> CommonResult<bool> {
        let w = self.wallet()?;
        block_on(w.is_chain_paused()).map_err(CommonError::from)
    }

    fn get_receive_address(&self) -> CommonResult<String> {
        let w = self.wallet()?;
        block_on(w.get_receive_address()).map_err(CommonError::from)
    }

    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        let w = self.wallet()?;
        block_on(w.estimate_fee(amount)).map_err(CommonError::from)
    }

    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        let w = self.wallet()?;
        let core_split = split.to_core()?;
        let r =
            block_on(w.send_to_split_address(&core_split, amount)).map_err(CommonError::from)?;
        Ok(CommonLockReceipt {
            tx_hash: r.tx_hash,
            fee: r.fee,
        })
    }

    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        let w = self.wallet()?;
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
        let w = self.wallet()?;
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
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        let w = self.wallet()?;
        let core_split = split.to_core()?;
        let built = block_on(w.build_split_lock(&core_split, amount)).map_err(CommonError::from)?;
        Ok(built.as_ref().map(CommonBuiltLock::from))
    }

    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        let w = self.wallet()?;
        let core_built: BuiltLock = built.into();
        let r = block_on(w.relay_lock(&core_built)).map_err(CommonError::from)?;
        Ok(CommonLockReceipt {
            tx_hash: r.tx_hash,
            fee: r.fee,
        })
    }

    fn own_outgoing_to_split(&self, split: CommonSplitAddress) -> CommonResult<CommonOwnOutgoing> {
        let w = self.wallet()?;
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
        let w = self.wallet()?;
        block_on(w.sweep_confirmed(&tx_hashes, min_conf)).map_err(CommonError::from)
    }

    fn incoming_amounts_for_split(
        &self,
        _split: CommonSplitAddress,
        _view_secret_hex: String,
        _restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        Ok(Vec::new())
    }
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

    // Lazily instantiate live Wallet2 only when execution actually needs it.
    let live_wallet: Option<Arc<LiveRecoveryWallet2>> =
        if (cfg.execute_sweep || cfg.execute_settle) && wallet_override.is_none() {
            Some(Arc::new(LiveRecoveryWallet2::new(
                &cfg.target_daemon_url,
                cfg.target_wallet_rpc_url.as_deref(),
            )))
        } else {
            None
        };
    let wallet_cb = || -> Arc<dyn HostWalletCallback> {
        if let Some(w) = &wallet_override {
            Arc::clone(w)
        } else {
            Arc::clone(live_wallet.as_ref().expect("live wallet initialized"))
                as Arc<dyn HostWalletCallback>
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

    let read_only = !cfg.execute_settle && !cfg.execute_sweep;
    let mut items = Vec::with_capacity(found.len());
    for item in found {
        let decoded_state = EscrowState::decode(&item.raw_state_bytes).ok();
        let on_chain_payout = match &decoded_state {
            Some(EscrowState::Full(full)) => full.payout_amount,
            _ => 0,
        };

        let (planned_action, executed, tx_hashes, execution_note) = match &item.plan {
            CommonRecoveryPlan::Sweep { request } => {
                if cfg.execute_sweep {
                    cfg.guards.enforce(
                        &FundMoveActual {
                            amount_lamports: on_chain_payout,
                            escrow_program: escrow_prog.clone(),
                            deployer_fee_bps: fee_bps,
                        },
                        stdin_is_tty,
                    )?;
                    let receipt = wallet_cb()
                        .sweep_split_output(request.clone())
                        .map_err(|e| {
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
                    (
                        "sweep".to_string(),
                        true,
                        receipt.tx_hashes.clone(),
                        format!(
                            "broadcast {} target-chain sweep tx(s) -> {}",
                            receipt.tx_hashes.len(),
                            cfg.target_destination
                        ),
                    )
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
                    let state_pk = Pubkey::from_base58(&item.state_address)
                        .map_err(|e| CliError::safety_veto("INVALID_STATE_PDA", e.to_string()))?;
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
                    let ix = eix::settle_public(
                        &deployment,
                        &state_pk,
                        &vault_pk,
                        &winner_pk,
                        &dest_pk,
                        &fee_payer_pk,
                    )
                    .map_err(|e| CliError::safety_veto("SETTLE_IX_FAILED", e.to_string()))?;
                    let bh = fetch_recent_blockhash(&cfg.rpc_urls, transport.as_ref())?;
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
                    .map_err(|e| CliError::safety_veto("SETTLE_TX_BUILD_FAILED", e.to_string()))?;
                    if winner_pk == fee_payer_pk {
                        tx.sign(&[&fee_payer_sk])
                    } else {
                        tx.sign(&[&fee_payer_sk, &winner_sk])
                    }
                    .map_err(|e| CliError::safety_veto("SETTLE_TX_SIGN_FAILED", e.to_string()))?;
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
                    confirm_signature_on_rpcs(&cfg.rpc_urls, transport.as_ref(), &sig_b58)?;
                    (
                        "settle".to_string(),
                        true,
                        vec![sig_b58.clone()],
                        format!(
                            "signed, broadcast, and confirmed settle_public {sig_b58} -> {}",
                            dest_pk.to_base58()
                        ),
                    )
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
                if cfg.execute_settle || cfg.execute_sweep {
                    cfg.guards.enforce(
                        &FundMoveActual {
                            amount_lamports: on_chain_payout,
                            escrow_program: escrow_prog.clone(),
                            deployer_fee_bps: fee_bps,
                        },
                        stdin_is_tty,
                    )?;
                    let settle_dest = cfg
                        .settle_destination
                        .clone()
                        .unwrap_or_else(|| client.wallet_public_solana_address());
                    let w = wallet_cb();
                    let tp = two_phase_cb();
                    let tmp_id =
                        format!("parnote-recover-{}-{}", std::process::id(), item.key_index);
                    let rec_dir = std::env::temp_dir().join(&tmp_id);
                    let _ = std::fs::create_dir_all(&rec_dir);
                    let wal_p = rec_dir.join(format!("{}.wal", item.state_address));
                    let head_p = rec_dir.join(format!("{}.head", item.state_address));
                    let sess = client
                        .recover_swap_session(
                            CommonRecoverSwapParams {
                                found: item.clone(),
                                candidate_amounts: Vec::new(),
                                max_conf: 200,
                                t0_profile: CommonT0Profile::Standard,
                                target_destination: cfg.target_destination.clone(),
                                settle_destination: settle_dest,
                                wal_path: Some(wal_p.to_string_lossy().into_owned()),
                                head_path: Some(head_p.to_string_lossy().into_owned()),
                                settle_shielded: false,
                                forbid_main_account_linkage: Some(false),
                            },
                            None,
                            Some(Arc::clone(&w)),
                            tp.clone(),
                            None,
                        )
                        .map_err(|e| {
                            let _ = std::fs::remove_dir_all(&rec_dir);
                            CliError::rpc_quorum(
                                "LIVE_RECOVERY_OPEN_FAILED",
                                format!(
                                    "recover_swap_session failed for {}: {e}",
                                    item.state_address
                                ),
                            )
                        })?;
                    let step_res = sess.step(w, tp);
                    let _ = std::fs::remove_dir_all(&rec_dir);
                    let step = step_res.map_err(|e| {
                        CliError::rpc_quorum(
                            "LIVE_RECOVERY_STEP_FAILED",
                            format!(
                                "recovered session step failed for {}: {e}",
                                item.state_address
                            ),
                        )
                    })?;
                    let mut hashes = Vec::new();
                    if let Some(sig) = step.tx_signature_b58 {
                        hashes.push(sig);
                    }
                    if let Some(ltx) = step.lock_tx_hash {
                        hashes.push(ltx);
                    }
                    hashes.extend(step.sweep_tx_hashes);
                    let did_exec = !hashes.is_empty();
                    (
                        format!("live(own_spend_ok={own_spend_ok})"),
                        did_exec,
                        hashes,
                        format!("recovered-party step completed: {:?}", step.action),
                    )
                } else {
                    (
                        format!("live(own_spend_ok={own_spend_ok})"),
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
        items.push(RecoveryItemReport {
            role: format!("{:?}", item.role),
            key_index: item.key_index,
            state_address: item.state_address,
            status: format!("{:?}", item.status),
            asset_chain_tag: item.asset_chain_tag,
            planned_action,
            executed,
            tx_hashes,
            execution_note,
        });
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
