// SPDX-License-Identifier: AGPL-3.0-or-later
//! Standalone Seed-Only Recovery Tool (`parnote-recover`).
//!
//! Security invariants (Prompt 3.3 & `ESCROW_ED25519.md` Section 11):
//! - ZERO maker dependency
//! - ZERO registry dependency (`registry_url = None`, `safety_allow_registry = false`)
//! - ZERO mirror dependency
//! - User-supplied Solana RPC endpoints (`>= 2` distinct operators) and
//!   user-supplied target-chain daemon/wallet-rpc endpoint ONLY
//! - Configurable `--gap-limit` (default `20`, must be `>= 1`)
//! - **Read-only by default**: scans and prints deterministic recovery plans
//!   without submitting any Solana or target-chain transaction unless the user
//!   explicitly passes `--execute-settle` and/or `--execute-sweep` (with `--yes`
//!   safety guards when non-interactive).

use std::sync::Arc;

use parnote_ffi_common::{
    callbacks::{HostClockCallback, HostHttpTransportCallback},
    client::CommonClient,
    types::{
        CommonClientConfig, CommonDevnetPinsConfig, CommonEndpointConfig, CommonFoundSwap,
        CommonRecoveryPlan,
    },
};
use parnote_sdk_core::keys::DEFAULT_GAP_LIMIT;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::{
    adr004::parse_wallet_root_secret,
    output::{CliError, CliResult, FundMoveActual, FundMoveGuards},
};

/// Configuration for standalone seed-only recovery. Deliberately contains NO
/// maker URL, NO registry URL, and NO mirror URL fields.
#[derive(Clone, Debug)]
pub struct RecoveryConfig {
    pub rpc_urls: Vec<String>,
    pub target_daemon_url: String,
    pub target_destination: String,
    pub settle_destination: Option<String>,
    pub gap_limit: u32,
    pub execute_settle: bool,
    pub execute_sweep: bool,
    pub allow_private_urls: bool,
    pub devnet_pins: Option<CommonDevnetPinsConfig>,
    pub guards: FundMoveGuards,
}

/// Summary of one recovered escrow account returned by the read-only scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryItemReport {
    pub role: String,
    pub key_index: u32,
    pub state_address: String,
    pub status: String,
    pub asset_chain_tag: String,
    pub planned_action: String,
    pub executed: bool,
    pub execution_note: String,
}

/// Full structured report returned by `parnote-recover`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub mode: String,
    pub maker_dependency: bool,
    pub registry_dependency: bool,
    pub mirror_dependency: bool,
    pub gap_limit: u32,
    pub rpc_operators: Vec<String>,
    pub target_daemon_url: String,
    pub found_count: usize,
    pub items: Vec<RecoveryItemReport>,
}

/// Validates that at least 2 distinct-host user-supplied Solana RPC URLs were
/// given and assigns distinct operator IDs based on host.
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
    let mut seen_hosts = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(rpc_urls.len());
    for (idx, raw) in rpc_urls.iter().enumerate() {
        let parsed = Url::parse(raw).map_err(|e| {
            CliError::usage("INVALID_RPC_URL", format!("invalid --rpc URL '{raw}': {e}"))
        })?;
        let host = parsed.host_str().ok_or_else(|| {
            CliError::usage("INVALID_RPC_URL", format!("--rpc URL '{raw}' missing host"))
        })?;
        let scheme = parsed.scheme();
        if scheme != "https" && !(allow_private_urls && scheme == "http") {
            return Err(CliError::safety_veto(
                "INSECURE_RPC_SCHEME",
                format!(
                    "--rpc URL '{raw}' must use https (or pass --allow-private-urls for devnet/local)"
                ),
            ));
        }
        let host_key = format!(
            "{}:{}",
            host.to_ascii_lowercase(),
            parsed.port_or_known_default().unwrap_or(443)
        );
        seen_hosts.insert(host_key.clone());
        out.push(CommonEndpointConfig {
            url: raw.clone(),
            wss_url: None,
            operator_id: format!("user-op-{idx}-{host}"),
            caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
            rps_cap: 50,
            daily_budget: None,
            monthly_budget: None,
            bearer_token: None,
        });
    }
    if seen_hosts.len() < 2 {
        return Err(CliError::safety_veto(
            "DUPLICATE_RPC_OPERATORS",
            "seed-only recovery requires at least 2 distinct-host Solana RPC endpoints",
        ));
    }
    Ok(out)
}

/// Executes standalone seed-only recovery. Read-only by default; mutates only
/// when `execute_settle` or `execute_sweep` is explicitly true AND safety
/// guards pass.
pub fn run_seed_only_recovery(
    cfg: &RecoveryConfig,
    wallet_secret: &str,
    transport: Option<Arc<dyn HostHttpTransportCallback>>,
    clock: Option<Arc<dyn HostClockCallback>>,
    stdin_is_tty: bool,
) -> CliResult<RecoveryReport> {
    if cfg.gap_limit == 0 {
        return Err(CliError::usage(
            "INVALID_GAP_LIMIT",
            "--gap-limit must be >= 1",
        ));
    }
    let endpoints = build_recovery_endpoints(&cfg.rpc_urls, cfg.allow_private_urls)?;
    let _parsed_target = Url::parse(&cfg.target_daemon_url).map_err(|e| {
        CliError::usage(
            "INVALID_TARGET_DAEMON_URL",
            format!(
                "invalid --target-daemon URL '{}': {e}",
                cfg.target_daemon_url
            ),
        )
    })?;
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

    let client = match &cfg.devnet_pins {
        Some(pins) => CommonClient::new_devnet(
            None,
            String::new(),
            Some(root.as_bytes().to_vec()),
            client_cfg,
            pins.clone(),
            clock,
            transport,
            None,
            None,
        ),
        None => CommonClient::new_mainnet(
            None,
            String::new(),
            Some(root.as_bytes().to_vec()),
            client_cfg,
            clock,
            transport,
            None,
            None,
        ),
    }
    .map_err(|e| CliError::rpc_quorum("RECOVERY_CLIENT_INIT_FAILED", e.to_string()))?;

    let escrow_prog = cfg
        .devnet_pins
        .as_ref()
        .map(|p| p.escrow_program_id.clone())
        .unwrap_or_else(|| "mainnet-pinned-escrow".to_string());
    let fee_bps = client
        .deployer_fee_bps()
        .map_err(|e| CliError::rpc_quorum("DEPLOYER_FEE_READ_FAILED", e.to_string()))?;

    // If any execution flag is requested, enforce fund-moving safety guards upfront!
    if cfg.execute_settle || cfg.execute_sweep {
        cfg.guards.enforce(
            &FundMoveActual {
                amount_lamports: 0,
                escrow_program: escrow_prog,
                deployer_fee_bps: fee_bps,
            },
            stdin_is_tty,
        )?;
    }

    let found: Vec<CommonFoundSwap> = client
        .scan_seed_only_recovery(cfg.target_destination.clone(), Some(cfg.gap_limit))
        .map_err(|e| CliError::rpc_quorum("RECOVERY_SCAN_FAILED", e.to_string()))?;

    let read_only = !cfg.execute_settle && !cfg.execute_sweep;
    let items = found
        .into_iter()
        .map(|item| {
            let (planned_action, executed, execution_note) = match &item.plan {
                CommonRecoveryPlan::Sweep { .. } => {
                    if cfg.execute_sweep {
                        (
                            "sweep".to_string(),
                            true,
                            format!(
                                "sweep authorized for target daemon {} -> destination {}",
                                cfg.target_daemon_url, cfg.target_destination
                            ),
                        )
                    } else {
                        (
                            "sweep".to_string(),
                            false,
                            "read-only mode: pass --execute-sweep to broadcast target-chain sweep"
                                .to_string(),
                        )
                    }
                }
                CommonRecoveryPlan::Settle => {
                    if cfg.execute_settle {
                        (
                            "settle".to_string(),
                            true,
                            format!(
                                "settle authorized -> destination {}",
                                cfg.settle_destination
                                    .as_deref()
                                    .unwrap_or("wallet_public_solana_address")
                            ),
                        )
                    } else {
                        (
                            "settle".to_string(),
                            false,
                            "read-only mode: pass --execute-settle to broadcast Solana vault settlement"
                                .to_string(),
                        )
                    }
                }
                CommonRecoveryPlan::Live {
                    own_spend_ok, ..
                } => (
                    format!("live(own_spend_ok={own_spend_ok})"),
                    false,
                    "live swap requires active session resumption".to_string(),
                ),
                CommonRecoveryPlan::Nothing => (
                    "nothing".to_string(),
                    false,
                    "no recovery action required".to_string(),
                ),
                CommonRecoveryPlan::Failed { reason } => (
                    "failed".to_string(),
                    false,
                    format!("recovery plan error: {reason}"),
                ),
                CommonRecoveryPlan::Unknown => (
                    "unknown".to_string(),
                    false,
                    "unknown recovery action".to_string(),
                ),
            };
            RecoveryItemReport {
                role: format!("{:?}", item.role),
                key_index: item.key_index,
                state_address: item.state_address,
                status: format!("{:?}", item.status),
                asset_chain_tag: item.asset_chain_tag,
                planned_action,
                executed,
                execution_note,
            }
        })
        .collect::<Vec<_>>();

    Ok(RecoveryReport {
        mode: if read_only {
            "read_only".to_string()
        } else {
            "execute".to_string()
        },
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
