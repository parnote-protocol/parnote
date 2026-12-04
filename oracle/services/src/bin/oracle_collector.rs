// SPDX-License-Identifier: AGPL-3.0-or-later
//! Live `oracle-collector` orchestrator binary (`O-02`, `M3-P1-03`).
//!
//! Wires `>= 2` distinct-host standard Solana JSON-RPC endpoints ->
//! `AdapterMonitor` -> raw `getTransaction` decoder + `index_window_with_assets` ->
//! deterministic integer-only `build_snapshot_payload` -> `IsolatedOracleSigner` ->
//! atomic verified snapshot file in `--out-dir`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    process::ExitCode,
};

use parnote_oracle_services::{
    adapters::{AdapterMonitor, CuratedAdaptersFile},
    aggregator::{SolUsdInput, SolUsdSample},
    collector::{CollectorCycleConfig, LiveSolanaRpc, run_collector_cycle},
    signer::{
        IsolatedOracleSigner, current_utc_seconds, harden_signer_process,
        read_delegated_key_file_strict,
    },
};
use parnote_oracle_verify::{
    jcs::parse_integer_json,
    replay::StandardSolanaRpc,
    snapshot::{DEVNET_GENESIS_HASH, MAINNET_GENESIS_HASH, OracleEnv},
    solana_tx::host_key,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct CollectorSolUsdInputFile {
    #[serde(default)]
    feeds: Vec<SolUsdSample>,
    pyth_slot: Option<u64>,
    pyth_price_e8: Option<u64>,
    sol_usd_at_last_swap_e8: Option<u64>,
    max_feed_age_s: Option<i64>,
    #[serde(default)]
    trade_time_sol_usd_by_slot: BTreeMap<u64, u64>,
    #[serde(default)]
    avg_7d_daily_volume_lamports: BTreeMap<String, u64>,
}

fn validate_rpc_url(url: &str, env: OracleEnv) -> Result<(), String> {
    let trimmed = url.trim();
    match env {
        OracleEnv::Prod => {
            if !trimmed.starts_with("https://") {
                return Err(format!(
                    "prod --rpc URL '{trimmed}' must use https:// (plaintext http:// forbidden)"
                ));
            }
        }
        OracleEnv::Dev => {
            if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
                return Err(format!(
                    "invalid --rpc URL '{trimmed}' (expected https:// or http://)"
                ));
            }
        }
    }
    let _ = host_key(trimmed)?;
    Ok(())
}

fn print_usage() {
    eprintln!(
        "usage: oracle-collector --env <dev|prod> --adapters-file <PATH> --monitor-state <PATH> \
         --delegated-key-file <PATH> --delegation-cert-file <PATH> --signer-state <PATH> \
         --out-dir <PATH> --rpc <URL1> --rpc <URL2> [--sol-usd-file <PATH>] \
         [--window-slots <N>] [--ttl-s <180..300>] [--min-payout-lamports <N>] \
         [--override-genesis <B58>] [--init-genesis]"
    );
}

fn main() -> ExitCode {
    if let Err(e) = harden_signer_process() {
        eprintln!("fatal: process hardening failed: {e}");
        return ExitCode::from(1);
    }

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let mut env: Option<OracleEnv> = None;
    let mut adapters_file: Option<PathBuf> = None;
    let mut monitor_state: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut cert_file: Option<PathBuf> = None;
    let mut signer_state: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut sol_usd_file: Option<PathBuf> = None;
    let mut rpc_urls: Vec<String> = Vec::new();
    let mut window_slots: u64 = 216_000;
    let mut ttl_s: i64 = 240;
    let mut min_payout_lamports: u64 = 500_000_000;
    let mut override_genesis: Option<String> = None;
    let mut allow_genesis_init = false;
    let mut enabled_assets: BTreeSet<String> = BTreeSet::from(["ZPH".to_string()]);

    let mut i = 1usize;
    while i < args.len() {
        let next_val = |flag: &str, idx: usize| -> Result<String, ExitCode> {
            args.get(idx + 1).cloned().ok_or_else(|| {
                eprintln!("error: {flag} requires a value");
                ExitCode::from(2)
            })
        };
        match args[i].as_str() {
            "--env" => {
                let v = match next_val("--env", i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                env = match v.as_str() {
                    "dev" => Some(OracleEnv::Dev),
                    "prod" => Some(OracleEnv::Prod),
                    other => {
                        eprintln!("error: invalid --env '{other}'");
                        return ExitCode::from(2);
                    }
                };
                i += 2;
            }
            "--adapters-file" => {
                adapters_file = match next_val("--adapters-file", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--monitor-state" => {
                monitor_state = match next_val("--monitor-state", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--delegated-key-file" => {
                key_file = match next_val("--delegated-key-file", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--delegation-cert-file" => {
                cert_file = match next_val("--delegation-cert-file", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--signer-state" => {
                signer_state = match next_val("--signer-state", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--out-dir" => {
                out_dir = match next_val("--out-dir", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--sol-usd-file" => {
                sol_usd_file = match next_val("--sol-usd-file", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--rpc" => {
                match next_val("--rpc", i) {
                    Ok(v) => rpc_urls.push(v),
                    Err(c) => return c,
                }
                i += 2;
            }
            "--enable-asset" => {
                match next_val("--enable-asset", i) {
                    Ok(v) => {
                        enabled_assets.insert(v);
                    }
                    Err(c) => return c,
                }
                i += 2;
            }
            "--window-slots" => {
                let v = match next_val("--window-slots", i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                match v.parse::<u64>() {
                    Ok(n) => window_slots = n,
                    Err(_) => {
                        eprintln!("error: invalid --window-slots '{v}'");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--ttl-s" => {
                let v = match next_val("--ttl-s", i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                match v.parse::<i64>() {
                    Ok(n) => ttl_s = n,
                    Err(_) => {
                        eprintln!("error: invalid --ttl-s '{v}'");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--min-payout-lamports" => {
                let v = match next_val("--min-payout-lamports", i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                match v.parse::<u64>() {
                    Ok(n) => min_payout_lamports = n,
                    Err(_) => {
                        eprintln!("error: invalid --min-payout-lamports '{v}'");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--override-genesis" => {
                override_genesis = match next_val("--override-genesis", i) {
                    Ok(v) => Some(v),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--init-genesis" => {
                allow_genesis_init = true;
                i += 1;
            }
            other => {
                eprintln!("error: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    let (
        Some(env),
        Some(adapters_path),
        Some(monitor_path),
        Some(key_path),
        Some(cert_path),
        Some(signer_state_path),
        Some(out_dir),
    ) = (
        env,
        adapters_file,
        monitor_state,
        key_file,
        cert_file,
        signer_state,
        out_dir,
    )
    else {
        eprintln!("error: missing required flags (run with --help)");
        return ExitCode::from(2);
    };

    if rpc_urls.len() < 2 {
        eprintln!("error: at least 2 distinct-host --rpc URLs are required");
        return ExitCode::from(2);
    }
    for url in &rpc_urls {
        if let Err(e) = validate_rpc_url(url, env) {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    }

    let genesis = override_genesis.unwrap_or_else(|| match env {
        OracleEnv::Dev => DEVNET_GENESIS_HASH.to_string(),
        OracleEnv::Prod => MAINNET_GENESIS_HASH.to_string(),
    });

    let adapters_raw = match fs::read_to_string(&adapters_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading adapters file: {e}");
            return ExitCode::from(1);
        }
    };
    let adapters: CuratedAdaptersFile = match serde_json::from_str(&adapters_raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error parsing adapters file: {e}");
            return ExitCode::from(1);
        }
    };

    let mut monitor = match AdapterMonitor::open_persistent(monitor_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error opening monitor state: {e}");
            return ExitCode::from(1);
        }
    };

    let sk = match read_delegated_key_file_strict(&key_path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error reading delegated key: {e}");
            return ExitCode::from(1);
        }
    };
    let cert_raw = match fs::read_to_string(&cert_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading delegation cert: {e}");
            return ExitCode::from(1);
        }
    };
    let cert = match parse_integer_json(&cert_raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error parsing delegation cert: {e}");
            return ExitCode::from(1);
        }
    };

    let mut signer = match IsolatedOracleSigner::open_persistent(
        sk,
        cert,
        env,
        genesis.clone(),
        signer_state_path,
        allow_genesis_init,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error opening isolated signer: {e}");
            return ExitCode::from(1);
        }
    };

    let now_utc = match current_utc_seconds() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error reading clock: {e}");
            return ExitCode::from(1);
        }
    };

    let rpc_clients: Vec<LiveSolanaRpc> = rpc_urls.into_iter().map(LiveSolanaRpc::new).collect();
    let mut finalized_slot = u64::MAX;
    for client in &rpc_clients {
        match client.get_finalized_slot() {
            Ok(s) => finalized_slot = finalized_slot.min(s),
            Err(e) => {
                eprintln!("error querying finalized slot: {e}");
                return ExitCode::from(1);
            }
        }
    }
    let window_start_slot = finalized_slot.saturating_sub(window_slots);

    let pyth_cluster = match env {
        OracleEnv::Dev => "devnet".to_string(),
        OracleEnv::Prod => "mainnet-beta".to_string(),
    };
    let mut avg_7d: BTreeMap<String, u64> = BTreeMap::new();
    let sol_usd = if let Some(path) = sol_usd_file {
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error reading sol-usd file: {e}");
                return ExitCode::from(1);
            }
        };
        if let Ok(structured) = serde_json::from_str::<CollectorSolUsdInputFile>(&raw) {
            avg_7d = structured.avg_7d_daily_volume_lamports;
            let pyth_price_e8 = structured.pyth_price_e8.or_else(|| {
                structured
                    .feeds
                    .iter()
                    .find(|s| s.source.eq_ignore_ascii_case("pyth"))
                    .map(|s| s.price_e8)
            });
            SolUsdInput {
                feeds: structured.feeds,
                pyth_cluster,
                pyth_price_e8,
                pyth_slot: structured.pyth_slot.or(Some(finalized_slot)),
                sol_usd_at_last_swap_e8: structured.sol_usd_at_last_swap_e8,
                max_feed_age_s: structured.max_feed_age_s.unwrap_or(60),
                trade_time_sol_usd_by_slot: structured.trade_time_sol_usd_by_slot,
            }
        } else {
            let samples: Vec<SolUsdSample> = match serde_json::from_str(&raw) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error parsing sol-usd samples: {e}");
                    return ExitCode::from(1);
                }
            };
            let pyth_price_e8 = samples
                .iter()
                .find(|s| s.source.eq_ignore_ascii_case("pyth"))
                .map(|s| s.price_e8);
            SolUsdInput {
                feeds: samples,
                pyth_cluster,
                pyth_price_e8,
                pyth_slot: Some(finalized_slot),
                sol_usd_at_last_swap_e8: None,
                max_feed_age_s: 60,
                trade_time_sol_usd_by_slot: BTreeMap::new(),
            }
        }
    } else {
        SolUsdInput {
            feeds: Vec::new(),
            pyth_cluster,
            pyth_price_e8: None,
            pyth_slot: None,
            sol_usd_at_last_swap_e8: None,
            max_feed_age_s: 60,
            trade_time_sol_usd_by_slot: BTreeMap::new(),
        }
    };

    let tracked_assets: Vec<String> = enabled_assets.iter().cloned().collect();
    let rpc_refs: Vec<&dyn StandardSolanaRpc> = rpc_clients
        .iter()
        .map(|c| c as &dyn StandardSolanaRpc)
        .collect();

    let cfg = CollectorCycleConfig {
        env,
        expected_genesis_hash: &genesis,
        window_start_slot,
        finalized_slot,
        timestamp: now_utc,
        sign_now_utc: None,
        ttl_s,
        min_payout_lamports,
        adapters_file: &adapters,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &tracked_assets,
        enabled_assets: &enabled_assets,
        ever_observed_assets: &enabled_assets,
        sol_usd: &sol_usd,
    };

    match run_collector_cycle(&rpc_refs, &mut monitor, &mut signer, &cfg, Some(&out_dir)) {
        Ok(out) => {
            eprintln!(
                "oracle-collector: published sequence={} claims={} payload_sha256={}",
                out.sequence, out.bilateral_claims_count, out.payload_sha256
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error running collector cycle: {e}");
            ExitCode::from(1)
        }
    }
}
