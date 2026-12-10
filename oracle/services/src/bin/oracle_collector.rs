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
    path::{Path, PathBuf},
    process::ExitCode,
};

use parnote_oracle_services::{
    adapters::{AdapterMonitor, CuratedAdaptersFile},
    aggregator::{SolUsdInput, SolUsdSample},
    collector::{
        CollectorCycleConfig, LiveSolanaRpc, ever_observed_from_prev_snapshot, run_collector_cycle,
        validate_enable_asset,
    },
    indexer::zephyr_assets,
    rpc_auth::{RpcEndpoint, read_rpc_file},
    signer::{IsolatedOracleSigner, harden_signer_process, read_delegated_key_file_strict},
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
    let ep = RpcEndpoint::parse(url)?;
    let wire = ep.wire_url();
    let shown = ep.redacted();
    match env {
        OracleEnv::Prod => {
            if !wire.starts_with("https://") {
                return Err(format!(
                    "prod RPC URL '{shown}' must use https:// (plaintext http:// forbidden)"
                ));
            }
        }
        OracleEnv::Dev => {
            if !wire.starts_with("https://") && !wire.starts_with("http://") {
                return Err(format!(
                    "invalid RPC URL '{shown}' (expected https:// or http://)"
                ));
            }
        }
    }
    let _ = host_key(wire).map_err(|e| ep.scrub(&e))?;
    Ok(())
}

/// Loads the SOL/USD input from `--sol-usd-file` (or an empty input). Called by
/// `run_collector_cycle` only AFTER the RPC scan has completed (`C-P2-02`).
fn load_sol_usd_input(
    path: Option<&Path>,
    pyth_cluster: &str,
    finalized_slot: u64,
) -> Result<(SolUsdInput, BTreeMap<String, u64>), String> {
    let pyth_cluster = pyth_cluster.to_string();
    let Some(path) = path else {
        return Ok((
            SolUsdInput {
                feeds: Vec::new(),
                pyth_cluster,
                pyth_price_e8: None,
                pyth_slot: None,
                sol_usd_at_last_swap_e8: None,
                max_feed_age_s: 60,
                trade_time_sol_usd_by_slot: BTreeMap::new(),
            },
            BTreeMap::new(),
        ));
    };
    let raw = fs::read_to_string(path).map_err(|e| format!("reading sol-usd file: {e}"))?;
    if let Ok(structured) = serde_json::from_str::<CollectorSolUsdInputFile>(&raw) {
        let pyth_price_e8 = structured.pyth_price_e8.or_else(|| {
            structured
                .feeds
                .iter()
                .find(|s| s.source.eq_ignore_ascii_case("pyth"))
                .map(|s| s.price_e8)
        });
        return Ok((
            SolUsdInput {
                feeds: structured.feeds,
                pyth_cluster,
                pyth_price_e8,
                pyth_slot: structured.pyth_slot.or(Some(finalized_slot)),
                sol_usd_at_last_swap_e8: structured.sol_usd_at_last_swap_e8,
                max_feed_age_s: structured.max_feed_age_s.unwrap_or(60),
                trade_time_sol_usd_by_slot: structured.trade_time_sol_usd_by_slot,
            },
            structured.avg_7d_daily_volume_lamports,
        ));
    }
    let samples: Vec<SolUsdSample> =
        serde_json::from_str(&raw).map_err(|e| format!("parsing sol-usd samples: {e}"))?;
    let pyth_price_e8 = samples
        .iter()
        .find(|s| s.source.eq_ignore_ascii_case("pyth"))
        .map(|s| s.price_e8);
    Ok((
        SolUsdInput {
            feeds: samples,
            pyth_cluster,
            pyth_price_e8,
            pyth_slot: Some(finalized_slot),
            sol_usd_at_last_swap_e8: None,
            max_feed_age_s: 60,
            trade_time_sol_usd_by_slot: BTreeMap::new(),
        },
        BTreeMap::new(),
    ))
}

fn print_usage() {
    eprintln!(
        "usage: oracle-collector --env <dev|prod> --adapters-file <PATH> --monitor-state <PATH> \
         --delegated-key-file <PATH> --delegation-cert-file <PATH> --signer-state <PATH> \
         --out-dir <PATH> (--rpc <URL> ... | --rpc-file <PATH>) [--sol-usd-file <PATH>] \
         [--window-slots <N>] [--ttl-s <180..300>] [--min-payout-lamports <N>] \
         [--enable-asset <ASSET> ...] [--override-genesis <B58>] [--init-genesis]\n\
         Tracked assets: ZPH, ZRS, ZSD and ZYS by default; --enable-asset XMR adds the reserved \
         asset (repeating a default asset is a no-op, any other token is rejected). An asset with \
         no eligible bilateral-memo swap ever observed is published as UNINITIALIZED with null \
         prices, and as STALE once it had one but none in the 24h window.\n\
         --rpc-file <PATH>: one Solana RPC URL per line (blank and # comment lines skipped), read \
         in-process so keyed URLs never reach argv; added to any --rpc URLs. A URL may end with \
         #bearer=<token>: the fragment is never sent and the token travels only as an \
         Authorization: Bearer header. --delegated-key-file must be mode 0400 or 0600."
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
    let mut enabled_assets: BTreeSet<String> = zephyr_assets();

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
            "--rpc-file" => {
                let path = match next_val("--rpc-file", i) {
                    Ok(v) => PathBuf::from(v),
                    Err(c) => return c,
                };
                match read_rpc_file(&path) {
                    Ok(urls) => rpc_urls.extend(urls),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                }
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
                        if let Err(e) = validate_enable_asset(&v) {
                            eprintln!("error: --enable-asset: {e}");
                            return ExitCode::from(2);
                        }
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
        eprintln!("error: at least 2 distinct-host RPC URLs are required (--rpc or --rpc-file)");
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

    // N-O6: no pre-scan clock read. `run_collector_cycle` stamps `timestamp` and
    // `expires_at` after the RPC scan, immediately before `build_snapshot_payload`.

    let rpc_clients: Vec<LiveSolanaRpc> = match rpc_urls
        .iter()
        .map(|u| LiveSolanaRpc::new(u))
        .collect::<Result<_, _>>()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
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
        OracleEnv::Dev => "devnet",
        OracleEnv::Prod => "mainnet-beta",
    };
    // Pre-scan read: validates the file and loads the slow-moving 7-day volume
    // statistics. The SOL/USD quotes themselves are re-read post-scan below.
    let (sol_usd, avg_7d) =
        match load_sol_usd_input(sol_usd_file.as_deref(), pyth_cluster, finalized_slot) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        };
    // C-P2-02: the cycle invokes this only after the full RPC scan completes,
    // right before stamping the post-scan timestamp.
    let sol_usd_source = || -> Result<SolUsdInput, String> {
        load_sol_usd_input(sol_usd_file.as_deref(), pyth_cluster, finalized_slot).map(|(s, _)| s)
    };

    let tracked_assets: Vec<String> = enabled_assets.iter().cloned().collect();
    // Section 9.5 item 6: an asset is `UNINITIALIZED` until its first eligible
    // bilateral-memo swap. The "ever observed" set is carried forward from the
    // hash-chained predecessor in `--out-dir` (untrusted unless its payload hash
    // equals the signer's chain head); swaps in the current window are added by
    // the aggregator itself.
    let prev_snapshot_raw = signer
        .next_sequence()
        .checked_sub(1)
        .filter(|&prev_seq| prev_seq >= 1)
        .and_then(|prev_seq| {
            fs::read_to_string(out_dir.join(format!("snapshot_{prev_seq}.json"))).ok()
        });
    let ever_observed_assets = ever_observed_from_prev_snapshot(
        prev_snapshot_raw.as_deref(),
        signer.prev_snapshot_sha256(),
    );
    let rpc_refs: Vec<&dyn StandardSolanaRpc> = rpc_clients
        .iter()
        .map(|c| c as &dyn StandardSolanaRpc)
        .collect();

    let cfg = CollectorCycleConfig {
        env,
        expected_genesis_hash: &genesis,
        window_start_slot,
        finalized_slot,
        timestamp: None,
        sign_now_utc: None,
        clock: None,
        ttl_s,
        min_payout_lamports,
        adapters_file: &adapters,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &tracked_assets,
        enabled_assets: &enabled_assets,
        ever_observed_assets: &ever_observed_assets,
        sol_usd: &sol_usd,
        sol_usd_source: Some(&sol_usd_source),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rpc_url_accepts_bearer_fragment_and_never_echoes_secrets() {
        assert!(
            validate_rpc_url(
                "https://sol-dev.parnote.org/a#bearer=secret-tok",
                OracleEnv::Prod
            )
            .is_ok()
        );
        let e = validate_rpc_url(
            "http://sol.example.net/a?api-key=k1#bearer=secret-tok",
            OracleEnv::Prod,
        )
        .expect_err("prod http");
        assert!(!e.contains("secret-tok") && !e.contains("api-key"), "{e}");
        let e = validate_rpc_url("https://sol.example.net/a#token=secret-tok", OracleEnv::Dev)
            .expect_err("bad fragment");
        assert!(!e.contains("secret-tok"), "{e}");
    }

    #[test]
    fn sol_usd_loader_rereads_file_for_post_scan_fetch() {
        let dir = std::env::temp_dir().join(format!("parnote-solusd-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        let f = dir.join("sol-usd.json");
        fs::write(
            &f,
            r#"{"feeds":[],"pyth_price_e8":100,"max_feed_age_s":30}"#,
        )
        .expect("w");
        let (a, _) = load_sol_usd_input(Some(&f), "devnet", 7).expect("load");
        assert_eq!(a.pyth_price_e8, Some(100));
        assert_eq!(a.pyth_slot, Some(7));
        fs::write(
            &f,
            r#"{"feeds":[],"pyth_price_e8":200,"max_feed_age_s":30}"#,
        )
        .expect("w");
        let (b, _) = load_sol_usd_input(Some(&f), "devnet", 7).expect("reload");
        assert_eq!(b.pyth_price_e8, Some(200));
        let (none, avg) = load_sol_usd_input(None, "devnet", 7).expect("none");
        assert!(none.feeds.is_empty() && avg.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
