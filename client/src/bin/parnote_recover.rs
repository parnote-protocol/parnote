// SPDX-License-Identifier: AGPL-3.0-or-later
//! `parnote-recover`: Standalone seed-only escrow recovery tool.
//!
//! ZERO maker dependency, ZERO registry dependency, ZERO mirror dependency.
//! Connects strictly to user-supplied Solana RPC (`>= 2` distinct operators)
//! and target-chain daemon endpoints, read-only by default.

use std::{path::PathBuf, process::ExitCode};

use clap::Parser;
use parnote_cli::{
    hygiene::{
        SecretSource, WalletDirLock, harden_process, reject_forbidden_cli_args,
        reject_forbidden_env_vars, stdin_is_tty,
    },
    output::{CliError, CliExitCode, CliResult, FundMoveGuards, ok_json_envelope},
    recover::{RecoveryConfig, default_gap_limit, recovery_report_json, run_seed_only_recovery},
};
use serde_json::Value;

#[derive(Parser, Debug)]
#[command(
    name = "parnote-recover",
    version,
    about = "Standalone seed-only recovery tool (zero maker, zero registry, zero mirror dependency; read-only by default)"
)]
struct RecoverCli {
    /// Emit machine-readable JSON output envelope.
    #[arg(long)]
    json: bool,

    /// Optional wallet directory locked with advisory flock(LOCK_EX|LOCK_NB).
    #[arg(long)]
    wallet_dir: Option<PathBuf>,

    /// Read wallet secret from a 0600 owner-only regular file (never symlink).
    #[arg(long)]
    secret_file: Option<PathBuf>,

    /// Read wallet secret from an inherited file descriptor.
    #[arg(long)]
    secret_fd: Option<i32>,

    /// Read wallet secret from stdin.
    #[arg(long)]
    secret_stdin: bool,

    /// User-supplied Solana RPC URLs (must specify at least 2 distinct-host operators).
    #[arg(long = "rpc", required = true)]
    rpc_urls: Vec<String>,

    /// User-supplied target-chain daemon / wallet-rpc URL.
    #[arg(long)]
    target_daemon: String,

    /// Target-chain sweep destination address.
    #[arg(long)]
    target_destination: String,

    /// Optional Solana settlement destination address.
    #[arg(long)]
    settle_destination: Option<String>,

    /// Consecutive unused swap key indices scanned per role (default 20).
    #[arg(long, default_value_t = default_gap_limit())]
    gap_limit: u32,

    /// Allow private/loopback HTTP RPC URLs (devnet/local testing only).
    #[arg(long)]
    allow_private_urls: bool,

    /// Explicitly authorize Solana vault settlement transactions (read-only if omitted).
    #[arg(long)]
    execute_settle: bool,

    /// Explicitly authorize target-chain sweep transactions (read-only if omitted).
    #[arg(long)]
    execute_sweep: bool,

    /// Non-interactive confirmation flag when --execute-settle or --execute-sweep is set.
    #[arg(long)]
    yes: bool,
    #[arg(long)]
    max_amount: Option<u64>,
    #[arg(long)]
    expected_escrow_program: Option<String>,
    #[arg(long)]
    expected_deployer_fee_bps: Option<u16>,
}

fn main() -> ExitCode {
    let want_json = std::env::args().any(|a| a == "--json");
    match run() {
        Ok((payload, json_mode)) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&ok_json_envelope("seed_only_recovery", payload))
                        .unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
                );
            }
            CliExitCode::Ok.to_exit_code()
        }
        Err(err) => {
            if want_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&err.to_json_envelope())
                        .unwrap_or_else(|_| "{}".into())
                );
            } else {
                eprintln!("error: {err}");
            }
            err.exit_code.to_exit_code()
        }
    }
}

fn run() -> CliResult<(Value, bool)> {
    let _hardening = harden_process()?;
    reject_forbidden_cli_args(std::env::args_os())?;
    reject_forbidden_env_vars(std::env::vars_os())?;

    let cli =
        RecoverCli::try_parse().map_err(|e| CliError::usage("CLI_PARSE_ERROR", e.to_string()))?;

    let _lock = match &cli.wallet_dir {
        Some(dir) => Some(WalletDirLock::acquire(dir)?),
        None => None,
    };

    let source = SecretSource::from_flags(cli.secret_file, cli.secret_fd, cli.secret_stdin)?;
    let wallet_secret =
        source.read_secret("Enter Parnote 24-word mnemonic or 64-byte root hex: ")?;

    let cfg = RecoveryConfig {
        rpc_urls: cli.rpc_urls,
        target_daemon_url: cli.target_daemon,
        target_destination: cli.target_destination,
        settle_destination: cli.settle_destination,
        gap_limit: cli.gap_limit,
        execute_settle: cli.execute_settle,
        execute_sweep: cli.execute_sweep,
        allow_private_urls: cli.allow_private_urls,
        devnet_pins: None,
        guards: FundMoveGuards {
            yes: cli.yes,
            max_amount: cli.max_amount,
            expected_escrow_program: cli.expected_escrow_program,
            expected_deployer_fee_bps: cli.expected_deployer_fee_bps,
        },
    };

    let report = run_seed_only_recovery(&cfg, &wallet_secret, None, None, stdin_is_tty())?;
    Ok((recovery_report_json(&report), cli.json))
}
