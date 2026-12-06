// SPDX-License-Identifier: AGPL-3.0-or-later
//! `parnote-recover`: Standalone seed-only escrow recovery tool.
//!
//! ZERO maker dependency, ZERO registry dependency, ZERO mirror dependency.
//! Connects strictly to user-supplied Solana RPC (`>= 2` distinct operators)
//! and target-chain daemon endpoints, read-only by default.

use std::{fs, path::PathBuf, process::ExitCode};

use clap::{Parser, ValueEnum, error::ErrorKind};
use parnote_cli::{
    hygiene::{
        SecretSource, harden_process, reject_forbidden_cli_args, reject_forbidden_env_vars,
        stdin_is_tty,
    },
    output::{CliError, CliExitCode, CliResult, FundMoveGuards, ok_json_envelope},
    recover::{
        RecoveryCluster, RecoveryConfig, default_gap_limit, recovery_report_json,
        run_seed_only_recovery,
    },
};
use parnote_ffi_common::types::CommonDevnetPinsConfig;
use serde::Deserialize;
use serde_json::Value;

#[derive(ValueEnum, Clone, Copy, Debug)]
enum ClusterArg {
    Devnet,
    Mainnet,
}

#[derive(Deserialize)]
struct DevnetPinsFile {
    pool_program_id: String,
    pool_elf_len: u32,
    pool_elf_sha256_hex: String,
    escrow_program_id: String,
    escrow_elf_len: u32,
    escrow_elf_sha256_hex: String,
    deployer_fee_bps: u16,
    deployer_fee_recipient: String,
}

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

    /// Target Solana cluster (`devnet` requires --devnet-pins; `mainnet` fails closed until Phase 5 pins).
    #[arg(long, value_enum, default_value_t = ClusterArg::Devnet)]
    cluster: ClusterArg,

    /// Path to JSON file containing devnet program IDs, ELF lengths, SHA-256 digests, and fee pins.
    #[arg(long)]
    devnet_pins: Option<PathBuf>,

    /// Optional wallet directory locked with advisory flock(LOCK_EX|LOCK_NB) and mode 0700.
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

    /// User-supplied Solana RPC URLs (must specify at least 2 distinct registrable-host operators).
    #[arg(long = "rpc", required = true)]
    rpc_urls: Vec<String>,

    /// User-supplied target-chain daemon URL.
    #[arg(long)]
    target_daemon: String,

    /// Optional secondary independent target-chain daemon URL for dual-daemon verification
    /// (required whenever --execute-sweep is set unless --unsafe-single-target-daemon is passed).
    #[arg(long)]
    second_target_daemon: Option<String>,

    /// Explicit opt-in allowing --execute-sweep with a single target daemon.
    #[arg(long)]
    unsafe_single_target_daemon: bool,

    /// Optional user-supplied primary target-chain wallet-rpc URL.
    #[arg(long)]
    target_wallet_rpc: Option<String>,

    /// Dedicated ephemeral zephyr-wallet-rpc URL strictly disjoint from --target-wallet-rpc
    /// and --target-daemon (required when --execute-sweep or live recovery is invoked).
    #[arg(long)]
    ephemeral_wallet_rpc: Option<String>,

    /// Target-chain sweep destination address.
    #[arg(long)]
    target_destination: String,

    /// Optional Solana settlement destination address.
    #[arg(long)]
    settle_destination: Option<String>,

    /// Consecutive unused swap key indices scanned per role (default 20).
    #[arg(long, default_value_t = default_gap_limit())]
    gap_limit: u32,

    /// Allow loopback/RFC 1918/.onion HTTP RPC URLs (devnet/local testing only).
    #[arg(long)]
    allow_private_urls: bool,

    /// Explicitly authorize Solana vault settlement transactions (read-only if omitted).
    #[arg(long)]
    execute_settle: bool,

    /// Explicitly authorize target-chain sweep transactions (read-only if omitted).
    #[arg(long)]
    execute_sweep: bool,

    /// Drive live recovered-party sessions in a bounded wait/step loop while preserving
    /// durable recovery WALs inside <wallet-dir>/recovery_wals/.
    #[arg(long)]
    follow: bool,

    /// Deadline in seconds for --follow (0 = single step). Default: claim_window + 120 s
    /// (at least 1920 s) for recovered Ready plans so the fresh claim_window + 60 s refund
    /// timer completes, 300 s otherwise. The refunding party's Ready default is capped at
    /// t2 - 900 - now (never below 300 s); an explicit value is used as given.
    #[arg(long)]
    max_wait_secs: Option<u64>,

    /// Timeout in seconds for finalized quorum polling on Solana settlement transactions.
    #[arg(long, default_value_t = 45)]
    confirm_timeout_secs: u64,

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

enum RecoverOutcome {
    Output(Value, bool, bool),
    PrintedExitOk,
}

fn main() -> ExitCode {
    // C-03: Harden process as the VERY FIRST statement of main()!
    if let Err(err) = harden_process() {
        eprintln!("error: {err}");
        return err.exit_code.to_exit_code();
    }
    let want_json = std::env::args_os().any(|a| a == "--json");
    match run() {
        Ok(RecoverOutcome::PrintedExitOk) => CliExitCode::Ok.to_exit_code(),
        Ok(RecoverOutcome::Output(payload, json_mode, had_failures)) => {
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
            if had_failures {
                CliExitCode::RpcQuorumFailure.to_exit_code()
            } else {
                CliExitCode::Ok.to_exit_code()
            }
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

fn load_devnet_pins_file(path: &PathBuf) -> CliResult<CommonDevnetPinsConfig> {
    let raw = fs::read_to_string(path).map_err(|e| {
        CliError::usage(
            "DEVNET_PINS_READ_ERROR",
            format!("failed reading --devnet-pins {}: {e}", path.display()),
        )
    })?;
    let parsed: DevnetPinsFile = serde_json::from_str(&raw).map_err(|e| {
        CliError::usage(
            "DEVNET_PINS_PARSE_ERROR",
            format!("failed parsing --devnet-pins {}: {e}", path.display()),
        )
    })?;
    Ok(CommonDevnetPinsConfig {
        pool_program_id: parsed.pool_program_id,
        pool_elf_len: parsed.pool_elf_len,
        pool_elf_sha256_hex: parsed.pool_elf_sha256_hex,
        escrow_program_id: parsed.escrow_program_id,
        escrow_elf_len: parsed.escrow_elf_len,
        escrow_elf_sha256_hex: parsed.escrow_elf_sha256_hex,
        deployer_fee_bps: parsed.deployer_fee_bps,
        deployer_fee_recipient: parsed.deployer_fee_recipient,
    })
}

fn run() -> CliResult<RecoverOutcome> {
    reject_forbidden_cli_args(std::env::args_os())?;
    reject_forbidden_env_vars(std::env::vars_os())?;

    let cli = match RecoverCli::try_parse() {
        Ok(c) => c,
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            let _ = e.print();
            return Ok(RecoverOutcome::PrintedExitOk);
        }
        Err(e) => return Err(CliError::usage("CLI_PARSE_ERROR", e.to_string())),
    };

    let devnet_pins = cli
        .devnet_pins
        .as_ref()
        .map(load_devnet_pins_file)
        .transpose()?;

    let source = SecretSource::from_flags(cli.secret_file, cli.secret_fd, cli.secret_stdin)?;
    let wallet_secret =
        source.read_secret("Enter Parnote 24-word mnemonic or 64-byte root hex: ")?;

    let cfg = RecoveryConfig {
        cluster: match cli.cluster {
            ClusterArg::Devnet => RecoveryCluster::Devnet,
            ClusterArg::Mainnet => RecoveryCluster::Mainnet,
        },
        rpc_urls: cli.rpc_urls,
        target_daemon_url: cli.target_daemon,
        second_target_daemon_url: cli.second_target_daemon,
        unsafe_single_target_daemon: cli.unsafe_single_target_daemon,
        target_wallet_rpc_url: cli.target_wallet_rpc,
        ephemeral_wallet_rpc_url: cli.ephemeral_wallet_rpc,
        wallet_dir: cli.wallet_dir,
        target_destination: cli.target_destination,
        settle_destination: cli.settle_destination,
        gap_limit: cli.gap_limit,
        execute_settle: cli.execute_settle,
        execute_sweep: cli.execute_sweep,
        follow: cli.follow,
        max_wait_secs: cli.max_wait_secs,
        follow_poll_ms: 2_000,
        confirm_timeout_secs: cli.confirm_timeout_secs,
        confirm_poll_ms: 500,
        allow_private_urls: cli.allow_private_urls,
        devnet_pins,
        guards: FundMoveGuards {
            yes: cli.yes,
            max_amount: cli.max_amount,
            expected_escrow_program: cli.expected_escrow_program,
            expected_deployer_fee_bps: cli.expected_deployer_fee_bps,
        },
    };

    let report = run_seed_only_recovery(&cfg, &wallet_secret, None, None, stdin_is_tty())?;
    let had_failures = report.failed_count > 0;
    Ok(RecoverOutcome::Output(
        recovery_report_json(&report),
        cli.json,
        had_failures,
    ))
}
