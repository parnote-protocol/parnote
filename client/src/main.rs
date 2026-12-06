// SPDX-License-Identifier: AGPL-3.0-or-later
//! `parnote-cli`: Reference CLI client for Parnote v3.

use std::{path::PathBuf, process::ExitCode};

use clap::{Args, Parser, Subcommand, ValueEnum, error::ErrorKind};
use parnote_cli::{
    adr004::{SPEND_AUTHORITY_WARNING, run_derive_from_external, run_derive_target_seed},
    hygiene::{
        ProcessHardeningReport, SecretSource, WalletDirLock, harden_process,
        reject_forbidden_cli_args, reject_forbidden_env_vars, stdin_is_tty, stdout_is_tty,
    },
    ops::{
        DEFAULT_PREVIEW_CLAIM_STIPEND_LAMPORTS, RelayExampleMode, build_close_settled_state_tx,
        build_relay_example, build_swap_preview, inspect_origin_receipt_hex, plan_pool_action,
        run_wallet_address, run_wallet_init,
    },
    output::{CliError, CliExitCode, CliResult, FundMoveGuards, ok_json_envelope},
};
use serde_json::{Value, json};

#[derive(Parser, Debug)]
#[command(
    name = "parnote-cli",
    version,
    about = "Parnote v3 reference CLI (shielded SOL pool, SOL <-> ZPH swaps, Origin Receipts, ADR-004)"
)]
struct Cli {
    /// Emit machine-readable JSON output envelope.
    #[arg(long, global = true)]
    json: bool,

    /// Optional wallet state directory locked with advisory flock(LOCK_EX|LOCK_NB) and mode 0700.
    #[arg(long, global = true)]
    wallet_dir: Option<PathBuf>,

    /// Read secret material from a 0600 owner-only regular file (never symlink).
    #[arg(long, global = true)]
    secret_file: Option<PathBuf>,

    /// Read secret material from an inherited file descriptor.
    #[arg(long, global = true)]
    secret_fd: Option<i32>,

    /// Read secret material from stdin.
    #[arg(long, global = true)]
    secret_stdin: bool,

    /// Explicitly allow secret output in --json when stdout is NOT a TTY.
    #[arg(long, global = true)]
    reveal_secret: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Debug, Clone)]
struct SafetyGuardArgs {
    /// Confirm fund-moving action non-interactively (requires all three --max-amount,
    /// --expected-escrow-program, and --expected-deployer-fee-bps guards).
    #[arg(long)]
    yes: bool,
    /// Maximum allowed amount in lamports for --yes.
    #[arg(long)]
    max_amount: Option<u64>,
    /// Expected Escrow program base58 ID for --yes.
    #[arg(long)]
    expected_escrow_program: Option<String>,
    /// Expected DEPLOYER_FEE_BPS for --yes.
    #[arg(long)]
    expected_deployer_fee_bps: Option<u16>,
}

impl SafetyGuardArgs {
    fn to_guards(&self) -> FundMoveGuards {
        FundMoveGuards {
            yes: self.yes,
            max_amount: self.max_amount,
            expected_escrow_program: self.expected_escrow_program.clone(),
            expected_deployer_fee_bps: self.expected_deployer_fee_bps,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate a new 24-word mnemonic or inspect wallet addresses.
    Wallet {
        #[command(subcommand)]
        action: WalletCmd,
    },
    /// Shielded SOL pool deposit, transfer, or withdraw.
    Pool {
        #[command(subcommand)]
        action: PoolCmd,
    },
    /// SOL <-> Zephyr asset (ZPH, ZSD, ZRS, ZYS) atomic swap quote/execute and close_settled_state (0x08).
    Swap {
        #[command(subcommand)]
        action: SwapCmd,
    },
    /// Origin Receipt v1 inspection and verification.
    Receipt {
        #[command(subcommand)]
        action: ReceiptCmd,
    },
    /// ADR-004: derive deterministic 24-word Parnote/Solana mnemonic from an external 32-byte key.
    DeriveFromExternal {
        /// Normalized chain tag (e.g. ZPH, XMR, BTC). Never zephyr:ZPH.
        #[arg(long)]
        chain: String,
    },
    /// ADR-004: derive deterministic target-chain wallet seed or CryptoNote spend key from Parnote root.
    DeriveTargetSeed {
        /// Normalized chain tag (e.g. ZPH, XMR, BTC). Never zephyr:ZPH.
        #[arg(long)]
        chain: String,
        /// Force canonical CryptoNote Ed25519 spend scalar (sc_reduce); enabled automatically for ZPH and XMR.
        #[arg(long)]
        cryptonote_spend_key: bool,
    },
    /// Emit separate wire examples for open-bounty (bind=0) vs sponsored atomic bundle (bind=1).
    RelayExample {
        #[arg(long, value_enum)]
        mode: RelayModeArg,
        #[arg(long)]
        pool_program: String,
        #[arg(long)]
        escrow_program: String,
        #[arg(long, default_value_t = 50)]
        deployer_fee_bps: u16,
        #[arg(long)]
        fee_recipient: String,
        #[arg(long)]
        relayer: String,
        #[arg(long, default_value_t = 1_000_000_000)]
        payout_lamports: u64,
        #[arg(long, default_value_t = 10_000_000)]
        relayer_fee_lamports: u64,
    },
    /// Report process hardening status (RLIMIT_CORE and PR_GET_DUMPABLE).
    HardeningStatus,
}

#[derive(Subcommand, Debug)]
enum WalletCmd {
    /// Generate a fresh 24-word mnemonic, saving exclusively with mode 0600 or confirming backup on TTY.
    Init {
        #[arg(long)]
        out_secret_file: Option<PathBuf>,
    },
    /// Print public Solana, swap auth, maker key, and shielded addresses (checks burned_keys.json).
    Address {
        #[arg(long, default_value_t = 0)]
        key_index: u32,
        #[arg(long, default_value_t = 0)]
        view_account: u32,
    },
}

#[derive(Subcommand, Debug)]
enum PoolCmd {
    Deposit {
        #[arg(long)]
        amount_lamports: u64,
        #[arg(long)]
        escrow_program: String,
        #[arg(long, default_value_t = 50)]
        deployer_fee_bps: u16,
        #[command(flatten)]
        guards: SafetyGuardArgs,
    },
    Transfer {
        #[arg(long)]
        amount_lamports: u64,
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        escrow_program: String,
        #[arg(long, default_value_t = 50)]
        deployer_fee_bps: u16,
        #[command(flatten)]
        guards: SafetyGuardArgs,
    },
    Withdraw {
        #[arg(long)]
        amount_lamports: u64,
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        escrow_program: String,
        #[arg(long, default_value_t = 50)]
        deployer_fee_bps: u16,
        #[command(flatten)]
        guards: SafetyGuardArgs,
    },
}

#[derive(Subcommand, Debug)]
enum SwapCmd {
    /// Preview a SOL <-> Zephyr asset swap (ZPH, ZSD, ZRS or ZYS) with upfront DEPLOYER_FEE_BPS, total outflow, and ADR-005 memo validation.
    Preview {
        #[arg(long)]
        direction: String,
        #[arg(long, default_value = "zephyr:ZPH")]
        asset: String,
        #[arg(long)]
        shielded: bool,
        #[arg(long)]
        escrow_program: String,
        #[arg(long, default_value_t = 50)]
        deployer_fee_bps: u16,
        #[arg(long)]
        payout_lamports: u64,
        #[arg(long, default_value_t = DEFAULT_PREVIEW_CLAIM_STIPEND_LAMPORTS)]
        claim_stipend: u64,
        #[arg(long)]
        target_amount_atomic: u64,
        #[arg(long)]
        state_pda: String,
        #[arg(long)]
        bid_e8: u64,
        #[arg(long)]
        ask_e8: u64,
        /// Opt out of ADR-005 bilateral SPL Memo v2 oracle reporting (default is ON).
        #[arg(long)]
        no_oracle_memo: bool,
        /// Simulated local maker opt-in flag for preview (default true).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        maker_oracle_memo: bool,
        #[command(flatten)]
        guards: SafetyGuardArgs,
    },
    /// Build a close_settled_state (0x08) transaction to reclaim settled escrow rent.
    CloseSettled {
        #[arg(long)]
        escrow_program: String,
        #[arg(long, default_value_t = 50)]
        deployer_fee_bps: u16,
        #[arg(long)]
        fee_recipient: String,
        #[arg(long)]
        state_pda: String,
        #[arg(long)]
        alice_auth: String,
        #[arg(long)]
        bob_auth: String,
        #[arg(long)]
        payer: String,
        #[arg(long)]
        cosigned: bool,
        /// Real non-zero base58 recent blockhash from Solana RPC.
        #[arg(long)]
        recent_blockhash: String,
        #[command(flatten)]
        guards: SafetyGuardArgs,
    },
}

#[derive(Subcommand, Debug)]
enum ReceiptCmd {
    /// Decode and inspect an Origin Receipt v1 hex blob.
    Inspect {
        #[arg(long)]
        receipt_hex: String,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum RelayModeArg {
    OpenBounty,
    SponsoredBundle,
}

enum RunOutcome {
    Output(&'static str, Value, bool),
    PrintedExitOk,
}

fn main() -> ExitCode {
    // C-03: Harden process as the VERY FIRST statement of main(), before reading argv!
    let hardening = match harden_process() {
        Ok(h) => h,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code.to_exit_code();
        }
    };
    let want_json = std::env::args_os().any(|a| a == "--json");
    match run(hardening) {
        Ok(RunOutcome::PrintedExitOk) => CliExitCode::Ok.to_exit_code(),
        Ok(RunOutcome::Output(cmd_name, payload, json_mode)) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&ok_json_envelope(cmd_name, payload))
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

fn parse_blockhash_b58(raw: &str) -> CliResult<[u8; 32]> {
    let bytes = bs58::decode(raw.trim()).into_vec().map_err(|e| {
        CliError::usage(
            "INVALID_RECENT_BLOCKHASH",
            format!("bad base58 --recent-blockhash: {e}"),
        )
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        CliError::usage(
            "INVALID_RECENT_BLOCKHASH",
            "--recent-blockhash must decode to exactly 32 bytes",
        )
    })?;
    Ok(arr)
}

fn run(hardening: ProcessHardeningReport) -> CliResult<RunOutcome> {
    // Reject forbidden secret CLI flags and environment variables upfront!
    reject_forbidden_cli_args(std::env::args_os())?;
    reject_forbidden_env_vars(std::env::vars_os())?;

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            let _ = e.print();
            return Ok(RunOutcome::PrintedExitOk);
        }
        Err(e) => return Err(CliError::usage("CLI_PARSE_ERROR", e.to_string())),
    };

    // Acquire exclusive mode-0700 wallet dir flock if --wallet-dir was supplied.
    let _lock = match &cli.wallet_dir {
        Some(dir) => Some(WalletDirLock::acquire(dir)?),
        None => None,
    };

    let is_tty_in = stdin_is_tty();
    let is_tty_out = stdout_is_tty();
    let source = SecretSource::from_flags(cli.secret_file, cli.secret_fd, cli.secret_stdin)?;

    match cli.command {
        Commands::HardeningStatus => Ok(RunOutcome::Output(
            "hardening_status",
            json!({
                "rlimit_core_cur": hardening.rlimit_core_cur,
                "rlimit_core_max": hardening.rlimit_core_max,
                "dumpable": hardening.dumpable,
            }),
            cli.json,
        )),
        Commands::Wallet { action } => match action {
            WalletCmd::Init { out_secret_file } => {
                let data =
                    run_wallet_init(out_secret_file.as_deref(), cli.reveal_secret, is_tty_out)?;
                Ok(RunOutcome::Output("wallet_init", data, cli.json))
            }
            WalletCmd::Address {
                key_index,
                view_account,
            } => {
                let secret =
                    source.read_secret("Enter Parnote 24-word mnemonic or 64-byte root hex: ")?;
                let data = run_wallet_address(
                    &secret,
                    key_index,
                    view_account,
                    cli.wallet_dir.as_deref(),
                )?;
                Ok(RunOutcome::Output("wallet_address", data, cli.json))
            }
        },
        Commands::Pool { action } => match action {
            PoolCmd::Deposit {
                amount_lamports,
                escrow_program,
                deployer_fee_bps,
                guards,
            } => {
                let data = plan_pool_action(
                    "deposit",
                    amount_lamports,
                    &escrow_program,
                    deployer_fee_bps,
                    None,
                    &guards.to_guards(),
                    is_tty_in,
                )?;
                Ok(RunOutcome::Output("pool_deposit", data, cli.json))
            }
            PoolCmd::Transfer {
                amount_lamports,
                recipient,
                escrow_program,
                deployer_fee_bps,
                guards,
            } => {
                let data = plan_pool_action(
                    "transfer",
                    amount_lamports,
                    &escrow_program,
                    deployer_fee_bps,
                    Some(&recipient),
                    &guards.to_guards(),
                    is_tty_in,
                )?;
                Ok(RunOutcome::Output("pool_transfer", data, cli.json))
            }
            PoolCmd::Withdraw {
                amount_lamports,
                recipient,
                escrow_program,
                deployer_fee_bps,
                guards,
            } => {
                let data = plan_pool_action(
                    "withdraw",
                    amount_lamports,
                    &escrow_program,
                    deployer_fee_bps,
                    Some(&recipient),
                    &guards.to_guards(),
                    is_tty_in,
                )?;
                Ok(RunOutcome::Output("pool_withdraw", data, cli.json))
            }
        },
        Commands::Swap { action } => match action {
            SwapCmd::Preview {
                direction,
                asset,
                shielded,
                escrow_program,
                deployer_fee_bps,
                payout_lamports,
                claim_stipend,
                target_amount_atomic,
                state_pda,
                bid_e8,
                ask_e8,
                no_oracle_memo,
                maker_oracle_memo,
                guards,
            } => {
                let prev = build_swap_preview(
                    &direction,
                    &asset,
                    shielded,
                    &escrow_program,
                    deployer_fee_bps,
                    payout_lamports,
                    claim_stipend,
                    target_amount_atomic,
                    &state_pda,
                    bid_e8,
                    ask_e8,
                    no_oracle_memo,
                    maker_oracle_memo,
                    &guards.to_guards(),
                    is_tty_in,
                )?;
                Ok(RunOutcome::Output("swap_preview", json!(prev), cli.json))
            }
            SwapCmd::CloseSettled {
                escrow_program,
                deployer_fee_bps,
                fee_recipient,
                state_pda,
                alice_auth,
                bob_auth,
                payer,
                cosigned,
                recent_blockhash,
                guards,
            } => {
                let bh = parse_blockhash_b58(&recent_blockhash)?;
                let data = build_close_settled_state_tx(
                    &escrow_program,
                    deployer_fee_bps,
                    &fee_recipient,
                    &state_pda,
                    &alice_auth,
                    &bob_auth,
                    &payer,
                    cosigned,
                    bh,
                    &guards.to_guards(),
                    is_tty_in,
                )?;
                Ok(RunOutcome::Output("swap_close_settled", data, cli.json))
            }
        },
        Commands::Receipt { action } => match action {
            ReceiptCmd::Inspect { receipt_hex } => {
                let data = inspect_origin_receipt_hex(&receipt_hex)?;
                Ok(RunOutcome::Output("receipt_inspect", data, cli.json))
            }
        },
        Commands::DeriveFromExternal { chain } => {
            let ext_hex = source.read_secret("Enter 32-byte external wallet secret hex: ")?;
            let data = run_derive_from_external(&chain, &ext_hex, cli.reveal_secret, is_tty_out)?;
            Ok(RunOutcome::Output("derive_from_external", data, cli.json))
        }
        Commands::DeriveTargetSeed {
            chain,
            cryptonote_spend_key,
        } => {
            eprintln!("{SPEND_AUTHORITY_WARNING}");
            let wallet_secret =
                source.read_secret("Enter Parnote 24-word mnemonic or 64-byte root hex: ")?;
            let data = run_derive_target_seed(
                &chain,
                &wallet_secret,
                cryptonote_spend_key,
                cli.reveal_secret,
                is_tty_out,
            )?;
            Ok(RunOutcome::Output("derive_target_seed", data, cli.json))
        }
        Commands::RelayExample {
            mode,
            pool_program,
            escrow_program,
            deployer_fee_bps,
            fee_recipient,
            relayer,
            payout_lamports,
            relayer_fee_lamports,
        } => {
            let m = match mode {
                RelayModeArg::OpenBounty => RelayExampleMode::OpenBountyBind0,
                RelayModeArg::SponsoredBundle => RelayExampleMode::SponsoredBundleBind1,
            };
            let data = build_relay_example(
                m,
                &pool_program,
                &escrow_program,
                deployer_fee_bps,
                &fee_recipient,
                &relayer,
                payout_lamports,
                relayer_fee_lamports,
            )?;
            Ok(RunOutcome::Output("relay_example", data, cli.json))
        }
    }
}
