// SPDX-License-Identifier: AGPL-3.0-or-later
//! Stable `--json` output envelope, explicit exit codes, and safety-guard
//! validation for `parnote-cli` and `parnote-recover`.

use std::{
    fs::OpenOptions,
    io::{self, BufRead, BufReader, Write},
    process::ExitCode,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Documented CLI exit codes (Prompt 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CliExitCode {
    /// Operation succeeded.
    Ok = 0,
    /// Usage, argument parsing, or secret-hygiene violation.
    Usage = 2,
    /// Safety veto (fee/program/amount cap, lock contention, TTY secret reveal, invalid chain tag).
    SafetyVeto = 3,
    /// RPC quorum failure or network/transport error.
    RpcQuorumFailure = 4,
    /// Operator / interactive confirmation required (`NeedsUser` or missing `--yes` on non-TTY).
    ConfirmationRequired = 5,
}

impl CliExitCode {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn to_exit_code(self) -> ExitCode {
        ExitCode::from(self.as_u8())
    }
}

/// Structured CLI error carrying a deterministic exit code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliError {
    pub exit_code: CliExitCode,
    pub code: String,
    pub message: String,
}

impl CliError {
    pub fn usage(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::Usage,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn safety_veto(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::SafetyVeto,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn rpc_quorum(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::RpcQuorumFailure,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn confirmation_required(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::ConfirmationRequired,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn to_json_envelope(&self) -> Value {
        json!({
            "ok": false,
            "exit_code": self.exit_code.as_u8(),
            "error": {
                "code": self.code,
                "message": self.message,
            }
        })
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for CliError {}

pub type CliResult<T> = std::result::Result<T, CliError>;

/// Wraps a successful command payload in the stable JSON envelope.
pub fn ok_json_envelope(command: &str, data: Value) -> Value {
    json!({
        "ok": true,
        "exit_code": CliExitCode::Ok.as_u8(),
        "command": command,
        "data": data,
    })
}

/// Non-interactive safety guards required whenever `--yes` is passed on a
/// fund-moving command (`deposit`, `transfer`, `withdraw`, `swap`,
/// `close-settled`, `recover --execute-settle/--execute-sweep`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundMoveGuards {
    pub yes: bool,
    pub max_amount: Option<u64>,
    pub expected_escrow_program: Option<String>,
    pub expected_deployer_fee_bps: Option<u16>,
}

/// Actual transaction parameters checked against [`FundMoveGuards`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundMoveActual {
    pub amount_lamports: u64,
    pub escrow_program: String,
    pub deployer_fee_bps: u16,
}

impl FundMoveGuards {
    /// Enforces Prompt 3.3 safety policy (`C-06`):
    /// - If `!yes` and `!stdin_is_tty`: returns exit code `5` (confirmation required).
    /// - If `!yes` and `stdin_is_tty`: prints full transaction parameters to `stderr`
    ///   and requires explicit `"yes"` confirmation from `/dev/tty` (or `stdin`),
    ///   NEVER silently returning `Ok(())`.
    /// - If `yes`: requires ALL THREE guards (`--max-amount`, `--expected-escrow-program`,
    ///   `--expected-deployer-fee-bps`), returning exit code `2` if any is missing.
    /// - Any mismatch against verified actual values returns exit code `3` (safety veto).
    pub fn enforce(&self, actual: &FundMoveActual, stdin_is_tty: bool) -> CliResult<()> {
        if !self.yes && stdin_is_tty {
            if let Ok(tty) = OpenOptions::new().read(true).open("/dev/tty") {
                let mut reader = BufReader::new(tty);
                return self.enforce_with_reader(actual, true, Some(&mut reader));
            }
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            return self.enforce_with_reader(actual, true, Some(&mut reader));
        }
        let mut empty: &[u8] = &[];
        self.enforce_with_reader(actual, stdin_is_tty, Some(&mut empty))
    }

    /// Testable core of [`Self::enforce`] accepting an injected confirmation reader
    /// when `stdin_is_tty == true` and `!yes`.
    pub fn enforce_with_reader<R: BufRead>(
        &self,
        actual: &FundMoveActual,
        stdin_is_tty: bool,
        prompt_reader: Option<&mut R>,
    ) -> CliResult<()> {
        if !self.yes {
            if !stdin_is_tty {
                return Err(CliError::confirmation_required(
                    "CONFIRMATION_REQUIRED",
                    "fund-moving command requires interactive confirmation or --yes with --max-amount, --expected-escrow-program, and --expected-deployer-fee-bps",
                ));
            }
            let mut stderr = io::stderr();
            let _ = writeln!(
                stderr,
                "Confirm fund-moving transaction:\n  total_outflow_lamports: {}\n  escrow_program: {}\n  deployer_fee_bps: {}",
                actual.amount_lamports, actual.escrow_program, actual.deployer_fee_bps
            );
            let _ = write!(stderr, "Type 'yes' to confirm and proceed: ");
            let _ = stderr.flush();
            let Some(reader) = prompt_reader else {
                return Err(CliError::confirmation_required(
                    "CONFIRMATION_REQUIRED",
                    "interactive confirmation reader unavailable",
                ));
            };
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| {
                CliError::confirmation_required(
                    "CONFIRMATION_READ_FAILED",
                    format!("failed reading interactive confirmation: {e}"),
                )
            })?;
            if line.trim() != "yes" {
                return Err(CliError::confirmation_required(
                    "CONFIRMATION_DECLINED",
                    "user declined interactive confirmation (must type exact 'yes')",
                ));
            }
        } else {
            if self.max_amount.is_none() {
                return Err(CliError::usage(
                    "MISSING_SAFETY_GUARD",
                    "--yes on fund-moving commands requires --max-amount <LAMPORTS>",
                ));
            }
            if self.expected_escrow_program.is_none() {
                return Err(CliError::usage(
                    "MISSING_SAFETY_GUARD",
                    "--yes on fund-moving commands requires --expected-escrow-program <BASE58>",
                ));
            }
            if self.expected_deployer_fee_bps.is_none() {
                return Err(CliError::usage(
                    "MISSING_SAFETY_GUARD",
                    "--yes on fund-moving commands requires --expected-deployer-fee-bps <U16>",
                ));
            }
        }

        // R2-M2-P2-02: ALWAYS enforce any provided safety veto flags in
        // BOTH interactive TTY ("yes") and non-interactive (--yes) modes.
        if let Some(max_amount) = self.max_amount
            && actual.amount_lamports > max_amount
        {
            return Err(CliError::safety_veto(
                "MAX_AMOUNT_EXCEEDED",
                format!(
                    "amount {} lamports exceeds --max-amount {} lamports",
                    actual.amount_lamports, max_amount
                ),
            ));
        }
        if let Some(expected_prog) = self.expected_escrow_program.as_deref()
            && actual.escrow_program != expected_prog
        {
            return Err(CliError::safety_veto(
                "ESCROW_PROGRAM_MISMATCH",
                format!(
                    "actual escrow program {} does not match --expected-escrow-program {}",
                    actual.escrow_program, expected_prog
                ),
            ));
        }
        if let Some(expected_bps) = self.expected_deployer_fee_bps
            && actual.deployer_fee_bps != expected_bps
        {
            return Err(CliError::safety_veto(
                "DEPLOYER_FEE_BPS_MISMATCH",
                format!(
                    "actual DEPLOYER_FEE_BPS {} does not match --expected-deployer-fee-bps {}",
                    actual.deployer_fee_bps, expected_bps
                ),
            ));
        }
        Ok(())
    }
}

/// Validates `--reveal-secret` policy: secrets are omitted from `--json` unless
/// `--reveal-secret` is explicitly passed on a non-TTY stdout.
pub fn check_secret_reveal(reveal_secret: bool, stdout_is_tty: bool) -> CliResult<bool> {
    if !reveal_secret {
        return Ok(false);
    }
    if stdout_is_tty {
        return Err(CliError::safety_veto(
            "REVEAL_SECRET_ON_TTY_REFUSED",
            "--reveal-secret is refused when stdout is a TTY; redirect to a file or pipe",
        ));
    }
    Ok(true)
}
