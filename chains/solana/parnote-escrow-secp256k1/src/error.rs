// SPDX-License-Identifier: MIT OR Apache-2.0
//! `SecpEscrowError`: implementation-defined `u32` codes from `0x7000`
//! (`SECP-D4`), the same set and order as
//! `spec/ref-state-machine-pex/src/escrow_secp256k1.rs`.

use pinocchio::error::ProgramError;

/// A `parnote-escrow-secp256k1` error. Every error aborts the whole transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SecpEscrowError {
    // ---- Reference model (semantic) errors ----
    /// A window guard of Section 4 fails.
    WindowGuard = 0x7000,
    /// `U_a` or `U_b` is not a canonical SEC1 compressed encoding.
    BadPoint,
    /// `U_a[1..33] == U_b[1..33]` (`U_b == +/- U_a`).
    RogueKey,
    /// `payout_amount < rent_min(0)`.
    PayoutBelowRent,
    /// `0 < claim_stipend < rent_min(0)`.
    StipendBelowRent,
    /// An integer would overflow.
    Overflow,
    /// After `fund_swap_from_pool`, the vault holds less than `vault_required`.
    Underfunded,
    /// `payer` cannot fund the state rent or `vault_required`.
    PayerFunds,
    /// The instruction is not enabled in the current status.
    WrongStatus,
    /// The instruction is enabled in the current status but not at this time.
    WindowClosed,
    /// A revealed scalar is `0` or `>= N`.
    BadScalar,
    /// A revealed scalar does not match the stored public key.
    ScalarMismatch,
    /// The vault was already settled.
    AlreadySettled,
    /// `close_settled_state` before settlement.
    NotSettled,
    /// `close_settled_state` before `settled_at + RETENTION_S` without both signatures.
    RetentionActive,
    /// `settle_to_pool`: the deposit is not exactly the winner amount, or the pool rejected it.
    DepositRejected,
    /// `fund_swap_from_pool`: `public_in != 0`, `public_out == 0`, or the pool rejected it.
    WithdrawalRejected,
    /// A caller-chosen account equals `escrow_vault` or `escrow_state` where forbidden.
    ForbiddenAlias,
    /// `settle_public` destination is not System-owned.
    DestinationNotSystemOwned,
    /// `Claimed` with `deployer_fee > 0` and a payable `DEPLOYER_FEE_RECIPIENT` that was not passed writable.
    FeeRecipientNotWritable,
    /// `settle_to_pool` must carry `has_adapter_data_hash = 0`.
    AdapterFlagForbidden,
    /// `asset_chain_tag` is not a printable tag containing `:` followed by zero bytes.
    BadAssetTag,
    /// `bob_refund_xonly` is not in `1..P` or equals the x-coordinate of `U_a` or `U_b`.
    BadRefundKey,
    /// `_pad != 0`, `target_amount == 0`, `target_min_conf == 0` or `target_network_id == 0`.
    BadTerms,
    /// The build's `DEPLOYER_FEE_BPS` exceeds `200` (unreachable: also rejected at compile time).
    FeeBpsOutOfRange,

    // ---- Account and runtime checks the reference model abstracts ----
    /// Wrong instruction data length, unknown or rejected discriminator (`0x04`).
    InvalidInstructionData,
    /// Not exactly the number of accounts the instruction takes.
    WrongAccountCount,
    /// A required signer did not sign.
    MissingSignature,
    /// An account the instruction writes is not writable.
    AccountNotWritable,
    /// `escrow_state` is not a valid `EscrowState` of this program at its canonical PDA.
    InvalidEscrowState,
    /// `escrow_vault` is not the canonical System-owned zero-data vault PDA.
    InvalidEscrowVault,
    /// An auth account does not equal the stored `alice_refund_auth` / `bob_claim_auth`.
    WrongAuthority,
    /// `deployer_fee_recipient` does not equal `DEPLOYER_FEE_RECIPIENT`.
    WrongDeployerFeeRecipient,
    /// The System program account is not the System program.
    InvalidSystemProgram,
    /// The `parnote-pool` program account is not `POOL_PROGRAM_ID`.
    InvalidPoolProgram,
    /// `escrow_state` already exists (a duplicate opening).
    StateAlreadyExists,
    /// `escrow_state` is neither empty nor a System-owned zero-data account.
    InvalidAccountState,
    /// The vault did not change by exactly the expected amount, or is not empty after settlement.
    VaultBalanceMismatch,
    /// A cluster restart occurred after `set_ready` (`last_restart_slot > ready_slot`).
    RestartDetected,
}

impl From<SecpEscrowError> for ProgramError {
    #[inline]
    fn from(e: SecpEscrowError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
