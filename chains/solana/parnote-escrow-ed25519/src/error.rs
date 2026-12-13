// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-escrow-ed25519` errors.
//!
//! Numeric codes are implementation-defined and not part of the frozen
//! interface (`ESCROW_ED25519.md` Section 12); clients MUST NOT depend on them.
//! The enum has 37 variants (`0x6000..=0x6024`). The first twenty-two are the
//! first twenty-two variants of the reference model
//! (`spec/ref-state-machine/src/escrow.rs` `EscrowError`), in the same order;
//! the reference model's twenty-third variant, `RestartGraceActive` (v2.3), is
//! appended here as the last variant (`0x6024`), after the fourteen account
//! and runtime checks the model abstracts, so no earlier code moved.

use pinocchio::error::ProgramError;

/// A `parnote-escrow-ed25519` error. Every error aborts the whole transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum EscrowError {
    // ---- Reference model errors (ref-state-machine `EscrowError`) ----
    /// A window guard of Section 5.1 fails.
    WindowGuard = 0x6000,
    /// `S_a`, `S_b`, `U_a` or `U_b` fails `escrow_point_check` (Section 4.1).
    BadPoint,
    /// `S_b == S_a`, `S_b == -S_a` or `S_a + S_b == O` (Section 4.2).
    RogueKey,
    /// `payout_amount < rent_min_0` (Section 5.2 item 2).
    PayoutBelowRent,
    /// `0 < claim_stipend < rent_min_0` (Section 5.2 item 3).
    StipendBelowRent,
    /// An integer would overflow.
    Overflow,
    /// After `fund_swap_from_pool`, `escrow_vault_pda.lamports() < vault_required`.
    Underfunded,
    /// `payer` cannot fund the state rent or `vault_required`.
    PayerFunds,
    /// The instruction is not enabled in the current status.
    WrongStatus,
    /// The instruction is enabled in the current status but not at this time.
    WindowClosed,
    /// A revealed scalar is `0` or `>= l` (Section 4.3).
    BadScalar,
    /// A revealed scalar does not match the stored public key (Section 4.3).
    ScalarMismatch,
    /// The vault was already settled.
    AlreadySettled,
    /// `close_settled_state` before settlement.
    NotSettled,
    /// `close_settled_state` before `settled_at + RETENTION` without both auth signatures.
    RetentionActive,
    /// Retired (`0x600F`, kept for discriminant stability): `set_ready` now skips sub-rent/unpayable stipend disbursement.
    RecipientRent,
    /// `settle_to_pool`: the deposit is not exactly the winner amount, or the pool rejected it.
    DepositRejected,
    /// `fund_swap_from_pool`: `public_in != 0`, `public_out == 0`, or the pool rejected it.
    WithdrawalRejected,
    /// A caller-chosen account equals `escrow_vault_pda` or `escrow_state_pda` where forbidden.
    ForbiddenAlias,
    /// `settle_public` destination is not a system-owned account.
    DestinationNotSystemOwned,
    /// `Claimed` with `deployer_fee > 0` and payable `DEPLOYER_FEE_RECIPIENT`, but it was not passed writable.
    FeeRecipientNotWritable,
    /// `settle_to_pool` must carry `has_adapter_data_hash = 0`.
    AdapterFlagForbidden,

    // ---- Account and runtime checks the reference model abstracts ----
    /// Wrong instruction data length, unknown discriminator, or reserved `transact` flag bits.
    InvalidInstructionData,
    /// Not exactly the number of accounts the instruction takes; trailing accounts are rejected.
    WrongAccountCount,
    /// A required signer did not sign.
    MissingSignature,
    /// An account that the instruction marks writable is not writable.
    AccountNotWritable,
    /// `escrow_state` is not a valid `EscrowState` of this program at its canonical PDA.
    InvalidEscrowState,
    /// `escrow_vault` is not the canonical system-owned, zero-data vault PDA of the terms.
    InvalidEscrowVault,
    /// An auth account does not equal the stored `alice_refund_auth` / `bob_claim_auth`.
    WrongAuthority,
    /// `deployer_fee_recipient` does not equal `DEPLOYER_FEE_RECIPIENT`.
    WrongDeployerFeeRecipient,
    /// The System program account is not the System program.
    InvalidSystemProgram,
    /// The `parnote-pool` program account is not `POOL_PROGRAM_ID`.
    InvalidPoolProgram,
    /// `escrow_state_pda` already exists (owned by this program): a duplicate opening.
    StateAlreadyExists,
    /// `escrow_state_pda` is neither empty nor a system-owned zero-data account.
    InvalidAccountState,
    /// The vault did not change by exactly the expected amount, or is not empty after settlement.
    VaultBalanceMismatch,
    /// The build's `DEPLOYER_FEE_BPS` exceeds `200` (unreachable: also rejected at compile time).
    FeeBpsOutOfRange,

    // ---- v2.3 reference model error, appended to keep earlier codes stable ----
    /// `punish` rejected because the post-restart grace delay (`RESTART_PUNISH_GRACE_SLOTS`) is active.
    RestartGraceActive,
}

impl From<EscrowError> for ProgramError {
    #[inline]
    fn from(e: EscrowError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
