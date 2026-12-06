// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-pool` errors.
//!
//! Numeric codes are implementation-defined and not part of the frozen
//! interface (`PROTOCOL_POOL.md` Section 5); clients MUST NOT depend on them.
//! The first fourteen variants are exactly the error set of the reference
//! model (`spec/ref-state-machine/src/pool.rs` `PoolError`), in the same order.

use pinocchio::error::ProgramError;

/// A `parnote-pool` error. Every error aborts the whole transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PoolError {
    // ---- Reference model errors (ref-state-machine `PoolError`) ----
    /// `flags & !0x03 != 0` (step 2).
    ReservedFlags = 0x5000,
    /// `flags & 0x02` disagrees with the presence of `adapter_data_hash` (steps 1 to 2).
    AdapterHashMismatch,
    /// `public_in > 0 && public_out > 0` (step 3).
    BothPublicAmounts,
    /// A public input is `>= R_BN254` (step 6).
    NonCanonicalInput,
    /// `nf_0 == nf_1` (step 7).
    DuplicateNullifier,
    /// Commitments do not match the tree capacity rule (step 8).
    BadCommitments,
    /// `root_index >= 4096`, `root == 0` or `history[root_index] != root` (step 9).
    UnknownRoot,
    /// The Groth16 pairing check failed (step 10).
    InvalidProof,
    /// A nullifier PDA is already owned by `parnote-pool` (step 11).
    NullifierSpent,
    /// A lamport source cannot cover a step-13 debit.
    InsufficientFunds,
    /// `tracked_tvl + public_in < public_out + fee`, a vault shortfall, or the rent floor (step 12).
    Insolvent,
    /// A net deposit exceeds the TVL cap (step 12).
    TvlCapExceeded,
    /// `payer`, or a used `depositor` / `recipient` / `fee_recipient`, aliases accounts #0 to #4 (step 3).
    ForbiddenAlias,
    /// Adapter-bound withdrawal without the `recipient` signature (step 3, rule 4).
    RecipientNotSigner,

    // ---- Account and runtime checks the reference model abstracts ----
    /// Wrong instruction data length or unknown discriminator (step 1).
    InvalidInstructionData,
    /// Not exactly the number of accounts the instruction takes (5 or 10);
    /// trailing accounts are rejected.
    WrongAccountCount,
    /// `payer` is not a signer, or `depositor` is not a signer while `public_in > 0` (step 3).
    MissingSignature,
    /// An account that is modified is not writable.
    AccountNotWritable,
    /// `pool_state` is not the canonical `["pool-state"]` PDA or is not initialized.
    InvalidPoolState,
    /// `pool_vault` is not the canonical `["pool-vault"]` PDA owned by the pool with zero data.
    InvalidPoolVault,
    /// `root_history` is not the bound `RootHistory` account (or, at `initialize`,
    /// is not a rent-exempt, zero-filled 131,072-byte account owned by the pool).
    InvalidRootHistory,
    /// Account #9 (or #4 at `initialize`) is not the System program.
    InvalidSystemProgram,
    /// A nullifier account is not the canonical `["nf", nf_i]` PDA (step 11).
    NullifierPdaMismatch,
    /// A nullifier PDA is neither pool-owned (spent) nor system-owned with zero data.
    InvalidNullifierAccount,
    /// `initialize` was already executed.
    AlreadyInitialized,
    /// An account to be created is neither empty nor a system-owned zero-data account.
    InvalidAccountState,
    /// An integer would overflow.
    ArithmeticOverflow,
    /// A `sol_poseidon` call failed (unreachable for canonical inputs).
    HashFailed,
    /// The live vault balance after step 13 differs from the step-12 prediction.
    VaultBalanceMismatch,
    /// A vault credit would leave `recipient` or `fee_recipient` below its rent-exempt minimum.
    PayeeBelowRent,
}

impl From<PoolError> for ProgramError {
    #[inline]
    fn from(e: PoolError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
