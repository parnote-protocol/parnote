// SPDX-License-Identifier: MIT OR Apache-2.0
//! `BondError` (`BOND.md` Section 8): `u32` codes `0x1000..=0x1012`, the same
//! set and order as `spec/ref-state-machine-pex/src/bond.rs`.

use pinocchio::error::ProgramError;

/// A `parnote-bond` error. Every error aborts the whole transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum BondError {
    /// Wrong data length or unknown discriminator.
    InvalidInstructionData = 0x1000,
    /// Not exactly the number of accounts the instruction takes.
    WrongAccountCount = 0x1001,
    /// A required signer did not sign.
    MissingSigner = 0x1002,
    /// An account the instruction writes is not writable.
    AccountNotWritable = 0x1003,
    /// The System program account is not the System program.
    InvalidSystemProgram = 0x1004,
    /// The `parnote-pool` program account is not `POOL_PROGRAM_ID`.
    InvalidPoolProgram = 0x1005,
    /// `bond_pda` or `vault_pda` is not the canonical (or stored-bump) PDA.
    InvalidPda = 0x1006,
    /// `bond_pda` is not owned by this program, or `vault_pda` is not a zero-data System account.
    InvalidOwner = 0x1007,
    /// `create_bond` on an initialized `bond_pda`.
    AccountAlreadyInitialized = 0x1008,
    /// The bond is not in a state that allows the instruction, or its layout is invalid (`BOND-D2`).
    InvalidState = 0x1009,
    /// `bonded_lamports < MIN_BOND_LAMPORTS` or not a multiple of `MIN_BOND_LAMPORTS`.
    InvalidBondAmount = 0x100A,
    /// Authority mismatch, `cold == hot`, or an invalid new hot key. (`BOND-D1`, a wrong
    /// deployer fee recipient, is withdrawn: `parnote-bond` is zero-fee, `BOND-D12`.)
    InvalidAuthority = 0x100B,
    /// `onion_v3_pubkey == 0`.
    InvalidOnionPubkey = 0x100C,
    /// Reserved: never returned since v2.3 (every `supported_assets_bitmask`,
    /// including the `0` soft-pause, is accepted). Kept so no code is reused.
    InvalidAssetsBitmask = 0x100D,
    /// A caller-chosen account equals `bond_pda` or `vault_pda`.
    AliasedRecipient = 0x100E,
    /// The `transact` arguments do not match the bond (flags, `public_in`, `public_out`).
    InvalidTransactArgs = 0x100F,
    /// The vault did not change by exactly the expected amount, or is not empty after a sweep.
    VaultBalanceMismatch = 0x1010,
    /// `slot < unlock_requested_slot + UNBONDING_DELAY_SLOTS`.
    UnbondingNotElapsed = 0x1011,
    /// An integer would overflow.
    ArithmeticOverflow = 0x1012,
}

impl From<BondError> for ProgramError {
    #[inline]
    fn from(e: BondError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
