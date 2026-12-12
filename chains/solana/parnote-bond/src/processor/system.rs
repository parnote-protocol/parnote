// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimal System program CPIs (`Transfer`, `Assign`, `Allocate`).
//!
//! Hand-encoded (bincode `u32` LE discriminant), as in `parnote-escrow-ed25519`, to keep
//! the on-chain dependency set small.

use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::{Signer, invoke_signed},
    instruction::{InstructionAccount, InstructionView},
};

use crate::constants::SYSTEM_PROGRAM_ID;

/// The System program address.
pub const SYSTEM_PROGRAM: Address = Address::new_from_array(SYSTEM_PROGRAM_ID);

const IX_ASSIGN: u32 = 1;
const IX_TRANSFER: u32 = 2;
const IX_ALLOCATE: u32 = 8;

/// System `Transfer` of `lamports` from `from` (a signer of the outer
/// transaction, or a PDA signed by `signers`) to `to`.
pub fn transfer(from: &AccountView, to: &AccountView, lamports: u64, signers: &[Signer<'_, '_>]) -> ProgramResult {
    let mut data = [0u8; 12];
    data[..4].copy_from_slice(&IX_TRANSFER.to_le_bytes());
    data[4..].copy_from_slice(&lamports.to_le_bytes());
    let metas = [InstructionAccount::writable_signer(from.address()), InstructionAccount::writable(to.address())];
    let ix = InstructionView { program_id: &SYSTEM_PROGRAM, data: &data, accounts: &metas };
    invoke_signed(&ix, &[from, to], signers)
}

/// System `Assign` of `account` (a PDA signed by `signer`) to `owner`.
pub fn assign(account: &AccountView, owner: &Address, signer: Signer<'_, '_>) -> ProgramResult {
    let mut data = [0u8; 36];
    data[..4].copy_from_slice(&IX_ASSIGN.to_le_bytes());
    data[4..].copy_from_slice(owner.as_ref());
    let metas = [InstructionAccount::writable_signer(account.address())];
    let ix = InstructionView { program_id: &SYSTEM_PROGRAM, data: &data, accounts: &metas };
    invoke_signed(&ix, &[account], &[signer])
}

/// System `Allocate` of `space` bytes for `account` (a PDA signed by `signer`).
pub fn allocate(account: &AccountView, space: u64, signer: Signer<'_, '_>) -> ProgramResult {
    let mut data = [0u8; 12];
    data[..4].copy_from_slice(&IX_ALLOCATE.to_le_bytes());
    data[4..].copy_from_slice(&space.to_le_bytes());
    let metas = [InstructionAccount::writable_signer(account.address())];
    let ix = InstructionView { program_id: &SYSTEM_PROGRAM, data: &data, accounts: &metas };
    invoke_signed(&ix, &[account], &[signer])
}

/// `true` iff `account` is owned by the System program and has no data.
#[inline]
pub fn is_empty_system_account(account: &AccountView) -> bool {
    account.owned_by(&SYSTEM_PROGRAM) && account.is_data_empty()
}

/// `true` iff `account` is the System program.
#[inline]
pub fn is_system_program(account: &AccountView) -> bool {
    account.address() == &SYSTEM_PROGRAM
}
