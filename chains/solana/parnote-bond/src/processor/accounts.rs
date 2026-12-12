// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared account checks: `BondState` loading and storing, the vault PDA,
//! signers, writability, program IDs, and account closing.

use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::Seed,
    error::ProgramError,
    sysvars::{Sysvar, clock::Clock, rent::Rent},
};

use super::system;
use crate::{
    constants::{BOND_SEED, VAULT_SEED},
    error::BondError,
    layout,
    state::BondState,
};

/// Loads `bond_pda`: owned by this program (`InvalidOwner`), a strictly valid
/// 168-byte layout (`InvalidState`, `BOND-D2`), and at the stored-bump PDA of
/// its own `cold_authority` and `salt` (`InvalidPda`, fixed-cost `derive_address`).
#[inline(never)]
pub fn load_bond(program_id: &Address, bond: &AccountView) -> Result<BondState, ProgramError> {
    if !bond.owned_by(program_id) {
        return Err(BondError::InvalidOwner.into());
    }
    let data = bond.try_borrow()?;
    let s = layout::decode(&data).ok_or(BondError::InvalidState)?;
    let pda = Address::derive_address(
        &[BOND_SEED, s.cold_authority.as_slice(), s.salt.as_slice()],
        Some(s.bond_bump),
        program_id,
    );
    if &pda != bond.address() {
        return Err(BondError::InvalidPda.into());
    }
    Ok(s)
}

/// Writes the layout back.
#[inline(never)]
pub fn store_bond(bond: &mut AccountView, s: &BondState) -> ProgramResult {
    let mut data = bond.try_borrow_mut()?;
    if !layout::encode(s, &mut data) {
        return Err(BondError::InvalidState.into());
    }
    Ok(())
}

/// `vault_pda` is the stored-bump vault of `bond_pda` (`InvalidPda`), a
/// zero-data System account (`InvalidOwner`), and writable.
pub fn check_vault(program_id: &Address, vault: &AccountView, bond: &AccountView, vault_bump: u8) -> ProgramResult {
    let pda = Address::derive_address(&[VAULT_SEED, bond.address().as_ref()], Some(vault_bump), program_id);
    if &pda != vault.address() {
        return Err(BondError::InvalidPda.into());
    }
    if !system::is_empty_system_account(vault) {
        return Err(BondError::InvalidOwner.into());
    }
    require_writable(vault)
}

/// The vault signer seeds `[b"parnote-bond-vault-v1", bond_pda, vault_bump]`.
#[inline]
pub fn vault_seeds<'a>(bond: &'a Address, bump: &'a [u8; 1]) -> [Seed<'a>; 3] {
    [Seed::from(VAULT_SEED), Seed::from(bond.as_ref()), Seed::from(bump)]
}

/// The bond signer seeds `[b"parnote-bond-v1", cold_authority, salt, bond_bump]`.
#[inline]
pub fn bond_seeds<'a>(cold: &'a [u8; 32], salt: &'a [u8; 16], bump: &'a [u8; 1]) -> [Seed<'a>; 4] {
    [Seed::from(BOND_SEED), Seed::from(cold), Seed::from(salt), Seed::from(bump)]
}

/// `account` is writable.
#[inline]
pub fn require_writable(account: &AccountView) -> ProgramResult {
    if account.is_writable() { Ok(()) } else { Err(BondError::AccountNotWritable.into()) }
}

/// `account` signed.
#[inline]
pub fn require_signer(account: &AccountView) -> ProgramResult {
    if account.is_signer() { Ok(()) } else { Err(BondError::MissingSigner.into()) }
}

/// The System program account.
#[inline]
pub fn require_system_program(account: &AccountView) -> ProgramResult {
    if system::is_system_program(account) { Ok(()) } else { Err(BondError::InvalidSystemProgram.into()) }
}

/// The `parnote-pool` program account.
#[inline]
pub fn require_pool_program(account: &AccountView) -> ProgramResult {
    if account.address() == &parnote_cpi::POOL_PROGRAM_ID { Ok(()) } else { Err(BondError::InvalidPoolProgram.into()) }
}

/// `account` equals `bond_pda` or `vault_pda`.
#[inline]
pub fn is_bond_pda(account: &AccountView, bond: &AccountView, vault: &AccountView) -> bool {
    account.address() == bond.address() || account.address() == vault.address()
}

/// `BOND.md` Section 4 item 2: executable or not owned by the System program.
#[inline]
pub fn is_unpayable(acc: &AccountView) -> bool {
    acc.executable() || !acc.owned_by(&system::SYSTEM_PROGRAM)
}

/// `Clock::slot`.
#[inline]
pub fn slot() -> Result<u64, ProgramError> {
    Ok(Clock::get()?.slot)
}

/// `Rent::minimum_balance(len)`.
#[inline]
pub fn rent_min(len: usize) -> Result<u64, ProgramError> {
    Rent::get()?.try_minimum_balance(len)
}

/// Closes `state` (owned by this program): moves all its lamports to `dest`,
/// zeroes the data, and releases the account (data length 0, System owner, 0 lamports).
#[inline(never)]
pub fn close_state_to(state: &mut AccountView, dest: &mut AccountView) -> ProgramResult {
    if state.address() == dest.address() {
        return Err(BondError::AliasedRecipient.into());
    }
    let lamports = state.lamports();
    let credited = dest.lamports().checked_add(lamports).ok_or(BondError::ArithmeticOverflow)?;
    state.try_borrow_mut()?.fill(0);
    state.set_lamports(0);
    dest.set_lamports(credited);
    state.close()
}
