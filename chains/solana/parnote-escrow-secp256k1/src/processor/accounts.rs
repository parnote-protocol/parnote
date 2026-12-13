// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared account checks: `EscrowState` loading and storing, the vault PDA,
//! signers, writability, and account closing.

use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::Seed,
    error::ProgramError,
    sysvars::{Sysvar, clock::Clock, rent::Rent},
};

use super::system;
use crate::{
    constants::{ESCROW_STATE_SEED, ESCROW_VAULT_SEED, LAST_RESTART_SLOT_SYSVAR_ID, SYSVAR_OWNER_ID},
    error::SecpEscrowError,
    layout::{LayoutKind, decode_full, decode_settled, encode_full, layout_kind},
    state::{EscrowState, SettledState},
};

/// Sysvar owner address (`Sysvar1111111111111111111111111111111111111`).
pub const SYSVAR_OWNER: Address = Address::new_from_array(SYSVAR_OWNER_ID);
/// `LastRestartSlot` sysvar address (`SysvarLastRestartS1ot1111111111111111111111`).
pub const LAST_RESTART_SLOT_SYSVAR: Address = Address::new_from_array(LAST_RESTART_SLOT_SYSVAR_ID);

/// An `EscrowState` account of this program.
pub enum Loaded {
    /// The 448-byte full layout (`kind = 1`).
    Full(EscrowState),
    /// The 312-byte settled layout (`kind = 2`).
    Settled(SettledState),
}

/// Loads `escrow_state`: owned by this program, a strictly valid full or
/// settled layout, and (full layout) at the canonical PDA of its stored
/// `terms_hash` and `state_bump`.
///
/// Only this program can write an account it owns, and it assigns accounts to
/// itself only at the canonical PDA of the terms it validated (`create_swap`,
/// `open_swap_public`), so ownership plus a valid layout already authenticates
/// the account; the PDA re-derivation of the full layout is defence in depth.
/// The settled layout keeps `terms_hash` but no bumps (`SECP-D5`), so it is
/// authenticated by ownership and layout alone.
#[inline(never)]
pub fn load_state(program_id: &Address, state: &AccountView) -> Result<Loaded, ProgramError> {
    if !state.owned_by(program_id) {
        return Err(SecpEscrowError::InvalidEscrowState.into());
    }
    let data = state.try_borrow()?;
    match layout_kind(&data) {
        Some(LayoutKind::Full) => {
            let s = decode_full(&data).ok_or(SecpEscrowError::InvalidEscrowState)?;
            // The bump was found canonically at opening and is stored by this program.
            let pda = Address::derive_address(&[ESCROW_STATE_SEED, &s.terms_hash], Some(s.state_bump), program_id);
            if &pda != state.address() {
                return Err(SecpEscrowError::InvalidEscrowState.into());
            }
            Ok(Loaded::Full(s))
        }
        Some(LayoutKind::Settled) => {
            Ok(Loaded::Settled(decode_settled(&data).ok_or(SecpEscrowError::InvalidEscrowState)?))
        }
        None => Err(SecpEscrowError::InvalidEscrowState.into()),
    }
}

/// Loads a full layout; a settled layout yields `if_settled`.
#[inline]
pub fn load_full(
    program_id: &Address,
    state: &AccountView,
    if_settled: SecpEscrowError,
) -> Result<EscrowState, ProgramError> {
    match load_state(program_id, state)? {
        Loaded::Full(s) => Ok(s),
        Loaded::Settled(_) => Err(if_settled.into()),
    }
}

/// Writes the full layout back.
#[inline(never)]
pub fn store_full(state: &mut AccountView, s: &EscrowState) -> ProgramResult {
    let mut data = state.try_borrow_mut()?;
    if !encode_full(s, &mut data) {
        return Err(SecpEscrowError::InvalidEscrowState.into());
    }
    Ok(())
}

/// The vault signer seeds `[b"escrow-secp-vt", terms_hash, vault_bump]`.
#[inline]
pub fn vault_seeds<'a>(terms_hash: &'a [u8; 32], bump: &'a [u8; 1]) -> [Seed<'a>; 3] {
    [Seed::from(ESCROW_VAULT_SEED), Seed::from(terms_hash), Seed::from(bump)]
}

/// The state signer seeds `[b"escrow-secp-st", terms_hash, state_bump]`.
#[inline]
pub fn state_seeds<'a>(terms_hash: &'a [u8; 32], bump: &'a [u8; 1]) -> [Seed<'a>; 3] {
    [Seed::from(ESCROW_STATE_SEED), Seed::from(terms_hash), Seed::from(bump)]
}

/// `escrow_vault` is the canonical vault PDA of `terms_hash` (stored bump),
/// writable, system-owned and zero-data.
pub fn check_vault(program_id: &Address, vault: &AccountView, terms_hash: &[u8; 32], vault_bump: u8) -> ProgramResult {
    let pda = Address::derive_address(&[ESCROW_VAULT_SEED, terms_hash], Some(vault_bump), program_id);
    if &pda != vault.address() || !system::is_empty_system_account(vault) {
        return Err(SecpEscrowError::InvalidEscrowVault.into());
    }
    require_writable(vault)
}

/// `account` is writable.
#[inline]
pub fn require_writable(account: &AccountView) -> ProgramResult {
    if account.is_writable() { Ok(()) } else { Err(SecpEscrowError::AccountNotWritable.into()) }
}

/// `account` signed.
#[inline]
pub fn require_signer(account: &AccountView) -> ProgramResult {
    if account.is_signer() { Ok(()) } else { Err(SecpEscrowError::MissingSignature.into()) }
}

/// `account` is the stored authority `key` and signed.
#[inline]
pub fn require_auth(account: &AccountView, key: &[u8; 32]) -> ProgramResult {
    require_key(account, key)?;
    require_signer(account)
}

/// `account` is the stored authority `key`.
#[inline]
pub fn require_key(account: &AccountView, key: &[u8; 32]) -> ProgramResult {
    if account.address().as_array() == key { Ok(()) } else { Err(SecpEscrowError::WrongAuthority.into()) }
}

/// Account #`system_program` is the System program.
#[inline]
pub fn require_system_program(account: &AccountView) -> ProgramResult {
    if system::is_system_program(account) { Ok(()) } else { Err(SecpEscrowError::InvalidSystemProgram.into()) }
}

/// `account` equals `escrow_vault_pda` or `escrow_state_pda`.
#[inline]
pub fn is_escrow_pda(account: &AccountView, vault: &AccountView, state: &AccountView) -> bool {
    account.address() == vault.address() || account.address() == state.address()
}

/// `true` iff `bob_claim_auth` cannot be marked writable by Solana's `AccountLoader`
/// (executable accounts and Sysvar-owned accounts; used for `claim_stipend` in `set_ready`).
#[inline]
pub fn is_unpayable_bob(acc: &AccountView) -> bool {
    acc.executable() || acc.owned_by(&SYSVAR_OWNER)
}

/// `true` iff `deployer_fee_recipient` is unpayable (`BOND-D7`: executable or not
/// owned by the System program). Applied strictly to `deployer_fee_recipient`,
/// never to winner payout recipients.
#[inline]
pub fn is_unpayable_fee_recipient(acc: &AccountView) -> bool {
    acc.executable() || !acc.owned_by(&system::SYSTEM_PROGRAM)
}

/// `Clock::get()`.
#[inline]
pub fn clock() -> Result<Clock, ProgramError> {
    Clock::get()
}

/// `Clock::unix_timestamp`.
#[inline]
pub fn now() -> Result<i64, ProgramError> {
    Ok(Clock::get()?.unix_timestamp)
}

/// `LastRestartSlot::last_restart_slot` via `sol_get_sysvar` (safe, zero ABI change).
#[inline]
pub fn last_restart_slot() -> Result<u64, ProgramError> {
    let mut buf = [0u8; 8];
    pinocchio::sysvars::get_sysvar(&mut buf, &LAST_RESTART_SLOT_SYSVAR, 0)?;
    Ok(u64::from_le_bytes(buf))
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
        return Err(SecpEscrowError::InvalidEscrowState.into());
    }
    let lamports = state.lamports();
    let credited = dest.lamports().checked_add(lamports).ok_or(SecpEscrowError::Overflow)?;
    state.try_borrow_mut()?.fill(0);
    state.set_lamports(0);
    dest.set_lamports(credited);
    state.close()
}
