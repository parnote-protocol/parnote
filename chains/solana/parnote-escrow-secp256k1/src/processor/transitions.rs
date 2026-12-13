// SPDX-License-Identifier: MIT OR Apache-2.0
//! The live-state transitions (`ESCROW_SECP256K1.md` Section 6.1).
//!
//! | Disc | Instruction | Accounts | Data after the discriminator |
//! | :--- | :--- | :--- | :--- |
//! | `0x01` | `set_ready` | `escrow_state` (w), `escrow_vault` (w), `alice_refund_auth` (s), `bob_claim_auth` (w iff `claim_stipend > 0` and payable), System program | none |
//! | `0x02` | `claim` | exactly `escrow_state` (w), `bob_claim_auth` (s) | `u_b` (32 B BE) |
//! | `0x03` | `refund` | exactly `escrow_state` (w), `alice_refund_auth` (s) | `u_a` (32 B BE), or nothing (secretless fallback) |
//! | `0x05` | `cancel_mutual` | `escrow_state` (w), `alice_refund_auth` (s), `bob_claim_auth` (s) | none |
//!
//! `claim` and `refund` touch exactly two accounts, make no CPI and move no
//! lamports (`settled_at` stays `0`); their only syscalls are `Clock` and one
//! `sol_secp256k1_recover` (`<= 40,000 CU`, `KS-SECP`).

use pinocchio::{AccountView, Address, ProgramResult, cpi::Signer};

use super::{
    accounts::{
        check_vault, clock, is_unpayable_bob, last_restart_slot, load_full, now, rent_min, require_auth, require_key,
        require_system_program, require_writable, store_full, vault_seeds,
    },
    system,
};
use crate::{constants::SCALAR_LEN, curve::SyscallSecp, error::SecpEscrowError};

#[inline]
fn no_data(data: &[u8]) -> ProgramResult {
    if data.len() == 1 { Ok(()) } else { Err(SecpEscrowError::InvalidInstructionData.into()) }
}

/// The 32-byte scalar after the discriminator (exactly 33 bytes of data).
#[inline]
fn scalar(data: &[u8]) -> Result<&[u8; SCALAR_LEN], SecpEscrowError> {
    match data.split_first() {
        Some((_, rest)) => rest.try_into().map_err(|_| SecpEscrowError::InvalidInstructionData),
        None => Err(SecpEscrowError::InvalidInstructionData),
    }
}

/// `set_ready`: `Open -> Ready`, disburses `claim_stipend` from the vault to `bob_claim_auth`.
#[inline(never)]
pub fn set_ready(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    no_data(data)?;
    let [state, vault, alice, bob, system_program] = accounts else {
        return Err(SecpEscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    require_system_program(system_program)?;
    let mut escrow = load_full(program_id, state, SecpEscrowError::WrongStatus)?;
    require_auth(alice, &escrow.alice_refund_auth)?;
    require_key(bob, &escrow.bob_claim_auth)?;
    let bob_unpayable = is_unpayable_bob(bob);
    if escrow.claim_stipend > 0 && !bob_unpayable && !bob.is_writable() {
        return Err(SecpEscrowError::AccountNotWritable.into());
    }
    check_vault(program_id, vault, &escrow.terms_hash, escrow.vault_bump)?;

    let clk = clock()?;
    let bob_rent_min = rent_min(bob.data_len())?;
    let stipend = escrow.set_ready(clk.unix_timestamp, clk.slot, bob.lamports(), bob_rent_min, bob_unpayable)?;
    if stipend > 0 {
        let bump = [escrow.vault_bump];
        let seeds = vault_seeds(&escrow.terms_hash, &bump);
        system::transfer(vault, bob, stipend, &[Signer::from(&seeds)])?;
    }
    store_full(state, &escrow)
}

/// `claim(u_b)`: `Ready -> Claimed` while `now < t_claim_deadline`.
#[inline(never)]
pub fn claim(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let u_b = scalar(data)?;
    let [state, bob] = accounts else {
        return Err(SecpEscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    let mut escrow = load_full(program_id, state, SecpEscrowError::WrongStatus)?;
    require_auth(bob, &escrow.bob_claim_auth)?;
    escrow.claim(&SyscallSecp, now()?, last_restart_slot()?, u_b)?;
    store_full(state, &escrow)
}

/// `refund(u_a)` (33 bytes) or the secretless post-CLTV fallback (1 byte).
#[inline(never)]
pub fn refund(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let u_a = match data.len() {
        1 => None,
        33 => Some(scalar(data)?),
        _ => return Err(SecpEscrowError::InvalidInstructionData.into()),
    };
    let [state, alice] = accounts else {
        return Err(SecpEscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    let mut escrow = load_full(program_id, state, SecpEscrowError::WrongStatus)?;
    require_auth(alice, &escrow.alice_refund_auth)?;
    escrow.refund(&SyscallSecp, now()?, u_a)?;
    store_full(state, &escrow)
}

/// `cancel_mutual`: `Open|Ready -> Cancelled`, co-signed by both auths.
#[inline(never)]
pub fn cancel_mutual(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    no_data(data)?;
    let [state, alice, bob] = accounts else {
        return Err(SecpEscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    let mut escrow = load_full(program_id, state, SecpEscrowError::WrongStatus)?;
    require_auth(alice, &escrow.alice_refund_auth)?;
    require_auth(bob, &escrow.bob_claim_auth)?;
    escrow.cancel_mutual()?;
    store_full(state, &escrow)
}
