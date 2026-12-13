// SPDX-License-Identifier: MIT OR Apache-2.0
//! The live-state transitions (`ESCROW_ED25519.md` Section 6.2).
//!
//! | Disc | Instruction | Accounts | Data after the discriminator |
//! | :--- | :--- | :--- | :--- |
//! | `0x01` | `set_ready` | `escrow_state` (w), `alice_refund_auth` (s), `escrow_vault` (w), `bob_claim_auth` (w iff `claim_stipend > 0` and payable), System program | none |
//! | `0x02` | `claim` | `escrow_state` (w), `bob_claim_auth` (s) | `s_b` (32 B LE) |
//! | `0x03` | `refund` | `escrow_state` (w), `alice_refund_auth` (s) | `s_a` (32 B LE) |
//! | `0x04` | `punish` | `escrow_state` (w), `bob_claim_auth` (s) | none |
//! | `0x05` | `cancel_mutual` | `escrow_state` (w), `alice_refund_auth` (s), `bob_claim_auth` (s) | none |
//!
//! `claim`, `refund` and `punish` touch exactly two accounts and involve no
//! CPI, no Groth16, no root and no TVL check (Section 6.2, `CPI_INTERFACE.md`
//! Section 5), so an honest reveal can fail only by landing outside its window.

use pinocchio::{AccountView, Address, ProgramResult, cpi::Signer};

use super::{
    accounts::{
        check_vault, clock, is_unpayable_bob, last_restart_slot, load_full, now, rent_min, require_auth, require_key,
        require_system_program, require_writable, store_full, vault_seeds,
    },
    system,
};
use crate::{constants::SCALAR_LEN, curve::SyscallCurve, error::EscrowError};

/// `data` is exactly the discriminator.
#[inline]
fn no_data(data: &[u8]) -> ProgramResult {
    if data.len() == 1 { Ok(()) } else { Err(EscrowError::InvalidInstructionData.into()) }
}

/// `set_ready`: `Open -> Ready`, disburses `claim_stipend` from the vault to `bob_claim_auth`.
#[inline(never)]
pub fn set_ready(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    no_data(data)?;
    let [state, alice, vault, bob, system_program] = accounts else {
        return Err(EscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    require_system_program(system_program)?;
    let mut escrow = load_full(program_id, state, EscrowError::WrongStatus)?;
    require_auth(alice, &escrow.alice_refund_auth)?;
    require_key(bob, &escrow.bob_claim_auth)?;
    let bob_unpayable = is_unpayable_bob(bob);
    if escrow.claim_stipend > 0 && !bob_unpayable && !bob.is_writable() {
        return Err(EscrowError::AccountNotWritable.into());
    }
    check_vault(program_id, vault, &escrow.terms_hash, escrow.vault_bump)?;

    let bob_rent_min = rent_min(bob.data_len())?;
    let stipend = escrow.set_ready(now()?, bob.lamports(), bob_rent_min, bob_unpayable)?;
    if stipend > 0 {
        let bump = [escrow.vault_bump];
        let seeds = vault_seeds(&escrow.terms_hash, &bump);
        system::transfer(vault, bob, stipend, &[Signer::from(&seeds)])?;
    }
    store_full(state, &escrow)
}

/// Which secret a reveal publishes.
#[derive(Clone, Copy)]
pub enum Reveal {
    /// `claim(s_b)` by `bob_claim_auth`.
    Claim,
    /// `refund(s_a)` by `alice_refund_auth`.
    Refund,
}

/// `claim(s_b)` (`Ready -> Claimed`) or `refund(s_a)` (`Open|Ready -> Refunded`).
#[inline(never)]
pub fn reveal(program_id: &Address, accounts: &mut [AccountView], data: &[u8], which: Reveal) -> ProgramResult {
    let s: &[u8; SCALAR_LEN] = match data.split_first() {
        Some((_, rest)) => rest.try_into().map_err(|_| EscrowError::InvalidInstructionData)?,
        None => return Err(EscrowError::InvalidInstructionData.into()),
    };
    let [state, auth] = accounts else {
        return Err(EscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    let mut escrow = load_full(program_id, state, EscrowError::WrongStatus)?;
    let now = now()?;
    match which {
        Reveal::Claim => {
            require_auth(auth, &escrow.bob_claim_auth)?;
            escrow.claim(&SyscallCurve, now, s)?;
        }
        Reveal::Refund => {
            require_auth(auth, &escrow.alice_refund_auth)?;
            escrow.refund(&SyscallCurve, now, s)?;
        }
    }
    store_full(state, &escrow)
}

/// `punish`: `Open|Ready -> Punished` at `now >= t2` after any post-restart grace delay, signed by `bob_claim_auth`.
#[inline(never)]
pub fn punish(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    no_data(data)?;
    let [state, bob] = accounts else {
        return Err(EscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    let mut escrow = load_full(program_id, state, EscrowError::WrongStatus)?;
    require_auth(bob, &escrow.bob_claim_auth)?;
    let clk = clock()?;
    let lrs = last_restart_slot()?;
    escrow.punish(clk.unix_timestamp, clk.slot, lrs)?;
    store_full(state, &escrow)
}

/// `cancel_mutual`: `Open|Ready -> Cancelled` (no `now < t2` cutoff), co-signed by both auths.
#[inline(never)]
pub fn cancel_mutual(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    no_data(data)?;
    let [state, alice, bob] = accounts else {
        return Err(EscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    let mut escrow = load_full(program_id, state, EscrowError::WrongStatus)?;
    require_auth(alice, &escrow.alice_refund_auth)?;
    require_auth(bob, &escrow.bob_claim_auth)?;
    escrow.cancel_mutual()?;
    store_full(state, &escrow)
}
