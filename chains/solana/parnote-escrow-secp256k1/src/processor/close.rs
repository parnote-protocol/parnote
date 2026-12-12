// SPDX-License-Identifier: MIT OR Apache-2.0
//! Account closing: `close_unfunded` (`0x0b`) and `close_settled_state`
//! (`0x08`) (`ESCROW_SECP256K1.md` Section 6).
//!
//! | # | `close_unfunded` | `close_settled_state` |
//! | ---: | :--- | :--- |
//! | 0 | `escrow_state` (w) | `escrow_state` (w) |
//! | 1 | `escrow_vault` (w) | `alice_refund_auth` (w; signer for early close) |
//! | 2 | `state_rent_dest` (w; the stored `alice_refund_auth`) | `bob_claim_auth` (signer for early close) |
//! | 3 | System program | |
//!
//! `close_unfunded` returns every lamport of `escrow_state` and of the vault
//! (griefer dust only) to `state_rent_dest = alice_refund_auth`, zeroes the
//! data and closes the state. `close_settled_state` takes exactly 3 accounts
//! and exactly 1 byte of data, makes no CPI and never touches the vault:
//! settlement already left it at `0` lamports, and lamports sent to it after
//! settlement are burned (as in `parnote-escrow-ed25519`, Gate 2.2 F-1
//! option (c)). It returns every state lamport (including the excess rent kept
//! by the settlement shrink, `SECP-D1`) to `alice_refund_auth` and closes the state.

use pinocchio::{AccountView, Address, ProgramResult, cpi::Signer};

use super::{
    accounts::{
        Loaded, check_vault, close_state_to, load_full, load_state, now, require_key, require_system_program,
        require_writable, vault_seeds,
    },
    system,
};
use crate::error::SecpEscrowError;

/// Sweeps every vault lamport to `dest` (System `Transfer` signed by the vault seeds).
fn sweep_vault(vault: &AccountView, dest: &AccountView, terms_hash: &[u8; 32], vault_bump: u8) -> ProgramResult {
    let dust = vault.lamports();
    if dust == 0 {
        return Ok(());
    }
    let bump = [vault_bump];
    let seeds = vault_seeds(terms_hash, &bump);
    system::transfer(vault, dest, dust, &[Signer::from(&seeds)])
}

/// `close_unfunded`: permissionless once `now >= t0` on an `Unfunded` state.
#[inline(never)]
pub fn close_unfunded(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 1 {
        return Err(SecpEscrowError::InvalidInstructionData.into());
    }
    let [state, vault, dest, system_program] = accounts else {
        return Err(SecpEscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    require_system_program(system_program)?;
    let escrow = load_full(program_id, state, SecpEscrowError::WrongStatus)?;
    require_key(dest, &escrow.alice_refund_auth)?;
    require_writable(dest)?;
    check_vault(program_id, vault, &escrow.terms_hash, escrow.vault_bump)?;
    escrow.close_unfunded_check(now()?)?;

    sweep_vault(vault, dest, &escrow.terms_hash, escrow.vault_bump)?;
    if vault.lamports() != 0 {
        return Err(SecpEscrowError::VaultBalanceMismatch.into());
    }
    close_state_to(state, dest)
}

/// `close_settled_state`: after `settled_at + RETENTION`, or earlier when both
/// `alice_refund_auth` and `bob_claim_auth` sign. No CPI, no vault access.
#[inline(never)]
pub fn close_settled_state(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 1 {
        return Err(SecpEscrowError::InvalidInstructionData.into());
    }
    let [state, alice, bob] = accounts else {
        return Err(SecpEscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    let settled = match load_state(program_id, state)? {
        Loaded::Settled(s) => s,
        Loaded::Full(_) => return Err(SecpEscrowError::NotSettled.into()),
    };
    require_key(alice, &settled.alice_refund_auth)?;
    require_writable(alice)?;
    require_key(bob, &settled.bob_claim_auth)?;
    settled.close_check(now()?, alice.is_signer() && bob.is_signer())?;
    close_state_to(state, alice)
}
