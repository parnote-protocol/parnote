// SPDX-License-Identifier: MIT OR Apache-2.0
//! Account closing: `close_unfunded` (`0x0b`, Section 5.4) and
//! `close_settled_state` (`0x08`, Section 8.3).
//!
//! | # | `close_unfunded` | `close_settled_state` |
//! | ---: | :--- | :--- |
//! | 0 | `escrow_state` (w) | `escrow_state` (w) |
//! | 1 | `escrow_vault` (w) | `escrow_vault` (w) |
//! | 2 | `state_rent_dest` (w; the stored `alice_refund_auth`) | `alice_refund_auth` (w; signer for early close) |
//! | 3 | System program | `bob_claim_auth` (signer for early close) |
//! | 4 | | System program |
//!
//! Both return every lamport of `escrow_state` and of the vault to
//! `state_rent_dest = alice_refund_auth`, zero the data and close the state.
//!
//! # `close_settled_state` and post-settlement vault dust
//!
//! The 216-byte settled layout does not store `terms_hash` (Section 8.2), so
//! the program cannot derive the vault address or its signer seeds from the
//! state alone. `close_settled_state` therefore accepts two data forms:
//!
//! | Data | Behaviour |
//! | :--- | :--- |
//! | `0x08` (frozen encoding) | Closes the state; the vault account is neither validated nor touched, so lamports donated to the vault after settlement stay there (never owed to anyone) |
//! | `0x08 \|\| terms_hash[32]` | Additionally checks `terms_hash` against `escrow_state` (canonical PDA with the stored `state_bump`), checks the vault PDA (stored `vault_bump`), and sweeps every vault lamport to `alice_refund_auth`, leaving the vault at `0` |
//!
//! The extended form is a strict superset of the frozen interface; see the
//! Phase 2.2 build report (finding F-1) for the maintainer decision it needs.

use pinocchio::{AccountView, Address, ProgramResult, cpi::Signer};

use super::{
    accounts::{
        Loaded, check_vault, close_state_to, load_full, load_state, now, require_key, require_system_program,
        require_writable, vault_seeds,
    },
    system,
};
use crate::{constants::ESCROW_STATE_SEED, error::EscrowError};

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
        return Err(EscrowError::InvalidInstructionData.into());
    }
    let [state, vault, dest, system_program] = accounts else {
        return Err(EscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    require_system_program(system_program)?;
    let escrow = load_full(program_id, state, EscrowError::WrongStatus)?;
    require_key(dest, &escrow.alice_refund_auth)?;
    require_writable(dest)?;
    check_vault(program_id, vault, &escrow.terms_hash, escrow.vault_bump)?;
    escrow.close_unfunded_check(now()?)?;

    sweep_vault(vault, dest, &escrow.terms_hash, escrow.vault_bump)?;
    if vault.lamports() != 0 {
        return Err(EscrowError::VaultBalanceMismatch.into());
    }
    close_state_to(state, dest)
}

/// `close_settled_state`: after `settled_at + RETENTION`, or earlier when both
/// `alice_refund_auth` and `bob_claim_auth` sign.
#[inline(never)]
pub fn close_settled_state(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let terms_hash: Option<&[u8; 32]> = match data.len() {
        1 => None,
        33 => Some(data[1..].try_into().map_err(|_| EscrowError::InvalidInstructionData)?),
        _ => return Err(EscrowError::InvalidInstructionData.into()),
    };
    let [state, vault, alice, bob, system_program] = accounts else {
        return Err(EscrowError::WrongAccountCount.into());
    };
    require_writable(state)?;
    require_writable(vault)?;
    require_system_program(system_program)?;
    let settled = match load_state(program_id, state)? {
        Loaded::Settled(s) => s,
        Loaded::Full(_) => return Err(EscrowError::NotSettled.into()),
    };
    require_key(alice, &settled.alice_refund_auth)?;
    require_writable(alice)?;
    require_key(bob, &settled.bob_claim_auth)?;
    settled.close_check(now()?, alice.is_signer() && bob.is_signer())?;

    if let Some(th) = terms_hash {
        let pda = Address::derive_address(&[ESCROW_STATE_SEED, th], Some(settled.state_bump), program_id);
        if &pda != state.address() {
            return Err(EscrowError::TermsHashMismatch.into());
        }
        check_vault(program_id, vault, th, settled.vault_bump)?;
        sweep_vault(vault, alice, th, settled.vault_bump)?;
        if vault.lamports() != 0 {
            return Err(EscrowError::VaultBalanceMismatch.into());
        }
    }
    close_state_to(state, alice)
}
