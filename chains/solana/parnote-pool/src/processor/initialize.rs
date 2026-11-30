// SPDX-License-Identifier: MIT OR Apache-2.0
//! `initialize` (`0x00`, `PROTOCOL_POOL.md` Section 5.1).
//!
//! | # | Account | Flags |
//! | ---: | :--- | :--- |
//! | 0 | `payer` | writable, signer |
//! | 1 | `pool_state` PDA | writable |
//! | 2 | `pool_vault` PDA | writable |
//! | 3 | `root_history` | writable; owner `parnote-pool`, 131,072 bytes, rent-exempt, all zero |
//! | 4 | System program | |

use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::{Seed, Signer},
    sysvars::{Sysvar, clock::Clock, rent::Rent},
};

use super::system;
use crate::{
    constants::{POOL_STATE_LEN, POOL_STATE_SEED, POOL_VAULT_SEED, ROOT_HISTORY_ACCOUNT_LEN},
    crypto::ChainCrypto,
    error::PoolError,
    layout::{PoolStateAccount, root_history_mut},
    state::{InitParams, initialize_state},
    vk::EMBEDDED_VK,
};

/// Processes `initialize`. Permissionless and callable exactly once.
#[inline(never)]
pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 1 {
        return Err(PoolError::InvalidInstructionData.into());
    }
    // Exactly 5 accounts: trailing accounts are rejected, not ignored.
    let [payer, pool_state, pool_vault, root_history, system_program] = accounts else {
        return Err(PoolError::WrongAccountCount.into());
    };

    if !payer.is_signer() {
        return Err(PoolError::MissingSignature.into());
    }
    if !(payer.is_writable() && pool_state.is_writable() && pool_vault.is_writable() && root_history.is_writable()) {
        return Err(PoolError::AccountNotWritable.into());
    }
    if !system::is_system_program(system_program) {
        return Err(PoolError::InvalidSystemProgram.into());
    }
    let (state_pda, state_bump) = Address::find_program_address(&[POOL_STATE_SEED], program_id);
    if pool_state.address() != &state_pda {
        return Err(PoolError::InvalidPoolState.into());
    }
    let (vault_pda, vault_bump) = Address::find_program_address(&[POOL_VAULT_SEED], program_id);
    if pool_vault.address() != &vault_pda {
        return Err(PoolError::InvalidPoolVault.into());
    }

    // Effect 1: callable exactly once.
    if pool_state.owned_by(program_id) || pool_vault.owned_by(program_id) {
        return Err(PoolError::AlreadyInitialized.into());
    }
    // Griefing-immune creation: pre-funded dust is accepted, anything else is not.
    if !system::is_empty_system_account(pool_state) || !system::is_empty_system_account(pool_vault) {
        return Err(PoolError::InvalidAccountState.into());
    }
    let rent = Rent::get()?;
    check_root_history(program_id, root_history, payer, rent.try_minimum_balance(ROOT_HISTORY_ACCOUNT_LEN)?)?;

    let rent_min_0 = rent.try_minimum_balance(0)?;
    let rent_state = rent.try_minimum_balance(POOL_STATE_LEN)?;
    let clock = Clock::get()?;

    // Effect 2a: pool_state, 1,144 bytes (top up, Allocate, Assign).
    let state_bump_seed = [state_bump];
    let state_seeds = [Seed::from(POOL_STATE_SEED), Seed::from(&state_bump_seed)];
    let shortfall = rent_state.saturating_sub(pool_state.lamports());
    if shortfall > 0 {
        system::transfer(payer, pool_state, shortfall)?;
    }
    system::allocate(pool_state, POOL_STATE_LEN as u64, Signer::from(&state_seeds))?;
    system::assign(pool_state, program_id, Signer::from(&state_seeds))?;

    // Effect 2b: pool_vault, 0 bytes, funded with exactly rent_min_0 from payer;
    // pre-existing dust stays on top as an untracked donation.
    let vault_bump_seed = [vault_bump];
    let vault_seeds = [Seed::from(POOL_VAULT_SEED), Seed::from(&vault_bump_seed)];
    system::transfer(payer, pool_vault, rent_min_0)?;
    system::assign(pool_vault, program_id, Signer::from(&vault_seeds))?;

    // Effect 3: state and history[0].
    let root_history_key = *root_history.address().as_array();
    let mut state_data = pool_state.try_borrow_mut()?;
    let mut history_data = root_history.try_borrow_mut()?;
    let state = PoolStateAccount::from_bytes_mut(&mut state_data).ok_or(PoolError::InvalidPoolState)?;
    let history = root_history_mut(&mut history_data).ok_or(PoolError::InvalidRootHistory)?;
    let crypto = ChainCrypto { program_id: program_id.as_array(), vk: &EMBEDDED_VK };
    initialize_state(
        state,
        history,
        &crypto,
        &InitParams {
            state_bump,
            vault_bump,
            deploy_ts: clock.unix_timestamp,
            slot: clock.slot,
            rent_min_0,
            root_history_key: &root_history_key,
        },
    );
    Ok(())
}

/// `root_history`: owned by the pool, exactly 131,072 bytes, rent-exempt, all
/// zero, and distinct from the other accounts (it is bound for the life of the pool).
///
/// Rent exemption is essential: a 0-lamport account built in the same
/// transaction with `Allocate` + `Assign` would otherwise pass, be purged by
/// the runtime at commit, and leave the `--final` pool bound to an address
/// that no longer exists (permanently bricked).
#[inline(never)]
fn check_root_history(
    program_id: &Address,
    root_history: &AccountView,
    payer: &AccountView,
    rent_exempt_min: u64,
) -> ProgramResult {
    if !root_history.owned_by(program_id)
        || root_history.data_len() != ROOT_HISTORY_ACCOUNT_LEN
        || root_history.lamports() < rent_exempt_min
        || root_history.address() == payer.address()
    {
        return Err(PoolError::InvalidRootHistory.into());
    }
    let data = root_history.try_borrow()?;
    let (words, rest) = data.as_chunks::<8>();
    if !rest.is_empty() || words.iter().any(|w| u64::from_ne_bytes(*w) != 0) {
        return Err(PoolError::InvalidRootHistory.into());
    }
    Ok(())
}
