// SPDX-License-Identifier: MIT OR Apache-2.0
//! `create_bond` (`0x00`, `BOND.md` Section 7.1).
//!
//! | # | Account | Flags |
//! | ---: | :--- | :--- |
//! | 0 | `fee_payer` | writable, signer |
//! | 1 | `cold_authority` | signer |
//! | 2 | `hot_pubkey` | signer |
//! | 3 | `bond_pda` | writable; uninitialized System-owned |
//! | 4 | System program | |
//!
//! Data (65 B): `[0x00, bonded_lamports(8 LE), salt(16), onion_v3_pubkey(32), supported_assets_bitmask(8 LE)]`.

use pinocchio::{AccountView, Address, ProgramResult, cpi::Signer};

use super::{
    accounts::{bond_seeds, rent_min, require_signer, require_system_program, require_writable, store_bond},
    system,
};
use crate::{
    constants::{BOND_SEED, BOND_STATE_LEN, CREATE_BOND_DATA_LEN, SALT_LEN, VAULT_SEED},
    error::BondError,
    state::{BondState, create_top_up, validate_create},
};

#[inline]
fn arr<const N: usize>(d: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&d[at..at + N]);
    out
}

/// Processes `create_bond`.
#[inline(never)]
pub fn create_bond(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != CREATE_BOND_DATA_LEN {
        return Err(BondError::InvalidInstructionData.into());
    }
    let [fee_payer, cold, hot, bond, system_program] = accounts else {
        return Err(BondError::WrongAccountCount.into());
    };
    require_signer(fee_payer)?;
    require_writable(fee_payer)?;
    require_signer(cold)?;
    require_signer(hot)?;
    require_writable(bond)?;
    require_system_program(system_program)?;

    let bonded_lamports = u64::from_le_bytes(arr(data, 1));
    let salt: [u8; SALT_LEN] = arr(data, 9);
    let onion: [u8; 32] = arr(data, 25);
    let assets = u64::from_le_bytes(arr(data, 57));
    let cold_key = *cold.address().as_array();
    let hot_key = *hot.address().as_array();

    // Semantic checks in the reference order: amount, cold != hot, onion, assets, alias, uninitialized.
    validate_create(bonded_lamports, &cold_key, &hot_key, &onion, assets)?;
    if fee_payer.address() == bond.address() {
        return Err(BondError::AliasedRecipient.into());
    }
    let (bond_pda, bond_bump) = Address::find_program_address(&[BOND_SEED, &cold_key, &salt], program_id);
    if &bond_pda != bond.address() {
        return Err(BondError::InvalidPda.into());
    }
    if bond.owned_by(program_id) || !bond.is_data_empty() {
        return Err(BondError::AccountAlreadyInitialized.into());
    }
    if !bond.owned_by(&system::SYSTEM_PROGRAM) {
        return Err(BondError::InvalidOwner.into());
    }
    let (_, vault_bump) = Address::find_program_address(&[VAULT_SEED, bond_pda.as_ref()], program_id);

    // Griefing-immune creation: top up only the rent shortfall, then Allocate and Assign.
    let top_up = create_top_up(rent_min(BOND_STATE_LEN)?, bond.lamports());
    if top_up > 0 {
        system::transfer(fee_payer, bond, top_up, &[])?;
    }
    let bump = [bond_bump];
    let seeds = bond_seeds(&cold_key, &salt, &bump);
    system::allocate(bond, BOND_STATE_LEN as u64, Signer::from(&seeds))?;
    system::assign(bond, program_id, Signer::from(&seeds))?;

    let s = BondState::new_unfunded(bonded_lamports, bond_bump, vault_bump, &cold_key, &hot_key, &onion, assets, &salt);
    store_bond(bond, &s)
}
