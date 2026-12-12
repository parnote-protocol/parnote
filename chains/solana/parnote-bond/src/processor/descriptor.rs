// SPDX-License-Identifier: MIT OR Apache-2.0
//! The descriptor and unlock transitions (`BOND.md` Sections 7.4 to 7.7).
//!
//! | Disc | Instruction | Accounts | Data after the discriminator |
//! | :--- | :--- | :--- | :--- |
//! | `0x03` | `update_descriptor` | `authority` (s), `bond_pda` (w) | `onion_v3_pubkey(32)`, `supported_assets_bitmask(8 LE)` |
//! | `0x04` | `rotate_hot_key` | `cold_authority` (s), `new_hot_pubkey` (s), `bond_pda` (w) | none |
//! | `0x05` | `request_unlock` | `cold_authority` (s), `bond_pda` (w) | none |
//! | `0x06` | `cancel_unlock` | `cold_authority` (s), `bond_pda` (w) | none |
//!
//! None of them moves lamports or charges a fee.

use pinocchio::{AccountView, Address, ProgramResult};

use super::accounts::{load_bond, require_signer, require_writable, slot, store_bond};
use crate::{constants::UPDATE_DESCRIPTOR_DATA_LEN, error::BondError};

#[inline]
fn no_data(data: &[u8]) -> ProgramResult {
    if data.len() == 1 { Ok(()) } else { Err(BondError::InvalidInstructionData.into()) }
}

/// `update_descriptor`, signed by the hot or the cold key.
#[inline(never)]
pub fn update_descriptor(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != UPDATE_DESCRIPTOR_DATA_LEN {
        return Err(BondError::InvalidInstructionData.into());
    }
    let [authority, bond] = accounts else {
        return Err(BondError::WrongAccountCount.into());
    };
    require_signer(authority)?;
    require_writable(bond)?;
    let mut s = load_bond(program_id, bond)?;
    let mut onion = [0u8; 32];
    onion.copy_from_slice(&data[1..33]);
    let mut assets = [0u8; 8];
    assets.copy_from_slice(&data[33..41]);
    s.update_descriptor(slot()?, authority.address().as_array(), &onion, u64::from_le_bytes(assets))?;
    store_bond(bond, &s)
}

/// `rotate_hot_key`, signed by the cold key and the new hot key.
#[inline(never)]
pub fn rotate_hot_key(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    no_data(data)?;
    let [cold, new_hot, bond] = accounts else {
        return Err(BondError::WrongAccountCount.into());
    };
    require_signer(cold)?;
    require_signer(new_hot)?;
    require_writable(bond)?;
    let mut s = load_bond(program_id, bond)?;
    let cold_matches = cold.address().as_array() == &s.cold_authority;
    s.rotate_hot_key(slot()?, cold_matches, new_hot.address().as_array())?;
    store_bond(bond, &s)
}

/// `request_unlock` (`request = true`) or `cancel_unlock` (`request = false`).
#[inline(never)]
pub fn unlock(program_id: &Address, accounts: &mut [AccountView], data: &[u8], request: bool) -> ProgramResult {
    no_data(data)?;
    let [cold, bond] = accounts else {
        return Err(BondError::WrongAccountCount.into());
    };
    require_signer(cold)?;
    require_writable(bond)?;
    let mut s = load_bond(program_id, bond)?;
    let cold_matches = cold.address().as_array() == &s.cold_authority;
    if request {
        s.request_unlock(slot()?, cold_matches)?;
    } else {
        s.cancel_unlock(slot()?, cold_matches)?;
    }
    store_bond(bond, &s)
}
