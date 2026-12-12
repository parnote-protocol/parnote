// SPDX-License-Identifier: MIT OR Apache-2.0
//! Instruction dispatch (`BOND.md` Section 7). Exactly nine instructions exist
//! (`0x00` to `0x08`); there is no admin, pause or upgrade logic. Every
//! instruction takes an exact number of accounts ([`crate::constants::IX_ACCOUNTS`])
//! and an exact data length.

mod accounts;
mod create;
mod descriptor;
mod fund;
mod system;
mod withdraw;

use pinocchio::{AccountView, Address, ProgramResult};

use crate::{constants::*, error::BondError};

/// Program entry: dispatches on the first instruction byte.
pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    match data.first() {
        Some(&IX_CREATE_BOND) => create::create_bond(program_id, accounts, data),
        Some(&IX_FUND_BOND_FROM_POOL) => fund::fund_bond_from_pool(program_id, accounts, data),
        Some(&IX_CLOSE_UNFUNDED) => withdraw::close_unfunded(program_id, accounts, data),
        Some(&IX_UPDATE_DESCRIPTOR) => descriptor::update_descriptor(program_id, accounts, data),
        Some(&IX_ROTATE_HOT_KEY) => descriptor::rotate_hot_key(program_id, accounts, data),
        Some(&IX_REQUEST_UNLOCK) => descriptor::unlock(program_id, accounts, data, true),
        Some(&IX_CANCEL_UNLOCK) => descriptor::unlock(program_id, accounts, data, false),
        Some(&IX_WITHDRAW_PUBLIC) => withdraw::withdraw_public(program_id, accounts, data),
        Some(&IX_WITHDRAW_TO_POOL) => withdraw::withdraw_to_pool(program_id, accounts, data),
        _ => Err(BondError::InvalidInstructionData.into()),
    }
}
