// SPDX-License-Identifier: MIT OR Apache-2.0
//! Instruction dispatch (`ESCROW_SECP256K1.md` Section 6). Eleven instructions
//! exist (`0x00` to `0x0b` without `0x04`); `0x04` (`punish`) is rejected with
//! `InvalidInstructionData`. There is no admin, pause or upgrade logic. Every
//! instruction takes an exact number of accounts and an exact data length.

mod accounts;
mod close;
mod fund;
mod open;
mod settle;
mod system;
mod transitions;

use pinocchio::{AccountView, Address, ProgramResult};

use crate::{constants::*, error::SecpEscrowError};

/// Program entry: dispatches on the first instruction byte.
pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    match data.first() {
        Some(&IX_OPEN_SWAP_PUBLIC) => open::process(program_id, accounts, data, true),
        Some(&IX_SET_READY) => transitions::set_ready(program_id, accounts, data),
        Some(&IX_CLAIM) => transitions::claim(program_id, accounts, data),
        Some(&IX_REFUND) => transitions::refund(program_id, accounts, data),
        Some(&IX_CANCEL_MUTUAL) => transitions::cancel_mutual(program_id, accounts, data),
        Some(&IX_SETTLE_PUBLIC) => settle::settle_public(program_id, accounts, data),
        Some(&IX_SETTLE_TO_POOL) => settle::settle_to_pool(program_id, accounts, data),
        Some(&IX_CLOSE_SETTLED_STATE) => close::close_settled_state(program_id, accounts, data),
        Some(&IX_CREATE_SWAP) => open::process(program_id, accounts, data, false),
        Some(&IX_FUND_SWAP_FROM_POOL) => fund::process(program_id, accounts, data),
        Some(&IX_CLOSE_UNFUNDED) => close::close_unfunded(program_id, accounts, data),
        // `IX_PUNISH_REJECTED` (`0x04`) and every unknown discriminator.
        _ => Err(SecpEscrowError::InvalidInstructionData.into()),
    }
}
