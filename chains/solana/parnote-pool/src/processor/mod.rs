// SPDX-License-Identifier: MIT OR Apache-2.0
//! Instruction dispatch. Exactly two instructions exist: `initialize` (`0x00`)
//! and `transact` (`0x01`). There is no admin, pause, upgrade or swap logic.

#![forbid(unsafe_code)]

mod initialize;
mod system;
mod transact;

use pinocchio::{AccountView, Address, ProgramResult};

use crate::{
    constants::{IX_INITIALIZE, IX_TRANSACT},
    error::PoolError,
};

/// Program entry: dispatches on the first instruction byte.
pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    match data.first() {
        Some(&IX_INITIALIZE) => initialize::process(program_id, accounts, data),
        Some(&IX_TRANSACT) => transact::process(program_id, accounts, data),
        _ => Err(PoolError::InvalidInstructionData.into()),
    }
}
