// SPDX-License-Identifier: MIT OR Apache-2.0
//! Errors of the client-side encoding helpers.

use pinocchio::error::ProgramError;

/// An encoding or decoding error in `parnote-cpi`.
///
/// These errors are raised by the adapter or client side before anything is
/// sent to the pool. The pool has its own error type; numeric error codes are
/// implementation-defined (`PROTOCOL_POOL.md` Section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpiError {
    /// Instruction data is not exactly 494 or 526 bytes, the discriminator is not `0x01`,
    /// or (in [`crate::TransactArgs::decode`]) reserved `flags` bits are set.
    InvalidTransactData,
    /// `flags & FLAG_HAS_ADAPTER_DATA_HASH` disagrees with the presence of `adapter_data_hash`.
    AdapterHashMismatch,
    /// Return data is not exactly 40 bytes.
    InvalidReturnData,
    /// Return data was not set by `POOL_PROGRAM_ID` (or no return data was set).
    ReturnDataWrongProgram,
}

impl From<CpiError> for ProgramError {
    fn from(e: CpiError) -> Self {
        match e {
            CpiError::InvalidTransactData | CpiError::AdapterHashMismatch => ProgramError::InvalidInstructionData,
            CpiError::InvalidReturnData | CpiError::ReturnDataWrongProgram => ProgramError::InvalidAccountData,
        }
    }
}
