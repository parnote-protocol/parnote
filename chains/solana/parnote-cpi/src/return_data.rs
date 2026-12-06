// SPDX-License-Identifier: MIT OR Apache-2.0
//! `transact` return data (`PROTOCOL_POOL.md` Section 12, `CPI_INTERFACE.md` Section 4).

use crate::{CpiError, POOL_PROGRAM_ID, RETURN_DATA_LEN};

/// `u64_le(leaf_idx) || new_root` (40 bytes).
#[inline]
pub fn encode_return_data(leaf_idx: u64, new_root: &[u8; 32]) -> [u8; RETURN_DATA_LEN] {
    let mut out = [0u8; RETURN_DATA_LEN];
    out[..8].copy_from_slice(&leaf_idx.to_le_bytes());
    out[8..].copy_from_slice(new_root);
    out
}

/// Parses exactly 40 bytes into `(leaf_idx, new_root)`.
#[inline]
pub fn parse_return_data(data: &[u8]) -> Result<(u64, [u8; 32]), CpiError> {
    let data: &[u8; RETURN_DATA_LEN] = data.try_into().map_err(|_| CpiError::InvalidReturnData)?;
    let (idx, root) = data.split_first_chunk::<8>().ok_or(CpiError::InvalidReturnData)?;
    let root: [u8; 32] = root.try_into().map_err(|_| CpiError::InvalidReturnData)?;
    Ok((u64::from_le_bytes(*idx), root))
}

/// Reads the return data after a `transact` CPI with `sol_get_return_data`,
/// checking that it was set by [`POOL_PROGRAM_ID`] and is exactly 40 bytes.
#[inline(never)]
pub fn read_transact_return_data() -> Result<(u64, [u8; 32]), CpiError> {
    crate::program_id::retain_devnet_sentinel();
    let rd = pinocchio::cpi::get_return_data().ok_or(CpiError::ReturnDataWrongProgram)?;
    if rd.program_id() != &POOL_PROGRAM_ID {
        return Err(CpiError::ReturnDataWrongProgram);
    }
    parse_return_data(rd.as_slice())
}
