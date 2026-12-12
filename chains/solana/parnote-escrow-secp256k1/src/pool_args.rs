// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `parnote-pool` `transact` arguments the escrow builds for its two CPIs
//! (`ESCROW_SECP256K1.md` Section 6, `CPI_INTERFACE.md` Sections 3 and 7).
//!
//! | Instruction | Escrow data | CPI data |
//! | :--- | :--- | :--- |
//! | `fund_swap_from_pool` (`0x0a`) | `0x0a \|\| 493 B` (494 B) | `0x01 \|\| 493 B` with `flags \|= 0x02`, then `terms_hash` (526 B) |
//! | `settle_to_pool` (`0x07`) | `0x07 \|\| 493 B` (494 B) | `0x01 \|\| 493 B` unchanged (494 B; `flags & 0x02` MUST be `0`) |
//!
//! Pure byte handling, no syscall, so host tests check the exact CPI bytes.

use parnote_cpi::{
    FLAG_HAS_ADAPTER_DATA_HASH, FLAGS_DEFINED, IX_TRANSACT, TRANSACT_DATA_LEN, TransactArgs, TransactView,
};

use crate::{constants::TRANSACT_FIELDS_LEN, error::SecpEscrowError};

/// Rebuilds the 494-byte `transact` instruction data (`0x01 || fields`) from
/// escrow instruction data `disc || fields` (exactly 494 bytes).
pub fn transact_data(escrow_data: &[u8]) -> Result<[u8; TRANSACT_DATA_LEN], SecpEscrowError> {
    let fields: &[u8; TRANSACT_FIELDS_LEN] = match escrow_data.split_first() {
        Some((_, rest)) => rest.try_into().map_err(|_| SecpEscrowError::InvalidInstructionData)?,
        None => return Err(SecpEscrowError::InvalidInstructionData),
    };
    let mut buf = [0u8; TRANSACT_DATA_LEN];
    buf[0] = IX_TRANSACT;
    buf[1..].copy_from_slice(fields);
    Ok(buf)
}

/// Parses rebuilt `transact` data and rejects reserved flag bits (the pool
/// rejects them too; failing early keeps the error local).
pub fn parse_transact(buf: &[u8; TRANSACT_DATA_LEN]) -> Result<TransactView<'_>, SecpEscrowError> {
    let v = TransactView::parse(buf).map_err(|_| SecpEscrowError::InvalidInstructionData)?;
    if v.flags & !FLAGS_DEFINED != 0 {
        return Err(SecpEscrowError::InvalidInstructionData);
    }
    Ok(v)
}

fn args(v: &TransactView<'_>, flags: u8, adapter_data_hash: Option<[u8; 32]>) -> TransactArgs {
    TransactArgs {
        proof: *v.proof,
        root: *v.root,
        nf_0: *v.nf_0,
        nf_1: *v.nf_1,
        cm_0: *v.cm_0,
        cm_1: *v.cm_1,
        public_in: v.public_in,
        public_out: v.public_out,
        fee: v.fee,
        root_index: v.root_index,
        flags,
        ct_0: *v.ct_0,
        ct_1: *v.ct_1,
        adapter_data_hash,
    }
}

/// `fund_swap_from_pool`: `flags | FLAG_HAS_ADAPTER_DATA_HASH` and
/// `adapter_data_hash = terms_hash`, appended by the escrow (never taken from
/// the caller). Encodes to 526 bytes.
pub fn fund_args(v: &TransactView<'_>, terms_hash: &[u8; 32]) -> TransactArgs {
    args(v, v.flags | FLAG_HAS_ADAPTER_DATA_HASH, Some(*terms_hash))
}

/// `settle_to_pool`: the caller's fields unchanged (`flags & 0x02 == 0` is
/// checked by `state::EscrowState::settle_check`). Encodes to 494 bytes.
pub fn deposit_args(v: &TransactView<'_>) -> TransactArgs {
    args(v, v.flags, None)
}
