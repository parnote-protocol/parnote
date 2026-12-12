// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `parnote-pool` `transact` arguments of the two bond CPIs (`BOND.md`
//! Sections 2, 7.2 and 7.9).
//!
//! | Instruction | Bond data | CPI data |
//! | :--- | :--- | :--- |
//! | `fund_bond_from_pool` (`0x01`) | `0x01 \|\| 493 B` (494 B) | `0x01 \|\| 493 B` with `flags = (flags & 0x01) \| 0x02`, then the bond `adapter_data_hash` (526 B) |
//! | `withdraw_to_pool` (`0x08`) | `0x08 \|\| 493 B` (494 B) | `0x01 \|\| 493 B` unchanged (494 B; `flags & 0x02` MUST be `0`) |
//!
//! Pure byte handling, no syscall. Reserved flag bits are rejected by
//! `state::BondState::fund_check` / `withdraw_check` in the normative order,
//! not here.

use parnote_cpi::{IX_TRANSACT, TRANSACT_DATA_LEN, TransactArgs, TransactView};

use crate::{constants::TRANSACT_FIELDS_LEN, error::BondError};

/// Rebuilds the 494-byte `transact` instruction data (`0x01 || fields`) from
/// bond instruction data `disc || fields` (exactly 494 bytes).
pub fn transact_data(bond_data: &[u8]) -> Result<[u8; TRANSACT_DATA_LEN], BondError> {
    let fields: &[u8; TRANSACT_FIELDS_LEN] = match bond_data.split_first() {
        Some((_, rest)) => rest.try_into().map_err(|_| BondError::InvalidInstructionData)?,
        None => return Err(BondError::InvalidInstructionData),
    };
    let mut buf = [0u8; TRANSACT_DATA_LEN];
    buf[0] = IX_TRANSACT;
    buf[1..].copy_from_slice(fields);
    Ok(buf)
}

/// Layout-only parse of rebuilt `transact` data (always succeeds on 494 bytes).
pub fn parse_transact(buf: &[u8; TRANSACT_DATA_LEN]) -> Result<TransactView<'_>, BondError> {
    TransactView::parse(buf).map_err(|_| BondError::InvalidInstructionData)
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

/// `fund_bond_from_pool`: `flags = (flags & FLAG_BIND_FEE_RECIPIENT) |
/// FLAG_HAS_ADAPTER_DATA_HASH` and the bond's own `adapter_data_hash`
/// (never taken from the caller). Encodes to 526 bytes.
pub fn fund_args(v: &TransactView<'_>, adapter_data_hash: &[u8; 32]) -> TransactArgs {
    args(v, crate::state::fund_cpi_flags(v.flags), Some(*adapter_data_hash))
}

/// `withdraw_to_pool`: the caller's fields unchanged. Encodes to 494 bytes.
pub fn deposit_args(v: &TransactView<'_>) -> TransactArgs {
    args(v, v.flags, None)
}
