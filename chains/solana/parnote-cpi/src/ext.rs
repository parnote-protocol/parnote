// SPDX-License-Identifier: MIT OR Apache-2.0
//! `ext_hash` (`PROTOCOL_POOL.md` Section 6).

use crate::{
    Address, CT_LEN, CT_TAG, EXT_PREIMAGE_LEN, EXT_TAG, FLAG_BIND_FEE_RECIPIENT, FLAG_HAS_ADAPTER_DATA_HASH,
    TransactArgs,
    hash::{sha256v, truncate248_msb},
};

const ZERO32: [u8; 32] = [0u8; 32];

/// Every value that enters `ext_hash`, before the zero-substitution rules.
///
/// The selection rules of `PROTOCOL_POOL.md` Section 6 are applied by
/// [`ext_preimage`]: an unused `depositor` / `recipient` / `fee_recipient` /
/// `adapter_data_hash` is replaced by `[0u8; 32]`, so callers pass the account
/// keys exactly as they appear in the instruction.
#[derive(Clone, Copy, Debug)]
pub struct ExtHashInputs<'a> {
    /// The `parnote-pool` program ID.
    pub program_id: &'a [u8; 32],
    /// Raw `flags` byte (all eight bits enter the preimage).
    pub flags: u8,
    /// Account #6.
    pub depositor: &'a [u8; 32],
    /// Account #7.
    pub recipient: &'a [u8; 32],
    /// Account #8.
    pub fee_recipient: &'a [u8; 32],
    /// The appended `adapter_data_hash`; only read when `flags & 0x02 != 0`
    /// (`None` then contributes `[0u8; 32]`, but such data is rejected by the pool).
    pub adapter_data_hash: Option<&'a [u8; 32]>,
    /// `public_in`.
    pub public_in: u64,
    /// `public_out`.
    pub public_out: u64,
    /// `fee`.
    pub fee: u64,
    /// `ct_0[89]`.
    pub ct_0: &'a [u8; CT_LEN],
    /// `ct_1[89]`.
    pub ct_1: &'a [u8; CT_LEN],
}

/// `SHA256("parnote-ct-v3" || ct_0[89] || ct_1[89])`.
#[inline]
pub fn ct_hash(ct_0: &[u8; CT_LEN], ct_1: &[u8; CT_LEN]) -> [u8; 32] {
    sha256v(&[CT_TAG, ct_0, ct_1])
}

/// The 231-byte `ext_hash` preimage with the zero-substitution rules applied.
///
/// `ct_digest` is [`ct_hash`] of the two ciphertexts.
pub fn ext_preimage(i: &ExtHashInputs<'_>, ct_digest: &[u8; 32]) -> [u8; EXT_PREIMAGE_LEN] {
    let depositor = if i.public_in > 0 { i.depositor } else { &ZERO32 };
    let recipient = if i.public_out > 0 { i.recipient } else { &ZERO32 };
    let fee_recipient = if i.flags & FLAG_BIND_FEE_RECIPIENT != 0 { i.fee_recipient } else { &ZERO32 };
    let adapter = match (i.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0, i.adapter_data_hash) {
        (true, Some(h)) => h,
        _ => &ZERO32,
    };
    let mut p = [0u8; EXT_PREIMAGE_LEN];
    let mut o = 0usize;
    for part in [
        &EXT_TAG[..],
        &i.program_id[..],
        &[i.flags][..],
        &depositor[..],
        &recipient[..],
        &fee_recipient[..],
        &adapter[..],
        &i.public_in.to_le_bytes()[..],
        &i.public_out.to_le_bytes()[..],
        &i.fee.to_le_bytes()[..],
        &ct_digest[..],
    ] {
        p[o..o + part.len()].copy_from_slice(part);
        o += part.len();
    }
    p
}

/// `ext_hash = Truncate248_MSB(SHA256(preimage))` from raw inputs.
#[inline]
pub fn ext_hash_from_inputs(i: &ExtHashInputs<'_>) -> [u8; 32] {
    let ct_digest = ct_hash(i.ct_0, i.ct_1);
    let pre = ext_preimage(i, &ct_digest);
    truncate248_msb(&sha256v(&[&pre]))
}

/// `ext_hash(program_id, &TransactArgs, depositor, recipient, fee_recipient)`
/// (`CPI_INTERFACE.md` Section 2), for off-chain proof construction and
/// adapter self-checks. Pass the account keys exactly as they will appear at
/// positions #6, #7 and #8; unused ones are zeroed by the formula.
pub fn ext_hash(
    program_id: &Address,
    args: &TransactArgs,
    depositor: &Address,
    recipient: &Address,
    fee_recipient: &Address,
) -> [u8; 32] {
    ext_hash_from_inputs(&ExtHashInputs {
        program_id: program_id.as_array(),
        flags: args.flags,
        depositor: depositor.as_array(),
        recipient: recipient.as_array(),
        fee_recipient: fee_recipient.as_array(),
        adapter_data_hash: args.adapter_data_hash.as_ref(),
        public_in: args.public_in,
        public_out: args.public_out,
        fee: args.fee,
        ct_0: &args.ct_0,
        ct_1: &args.ct_1,
    })
}
