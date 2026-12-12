// SPDX-License-Identifier: MIT OR Apache-2.0
//! The 221-byte `adapter_data_hash` preimage (`BOND.md` Section 6).

use parnote_cpi::hash::sha256v;

use crate::constants::{ADAPTER_HASH_PREIMAGE_LEN, ADAPTER_HASH_TAG};

/// `tag || program_id || POOL_PROGRAM_ID || bond_pda || vault_pda || tier_id ||
/// tier_lamports (u64 LE) || cold_authority || hot_pubkey` (221 bytes).
#[allow(clippy::too_many_arguments)]
pub fn preimage(
    program_id: &[u8; 32],
    pool_program_id: &[u8; 32],
    bond_pda: &[u8; 32],
    vault_pda: &[u8; 32],
    tier_id: u8,
    tier_lamports: u64,
    cold_authority: &[u8; 32],
    hot_pubkey: &[u8; 32],
) -> [u8; ADAPTER_HASH_PREIMAGE_LEN] {
    let mut p = [0u8; ADAPTER_HASH_PREIMAGE_LEN];
    let mut o = 0usize;
    for part in [
        &ADAPTER_HASH_TAG[..],
        &program_id[..],
        &pool_program_id[..],
        &bond_pda[..],
        &vault_pda[..],
        &[tier_id][..],
        &tier_lamports.to_le_bytes()[..],
        &cold_authority[..],
        &hot_pubkey[..],
    ] {
        p[o..o + part.len()].copy_from_slice(part);
        o += part.len();
    }
    p
}

/// `SHA256(preimage)`, using the runtime `program_id` and the cluster's `parnote_cpi::POOL_PROGRAM_ID`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn adapter_data_hash(
    program_id: &[u8; 32],
    bond_pda: &[u8; 32],
    vault_pda: &[u8; 32],
    tier_id: u8,
    tier_lamports: u64,
    cold_authority: &[u8; 32],
    hot_pubkey: &[u8; 32],
) -> [u8; 32] {
    let pre = preimage(
        program_id,
        parnote_cpi::POOL_PROGRAM_ID.as_array(),
        bond_pda,
        vault_pda,
        tier_id,
        tier_lamports,
        cold_authority,
        hot_pubkey,
    );
    sha256v(&[&pre])
}
