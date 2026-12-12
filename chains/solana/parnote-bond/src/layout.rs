// SPDX-License-Identifier: MIT OR Apache-2.0
//! The 168-byte `BondState` (`BOND.md` Section 5.2, little-endian).
//!
//! Decoding is strict: wrong length, `version` or `state`, a `bonded_lamports`
//! below `MIN_BOND_LAMPORTS` or not a multiple of it, or a non-zero reserved
//! byte, is rejected, so only layouts this program wrote are ever accepted
//! (`BOND-D2`).

use crate::{
    cluster::bond_amount_ok,
    constants::{BOND_STATE_LEN, BOND_VERSION, SALT_LEN},
    state::{BondState, BondStatus},
};

/// Byte offsets (`BOND.md` Section 5.2).
pub mod offsets {
    /// `version` (`u8`, `1`).
    pub const VERSION: usize = 0;
    /// `state` (`u8`).
    pub const STATE: usize = 1;
    /// `bond_bump` (`u8`).
    pub const BOND_BUMP: usize = 2;
    /// `vault_bump` (`u8`).
    pub const VAULT_BUMP: usize = 3;
    /// `_reserved0[4]`.
    pub const RESERVED_0: usize = 4;
    /// `bonded_lamports` (`u64`, 8-byte aligned for `dataSlice` scans).
    pub const BONDED_LAMPORTS: usize = 8;
    /// `cold_authority[32]`.
    pub const COLD_AUTHORITY: usize = 16;
    /// `hot_pubkey[32]`.
    pub const HOT_PUBKEY: usize = 48;
    /// `onion_v3_pubkey[32]`.
    pub const ONION_V3_PUBKEY: usize = 80;
    /// `supported_assets_bitmask` (`u64`).
    pub const SUPPORTED_ASSETS: usize = 112;
    /// `descriptor_rev` (`u64`).
    pub const DESCRIPTOR_REV: usize = 120;
    /// `funded_slot` (`u64`).
    pub const FUNDED_SLOT: usize = 128;
    /// `unlock_requested_slot` (`u64`).
    pub const UNLOCK_REQUESTED_SLOT: usize = 136;
    /// `descriptor_updated_slot` (`u64`).
    pub const DESCRIPTOR_UPDATED_SLOT: usize = 144;
    /// `salt[16]`.
    pub const SALT: usize = 152;

    /// `(name, offset, size)` of every field, in order.
    pub const FIELDS: [(&str, usize, usize); 15] = [
        ("version", VERSION, 1),
        ("state", STATE, 1),
        ("bond_bump", BOND_BUMP, 1),
        ("vault_bump", VAULT_BUMP, 1),
        ("_reserved0", RESERVED_0, 4),
        ("bonded_lamports", BONDED_LAMPORTS, 8),
        ("cold_authority", COLD_AUTHORITY, 32),
        ("hot_pubkey", HOT_PUBKEY, 32),
        ("onion_v3_pubkey", ONION_V3_PUBKEY, 32),
        ("supported_assets_bitmask", SUPPORTED_ASSETS, 8),
        ("descriptor_rev", DESCRIPTOR_REV, 8),
        ("funded_slot", FUNDED_SLOT, 8),
        ("unlock_requested_slot", UNLOCK_REQUESTED_SLOT, 8),
        ("descriptor_updated_slot", DESCRIPTOR_UPDATED_SLOT, 8),
        ("salt", SALT, 16),
    ];
}

const _: () = {
    let f = offsets::FIELDS;
    let mut at = 0;
    let mut i = 0;
    while i < f.len() {
        assert!(f[i].1 == at);
        at += f[i].2;
        i += 1;
    }
    assert!(at == BOND_STATE_LEN);
};

#[inline]
fn arr<const N: usize>(d: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&d[at..at + N]);
    out
}

#[inline]
fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(arr(d, at))
}

/// Strict decoding; `None` for anything this program would never write.
pub fn decode(d: &[u8]) -> Option<BondState> {
    use offsets::*;
    if d.len() != BOND_STATE_LEN || d[VERSION] != BOND_VERSION {
        return None;
    }
    if d[RESERVED_0..BONDED_LAMPORTS].iter().any(|&b| b != 0) {
        return None;
    }
    let state = BondStatus::from_u8(d[STATE])?;
    let bonded_lamports = u64_at(d, BONDED_LAMPORTS);
    if !bond_amount_ok(bonded_lamports) {
        return None;
    }
    Some(BondState {
        state,
        bonded_lamports,
        bond_bump: d[BOND_BUMP],
        vault_bump: d[VAULT_BUMP],
        cold_authority: arr(d, COLD_AUTHORITY),
        hot_pubkey: arr(d, HOT_PUBKEY),
        onion_v3_pubkey: arr(d, ONION_V3_PUBKEY),
        supported_assets_bitmask: u64_at(d, SUPPORTED_ASSETS),
        descriptor_rev: u64_at(d, DESCRIPTOR_REV),
        funded_slot: u64_at(d, FUNDED_SLOT),
        unlock_requested_slot: u64_at(d, UNLOCK_REQUESTED_SLOT),
        salt: arr::<SALT_LEN>(d, SALT),
        descriptor_updated_slot: u64_at(d, DESCRIPTOR_UPDATED_SLOT),
    })
}

/// Encodes `s` into `d` (exactly 168 bytes); `false` on a wrong length.
pub fn encode(s: &BondState, d: &mut [u8]) -> bool {
    use offsets::*;
    if d.len() != BOND_STATE_LEN {
        return false;
    }
    d.fill(0);
    d[VERSION] = BOND_VERSION;
    d[STATE] = s.state as u8;
    d[BOND_BUMP] = s.bond_bump;
    d[VAULT_BUMP] = s.vault_bump;
    d[BONDED_LAMPORTS..COLD_AUTHORITY].copy_from_slice(&s.bonded_lamports.to_le_bytes());
    d[COLD_AUTHORITY..HOT_PUBKEY].copy_from_slice(&s.cold_authority);
    d[HOT_PUBKEY..ONION_V3_PUBKEY].copy_from_slice(&s.hot_pubkey);
    d[ONION_V3_PUBKEY..SUPPORTED_ASSETS].copy_from_slice(&s.onion_v3_pubkey);
    d[SUPPORTED_ASSETS..DESCRIPTOR_REV].copy_from_slice(&s.supported_assets_bitmask.to_le_bytes());
    d[DESCRIPTOR_REV..FUNDED_SLOT].copy_from_slice(&s.descriptor_rev.to_le_bytes());
    d[FUNDED_SLOT..UNLOCK_REQUESTED_SLOT].copy_from_slice(&s.funded_slot.to_le_bytes());
    d[UNLOCK_REQUESTED_SLOT..DESCRIPTOR_UPDATED_SLOT].copy_from_slice(&s.unlock_requested_slot.to_le_bytes());
    d[DESCRIPTOR_UPDATED_SLOT..SALT].copy_from_slice(&s.descriptor_updated_slot.to_le_bytes());
    d[SALT..BOND_STATE_LEN].copy_from_slice(&s.salt);
    true
}
