// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-copy account layouts (`PROTOCOL_POOL.md` Section 4).
//!
//! [`PoolStateAccount`] is a `#[repr(C)]` struct of byte arrays (alignment 1),
//! so it can be overlaid on account data at any address and has exactly the
//! frozen 1,144-byte layout. Integers are little-endian.

#![allow(unsafe_code)]

use core::mem::{align_of, offset_of, size_of};

use crate::constants::{POOL_STATE_LEN, ROOT_HISTORY_ACCOUNT_LEN, ROOT_HISTORY_LEN, TREE_DEPTH};

/// `PoolState` v3 (`PROTOCOL_POOL.md` Section 4.1).
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolStateAccount {
    /// Offset 0: `0x01` (PoolState v3).
    pub kind: u8,
    /// Offset 1: `3`.
    pub version: u8,
    /// Offset 2: canonical bump of the `PoolState` PDA.
    pub state_bump: u8,
    /// Offset 3: canonical bump of the pool vault PDA.
    pub vault_bump: u8,
    reserved_0: [u8; 4],
    deploy_ts: [u8; 8],
    next_leaf_index: [u8; 8],
    tracked_tvl: [u8; 8],
    vault_rent_floor: [u8; 8],
    /// Offset 40: address of the bound `RootHistory` account.
    pub root_history: [u8; 32],
    root_head: [u8; 2],
    reserved_1: [u8; 6],
    last_root_slot: [u8; 8],
    /// Offset 88: newest Merkle root (BE).
    pub current_root: [u8; 32],
    /// Offset 120: `filled_subtrees` for levels 1 to 31; level `k` is element `k - 1`.
    pub filled_subtrees: [[u8; 32]; TREE_DEPTH - 1],
    /// Offset 1112: sync accumulator (Section 11).
    pub sync_accumulator: [u8; 32],
}

const _: () = {
    assert!(size_of::<PoolStateAccount>() == POOL_STATE_LEN);
    assert!(align_of::<PoolStateAccount>() == 1);
    assert!(offset_of!(PoolStateAccount, kind) == 0);
    assert!(offset_of!(PoolStateAccount, version) == 1);
    assert!(offset_of!(PoolStateAccount, state_bump) == 2);
    assert!(offset_of!(PoolStateAccount, vault_bump) == 3);
    assert!(offset_of!(PoolStateAccount, reserved_0) == 4);
    assert!(offset_of!(PoolStateAccount, deploy_ts) == 8);
    assert!(offset_of!(PoolStateAccount, next_leaf_index) == 16);
    assert!(offset_of!(PoolStateAccount, tracked_tvl) == 24);
    assert!(offset_of!(PoolStateAccount, vault_rent_floor) == 32);
    assert!(offset_of!(PoolStateAccount, root_history) == 40);
    assert!(offset_of!(PoolStateAccount, root_head) == 72);
    assert!(offset_of!(PoolStateAccount, reserved_1) == 74);
    assert!(offset_of!(PoolStateAccount, last_root_slot) == 80);
    assert!(offset_of!(PoolStateAccount, current_root) == 88);
    assert!(offset_of!(PoolStateAccount, filled_subtrees) == 120);
    assert!(offset_of!(PoolStateAccount, sync_accumulator) == 1112);
};

impl PoolStateAccount {
    /// An all-zero state (as freshly allocated account data).
    pub const fn zeroed() -> Self {
        PoolStateAccount {
            kind: 0,
            version: 0,
            state_bump: 0,
            vault_bump: 0,
            reserved_0: [0; 4],
            deploy_ts: [0; 8],
            next_leaf_index: [0; 8],
            tracked_tvl: [0; 8],
            vault_rent_floor: [0; 8],
            root_history: [0; 32],
            root_head: [0; 2],
            reserved_1: [0; 6],
            last_root_slot: [0; 8],
            current_root: [0; 32],
            filled_subtrees: [[0; 32]; TREE_DEPTH - 1],
            sync_accumulator: [0; 32],
        }
    }

    /// Overlays the layout on exactly 1,144 bytes of account data.
    #[inline]
    pub fn from_bytes(data: &[u8]) -> Option<&Self> {
        let data: &[u8; POOL_STATE_LEN] = data.try_into().ok()?;
        // SAFETY: `PoolStateAccount` is `repr(C)`, has alignment 1, size
        // `POOL_STATE_LEN` (asserted above), and consists only of `u8` arrays,
        // so every bit pattern of `data` is a valid value and the reference
        // inherits the lifetime and borrow of `data`.
        Some(unsafe { &*(data.as_ptr() as *const Self) })
    }

    /// Mutable overlay on exactly 1,144 bytes of account data.
    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Option<&mut Self> {
        let data: &mut [u8; POOL_STATE_LEN] = data.try_into().ok()?;
        // SAFETY: as in `from_bytes`; the exclusive borrow of `data` is moved
        // into the returned reference.
        Some(unsafe { &mut *(data.as_mut_ptr() as *mut Self) })
    }

    /// `deploy_ts` (`i64`, `Clock::unix_timestamp` at `initialize`).
    #[inline]
    pub fn deploy_ts(&self) -> i64 {
        i64::from_le_bytes(self.deploy_ts)
    }
    /// Sets `deploy_ts`.
    #[inline]
    pub fn set_deploy_ts(&mut self, v: i64) {
        self.deploy_ts = v.to_le_bytes();
    }
    /// `next_leaf_index` (always even, `<= 2^32`).
    #[inline]
    pub fn next_leaf_index(&self) -> u64 {
        u64::from_le_bytes(self.next_leaf_index)
    }
    /// Sets `next_leaf_index`.
    #[inline]
    pub fn set_next_leaf_index(&mut self, v: u64) {
        self.next_leaf_index = v.to_le_bytes();
    }
    /// `tracked_tvl` (lamports owed to notes).
    #[inline]
    pub fn tracked_tvl(&self) -> u64 {
        u64::from_le_bytes(self.tracked_tvl)
    }
    /// Sets `tracked_tvl`.
    #[inline]
    pub fn set_tracked_tvl(&mut self, v: u64) {
        self.tracked_tvl = v.to_le_bytes();
    }
    /// `vault_rent_floor` (`Rent::minimum_balance(0)` at `initialize`).
    #[inline]
    pub fn vault_rent_floor(&self) -> u64 {
        u64::from_le_bytes(self.vault_rent_floor)
    }
    /// Sets `vault_rent_floor`.
    #[inline]
    pub fn set_vault_rent_floor(&mut self, v: u64) {
        self.vault_rent_floor = v.to_le_bytes();
    }
    /// `root_head` (index of the newest root, `< 4096`).
    #[inline]
    pub fn root_head(&self) -> u16 {
        u16::from_le_bytes(self.root_head)
    }
    /// Sets `root_head`.
    #[inline]
    pub fn set_root_head(&mut self, v: u16) {
        self.root_head = v.to_le_bytes();
    }
    /// `last_root_slot` (`Clock::slot` of the newest root).
    #[inline]
    pub fn last_root_slot(&self) -> u64 {
        u64::from_le_bytes(self.last_root_slot)
    }
    /// Sets `last_root_slot`.
    #[inline]
    pub fn set_last_root_slot(&mut self, v: u64) {
        self.last_root_slot = v.to_le_bytes();
    }
    /// `true` iff both reserved ranges are zero.
    #[inline]
    pub fn reserved_is_zero(&self) -> bool {
        self.reserved_0 == [0; 4] && self.reserved_1 == [0; 6]
    }
}

/// The `RootHistory` ring: entry `i` at bytes `[32 * i, 32 * i + 32)`, no header.
pub type RootHistory = [[u8; 32]; ROOT_HISTORY_LEN];

/// Views exactly 131,072 bytes of account data as the `RootHistory` ring.
#[inline]
pub fn root_history(data: &[u8]) -> Option<&RootHistory> {
    let data: &[u8; ROOT_HISTORY_ACCOUNT_LEN] = data.try_into().ok()?;
    let (chunks, rest) = data.as_chunks::<32>();
    if !rest.is_empty() {
        return None;
    }
    chunks.try_into().ok()
}

/// Mutable view of exactly 131,072 bytes of account data as the `RootHistory` ring.
#[inline]
pub fn root_history_mut(data: &mut [u8]) -> Option<&mut RootHistory> {
    let data: &mut [u8; ROOT_HISTORY_ACCOUNT_LEN] = data.try_into().ok()?;
    let (chunks, rest) = data.as_chunks_mut::<32>();
    if !rest.is_empty() {
        return None;
    }
    chunks.try_into().ok()
}
