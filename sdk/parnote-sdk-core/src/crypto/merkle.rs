// SPDX-License-Identifier: MIT OR Apache-2.0
//! The depth-32 pair-insert Merkle tree of `PROTOCOL_POOL.md` Section 9 and the
//! `RootHistory` ring of Section 10, replayed off chain from mirror records.
//!
//! [`MerkleTree`] keeps every node of the filled part of the tree so that a
//! wallet can produce authentication paths for its own notes. Memory is about
//! `2 * leaves * 32` bytes.

use alloc::vec::Vec;
use std::sync::OnceLock;

use crate::{
    consts::{ROOT_HISTORY_LEN, TREE_CAPACITY, TREE_DEPTH},
    crypto::poseidon::hash2,
    error::{Result, err},
};

/// `zeros[0..=32]`: `zeros[0] = 0`, `zeros[k + 1] = Poseidon(zeros[k], zeros[k])`.
pub fn zeros() -> &'static [[u8; 32]; TREE_DEPTH + 1] {
    static Z: OnceLock<[[u8; 32]; TREE_DEPTH + 1]> = OnceLock::new();
    Z.get_or_init(|| {
        let mut z = [[0u8; 32]; TREE_DEPTH + 1];
        for k in 0..TREE_DEPTH {
            z[k + 1] = hash2(&z[k], &z[k]).expect("canonical zero subtrees");
        }
        z
    })
}

/// The empty root `zeros[32]`.
pub fn empty_root() -> [u8; 32] {
    zeros()[TREE_DEPTH]
}

/// Full-node Merkle tree (levels `0..=32`, level 0 = leaves).
#[derive(Clone, Debug)]
pub struct MerkleTree {
    levels: Vec<Vec<[u8; 32]>>,
    root: [u8; 32],
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleTree {
    pub fn new() -> Self {
        MerkleTree { levels: (0..=TREE_DEPTH).map(|_| Vec::new()).collect(), root: empty_root() }
    }

    /// `next_leaf_index` (always even for a tree built by pair inserts).
    pub fn len(&self) -> u64 {
        self.levels[0].len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn leaf(&self, index: u64) -> Option<[u8; 32]> {
        self.levels[0].get(usize::try_from(index).ok()?).copied()
    }

    /// Inserts `(cm_0, cm_1)` at `(next, next + 1)` and returns `(leaf_idx, new_root)`,
    /// exactly as `transact` step 14 does.
    pub fn insert_pair(&mut self, cm_0: [u8; 32], cm_1: [u8; 32]) -> Result<(u64, [u8; 32])> {
        let idx = self.len();
        if idx + 2 > TREE_CAPACITY {
            return Err(err!(Refused, "tree is full"));
        }
        if cm_0 == [0u8; 32] || cm_1 == [0u8; 32] {
            return Err(err!(Refused, "zero commitment below capacity"));
        }
        self.levels[0].push(cm_0);
        self.levels[0].push(cm_1);
        let z = zeros();
        let mut pos = (idx / 2) as usize;
        for level in 1..=TREE_DEPTH {
            let left = self.levels[level - 1][2 * pos];
            let right = self.levels[level - 1].get(2 * pos + 1).copied().unwrap_or(z[level - 1]);
            let node = hash2(&left, &right)?;
            if self.levels[level].len() == pos {
                self.levels[level].push(node);
            } else {
                self.levels[level][pos] = node;
            }
            pos /= 2;
        }
        self.root = self.levels[TREE_DEPTH][0];
        Ok((idx, self.root))
    }

    /// Authentication path of `index` against the current root: 32 siblings,
    /// level 0 first, plus the path bits (`index` itself, little-endian bits).
    pub fn path(&self, index: u64) -> Result<[[u8; 32]; TREE_DEPTH]> {
        if index >= self.len() {
            return Err(err!(Refused, "leaf {index} not in tree"));
        }
        let z = zeros();
        let mut out = [[0u8; 32]; TREE_DEPTH];
        let mut pos = index as usize;
        for (level, slot) in out.iter_mut().enumerate() {
            let sib = pos ^ 1;
            *slot = self.levels[level].get(sib).copied().unwrap_or(z[level]);
            pos /= 2;
        }
        Ok(out)
    }

    /// Recomputes the root from a leaf and its path (used to self-check witnesses).
    pub fn root_from_path(leaf: &[u8; 32], index: u64, path: &[[u8; 32]; TREE_DEPTH]) -> Result<[u8; 32]> {
        let mut node = *leaf;
        for (level, sib) in path.iter().enumerate() {
            node = if (index >> level) & 1 == 0 { hash2(&node, sib)? } else { hash2(sib, &node)? };
        }
        Ok(node)
    }
}

/// Off-chain replay of the `RootHistory` ring (Section 10).
#[derive(Clone, Debug)]
pub struct RootRing {
    pub history: Vec<[u8; 32]>,
    pub head: u16,
    pub last_root_slot: u64,
}

impl RootRing {
    /// The ring right after `initialize` at `init_slot`.
    pub fn new(init_slot: u64) -> Self {
        let mut history = alloc::vec![[0u8; 32]; ROOT_HISTORY_LEN];
        history[0] = empty_root();
        RootRing { history, head: 0, last_root_slot: init_slot }
    }

    /// Records the root after a non-terminal insert at `slot`.
    pub fn record(&mut self, slot: u64, root: [u8; 32]) -> Result<()> {
        if slot < self.last_root_slot {
            return Err(err!(Mirror, "slot {slot} goes back before {}", self.last_root_slot));
        }
        if slot > self.last_root_slot {
            self.head = ((self.head as usize + 1) & (ROOT_HISTORY_LEN - 1)) as u16;
            self.last_root_slot = slot;
        }
        self.history[self.head as usize] = root;
        Ok(())
    }

    /// O(1) lookup exactly as `transact` step 9.
    pub fn accepts(&self, root_index: u16, root: &[u8; 32]) -> bool {
        (root_index as usize) < ROOT_HISTORY_LEN && *root != [0u8; 32] && self.history[root_index as usize] == *root
    }
}
