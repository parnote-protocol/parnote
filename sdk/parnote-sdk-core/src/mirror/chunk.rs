// SPDX-License-Identifier: MIT OR Apache-2.0
//! Immutable mirror chunks (`MIRROR_AND_REGISTRY.md` Section 3).
//!
//! A chunk holds exactly [`CHUNK_EVENTS`] consecutive `transact` events
//! (`4,096` notes) in accumulator order: a 176-byte header followed by
//! 419-byte records, `858,288` bytes in total. Chunks never change once
//! complete and can be served from any static host.

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::{
    consts::{CT_LEN, TREE_CAPACITY},
    error::{Result, err},
    pool::sync_step_raw,
    solana::pubkey::Pubkey,
};

pub const CHUNK_MAGIC: &[u8; 8] = b"PNMIRR01";
pub const CHUNK_EVENTS: u32 = 2_048;
pub const HEADER_LEN: usize = 176;
pub const RECORD_LEN: usize = 419;
pub const CHUNK_LEN: usize = HEADER_LEN + CHUNK_EVENTS as usize * RECORD_LEN;

/// One `transact` event as carried by mirrors (`slot` and `signature` are
/// unauthenticated locator hints; every other field is covered by the sync
/// accumulator or derived from it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncRecord {
    pub slot: u64,
    pub signature: [u8; 64],
    pub inserted: bool,
    /// Leaf index of `cm_0`, or `2^32` for a terminal exit.
    pub leaf_idx: u64,
    pub cm_0: [u8; 32],
    pub cm_1: [u8; 32],
    pub nf_0: [u8; 32],
    pub nf_1: [u8; 32],
    pub ct_0: [u8; CT_LEN],
    pub ct_1: [u8; CT_LEN],
    pub acc_after: [u8; 32],
}

impl SyncRecord {
    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut r = [0u8; RECORD_LEN];
        r[0..8].copy_from_slice(&self.slot.to_le_bytes());
        r[8..72].copy_from_slice(&self.signature);
        r[72] = self.inserted as u8;
        r[73..81].copy_from_slice(&self.leaf_idx.to_le_bytes());
        r[81..113].copy_from_slice(&self.cm_0);
        r[113..145].copy_from_slice(&self.cm_1);
        r[145..177].copy_from_slice(&self.nf_0);
        r[177..209].copy_from_slice(&self.nf_1);
        r[209..298].copy_from_slice(&self.ct_0);
        r[298..387].copy_from_slice(&self.ct_1);
        r[387..419].copy_from_slice(&self.acc_after);
        r
    }

    pub fn decode(r: &[u8]) -> Result<Self> {
        if r.len() != RECORD_LEN {
            return Err(err!(Mirror, "record must be 419 bytes"));
        }
        let b32 = |o: usize| -> [u8; 32] { r[o..o + 32].try_into().expect("32") };
        let inserted = match r[72] {
            0 => false,
            1 => true,
            f => return Err(err!(Mirror, "bad inserted_flag {f}")),
        };
        Ok(SyncRecord {
            slot: u64::from_le_bytes(r[0..8].try_into().expect("8")),
            signature: r[8..72].try_into().expect("64"),
            inserted,
            leaf_idx: u64::from_le_bytes(r[73..81].try_into().expect("8")),
            cm_0: b32(81),
            cm_1: b32(113),
            nf_0: b32(145),
            nf_1: b32(177),
            ct_0: r[209..298].try_into().expect("89"),
            ct_1: r[298..387].try_into().expect("89"),
            acc_after: b32(387),
        })
    }
}

/// Running replay state: the accumulator, `next_leaf_index`, event count and
/// the slot of the last applied record (`verify_head` uses it to reject a
/// forged head even when no tail record follows it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayHead {
    pub acc: [u8; 32],
    pub next_leaf_index: u64,
    pub events: u64,
    pub last_slot: u64,
}

impl ReplayHead {
    pub fn genesis() -> Self {
        ReplayHead { acc: [0u8; 32], next_leaf_index: 0, events: 0, last_slot: 0 }
    }

    /// Applies one record after checking it against the replay rules:
    /// leaf index and inserted flag follow from `next_leaf_index`, the
    /// commitments are zero exactly for terminal exits, nullifiers differ,
    /// and `acc_after` is recomputed (never trusted).
    pub fn apply(&mut self, r: &SyncRecord) -> Result<()> {
        let full = self.next_leaf_index == TREE_CAPACITY;
        if r.inserted == full {
            return Err(err!(Mirror, "inserted_flag inconsistent with tree capacity"));
        }
        let want_leaf = if full { TREE_CAPACITY } else { self.next_leaf_index };
        if r.leaf_idx != want_leaf {
            return Err(err!(Mirror, "leaf_idx {} != expected {want_leaf}", r.leaf_idx));
        }
        let zero = [0u8; 32];
        let cms_zero = r.cm_0 == zero && r.cm_1 == zero;
        if (r.inserted && (r.cm_0 == zero || r.cm_1 == zero)) || (!r.inserted && !cms_zero) {
            return Err(err!(Mirror, "commitments inconsistent with inserted_flag"));
        }
        if r.nf_0 == r.nf_1 {
            return Err(err!(Mirror, "duplicate nullifiers in one event"));
        }
        let acc = sync_step_raw(&self.acc, r.inserted, &r.cm_0, &r.cm_1, &r.nf_0, &r.nf_1, &r.ct_0, &r.ct_1);
        if acc != r.acc_after {
            return Err(err!(Mirror, "acc_after mismatch at event {}", self.events));
        }
        self.acc = acc;
        if r.inserted {
            self.next_leaf_index += 2;
        }
        self.events += 1;
        self.last_slot = self.last_slot.max(r.slot);
        Ok(())
    }
}

/// A decoded, internally consistent chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub pool_program: Pubkey,
    pub index: u64,
    pub first_slot: u64,
    pub last_slot: u64,
    pub acc_before: [u8; 32],
    pub acc_after: [u8; 32],
    pub records: Vec<SyncRecord>,
}

impl Chunk {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(self.records.len() * RECORD_LEN);
        for r in &self.records {
            body.extend_from_slice(&r.encode());
        }
        let mut h = Vec::with_capacity(HEADER_LEN + body.len());
        h.extend_from_slice(CHUNK_MAGIC);
        h.extend_from_slice(&self.pool_program.0);
        h.extend_from_slice(&self.index.to_le_bytes());
        h.extend_from_slice(&self.index.saturating_mul(CHUNK_EVENTS as u64).to_le_bytes());
        h.extend_from_slice(&(self.records.len() as u32).to_le_bytes());
        h.extend_from_slice(&[0u8; 4]);
        h.extend_from_slice(&self.first_slot.to_le_bytes());
        h.extend_from_slice(&self.last_slot.to_le_bytes());
        h.extend_from_slice(&self.acc_before);
        h.extend_from_slice(&self.acc_after);
        h.extend_from_slice(&Sha256::digest(&body));
        debug_assert_eq!(h.len(), HEADER_LEN);
        h.extend(body);
        h
    }

    /// Content address: `SHA256(chunk file)`.
    pub fn content_hash(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    /// Decodes a complete chunk and replays it from `head` (which must be the
    /// state right before this chunk). On success `head` advances.
    pub fn decode_and_replay(bytes: &[u8], pool_program: &Pubkey, head: &mut ReplayHead) -> Result<Self> {
        if bytes.len() != CHUNK_LEN {
            return Err(err!(Mirror, "chunk must be {CHUNK_LEN} bytes, got {}", bytes.len()));
        }
        let h = &bytes[..HEADER_LEN];
        if &h[0..8] != CHUNK_MAGIC || h[8..40] != pool_program.0 || h[60..64] != [0u8; 4] {
            return Err(err!(Mirror, "chunk header magic/program/reserved mismatch"));
        }
        let u = |o: usize| u64::from_le_bytes(h[o..o + 8].try_into().expect("8"));
        let index = u(40);
        let first_event =
            index.checked_mul(CHUNK_EVENTS as u64).ok_or_else(|| err!(Mirror, "chunk index {index} overflows"))?;
        if u(48) != first_event || u32::from_le_bytes(h[56..60].try_into().expect("4")) != CHUNK_EVENTS {
            return Err(err!(Mirror, "chunk is not complete or misnumbered"));
        }
        if first_event != head.events {
            return Err(err!(Mirror, "chunk {index} does not start at event {}", head.events));
        }
        let acc_before: [u8; 32] = h[80..112].try_into().expect("32");
        let acc_after: [u8; 32] = h[112..144].try_into().expect("32");
        if acc_before != head.acc {
            return Err(err!(Mirror, "chunk acc_before does not continue the verified chain"));
        }
        let body = &bytes[HEADER_LEN..];
        if Sha256::digest(body).as_slice() != &h[144..176] {
            return Err(err!(Mirror, "chunk records digest mismatch"));
        }
        let mut local = *head;
        let mut records = Vec::with_capacity(CHUNK_EVENTS as usize);
        let mut last_slot = 0u64;
        for rb in body.chunks(RECORD_LEN) {
            let r = SyncRecord::decode(rb)?;
            if r.slot < last_slot {
                return Err(err!(Mirror, "slots go backwards inside the chunk"));
            }
            last_slot = r.slot;
            local.apply(&r)?;
            records.push(r);
        }
        if local.acc != acc_after {
            return Err(err!(Mirror, "chunk acc_after mismatch"));
        }
        let c = Chunk {
            pool_program: *pool_program,
            index,
            first_slot: u(64),
            last_slot: u(72),
            acc_before,
            acc_after,
            records,
        };
        if c.records.first().map(|r| r.slot) != Some(c.first_slot)
            || c.records.last().map(|r| r.slot) != Some(c.last_slot)
        {
            return Err(err!(Mirror, "chunk slot range does not match its records"));
        }
        *head = local;
        Ok(c)
    }
}
