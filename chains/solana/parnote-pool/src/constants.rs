// SPDX-License-Identifier: MIT OR Apache-2.0
//! Protocol constants (`PROTOCOL_POOL.md` Section 2 and Section 4).

pub use parnote_cpi::{
    CT_LEN, CT_TAG, EXT_TAG, FLAG_BIND_FEE_RECIPIENT, FLAG_HAS_ADAPTER_DATA_HASH, FLAGS_DEFINED, IX_INITIALIZE,
    IX_TRANSACT, PROOF_LEN, SYNC_TAG,
};

/// BN254 scalar field modulus `r`, big-endian.
pub const R_BN254_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8,
    0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Merkle tree depth.
pub const TREE_DEPTH: usize = 32;
/// Tree capacity, `2^32` leaves.
pub const TREE_CAPACITY: u64 = 1 << 32;
/// Number of `RootHistory` entries.
pub const ROOT_HISTORY_LEN: usize = 4096;
/// `RootHistory` account size: `4096 x 32` bytes, no header.
pub const ROOT_HISTORY_ACCOUNT_LEN: usize = ROOT_HISTORY_LEN * 32;

/// Lamports per SOL.
pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
/// TVL cap at deployment: `100 SOL`.
pub const TVL_START: u64 = 100 * LAMPORTS_PER_SOL;
/// TVL cap at the end of the ramp: `10,000 SOL`.
pub const TVL_END: u64 = 10_000 * LAMPORTS_PER_SOL;
/// Ramp duration: `7,776,000 s` (90.0 days).
pub const TVL_RAMP_S: i64 = 7_776_000;

/// `PoolState` PDA seed.
pub const POOL_STATE_SEED: &[u8] = b"pool-state";
/// Pool vault PDA seed.
pub const POOL_VAULT_SEED: &[u8] = b"pool-vault";
/// Nullifier PDA seed prefix (`["nf", nf_i]`).
pub const NULLIFIER_SEED: &[u8] = b"nf";

/// `PoolState.kind` for `PoolState` v3.
pub const POOL_STATE_KIND: u8 = 0x01;
/// `PoolState.version`.
pub const POOL_STATE_VERSION: u8 = 3;
/// `PoolState` account size.
pub const POOL_STATE_LEN: usize = 1144;

/// The System program ID (all zero bytes).
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
