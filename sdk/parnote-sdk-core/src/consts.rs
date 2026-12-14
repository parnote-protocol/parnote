// SPDX-License-Identifier: MIT OR Apache-2.0
//! Constants of the frozen specification (`PROTOCOL_POOL.md`, `CPI_INTERFACE.md`,
//! `ESCROW_ED25519.md`) and of `MIRROR_AND_REGISTRY.md`.
//!
//! `rent_min_0` is deliberately absent: SIMD-0437 lowers `lamports_per_byte`
//! progressively, so the SDK always queries `getMinimumBalanceForRentExemption`
//! (Gate 2 environment finding `E-2`).

/// `R_BN254`, big-endian.
pub const R_BN254_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8,
    0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Ed25519 group order `l`, little-endian.
pub const ED25519_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

pub const TREE_DEPTH: usize = 32;
pub const TREE_CAPACITY: u64 = 1 << 32;
pub const ROOT_HISTORY_LEN: usize = 4096;
pub const ROOT_HISTORY_BYTES: usize = 131_072;
pub const POOL_STATE_LEN: usize = 1_144;
pub const CT_LEN: usize = 89;
/// `transact` field bytes after the discriminator (Section 5.2.2 bytes 1 to 493).
pub const TRANSACT_FIELDS_LEN: usize = 493;
pub const TRANSACT_DATA_LEN: usize = 494;
pub const TRANSACT_DATA_LEN_ADAPTER: usize = 526;
pub const PROOF_LEN: usize = 128;

pub const TVL_START: u64 = 100_000_000_000;
pub const TVL_END: u64 = 10_000_000_000_000;
pub const TVL_RAMP_S: i64 = 7_776_000;

pub const FLAG_BIND_FEE_RECIPIENT: u8 = 0x01;
pub const FLAG_HAS_ADAPTER_DATA_HASH: u8 = 0x02;

pub const EXT_TAG: &[u8] = b"parnote-ext-v3";
pub const CT_TAG: &[u8] = b"parnote-ct-v3";
pub const SYNC_TAG: &[u8] = b"parnote-sync-v3";
pub const TERMS_TAG: &[u8] = b"parnote-terms-v3";
pub const POK_TAG: &[u8] = b"parnote-pok-v3";
pub const VIEW_TAG: &[u8] = b"parnote-view-v3";

/// `DOMAIN_X = SHA256(tag) mod r` (Section 2.1), big-endian.
pub mod domain {
    use crate::hex::h32;
    pub const PK: [u8; 32] = h32("0a26de9b0583d82a014c735ac7749ad55efd13175617104535a1d8864aa07b6d");
    pub const CM: [u8; 32] = h32("197494764bb6f3160153a280eab1a7c17a3cf5f06e0b9a735bf161144fc3a4bf");
    pub const REAL_NF: [u8; 32] = h32("0caf0f897f6c46be77eb478c21a99eb44f7a91e8fe922f57bd2e56cb19c63b0d");
    pub const DUMMY_NF: [u8; 32] = h32("115667e0bcf0d5ece134783825d31c2778e99be37bf8aa19366f0caf8f0ca047");
}

// ---------------------------------------------------------------------------
// Escrow (ESCROW_ED25519.md Section 2).
// ---------------------------------------------------------------------------

pub const MIN_CLAIM_WINDOW: i64 = 1_200;
pub const MIN_REFUND_WINDOW: i64 = 86_400;
/// Post-restart slot grace delay before `punish` can execute (`216_000` slots, ~24 h).
pub const RESTART_PUNISH_GRACE_SLOTS: u64 = 216_000;
/// Safety slot margin before the post-restart punish grace expires (~15 min at 400 ms/slot).
pub const SDK_PUNISH_GRACE_SLOT_MARGIN: u64 = 2_250;
/// Abort local `claim` resend loops if Solana slot progression stalls for more than 30 s.
pub const SDK_CLAIM_SLOT_STALL_MS: u64 = 30_000;
/// Direction-aware `t2` policy default when Maker = Alice (`ZphToSol`): 72 hours.
pub const POLICY_T2_MAKER_ALICE_S: i64 = 259_200;
/// Direction-aware `t2` policy default when Taker = Alice (`SolToZph`): 7 days.
pub const POLICY_T2_TAKER_ALICE_S: i64 = 604_800;
/// Direction-aware `claim_window` policy default when Maker = Alice (`ZphToSol`):
/// 2 hours (`ESCROW_ED25519.md` Section 5.1), giving the mobile taker Bob a long
/// `claim(s_b)` window.
pub const POLICY_CLAIM_WINDOW_MAKER_ALICE_S: u32 = 7_200;
/// Direction-aware `claim_window` policy default when Taker = Alice (`SolToZph`):
/// 30 minutes, the `SDK_CLAIM_WINDOW_FLOOR`.
pub const POLICY_CLAIM_WINDOW_TAKER_ALICE_S: u32 = 1_800;
pub const RETENTION: i64 = 2_592_000;
pub const MAX_DEPLOYER_FEE_BPS: u16 = 200;
pub const ESCROW_STATE_FULL_LEN: usize = 400;
pub const ESCROW_STATE_SETTLED_LEN: usize = 220;
pub const SWAP_TERMS_LEN: usize = 308;

/// Initial `claim(s_b)` cutoff: the first `claim` is signed only while both
/// `now_hi <= tcd - 600` and `local_wall_utc < tcd - 600` (Section 6.4 item 3).
pub const SDK_CLAIM_CUTOFF: i64 = 600;
/// Re-sign cutoff of `claim(s_b)` once `SECRET_BROADCAST(claim)` is durable:
/// no fresh blockhash is signed at or after `tcd - 120` (Section 6.4 item 5).
pub const SDK_CLAIM_RETRY_CUTOFF: i64 = 120;
pub const SDK_REFUND_START_DELAY: i64 = 60;
pub const SDK_REFUND_CUTOFF: i64 = 900;
/// Re-sign cutoff of `refund(s_a)` once `SECRET_BROADCAST(refund)` is durable:
/// no fresh blockhash is signed at or after `t2 - 120` (Section 6.4 item 5).
pub const SDK_REFUND_RETRY_CUTOFF: i64 = 120;
pub const SDK_LOCK_CUTOFF: i64 = 300;
pub const SDK_T0_FLOOR: i64 = 900;
/// `t0` floor for a maker acting as Bob for a `SOL -> ZEPH` taker.
pub const SDK_T0_FLOOR_MAKER_BOB: i64 = 3_600;
pub const SDK_CLAIM_WINDOW_FLOOR: u32 = 1_800;
pub const SDK_CLOCK_SKEW_MAX: i64 = 120;
pub const SDK_RPC_CLOCK_SPREAD_MAX: i64 = 30;
pub const SDK_HINT_MAX_AGE: u64 = 30;
pub const SDK_HINT_RESCAN_MARGIN: u64 = 10;
/// Minimum number of independent RPC operators for a `"finalized"` view.
pub const SDK_QUORUM_MIN: usize = 2;
/// Sweep jitter bounds (Section 10.4), seconds.
pub const SWEEP_JITTER_MIN_S: i64 = 300;
pub const SWEEP_JITTER_MAX_S: i64 = 1_800;
/// `set_ready` target-chain block jitter (Section 6.4 item 8).
pub const SET_READY_JITTER_MIN_BLOCKS: u64 = 1;
pub const SET_READY_JITTER_MAX_BLOCKS: u64 = 4;
/// Target-chain block time factor of the `t_ready_deadline` coupling.
pub const READY_DEADLINE_SECS_PER_CONF: i64 = 240;
pub const READY_DEADLINE_MIN_S: i64 = 3_600;
/// `cancel_mutual` conflicting-spend depth floor (Section 6.4 item 7).
pub const CANCEL_CONFLICT_MIN_CONF: u32 = 10;

/// Solana block heights a blockhash stays valid after the block it names.
pub const BLOCKHASH_VALID_BLOCKS: u64 = 150;

pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;

// ---------------------------------------------------------------------------
// Compute budget (SIMD-0553: requested CUs are charged).
// ---------------------------------------------------------------------------

/// Default headroom over the simulated compute units, in percent.
pub const CU_HEADROOM_PCT: u64 = 12;
/// Never request more than this, even with headroom.
pub const CU_MAX_REQUEST: u32 = 1_400_000;
/// Hard ceiling of the adapter plus pool path (`CPI_INTERFACE.md` Section 7).
pub const CU_TRANSACT_PATH_LIMIT: u32 = 280_000;
