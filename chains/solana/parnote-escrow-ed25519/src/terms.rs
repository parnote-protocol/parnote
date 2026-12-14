// SPDX-License-Identifier: MIT OR Apache-2.0
//! `SwapTermsV3` (308 bytes, little-endian) and `terms_hash`
//! (`ESCROW_ED25519.md` Sections 3.2 and 3.3).

use parnote_cpi::hash::sha256v;

use crate::constants::{SWAP_TERMS_LEN, TERMS_TAG};

/// Byte offsets of `SwapTermsV3` (Section 3.2).
pub mod offsets {
    /// `asset_chain_tag[16]`.
    pub const ASSET_CHAIN_TAG: usize = 0;
    /// `alice_refund_auth[32]`.
    pub const ALICE_REFUND_AUTH: usize = 16;
    /// `bob_claim_auth[32]`.
    pub const BOB_CLAIM_AUTH: usize = 48;
    /// `S_a[32]`.
    pub const S_A: usize = 80;
    /// `S_b[32]`.
    pub const S_B: usize = 112;
    /// `U_a[32]`.
    pub const U_A: usize = 144;
    /// `U_b[32]`.
    pub const U_B: usize = 176;
    /// `alice_salt[16]`.
    pub const ALICE_SALT: usize = 208;
    /// `bob_salt[16]`.
    pub const BOB_SALT: usize = 224;
    /// `zeph_height_hint` (`u64`).
    pub const ZEPH_HEIGHT_HINT: usize = 240;
    /// `payout_amount` (`u64`).
    pub const PAYOUT_AMOUNT: usize = 248;
    /// `claim_stipend` (`u64`).
    pub const CLAIM_STIPEND: usize = 256;
    /// `target_amount` (`u64`).
    pub const TARGET_AMOUNT: usize = 264;
    /// `t0` (`i64`, absolute).
    pub const T0: usize = 272;
    /// `t_ready_deadline` (`i64`, absolute).
    pub const T_READY_DEADLINE: usize = 280;
    /// `t2` (`i64`, absolute).
    pub const T2: usize = 288;
    /// `claim_window` (`u32`, relative).
    pub const CLAIM_WINDOW: usize = 296;
    /// `target_min_conf` (`u32`).
    pub const TARGET_MIN_CONF: usize = 300;
    /// `integrator_id` (`u32`, opaque; `0` = no integrator).
    pub const INTEGRATOR_ID: usize = 304;
}

const _: () = {
    use offsets::*;
    assert!(ALICE_REFUND_AUTH == ASSET_CHAIN_TAG + 16);
    assert!(BOB_CLAIM_AUTH == ALICE_REFUND_AUTH + 32);
    assert!(S_A == BOB_CLAIM_AUTH + 32);
    assert!(S_B == S_A + 32);
    assert!(U_A == S_B + 32);
    assert!(U_B == U_A + 32);
    assert!(ALICE_SALT == U_B + 32);
    assert!(BOB_SALT == ALICE_SALT + 16);
    assert!(ZEPH_HEIGHT_HINT == BOB_SALT + 16);
    assert!(PAYOUT_AMOUNT == ZEPH_HEIGHT_HINT + 8);
    assert!(CLAIM_STIPEND == PAYOUT_AMOUNT + 8);
    assert!(TARGET_AMOUNT == CLAIM_STIPEND + 8);
    assert!(T0 == TARGET_AMOUNT + 8);
    assert!(T_READY_DEADLINE == T0 + 8);
    assert!(T2 == T_READY_DEADLINE + 8);
    assert!(CLAIM_WINDOW == T2 + 8);
    assert!(TARGET_MIN_CONF == CLAIM_WINDOW + 4);
    assert!(INTEGRATOR_ID == TARGET_MIN_CONF + 4);
    assert!(INTEGRATOR_ID + 4 == SWAP_TERMS_LEN);
};

/// Decoded `SwapTermsV3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapTerms {
    /// ASCII chain/asset tag, NUL-padded on the right (for example `zephyr:ZPH`).
    pub asset_chain_tag: [u8; 16],
    /// Alice's Solana key (refund, `set_ready`, settlement on `Refunded` / `Cancelled`).
    pub alice_refund_auth: [u8; 32],
    /// Bob's Solana key (claim, punish, settlement on `Claimed` / `Punished`).
    pub bob_claim_auth: [u8; 32],
    /// Alice's spend-key share.
    pub s_a: [u8; 32],
    /// Bob's spend-key share.
    pub s_b: [u8; 32],
    /// Alice's view-ECDH key.
    pub u_a: [u8; 32],
    /// Bob's view-ECDH key.
    pub u_b: [u8; 32],
    /// Alice's per-swap salt.
    pub alice_salt: [u8; 16],
    /// Bob's per-swap salt.
    pub bob_salt: [u8; 16],
    /// Target-chain height shortly before the lock.
    pub zeph_height_hint: u64,
    /// Lamports the counterparty receives on `Claimed`.
    pub payout_amount: u64,
    /// Lamports disbursed to `bob_claim_auth` in `set_ready` (`0` allowed).
    pub claim_stipend: u64,
    /// Target-chain atomic units the lock must carry (not stored on chain).
    pub target_amount: u64,
    /// Absolute unix time from which Alice may refund from `Open`.
    pub t0: i64,
    /// Absolute unix time after which `set_ready` is rejected.
    pub t_ready_deadline: i64,
    /// Absolute unix time from which Bob may `punish`.
    pub t2: i64,
    /// Seconds after `set_ready` during which Bob may `claim`.
    pub claim_window: u32,
    /// Required target-chain confirmations (not stored on chain).
    pub target_min_conf: u32,
    /// Opaque integrator (affiliate) identifier, bound in `terms_hash` and
    /// stored in both `EscrowState` layouts. Every value is valid; `0` means
    /// no integrator. Never interpreted on chain.
    pub integrator_id: u32,
}

#[inline]
fn arr<const N: usize>(b: &[u8; SWAP_TERMS_LEN], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&b[at..at + N]);
    out
}

impl SwapTerms {
    /// Decodes the 308-byte encoding. Every byte string is a valid `SwapTermsV3`
    /// at the encoding level; semantic checks are done by `state::validate_open`.
    pub fn parse(b: &[u8; SWAP_TERMS_LEN]) -> Self {
        use offsets::*;
        SwapTerms {
            asset_chain_tag: arr(b, ASSET_CHAIN_TAG),
            alice_refund_auth: arr(b, ALICE_REFUND_AUTH),
            bob_claim_auth: arr(b, BOB_CLAIM_AUTH),
            s_a: arr(b, S_A),
            s_b: arr(b, S_B),
            u_a: arr(b, U_A),
            u_b: arr(b, U_B),
            alice_salt: arr(b, ALICE_SALT),
            bob_salt: arr(b, BOB_SALT),
            zeph_height_hint: u64::from_le_bytes(arr(b, ZEPH_HEIGHT_HINT)),
            payout_amount: u64::from_le_bytes(arr(b, PAYOUT_AMOUNT)),
            claim_stipend: u64::from_le_bytes(arr(b, CLAIM_STIPEND)),
            target_amount: u64::from_le_bytes(arr(b, TARGET_AMOUNT)),
            t0: i64::from_le_bytes(arr(b, T0)),
            t_ready_deadline: i64::from_le_bytes(arr(b, T_READY_DEADLINE)),
            t2: i64::from_le_bytes(arr(b, T2)),
            claim_window: u32::from_le_bytes(arr(b, CLAIM_WINDOW)),
            target_min_conf: u32::from_le_bytes(arr(b, TARGET_MIN_CONF)),
            integrator_id: u32::from_le_bytes(arr(b, INTEGRATOR_ID)),
        }
    }

    /// The 308-byte encoding (inverse of [`SwapTerms::parse`]).
    pub fn encode(&self) -> [u8; SWAP_TERMS_LEN] {
        use offsets::*;
        let mut b = [0u8; SWAP_TERMS_LEN];
        b[ASSET_CHAIN_TAG..ALICE_REFUND_AUTH].copy_from_slice(&self.asset_chain_tag);
        b[ALICE_REFUND_AUTH..BOB_CLAIM_AUTH].copy_from_slice(&self.alice_refund_auth);
        b[BOB_CLAIM_AUTH..S_A].copy_from_slice(&self.bob_claim_auth);
        b[S_A..S_B].copy_from_slice(&self.s_a);
        b[S_B..U_A].copy_from_slice(&self.s_b);
        b[U_A..U_B].copy_from_slice(&self.u_a);
        b[U_B..ALICE_SALT].copy_from_slice(&self.u_b);
        b[ALICE_SALT..BOB_SALT].copy_from_slice(&self.alice_salt);
        b[BOB_SALT..ZEPH_HEIGHT_HINT].copy_from_slice(&self.bob_salt);
        b[ZEPH_HEIGHT_HINT..PAYOUT_AMOUNT].copy_from_slice(&self.zeph_height_hint.to_le_bytes());
        b[PAYOUT_AMOUNT..CLAIM_STIPEND].copy_from_slice(&self.payout_amount.to_le_bytes());
        b[CLAIM_STIPEND..TARGET_AMOUNT].copy_from_slice(&self.claim_stipend.to_le_bytes());
        b[TARGET_AMOUNT..T0].copy_from_slice(&self.target_amount.to_le_bytes());
        b[T0..T_READY_DEADLINE].copy_from_slice(&self.t0.to_le_bytes());
        b[T_READY_DEADLINE..T2].copy_from_slice(&self.t_ready_deadline.to_le_bytes());
        b[T2..CLAIM_WINDOW].copy_from_slice(&self.t2.to_le_bytes());
        b[CLAIM_WINDOW..TARGET_MIN_CONF].copy_from_slice(&self.claim_window.to_le_bytes());
        b[TARGET_MIN_CONF..INTEGRATOR_ID].copy_from_slice(&self.target_min_conf.to_le_bytes());
        b[INTEGRATOR_ID..SWAP_TERMS_LEN].copy_from_slice(&self.integrator_id.to_le_bytes());
        b
    }
}

/// `terms_hash = SHA256("parnote-terms-v3" || escrow_program_id[32] || SwapTermsV3[308])`.
#[inline]
pub fn terms_hash(escrow_program_id: &[u8; 32], terms: &[u8; SWAP_TERMS_LEN]) -> [u8; 32] {
    sha256v(&[TERMS_TAG, escrow_program_id, terms])
}
