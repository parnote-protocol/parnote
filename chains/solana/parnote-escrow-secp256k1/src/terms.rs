// SPDX-License-Identifier: MIT OR Apache-2.0
//! `SwapTermsSecp256k1` (316 bytes, little-endian, integer fields naturally aligned) and
//! `terms_hash` (`ESCROW_SECP256K1.md` Section 4).

use parnote_cpi::hash::sha256v;

use crate::constants::{SWAP_TERMS_LEN, TERMS_TAG};

/// Byte offsets of `SwapTermsSecp256k1`.
pub mod offsets {
    pub const ASSET_CHAIN_TAG: usize = 0;
    pub const ALICE_REFUND_AUTH: usize = 16;
    pub const BOB_CLAIM_AUTH: usize = 48;
    pub const U_A: usize = 80;
    pub const U_B: usize = 113;
    pub const BOB_REFUND_XONLY: usize = 146;
    pub const PAD: usize = 178;
    pub const ALICE_SALT: usize = 184;
    pub const BOB_SALT: usize = 200;
    pub const TARGET_HEIGHT_HINT: usize = 216;
    pub const PAYOUT_AMOUNT: usize = 224;
    pub const CLAIM_STIPEND: usize = 232;
    pub const TARGET_AMOUNT: usize = 240;
    pub const T0: usize = 248;
    pub const T_READY_DEADLINE: usize = 256;
    pub const T_TARGET_REFUND: usize = 264;
    pub const CLAIM_WINDOW: usize = 272;
    pub const TARGET_MIN_CONF: usize = 276;
    pub const TARGET_NETWORK_ID: usize = 280;
    /// `integrator_id` (`u32`, opaque; `0` = no integrator).
    pub const INTEGRATOR_ID: usize = 312;

    /// `(name, offset, size)` of every field, in order.
    pub const FIELDS: [(&str, usize, usize); 20] = [
        ("asset_chain_tag", ASSET_CHAIN_TAG, 16),
        ("alice_refund_auth", ALICE_REFUND_AUTH, 32),
        ("bob_claim_auth", BOB_CLAIM_AUTH, 32),
        ("U_a", U_A, 33),
        ("U_b", U_B, 33),
        ("bob_refund_xonly", BOB_REFUND_XONLY, 32),
        ("_pad", PAD, 6),
        ("alice_salt", ALICE_SALT, 16),
        ("bob_salt", BOB_SALT, 16),
        ("target_height_hint", TARGET_HEIGHT_HINT, 8),
        ("payout_amount", PAYOUT_AMOUNT, 8),
        ("claim_stipend", CLAIM_STIPEND, 8),
        ("target_amount", TARGET_AMOUNT, 8),
        ("t0", T0, 8),
        ("t_ready_deadline", T_READY_DEADLINE, 8),
        ("t_target_refund", T_TARGET_REFUND, 8),
        ("claim_window", CLAIM_WINDOW, 4),
        ("target_min_conf", TARGET_MIN_CONF, 4),
        ("target_network_id", TARGET_NETWORK_ID, 32),
        ("integrator_id", INTEGRATOR_ID, 4),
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
    assert!(at == SWAP_TERMS_LEN);
    // 8-byte alignment of every multi-byte integer field.
    assert!(
        offsets::TARGET_HEIGHT_HINT.is_multiple_of(8)
            && offsets::T0.is_multiple_of(8)
            && offsets::CLAIM_WINDOW.is_multiple_of(4)
            && offsets::INTEGRATOR_ID.is_multiple_of(4)
    );
};

/// Decoded `SwapTermsSecp256k1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapTerms {
    pub asset_chain_tag: [u8; 16],
    pub alice_refund_auth: [u8; 32],
    pub bob_claim_auth: [u8; 32],
    pub u_a: [u8; 33],
    pub u_b: [u8; 33],
    pub bob_refund_xonly: [u8; 32],
    pub pad: [u8; 6],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub target_height_hint: u64,
    pub payout_amount: u64,
    pub claim_stipend: u64,
    pub target_amount: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t_target_refund: i64,
    pub claim_window: u32,
    pub target_min_conf: u32,
    pub target_network_id: [u8; 32],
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
    /// Decodes the 316-byte encoding (every byte string decodes; semantic
    /// checks are `state::validate_open`).
    pub fn parse(b: &[u8; SWAP_TERMS_LEN]) -> Self {
        use offsets::*;
        SwapTerms {
            asset_chain_tag: arr(b, ASSET_CHAIN_TAG),
            alice_refund_auth: arr(b, ALICE_REFUND_AUTH),
            bob_claim_auth: arr(b, BOB_CLAIM_AUTH),
            u_a: arr(b, U_A),
            u_b: arr(b, U_B),
            bob_refund_xonly: arr(b, BOB_REFUND_XONLY),
            pad: arr(b, PAD),
            alice_salt: arr(b, ALICE_SALT),
            bob_salt: arr(b, BOB_SALT),
            target_height_hint: u64::from_le_bytes(arr(b, TARGET_HEIGHT_HINT)),
            payout_amount: u64::from_le_bytes(arr(b, PAYOUT_AMOUNT)),
            claim_stipend: u64::from_le_bytes(arr(b, CLAIM_STIPEND)),
            target_amount: u64::from_le_bytes(arr(b, TARGET_AMOUNT)),
            t0: i64::from_le_bytes(arr(b, T0)),
            t_ready_deadline: i64::from_le_bytes(arr(b, T_READY_DEADLINE)),
            t_target_refund: i64::from_le_bytes(arr(b, T_TARGET_REFUND)),
            claim_window: u32::from_le_bytes(arr(b, CLAIM_WINDOW)),
            target_min_conf: u32::from_le_bytes(arr(b, TARGET_MIN_CONF)),
            target_network_id: arr(b, TARGET_NETWORK_ID),
            integrator_id: u32::from_le_bytes(arr(b, INTEGRATOR_ID)),
        }
    }

    /// The 316-byte encoding (inverse of [`SwapTerms::parse`]).
    pub fn encode(&self) -> [u8; SWAP_TERMS_LEN] {
        use offsets::*;
        let mut b = [0u8; SWAP_TERMS_LEN];
        b[ASSET_CHAIN_TAG..ALICE_REFUND_AUTH].copy_from_slice(&self.asset_chain_tag);
        b[ALICE_REFUND_AUTH..BOB_CLAIM_AUTH].copy_from_slice(&self.alice_refund_auth);
        b[BOB_CLAIM_AUTH..U_A].copy_from_slice(&self.bob_claim_auth);
        b[U_A..U_B].copy_from_slice(&self.u_a);
        b[U_B..BOB_REFUND_XONLY].copy_from_slice(&self.u_b);
        b[BOB_REFUND_XONLY..PAD].copy_from_slice(&self.bob_refund_xonly);
        b[PAD..ALICE_SALT].copy_from_slice(&self.pad);
        b[ALICE_SALT..BOB_SALT].copy_from_slice(&self.alice_salt);
        b[BOB_SALT..TARGET_HEIGHT_HINT].copy_from_slice(&self.bob_salt);
        b[TARGET_HEIGHT_HINT..PAYOUT_AMOUNT].copy_from_slice(&self.target_height_hint.to_le_bytes());
        b[PAYOUT_AMOUNT..CLAIM_STIPEND].copy_from_slice(&self.payout_amount.to_le_bytes());
        b[CLAIM_STIPEND..TARGET_AMOUNT].copy_from_slice(&self.claim_stipend.to_le_bytes());
        b[TARGET_AMOUNT..T0].copy_from_slice(&self.target_amount.to_le_bytes());
        b[T0..T_READY_DEADLINE].copy_from_slice(&self.t0.to_le_bytes());
        b[T_READY_DEADLINE..T_TARGET_REFUND].copy_from_slice(&self.t_ready_deadline.to_le_bytes());
        b[T_TARGET_REFUND..CLAIM_WINDOW].copy_from_slice(&self.t_target_refund.to_le_bytes());
        b[CLAIM_WINDOW..TARGET_MIN_CONF].copy_from_slice(&self.claim_window.to_le_bytes());
        b[TARGET_MIN_CONF..TARGET_NETWORK_ID].copy_from_slice(&self.target_min_conf.to_le_bytes());
        b[TARGET_NETWORK_ID..INTEGRATOR_ID].copy_from_slice(&self.target_network_id);
        b[INTEGRATOR_ID..SWAP_TERMS_LEN].copy_from_slice(&self.integrator_id.to_le_bytes());
        b
    }
}

/// `terms_hash = SHA256("parnote-secp-v02" || program_id[32] || SwapTermsSecp256k1[316])` (364-byte preimage).
#[inline]
pub fn terms_hash(program_id: &[u8; 32], terms: &[u8; SWAP_TERMS_LEN]) -> [u8; 32] {
    sha256v(&[TERMS_TAG, program_id, terms])
}
