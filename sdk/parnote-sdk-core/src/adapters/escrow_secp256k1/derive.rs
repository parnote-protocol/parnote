// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic seed-only key derivation of the `escrow-secp256k1` adapter
//! (`ESCROW_SECP256K1.md` Section 8.2): the role `5` / `6` Solana authorities
//! and the target-chain secrets `u_a`, `u_b` and `bob_refund_sk`.

use alloc::vec::Vec;

use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{ADAPTER_ID, ROLE_ALICE, ROLE_BOB, curve};
use crate::{
    error::{Result, err},
    keys::{SwapSeed, WalletRoot},
    solana::pubkey::Pubkey,
};

/// Domain tag of the Section 8.2 context (19 bytes).
pub const SECP_KEY_TAG: &[u8; 19] = b"parnote-secp-key-v1";
pub const LABEL_U_A: &[u8] = b"u_a";
pub const LABEL_U_B: &[u8] = b"u_b";
pub const LABEL_BOB_REFUND: &[u8] = b"bob_refund";

/// The public binding of one derived secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecpKeyContext<'a> {
    pub escrow_program_id: &'a Pubkey,
    /// The 16-byte NUL-padded terms field.
    pub asset_chain_tag: &'a [u8; 16],
    pub target_network_id: &'a [u8; 32],
}

/// `ctx(role, label, salt)` of Section 8.2.
pub fn derivation_context(c: &SecpKeyContext<'_>, role: u32, label: &[u8], salt: &[u8; 16]) -> Vec<u8> {
    let id = ADAPTER_ID.as_bytes();
    let mut v = Vec::with_capacity(19 + 1 + id.len() + 4 + 1 + label.len() + 32 + 16 + 32 + 16);
    v.extend_from_slice(SECP_KEY_TAG);
    v.push(id.len() as u8);
    v.extend_from_slice(id);
    v.extend_from_slice(&role.to_be_bytes());
    v.push(label.len() as u8);
    v.extend_from_slice(label);
    v.extend_from_slice(&c.escrow_program_id.0);
    v.extend_from_slice(c.asset_chain_tag);
    v.extend_from_slice(c.target_network_id);
    v.extend_from_slice(salt);
    v
}

/// A derived secret and the counter that produced it.
#[derive(Clone)]
pub struct DerivedSecret {
    pub secret: Zeroizing<[u8; 32]>,
    pub ctr: u8,
}

impl core::fmt::Debug for DerivedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DerivedSecret(<redacted>, ctr {})", self.ctr)
    }
}

/// `HMAC-SHA256(seed_X, ctx || u8(ctr))` for `ctr = 0..=255`, the first
/// candidate with `1 <= k < N`.
pub fn derive_secret(
    seed: &SwapSeed,
    c: &SecpKeyContext<'_>,
    role: u32,
    label: &[u8],
    salt: &[u8; 16],
) -> Result<DerivedSecret> {
    if role != ROLE_ALICE && role != ROLE_BOB {
        return Err(err!(Refused, "secp256k1 key role must be 5 or 6"));
    }
    let ctx = derivation_context(c, role, label, salt);
    for ctr in 0..=255u8 {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&seed.0).expect("any key length");
        m.update(&ctx);
        m.update(&[ctr]);
        let k: Zeroizing<[u8; 32]> = Zeroizing::new(m.finalize().into_bytes().into());
        if curve::scalar_is_canonical(&k) {
            return Ok(DerivedSecret { secret: k, ctr });
        }
    }
    Err(err!(Renegotiate, "no canonical secp256k1 scalar in 256 counters; draw a fresh salt"))
}

/// Alice's key share `u_a` (role `5`, label `"u_a"`, `alice_salt`).
pub fn derive_u_a(seed: &SwapSeed, c: &SecpKeyContext<'_>, alice_salt: &[u8; 16]) -> Result<DerivedSecret> {
    derive_secret(seed, c, ROLE_ALICE, LABEL_U_A, alice_salt)
}

/// Bob's key share `u_b` (role `6`, label `"u_b"`, `bob_salt`).
pub fn derive_u_b(seed: &SwapSeed, c: &SecpKeyContext<'_>, bob_salt: &[u8; 16]) -> Result<DerivedSecret> {
    derive_secret(seed, c, ROLE_BOB, LABEL_U_B, bob_salt)
}

/// Bob's CLTV key `bob_refund_sk` (role `6`, label `"bob_refund"`, `bob_salt`).
pub fn derive_bob_refund_sk(seed: &SwapSeed, c: &SecpKeyContext<'_>, bob_salt: &[u8; 16]) -> Result<DerivedSecret> {
    derive_secret(seed, c, ROLE_BOB, LABEL_BOB_REFUND, bob_salt)
}

/// `alice_refund_auth` index `i`: SLIP-0010 `m/44'/501'/20558'/5'/i'`.
pub fn alice_refund_auth(root: &WalletRoot, index: u32) -> SigningKey {
    root.swap_auth(ROLE_ALICE, index)
}

/// `bob_claim_auth` index `i`: SLIP-0010 `m/44'/501'/20558'/6'/i'`.
pub fn bob_claim_auth(root: &WalletRoot, index: u32) -> SigningKey {
    root.swap_auth(ROLE_BOB, index)
}

/// Everything one party publishes into the terms for one swap.
#[derive(Clone, Debug)]
pub struct PartyKeys {
    /// `U_a` or `U_b`.
    pub share_public: [u8; 33],
    pub share: DerivedSecret,
    /// Bob only: `bob_refund_xonly` and its secret.
    pub refund: Option<([u8; 32], DerivedSecret)>,
}

/// Alice's terms keys for a swap.
pub fn alice_keys(seed: &SwapSeed, c: &SecpKeyContext<'_>, alice_salt: &[u8; 16]) -> Result<PartyKeys> {
    let share = derive_u_a(seed, c, alice_salt)?;
    Ok(PartyKeys { share_public: curve::public_compressed(&share.secret)?, share, refund: None })
}

/// Bob's terms keys for a swap.
pub fn bob_keys(seed: &SwapSeed, c: &SecpKeyContext<'_>, bob_salt: &[u8; 16]) -> Result<PartyKeys> {
    let share = derive_u_b(seed, c, bob_salt)?;
    let r = derive_bob_refund_sk(seed, c, bob_salt)?;
    let x = curve::public_xonly(&r.secret)?;
    Ok(PartyKeys { share_public: curve::public_compressed(&share.secret)?, share, refund: Some((x, r)) })
}
