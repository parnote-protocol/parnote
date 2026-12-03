// SPDX-License-Identifier: MIT OR Apache-2.0
//! Un-cofactored, context-bound Schnorr proof of knowledge `"parnote-pok-v3"`
//! (`ESCROW_ED25519.md` Section 9.4, `ND-37` byte order). The preimage is
//! always 255 bytes: tag (14) || role (1) || ctx (208) || K (32).

use alloc::vec::Vec;

use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};

use crate::{
    consts::POK_TAG,
    crypto::ed25519::{decode_checked, h_s, mul_base, scalar_canonical},
};

pub const ROLE_ALICE_SPEND: u8 = 0x01;
pub const ROLE_ALICE_VIEW: u8 = 0x02;
pub const ROLE_BOB_SPEND: u8 = 0x03;
pub const ROLE_BOB_VIEW: u8 = 0x04;
pub const POK_PREIMAGE_LEN: usize = 255;
pub const POK_CTX_LEN: usize = 208;

/// The 208-byte swap context.
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PokContext {
    pub chain_id: [u8; 16],
    pub program_id: [u8; 32],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub S_a: [u8; 32],
    pub S_b: [u8; 32],
    pub U_a: [u8; 32],
    pub U_b: [u8; 32],
}

impl PokContext {
    pub fn bytes(&self) -> [u8; POK_CTX_LEN] {
        let mut o = [0u8; POK_CTX_LEN];
        o[0..16].copy_from_slice(&self.chain_id);
        o[16..48].copy_from_slice(&self.program_id);
        o[48..64].copy_from_slice(&self.alice_salt);
        o[64..80].copy_from_slice(&self.bob_salt);
        o[80..112].copy_from_slice(&self.S_a);
        o[112..144].copy_from_slice(&self.S_b);
        o[144..176].copy_from_slice(&self.U_a);
        o[176..208].copy_from_slice(&self.U_b);
        o
    }

    /// The key a role proves (`None` for an invalid role byte).
    pub fn proven_key(&self, role: u8) -> Option<&[u8; 32]> {
        match role {
            ROLE_ALICE_SPEND => Some(&self.S_a),
            ROLE_ALICE_VIEW => Some(&self.U_a),
            ROLE_BOB_SPEND => Some(&self.S_b),
            ROLE_BOB_VIEW => Some(&self.U_b),
            _ => None,
        }
    }
}

/// The 255-byte challenge preimage.
pub fn preimage(role: u8, ctx: &PokContext, k_pub: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(POK_PREIMAGE_LEN);
    v.extend_from_slice(POK_TAG);
    v.push(role);
    v.extend_from_slice(&ctx.bytes());
    v.extend_from_slice(k_pub);
    debug_assert_eq!(v.len(), POK_PREIMAGE_LEN);
    v
}

/// `c = H_s(preimage)`.
pub fn challenge(role: u8, ctx: &PokContext, k_pub: &[u8; 32]) -> Scalar {
    h_s(&[&preimage(role, ctx, k_pub)])
}

/// A proof `(K, z)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pok {
    pub k_pub: [u8; 32],
    pub z: [u8; 32],
}

/// Proves knowledge of `x` with `x * G == ctx.proven_key(role)`. The nonce is
/// drawn from a cryptographic RNG; a zero nonce or zero `z` is redrawn.
pub fn prove<R: RngCore + CryptoRng>(role: u8, ctx: &PokContext, x: &Scalar, rng: &mut R) -> Option<Pok> {
    if ctx.proven_key(role)? != &mul_base(x) {
        return None;
    }
    loop {
        // The nonce `k` reveals `x` with the proof: zeroize it on every path.
        let mut wide = zeroize::Zeroizing::new([0u8; 64]);
        rng.fill_bytes(wide.as_mut());
        let mut k = Scalar::from_bytes_mod_order_wide(&wide);
        if k == Scalar::ZERO {
            continue;
        }
        let k_pub = mul_base(&k);
        let z = k + challenge(role, ctx, &k_pub) * x;
        zeroize::Zeroize::zeroize(&mut k);
        if z != Scalar::ZERO {
            return Some(Pok { k_pub, z: z.to_bytes() });
        }
    }
}

/// `escrow_point_check(P) && escrow_point_check(K) && 1 <= z <= l - 1 && z * G == K + c * P`.
pub fn verify(role: u8, ctx: &PokContext, pok: &Pok) -> bool {
    let Some(p_bytes) = ctx.proven_key(role) else {
        return false;
    };
    let (Some(p), Some(k)) = (decode_checked(p_bytes), decode_checked(&pok.k_pub)) else {
        return false;
    };
    if !scalar_canonical(&pok.z) {
        return false;
    }
    let c = challenge(role, ctx, &pok.k_pub);
    let lhs = curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(pok.z);
    lhs == k + p * c
}
