// SPDX-License-Identifier: MIT OR Apache-2.0
//! Groth16 verification of the 128-byte `(-A, B, C)` proof (`PROTOCOL_POOL.md` Section 7).
//!
//! `e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1`, with `vk_x = IC[0] + sum_i input_i * IC[i + 1]`.
//! The pairing syscall returns success even for a failing pairing, so the full 32-byte result buffer is
//! compared to `0x00..01`. G2 decompression performs no subgroup check; a decompressed point is only ever
//! consumed by the pairing.
//!
//! The caller MUST have checked that every public input is `< R_BN254`
//! (Section 5.2.3 step 6): the G1 multiplication accepts larger scalars.

#![forbid(unsafe_code)]

use crate::{
    bn254::{self, PAIRING_ELEMENT_LEN, PAIRING_PAIRS},
    vk::{NUM_PUBLIC_INPUTS, VerifyingKey},
};

const PAIRING_ONE: [u8; 32] = {
    let mut one = [0u8; 32];
    one[31] = 1;
    one
};

/// `true` iff the proof verifies against `vk` and the seven public inputs.
///
/// Isolated with `#[inline(never)]`: its frame holds the 768-byte pairing
/// buffer and must not be merged into a caller's frame.
#[inline(never)]
pub fn verify(vk: &VerifyingKey, proof: &[u8; 128], publics: &[[u8; 32]; NUM_PUBLIC_INPUTS]) -> bool {
    let mut pairing = [0u8; PAIRING_PAIRS * PAIRING_ELEMENT_LEN];
    let Some(vk_x) = vk_x(vk, publics) else {
        return false;
    };
    let (Ok(neg_a), Ok(b), Ok(c)) = (
        <&[u8; 32]>::try_from(&proof[..32]),
        <&[u8; 64]>::try_from(&proof[32..96]),
        <&[u8; 32]>::try_from(&proof[96..]),
    ) else {
        return false;
    };
    let (Some(neg_a), Some(b), Some(c)) =
        (bn254::g1_decompress(neg_a), bn254::g2_decompress(b), bn254::g1_decompress(c))
    else {
        return false;
    };
    if neg_a == [0u8; 64] || b == [0u8; 128] || c == [0u8; 64] {
        return false;
    }
    // (-A, B), (alpha, beta), (vk_x, gamma), (C, delta).
    for (k, (g1, g2)) in
        [(&neg_a, &b), (&vk.alpha_g1, &vk.beta_g2), (&vk_x, &vk.gamma_g2), (&c, &vk.delta_g2)].into_iter().enumerate()
    {
        let at = k * PAIRING_ELEMENT_LEN;
        pairing[at..at + 64].copy_from_slice(g1);
        pairing[at + 64..at + PAIRING_ELEMENT_LEN].copy_from_slice(g2);
    }
    matches!(bn254::pairing(&pairing), Some(result) if result == PAIRING_ONE)
}

/// `vk_x = IC[0] + sum_i input_i * IC[i + 1]` (G1, uncompressed).
#[inline(never)]
fn vk_x(vk: &VerifyingKey, publics: &[[u8; 32]; NUM_PUBLIC_INPUTS]) -> Option<[u8; 64]> {
    let mut acc = vk.ic[0];
    let mut mul_in = [0u8; 96];
    let mut add_in = [0u8; 128];
    for (ic, x) in vk.ic[1..].iter().zip(publics.iter()) {
        mul_in[..64].copy_from_slice(ic);
        mul_in[64..].copy_from_slice(x);
        let prod = bn254::g1_mul(&mul_in)?;
        add_in[..64].copy_from_slice(&acc);
        add_in[64..].copy_from_slice(&prod);
        acc = bn254::g1_add(&add_in)?;
    }
    Some(acc)
}
