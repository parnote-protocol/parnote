// SPDX-License-Identifier: MIT OR Apache-2.0
//! `PROTOCOL_POOL.md` Section 7.2: 128-byte proof `-A (G1) || B (G2) || C (G1)`.
//!
//! arkworks compressed encoding is little-endian with the `SWFlags` bits in
//! the top bits of the last byte (G2: `x_c0 LE || x_c1 LE`). Reversing each
//! element gives exactly the spec encoding: big-endian `x` (G2: `x_c1 || x_c0`)
//! with bit 7 = "y is the lexicographically largest" and bit 6 = infinity in
//! byte 0 of the element (G2: byte 0 of the 64-byte encoding = proof byte 32).

use alloc::vec::Vec;

use ark_bn254::{Bn254, G1Affine, G2Affine};
use ark_groth16::Proof;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

use crate::error::{Result, err};

pub fn g1_to_be32(p: &G1Affine) -> [u8; 32] {
    let mut v = Vec::with_capacity(32);
    p.serialize_compressed(&mut v).expect("G1 compress");
    v.reverse();
    v.try_into().expect("32 B")
}

pub fn g2_to_be64(p: &G2Affine) -> [u8; 64] {
    let mut v = Vec::with_capacity(64);
    p.serialize_compressed(&mut v).expect("G2 compress");
    v.reverse();
    v.try_into().expect("64 B")
}

pub fn g1_from_be32(b: &[u8]) -> Result<G1Affine> {
    let mut v = b.to_vec();
    v.reverse();
    G1Affine::deserialize_compressed(&v[..]).map_err(|e| err!(Prover, "G1 decompress: {e}"))
}

pub fn g2_from_be64(b: &[u8]) -> Result<G2Affine> {
    let mut v = b.to_vec();
    v.reverse();
    G2Affine::deserialize_compressed(&v[..]).map_err(|e| err!(Prover, "G2 decompress: {e}"))
}

/// Encodes an arkworks `(A, B, C)` as the spec `(-A, B, C)`.
pub fn proof_to_128(p: &Proof<Bn254>) -> [u8; 128] {
    let neg_a: G1Affine = -p.a;
    let mut out = [0u8; 128];
    out[..32].copy_from_slice(&g1_to_be32(&neg_a));
    out[32..96].copy_from_slice(&g2_to_be64(&p.b));
    out[96..].copy_from_slice(&g1_to_be32(&p.c));
    out
}

/// Decodes the spec `(-A, B, C)` back into `(A, B, C)`.
pub fn proof_from_128(b: &[u8; 128]) -> Result<Proof<Bn254>> {
    let neg_a = g1_from_be32(&b[..32])?;
    Ok(Proof { a: -neg_a, b: g2_from_be64(&b[32..96])?, c: g1_from_be32(&b[96..])? })
}
