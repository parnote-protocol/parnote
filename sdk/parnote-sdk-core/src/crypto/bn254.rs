// SPDX-License-Identifier: MIT OR Apache-2.0
//! BN254 scalar helpers (`PROTOCOL_POOL.md` Sections 2, 7.1).

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use sha2::{Digest, Sha256};

use crate::{
    consts::R_BN254_BE,
    error::{Result, err},
};

/// `u256_be(x) < R_BN254`.
pub fn is_canonical(x: &[u8; 32]) -> bool {
    for i in 0..32 {
        if x[i] != R_BN254_BE[i] {
            return x[i] < R_BN254_BE[i];
        }
    }
    false
}

/// `Truncate248_MSB(H) = [0x00, H[0], ..., H[30]]`.
pub fn truncate248(h: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[1..].copy_from_slice(&h[..31]);
    out
}

/// `DOMAIN_X = BigEndian(SHA256(tag)) mod r`, returned with the raw digest.
pub fn domain_constant(tag: &str) -> ([u8; 32], [u8; 32]) {
    let raw: [u8; 32] = Sha256::digest(tag.as_bytes()).into();
    (raw, fr_to_be(&Fr::from_be_bytes_mod_order(&raw)))
}

/// `packed_amounts` as 32 big-endian bytes (Section 7.1).
pub fn pack_amounts(public_in: u64, public_out: u64, fee: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[8..16].copy_from_slice(&fee.to_be_bytes());
    out[16..24].copy_from_slice(&public_out.to_be_bytes());
    out[24..32].copy_from_slice(&public_in.to_be_bytes());
    out
}

/// Inverse of [`pack_amounts`]; `None` if the top 8 bytes are not zero.
pub fn unpack_amounts(p: &[u8; 32]) -> Option<(u64, u64, u64)> {
    if p[..8] != [0u8; 8] {
        return None;
    }
    let u = |r: core::ops::Range<usize>| u64::from_be_bytes(p[r].try_into().expect("8 bytes"));
    Some((u(24..32), u(16..24), u(8..16)))
}

/// Canonical big-endian bytes to `Fr` (rejects `>= r`).
pub fn fr_from_be(x: &[u8; 32]) -> Result<Fr> {
    if !is_canonical(x) {
        return Err(err!(Encoding, "BN254 scalar is not canonical (>= r)"));
    }
    Ok(Fr::from_be_bytes_mod_order(x))
}

/// `Fr` to 32 big-endian bytes.
pub fn fr_to_be(x: &Fr) -> [u8; 32] {
    let v = x.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(&v);
    out
}

/// A `u64` as a 32-byte big-endian field element.
pub fn u64_be32(x: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&x.to_be_bytes());
    out
}

/// Wide reduction of 64 uniformly random bytes into a scalar (bias `< 2^-250`).
pub fn fr_from_wide(b: &[u8; 64]) -> Fr {
    Fr::from_be_bytes_mod_order(b)
}

/// Decimal string of a canonical big-endian scalar (circom witness inputs).
pub fn be_to_decimal(x: &[u8; 32]) -> alloc::string::String {
    let f = Fr::from_be_bytes_mod_order(x);
    alloc::format!("{}", f.into_bigint())
}
