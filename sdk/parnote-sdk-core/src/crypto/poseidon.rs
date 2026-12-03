// SPDX-License-Identifier: MIT OR Apache-2.0
//! Poseidon over BN254 with the circomlib `x5` parameters (`PROTOCOL_POOL.md`
//! Section 9), the same instance `sol_poseidon` exposes as `Parameters::Bn254X5`.

use ark_bn254::Fr;
use light_poseidon::{Poseidon, PoseidonHasher};

use crate::{
    crypto::bn254::{fr_from_be, fr_to_be},
    error::{Result, err},
};

/// `Poseidon(inputs)` over canonical big-endian 32-byte inputs (arity 1 to 12).
pub fn hash_be(inputs: &[[u8; 32]]) -> Result<[u8; 32]> {
    let fr = inputs.iter().map(fr_from_be).collect::<Result<alloc::vec::Vec<Fr>>>()?;
    Ok(fr_to_be(&hash_fr(&fr)?))
}

/// `Poseidon(inputs)` over field elements.
pub fn hash_fr(inputs: &[Fr]) -> Result<Fr> {
    let mut h = Poseidon::<Fr>::new_circom(inputs.len()).map_err(|e| err!(Crypto, "poseidon: {e}"))?;
    h.hash(inputs).map_err(|e| err!(Crypto, "poseidon: {e}"))
}

/// `Poseidon(left, right)` for Merkle nodes; both inputs are already canonical.
pub fn hash2(left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32]> {
    hash_be(&[*left, *right])
}
