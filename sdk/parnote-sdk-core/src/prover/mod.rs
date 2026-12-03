// SPDX-License-Identifier: MIT OR Apache-2.0
//! Groth16 prover for `circuits/transact.circom` (Gate 1b architecture):
//! pure-Rust `ark-groth16` over a pre-processed proving key (uncompressed
//! points plus CSR A/B matrices, `10,284,668` bytes for the devnet key), the
//! snarkjs-compatible QAP reduction, and a pluggable [`WitnessGenerator`]
//! (native `circom-witnesscalc` graph behind the `witnesscalc` feature; a
//! `wasm32` embedder supplies `transact.wasm` witnesses). No `ark-circom`, no
//! WASM runtime or JIT on native targets.
//!
//! Proofs are encoded as the exact 128-byte `-A || B || C` of
//! `PROTOCOL_POOL.md` Section 7.2 (G2 sign flag in proof byte 32), checked
//! against the seven expected public inputs and verified locally before
//! they leave the prover.

pub mod encoding;
mod key;
pub mod reduction;
pub mod witness;
#[cfg(feature = "witnesscalc")]
pub mod witnesscalc;

use alloc::{string::ToString, vec::Vec};

use ark_bn254::{Bn254, Fr};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, ProvingKey, prepare_verifying_key};
use ark_relations::r1cs::ConstraintMatrices;
use ark_serialize::{CanonicalDeserialize, Compress, Validate};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub use witness::{TransactWitness, WitnessGenerator};

use crate::{
    crypto::bn254::fr_from_be,
    error::{Result, err},
    hex::h32,
    prover::reduction::CircomReduction,
};

pub const PK_MAGIC: &[u8; 16] = b"PARNOTE-ARKPK-V2";
pub const N_PUBLIC: usize = 7;

/// SHA-256 pins of the `DEVNET_TEST_ONLY` artifacts (Gate 1b, the Phase 1
/// devnet key). Phase 5 replaces them with the MPC ceremony artifacts.
pub mod pins {
    use super::h32;
    pub const DEVNET_PK_ARK_SHA256: [u8; 32] = h32("fff5cc9b068d2a30549a0a412abc56ec42ab12707dd41e7b16fd84d599f35b75");
    pub const DEVNET_WCD_SHA256: [u8; 32] = h32("6b7d3ac6229103178c0b3550d0c4fab6d404101cde3bfe61aa396fc7bb23e6c0");
}

pub use key::{CsrMatrix, ProverKey};

impl core::fmt::Debug for ProverKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProverKey").field("n_vars", &self.n_vars).field("domain_size", &self.domain_size).finish()
    }
}

impl ProverKey {
    /// Loads a key after checking its SHA-256 against `pin`. Points are not
    /// re-validated: the converter validated every point and the pin binds the file.
    pub fn from_bytes_pinned(b: &[u8], pin: &[u8; 32]) -> Result<Self> {
        let h: [u8; 32] = Sha256::digest(b).into();
        if &h != pin {
            return Err(err!(Prover, "proving key SHA-256 does not match the pin"));
        }
        if b.len() < 16 || &b[..16] != PK_MAGIC {
            return Err(err!(Prover, "bad proving key magic"));
        }
        Self::deserialize_with_mode(&b[16..], Compress::No, Validate::No).map_err(|e| err!(Prover, "proving key: {e}"))
    }

    fn expand(&self, m: &CsrMatrix) -> Result<Vec<Vec<(Fr, usize)>>> {
        if self.sig_bits == 0 || self.sig_bits >= 32 {
            return Err(err!(Prover, "signal bit width {} out of range", self.sig_bits));
        }
        let mask = (1u32 << self.sig_bits) - 1;
        let n_vars = self.n_vars as usize;
        m.row_ptr
            .windows(2)
            .map(|w| {
                m.entries
                    .get(w[0] as usize..w[1] as usize)
                    .ok_or_else(|| err!(Prover, "bad row_ptr"))?
                    .iter()
                    .map(|e| {
                        let sig = (e & mask) as usize;
                        let coef = self
                            .coeffs
                            .get((e >> self.sig_bits) as usize)
                            .ok_or_else(|| err!(Prover, "bad coef index"))?;
                        if sig >= n_vars {
                            return Err(err!(Prover, "signal out of range"));
                        }
                        Ok((*coef, sig))
                    })
                    .collect()
            })
            .collect()
    }
}

/// The prover: key plus R1CS matrices.
pub struct Prover {
    pk: ProvingKey<Bn254>,
    matrices: ConstraintMatrices<Fr>,
    n_vars: usize,
}

impl core::fmt::Debug for Prover {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Prover").field("n_vars", &self.n_vars).finish()
    }
}

impl Prover {
    pub fn new(k: ProverKey) -> Result<Self> {
        let a = k.expand(&k.a)?;
        let b = k.expand(&k.b)?;
        let rows = a.len();
        if b.len() != rows || k.n_public as usize != N_PUBLIC {
            return Err(err!(Prover, "inconsistent proving key"));
        }
        if rows.next_power_of_two() != k.domain_size as usize {
            return Err(err!(Prover, "domain size mismatch"));
        }
        if k.pk.vk.gamma_abc_g1.len() != N_PUBLIC + 1 {
            return Err(err!(Prover, "verifying key does not have 8 IC points"));
        }
        let n_vars = k.n_vars as usize;
        let num_witness_variables =
            n_vars.checked_sub(N_PUBLIC + 1).ok_or_else(|| err!(Prover, "proving key has fewer wires than publics"))?;
        let matrices = ConstraintMatrices {
            num_instance_variables: N_PUBLIC + 1,
            num_witness_variables,
            num_constraints: rows,
            a_num_non_zero: k.a.entries.len(),
            b_num_non_zero: k.b.entries.len(),
            c_num_non_zero: 0,
            a,
            b,
            c: Vec::new(),
        };
        Ok(Prover { pk: k.pk, matrices, n_vars })
    }

    /// Proves, then checks the 128-byte encoding verifies locally against the
    /// expected public inputs (`root, nf_0, nf_1, cm_0, cm_1, packed_amounts,
    /// ext_hash`, big-endian). The RNG must be cryptographic.
    pub fn prove<R: RngCore + CryptoRng>(
        &self,
        witness: &[Fr],
        expected_publics: &[[u8; 32]; N_PUBLIC],
        rng: &mut R,
    ) -> Result<[u8; 128]> {
        if witness.len() != self.n_vars {
            return Err(err!(Prover, "witness has {} wires, key expects {}", witness.len(), self.n_vars));
        }
        let publics = expected_publics.iter().map(fr_from_be).collect::<Result<Vec<Fr>>>()?;
        if witness[1..=N_PUBLIC] != publics[..] {
            return Err(err!(Prover, "witness public wires differ from the expected public inputs"));
        }
        let mut wide = zeroize::Zeroizing::new([0u8; 64]);
        rng.fill_bytes(wide.as_mut());
        let mut r = Fr::from_le_bytes_mod_order(wide.as_ref());
        rng.fill_bytes(wide.as_mut());
        let mut s = Fr::from_le_bytes_mod_order(wide.as_ref());
        let proof = Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
            &self.pk,
            r,
            s,
            &self.matrices,
            N_PUBLIC + 1,
            self.matrices.num_constraints,
            witness,
        );
        // The Groth16 blinding scalars reveal the witness with the proof.
        // Wipe backing limbs with `Zeroize` + `black_box` to defeat dead-store elimination.
        r.0.0.zeroize();
        s.0.0.zeroize();
        core::hint::black_box(&mut r);
        core::hint::black_box(&mut s);
        let proof = proof.map_err(|e| err!(Prover, "{}", e.to_string()))?;
        let bytes = encoding::proof_to_128(&proof);
        if !self.verify_128(&bytes, expected_publics)? {
            return Err(err!(Prover, "self-check: the proof does not verify"));
        }
        Ok(bytes)
    }

    /// Proves from a mutable witness vector and wipes every witness wire in place
    /// before returning (whether proving succeeded or failed).
    pub fn prove_and_wipe<R: RngCore + CryptoRng>(
        &self,
        witness: &mut [Fr],
        expected_publics: &[[u8; 32]; N_PUBLIC],
        rng: &mut R,
    ) -> Result<[u8; 128]> {
        let res = self.prove(witness, expected_publics, rng);
        wipe_witness(witness);
        res
    }

    /// Verifies a 128-byte proof against the embedded verifying key.
    pub fn verify_128(&self, proof: &[u8; 128], publics: &[[u8; 32]; N_PUBLIC]) -> Result<bool> {
        let p = encoding::proof_from_128(proof)?;
        let ins = publics.iter().map(fr_from_be).collect::<Result<Vec<Fr>>>()?;
        Groth16::<Bn254>::verify_proof(&prepare_verifying_key(&self.pk.vk), &p, &ins).map_err(|e| err!(Prover, "{e}"))
    }

    pub fn n_vars(&self) -> usize {
        self.n_vars
    }
}

/// Overwrites every BN254 witness scalar in place using volatile zeroization
/// and `black_box` so private witness wires (`sk`, blindings) do not linger in
/// heap memory after proving.
pub fn wipe_witness(witness: &mut [Fr]) {
    for w in witness.iter_mut() {
        w.0.0.zeroize();
        core::hint::black_box(w);
    }
}
