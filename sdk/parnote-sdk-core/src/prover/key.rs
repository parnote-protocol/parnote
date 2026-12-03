// SPDX-License-Identifier: MIT OR Apache-2.0
//! Serialized proving-key types (kept apart from the crate `Result` alias,
//! which would clash with the `ark-serialize` derive output).

use alloc::vec::Vec;

use ark_bn254::{Bn254, Fr};
use ark_groth16::ProvingKey;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

/// CSR matrix over a shared coefficient table (`coef_index << sig_bits | signal`).
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, PartialEq, Debug)]
pub struct CsrMatrix {
    pub row_ptr: Vec<u32>,
    pub entries: Vec<u32>,
}

/// The pre-processed proving key file (`PARNOTE-ARKPK-V2 || ark-serialize`).
#[derive(CanonicalSerialize, CanonicalDeserialize)]
pub struct ProverKey {
    pub pk: ProvingKey<Bn254>,
    pub n_vars: u64,
    pub n_public: u64,
    pub domain_size: u64,
    pub sig_bits: u32,
    pub coeffs: Vec<Fr>,
    pub a: CsrMatrix,
    pub b: CsrMatrix,
}
