// SPDX-License-Identifier: MIT OR Apache-2.0
//! `transact.circom` witness inputs and the pluggable witness generator.

use alloc::{string::String, vec::Vec};

use ark_bn254::Fr;
use ark_ff::{BigInt, PrimeField};
use serde_json::{Map, Value};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    consts::{TREE_CAPACITY, TREE_DEPTH},
    crypto::{
        bn254::{be_to_decimal, is_canonical, pack_amounts},
        merkle::MerkleTree,
    },
    error::{Result, err},
    note::{commitment, dummy_nullifier, owner_pk, real_nullifier},
};

/// One input slot. Secret fields are zeroized on drop and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[allow(clippy::large_enum_variant)]
#[non_exhaustive]
pub enum InputSlot {
    Real { amount: u64, sk: [u8; 32], blind: [u8; 32], leaf_index: u64, path: [[u8; 32]; TREE_DEPTH] },
    Dummy { nonce: [u8; 32] },
}

impl core::fmt::Debug for InputSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            InputSlot::Real { leaf_index, .. } => {
                f.debug_struct("Real").field("leaf_index", leaf_index).finish_non_exhaustive()
            }
            InputSlot::Dummy { .. } => f.write_str("Dummy"),
        }
    }
}

/// One output slot.
#[derive(Clone, Copy, Zeroize)]
pub struct OutputSlot {
    pub amount: u64,
    pub owner_pk: [u8; 32],
    pub blind: [u8; 32],
}

impl core::fmt::Debug for OutputSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OutputSlot").finish_non_exhaustive()
    }
}

/// Every private and public input of the circuit, checked for consistency.
/// Zeroized on drop; `Debug` shows only the public inputs.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TransactWitness {
    pub root: [u8; 32],
    pub inputs: [InputSlot; 2],
    pub outputs: [OutputSlot; 2],
    pub is_terminal_exit: bool,
    pub public_in: u64,
    pub public_out: u64,
    pub fee: u64,
    pub ext_hash: [u8; 32],
    /// Derived: `root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash`.
    pub publics: [[u8; 32]; 7],
}

impl core::fmt::Debug for TransactWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransactWitness").field("publics", &self.publics).finish_non_exhaustive()
    }
}

impl TransactWitness {
    /// Builds and self-checks a witness: Merkle paths reach `root`, value is
    /// conserved, dummy inputs carry zero value, terminal exits have zero
    /// outputs, nullifiers differ.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        root: [u8; 32],
        inputs: [InputSlot; 2],
        outputs: [OutputSlot; 2],
        is_terminal_exit: bool,
        public_in: u64,
        public_out: u64,
        fee: u64,
        ext_hash: [u8; 32],
    ) -> Result<Self> {
        if public_in > 0 && public_out > 0 {
            return Err(err!(Refused, "public_in and public_out both non-zero"));
        }
        // Fail fast before any external witness generation.
        if root == [0u8; 32] || !is_canonical(&root) || !is_canonical(&ext_hash) {
            return Err(err!(Refused, "root or ext_hash is zero or not a canonical BN254 field element"));
        }
        let mut nfs = [[0u8; 32]; 2];
        let mut total_in: u128 = public_in as u128;
        for (i, slot) in inputs.iter().enumerate() {
            nfs[i] = match slot {
                InputSlot::Real { amount, sk, blind, leaf_index, path } => {
                    if *leaf_index >= TREE_CAPACITY {
                        return Err(err!(Refused, "leaf index out of range"));
                    }
                    let cm = commitment(*amount, &owner_pk(sk)?, blind)?;
                    if MerkleTree::root_from_path(&cm, *leaf_index, path)? != root {
                        return Err(err!(Refused, "input {i} Merkle path does not reach the root"));
                    }
                    total_in += *amount as u128;
                    real_nullifier(sk, &cm, *leaf_index)?
                }
                InputSlot::Dummy { nonce } => dummy_nullifier(nonce)?,
            };
        }
        if nfs[0] == nfs[1] {
            return Err(err!(Refused, "duplicate nullifiers"));
        }
        let total_out: u128 = outputs[0].amount as u128 + outputs[1].amount as u128 + public_out as u128 + fee as u128;
        if total_in != total_out {
            return Err(err!(Refused, "value is not conserved ({total_in} in, {total_out} out)"));
        }
        let cms = if is_terminal_exit {
            if outputs.iter().any(|o| o.amount != 0) {
                return Err(err!(Refused, "terminal exit with non-zero outputs"));
            }
            [[0u8; 32]; 2]
        } else {
            [
                commitment(outputs[0].amount, &outputs[0].owner_pk, &outputs[0].blind)?,
                commitment(outputs[1].amount, &outputs[1].owner_pk, &outputs[1].blind)?,
            ]
        };
        let publics = [root, nfs[0], nfs[1], cms[0], cms[1], pack_amounts(public_in, public_out, fee), ext_hash];
        Ok(TransactWitness {
            root,
            inputs: inputs.clone(),
            outputs,
            is_terminal_exit,
            public_in,
            public_out,
            fee,
            ext_hash,
            publics,
        })
    }

    /// The circom input JSON (decimal strings), signal names of
    /// `transact.circom`. It holds the spending keys: zeroized on drop.
    pub fn to_circom_json(&self) -> Zeroizing<String> {
        let d = |x: &[u8; 32]| Value::String(be_to_decimal(x));
        let n = |x: u64| Value::String(alloc::format!("{x}"));
        let mut m = Map::new();
        m.insert("root".into(), d(&self.root));
        m.insert("public_in".into(), n(self.public_in));
        m.insert("public_out".into(), n(self.public_out));
        m.insert("fee".into(), n(self.fee));
        m.insert("is_terminal_exit".into(), n(self.is_terminal_exit as u64));
        for (i, slot) in self.inputs.iter().enumerate() {
            let (amount, sk, blind, leaf, path, dummy, nonce) = match slot {
                InputSlot::Real { amount, sk, blind, leaf_index, path } => {
                    (*amount, *sk, *blind, *leaf_index, *path, 0u64, [0u8; 32])
                }
                InputSlot::Dummy { nonce } => (0, [0u8; 32], [0u8; 32], 0, [[0u8; 32]; TREE_DEPTH], 1, *nonce),
            };
            m.insert(alloc::format!("in_{i}"), n(amount));
            m.insert(alloc::format!("sk_{i}"), d(&sk));
            m.insert(alloc::format!("blind_in_{i}"), d(&blind));
            m.insert(alloc::format!("leaf_index_{i}"), n(leaf));
            m.insert(alloc::format!("path_elements_{i}"), Value::Array(path.iter().map(d).collect()));
            m.insert(alloc::format!("is_dummy_{i}"), n(dummy));
            m.insert(alloc::format!("dummy_nonce_{i}"), d(&nonce));
        }
        for (j, o) in self.outputs.iter().enumerate() {
            m.insert(alloc::format!("out_{j}"), n(o.amount));
            m.insert(alloc::format!("pk_out_{j}"), d(&o.owner_pk));
            m.insert(alloc::format!("blind_out_{j}"), d(&o.blind));
        }
        for (k, name) in ["nf_0", "nf_1", "cm_0", "cm_1", "packed_amounts", "ext_hash"].iter().enumerate() {
            m.insert((*name).into(), d(&self.publics[k + 1]));
        }
        Zeroizing::new(serde_json::to_string(&Value::Object(m)).expect("json"))
    }
}

/// Produces the full witness vector (wire 0 = 1, wires 1..=7 the publics).
pub trait WitnessGenerator {
    fn generate(&self, input_json: &str) -> Result<Vec<Fr>>;
}

/// Parses an iden3 `.wtns` file (version 2, BN254).
pub fn parse_wtns(b: &[u8]) -> Result<Vec<Fr>> {
    let u32_at = |i: usize| -> Result<u32> {
        b.get(i..i + 4)
            .map(|s| u32::from_le_bytes(s.try_into().expect("4")))
            .ok_or_else(|| err!(Prover, "wtns truncated"))
    };
    if b.get(..4) != Some(b"wtns") {
        return Err(err!(Prover, "bad wtns magic"));
    }
    let n_sections = u32_at(8)?;
    let mut pos = 12usize;
    let (mut n8, mut n_wit, mut data) = (0usize, 0usize, None);
    for _ in 0..n_sections {
        let ty = u32_at(pos)?;
        let size = usize::try_from(u64::from_le_bytes(
            b.get(pos + 4..pos + 12).ok_or_else(|| err!(Prover, "wtns truncated"))?.try_into().expect("8"),
        ))
        .map_err(|_| err!(Prover, "wtns section larger than the address space"))?;
        let start = pos.checked_add(12).ok_or_else(|| err!(Prover, "wtns overflow"))?;
        let sec = b
            .get(start..start.checked_add(size).ok_or_else(|| err!(Prover, "wtns overflow"))?)
            .ok_or_else(|| err!(Prover, "wtns truncated"))?;
        match ty {
            1 => {
                n8 = u32_at(start)? as usize;
                let modulus: Vec<u8> = Fr::MODULUS.0.iter().flat_map(|l| l.to_le_bytes()).collect();
                if n8 != 32 || sec.get(4..36) != Some(&modulus[..]) {
                    return Err(err!(Prover, "wtns prime is not BN254 r"));
                }
                n_wit = u32_at(start + 36)? as usize;
            }
            2 => data = Some(sec),
            _ => {}
        }
        pos = start.checked_add(size).ok_or_else(|| err!(Prover, "wtns overflow"))?;
    }
    let data = data.ok_or_else(|| err!(Prover, "wtns has no witness section"))?;
    if n8 == 0 || n8.checked_mul(n_wit) != Some(data.len()) {
        return Err(err!(Prover, "wtns witness section size mismatch"));
    }
    data.as_chunks::<32>()
        .0
        .iter()
        .map(|c| {
            let mut l = [0u64; 4];
            for (i, limb) in l.iter_mut().enumerate() {
                *limb = u64::from_le_bytes(c[8 * i..8 * i + 8].try_into().expect("8"));
            }
            Fr::from_bigint(BigInt(l)).ok_or_else(|| err!(Prover, "non-canonical witness value"))
        })
        .collect()
}
