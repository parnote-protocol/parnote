// SPDX-License-Identifier: MIT OR Apache-2.0
//! `transact.circom` witness inputs and the pluggable witness generator.

use alloc::{string::String, vec::Vec};
use core::fmt::Write as _;

use ark_bn254::Fr;
use ark_ff::{BigInt, PrimeField};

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
    /// `transact.circom`. Formatted directly into a `Zeroizing<String>` buffer
    /// without intermediate unzeroized `serde_json::Map` allocations for
    /// spending keys or blindings.
    pub fn to_circom_json(&self) -> Zeroizing<String> {
        fn push_u64(buf: &mut String, first: &mut bool, k: &str, v: u64) {
            if !*first {
                buf.push(',');
            }
            *first = false;
            let _ = write!(buf, r#""{k}":"{v}""#);
        }
        fn push_be(buf: &mut String, first: &mut bool, k: &str, v: &[u8; 32]) {
            if !*first {
                buf.push(',');
            }
            *first = false;
            let dec = Zeroizing::new(be_to_decimal(v));
            let _ = write!(buf, r#""{k}":"{}""#, dec.as_str());
        }
        let mut out = Zeroizing::new(String::with_capacity(8192));
        let mut first = true;
        out.push('{');
        push_be(&mut out, &mut first, "root", &self.root);
        push_u64(&mut out, &mut first, "public_in", self.public_in);
        push_u64(&mut out, &mut first, "public_out", self.public_out);
        push_u64(&mut out, &mut first, "fee", self.fee);
        push_u64(&mut out, &mut first, "is_terminal_exit", self.is_terminal_exit as u64);
        for (i, slot) in self.inputs.iter().enumerate() {
            let (amount, mut sk, mut blind, leaf, path, dummy, mut nonce) = match slot {
                InputSlot::Real { amount, sk, blind, leaf_index, path } => {
                    (*amount, *sk, *blind, *leaf_index, *path, 0u64, [0u8; 32])
                }
                InputSlot::Dummy { nonce } => (0, [0u8; 32], [0u8; 32], 0, [[0u8; 32]; TREE_DEPTH], 1, *nonce),
            };
            let k_in = alloc::format!("in_{i}");
            push_u64(&mut out, &mut first, &k_in, amount);
            let k_sk = alloc::format!("sk_{i}");
            push_be(&mut out, &mut first, &k_sk, &sk);
            let k_bl = alloc::format!("blind_in_{i}");
            push_be(&mut out, &mut first, &k_bl, &blind);
            let k_li = alloc::format!("leaf_index_{i}");
            push_u64(&mut out, &mut first, &k_li, leaf);
            out.push(',');
            let _ = write!(out, r#""path_elements_{i}":["#);
            for (p_idx, elem) in path.iter().enumerate() {
                if p_idx > 0 {
                    out.push(',');
                }
                let dec = Zeroizing::new(be_to_decimal(elem));
                let _ = write!(out, r#""{}""#, dec.as_str());
            }
            out.push(']');
            let k_dm = alloc::format!("is_dummy_{i}");
            push_u64(&mut out, &mut first, &k_dm, dummy);
            let k_dn = alloc::format!("dummy_nonce_{i}");
            push_be(&mut out, &mut first, &k_dn, &nonce);
            sk.zeroize();
            blind.zeroize();
            nonce.zeroize();
        }
        for (j, o) in self.outputs.iter().enumerate() {
            let k_out = alloc::format!("out_{j}");
            push_u64(&mut out, &mut first, &k_out, o.amount);
            let k_pk = alloc::format!("pk_out_{j}");
            push_be(&mut out, &mut first, &k_pk, &o.owner_pk);
            let k_bl = alloc::format!("blind_out_{j}");
            push_be(&mut out, &mut first, &k_bl, &o.blind);
        }
        for (k, name) in ["nf_0", "nf_1", "cm_0", "cm_1", "packed_amounts", "ext_hash"].iter().enumerate() {
            push_be(&mut out, &mut first, name, &self.publics[k + 1]);
        }
        out.push('}');
        out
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
