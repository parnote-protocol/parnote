// SPDX-License-Identifier: CC0-1.0
//! Parnote v3 reference primitives used to verify `spec/vectors/v3_test_vectors.json`.
//!
//! This crate never generates the vectors it checks. The vectors come from the
//! independent JavaScript generator (`spec/vectors/gen/gen_vectors.mjs`), KS1
//! Solana Devnet transactions and KS2 stock `wallet2` transcripts. Every
//! function below is written from the prose in `spec/*.md` with libraries that
//! the generators do not use (RustCrypto `sha2` / `sha3`, `curve25519-dalek`,
//! `light-poseidon`, `ark-*`).

#![forbid(unsafe_code)]

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

/// BN254 scalar field modulus r, big-endian.
pub const R_BN254_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];
/// `MIN_CLAIM_WINDOW` (seconds), ESCROW_ED25519.md Section 5.
pub const MIN_CLAIM_WINDOW_S: i64 = 1_200;
/// `MIN_REFUND_WINDOW` (seconds), ESCROW_ED25519.md Section 5.
pub const MIN_REFUND_WINDOW_S: i64 = 86_400;
/// SDK profile floors (ESCROW_ED25519.md Section 6.4).
pub const SDK_T0_FLOOR_S: i64 = 900;
pub const SDK_CLAIM_WINDOW_FLOOR_S: u32 = 1_800;
pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
/// `EscrowState` layout lengths (ESCROW_ED25519.md Section 8).
pub const ESCROW_STATE_FULL_LEN: usize = 400;
pub const ESCROW_STATE_SETTLED_LEN: usize = 220;
/// TVL ramp, PROTOCOL_POOL.md Section 8.
pub const TVL_START: u64 = 100 * 1_000_000_000;
pub const TVL_END: u64 = 10_000 * 1_000_000_000;
pub const TVL_RAMP_S: i64 = 7_776_000;
/// Fixed ciphertext length per note.
pub const CT_LEN: usize = 89;

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `H_s(x) = sc_reduce32(Keccak256(x))` (digest read little-endian, reduced mod l).
pub fn hs(parts: &[&[u8]]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak256(parts))
}

/// Canonicality of a big-endian BN254 public input: `u256_be(x) < r`.
pub fn bn254_canonical(x: &[u8; 32]) -> bool {
    // Lexicographic comparison of equal-length big-endian strings == numeric comparison.
    x.as_slice() < R_BN254_BE.as_slice()
}

/// `Truncate248_MSB(H) = [0x00, H[0], ..., H[30]]`.
pub fn truncate248(d: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[1..].copy_from_slice(&d[..31]);
    out
}

/// `packed_amounts = public_in + public_out * 2^64 + fee * 2^128`, 32-byte big-endian.
pub fn pack_amounts(public_in: u64, public_out: u64, fee: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[8..16].copy_from_slice(&fee.to_be_bytes());
    out[16..24].copy_from_slice(&public_out.to_be_bytes());
    out[24..32].copy_from_slice(&public_in.to_be_bytes());
    out
}

pub struct ExtInputs<'a> {
    pub program_id: &'a [u8; 32],
    pub flags: u8,
    pub depositor: &'a [u8; 32],
    pub recipient: &'a [u8; 32],
    pub fee_recipient: &'a [u8; 32],
    pub adapter_data_hash: &'a [u8; 32],
    pub public_in: u64,
    pub public_out: u64,
    pub fee: u64,
    pub ct_0: &'a [u8; CT_LEN],
    pub ct_1: &'a [u8; CT_LEN],
}

pub struct ExtOutputs {
    pub ct_hash: [u8; 32],
    pub preimage: Vec<u8>,
    pub full: [u8; 32],
    pub ext_hash: [u8; 32],
}

/// `ext_hash` per PROTOCOL_POOL.md Section 6. Returns `None` if reserved flag bits are set.
pub fn ext_hash(i: &ExtInputs) -> Option<ExtOutputs> {
    if i.flags & !0x03 != 0 {
        return None;
    }
    let z = [0u8; 32];
    let ct_hash = sha256(&[b"parnote-ct-v3", i.ct_0, i.ct_1]);
    let mut pre = Vec::with_capacity(231);
    pre.extend_from_slice(b"parnote-ext-v3");
    pre.extend_from_slice(i.program_id);
    pre.push(i.flags);
    pre.extend_from_slice(if i.public_in > 0 { i.depositor } else { &z });
    pre.extend_from_slice(if i.public_out > 0 { i.recipient } else { &z });
    pre.extend_from_slice(if i.flags & 0x01 != 0 { i.fee_recipient } else { &z });
    pre.extend_from_slice(if i.flags & 0x02 != 0 { i.adapter_data_hash } else { &z });
    pre.extend_from_slice(&i.public_in.to_le_bytes());
    pre.extend_from_slice(&i.public_out.to_le_bytes());
    pre.extend_from_slice(&i.fee.to_le_bytes());
    pre.extend_from_slice(&ct_hash);
    let full = sha256(&[&pre]);
    Some(ExtOutputs { ct_hash, ext_hash: truncate248(&full), full, preimage: pre })
}

/// TVL cap per PROTOCOL_POOL.md Section 8 (overflow-free; `i128` elapsed, `u128` interpolation).
pub fn tvl_cap(deploy_ts: i64, now_ts: i64) -> u64 {
    let elapsed = now_ts as i128 - deploy_ts as i128;
    if elapsed <= 0 {
        return TVL_START;
    }
    if elapsed >= TVL_RAMP_S as i128 {
        return u64::MAX;
    }
    let span = (TVL_END - TVL_START) as u128;
    (TVL_START as u128 + span * elapsed as u128 / TVL_RAMP_S as u128) as u64
}

/// The cap is enforced only on net TVL increases.
pub fn tvl_accept(deploy_ts: i64, now_ts: i64, tracked: u64, new_tvl: u64) -> bool {
    new_tvl <= tracked || new_tvl <= tvl_cap(deploy_ts, now_ts)
}

pub fn deployer_fee(payout_amount: u64, bps: u16) -> u64 {
    ((payout_amount as u128 * bps as u128) / 10_000) as u64
}

/// `transact` MUST reject unless `recipient` is a signer when this returns true
/// (PROTOCOL_POOL.md Section 5.2.1).
pub fn recipient_signer_required(flags: u8, public_out: u64) -> bool {
    public_out > 0 && flags & 0x02 != 0
}

/// Minimum `target_min_conf` for a `payout_amount` (ESCROW_ED25519.md Section 10.3):
/// `<= 0.5 SOL`: 10; `(0.5, 2) SOL`: 15; `[2, 10) SOL`: 30; `[10, 25] SOL`: 60; `> 25 SOL`: 90.
pub fn min_conf_tier(payout_amount: u64) -> u32 {
    match payout_amount {
        p if p <= LAMPORTS_PER_SOL / 2 => 10,
        p if p < 2 * LAMPORTS_PER_SOL => 15,
        p if p < 10 * LAMPORTS_PER_SOL => 30,
        p if p <= 25 * LAMPORTS_PER_SOL => 60,
        _ => 90,
    }
}

/// `t0 + max(3_600, target_min_conf * 240)` (ESCROW_ED25519.md Section 6.4), `None` on overflow.
pub fn ready_deadline_floor(t0: i64, target_min_conf: u32) -> Option<i64> {
    t0.checked_add((target_min_conf as i64 * 240).max(3_600))
}

/// Window guards of `create_swap` / `open_swap_public` (ESCROW_ED25519.md Section 5.1), checked arithmetic.
pub fn open_swap_guards(open_ts: i64, t0: i64, t_ready_deadline: i64, claim_window: u32, t2: i64) -> bool {
    let cw = claim_window as i64;
    let Some(end) = t_ready_deadline.checked_add(cw).and_then(|x| x.checked_add(MIN_REFUND_WINDOW_S)) else {
        return false;
    };
    open_ts < t0 && t0 <= t_ready_deadline && cw >= MIN_CLAIM_WINDOW_S && end <= t2
}

/// Solana program-derived address: highest bump whose hash is off-curve.
pub fn find_pda(seeds: &[&[u8]], program_id: &[u8; 32]) -> Option<([u8; 32], u8)> {
    for bump in (0u8..=255).rev() {
        let mut h = Sha256::new();
        for s in seeds {
            h.update(s);
        }
        h.update([bump]);
        h.update(program_id);
        h.update(b"ProgramDerivedAddress");
        let out: [u8; 32] = h.finalize().into();
        if CompressedEdwardsY(out).decompress().is_none() {
            return Some((out, bump));
        }
    }
    None
}

/// escrow_point_check (ESCROW_ED25519.md Section 4.1):
/// y < p, decodes, canonical re-encoding (rejects -0 and y >= p aliases), P != O,
/// add(mul(l - 1, P), P) == O.
pub fn escrow_point_check(b: &[u8; 32]) -> bool {
    decode_prime_order(b).is_some()
}

pub fn decode_prime_order(b: &[u8; 32]) -> Option<EdwardsPoint> {
    let mut y = *b;
    y[31] &= 0x7f;
    // p = 2^255 - 19, little-endian: ed ff .. ff 7f
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    if !le_lt(&y, &p) {
        return None;
    }
    let pt = CompressedEdwardsY(*b).decompress()?;
    if pt.compress().to_bytes() != *b {
        return None;
    }
    if pt == EdwardsPoint::identity() {
        return None;
    }
    let l_minus_1 = Scalar::ZERO - Scalar::ONE;
    if l_minus_1 * pt + pt != EdwardsPoint::identity() {
        return None;
    }
    Some(pt)
}

fn le_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// Revealed scalar check: `1 <= s <= l - 1` and `s * G == S`.
pub fn scalar_check(s_le: &[u8; 32], big_s: &[u8; 32]) -> (bool, bool) {
    let canon: Option<Scalar> = Scalar::from_canonical_bytes(*s_le).into();
    let canon = canon.filter(|s| *s != Scalar::ZERO);
    match canon {
        Some(s) => (true, EdwardsPoint::mul_base(&s).compress().to_bytes() == *big_s),
        None => (false, false),
    }
}

pub const POK_TAG: &[u8] = b"parnote-pok-v3";

/// Swap context bound into every PoK (ESCROW_ED25519.md Section 9.4).
#[allow(non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// The key proven by `role`: `0x01` `S_a`, `0x02` `U_a`, `0x03` `S_b`, `0x04` `U_b`.
    pub fn proven_key(&self, role: u8) -> Option<&[u8; 32]> {
        match role {
            0x01 => Some(&self.S_a),
            0x02 => Some(&self.U_a),
            0x03 => Some(&self.S_b),
            0x04 => Some(&self.U_b),
            _ => None,
        }
    }
}

/// The 255-byte PoK preimage.
pub fn pok_preimage(role: u8, ctx: &PokContext, k: &[u8; 32]) -> Vec<u8> {
    [POK_TAG, &[role], &ctx.chain_id, &ctx.program_id, &ctx.alice_salt, &ctx.bob_salt, &ctx.S_a, &ctx.S_b, &ctx.U_a, &ctx.U_b, k].concat()
}

pub fn pok_challenge(role: u8, ctx: &PokContext, k: &[u8; 32]) -> Scalar {
    hs(&[&pok_preimage(role, ctx, k)])
}

/// Strict (un-cofactored) PoK verification (ESCROW_ED25519.md Section 9.4).
pub fn pok_verify(role: u8, ctx: &PokContext, k: &[u8; 32], z_le: &[u8; 32]) -> bool {
    let z: Option<Scalar> = Scalar::from_canonical_bytes(*z_le).into();
    let Some(z) = z.filter(|z| *z != Scalar::ZERO) else { return false };
    let Some(p) = ctx.proven_key(role) else { return false };
    let (Some(pp), Some(kk)) = (decode_prime_order(p), decode_prime_order(k)) else { return false };
    let c = pok_challenge(role, ctx, k);
    EdwardsPoint::mul_base(&z) == kk + c * pp
}

/// `SwapTermsV3` (ESCROW_ED25519.md Section 3), 308 bytes little-endian.
#[allow(non_snake_case)]
pub struct SwapTermsV3 {
    pub asset_chain_tag: [u8; 16],
    pub alice_refund_auth: [u8; 32],
    pub bob_claim_auth: [u8; 32],
    pub S_a: [u8; 32],
    pub S_b: [u8; 32],
    pub U_a: [u8; 32],
    pub U_b: [u8; 32],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub zeph_height_hint: u64,
    pub payout_amount: u64,
    pub claim_stipend: u64,
    pub target_amount: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t2: i64,
    pub claim_window: u32,
    pub target_min_conf: u32,
    pub integrator_id: u32,
}

pub const TERMS_LEN: usize = 308;

impl SwapTermsV3 {
    pub fn serialize(&self) -> [u8; TERMS_LEN] {
        let mut o = [0u8; TERMS_LEN];
        let mut w = 0usize;
        let mut put = |b: &[u8]| {
            o[w..w + b.len()].copy_from_slice(b);
            w += b.len();
        };
        put(&self.asset_chain_tag);
        put(&self.alice_refund_auth);
        put(&self.bob_claim_auth);
        put(&self.S_a);
        put(&self.S_b);
        put(&self.U_a);
        put(&self.U_b);
        put(&self.alice_salt);
        put(&self.bob_salt);
        put(&self.zeph_height_hint.to_le_bytes());
        put(&self.payout_amount.to_le_bytes());
        put(&self.claim_stipend.to_le_bytes());
        put(&self.target_amount.to_le_bytes());
        put(&self.t0.to_le_bytes());
        put(&self.t_ready_deadline.to_le_bytes());
        put(&self.t2.to_le_bytes());
        put(&self.claim_window.to_le_bytes());
        put(&self.target_min_conf.to_le_bytes());
        put(&self.integrator_id.to_le_bytes());
        assert_eq!(w, TERMS_LEN);
        o
    }

    pub fn terms_hash(&self, program_id: &[u8; 32]) -> [u8; 32] {
        sha256(&[b"parnote-terms-v3", program_id, &self.serialize()])
    }
}

/// `sync_accumulator` step (PROTOCOL_POOL.md Section 11).
#[allow(clippy::too_many_arguments)]
pub fn sync_step(
    acc: &[u8; 32],
    inserted: u8,
    cm_0: &[u8; 32],
    cm_1: &[u8; 32],
    nf_0: &[u8; 32],
    nf_1: &[u8; 32],
    ct_0: &[u8],
    ct_1: &[u8],
) -> [u8; 32] {
    sha256(&[b"parnote-sync-v3", acc, &[inserted], cm_0, cm_1, nf_0, nf_1, ct_0, ct_1])
}

pub fn domain_constant(tag: &str) -> (BigUint, [u8; 32]) {
    let raw = BigUint::from_bytes_be(&sha256(&[tag.as_bytes()]));
    let r = BigUint::from_bytes_be(&R_BN254_BE);
    let v = &raw % &r;
    let mut out = [0u8; 32];
    let b = v.to_bytes_be();
    out[32 - b.len()..].copy_from_slice(&b);
    (raw, out)
}

pub mod poseidon {
    use ark_bn254::Fr;
    use light_poseidon::{Poseidon, PoseidonBytesHasher};

    /// circomlib-compatible Poseidon over 32-byte big-endian inputs.
    pub fn hash_be(inputs: &[[u8; 32]]) -> [u8; 32] {
        let mut h = Poseidon::<Fr>::new_circom(inputs.len()).expect("arity");
        let refs: Vec<&[u8]> = inputs.iter().map(|x| x.as_slice()).collect();
        h.hash_bytes_be(&refs).expect("poseidon input < r")
    }

    pub const DEPTH: usize = 32;

    pub fn zeros() -> Vec<[u8; 32]> {
        let mut z = vec![[0u8; 32]];
        for i in 0..DEPTH {
            let x = z[i];
            z.push(hash_be(&[x, x]));
        }
        z
    }

    /// Incremental depth-32 tree with pair inserts (PROTOCOL_POOL.md Section 9).
    pub struct Tree {
        pub zeros: Vec<[u8; 32]>,
        pub filled: Vec<[u8; 32]>,
        pub next_leaf_index: u64,
        pub root: [u8; 32],
    }

    impl Tree {
        pub fn new() -> Self {
            let zeros = zeros();
            let filled = zeros[..DEPTH].to_vec();
            let root = zeros[DEPTH];
            Tree { zeros, filled, next_leaf_index: 0, root }
        }

        /// Returns `(leaf_idx, new_root)`.
        pub fn insert_pair(&mut self, cm_0: [u8; 32], cm_1: [u8; 32]) -> (u64, [u8; 32]) {
            assert!(self.next_leaf_index % 2 == 0 && self.next_leaf_index < (1u64 << 32));
            let leaf_idx = self.next_leaf_index;
            let mut node = hash_be(&[cm_0, cm_1]);
            let mut idx = leaf_idx >> 1;
            for lvl in 1..DEPTH {
                if idx & 1 == 0 {
                    self.filled[lvl] = node;
                    node = hash_be(&[node, self.zeros[lvl]]);
                } else {
                    node = hash_be(&[self.filled[lvl], node]);
                }
                idx >>= 1;
            }
            self.root = node;
            self.next_leaf_index += 2;
            (leaf_idx, node)
        }
    }

    impl Default for Tree {
        fn default() -> Self {
            Self::new()
        }
    }
}

pub mod groth16 {
    //! 128 B compressed proof convention (PROTOCOL_POOL.md Section 7).
    use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
    use ark_ff::PrimeField;
    use ark_groth16::{Groth16, Proof, VerifyingKey};
    use ark_serialize::CanonicalDeserialize;
    use num_bigint::BigUint;
    use serde_json::Value;
    use std::str::FromStr;

    fn fq(s: &Value) -> Fq {
        Fq::from_le_bytes_mod_order(&BigUint::from_str(s.as_str().unwrap()).unwrap().to_bytes_le())
    }

    fn g1(v: &Value) -> G1Affine {
        let p = G1Affine::new(fq(&v[0]), fq(&v[1]));
        assert!(p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve());
        p
    }

    fn g2(v: &Value) -> G2Affine {
        // snarkjs stores Fq2 as [c0, c1].
        let x = Fq2::new(fq(&v[0][0]), fq(&v[0][1]));
        let y = Fq2::new(fq(&v[1][0]), fq(&v[1][1]));
        let p = G2Affine::new(x, y);
        assert!(p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve());
        p
    }

    pub fn vk_from_snarkjs(v: &Value) -> VerifyingKey<Bn254> {
        VerifyingKey {
            alpha_g1: g1(&v["vk_alpha_1"]),
            beta_g2: g2(&v["vk_beta_2"]),
            gamma_g2: g2(&v["vk_gamma_2"]),
            delta_g2: g2(&v["vk_delta_2"]),
            gamma_abc_g1: v["IC"].as_array().unwrap().iter().map(g1).collect(),
        }
    }

    /// Solana big-endian compressed element (flags in byte 0) -> arkworks compressed (LE, flags in last byte).
    fn reversed(b: &[u8]) -> Vec<u8> {
        b.iter().rev().copied().collect()
    }

    pub fn decode_g1(b: &[u8; 32]) -> Option<G1Affine> {
        G1Affine::deserialize_compressed(reversed(b).as_slice()).ok()
    }

    pub fn decode_g2(b: &[u8; 64]) -> Option<G2Affine> {
        G2Affine::deserialize_compressed(reversed(b).as_slice()).ok()
    }

    /// Verify a 128 B `(-A, B, C)` proof (the mandated convention).
    pub fn verify_neg_a(vk: &VerifyingKey<Bn254>, proof: &[u8; 128], publics: &[Fr]) -> Option<bool> {
        let neg_a = decode_g1(proof[0..32].try_into().unwrap())?;
        let b = decode_g2(proof[32..96].try_into().unwrap())?;
        let c = decode_g1(proof[96..128].try_into().unwrap())?;
        let pr = Proof { a: (-neg_a).into(), b, c };
        let pvk = ark_groth16::prepare_verifying_key(vk);
        Groth16::<Bn254>::verify_proof(&pvk, &pr, publics).ok()
    }

    /// Verify a 128 B `(A, -B, C)` proof (KS1 flag-position experiment).
    pub fn verify_neg_b(vk: &VerifyingKey<Bn254>, proof: &[u8; 128], publics: &[Fr]) -> Option<bool> {
        let a = decode_g1(proof[0..32].try_into().unwrap())?;
        let neg_b = decode_g2(proof[32..96].try_into().unwrap())?;
        let c = decode_g1(proof[96..128].try_into().unwrap())?;
        let pr = Proof { a, b: (-neg_b).into(), c };
        let pvk = ark_groth16::prepare_verifying_key(vk);
        Groth16::<Bn254>::verify_proof(&pvk, &pr, publics).ok()
    }

    pub fn fr_be(b: &[u8; 32]) -> Fr {
        Fr::from_be_bytes_mod_order(b)
    }
}
