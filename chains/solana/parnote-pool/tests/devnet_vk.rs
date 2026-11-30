// SPDX-License-Identifier: MIT OR Apache-2.0
//! The embedded `DEVNET_TEST_ONLY` verifying key and its mainnet blocklist.
//!
//! * The key file has the pinned SHA-256 (`cc4863c2...`).
//! * Every embedded byte equals an independent decoding of the snarkjs JSON
//!   (this test does not trust `scripts/gen_vk_rs.py`).
//! * The blocklist entries describe exactly this key.
//! * A real proof of `circuits/transact.circom` verifies through the pool's
//!   verifier and fails under any single-input mutation.

#![cfg(feature = "devnet-test-vk")]

mod common;

use common::*;
use parnote_pool::{
    groth16,
    math::is_canonical_fr,
    vk::{
        EMBEDDED_VK, EMBEDS_DEVNET_TEST_ONLY_KEY, G2_GENERATOR, VerifyingKey, blocklist, canonical_digest,
        has_devnet_test_only_delta, has_devnet_test_only_digest,
    },
};

fn sha256(b: &[u8]) -> [u8; 32] {
    parnote_cpi::hash::sha256v(&[b])
}

#[test]
fn key_file_is_the_pinned_devnet_key() {
    let raw = std::fs::read(DEVNET_VK_JSON).unwrap();
    let want = hex_str("cc4863c2657524e7be32e412c33565bf336ff185c36b0998e1269d7d1d428f58");
    assert_eq!(sha256(&raw)[..], want[..]);
    assert_eq!(blocklist::DEVNET_TEST_ONLY_VK_JSON_SHA256[..], want[..]);
}

#[test]
fn embedded_key_equals_independent_decoding() {
    let vk = vk_from_snarkjs(&read_json(DEVNET_VK_JSON));
    assert_eq!(EMBEDDED_VK, vk);
    const { assert!(EMBEDS_DEVNET_TEST_ONLY_KEY) };
    // snarkjs convention: gamma is the G2 generator; delta is not.
    assert_eq!(vk.gamma_g2, G2_GENERATOR);
    assert_ne!(vk.delta_g2, G2_GENERATOR);
    for (j, ic) in vk.ic.iter().enumerate() {
        assert_ne!(ic, &[0u8; 64], "IC[{j}] is the point at infinity");
    }
}

#[test]
fn blocklist_describes_this_key() {
    let vk = vk_from_snarkjs(&read_json(DEVNET_VK_JSON));
    assert_eq!(vk.delta_g2, blocklist::DEVNET_TEST_ONLY_DELTA_G2);
    let digest = sha256(&vk.canonical_bytes());
    assert_eq!(digest, blocklist::DEVNET_TEST_ONLY_VK_DIGEST);
    // The compile-time (const) SHA-256 agrees with the runtime one.
    assert_eq!(canonical_digest(&vk), digest);
    assert!(has_devnet_test_only_delta(&vk) && has_devnet_test_only_digest(&vk));

    // A different key passes the blocklist only if both delta and digest differ.
    let mut other: VerifyingKey = vk.clone();
    other.ic[0][63] ^= 1;
    assert!(has_devnet_test_only_delta(&other), "same delta is still caught");
    assert!(!has_devnet_test_only_digest(&other));
    other.delta_g2[127] ^= 1;
    assert!(!has_devnet_test_only_delta(&other) && !has_devnet_test_only_digest(&other));
}

fn fixture() -> ([u8; 128], [[u8; 32]; 7]) {
    let f = read_json(DEVNET_PROOF_FIXTURE);
    let proof: [u8; 128] = hex(&f["proof_neg_a_b_c_128_hex"]).try_into().unwrap();
    let publics: Vec<[u8; 32]> = f["publics_be_hex"].as_array().unwrap().iter().map(h32).collect();
    (proof, publics.try_into().unwrap())
}

#[test]
fn real_transact_proof_verifies_with_embedded_key() {
    let (proof, publics) = fixture();
    assert!(publics.iter().all(is_canonical_fr));
    assert_eq!(publics[5], parnote_cpi::pack_amounts(0, 2_000_000_000, 5_000));
    assert_eq!(publics[6][0], 0, "ext_hash is Truncate248_MSB");
    assert!(groth16::verify(&EMBEDDED_VK, &proof, &publics));
}

#[test]
fn real_proof_rejects_every_single_input_mutation() {
    let (proof, publics) = fixture();
    for i in 0..7 {
        let mut p = publics;
        p[i][31] ^= 1;
        assert!(!groth16::verify(&EMBEDDED_VK, &proof, &p), "input {i}");
    }
    for byte in [0usize, 31, 32, 63, 64, 95, 96, 127] {
        let mut pr = proof;
        pr[byte] ^= 1;
        assert!(!groth16::verify(&EMBEDDED_VK, &pr, &publics), "proof byte {byte}");
    }
    // Swapping nf_0 and nf_1 changes the statement.
    let mut p = publics;
    p.swap(1, 2);
    assert!(!groth16::verify(&EMBEDDED_VK, &proof, &p));
}

#[test]
fn real_proof_nf_plus_r_alias_is_why_step_6_exists() {
    let (proof, publics) = fixture();
    // nf_1 of the fixture is below 2^254 - r, so nf_1 + r fits in 256 bits.
    let mut p = publics;
    p[2] = add_r(&publics[2]);
    assert!(!is_canonical_fr(&p[2]));
    assert!(groth16::verify(&EMBEDDED_VK, &proof, &p), "the syscall accepts the aliased scalar");
}
