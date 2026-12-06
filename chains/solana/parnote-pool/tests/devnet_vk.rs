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
    bn254, groth16,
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

#[test]
fn rejects_compressed_infinity_points_in_proof() {
    let (proof, publics) = fixture();
    assert!(groth16::verify(&EMBEDDED_VK, &proof, &publics));

    // BN254 arkworks 0x40 infinity flag decompresses to all-zero bytes in solana-bn254.
    let mut inf_g1 = [0u8; 32];
    inf_g1[0] = 0x40;
    let mut inf_g2 = [0u8; 64];
    inf_g2[0] = 0x40;
    assert_eq!(bn254::g1_decompress(&inf_g1), Some([0u8; 64]));
    assert_eq!(bn254::g2_decompress(&inf_g2), Some([0u8; 128]));

    // Mutate -A (0..32), B (32..96), and C (96..128) independently to compressed infinity.
    let mut bad_a = proof;
    bad_a[..32].copy_from_slice(&inf_g1);
    assert!(!groth16::verify(&EMBEDDED_VK, &bad_a, &publics), "-A infinity must fail");

    let mut bad_b = proof;
    bad_b[32..96].copy_from_slice(&inf_g2);
    assert!(!groth16::verify(&EMBEDDED_VK, &bad_b, &publics), "B infinity must fail");

    let mut bad_c = proof;
    bad_c[96..128].copy_from_slice(&inf_g1);
    assert!(!groth16::verify(&EMBEDDED_VK, &bad_c, &publics), "C infinity must fail");
}

#[test]
fn bn254_g2_twist_non_subgroup_point_rejected() {
    // Explicit on-curve point P = (x, y) on E'(Fp2): y^2 = x^3 + 3/(9 + u) with
    // x = 1 + 0*u and y = 0x2869...f1bb + 0x0d12...48a4*u (y < -y lexicographically),
    // which satisfies y^2 == x^3 + 3/(9 + u) and r * P != O (cofactor h_2 = 2p - r != 1).
    let mut compressed_non_subgroup_g2 = [0u8; 64];
    compressed_non_subgroup_g2[63] = 0x01;
    let expected_uncompressed: [u8; 128] = hex_str(
        "0000000000000000000000000000000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000001\
         0d1271953ed9ea0836846e70a1934187998c7f790cb4d7511b7f8da82de048a4\
         2869111d5381f072f8e2728fdb825a51aadd70e52c9830e9ab4b871c0531f1bb",
    )
    .try_into()
    .unwrap();

    // Confirm g2_decompress performs no subgroup check and decodes P cleanly.
    let decompressed = bn254::g2_decompress(&compressed_non_subgroup_g2).expect("on-curve twist point decompresses");
    assert_eq!(decompressed, expected_uncompressed);

    // Direct pairing check against pinned solana-bn254 = "=3.2.1" MUST reject non-subgroup G2 points.
    let (proof, publics) = fixture();
    let neg_a_uncomp = bn254::g1_decompress(proof[..32].try_into().unwrap()).unwrap();
    let c_uncomp = bn254::g1_decompress(proof[96..128].try_into().unwrap()).unwrap();
    let mut pairing_in = [0u8; bn254::PAIRING_PAIRS * bn254::PAIRING_ELEMENT_LEN];
    for (k, (g1, g2)) in [
        (&neg_a_uncomp, &decompressed),
        (&EMBEDDED_VK.alpha_g1, &EMBEDDED_VK.beta_g2),
        (&EMBEDDED_VK.ic[0], &EMBEDDED_VK.gamma_g2),
        (&c_uncomp, &EMBEDDED_VK.delta_g2),
    ]
    .into_iter()
    .enumerate()
    {
        let at = k * bn254::PAIRING_ELEMENT_LEN;
        pairing_in[at..at + 64].copy_from_slice(g1);
        pairing_in[at + 64..at + bn254::PAIRING_ELEMENT_LEN].copy_from_slice(g2);
    }
    assert_eq!(bn254::pairing(&pairing_in), None, "solana-bn254 pairing must error on non-subgroup G2 twist point");

    // End-to-end Groth16 verification rejects with false (-> PoolError::InvalidProof).
    let mut bad_proof = proof;
    bad_proof[32..96].copy_from_slice(&compressed_non_subgroup_g2);
    assert!(!groth16::verify(&EMBEDDED_VK, &bad_proof, &publics));
}
