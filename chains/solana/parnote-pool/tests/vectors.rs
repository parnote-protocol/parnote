// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-pool` against the frozen `spec/vectors/v3_test_vectors.json`
//! families `bn254_canonical`, `poseidon`, `domain_constant`, `merkle_zeros`,
//! `merkle_order`, `merkle_insert`, `tvl_cap`, `tvl_cap_decision`,
//! `sync_accumulator`, `pda` and `groth16_encoding`.
//!
//! Poseidon, SHA-256 and alt_bn128 run through the pool's own code paths; on
//! the host these are backed by the validator's reference implementations of
//! the syscalls (`solana-poseidon`, `solana-bn254`, `sha2`).

mod common;

use common::*;
use parnote_cpi::{Address, TransactArgs, TransactView, encode_return_data};
use parnote_pool::{
    constants::{NULLIFIER_SEED, POOL_STATE_SEED, POOL_VAULT_SEED, TREE_CAPACITY, TREE_DEPTH, TVL_START},
    crypto::{ChainCrypto, ZEROS, poseidon2, sync_step},
    groth16,
    layout::{PoolStateAccount, RootHistory},
    math::{is_canonical_fr, tvl_cap, tvl_cap_allows},
    state::{InitParams, initialize_state, insert_pair, push_root},
    vk::EMBEDDED_VK,
};

#[test]
fn bn254_canonical_vectors() {
    let vs = family("bn254_canonical");
    assert_eq!(vs.len(), 7);
    for v in vs {
        let x = h32(&v["input"]["x_be_hex"]);
        assert_eq!(is_canonical_fr(&x), v["expected"]["canonical"].as_bool().unwrap(), "{}", v["id"]);
    }
}

#[test]
fn poseidon_vectors() {
    let vs = family("poseidon");
    assert_eq!(vs.len(), 8);
    for v in vs {
        let inputs: Vec<[u8; 32]> = v["input"]["inputs_be_hex"].as_array().unwrap().iter().map(h32).collect();
        let want = h32(&v["expected"]["output_be_hex"]);
        if inputs.len() == 2 {
            // The pool's own Poseidon(2) path (the Merkle hash).
            assert_eq!(poseidon2(&inputs[0], &inputs[1]).unwrap(), want, "{}", v["id"]);
        } else {
            // Other arities are circuit-only; check them against the same
            // reference implementation for completeness.
            let refs: Vec<&[u8]> = inputs.iter().map(|x| &x[..]).collect();
            let got = solana_poseidon::hashv(
                solana_poseidon::Parameters::Bn254X5,
                solana_poseidon::Endianness::BigEndian,
                &refs,
            )
            .unwrap()
            .to_bytes();
            assert_eq!(got, want, "{}", v["id"]);
        }
    }
    // Inputs >= r are rejected by the syscall semantics (KS1 Section 4.3).
    let r = parnote_pool::constants::R_BN254_BE;
    assert!(poseidon2(&r, &[0u8; 32]).is_err());
}

#[test]
fn poseidon_syscall_constants_match_reference() {
    // The SBPF path passes these raw values to `sol_poseidon`.
    assert_eq!(solana_poseidon::Parameters::Bn254X5 as u64, 0);
    assert_eq!(solana_poseidon::Endianness::BigEndian as u64, 0);
}

#[test]
fn bn254_syscall_op_codes_match_reference() {
    use parnote_pool::bn254::*;
    use solana_bn254::{compression::prelude as c, prelude as p};
    assert_eq!(OP_G1_ADD_BE, p::ALT_BN128_G1_ADD_BE);
    assert_eq!(OP_G1_MUL_BE, p::ALT_BN128_G1_MUL_BE);
    assert_eq!(OP_PAIRING_BE, p::ALT_BN128_PAIRING_BE);
    assert_eq!(OP_G1_DECOMPRESS_BE, c::ALT_BN128_G1_DECOMPRESS_BE);
    assert_eq!(OP_G2_DECOMPRESS_BE, c::ALT_BN128_G2_DECOMPRESS_BE);
}

/// `x mod r` for a 256-bit big-endian `x` (subtract `r` while `x >= r`).
fn mod_r(mut x: [u8; 32]) -> [u8; 32] {
    let r = parnote_pool::constants::R_BN254_BE;
    while !is_canonical_fr(&x) {
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = x[i] as i16 - r[i] as i16 - borrow;
            x[i] = d.rem_euclid(256) as u8;
            borrow = (d < 0) as i16;
        }
    }
    x
}

#[test]
fn domain_constant_vectors() {
    let vs = family("domain_constant");
    assert_eq!(vs.len(), 4);
    for v in vs {
        let tag = v["input"]["tag"].as_str().unwrap();
        let sha = parnote_cpi::hash::sha256v(&[tag.as_bytes()]);
        assert_eq!(sha, h32(&v["expected"]["sha256_be_hex"]), "{}", v["id"]);
        assert_eq!(!is_canonical_fr(&sha), v["expected"]["sha256_ge_r"].as_bool().unwrap(), "{}", v["id"]);
        assert_eq!(mod_r(sha), h32(&v["expected"]["value_be_hex"]), "{}", v["id"]);
    }
}

#[test]
fn merkle_zero_table() {
    let v = &family("merkle_zeros")[0];
    let want: Vec<[u8; 32]> = v["expected"]["zeros_be_hex"].as_array().unwrap().iter().map(h32).collect();
    assert_eq!(want.len(), TREE_DEPTH + 1);
    assert_eq!(ZEROS.to_vec(), want);
    // The embedded table is consistent with the Poseidon path itself.
    for k in 0..TREE_DEPTH {
        assert_eq!(poseidon2(&ZEROS[k], &ZEROS[k]).unwrap(), ZEROS[k + 1], "level {k}");
    }
}

#[test]
fn merkle_child_order() {
    let v = &family("merkle_order")[0];
    let (l, r) = (h32(&v["input"]["left_be_hex"]), h32(&v["input"]["right_be_hex"]));
    assert_eq!(poseidon2(&l, &r).unwrap(), h32(&v["expected"]["parent_be_hex"]));
    assert_eq!(poseidon2(&r, &l).unwrap(), h32(&v["expected"]["swapped_parent_be_hex"]));
}

fn fresh_pool(slot: u64) -> (PoolStateAccount, Box<RootHistory>) {
    let mut state = PoolStateAccount::zeroed();
    let mut history: Box<RootHistory> = vec![[0u8; 32]; 4096].into_boxed_slice().try_into().unwrap();
    let program_id = [7u8; 32];
    let crypto = ChainCrypto { program_id: &program_id, vk: &EMBEDDED_VK };
    initialize_state(
        &mut state,
        &mut history,
        &crypto,
        &InitParams {
            state_bump: 254,
            vault_bump: 255,
            deploy_ts: 1_800_000_000,
            slot,
            rent_min_0: 890_880,
            root_history_key: &[9u8; 32],
        },
    );
    (state, history)
}

#[test]
fn merkle_pair_insert_sequence_and_return_data() {
    let v = &family("merkle_insert")[0];
    let (mut state, mut history) = fresh_pool(100);
    assert_eq!(state.current_root, h32(&v["input"]["initial_root_be_hex"]));
    assert_eq!(state.current_root, ZEROS[TREE_DEPTH]);
    assert_eq!(history[0], ZEROS[TREE_DEPTH]);
    assert_eq!(state.next_leaf_index(), dec_u64(&v["input"]["initial_next_leaf_index"]));
    let program_id = [7u8; 32];
    let crypto = ChainCrypto { program_id: &program_id, vk: &EMBEDDED_VK };
    for (n, step) in v["expected"]["steps"].as_array().unwrap().iter().enumerate() {
        let leaf_idx = state.next_leaf_index();
        assert_eq!(leaf_idx, dec_u64(&step["leaf_idx"]));
        let root = insert_pair(&mut state, &crypto, &h32(&step["cm_0_be_hex"]), &h32(&step["cm_1_be_hex"])).unwrap();
        push_root(&mut state, &mut history, 101 + n as u64, root);
        assert_eq!(root, h32(&step["new_root_be_hex"]), "step {n}");
        assert_eq!(state.current_root, root);
        assert_eq!(state.next_leaf_index(), dec_u64(&step["next_leaf_index_after"]));
        assert_eq!(history[state.root_head() as usize], root);
        assert_eq!(encode_return_data(leaf_idx, &root)[..], hex(&step["return_data_hex"])[..]);
    }
}

#[test]
fn tvl_cap_vectors() {
    let vs = family("tvl_cap");
    assert_eq!(vs.len(), 7);
    for v in vs {
        let cap = tvl_cap(dec_i64(&v["input"]["deploy_ts"]), dec_i64(&v["input"]["now_ts"]));
        assert_eq!(cap, dec_u64(&v["expected"]["cap_lamports"]), "{}", v["id"]);
    }
    assert_eq!(tvl_cap(0, 0), TVL_START);
    assert_eq!(tvl_cap(i64::MAX, i64::MIN), TVL_START);
    assert_eq!(tvl_cap(i64::MIN, i64::MAX), u64::MAX);
}

#[test]
fn tvl_cap_decision_vectors() {
    let vs = family("tvl_cap_decision");
    assert_eq!(vs.len(), 5);
    for v in vs {
        let i = &v["input"];
        let (deploy, now) = (dec_i64(&i["deploy_ts"]), dec_i64(&i["now_ts"]));
        assert_eq!(tvl_cap(deploy, now), dec_u64(&v["expected"]["cap_lamports"]), "{}", v["id"]);
        let ok = tvl_cap_allows(deploy, now, dec_u64(&i["tracked_tvl"]), dec_u64(&i["new_tvl"]));
        assert_eq!(ok, v["expected"]["accept"].as_bool().unwrap(), "{}", v["id"]);
    }
}

#[test]
fn sync_accumulator_vectors() {
    let v = &family("sync_accumulator")[0];
    let mut acc = h32(&v["input"]["genesis_acc_hex"]);
    for step in v["expected"]["steps"].as_array().unwrap() {
        assert_eq!(acc, h32(&step["prev_acc_hex"]));
        let args = TransactArgs {
            proof: [0; 128],
            root: [0; 32],
            nf_0: h32(&step["nf_0_hex"]),
            nf_1: h32(&step["nf_1_hex"]),
            cm_0: h32(&step["cm_0_hex"]),
            cm_1: h32(&step["cm_1_hex"]),
            public_in: 0,
            public_out: 0,
            fee: 0,
            root_index: 0,
            flags: 0,
            ct_0: hex(&step["ct_0_hex"]).try_into().unwrap(),
            ct_1: hex(&step["ct_1_hex"]).try_into().unwrap(),
            adapter_data_hash: None,
        };
        let data = args.encode().unwrap();
        let view = TransactView::parse(data.as_slice()).unwrap();
        acc = sync_step(&acc, step["inserted_flag"].as_u64().unwrap() as u8, &view);
        assert_eq!(acc, h32(&step["new_acc_hex"]));
    }
}

#[test]
fn pda_vectors() {
    for v in family("pda") {
        let program_id = Address::new_from_array(h32(&v["input"]["program_id_hex"]));
        let seeds = v["input"]["seeds_hex"].as_array().unwrap();
        let pdas = v["expected"]["pdas"].as_array().unwrap();
        for (s, want) in seeds.iter().zip(pdas) {
            let parts: Vec<Vec<u8>> = s.as_array().unwrap().iter().map(hex).collect();
            let refs: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
            let (addr, bump) = Address::find_program_address(&refs, &program_id);
            assert_eq!(addr.as_array(), &h32(&want["address_hex"]), "{}", v["id"]);
            assert_eq!(bump as u64, want["bump"].as_u64().unwrap(), "{}", v["id"]);
        }
        // The seeds are exactly the pool's seed constants.
        let first = hex(&seeds[0][0]);
        assert!(first == NULLIFIER_SEED || first == POOL_STATE_SEED, "{}", v["id"]);
        if v["id"] == "pda.pool_singletons" {
            assert_eq!(hex(&seeds[1][0]), POOL_VAULT_SEED);
        }
    }
}

#[test]
fn groth16_encoding_vector_toy7() {
    let v = &family("groth16_encoding")[0];
    let vk = vk_from_snarkjs(&v["input"]["vk_snarkjs"]);
    let publics: Vec<[u8; 32]> = v["input"]["publics_be_hex"].as_array().unwrap().iter().map(h32).collect();
    let publics: [[u8; 32]; 7] = publics.try_into().unwrap();
    let e = &v["expected"];
    let proof: [u8; 128] = hex(&e["proof_neg_a_b_c_128_hex"]).try_into().unwrap();
    assert_eq!(format!("{:#x}", proof[0]), e["neg_a_byte0"].as_str().unwrap());
    assert_eq!(format!("{:#x}", proof[32]), e["b_byte0"].as_str().unwrap());
    assert_eq!(format!("{:#x}", proof[96]), e["c_byte0"].as_str().unwrap());
    assert!(groth16::verify(&vk, &proof, &publics), "(-A, B, C) proof verifies");

    // (A, -B, C) is the same pairing product: e(A, -B) == e(-A, B).
    let alt: [u8; 128] = hex(&e["proof_a_neg_b_c_128_hex"]).try_into().unwrap();
    assert_eq!(format!("{:#x}", alt[32]), e["alt_neg_b_byte0"].as_str().unwrap());
    assert!(groth16::verify(&vk, &alt, &publics));

    // Negatives (KS1 Section 5.3).
    let mut bad = publics;
    bad[3][31] ^= 1;
    assert!(!groth16::verify(&vk, &proof, &bad), "mutated public input");
    let mut p = proof;
    p[127] ^= 1;
    assert!(!groth16::verify(&vk, &p, &publics), "mutated C");
    let mut p = proof;
    p[0] ^= 0x80;
    assert!(!groth16::verify(&vk, &p, &publics), "-A sign flag cleared");
    let mut p = alt;
    p[32] &= 0x7f;
    assert!(!groth16::verify(&vk, &p, &publics), "G2 sign bit cleared selects +B");
    let mut p = alt;
    p[32] &= 0x7f;
    p[64] |= 0x80;
    assert!(!groth16::verify(&vk, &p, &publics), "G2 sign bit moved to byte 32 fails decompression");
    let mut wrong_vk = vk.clone();
    wrong_vk.delta_g2 = vk.gamma_g2;
    assert!(!groth16::verify(&wrong_vk, &proof, &publics), "wrong verifying key");

    // `nf + r` aliasing: the alt_bn128 multiplication accepts a scalar >= r,
    // so the verifier alone ACCEPTS the aliased input. This is why the pool
    // rejects non-canonical inputs before Groth16 (step 6, KS1 finding 1).
    let mut aliased = publics;
    aliased[1] = add_r(&publics[1]);
    assert!(!is_canonical_fr(&aliased[1]));
    assert!(groth16::verify(&vk, &proof, &aliased), "documented syscall behaviour: nf + r verifies");
}

#[test]
fn terminal_capacity_constant() {
    assert_eq!(TREE_CAPACITY, 1u64 << TREE_DEPTH);
}
