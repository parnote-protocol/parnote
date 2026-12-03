// SPDX-License-Identifier: MIT OR Apache-2.0
//! Prover: witness construction from SDK primitives, the circom input
//! schema of `transact.circom`, and (with the `witnesscalc` feature and
//! `PARNOTE_PROVER_ARTIFACTS` pointing at the pinned `DEVNET_TEST_ONLY`
//! `transact_pk.ark` and `transact.wcd`) a full native proof whose public
//! inputs, Merkle paths, nullifiers, commitments and `ext_hash` all come from
//! the SDK, so the circuit itself checks every SDK computation.

#![cfg(feature = "prover")]

mod common;

use common::*;
use parnote_sdk_core::{
    crypto::merkle::MerkleTree,
    keys::WalletRoot,
    note::{commitment, encryption, owner_pk},
    pool::{self, ExtInputs},
    prover::witness::{InputSlot, OutputSlot, TransactWitness},
    solana::Pubkey,
};

const SOL: u64 = 1_000_000_000;

fn blind(i: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[31] = 80 + i;
    b[20] = i;
    b
}

/// A two-input public withdrawal built only from SDK primitives.
fn withdrawal() -> (TransactWitness, [u8; 89], [u8; 89]) {
    let root = WalletRoot::from_bytes([0x42; 64]);
    let sk: Vec<[u8; 32]> = (0..4).map(|j| *root.pool_sk(j).unwrap()).collect();
    let pk: Vec<[u8; 32]> = sk.iter().map(|s| owner_pk(s).unwrap()).collect();
    let (a_in, b_in) = (3 * SOL, 1_250_000_000u64);
    let cm_a = commitment(a_in, &pk[0], &blind(0)).unwrap();
    let cm_b = commitment(b_in, &pk[1], &blind(1)).unwrap();
    let mut tree = MerkleTree::new();
    tree.insert_pair(cm_a, commitment(7, &pk[3], &blind(9)).unwrap()).unwrap();
    tree.insert_pair(commitment(8, &pk[3], &blind(8)).unwrap(), cm_b).unwrap();
    tree.insert_pair(commitment(9, &pk[3], &blind(7)).unwrap(), commitment(10, &pk[3], &blind(6)).unwrap()).unwrap();
    let (public_out, fee) = (2 * SOL, 5_000u64);
    let outs = [
        OutputSlot { amount: 1_500_000_000, owner_pk: pk[2], blind: blind(2) },
        OutputSlot { amount: a_in + b_in - public_out - fee - 1_500_000_000, owner_pk: pk[3], blind: blind(3) },
    ];
    let mut rng = TestRng::new("prover-ct");
    let vp = encryption::view_public(&root.note_view_secret());
    let ct0 = encryption::encrypt(&mut rng, &vp, outs[0].amount, &outs[0].blind).unwrap();
    let ct1 = encryption::encrypt(&mut rng, &vp, outs[1].amount, &outs[1].blind).unwrap();
    let program = Pubkey(*b"parnote-pool-UNSET-PHASE5-DEPLOY");
    let (recipient, relayer) = (Pubkey([0x52; 32]), Pubkey([0x53; 32]));
    let ext = pool::ext_hash(&ExtInputs {
        program_id: &program,
        flags: 0x01,
        depositor: &recipient,
        recipient: &recipient,
        fee_recipient: &relayer,
        adapter_data_hash: None,
        public_in: 0,
        public_out,
        fee,
        ct_0: &ct0,
        ct_1: &ct1,
    })
    .unwrap();
    let w = TransactWitness::build(
        tree.root(),
        [
            InputSlot::Real { amount: a_in, sk: sk[0], blind: blind(0), leaf_index: 0, path: tree.path(0).unwrap() },
            InputSlot::Real { amount: b_in, sk: sk[1], blind: blind(1), leaf_index: 3, path: tree.path(3).unwrap() },
        ],
        outs,
        false,
        0,
        public_out,
        fee,
        ext,
    )
    .unwrap();
    (w, ct0, ct1)
}

#[test]
fn witness_is_self_consistent_and_uses_the_circuit_signal_names() {
    let (w, _, _) = withdrawal();
    let v: serde_json::Value = serde_json::from_str(&w.to_circom_json()).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    // The exact input set of the Gate 1b `transact_input.json`.
    let mut want = vec![
        "root",
        "public_in",
        "public_out",
        "fee",
        "is_terminal_exit",
        "in_0",
        "sk_0",
        "blind_in_0",
        "leaf_index_0",
        "path_elements_0",
        "is_dummy_0",
        "dummy_nonce_0",
        "in_1",
        "sk_1",
        "blind_in_1",
        "leaf_index_1",
        "path_elements_1",
        "is_dummy_1",
        "dummy_nonce_1",
        "out_0",
        "pk_out_0",
        "blind_out_0",
        "out_1",
        "pk_out_1",
        "blind_out_1",
        "nf_0",
        "nf_1",
        "cm_0",
        "cm_1",
        "packed_amounts",
        "ext_hash",
    ];
    want.sort();
    assert_eq!(keys, want);
    assert_eq!(v["path_elements_0"].as_array().unwrap().len(), 32);
    // Self-checks refuse inconsistent witnesses.
    let (w, _, _) = withdrawal();
    let mut bad_out = w.outputs;
    bad_out[0].amount += 1;
    assert!(
        TransactWitness::build(w.root, w.inputs.clone(), bad_out, false, 0, w.public_out, w.fee, w.ext_hash).is_err(),
        "conservation"
    );
    assert!(
        TransactWitness::build([9; 32], w.inputs.clone(), w.outputs, false, 0, w.public_out, w.fee, w.ext_hash)
            .is_err(),
        "paths must reach the root"
    );
    let dummies = [InputSlot::Dummy { nonce: [1; 32] }, InputSlot::Dummy { nonce: [1; 32] }];
    assert!(
        TransactWitness::build(w.root, dummies, w.outputs, false, 0, 0, 0, w.ext_hash).is_err(),
        "duplicate dummy nullifiers"
    );
}

#[cfg(feature = "witnesscalc")]
#[test]
fn native_proof_from_sdk_witness_verifies() {
    use parnote_sdk_core::prover::{Prover, ProverKey, WitnessGenerator, pins, witnesscalc::CircomWitnessCalc};
    let Some(dir) = std::env::var_os("PARNOTE_PROVER_ARTIFACTS") else {
        println!("SKIP: set PARNOTE_PROVER_ARTIFACTS to the directory holding transact_pk.ark and transact.wcd");
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let t = std::time::Instant::now();
    let key =
        ProverKey::from_bytes_pinned(&std::fs::read(dir.join("transact_pk.ark")).unwrap(), &pins::DEVNET_PK_ARK_SHA256)
            .unwrap();
    let prover = Prover::new(key).unwrap();
    let load_ms = t.elapsed().as_millis();
    let wgen =
        CircomWitnessCalc::new_pinned(std::fs::read(dir.join("transact.wcd")).unwrap(), &pins::DEVNET_WCD_SHA256)
            .unwrap();
    assert!(CircomWitnessCalc::new_pinned(vec![0u8; 10], &pins::DEVNET_WCD_SHA256).is_err(), "unpinned graph refused");
    let (w, _, _) = withdrawal();
    let t = std::time::Instant::now();
    let mut wit = wgen.generate(&w.to_circom_json()).unwrap();
    let wit_ms = t.elapsed().as_millis();
    assert_eq!(wit.len(), prover.n_vars());
    let t = std::time::Instant::now();
    let proof = prover.prove(&wit, &w.publics, &mut rand_core::OsRng).unwrap();
    let prove_ms = t.elapsed().as_millis();
    assert_eq!(proof.len(), 128);
    assert!(prover.verify_128(&proof, &w.publics).unwrap());
    // Any altered public input or a moved G2 flag fails.
    let mut bad = w.publics;
    bad[5][31] ^= 1;
    assert!(!prover.verify_128(&proof, &bad).unwrap());
    let mut flipped = proof;
    flipped[0] ^= 0x80;
    assert!(!prover.verify_128(&flipped, &w.publics).unwrap_or(false));
    // A witness whose public wires disagree is refused before proving.
    let mut wrong = w.publics;
    wrong[6] = [0; 32];
    assert!(prover.prove(&wit, &wrong, &mut rand_core::OsRng).is_err());
    // R2-N-P2-08 / R2-C-I-3: prove_and_wipe verifies and zeroes every witness wire in place.
    let proof2 = prover.prove_and_wipe(&mut wit, &w.publics, &mut rand_core::OsRng).unwrap();
    assert!(prover.verify_128(&proof2, &w.publics).unwrap());
    assert!(wit.iter().all(|f| *f == ark_bn254::Fr::from(0u64)), "witness wires zeroized");
    println!(
        "key load {load_ms} ms, witness {wit_ms} ms, prove {prove_ms} ms, proof {}",
        parnote_sdk_core::hex::encode(&proof)
    );
}
