// SPDX-License-Identifier: MIT OR Apache-2.0
//! Mainnet-parity runtime (Gate 0 `KS1-F10`) and the `parnote-pool` negative
//! vectors `KS1-F1` (`nf + r`), `KS1-C2` (G2 sign bit in byte 32) and `KS1-C3`
//! (a failing pairing returns `rc == 0` with a `0x00..00` buffer).

use litesvm::LiteSVM;
use parnote_litesvm_tests::{
    codes::pool as e,
    consts::{FeeBuild, RENT_MIN_0, key, seed},
    hex,
    pool::{self, Keys, Proof},
    svm::{Env, Features, Opts, feature, mainnet_beta_snapshot, mainnet_parity_feature_set, new_svm},
};
use solana_address::Address;

fn id(s: &str) -> Address {
    s.parse().unwrap()
}

#[test]
fn runtime_matches_the_ks1_mainnet_beta_snapshot() {
    let snap = mainnet_beta_snapshot();
    println!("snapshot: {}", snap.source);
    let svm = new_svm(Opts::default());
    let fs = mainnet_parity_feature_set();
    // The runtime's feature-gate accounts (what programs and the bank observe):
    // `Feature { activated_at: Some(slot) }` for every active feature, none otherwise.
    let gate = |f: &Address| -> Option<u64> {
        svm.get_account(f)
            .filter(|a| a.data.len() >= 9 && a.data[0] == 1)
            .map(|a| u64::from_le_bytes(a.data[1..9].try_into().unwrap()))
    };
    for f in &snap.active {
        assert!(fs.is_active(&f.id), "{} ({}) must be active", f.id, f.description);
        assert_eq!(fs.activated_slot(&f.id), Some(f.slot), "{} activation slot", f.id);
        assert_eq!(gate(&f.id), Some(f.slot), "{} feature account", f.id);
    }
    for (fid, d) in &snap.inactive {
        assert!(!fs.is_active(fid), "{fid} ({d}) must be inactive on mainnet-beta");
        assert_eq!(gate(fid), None, "{fid}: no activated feature account");
    }
    // KS1-F10: SIMD-0449 (and SIMD-0512) are Devnet-only.
    for f in [feature::SIMD_0449_DIRECT_ACCOUNT_POINTERS, feature::SIMD_0512_SHA512] {
        assert!(!fs.is_active(&id(f)), "{f} is Devnet-only");
    }
    for f in [
        feature::ACCOUNT_DATA_DIRECT_MAPPING,
        feature::SIMD_0460_VIRTUAL_ADDRESS_SPACE,
        feature::SBPF_V3,
        feature::SIMD_0129_ALT_BN128_ERRORS,
        feature::ALT_BN128_COMPRESSION,
        feature::SIMD_0334_PAIRING_LENGTH,
        feature::POSEIDON,
        feature::SIMD_0359_POSEIDON_PADDING,
        feature::CURVE25519,
    ] {
        assert!(fs.is_active(&id(f)), "{f} is active on mainnet-beta");
    }
    // Mainnet rent (SIMD-0194 and SIMD-0437-2: 5,080 lamports per byte).
    assert_eq!(svm.minimum_balance_for_rent_exemption(0), RENT_MIN_0);
    assert_eq!(svm.minimum_balance_for_rent_exemption(400), 528 * 5_080);

    // The LiteSVM 0.18.1 built-in list (2026-10-15) lags the snapshot (2026-11-28).
    let builtin = LiteSVM::mainnet_feature_set();
    let missing: Vec<String> = snap
        .active
        .iter()
        .filter(|f| !builtin.is_active(&f.id))
        .map(|f| format!("{} ({})", f.id, f.description))
        .collect();
    println!("active on mainnet-beta, missing from LiteSVM::mainnet_feature_set():");
    for m in &missing {
        println!("  {m}");
    }
    for f in [feature::ACCOUNT_DATA_DIRECT_MAPPING, feature::SIMD_0460_VIRTUAL_ADDRESS_SPACE] {
        assert!(!builtin.is_active(&id(f)) && fs.is_active(&id(f)), "{f}: the parity runtime adds it");
    }
    let builtin_rent =
        new_svm(Opts { features: Features::LiteSvmBuiltin, ..Opts::default() }).minimum_balance_for_rent_exemption(0);
    println!("rent_min_0: parity {RENT_MIN_0}, LiteSVM built-in list {builtin_rent}");
}

/// Both ELFs run the same paths with identical compute under the LiteSVM
/// built-in list and the parity runtime (direct mapping and SIMD-0460 change the
/// memory model, not the result).
#[test]
fn programs_behave_identically_under_both_feature_sets() {
    let mut cus = Vec::new();
    for features in [Features::MainnetParity, Features::LiteSvmBuiltin] {
        let mut env = Env::prefixed(FeeBuild::Bps0, Opts { features, ..Opts::default() });
        let p = pool::proof("wd4");
        let k = Keys {
            recipient: key(seed::RECIPIENT),
            fee_recipient: key(seed::RELAYER),
            ..Keys::payer_only(key(seed::PAYER))
        };
        let s = env.send(&[pool::transact(p, &env.root_history(), &k)]).expect("withdrawal");
        let st = env.pool_state();
        cus.push((features, s.cu, st.sync_accumulator, st.current_root, st.tracked_tvl));
    }
    println!("{cus:?}");
    assert_eq!((cus[0].1, cus[0].2, cus[0].3, cus[0].4), (cus[1].1, cus[1].2, cus[1].3, cus[1].4));
}

fn withdrawal_keys() -> Keys {
    Keys { recipient: key(seed::RECIPIENT), fee_recipient: key(seed::RELAYER), ..Keys::payer_only(key(seed::PAYER)) }
}

/// Top-level `transact` data of `p` with a mutation applied.
fn mutated(p: &Proof, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut d = p.data();
    f(&mut d);
    d
}

fn nf_unspent(env: &Env, p: &Proof) -> bool {
    let (a, b) = p.nf_pdas();
    env.owner(&a) != parnote_litesvm_tests::consts::pool_id()
        && env.owner(&b) != parnote_litesvm_tests::consts::pool_id()
}

/// KS1-F1: `nf + r` (and every other caller-supplied input `+ r`) is rejected
/// before nullifier PDA derivation, the `RootHistory` lookup and Groth16.
#[test]
fn ks1_f1_non_canonical_inputs_are_rejected_first() {
    let mut env = Env::prefixed(FeeBuild::Bps0, Opts::default());
    let p = pool::proof("wd4");
    let rh = env.root_history();
    let k = withdrawal_keys();
    // Offsets of root, nf_0, nf_1, cm_0, cm_1 in the transact data.
    for (label, at) in
        [("root + r", 129usize), ("nf_0 + r", 161), ("nf_1 + r", 193), ("cm_0 + r", 225), ("cm_1 + r", 257)]
    {
        let d = mutated(p, |d| {
            let x: [u8; 32] = d[at..at + 32].try_into().unwrap();
            d[at..at + 32].copy_from_slice(&pool::add_r(&x));
        });
        // The nullifier accounts are the PDAs of the aliased values, as an attacker would pass them.
        let nf0 = pool::nf_pda(d[161..193].try_into().unwrap());
        let nf1 = pool::nf_pda(d[193..225].try_into().unwrap());
        let r = env.send(&[pool::transact_raw(d, &rh, nf0, nf1, &k)]).expect_err(label);
        assert_eq!(r.custom(), Some((1, e::NON_CANONICAL_INPUT)), "{label}");
        // Rejected before any PDA derivation or pairing: a few thousand CU at most.
        assert!(r.cu < 25_000, "{label}: {} CU (must fail before Groth16 and PDA derivation)", r.cu);
        println!("{label}: NonCanonicalInput after {} CU", r.cu);
    }
    assert!(nf_unspent(&env, p));
    let s = env.send(&[pool::transact(p, &rh, &k)]).expect("the canonical proof still verifies");
    println!("canonical withdrawal: {} CU", s.cu);
}

// alt_bn128 generators (big-endian, EIP-197 G2 order x_c1 || x_c0 || y_c1 || y_c0).
const G1: &str = "00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002";
const NEG_G1: &str = "000000000000000000000000000000000000000000000000000000000000000130644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45";
const G2: &str = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";

/// A fixture proof whose G2 sign bit (bit 7 of proof byte 32) is set, as in the
/// KS1 live test.
fn proof_with_g2_sign_bit() -> &'static Proof {
    pool::proofs()
        .values()
        .find(|p| p.kind == "withdraw" && p.proof[32] & 0x80 != 0)
        .expect("a withdrawal fixture with the G2 sign bit set")
}

/// KS1-C3: the pairing syscall returns success with a `0x00..00` buffer for a
/// failing pairing; the pool compares the whole buffer to `0x00..01`.
#[test]
fn ks1_c3_failing_pairing_returns_rc_0_with_a_zero_buffer() {
    use solana_bn254::prelude::alt_bn128_pairing_be;
    // The validator's own syscall implementation (what LiteSVM executes).
    let mut fail = hex(G1);
    fail.extend(hex(G2));
    let out = alt_bn128_pairing_be(&fail).expect("rc == 0 for a well-formed failing pairing");
    assert_eq!(out, vec![0u8; 32], "e(G1, G2) != 1: the result buffer is 0x00..00");
    let mut ok = fail.clone();
    ok.extend(hex(NEG_G1));
    ok.extend(hex(G2));
    let mut one = vec![0u8; 32];
    one[31] = 1;
    assert_eq!(alt_bn128_pairing_be(&ok).expect("rc == 0"), one, "e(G1, G2) * e(-G1, G2) == 1");

    // On the ELF: flipping the G2 sign bit keeps a valid encoding (decompression
    // succeeds, the full pairing runs) but the pairing fails: InvalidProof, after
    // roughly the compute of a successful verification.
    let p = proof_with_g2_sign_bit();
    let mut env = Env::prefixed(FeeBuild::Bps0, Opts::default());
    let rh = env.root_history();
    let k = Keys {
        recipient: key(seed::RECIPIENT),
        recipient_signs: p.flags & 2 != 0,
        fee_recipient: key(seed::RELAYER),
        ..Keys::payer_only(key(seed::PAYER))
    };
    let (nf0, nf1) = p.nf_pdas();
    let flipped = mutated(p, |d| d[1 + 32] ^= 0x80);
    let r = env.send(&[pool::transact_raw(flipped, &rh, nf0, nf1, &k)]).expect_err("flipped G2 sign bit");
    assert_eq!(r.custom(), Some((1, e::INVALID_PROOF)));
    // Decompression failure for comparison (KS1-C2 form).
    let moved = mutated(p, |d| {
        d[1 + 32] &= 0x7f;
        d[1 + 64] |= 0x80;
    });
    let r2 = env.send(&[pool::transact_raw(moved, &rh, nf0, nf1, &k)]).expect_err("moved G2 sign bit");
    assert_eq!(r2.custom(), Some((1, e::INVALID_PROOF)));
    println!("{}: flipped sign bit {} CU (pairing ran), moved sign bit {} CU (no pairing)", p.name, r.cu, r2.cu);
    assert!(r.cu > r2.cu + 70_000, "the failing pairing consumed the pairing syscall ({} vs {} CU)", r.cu, r2.cu);
    assert!(nf_unspent(&env, p));
    let ok = env.send(&[pool::transact(p, &rh, &k)]).expect("the original proof verifies");
    println!("{}: original proof {} CU", p.name, ok.cu);
}

/// KS1-C2: the sign bit belongs to byte 0 of the 64-byte G2 encoding (proof
/// byte 32). Moved to byte 32 of the G2 encoding (proof byte 64) the point no
/// longer decompresses.
#[test]
fn ks1_c2_g2_sign_bit_in_byte_32_fails_decompression() {
    use solana_bn254::compression::prelude::alt_bn128_g2_decompress_be;
    let p = proof_with_g2_sign_bit();
    let g2: [u8; 64] = p.proof[32..96].try_into().unwrap();
    assert!(alt_bn128_g2_decompress_be(&g2).is_ok(), "the original G2 encoding decompresses");
    let mut moved = g2;
    moved[0] &= 0x7f;
    moved[32] |= 0x80;
    assert!(alt_bn128_g2_decompress_be(&moved).is_err(), "sign bit in G2 byte 32: decompression fails");
    let mut cleared = g2;
    cleared[0] &= 0x7f;
    assert!(alt_bn128_g2_decompress_be(&cleared).is_ok(), "cleared sign bit: still a valid point (the other root)");

    let mut env = Env::prefixed(FeeBuild::Bps0, Opts::default());
    let rh = env.root_history();
    let k = Keys {
        recipient: key(seed::RECIPIENT),
        recipient_signs: p.flags & 2 != 0,
        fee_recipient: key(seed::RELAYER),
        ..Keys::payer_only(key(seed::PAYER))
    };
    let (nf0, nf1) = p.nf_pdas();
    let d = mutated(p, |d| {
        d[1 + 32] &= 0x7f;
        d[1 + 64] |= 0x80;
    });
    let r = env.send(&[pool::transact_raw(d, &rh, nf0, nf1, &k)]).expect_err("moved sign bit");
    assert_eq!(r.custom(), Some((1, e::INVALID_PROOF)));
    assert!(nf_unspent(&env, p), "nothing is spent");
    println!("moved G2 sign bit: InvalidProof after {} CU", r.cu);
}
