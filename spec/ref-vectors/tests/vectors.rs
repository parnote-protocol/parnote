// SPDX-License-Identifier: CC0-1.0
//! Verifies every vector in `spec/vectors/v3_test_vectors.json`.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use num_bigint::BigUint;
use parnote_spec_ref_vectors::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

fn doc() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| {
        let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/v3_test_vectors.json");
        serde_json::from_str(&std::fs::read_to_string(p).expect("read vectors")).expect("parse vectors")
    })
}

fn family(name: &str) -> Vec<&'static Value> {
    let v: Vec<&Value> = doc()["vectors"].as_array().unwrap().iter().filter(|v| v["family"] == name).collect();
    assert!(!v.is_empty(), "family {name} is empty");
    v
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing string {k} in {v}"))
}
fn bytes(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(s(v, k)).unwrap()
}
fn b32(v: &Value, k: &str) -> [u8; 32] {
    bytes(v, k).try_into().unwrap_or_else(|_| panic!("{k} is not 32 bytes"))
}
fn b16(v: &Value, k: &str) -> [u8; 16] {
    bytes(v, k).try_into().unwrap()
}
fn hx(b: &[u8]) -> String {
    hex::encode(b)
}
fn u64s(v: &Value, k: &str) -> u64 {
    s(v, k).parse().unwrap()
}
fn i64s(v: &Value, k: &str) -> i64 {
    s(v, k).parse().unwrap()
}
fn boolean(v: &Value, k: &str) -> bool {
    v[k].as_bool().unwrap_or_else(|| panic!("missing bool {k}"))
}
fn pt(b: &[u8; 32]) -> EdwardsPoint {
    CompressedEdwardsY(*b).decompress().unwrap()
}
fn sc(b: &[u8; 32]) -> Scalar {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(*b)).unwrap()
}
fn enc(p: &EdwardsPoint) -> String {
    hx(&p.compress().to_bytes())
}

const HANDLED: &[&str] = &[
    "domain_constant", "poseidon", "bn254_canonical", "truncate248", "packed_amounts", "ext_hash",
    "merkle_zeros", "merkle_order", "merkle_insert", "tvl_cap", "tvl_cap_decision", "sync_accumulator",
    "pda", "groth16_encoding", "ed25519_point_check", "ed25519_scalar_check", "ed25519_split",
    "ed25519_rogue", "pok", "terms_hash", "open_swap_guards", "deployer_fee", "conf_tier", "ready_deadline_floor",
];

#[test]
fn header_and_coverage() {
    let d = doc();
    assert_eq!(d["status"], "FROZEN");
    assert_eq!(d["license"], "CC0-1.0");
    assert_eq!(d["spec_version"], "v3");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut ids = std::collections::BTreeSet::new();
    for v in d["vectors"].as_array().unwrap() {
        let f = s(v, "family").to_string();
        assert!(HANDLED.contains(&f.as_str()), "unhandled family {f}");
        assert!(ids.insert(s(v, "id").to_string()), "duplicate id {}", s(v, "id"));
        *counts.entry(f).or_default() += 1;
    }
    for f in HANDLED {
        assert!(counts.contains_key(*f), "no vectors for family {f}");
    }
    assert_eq!(d["constants"]["r_bn254_be_hex"], hx(&R_BN254_BE));
    assert_eq!(d["constants"]["min_claim_window_s"], MIN_CLAIM_WINDOW_S.to_string());
    assert_eq!(d["constants"]["min_refund_window_s"], MIN_REFUND_WINDOW_S.to_string());
    assert_eq!(d["constants"]["escrow_state_full_len"].as_u64().unwrap() as usize, ESCROW_STATE_FULL_LEN);
    assert_eq!(d["constants"]["escrow_state_settled_len"].as_u64().unwrap() as usize, ESCROW_STATE_SETTLED_LEN);
}

/// Non-circularity: every vector has at least one independent source and none is Rust-generated.
#[test]
fn provenance_is_independent() {
    const ALLOWED: &[&str] = &["ks1-devnet-tx", "ks2-wallet2", "node-script", "python-script", "snarkjs-groth16"];
    for v in doc()["vectors"].as_array().unwrap() {
        let prov = v["provenance"].as_array().unwrap_or_else(|| panic!("no provenance in {}", s(v, "id")));
        assert!(!prov.is_empty(), "empty provenance {}", s(v, "id"));
        for p in prov {
            let kind = s(p, "kind");
            assert!(ALLOWED.contains(&kind), "{}: provenance kind {kind} not allowed", s(v, "id"));
            assert!(!s(p, "ref").to_lowercase().contains("ref-vectors"), "{}: circular provenance", s(v, "id"));
            if kind == "ks1-devnet-tx" {
                let sig = bs58::decode(s(p, "ref")).into_vec().expect("base58 signature");
                assert_eq!(sig.len(), 64, "{}: Solana signature length", s(v, "id"));
            }
        }
    }
}

#[test]
fn domain_constants() {
    for v in family("domain_constant") {
        let (raw, val) = domain_constant(s(&v["input"], "tag"));
        let e = &v["expected"];
        let r = BigUint::from_bytes_be(&R_BN254_BE);
        assert_eq!(raw, BigUint::from_bytes_be(&bytes(e, "sha256_be_hex")));
        assert_eq!(hx(&sha256(&[s(&v["input"], "tag").as_bytes()])), s(e, "sha256_be_hex"));
        assert_eq!(raw >= r, boolean(e, "sha256_ge_r"));
        assert_eq!(hx(&val), s(e, "value_be_hex"));
        assert_eq!(BigUint::from_bytes_be(&val).bits(), e["bit_length"].as_u64().unwrap());
    }
}

#[test]
fn poseidon_vectors() {
    for v in family("poseidon") {
        let ins: Vec<[u8; 32]> =
            v["input"]["inputs_be_hex"].as_array().unwrap().iter().map(|x| hex::decode(x.as_str().unwrap()).unwrap().try_into().unwrap()).collect();
        assert_eq!(hx(&poseidon::hash_be(&ins)), s(&v["expected"], "output_be_hex"), "{}", s(v, "id"));
    }
}

#[test]
fn bn254_canonical_vectors() {
    for v in family("bn254_canonical") {
        assert_eq!(bn254_canonical(&b32(&v["input"], "x_be_hex")), boolean(&v["expected"], "canonical"), "{}", s(v, "id"));
    }
}

#[test]
fn truncate248_vectors() {
    for v in family("truncate248") {
        let t = truncate248(&b32(&v["input"], "digest_hex"));
        assert!(bn254_canonical(&t));
        assert_eq!(hx(&t), s(&v["expected"], "truncated_be_hex"));
    }
}

#[test]
fn packed_amounts_vectors() {
    for v in family("packed_amounts") {
        let (i, e) = (&v["input"], &v["expected"]);
        let (pin, pout, fee) = (u64s(i, "public_in"), u64s(i, "public_out"), u64s(i, "fee"));
        let p = pack_amounts(pin, pout, fee);
        assert_eq!(hx(&p), s(e, "packed_be_hex"));
        let r = BigUint::from(pin) + (BigUint::from(pout) << 64u32) + (BigUint::from(fee) << 128u32);
        assert_eq!(BigUint::from_bytes_be(&p), r);
        assert!(bn254_canonical(&p));
        assert_eq!(hx(&p[8..16]), s(e, "fee_bytes_8_16_hex"));
        assert_eq!(hx(&p[16..24]), s(e, "public_out_bytes_16_24_hex"));
        assert_eq!(hx(&p[24..32]), s(e, "public_in_bytes_24_32_hex"));
        assert_eq!(!(pin > 0 && pout > 0), boolean(e, "transact_amount_rule_ok"));
    }
}

#[test]
fn ext_hash_vectors() {
    let mut flags_seen = [false; 4];
    let mut signer_rule_seen = [false; 2];
    for v in family("ext_hash") {
        let (i, e) = (&v["input"], &v["expected"]);
        let ct_0: [u8; 89] = bytes(i, "ct_0_hex").try_into().unwrap();
        let ct_1: [u8; 89] = bytes(i, "ct_1_hex").try_into().unwrap();
        let flags = i["flags"].as_u64().unwrap() as u8;
        flags_seen[flags as usize] = true;
        let o = ext_hash(&ExtInputs {
            program_id: &b32(i, "program_id_hex"),
            flags,
            depositor: &b32(i, "depositor_hex"),
            recipient: &b32(i, "recipient_hex"),
            fee_recipient: &b32(i, "fee_recipient_hex"),
            adapter_data_hash: &b32(i, "adapter_data_hash_hex"),
            public_in: u64s(i, "public_in"),
            public_out: u64s(i, "public_out"),
            fee: u64s(i, "fee"),
            ct_0: &ct_0,
            ct_1: &ct_1,
        })
        .expect("flags valid");
        assert_eq!(hx(&o.ct_hash), s(e, "ct_hash_hex"), "{}", s(v, "id"));
        assert_eq!(hx(&o.preimage), s(e, "preimage_hex"), "{}", s(v, "id"));
        assert_eq!(o.preimage.len() as u64, e["preimage_len"].as_u64().unwrap());
        assert_eq!(hx(&o.full), s(e, "sha256_full_hex"));
        assert_eq!(hx(&o.ext_hash), s(e, "ext_hash_be_hex"));
        assert!(bn254_canonical(&o.ext_hash));
        assert_eq!(recipient_signer_required(flags, u64s(i, "public_out")), boolean(e, "recipient_signer_required"), "{}", s(v, "id"));
        signer_rule_seen[boolean(e, "recipient_signer_required") as usize] = true;
        // Reserved flag bits are rejected.
        let z = [0u8; 32];
        let mut bad = ExtInputs { program_id: &z, flags: flags | 0x04, depositor: &z, recipient: &z, fee_recipient: &z, adapter_data_hash: &z, public_in: 0, public_out: 0, fee: 0, ct_0: &ct_0, ct_1: &ct_1 };
        assert!(ext_hash(&bad).is_none());
        bad.flags = 0x80;
        assert!(ext_hash(&bad).is_none());
    }
    assert!(flags_seen.iter().all(|x| *x), "all 4 flag combinations covered");
    assert!(signer_rule_seen.iter().all(|x| *x), "recipient signer rule covered in both directions");
}

#[test]
fn merkle_vectors() {
    let z = poseidon::zeros();
    let zv = &family("merkle_zeros")[0]["expected"];
    let want: Vec<&str> = zv["zeros_be_hex"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    assert_eq!(want.len(), 33);
    assert_eq!(want[0], hx(&[0u8; 32]));
    for (a, b) in z.iter().zip(want) {
        assert_eq!(hx(a), b);
    }
    assert_eq!(hx(&z[32]), s(zv, "empty_root_be_hex"));

    let o = family("merkle_order")[0];
    let (l, r) = (b32(&o["input"], "left_be_hex"), b32(&o["input"], "right_be_hex"));
    assert_eq!(hx(&poseidon::hash_be(&[l, r])), s(&o["expected"], "parent_be_hex"));
    assert_eq!(hx(&poseidon::hash_be(&[r, l])), s(&o["expected"], "swapped_parent_be_hex"));

    let ins = family("merkle_insert")[0];
    let mut t = poseidon::Tree::new();
    assert_eq!(hx(&t.root), s(&ins["input"], "initial_root_be_hex"));
    for st in ins["expected"]["steps"].as_array().unwrap() {
        let (idx, root) = t.insert_pair(b32(st, "cm_0_be_hex"), b32(st, "cm_1_be_hex"));
        assert_eq!(idx, u64s(st, "leaf_idx"));
        assert_eq!(hx(&root), s(st, "new_root_be_hex"));
        assert_eq!(t.next_leaf_index, u64s(st, "next_leaf_index_after"));
        let mut rd = idx.to_le_bytes().to_vec();
        rd.extend_from_slice(&root);
        assert_eq!(hx(&rd), s(st, "return_data_hex"));
    }
}

#[test]
fn tvl_vectors() {
    for v in family("tvl_cap") {
        let i = &v["input"];
        assert_eq!(tvl_cap(i64s(i, "deploy_ts"), i64s(i, "now_ts")).to_string(), s(&v["expected"], "cap_lamports"), "{}", s(v, "id"));
    }
    for v in family("tvl_cap_decision") {
        let i = &v["input"];
        let (d, n) = (i64s(i, "deploy_ts"), i64s(i, "now_ts"));
        assert_eq!(tvl_cap(d, n).to_string(), s(&v["expected"], "cap_lamports"));
        assert_eq!(tvl_accept(d, n, u64s(i, "tracked_tvl"), u64s(i, "new_tvl")), boolean(&v["expected"], "accept"), "{}", s(v, "id"));
    }
    // Monotonic non-decreasing across the ramp, endpoints exact.
    let d = 1_800_000_000i64;
    let mut prev = 0u64;
    for k in (-5..=TVL_RAMP_S + 5).step_by(4_093) {
        let c = tvl_cap(d, d + k);
        assert!(c >= prev);
        prev = c;
    }
    assert_eq!(tvl_cap(d, d), TVL_START);
    assert_eq!(tvl_cap(d, d + TVL_RAMP_S), u64::MAX);
    assert_eq!(tvl_cap(i64::MAX, i64::MIN), TVL_START);
    assert_eq!(tvl_cap(i64::MIN, i64::MAX), u64::MAX);
}

#[test]
fn sync_vectors() {
    let v = family("sync_accumulator")[0];
    let mut acc = b32(&v["input"], "genesis_acc_hex");
    for st in v["expected"]["steps"].as_array().unwrap() {
        assert_eq!(hx(&acc), s(st, "prev_acc_hex"));
        let (ct0, ct1) = (bytes(st, "ct_0_hex"), bytes(st, "ct_1_hex"));
        assert_eq!((ct0.len(), ct1.len()), (CT_LEN, CT_LEN));
        acc = sync_step(&acc, st["inserted_flag"].as_u64().unwrap() as u8, &b32(st, "cm_0_hex"), &b32(st, "cm_1_hex"), &b32(st, "nf_0_hex"), &b32(st, "nf_1_hex"), &ct0, &ct1);
        assert_eq!(hx(&acc), s(st, "new_acc_hex"));
    }
}

#[test]
fn pda_vectors() {
    for v in family("pda") {
        let pid = b32(&v["input"], "program_id_hex");
        assert_eq!(bs58::encode(pid).into_string(), s(&v["input"], "program_id_b58"));
        for (seeds, exp) in v["input"]["seeds_hex"].as_array().unwrap().iter().zip(v["expected"]["pdas"].as_array().unwrap()) {
            let seeds: Vec<Vec<u8>> = seeds.as_array().unwrap().iter().map(|x| hex::decode(x.as_str().unwrap()).unwrap()).collect();
            let refs: Vec<&[u8]> = seeds.iter().map(|x| x.as_slice()).collect();
            let (addr, bump) = find_pda(&refs, &pid).unwrap();
            assert_eq!(hx(&addr), s(exp, "address_hex"));
            assert_eq!(bump as u64, exp["bump"].as_u64().unwrap());
            assert_eq!(bs58::encode(addr).into_string(), s(exp, "address_b58"));
        }
    }
}

#[test]
fn groth16_vectors() {
    let v = family("groth16_encoding")[0];
    let vk = groth16::vk_from_snarkjs(&v["input"]["vk_snarkjs"]);
    assert_eq!(vk.gamma_abc_g1.len(), 8, "7 public inputs");
    for p in &vk.gamma_abc_g1 {
        assert!(!ark_ec::AffineRepr::is_zero(p), "vk.ic[j] != O");
    }
    let publics: Vec<_> = v["input"]["publics_be_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            let b: [u8; 32] = hex::decode(x.as_str().unwrap()).unwrap().try_into().unwrap();
            assert!(bn254_canonical(&b));
            groth16::fr_be(&b)
        })
        .collect();
    let e = &v["expected"];
    let proof: [u8; 128] = bytes(e, "proof_neg_a_b_c_128_hex").try_into().unwrap();
    assert_eq!(groth16::verify_neg_a(&vk, &proof, &publics), Some(true));
    assert_eq!(format!("0x{:x}", proof[0]), s(e, "neg_a_byte0"));
    assert_eq!(format!("0x{:x}", proof[32]), s(e, "b_byte0"));
    // Mutated public input fails.
    let mut bad = publics.clone();
    bad[3] += ark_bn254::Fr::from(1u64);
    assert_eq!(groth16::verify_neg_a(&vk, &proof, &bad), Some(false));
    // Clearing the -A sign flag (byte 0 bit 7) yields +A and fails.
    let mut flipped = proof;
    flipped[0] ^= 0x80;
    assert_eq!(groth16::verify_neg_a(&vk, &flipped, &publics), Some(false));

    // (A, -B, C): the G2 sign flag lives in bit 7 of byte 0 of the 64-byte G2 encoding.
    let alt: [u8; 128] = bytes(e, "proof_a_neg_b_c_128_hex").try_into().unwrap();
    assert_eq!(format!("0x{:x}", alt[32]), s(e, "alt_neg_b_byte0"));
    assert_eq!(groth16::verify_neg_b(&vk, &alt, &publics), Some(true));
    let mut cleared = alt;
    cleared[32] &= 0x7f;
    assert_eq!(groth16::verify_neg_b(&vk, &cleared, &publics), Some(false));
    let mut moved = cleared;
    moved[64] |= 0x80;
    assert_eq!(groth16::verify_neg_b(&vk, &moved, &publics), None, "flag in G2 byte 32 must fail to decode");
}

#[test]
fn point_check_vectors() {
    let mut accepted = 0;
    for v in family("ed25519_point_check") {
        let ok = escrow_point_check(&b32(&v["input"], "point_hex"));
        assert_eq!(ok, boolean(&v["expected"], "accept"), "{}", s(v, "id"));
        accepted += ok as usize;
    }
    assert_eq!(accepted, 3);
}

#[test]
fn scalar_check_vectors() {
    for v in family("ed25519_scalar_check") {
        let (canon, mul_ok) = scalar_check(&b32(&v["input"], "s_le_hex"), &b32(&v["input"], "S_hex"));
        assert_eq!(canon, boolean(&v["expected"], "scalar_canonical"), "{}", s(v, "id"));
        assert_eq!(canon && mul_ok, boolean(&v["expected"], "accept"), "{}", s(v, "id"));
    }
}

#[test]
#[allow(non_snake_case)]
fn split_and_view_ecdh_vectors() {
    let l_minus_1 = Scalar::ZERO - Scalar::ONE;
    let l = BigUint::from_bytes_le(&l_minus_1.to_bytes()) + 1u32;
    for v in family("ed25519_split") {
        let (i, e) = (&v["input"], &v["expected"]);
        let (sa, sb, Sa, Sb);
        if i.get("seed_a_hex").is_some() {
            let (seed_a, seed_b, pid) = (b32(i, "seed_a_hex"), b32(i, "seed_b_hex"), b32(i, "program_id_hex"));
            assert_eq!(seed_a, keccak256(&[b"parnote-ks2-test-seed-alice-v3"]));
            assert_eq!(seed_b, keccak256(&[b"parnote-ks2-test-seed-bob-v3"]));
            assert_eq!(pid, keccak256(&[b"parnote-ks2-test-escrow-program-id-v3"]));
            let (salt_a, salt_b) = (b16(i, "alice_salt_hex"), b16(i, "bob_salt_hex"));
            sa = hs(&[b"parnote-sa-v3", &seed_a, &pid, &salt_a]);
            let ua = hs(&[b"parnote-ua-v3", &seed_a, &pid, &salt_a]);
            sb = hs(&[b"parnote-sb-v3", &seed_b, &pid, &salt_b]);
            let ub = hs(&[b"parnote-ub-v3", &seed_b, &pid, &salt_b]);
            Sa = EdwardsPoint::mul_base(&sa);
            Sb = EdwardsPoint::mul_base(&sb);
            let (Ua, Ub) = (EdwardsPoint::mul_base(&ua), EdwardsPoint::mul_base(&ub));
            // ECDH inputs MUST pass escrow_point_check before u * U_counterparty.
            for p in [Sa, Sb, Ua, Ub] {
                assert!(escrow_point_check(&p.compress().to_bytes()));
            }
            let z = ua * Ub;
            assert_eq!(z, ub * Ua);
            let vv = hs(&[b"parnote-view-v3", &z.compress().to_bytes(), &Ua.compress().to_bytes(), &Ub.compress().to_bytes()]);
            assert_ne!(vv, Scalar::ZERO);
            assert_eq!(hx(&ua.to_bytes()), s(e, "u_a_le_hex"));
            assert_eq!(hx(&ub.to_bytes()), s(e, "u_b_le_hex"));
            assert_eq!(enc(&Ua), s(e, "U_a_hex"));
            assert_eq!(enc(&Ub), s(e, "U_b_hex"));
            assert_eq!(enc(&z), s(e, "Z_uv_hex"));
            assert_eq!(hx(&vv.to_bytes()), s(e, "v_le_hex"));
            assert_eq!(enc(&EdwardsPoint::mul_base(&vv)), s(e, "V_hex"));
            assert_eq!(hx(&sa.to_bytes()), s(e, "s_a_le_hex"));
            assert_eq!(hx(&sb.to_bytes()), s(e, "s_b_le_hex"));
        } else {
            sa = sc(&b32(i, "s_a_le_hex"));
            sb = sc(&b32(i, "s_b_le_hex"));
            Sa = EdwardsPoint::mul_base(&sa);
            Sb = EdwardsPoint::mul_base(&sb);
            let vv = hs(&[b"parnote-ks2-ks1pair-view-v3", &Sa.compress().to_bytes(), &Sb.compress().to_bytes()]);
            assert_eq!(hx(&vv.to_bytes()), s(e, "v_le_hex"));
            assert_eq!(enc(&EdwardsPoint::mul_base(&vv)), s(e, "V_hex"));
        }
        assert_eq!(enc(&Sa), s(e, "S_a_hex"));
        assert_eq!(enc(&Sb), s(e, "S_b_hex"));
        let ssum = sa + sb;
        assert_eq!(hx(&ssum.to_bytes()), s(e, "s_sum_le_hex"));
        assert_eq!(enc(&(Sa + Sb)), s(e, "S_sum_hex"));
        assert_eq!(EdwardsPoint::mul_base(&ssum), Sa + Sb);
        let wrap = BigUint::from_bytes_le(&sa.to_bytes()) + BigUint::from_bytes_le(&sb.to_bytes()) >= l;
        assert_eq!(wrap, boolean(e, "s_a_plus_s_b_ge_l"), "{}", s(v, "id"));
        assert!(Sa != Sb && Sa != -Sb && Sa + Sb != EdwardsPoint::identity());
    }
}

#[test]
#[allow(non_snake_case)]
fn rogue_key_vectors() {
    let v = family("ed25519_rogue")[0];
    let (i, e) = (&v["input"], &v["expected"]);
    let Sa = pt(&b32(i, "S_a_hex"));
    let neg = b32(i, "S_b_neg_hex");
    assert_eq!((-Sa).compress().to_bytes(), neg);
    assert_eq!(escrow_point_check(&neg), boolean(e, "neg_passes_point_check"));
    assert_eq!(Sa + pt(&neg) == EdwardsPoint::identity(), boolean(e, "sum_is_identity"));
    // The split rule rejects both S_b == -S_a and S_b == S_a.
    let split_ok = |a: EdwardsPoint, b: EdwardsPoint| a != b && a != -b && a + b != EdwardsPoint::identity();
    assert_eq!(split_ok(Sa, pt(&neg)), boolean(e, "split_accept_neg"));
    assert_eq!(split_ok(Sa, pt(&b32(i, "S_b_eq_hex"))), boolean(e, "split_accept_eq"));
}

fn pok_ctx(c: &Value) -> PokContext {
    PokContext {
        chain_id: b16(c, "chain_id_hex"),
        program_id: b32(c, "program_id_hex"),
        alice_salt: b16(c, "alice_salt_hex"),
        bob_salt: b16(c, "bob_salt_hex"),
        S_a: b32(c, "S_a_hex"),
        S_b: b32(c, "S_b_hex"),
        U_a: b32(c, "U_a_hex"),
        U_b: b32(c, "U_b_hex"),
    }
}

#[test]
#[allow(non_snake_case)]
fn pok_vectors() {
    let mut roles = std::collections::BTreeSet::new();
    for v in family("pok") {
        let (i, e) = (&v["input"], &v["expected"]);
        let role = i["role_byte"].as_u64().unwrap() as u8;
        let ctx = pok_ctx(&i["context"]);
        assert_eq!(e["preimage_len"].as_u64().unwrap(), 255);
        if boolean(e, "valid") {
            roles.insert(role);
            let x = sc(&b32(i, "x_le_hex"));
            let k = sc(&b32(i, "k_le_hex"));
            let P = EdwardsPoint::mul_base(&x).compress().to_bytes();
            let K = EdwardsPoint::mul_base(&k).compress().to_bytes();
            assert_eq!(ctx.proven_key(role), Some(&P), "role selects the proven key");
            assert_eq!(pok_preimage(role, &ctx, &K).len(), 255);
            let c = pok_challenge(role, &ctx, &K);
            let z = k + c * x;
            assert_eq!(hx(&P), s(e, "P_hex"));
            assert_eq!(hx(&K), s(e, "K_hex"));
            assert_eq!(hx(&c.to_bytes()), s(e, "c_le_hex"));
            assert_eq!(hx(&z.to_bytes()), s(e, "z_le_hex"));
            assert!(pok_verify(role, &ctx, &K, &z.to_bytes()));
            assert!(!pok_verify(role ^ 0x07, &ctx, &K, &z.to_bytes()), "role binding");
            assert!(!pok_verify(role, &ctx, &K, &[0u8; 32]), "z = 0 rejected");
            // Context binding: program_id, chain, both salts and the counterparty keys.
            let rebinds = i["rebind_contexts"].as_object().unwrap();
            for name in ["other_program_id", "other_chain_id", "other_alice_salt", "other_bob_salt"] {
                let other = pok_ctx(&rebinds[name]);
                assert_ne!(other, ctx, "{name}");
                assert_eq!(pok_verify(role, &other, &K, &z.to_bytes()), boolean(e, "valid_under_rebind_contexts"), "{name}");
            }
            let cp = pok_ctx(&i["counterparty_rebind"]);
            assert_ne!(cp, ctx);
            assert_eq!(cp.proven_key(role), ctx.proven_key(role), "only a counterparty key differs");
            assert_eq!(pok_verify(role, &cp, &K, &z.to_bytes()), boolean(e, "valid_under_counterparty_rebind"));
        } else {
            let (K, z) = (b32(i, "K_hex"), b32(i, "z_le_hex"));
            let P = *ctx.proven_key(role).unwrap();
            assert_eq!(hx(&P), s(e, "P_hex"));
            let c = pok_challenge(role, &ctx, &K);
            assert_eq!(hx(&c.to_bytes()), s(e, "c_le_hex"));
            let lhs = EdwardsPoint::mul_base(&sc(&z));
            let rhs = pt(&K) + c * pt(&P);
            assert_eq!(lhs.mul_by_cofactor() == rhs.mul_by_cofactor(), boolean(e, "cofactored_check_would_accept"));
            assert_eq!(lhs == rhs, boolean(e, "strict_equation_holds"));
            assert!(!escrow_point_check(&P));
            assert!(!pok_verify(role, &ctx, &K, &z));
        }
    }
    assert_eq!(roles.into_iter().collect::<Vec<_>>(), vec![1, 2, 3, 4], "all four roles covered");
}

#[test]
#[allow(non_snake_case)]
fn terms_hash_vectors() {
    for v in family("terms_hash") {
        let (i, e) = (&v["input"], &v["expected"]);
        let t = &i["terms"];
        let mut tag = [0u8; 16];
        let a = s(t, "asset_chain_tag").as_bytes();
        tag[..a.len()].copy_from_slice(a);
        let terms = SwapTermsV3 {
            asset_chain_tag: tag,
            alice_refund_auth: b32(t, "alice_refund_auth_hex"),
            bob_claim_auth: b32(t, "bob_claim_auth_hex"),
            S_a: b32(t, "S_a_hex"),
            S_b: b32(t, "S_b_hex"),
            U_a: b32(t, "U_a_hex"),
            U_b: b32(t, "U_b_hex"),
            alice_salt: b16(t, "alice_salt_hex"),
            bob_salt: b16(t, "bob_salt_hex"),
            zeph_height_hint: u64s(t, "zeph_height_hint"),
            payout_amount: u64s(t, "payout_amount"),
            claim_stipend: u64s(t, "claim_stipend"),
            target_amount: u64s(t, "target_amount"),
            t0: i64s(t, "t0"),
            t_ready_deadline: i64s(t, "t_ready_deadline"),
            t2: i64s(t, "t2"),
            claim_window: s(t, "claim_window").parse().unwrap(),
            target_min_conf: s(t, "target_min_conf").parse().unwrap(),
            integrator_id: s(t, "integrator_id").parse().unwrap(),
        };
        let pid = b32(i, "program_id_hex");
        let ser = terms.serialize();
        assert_eq!(hx(&ser), s(e, "terms_serialized_hex"));
        assert_eq!(ser.len() as u64, e["terms_len"].as_u64().unwrap());
        // Absolute timestamps are i64 at 272/280/288; the relative claim_window is u32 at 296.
        assert_eq!(i64::from_le_bytes(ser[272..280].try_into().unwrap()), terms.t0);
        assert_eq!(i64::from_le_bytes(ser[280..288].try_into().unwrap()), terms.t_ready_deadline);
        assert_eq!(i64::from_le_bytes(ser[288..296].try_into().unwrap()), terms.t2);
        assert_eq!(u32::from_le_bytes(ser[296..300].try_into().unwrap()), terms.claim_window);
        // The opaque integrator_id is the trailing u32 at 304.
        assert_eq!(u32::from_le_bytes(ser[304..308].try_into().unwrap()), terms.integrator_id);
        let th = terms.terms_hash(&pid);
        assert_eq!(hx(&th), s(e, "terms_hash_hex"));
        for (seed, key) in [(&b"escrow-state"[..], "escrow_state_pda"), (&b"escrow-vault"[..], "escrow_vault_pda")] {
            let (addr, bump) = find_pda(&[seed, &th], &pid).unwrap();
            assert_eq!(hx(&addr), s(&e[key], "address_hex"));
            assert_eq!(bump as u64, e[key]["bump"].as_u64().unwrap());
        }
        for p in [terms.S_a, terms.S_b, terms.U_a, terms.U_b] {
            assert!(escrow_point_check(&p));
        }
        assert_eq!(open_swap_guards(i64s(i, "open_ts"), terms.t0, terms.t_ready_deadline, terms.claim_window, terms.t2), boolean(e, "open_swap_guards_pass"));
        let tcd = i64s(i, "set_ready_ts") + terms.claim_window as i64;
        assert_eq!(tcd.to_string(), s(e, "t_claim_deadline_if_set_ready_at_set_ready_ts"));
        assert!(i64s(i, "set_ready_ts") <= terms.t_ready_deadline && terms.t2 - tcd >= MIN_REFUND_WINDOW_S);
        // Normative SDK profile floors (ESCROW_ED25519.md Section 6.4).
        let fl = &e["sdk_profile_floors"];
        let tier = min_conf_tier(terms.payout_amount);
        let floor = ready_deadline_floor(terms.t0, terms.target_min_conf).unwrap();
        let checks = [
            ("t0_floor_ok", terms.t0 >= i64s(i, "open_ts") + SDK_T0_FLOOR_S),
            ("conf_tier_ok", terms.target_min_conf >= tier),
            ("ready_deadline_floor_ok", terms.t_ready_deadline >= floor),
            ("claim_window_floor_ok", terms.claim_window >= SDK_CLAIM_WINDOW_FLOOR_S),
        ];
        for (k, ok) in checks {
            assert_eq!(boolean(fl, k), ok, "{} {k}", s(v, "id"));
        }
        assert_eq!(fl["min_conf_tier"].as_u64().unwrap() as u32, tier);
        assert_eq!(s(fl, "ready_deadline_floor"), floor.to_string());
        assert_eq!(boolean(fl, "all_ok"), checks.iter().all(|c| c.1));
        assert!(boolean(fl, "all_ok"), "frozen profiles satisfy the floors");
        // fund_swap_from_pool binding: recipient = escrow_vault_pda, adapter_data_hash = terms_hash.
        let fb = &e["fund_swap_from_pool_binding"];
        assert_eq!(s(fb, "adapter_data_hash_hex"), hx(&th));
        assert_eq!(s(fb, "recipient_hex"), s(&e["escrow_vault_pda"], "address_hex"));
        assert_eq!(s(fb, "public_out"), s(&e["fees_by_deployer_fee_bps"]["bps_5"], "vault_required"));
        let ct_0: [u8; 89] = bytes(fb, "ct_0_hex").try_into().unwrap();
        let ct_1: [u8; 89] = bytes(fb, "ct_1_hex").try_into().unwrap();
        let z32 = [0u8; 32];
        let flags = fb["flags"].as_u64().unwrap() as u8;
        assert_eq!(flags, 0x02);
        let o = ext_hash(&ExtInputs {
            program_id: &b32(fb, "pool_program_id_hex"),
            flags,
            depositor: &z32,
            recipient: &b32(fb, "recipient_hex"),
            fee_recipient: &z32,
            adapter_data_hash: &th,
            public_in: u64s(fb, "public_in"),
            public_out: u64s(fb, "public_out"),
            fee: u64s(fb, "fee"),
            ct_0: &ct_0,
            ct_1: &ct_1,
        })
        .unwrap();
        assert_eq!(hx(&o.preimage), s(fb, "ext_preimage_hex"));
        assert_eq!(hx(&o.ext_hash), s(fb, "ext_hash_be_hex"));
        assert!(recipient_signer_required(flags, u64s(fb, "public_out")) && boolean(fb, "recipient_signer_required"));
        assert_eq!(fb["escrow_instruction_data_len"].as_u64().unwrap(), 1 + 493);
        assert_eq!(fb["pool_cpi_data_len"].as_u64().unwrap(), 1 + 493 + 32);
        for (k, f) in e["fees_by_deployer_fee_bps"].as_object().unwrap() {
            let bps: u16 = k.trim_start_matches("bps_").parse().unwrap();
            assert!(bps <= 200);
            let fee = deployer_fee(terms.payout_amount, bps);
            assert_eq!(fee.to_string(), s(f, "deployer_fee"));
            assert_eq!((terms.payout_amount + fee + terms.claim_stipend).to_string(), s(f, "vault_required"));
        }
    }
}

#[test]
fn open_swap_guard_vectors() {
    for v in family("open_swap_guards") {
        let i = &v["input"];
        let ok = open_swap_guards(i64s(i, "open_ts"), i64s(i, "t0"), i64s(i, "t_ready_deadline"), s(i, "claim_window").parse().unwrap(), i64s(i, "t2"));
        assert_eq!(ok, boolean(&v["expected"], "accept"), "{}", s(v, "id"));
    }
    // Overflow never panics and never accepts.
    assert!(!open_swap_guards(0, 1, i64::MAX, u32::MAX, i64::MAX));
}

#[test]
fn conf_tier_and_ready_deadline_vectors() {
    let mut tiers = std::collections::BTreeSet::new();
    for v in family("conf_tier") {
        let t = min_conf_tier(u64s(&v["input"], "payout_amount"));
        assert_eq!(t as u64, v["expected"]["min_conf"].as_u64().unwrap(), "{}", s(v, "id"));
        tiers.insert(t);
    }
    assert_eq!(tiers.into_iter().collect::<Vec<_>>(), vec![10, 15, 30, 60, 90]);
    for v in family("ready_deadline_floor") {
        let (i, e) = (&v["input"], &v["expected"]);
        let floor = ready_deadline_floor(i64s(i, "t0"), i["target_min_conf"].as_u64().unwrap() as u32).unwrap();
        assert_eq!(floor.to_string(), s(e, "floor"), "{}", s(v, "id"));
        assert_eq!(i64s(i, "t_ready_deadline") >= floor, boolean(e, "accept"), "{}", s(v, "id"));
    }
    assert_eq!(ready_deadline_floor(i64::MAX, 10), None);
}

#[test]
fn deployer_fee_vectors() {
    for v in family("deployer_fee") {
        let i = &v["input"];
        let bps = i["deployer_fee_bps"].as_u64().unwrap() as u16;
        assert!(bps <= 200);
        assert_eq!(deployer_fee(u64s(i, "payout_amount"), bps).to_string(), s(&v["expected"], "deployer_fee"));
    }
}
