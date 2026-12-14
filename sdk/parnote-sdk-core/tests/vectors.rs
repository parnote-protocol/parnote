// SPDX-License-Identifier: MIT OR Apache-2.0
//! Every family of the frozen `spec/vectors/v3_test_vectors.json` (`66ba674`),
//! verified through the SDK's own implementations.

mod common;

use common::*;
use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use parnote_sdk_core::{
    consts::{R_BN254_BE, domain},
    crypto::{bn254, ed25519, merkle, pok, poseidon},
    escrow::{self, AssetChainTag, SwapTerms},
    pool::{self, ExtInputs, TransactArgs},
    solana::pubkey::Pubkey,
};

#[test]
fn header_is_frozen_v3() {
    let d = doc();
    assert_eq!(d["status"], "FROZEN");
    assert_eq!(d["spec_version"], "v3");
    assert_eq!(d["constants"]["r_bn254_be_hex"], hx(&R_BN254_BE));
    assert_eq!(d["constants"]["ed25519_l_le_hex"], hx(&parnote_sdk_core::consts::ED25519_L_LE));
}

#[test]
fn domain_constants() {
    let pinned = [domain::PK, domain::CM, domain::REAL_NF, domain::DUMMY_NF];
    for (v, pin) in family("domain_constant").into_iter().zip(pinned) {
        let (raw, val) = bn254::domain_constant(s(&v["input"], "tag"));
        assert_eq!(hx(&raw), s(&v["expected"], "sha256_be_hex"));
        assert_eq!(hx(&val), s(&v["expected"], "value_be_hex"));
        assert_eq!(val, pin, "SDK constant matches the vector");
    }
}

#[test]
fn poseidon_vectors() {
    for v in family("poseidon") {
        let ins: Vec<[u8; 32]> = v["input"]["inputs_be_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| parnote_sdk_core::hex::decode_n(x.as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(hx(&poseidon::hash_be(&ins).unwrap()), s(&v["expected"], "output_be_hex"), "{}", s(v, "id"));
    }
}

#[test]
fn bn254_canonical_and_truncate() {
    for v in family("bn254_canonical") {
        assert_eq!(
            bn254::is_canonical(&b32(&v["input"], "x_be_hex")),
            boolean(&v["expected"], "canonical"),
            "{}",
            s(v, "id")
        );
    }
    for v in family("truncate248") {
        assert_eq!(hx(&bn254::truncate248(&b32(&v["input"], "digest_hex"))), s(&v["expected"], "truncated_be_hex"));
    }
}

#[test]
fn packed_amounts() {
    for v in family("packed_amounts") {
        let (i, e) = (&v["input"], &v["expected"]);
        let (pin, pout, fee) = (u64s(i, "public_in"), u64s(i, "public_out"), u64s(i, "fee"));
        let p = bn254::pack_amounts(pin, pout, fee);
        assert_eq!(hx(&p), s(e, "packed_be_hex"));
        assert_eq!(bn254::unpack_amounts(&p), Some((pin, pout, fee)));
    }
}

#[test]
fn ext_hash_vectors() {
    for v in family("ext_hash") {
        let (i, e) = (&v["input"], &v["expected"]);
        let ct_0: [u8; 89] = bytes(i, "ct_0_hex").try_into().unwrap();
        let ct_1: [u8; 89] = bytes(i, "ct_1_hex").try_into().unwrap();
        let flags = i["flags"].as_u64().unwrap() as u8;
        let (pid, dep, rcp, fr) = (
            Pubkey(b32(i, "program_id_hex")),
            Pubkey(b32(i, "depositor_hex")),
            Pubkey(b32(i, "recipient_hex")),
            Pubkey(b32(i, "fee_recipient_hex")),
        );
        let adh = b32(i, "adapter_data_hash_hex");
        let inp = ExtInputs {
            program_id: &pid,
            flags,
            depositor: &dep,
            recipient: &rcp,
            fee_recipient: &fr,
            adapter_data_hash: Some(&adh),
            public_in: u64s(i, "public_in"),
            public_out: u64s(i, "public_out"),
            fee: u64s(i, "fee"),
            ct_0: &ct_0,
            ct_1: &ct_1,
        };
        assert_eq!(hx(&pool::ct_hash(&ct_0, &ct_1)), s(e, "ct_hash_hex"));
        assert_eq!(hx(&pool::ext_preimage(&inp).unwrap()), s(e, "preimage_hex"), "{}", s(v, "id"));
        assert_eq!(hx(&pool::ext_hash(&inp).unwrap()), s(e, "ext_hash_be_hex"), "{}", s(v, "id"));
        assert_eq!(pool::recipient_signer_required(flags, inp.public_out), boolean(e, "recipient_signer_required"));
        let bad = ExtInputs { flags: flags | 0x04, ..inp };
        assert!(pool::ext_hash(&bad).is_err(), "reserved flags rejected");
    }
}

#[test]
fn merkle_vectors() {
    let zv = &family("merkle_zeros")[0]["expected"];
    let want: Vec<&str> = zv["zeros_be_hex"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    for (a, b) in merkle::zeros().iter().zip(want) {
        assert_eq!(hx(a), b);
    }
    assert_eq!(hx(&merkle::empty_root()), s(zv, "empty_root_be_hex"));
    let o = family("merkle_order")[0];
    let (l, r) = (b32(&o["input"], "left_be_hex"), b32(&o["input"], "right_be_hex"));
    assert_eq!(hx(&poseidon::hash2(&l, &r).unwrap()), s(&o["expected"], "parent_be_hex"));
    let ins = family("merkle_insert")[0];
    let mut t = merkle::MerkleTree::new();
    assert_eq!(hx(&t.root()), s(&ins["input"], "initial_root_be_hex"));
    for st in ins["expected"]["steps"].as_array().unwrap() {
        let (cm0, cm1) = (b32(st, "cm_0_be_hex"), b32(st, "cm_1_be_hex"));
        let (idx, root) = t.insert_pair(cm0, cm1).unwrap();
        assert_eq!(idx, u64s(st, "leaf_idx"));
        assert_eq!(hx(&root), s(st, "new_root_be_hex"));
        // Paths of both new leaves reproduce the root.
        for (k, cm) in [(idx, cm0), (idx + 1, cm1)] {
            let p = t.path(k).unwrap();
            assert_eq!(merkle::MerkleTree::root_from_path(&cm, k, &p).unwrap(), root);
        }
        let mut rd = idx.to_le_bytes().to_vec();
        rd.extend_from_slice(&root);
        assert_eq!(hx(&rd), s(st, "return_data_hex"));
        let pid = Pubkey([7; 32]);
        assert_eq!(pool::parse_return_data(&pid, &pid, &rd).unwrap(), (idx, root));
    }
}

#[test]
fn tvl_vectors() {
    for v in family("tvl_cap") {
        let i = &v["input"];
        assert_eq!(
            pool::tvl_cap(i64s(i, "deploy_ts"), i64s(i, "now_ts")).to_string(),
            s(&v["expected"], "cap_lamports"),
            "{}",
            s(v, "id")
        );
    }
    for v in family("tvl_cap_decision") {
        let i = &v["input"];
        assert_eq!(
            pool::tvl_accept(i64s(i, "deploy_ts"), i64s(i, "now_ts"), u64s(i, "tracked_tvl"), u64s(i, "new_tvl")),
            boolean(&v["expected"], "accept")
        );
    }
}

#[test]
fn sync_accumulator_vectors() {
    let v = family("sync_accumulator")[0];
    let mut acc = b32(&v["input"], "genesis_acc_hex");
    for st in v["expected"]["steps"].as_array().unwrap() {
        assert_eq!(hx(&b32(st, "prev_acc_hex")), hx(&acc));
        let ct0: [u8; 89] = bytes(st, "ct_0_hex").try_into().unwrap();
        let ct1: [u8; 89] = bytes(st, "ct_1_hex").try_into().unwrap();
        acc = pool::sync_step_raw(
            &acc,
            st["inserted_flag"].as_u64().unwrap() == 1,
            &b32(st, "cm_0_hex"),
            &b32(st, "cm_1_hex"),
            &b32(st, "nf_0_hex"),
            &b32(st, "nf_1_hex"),
            &ct0,
            &ct1,
        );
        assert_eq!(hx(&acc), s(st, "new_acc_hex"));
    }
}

#[test]
fn pda_vectors() {
    for v in family("pda") {
        let pid = Pubkey(b32(&v["input"], "program_id_hex"));
        assert_eq!(pid.to_base58(), s(&v["input"], "program_id_b58"));
        for (seeds, exp) in
            v["input"]["seeds_hex"].as_array().unwrap().iter().zip(v["expected"]["pdas"].as_array().unwrap())
        {
            let seeds: Vec<Vec<u8>> = seeds
                .as_array()
                .unwrap()
                .iter()
                .map(|x| parnote_sdk_core::hex::decode(x.as_str().unwrap()).unwrap())
                .collect();
            let refs: Vec<&[u8]> = seeds.iter().map(|x| x.as_slice()).collect();
            let (addr, bump) = Pubkey::find_program_address(&refs, &pid);
            assert_eq!(hx(&addr.0), s(exp, "address_hex"));
            assert_eq!(bump as u64, exp["bump"].as_u64().unwrap());
            if seeds.len() == 2 && seeds[0] == b"nf" {
                assert_eq!(pool::nullifier_pda(&pid, &seeds[1].clone().try_into().unwrap()), (addr, bump));
            }
        }
    }
}

#[test]
fn point_scalar_rogue_vectors() {
    let mut accepted = 0;
    for v in family("ed25519_point_check") {
        let ok = ed25519::point_check(&b32(&v["input"], "point_hex"));
        assert_eq!(ok, boolean(&v["expected"], "accept"), "{}", s(v, "id"));
        accepted += ok as usize;
    }
    assert_eq!(accepted, 3);
    for v in family("ed25519_scalar_check") {
        let (sc, pt) = (b32(&v["input"], "s_le_hex"), b32(&v["input"], "S_hex"));
        assert_eq!(ed25519::scalar_canonical(&sc), boolean(&v["expected"], "scalar_canonical"), "{}", s(v, "id"));
        assert_eq!(ed25519::scalar_matches(&sc, &pt), boolean(&v["expected"], "accept"), "{}", s(v, "id"));
    }
    let v = family("ed25519_rogue")[0];
    let (i, e) = (&v["input"], &v["expected"]);
    let sa = b32(i, "S_a_hex");
    assert_eq!(ed25519::split_ok(&sa, &b32(i, "S_b_neg_hex")), boolean(e, "split_accept_neg"));
    assert_eq!(ed25519::split_ok(&sa, &b32(i, "S_b_eq_hex")), boolean(e, "split_accept_eq"));
}

#[test]
#[allow(non_snake_case)]
fn split_and_view_ecdh_vectors() {
    for v in family("ed25519_split") {
        let (i, e) = (&v["input"], &v["expected"]);
        if i.get("seed_a_hex").is_none() {
            // KS1 pairs carry raw scalars; check S_sum = (s_a + s_b) * G.
            let sa = Scalar::from_bytes_mod_order(b32(i, "s_a_le_hex"));
            let sb = Scalar::from_bytes_mod_order(b32(i, "s_b_le_hex"));
            let (Sa, Sb) = (ed25519::mul_base(&sa), ed25519::mul_base(&sb));
            assert_eq!(hx(&ed25519::split_sum(&Sa, &Sb).unwrap()), s(e, "S_sum_hex"));
            assert_eq!(hx(&ed25519::mul_base(&(sa + sb))), s(e, "S_sum_hex"));
            continue;
        }
        let pid = b32(i, "program_id_hex");
        let alice = ed25519::SwapScalars::derive(
            ed25519::SwapRole::Alice,
            &b32(i, "seed_a_hex"),
            &pid,
            &b16(i, "alice_salt_hex"),
        )
        .unwrap();
        let bob =
            ed25519::SwapScalars::derive(ed25519::SwapRole::Bob, &b32(i, "seed_b_hex"), &pid, &b16(i, "bob_salt_hex"))
                .unwrap();
        assert_eq!(hx(alice.s.as_bytes()), s(e, "s_a_le_hex"));
        assert_eq!(hx(bob.s.as_bytes()), s(e, "s_b_le_hex"));
        assert_eq!(hx(&alice.view_pub()), s(e, "U_a_hex"));
        assert_eq!(hx(&bob.view_pub()), s(e, "U_b_hex"));
        let (Ua, Ub) = (alice.view_pub(), bob.view_pub());
        let va = ed25519::view_key(&alice.u, &Ub, &Ua, &Ub).unwrap();
        let vb = ed25519::view_key(&bob.u, &Ua, &Ua, &Ub).unwrap();
        assert_eq!(va, vb, "both parties derive the same v");
        assert_eq!(hx(va.as_bytes()), s(e, "v_le_hex"));
        assert_eq!(hx(&ed25519::mul_base(&va)), s(e, "V_hex"));
        assert_eq!(hx(&ed25519::split_sum(&alice.spend_pub(), &bob.spend_pub()).unwrap()), s(e, "S_sum_hex"));
        assert_eq!(hx((alice.s + bob.s).as_bytes()), s(e, "s_sum_le_hex"));
    }
}

#[test]
fn view_key_zero_retry_appends_exactly_one_byte() {
    // Force v == 0 on the base preimage and on ctr 1. The retry preimage is
    // the base preimage plus exactly one counter byte, replaced (never
    // accumulated). Note: `"parnote-view-v3" || Z_uv || U_a || U_b` is
    // 15 + 96 = 111 bytes, so a retry is 112 bytes; the "110 / 111" byte
    // counts in the frozen ESCROW_ED25519.md Section 9.3 prose are off by one
    // while its formula (which the frozen vectors exercise) is followed here.
    let z = [1u8; 32];
    let (ua, ub) = ([2u8; 32], [3u8; 32]);
    let seen = std::cell::RefCell::new(Vec::new());
    let (v, ctr) = ed25519::view_key_with(&z, &ua, &ub, |parts| {
        let pre: Vec<u8> = parts.concat();
        seen.borrow_mut().push(pre.clone());
        if pre.len() == 111 || (pre.len() == 112 && pre.last() == Some(&1)) {
            Scalar::ZERO
        } else {
            ed25519::h_s(parts)
        }
    })
    .unwrap();
    assert_eq!(ctr, Some(2));
    assert_ne!(v, Scalar::ZERO);
    let s = seen.borrow();
    assert_eq!(s[0].len(), 111);
    assert_eq!(s[1].len(), 112);
    assert_eq!(s[2].len(), 112);
    assert_eq!(s[1][..111], s[0][..]);
    assert_eq!(s[2][..111], s[0][..]);
    assert_eq!((s[1][111], s[2][111]), (1, 2));
}

fn pok_ctx(c: &serde_json::Value) -> pok::PokContext {
    pok::PokContext {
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
fn pok_vectors_255_byte_transcript() {
    let mut roles = std::collections::BTreeSet::new();
    for v in family("pok") {
        let (i, e) = (&v["input"], &v["expected"]);
        let role = i["role_byte"].as_u64().unwrap() as u8;
        let ctx = pok_ctx(&i["context"]);
        if boolean(e, "valid") {
            roles.insert(role);
            let x = Scalar::from_bytes_mod_order(b32(i, "x_le_hex"));
            let k = Scalar::from_bytes_mod_order(b32(i, "k_le_hex"));
            let kp = ed25519::mul_base(&k);
            assert_eq!(pok::preimage(role, &ctx, &kp).len(), 255);
            let c = pok::challenge(role, &ctx, &kp);
            assert_eq!(hx(c.as_bytes()), s(e, "c_le_hex"));
            let z = k + c * x;
            assert_eq!(hx(z.as_bytes()), s(e, "z_le_hex"));
            let p = pok::Pok { k_pub: kp, z: z.to_bytes() };
            assert!(pok::verify(role, &ctx, &p));
            assert!(!pok::verify(role ^ 0x07, &ctx, &p));
            for name in ["other_program_id", "other_chain_id", "other_alice_salt", "other_bob_salt"] {
                assert!(!pok::verify(role, &pok_ctx(&i["rebind_contexts"][name]), &p), "{name}");
            }
            assert!(!pok::verify(role, &pok_ctx(&i["counterparty_rebind"]), &p));
            // A fresh SDK proof with a CSPRNG nonce also verifies.
            let mut rng = TestRng::new("pok");
            let fresh = pok::prove(role, &ctx, &x, &mut rng).unwrap();
            assert!(pok::verify(role, &ctx, &fresh));
        } else {
            let p = pok::Pok { k_pub: b32(i, "K_hex"), z: b32(i, "z_le_hex") };
            assert!(!pok::verify(role, &ctx, &p), "torsioned PoK rejected by the un-cofactored verifier");
        }
    }
    assert_eq!(roles.into_iter().collect::<Vec<_>>(), vec![1, 2, 3, 4]);
}

fn terms_from(t: &serde_json::Value) -> SwapTerms {
    SwapTerms {
        asset_chain_tag: AssetChainTag::new(s(t, "asset_chain_tag")).unwrap(),
        alice_refund_auth: Pubkey(b32(t, "alice_refund_auth_hex")),
        bob_claim_auth: Pubkey(b32(t, "bob_claim_auth_hex")),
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
    }
}

#[test]
fn terms_hash_pdas_fees_and_fund_binding() {
    for v in family("terms_hash") {
        let (i, e) = (&v["input"], &v["expected"]);
        let terms = terms_from(&i["terms"]);
        let pid = Pubkey(b32(i, "program_id_hex"));
        assert_eq!(hx(&terms.to_bytes()), s(e, "terms_serialized_hex"));
        assert_eq!(e["terms_len"].as_u64().unwrap() as usize, parnote_sdk_core::consts::SWAP_TERMS_LEN);
        assert_eq!(terms.to_bytes()[304..308], terms.integrator_id.to_le_bytes());
        assert_eq!(SwapTerms::from_bytes(&terms.to_bytes()).unwrap(), terms, "round trip");
        let a = terms.addresses(&pid);
        assert_eq!(hx(&a.terms_hash), s(e, "terms_hash_hex"));
        assert_eq!(hx(&a.state.0), s(&e["escrow_state_pda"], "address_hex"));
        assert_eq!(a.state_bump as u64, e["escrow_state_pda"]["bump"].as_u64().unwrap());
        assert_eq!(hx(&a.vault.0), s(&e["escrow_vault_pda"], "address_hex"));
        assert_eq!(a.vault_bump as u64, e["escrow_vault_pda"]["bump"].as_u64().unwrap());
        assert_eq!(
            escrow::open_swap_guards(
                i64s(i, "open_ts"),
                terms.t0,
                terms.t_ready_deadline,
                terms.claim_window,
                terms.t2
            ),
            boolean(e, "open_swap_guards_pass")
        );
        for (k, f) in e["fees_by_deployer_fee_bps"].as_object().unwrap() {
            let bps: u16 = k.trim_start_matches("bps_").parse().unwrap();
            assert_eq!(escrow::deployer_fee(terms.payout_amount, bps).unwrap().to_string(), s(f, "deployer_fee"));
            assert_eq!(terms.vault_required(bps).unwrap().to_string(), s(f, "vault_required"));
        }
        // fund_swap_from_pool ext_hash binding through the SDK.
        let fb = &e["fund_swap_from_pool_binding"];
        let ct_0: [u8; 89] = bytes(fb, "ct_0_hex").try_into().unwrap();
        let ct_1: [u8; 89] = bytes(fb, "ct_1_hex").try_into().unwrap();
        let pool_pid = Pubkey(b32(fb, "pool_program_id_hex"));
        let z = Pubkey([0; 32]);
        let inp = ExtInputs {
            program_id: &pool_pid,
            flags: fb["flags"].as_u64().unwrap() as u8,
            depositor: &z,
            recipient: &a.vault,
            fee_recipient: &z,
            adapter_data_hash: Some(&a.terms_hash),
            public_in: u64s(fb, "public_in"),
            public_out: u64s(fb, "public_out"),
            fee: u64s(fb, "fee"),
            ct_0: &ct_0,
            ct_1: &ct_1,
        };
        assert_eq!(hx(&pool::ext_preimage(&inp).unwrap()), s(fb, "ext_preimage_hex"));
        assert_eq!(hx(&pool::ext_hash(&inp).unwrap()), s(fb, "ext_hash_be_hex"));
        // SDK profile floors.
        let fl = &e["sdk_profile_floors"];
        assert_eq!(escrow::min_conf_tier(terms.payout_amount) as u64, fl["min_conf_tier"].as_u64().unwrap());
        assert_eq!(
            escrow::ready_deadline_floor(terms.t0, terms.target_min_conf).unwrap().to_string(),
            s(fl, "ready_deadline_floor")
        );
        let _ = TransactArgs::decode_fields;
    }
}

/// The opaque `integrator_id` (offset 304) round-trips through the 308-byte
/// encoding, is bound into `terms_hash` and the PDAs, and is decoded from both
/// `EscrowState` layouts (full offset 332, settled offset 216) for every value,
/// while the remaining reserved bytes stay strictly zero-checked.
#[test]
fn integrator_id_binds_terms_and_decodes_from_both_layouts() {
    use parnote_sdk_core::escrow::{Status, state::EscrowState};
    let v = family("terms_hash").into_iter().find(|v| s(&v["input"]["terms"], "integrator_id") != "0").unwrap();
    let pid = Pubkey(b32(&v["input"], "program_id_hex"));
    let t = terms_from(&v["input"]["terms"]);
    assert_eq!(t.integrator_id, 2_147_607_104);
    let b = t.to_bytes();
    assert_eq!(b.len(), 308);
    assert_eq!(b[304..308], 2_147_607_104u32.to_le_bytes());
    assert_eq!(SwapTerms::from_bytes(&b).unwrap(), t);
    assert!(SwapTerms::from_bytes(&b[..304]).is_err(), "the pre-integrator 304-byte encoding is refused");
    let a = t.addresses(&pid);
    for other in [0u32, 1, u32::MAX] {
        let o = SwapTerms { integrator_id: other, ..t.clone() };
        let oa = o.addresses(&pid);
        assert_ne!(oa.terms_hash, a.terms_hash, "integrator_id {other} changes terms_hash");
        assert!(oa.state != a.state && oa.vault != a.vault, "integrator_id {other} changes the PDAs");
        assert_eq!(SwapTerms::from_bytes(&o.to_bytes()).unwrap().integrator_id, other);
    }
    for id in [0u32, 1, 0x8000_0000, t.integrator_id, u32::MAX] {
        // Full layout (`Open`), written from Section 8.1.
        let mut f = vec![0u8; 400];
        f[0] = 1;
        f[1] = 3;
        f[2] = 1;
        f[8..40].copy_from_slice(&a.terms_hash);
        f[40..72].copy_from_slice(&t.alice_refund_auth.0);
        f[72..104].copy_from_slice(&t.bob_claim_auth.0);
        f[272..280].copy_from_slice(&t.payout_amount.to_le_bytes());
        f[304..312].copy_from_slice(&t.t0.to_le_bytes());
        f[328..332].copy_from_slice(&t.claim_window.to_le_bytes());
        f[332..336].copy_from_slice(&id.to_le_bytes());
        f[384..400].copy_from_slice(&t.asset_chain_tag.0);
        let st = EscrowState::decode(&f).unwrap();
        assert_eq!((st.status(), st.integrator_id()), (Status::Open, id));
        let mut bad = f.clone();
        bad[6] = 1;
        assert!(EscrowState::decode(&bad).is_err(), "reserved bytes 6..8 stay zero-checked");
        // Settled layout (`Claimed`, `vault_settled`), written from Section 8.2.
        let mut d = vec![0u8; 220];
        d[0] = 2;
        d[1] = 3;
        d[2] = 3;
        d[3] = 0x02;
        d[8..16].copy_from_slice(&1_900_000_000i64.to_le_bytes());
        d[24..56].copy_from_slice(&t.alice_refund_auth.0);
        d[56..88].copy_from_slice(&t.bob_claim_auth.0);
        d[136..168].copy_from_slice(&[7; 32]);
        d[168..184].copy_from_slice(&t.asset_chain_tag.0);
        d[184..216].copy_from_slice(&t.S_b);
        d[216..220].copy_from_slice(&id.to_le_bytes());
        let st = EscrowState::decode(&d).unwrap();
        assert_eq!((st.status(), st.integrator_id(), st.vault_settled()), (Status::Claimed, id, true));
        let mut bad = d.clone();
        bad[7] = 1;
        assert!(EscrowState::decode(&bad).is_err(), "reserved bytes 6..8 stay zero-checked");
        assert!(EscrowState::decode(&d[..216]).is_err(), "the pre-integrator 216-byte settled layout is refused");
    }
}

#[test]
fn guards_tiers_floors_fees() {
    for v in family("open_swap_guards") {
        let i = &v["input"];
        let ok = escrow::open_swap_guards(
            i64s(i, "open_ts"),
            i64s(i, "t0"),
            i64s(i, "t_ready_deadline"),
            s(i, "claim_window").parse().unwrap(),
            i64s(i, "t2"),
        );
        assert_eq!(ok, boolean(&v["expected"], "accept"), "{}", s(v, "id"));
    }
    assert!(!escrow::open_swap_guards(0, 1, i64::MAX, u32::MAX, i64::MAX), "overflow never accepts");
    for v in family("conf_tier") {
        assert_eq!(
            escrow::min_conf_tier(u64s(&v["input"], "payout_amount")) as u64,
            v["expected"]["min_conf"].as_u64().unwrap(),
            "{}",
            s(v, "id")
        );
    }
    for v in family("ready_deadline_floor") {
        let (i, e) = (&v["input"], &v["expected"]);
        let f = escrow::ready_deadline_floor(i64s(i, "t0"), i["target_min_conf"].as_u64().unwrap() as u32).unwrap();
        assert_eq!(f.to_string(), s(e, "floor"));
        assert_eq!(i64s(i, "t_ready_deadline") >= f, boolean(e, "accept"));
    }
    for v in family("deployer_fee") {
        let i = &v["input"];
        let bps = i["deployer_fee_bps"].as_u64().unwrap() as u16;
        assert_eq!(
            escrow::deployer_fee(u64s(i, "payout_amount"), bps).unwrap().to_string(),
            s(&v["expected"], "deployer_fee")
        );
    }
    assert!(escrow::deployer_fee(1, 201).is_err(), "bps above 200 rejected");
}

#[test]
fn groth16_encoding_vector() {
    #[cfg(feature = "prover")]
    {
        use parnote_sdk_core::prover::encoding;
        let v = family("groth16_encoding")[0];
        let e = &v["expected"];
        let proof: [u8; 128] = bytes(e, "proof_neg_a_b_c_128_hex").try_into().unwrap();
        let p = encoding::proof_from_128(&proof).unwrap();
        assert_eq!(encoding::proof_to_128(&p), proof, "byte-exact re-encoding (G2 flag at proof byte 32)");
        let mut moved = proof;
        moved[32] &= 0x7f;
        moved[64] |= 0x80;
        assert!(
            encoding::proof_from_128(&moved).is_err()
                || encoding::proof_to_128(&encoding::proof_from_128(&moved).unwrap()) != proof
        );
    }
    let _ = CompressedEdwardsY([0; 32]);
}
