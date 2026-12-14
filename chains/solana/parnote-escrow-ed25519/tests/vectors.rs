// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-escrow-ed25519` against the frozen `spec/vectors/v3_test_vectors.json`
//! families `ed25519_point_check`, `ed25519_scalar_check`, `ed25519_split`,
//! `ed25519_rogue`, `pok`, `terms_hash`, `open_swap_guards` and `deployer_fee`.
//!
//! Every on-chain check runs through the escrow's own code paths
//! ([`SyscallCurve`], [`validate_open`], [`terms_hash`], [`pool_args`]); on the
//! host the curve25519 syscalls are backed by the validator's reference
//! implementation (`solana-curve25519`, `curve25519-dalek`). The off-chain
//! derivations of the `pok` and `ed25519_split` families (`H_s`, Section 9.1)
//! use Keccak-256 (`sha3`) and `sc_reduce32` (`curve25519-dalek`) in the test only.

mod common;

use common::*;
use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use parnote_cpi::{
    Address, ExtHashInputs, TRANSACT_DATA_LEN, TRANSACT_DATA_LEN_WITH_ADAPTER, TransactArgs, ct_hash,
    ext_hash_from_inputs, ext_preimage, recipient_signer_required,
};
use parnote_escrow_ed25519::{
    EscrowError,
    constants::{ESCROW_STATE_SEED, ESCROW_VAULT_SEED, IX_FUND_SWAP_FROM_POOL, IX_SETTLE_TO_POOL, SWAP_TERMS_LEN},
    curve::{
        BASEPOINT, Ed25519Group, IDENTITY, L_LE, SyscallCurve, encoding_is_canonical, is_negative_zero,
        scalar_is_canonical, y_is_canonical,
    },
    pool_args::{deposit_args, fund_args, parse_transact, transact_data},
    state::{EscrowState, deployer_fee, validate_open, window_guards},
    terms::{SwapTerms, terms_hash},
};
use serde_json::Value;
use sha3::{Digest, Keccak256};
use solana_curve25519::{
    edwards::{PodEdwardsPoint, multiply_edwards},
    scalar::PodScalar,
};

const G: SyscallCurve = SyscallCurve;
const RENT_MIN_0: u64 = 890_880;

/// `H_s(x) = sc_reduce32(Keccak256(x))` (Section 9.1).
fn h_s(parts: &[&[u8]]) -> [u8; 32] {
    let mut k = Keccak256::new();
    for p in parts {
        k.update(p);
    }
    Scalar::from_bytes_mod_order(k.finalize().into()).to_bytes()
}

fn mul(s: &[u8; 32], p: &[u8; 32]) -> [u8; 32] {
    multiply_edwards(&PodScalar(*s), &PodEdwardsPoint(*p)).expect("mul").0
}

fn scalar(b: &[u8; 32]) -> Scalar {
    Scalar::from_canonical_bytes(*b).expect("canonical scalar")
}

// ---------------------------------------------------------------------------
// ed25519_point_check (42) and ed25519_scalar_check (7)
// ---------------------------------------------------------------------------

#[test]
fn ed25519_point_check_vectors() {
    let vs = family("ed25519_point_check");
    assert_eq!(vs.len(), 42);
    let mut by_cat = std::collections::BTreeMap::<String, usize>::new();
    for v in vs {
        let p = h32(&v["input"]["point_hex"]);
        let cat = v["input"]["category"].as_str().unwrap().to_owned();
        let accept = v["expected"]["accept"].as_bool().unwrap();
        assert_eq!(G.point_check(&p), accept, "{}", v["id"]);
        // Each rejecting category fails for its own reason (not only by luck of a later check).
        match cat.as_str() {
            "5-noncanonical-y" => assert!(!y_is_canonical(&p), "{}", v["id"]),
            "6-negzero-x" => assert!(is_negative_zero(&p) && y_is_canonical(&p), "{}", v["id"]),
            "2-identity" => assert!(encoding_is_canonical(&p) && G.is_identity(&p), "{}", v["id"]),
            "1-canonical" | "3-torsion" | "4-mixed" => assert!(encoding_is_canonical(&p), "{}", v["id"]),
            "0-off-curve" => assert!(multiply_edwards(&PodScalar([1; 32]), &PodEdwardsPoint(p)).is_none()),
            other => panic!("unknown category {other}"),
        }
        *by_cat.entry(cat).or_default() += 1;
    }
    let counts: Vec<(String, usize)> = by_cat.into_iter().collect();
    assert_eq!(
        counts,
        [
            ("0-off-curve", 2),
            ("1-canonical", 3),
            ("2-identity", 1),
            ("3-torsion", 7),
            ("4-mixed", 3),
            ("5-noncanonical-y", 24),
            ("6-negzero-x", 2)
        ]
        .map(|(c, n)| (c.to_owned(), n))
    );
}

#[test]
fn ed25519_scalar_check_vectors() {
    let vs = family("ed25519_scalar_check");
    assert_eq!(vs.len(), 7);
    for v in vs {
        let s = h32(&v["input"]["s_le_hex"]);
        let big = h32(&v["input"]["S_hex"]);
        let canonical = v["expected"]["scalar_canonical"].as_bool().unwrap();
        let accept = v["expected"]["accept"].as_bool().unwrap();
        assert_eq!(scalar_is_canonical(&s), canonical, "{}", v["id"]);
        assert_eq!(G.scalar_canonical(&s) && G.mul_base(&s) == Some(big), accept, "{}", v["id"]);
    }
    // KS1 Finding 4: `mul(0, G)` succeeds and returns `O`; `s >= l` is rejected by the syscall.
    assert_eq!(G.mul_base(&[0u8; 32]), Some(IDENTITY));
    assert_eq!(G.mul_base(&L_LE), None);
    assert_eq!(G.mul_base(&[0xff; 32]), None);
}

/// The full `claim` / `refund` reveal path on the scalar vectors.
#[test]
fn ed25519_scalar_check_through_reveal() {
    for v in family("ed25519_scalar_check") {
        let s = h32(&v["input"]["s_le_hex"]);
        let big = h32(&v["input"]["S_hex"]);
        let accept = v["expected"]["accept"].as_bool().unwrap();
        let mut e = sample_state();
        e.status = parnote_escrow_ed25519::state::Status::Ready;
        e.t_claim_deadline = 100;
        e.s_b = big;
        let r = e.claim(&G, 0, &s);
        assert_eq!(r.is_ok(), accept, "{}", v["id"]);
        if !accept {
            let want = if v["expected"]["scalar_canonical"].as_bool().unwrap() {
                EscrowError::ScalarMismatch
            } else {
                EscrowError::BadScalar
            };
            assert_eq!(r, Err(want), "{}", v["id"]);
        }
    }
}

// ---------------------------------------------------------------------------
// ed25519_split (4) and ed25519_rogue (1)
// ---------------------------------------------------------------------------

#[test]
fn ed25519_split_vectors() {
    let vs = family("ed25519_split");
    assert_eq!(vs.len(), 4);
    for v in vs {
        let id = v["id"].as_str().unwrap();
        let (i, e) = (&v["input"], &v["expected"]);
        let (s_a, s_b) = if i.get("seed_a_hex").is_some() {
            // v3 pairs: Section 9.2 derivation.
            let (seed_a, seed_b, pid) = (hex(&i["seed_a_hex"]), hex(&i["seed_b_hex"]), hex(&i["program_id_hex"]));
            let (salt_a, salt_b) = (hex(&i["alice_salt_hex"]), hex(&i["bob_salt_hex"]));
            let s_a = h_s(&[b"parnote-sa-v3", &seed_a, &pid, &salt_a]);
            let u_a = h_s(&[b"parnote-ua-v3", &seed_a, &pid, &salt_a]);
            let s_b = h_s(&[b"parnote-sb-v3", &seed_b, &pid, &salt_b]);
            let u_b = h_s(&[b"parnote-ub-v3", &seed_b, &pid, &salt_b]);
            assert_eq!(s_a, h32(&e["s_a_le_hex"]), "{id}");
            assert_eq!(u_a, h32(&e["u_a_le_hex"]), "{id}");
            assert_eq!(s_b, h32(&e["s_b_le_hex"]), "{id}");
            assert_eq!(u_b, h32(&e["u_b_le_hex"]), "{id}");
            let (big_ua, big_ub) = (G.mul_base(&u_a).unwrap(), G.mul_base(&u_b).unwrap());
            assert_eq!(big_ua, h32(&e["U_a_hex"]), "{id}");
            assert_eq!(big_ub, h32(&e["U_b_hex"]), "{id}");
            assert!(G.point_check(&big_ua) && G.point_check(&big_ub), "{id}");
            // Section 9.3: Z_uv = u_a * U_b = u_b * U_a, v = H_s("parnote-view-v3" || Z_uv || U_a || U_b).
            let z = mul(&u_a, &big_ub);
            assert_eq!(z, mul(&u_b, &big_ua), "{id}");
            assert_eq!(z, h32(&e["Z_uv_hex"]), "{id}");
            assert_eq!(e["view_counter"], 0, "{id}");
            let view = h_s(&[b"parnote-view-v3", &z, &big_ua, &big_ub]);
            assert_eq!(view, h32(&e["v_le_hex"]), "{id}");
            assert_eq!(G.mul_base(&view).unwrap(), h32(&e["V_hex"]), "{id}");
            (s_a, s_b)
        } else {
            // KS1 pairs: test-only view key rule.
            let (s_a, s_b) = (h32(&i["s_a_le_hex"]), h32(&i["s_b_le_hex"]));
            let (big_a, big_b) = (h32(&e["S_a_hex"]), h32(&e["S_b_hex"]));
            let view = h_s(&[b"parnote-ks2-ks1pair-view-v3", &big_a, &big_b]);
            assert_eq!(view, h32(&e["v_le_hex"]), "{id}");
            assert_eq!(G.mul_base(&view).unwrap(), h32(&e["V_hex"]), "{id}");
            (s_a, s_b)
        };
        let (big_a, big_b) = (G.mul_base(&s_a).unwrap(), G.mul_base(&s_b).unwrap());
        assert_eq!(big_a, h32(&e["S_a_hex"]), "{id}");
        assert_eq!(big_b, h32(&e["S_b_hex"]), "{id}");
        assert!(G.point_check(&big_a) && G.point_check(&big_b), "{id}");
        // S = S_a + S_b == ((s_a + s_b) mod l) * G, with or without wrap.
        let s_sum = (scalar(&s_a) + scalar(&s_b)).to_bytes();
        assert_eq!(s_sum, h32(&e["s_sum_le_hex"]), "{id}");
        let big_sum = G.add(&big_a, &big_b).unwrap();
        assert_eq!(big_sum, h32(&e["S_sum_hex"]), "{id}");
        assert_eq!(G.mul_base(&s_sum).unwrap(), big_sum, "{id}");
        let wraps = u256_add_ge_l(&s_a, &s_b);
        assert_eq!(wraps, e["s_a_plus_s_b_ge_l"].as_bool().unwrap(), "{id}");
        // The pair passes the opening's rogue-key rule.
        let t = terms_with_keys(big_a, big_b, BASEPOINT, G.mul_base(&scalar_n(2)).unwrap());
        assert!(validate_open(&G, &t, OPEN_TS, 0, RENT_MIN_0).is_ok(), "{id}");
    }
}

fn scalar_n(n: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[0] = n;
    s
}

fn u256_add_ge_l(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut sum = [0u16; 33];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = a[i] as u16 + b[i] as u16 + carry;
        sum[i] = v & 0xff;
        carry = v >> 8;
    }
    sum[32] = carry;
    if sum[32] != 0 {
        return true;
    }
    let s: [u8; 32] = std::array::from_fn(|i| sum[i] as u8);
    !parnote_escrow_ed25519::curve::lt_le(&s, &L_LE)
}

#[test]
fn ed25519_rogue_vector() {
    let vs = family("ed25519_rogue");
    assert_eq!(vs.len(), 1);
    let v = &vs[0];
    let (i, e) = (&v["input"], &v["expected"]);
    let s_a = h32(&i["S_a_hex"]);
    let neg = h32(&i["S_b_neg_hex"]);
    let eq = h32(&i["S_b_eq_hex"]);
    assert_eq!(G.point_check(&neg), e["neg_passes_point_check"].as_bool().unwrap());
    assert_eq!(G.is_identity(&G.add(&s_a, &neg).unwrap()), e["sum_is_identity"].as_bool().unwrap());
    assert_eq!(G.neg(&s_a), neg);
    let u = G.mul_base(&scalar_n(3)).unwrap();
    for (s_b, want) in [(neg, &e["split_accept_neg"]), (eq, &e["split_accept_eq"])] {
        let r = validate_open(&G, &terms_with_keys(s_a, s_b, BASEPOINT, u), OPEN_TS, 0, RENT_MIN_0);
        assert_eq!(r.is_ok(), want.as_bool().unwrap());
        assert_eq!(r, Err(EscrowError::RogueKey));
    }
}

// ---------------------------------------------------------------------------
// pok (5)
// ---------------------------------------------------------------------------

fn pok_ctx(c: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(208);
    out.extend(hex(&c["chain_id_hex"]));
    for k in ["program_id_hex", "alice_salt_hex", "bob_salt_hex", "S_a_hex", "S_b_hex", "U_a_hex", "U_b_hex"] {
        out.extend(hex(&c[k]));
    }
    assert_eq!(out.len(), 208);
    assert_eq!(&out[..16], &tag16(c["chain_id_ascii"].as_str().unwrap()));
    out
}

fn pok_key(c: &Value, role: u8) -> [u8; 32] {
    h32(&c[["S_a_hex", "U_a_hex", "S_b_hex", "U_b_hex"][(role - 1) as usize]])
}

fn pok_challenge(role: u8, ctx: &[u8], k: &[u8; 32]) -> ([u8; 32], usize) {
    let pre: Vec<u8> = [b"parnote-pok-v3".as_slice(), &[role], ctx, k].concat();
    (h_s(&[&pre]), pre.len())
}

/// Section 9.4 strict verifier, built from the escrow's point and scalar checks.
fn pok_verify(role: u8, ctx: &Value, big_k: &[u8; 32], z: &[u8; 32]) -> bool {
    if !(1..=4).contains(&role) {
        return false;
    }
    let p = pok_key(ctx, role);
    let (c, _) = pok_challenge(role, &pok_ctx(ctx), big_k);
    G.point_check(&p)
        && G.point_check(big_k)
        && G.scalar_canonical(z)
        && G.mul_base(z).is_some_and(|zg| G.add(big_k, &mul(&c, &p)) == Some(zg))
}

#[test]
fn pok_vectors() {
    let vs = family("pok");
    assert_eq!(vs.len(), 5);
    for v in vs {
        let id = v["id"].as_str().unwrap();
        let (i, e) = (&v["input"], &v["expected"]);
        let role = i["role_byte"].as_u64().unwrap() as u8;
        let ctx = &i["context"];
        let p = pok_key(ctx, role);
        assert_eq!(p, h32(&e["P_hex"]), "{id}");
        let (big_k, z) = if i.get("x_le_hex").is_some() {
            let (x, k) = (h32(&i["x_le_hex"]), h32(&i["k_le_hex"]));
            assert_eq!(G.mul_base(&x).unwrap(), p, "{id}");
            let big_k = G.mul_base(&k).unwrap();
            assert_eq!(big_k, h32(&e["K_hex"]), "{id}");
            let (c, len) = pok_challenge(role, &pok_ctx(ctx), &big_k);
            assert_eq!(len, e["preimage_len"].as_u64().unwrap() as usize, "{id}");
            assert_eq!(c, h32(&e["c_le_hex"]), "{id}");
            let z = (scalar(&k) + scalar(&c) * scalar(&x)).to_bytes();
            assert_eq!(z, h32(&e["z_le_hex"]), "{id}");
            (big_k, z)
        } else {
            let (big_k, z) = (h32(&i["K_hex"]), h32(&i["z_le_hex"]));
            let (c, len) = pok_challenge(role, &pok_ctx(ctx), &big_k);
            assert_eq!(len, e["preimage_len"].as_u64().unwrap() as usize, "{id}");
            assert_eq!(c, h32(&e["c_le_hex"]), "{id}");
            (big_k, z)
        };
        assert_eq!(pok_verify(role, ctx, &big_k, &z), e["valid"].as_bool().unwrap(), "{id}");
        // A wrong role byte never verifies.
        assert!(!pok_verify(0, ctx, &big_k, &z) && !pok_verify(5, ctx, &big_k, &z), "{id}");
        if let Some(rebinds) = i.get("rebind_contexts") {
            assert_eq!(e["valid_under_rebind_contexts"], false);
            for (name, rc) in rebinds.as_object().unwrap() {
                assert!(!pok_verify(role, rc, &big_k, &z), "{id} under {name}");
            }
            assert_eq!(e["valid_under_counterparty_rebind"], false);
            assert!(!pok_verify(role, &i["counterparty_rebind"], &big_k, &z), "{id} counterparty rebind");
        }
        if let Some(cof) = e.get("cofactored_check_would_accept") {
            // The torsioned negative: P fails the point check, the strict equation fails,
            // and the forbidden cofactored equation 8z * G == 8(K + c * P) would accept.
            assert!(!G.point_check(&p), "{id}");
            let (c, _) = pok_challenge(role, &pok_ctx(ctx), &big_k);
            let pt = |b: &[u8; 32]| CompressedEdwardsY(*b).decompress().unwrap();
            let lhs = (scalar(&z) * curve25519_dalek::constants::ED25519_BASEPOINT_POINT).mul_by_cofactor();
            let rhs = (pt(&big_k) + scalar(&c) * pt(&p)).mul_by_cofactor();
            assert_eq!(lhs == rhs, cof.as_bool().unwrap(), "{id}");
            let strict =
                scalar(&z) * curve25519_dalek::constants::ED25519_BASEPOINT_POINT == pt(&big_k) + scalar(&c) * pt(&p);
            assert_eq!(strict, e["strict_equation_holds"].as_bool().unwrap(), "{id}");
        }
    }
}

// ---------------------------------------------------------------------------
// terms_hash (2), open_swap_guards (9), deployer_fee (7)
// ---------------------------------------------------------------------------

const OPEN_TS: i64 = 1_830_000_000;

fn sample_terms() -> SwapTerms {
    let v = &family("terms_hash")[1];
    parse_vector_terms(&v["input"]["terms"])
}

fn sample_state() -> EscrowState {
    let t = sample_terms();
    let plan = validate_open(&G, &t, OPEN_TS, 0, RENT_MIN_0).unwrap();
    EscrowState::new_unfunded(&t, &[7; 32], 255, 254, OPEN_TS, &plan)
}

fn terms_with_keys(s_a: [u8; 32], s_b: [u8; 32], u_a: [u8; 32], u_b: [u8; 32]) -> SwapTerms {
    SwapTerms { s_a, s_b, u_a, u_b, ..sample_terms() }
}

fn parse_vector_terms(t: &Value) -> SwapTerms {
    SwapTerms {
        asset_chain_tag: tag16(t["asset_chain_tag"].as_str().unwrap()),
        alice_refund_auth: h32(&t["alice_refund_auth_hex"]),
        bob_claim_auth: h32(&t["bob_claim_auth_hex"]),
        s_a: h32(&t["S_a_hex"]),
        s_b: h32(&t["S_b_hex"]),
        u_a: h32(&t["U_a_hex"]),
        u_b: h32(&t["U_b_hex"]),
        alice_salt: h16(&t["alice_salt_hex"]),
        bob_salt: h16(&t["bob_salt_hex"]),
        zeph_height_hint: dec_u64(&t["zeph_height_hint"]),
        payout_amount: dec_u64(&t["payout_amount"]),
        claim_stipend: dec_u64(&t["claim_stipend"]),
        target_amount: dec_u64(&t["target_amount"]),
        t0: dec_i64(&t["t0"]),
        t_ready_deadline: dec_i64(&t["t_ready_deadline"]),
        t2: dec_i64(&t["t2"]),
        claim_window: dec_u64(&t["claim_window"]) as u32,
        target_min_conf: dec_u64(&t["target_min_conf"]) as u32,
        integrator_id: u32::try_from(dec_u64(&t["integrator_id"])).expect("integrator_id is a u32"),
    }
}

#[test]
fn terms_hash_vectors() {
    let vs = family("terms_hash");
    assert_eq!(vs.len(), 2);
    for v in vs {
        let id = v["id"].as_str().unwrap();
        let (i, e) = (&v["input"], &v["expected"]);
        let pid = h32(&i["program_id_hex"]);
        let terms = parse_vector_terms(&i["terms"]);
        let bytes = terms.encode();
        assert_eq!(bytes.len(), e["terms_len"].as_u64().unwrap() as usize);
        assert_eq!(bytes.to_vec(), hex(&e["terms_serialized_hex"]), "{id}");
        assert_eq!(SwapTerms::parse(&bytes), terms, "{id}");
        let th = terms_hash(&pid, &bytes);
        assert_eq!(th, h32(&e["terms_hash_hex"]), "{id}");

        // PDAs and canonical bumps.
        let program = Address::new_from_array(pid);
        for (seed, key) in [(ESCROW_STATE_SEED, "escrow_state_pda"), (ESCROW_VAULT_SEED, "escrow_vault_pda")] {
            let (pda, bump) = Address::find_program_address(&[seed, &th], &program);
            assert_eq!(pda.as_array(), &h32(&e[key]["address_hex"]), "{id} {key}");
            assert_eq!(bump as u64, e[key]["bump"].as_u64().unwrap(), "{id} {key}");
        }

        // The opening guards (with the real point and rogue-key checks) at open_ts.
        let open_ts = dec_i64(&i["open_ts"]);
        let ok = validate_open(&G, &terms, open_ts, 0, RENT_MIN_0).is_ok();
        assert_eq!(ok, e["open_swap_guards_pass"].as_bool().unwrap(), "{id}");

        // Fees and vault_required per DEPLOYER_FEE_BPS.
        for (bps, key) in [(0u16, "bps_0"), (5, "bps_5"), (50, "bps_50"), (200, "bps_200")] {
            let f = &e["fees_by_deployer_fee_bps"][key];
            let plan = validate_open(&G, &terms, open_ts, bps, RENT_MIN_0).unwrap();
            assert_eq!(plan.deployer_fee, dec_u64(&f["deployer_fee"]), "{id} {key}");
            assert_eq!(plan.vault_required, dec_u64(&f["vault_required"]), "{id} {key}");
            let mut s = EscrowState::new_unfunded(&terms, &th, 255, 254, open_ts, &plan);
            assert_eq!(s.vault_required(), plan.vault_required);
            // Relative claim window: t_claim_deadline = set_ready_ts + claim_window.
            s.fund_finish(plan.vault_required).unwrap();
            s.set_ready(dec_i64(&i["set_ready_ts"]), 0, RENT_MIN_0, false).unwrap();
            assert_eq!(s.t_claim_deadline, dec_i64(&e["t_claim_deadline_if_set_ready_at_set_ready_ts"]), "{id}");
        }

        // fund_swap_from_pool binding (DEPLOYER_FEE_BPS = 5): the escrow's own CPI bytes.
        let b = &e["fund_swap_from_pool_binding"];
        let pool_pid = h32(&b["pool_program_id_hex"]);
        let vault = h32(&b["recipient_hex"]);
        assert_eq!(vault, h32(&e["escrow_vault_pda"]["address_hex"]));
        assert_eq!(h32(&b["adapter_data_hash_hex"]), th);
        let (ct_0, ct_1): ([u8; 89], [u8; 89]) =
            (hex(&b["ct_0_hex"]).try_into().unwrap(), hex(&b["ct_1_hex"]).try_into().unwrap());
        let caller = TransactArgs {
            proof: [0x11; 128],
            root: [0x22; 32],
            nf_0: [0x33; 32],
            nf_1: [0x44; 32],
            cm_0: [0x55; 32],
            cm_1: [0x66; 32],
            public_in: dec_u64(&b["public_in"]),
            public_out: dec_u64(&b["public_out"]),
            fee: dec_u64(&b["fee"]),
            root_index: 7,
            flags: 0, // the caller's flags: the escrow sets bit 1 itself
            ct_0,
            ct_1,
            adapter_data_hash: None,
        };
        let mut escrow_data = caller.encode().unwrap().as_slice().to_vec();
        escrow_data[0] = IX_FUND_SWAP_FROM_POOL;
        assert_eq!(escrow_data.len(), b["escrow_instruction_data_len"].as_u64().unwrap() as usize);
        let buf = transact_data(&escrow_data).unwrap();
        let view = parse_transact(&buf).unwrap();
        let args = fund_args(&view, &th);
        assert_eq!(args.flags, b["flags"].as_u64().unwrap() as u8);
        let cpi = args.encode().unwrap();
        assert_eq!(cpi.as_slice().len(), b["pool_cpi_data_len"].as_u64().unwrap() as usize);
        assert_eq!(cpi.as_slice().len(), TRANSACT_DATA_LEN_WITH_ADAPTER);
        assert_eq!(&cpi.as_slice()[..494], {
            let mut x = caller.encode().unwrap().as_slice().to_vec();
            x[parnote_cpi::offsets::FLAGS] |= 0x02;
            x
        });
        assert_eq!(&cpi.as_slice()[494..], &th);
        assert_eq!(
            recipient_signer_required(args.flags, args.public_out),
            b["recipient_signer_required"].as_bool().unwrap()
        );
        let payer = [0x99; 32];
        let inputs = ExtHashInputs {
            program_id: &pool_pid,
            flags: args.flags,
            depositor: &payer,
            recipient: &vault,
            fee_recipient: &[0x77; 32],
            adapter_data_hash: args.adapter_data_hash.as_ref(),
            public_in: args.public_in,
            public_out: args.public_out,
            fee: args.fee,
            ct_0: &args.ct_0,
            ct_1: &args.ct_1,
        };
        assert_eq!(ext_preimage(&inputs, &ct_hash(&ct_0, &ct_1)).to_vec(), hex(&b["ext_preimage_hex"]), "{id}");
        assert_eq!(ext_hash_from_inputs(&inputs), h32(&b["ext_hash_be_hex"]), "{id}");
        // A caller who already set bit 1 gets the same CPI bytes (idempotent OR).
        let mut pre_set = escrow_data.clone();
        pre_set[parnote_cpi::offsets::FLAGS] |= 0x02;
        let buf2 = transact_data(&pre_set).unwrap();
        assert_eq!(fund_args(&parse_transact(&buf2).unwrap(), &th).encode().unwrap().as_slice(), cpi.as_slice());
        // The 5 bps vault_required is covered by public_out.
        assert_eq!(args.public_out, dec_u64(&e["fees_by_deployer_fee_bps"]["bps_5"]["vault_required"]));
    }
}

#[test]
fn settle_to_pool_cpi_bytes() {
    let mut caller = TransactArgs {
        proof: [1; 128],
        root: [2; 32],
        nf_0: [3; 32],
        nf_1: [4; 32],
        cm_0: [5; 32],
        cm_1: [6; 32],
        public_in: 1_000_000_000,
        public_out: 0,
        fee: 5_000,
        root_index: 9,
        flags: 1,
        ct_0: [7; 89],
        ct_1: [8; 89],
        adapter_data_hash: None,
    };
    let enc = caller.encode().unwrap();
    let mut escrow_data = enc.as_slice().to_vec();
    escrow_data[0] = IX_SETTLE_TO_POOL;
    let buf = transact_data(&escrow_data).unwrap();
    let cpi = deposit_args(&parse_transact(&buf).unwrap()).encode().unwrap();
    assert_eq!(cpi.as_slice(), enc.as_slice());
    assert_eq!(cpi.as_slice().len(), TRANSACT_DATA_LEN);
    // Wrong lengths and reserved flag bits are rejected before any CPI.
    assert_eq!(transact_data(&escrow_data[..493]), Err(EscrowError::InvalidInstructionData));
    assert_eq!(transact_data(&[escrow_data.clone(), vec![0]].concat()), Err(EscrowError::InvalidInstructionData));
    assert_eq!(transact_data(&[]), Err(EscrowError::InvalidInstructionData));
    caller.flags = 0x04;
    let mut bad = caller.encode().unwrap().as_slice().to_vec();
    bad[0] = IX_SETTLE_TO_POOL;
    assert_eq!(parse_transact(&transact_data(&bad).unwrap()).err(), Some(EscrowError::InvalidInstructionData));
}

#[test]
fn open_swap_guards_vectors() {
    let vs = family("open_swap_guards");
    assert_eq!(vs.len(), 9);
    for v in vs {
        let i = &v["input"];
        let (open_ts, t0, trd, t2) =
            (dec_i64(&i["open_ts"]), dec_i64(&i["t0"]), dec_i64(&i["t_ready_deadline"]), dec_i64(&i["t2"]));
        let cw = dec_u64(&i["claim_window"]) as u32;
        let accept = v["expected"]["accept"].as_bool().unwrap();
        assert_eq!(window_guards(open_ts, t0, trd, cw, t2), accept, "{}", v["id"]);
        // Through validate_open with valid keys and amounts.
        let t = SwapTerms { t0, t_ready_deadline: trd, t2, claim_window: cw, ..sample_terms() };
        let r = validate_open(&G, &t, open_ts, 0, RENT_MIN_0);
        assert_eq!(r.map(|_| ()), if accept { Ok(()) } else { Err(EscrowError::WindowGuard) }, "{}", v["id"]);
    }
    // Checked arithmetic: no overflow anywhere near i64::MAX.
    assert!(!window_guards(0, 1, i64::MAX, u32::MAX, i64::MAX));
    assert!(window_guards(i64::MIN, i64::MIN + 1, i64::MAX - 87_600, 1_200, i64::MAX));
    assert!(!window_guards(i64::MIN, i64::MIN + 1, i64::MAX - 87_599, 1_200, i64::MAX));
}

#[test]
fn deployer_fee_vectors() {
    let vs = family("deployer_fee");
    assert_eq!(vs.len(), 7);
    let mut seen = std::collections::BTreeSet::new();
    for v in vs {
        let payout = dec_u64(&v["input"]["payout_amount"]);
        let bps = v["input"]["deployer_fee_bps"].as_u64().unwrap() as u16;
        assert_eq!(deployer_fee(payout, bps), dec_u64(&v["expected"]["deployer_fee"]), "{}", v["id"]);
        seen.insert(bps);
    }
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), [0, 5, 50, 200]);
    // The runtime guard mirrors the compile-time one.
    assert_eq!(validate_open(&G, &sample_terms(), OPEN_TS, 201, RENT_MIN_0), Err(EscrowError::FeeBpsOutOfRange));
    assert!(validate_open(&G, &sample_terms(), OPEN_TS, 200, RENT_MIN_0).is_ok());
}

#[test]
fn swap_terms_layout_constant() {
    assert_eq!(SWAP_TERMS_LEN, 308);
    let t = sample_terms();
    assert_eq!(SwapTerms::parse(&t.encode()), t);
}
