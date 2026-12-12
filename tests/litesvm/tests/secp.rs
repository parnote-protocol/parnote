// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 5 PEX: `parnote-escrow-secp256k1` SBPFv3 ELFs (0, 5 and 200 bps)
//! under the KS1 mainnet-parity runtime with the live `sol_secp256k1_recover`
//! syscall, opened through real `parnote-pool` CPIs and settled publicly and
//! back into the pool (`fixtures/pex_proofs.json`).

use k256::{ProjectivePoint, elliptic_curve::point::AffineCoordinates};
use parnote_litesvm_tests::{
    consts::{FeeBuild, LAMPORTS_PER_SOL, RENT_MIN_0, key, seed},
    hex32,
    pex::{
        self, SecpFullView, SecpSettledView, SecpSwap, SecpTerms, compressed, output_key, pex_proof, scalar,
        scalar_bytes, secp_swap, serr, spend_key,
    },
    pool,
    svm::Env,
};
use solana_instruction::Instruction;

const POOL_CU: u64 = 280_000;
const REVEAL_CU: u64 = 40_000;
const N_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

fn full(env: &Env, t: &SecpTerms) -> SecpFullView {
    SecpFullView::parse(&env.data(&t.state()))
}

/// `create_swap` then `fund_swap_from_pool` (the 2-transaction shielded opening).
fn open_shielded(env: &mut Env, s: &SecpSwap, proof: &str) -> u64 {
    env.send(&[pex::secp_create(&key(seed::PAYER), &s.terms)]).expect("create_swap");
    let p = pex_proof(proof);
    env.send(&[pex::secp_fund(&key(seed::PAYER), &s.terms, p, &key(seed::RELAYER))])
        .unwrap_or_else(|f| panic!("fund_swap_from_pool: {:?}\n{}", f.err, f.logs.join("\n")))
        .cu
}

/// The seed-only recovery check: from the settled layout alone plus the
/// recovering party's own share, rebuild the P2TR output key and its spend key.
fn check_recovery(env: &Env, s: &SecpSwap, claimed: bool) {
    let st = SecpSettledView::parse(&env.data(&s.terms.state()));
    let t = &s.terms;
    assert_eq!(st.terms_hash, t.hash());
    assert_eq!(st.t_target_refund, t.t_target_refund);
    assert_eq!(st.bob_refund_xonly, t.bob_refund_xonly);
    assert_eq!((st.alice, st.bob, st.hint, st.tag, st.network_id), (t.alice, t.bob, t.hint, t.tag, t.network_id));
    let expected = output_key(&t.u_a, &t.u_b, &t.hash(), t.t_target_refund, &t.bob_refund_xonly);
    if claimed {
        // Alice recovers: counterparty U_b, her salt, Bob's revealed u_b.
        assert_eq!((st.counterparty_u, st.recovery_salt, st.revealed_secret), (t.u_b, t.alice_salt, s.u_b));
        let rebuilt = output_key(
            &compressed(&scalar(&s.u_a)),
            &st.counterparty_u,
            &st.terms_hash,
            st.t_target_refund,
            &st.bob_refund_xonly,
        );
        assert_eq!(rebuilt, expected);
        let d = spend_key(&s.u_a, &st.revealed_secret, &st.terms_hash, st.t_target_refund, &st.bob_refund_xonly);
        let x: [u8; 32] = (ProjectivePoint::GENERATOR * scalar(&d)).to_affine().x().into();
        assert_eq!(x, expected, "d_Q opens the output key");
    } else {
        // Bob recovers: counterparty U_a, his salt, Alice's revealed u_a (or zero after the secretless refund).
        assert_eq!((st.counterparty_u, st.recovery_salt), (t.u_a, t.bob_salt));
        let rebuilt = output_key(
            &st.counterparty_u,
            &compressed(&scalar(&s.u_b)),
            &st.terms_hash,
            st.t_target_refund,
            &st.bob_refund_xonly,
        );
        assert_eq!(rebuilt, expected);
        if st.revealed_secret != [0; 32] {
            let d = spend_key(&st.revealed_secret, &s.u_b, &st.terms_hash, st.t_target_refund, &st.bob_refund_xonly);
            let x: [u8; 32] = (ProjectivePoint::GENERATOR * scalar(&d)).to_affine().x().into();
            assert_eq!(x, expected);
        }
    }
}

#[test]
fn claim_settle_public_and_recovery_on_every_build() {
    for b in FeeBuild::ALL {
        let mut env = pex::env(b);
        let s = secp_swap(0);
        let t = &s.terms;
        let fund_cu = open_shielded(&mut env, &s, "sfund0");
        assert!(fund_cu <= POOL_CU, "{b:?}: fund {fund_cu} CU");
        assert_eq!(full(&env, t).status, 0, "Open");
        assert_eq!(full(&env, t).deployer_fee, t.fee(b));
        env.warp(t.t0 + 10);
        env.send(&[pex::secp_set_ready(t, false)]).expect("set_ready (no stipend)");
        let v = full(&env, t);
        assert_eq!((v.status, v.t_claim_deadline), (1, t.t0 + 10 + t.claim_window as i64));
        // Wrong secrets and non-canonical scalars.
        env.expect_custom(&[pex::secp_claim(t, &s.u_a)], serr::SCALAR_MISMATCH, "u_a as u_b");
        env.expect_custom(&[pex::secp_claim(t, &[0; 32])], serr::BAD_SCALAR, "zero");
        env.expect_custom(&[pex::secp_claim(t, &hex32(N_HEX))], serr::BAD_SCALAR, "N");
        // Live claim within the reveal ceiling.
        let c = env.send(&[pex::secp_claim(t, &s.u_b)]).expect("claim");
        assert!(c.cu <= REVEAL_CU, "{b:?}: claim {} CU", c.cu);
        let v = full(&env, t);
        assert_eq!((v.status, v.revealed_secret, v.settled_at), (2, s.u_b, 0));
        // Settle publicly to Bob; the deployer fee is paid only on Claimed.
        let fee = t.fee(b);
        let dfr = b.deployer_fee_recipient();
        let (bob0, dfr0, fp0) = (env.lamports(&t.bob), env.lamports(&dfr), env.lamports(&key(seed::FEE_PAYER)));
        let vault0 = env.lamports(&t.vault());
        let state_rent = env.lamports(&t.state());
        env.send(&[pex::secp_settle_public(t, &t.bob, &t.bob, &dfr, fee > 0, &key(seed::FEE_PAYER))])
            .unwrap_or_else(|f| panic!("{b:?}: settle_public {:?}\n{}", f.err, f.logs.join("\n")));
        let fee_paid = fee > 0 && dfr0 + fee >= env.rent0;
        assert_eq!(env.lamports(&t.bob) - bob0, t.payout, "{b:?}: winner gets payout");
        assert_eq!(env.lamports(&dfr) - dfr0, if fee_paid { fee } else { 0 });
        assert_eq!(env.lamports(&key(seed::FEE_PAYER)) - fp0, vault0 - t.payout - if fee_paid { fee } else { 0 });
        assert_eq!(env.lamports(&t.vault()), 0, "zero-dust vault");
        // 448 -> 312 B; the excess rent stays in escrow_state (SECP-D1).
        assert_eq!(env.data(&t.state()).len(), pex::SECP_SETTLED_LEN);
        assert_eq!(env.lamports(&t.state()), state_rent);
        check_recovery(&env, &s, true);
        // Early close needs both signatures; after the retention anyone may close to Alice.
        env.expect_custom(&[pex::secp_close_settled(t, true, false)], serr::RETENTION_ACTIVE, "early, one signer");
        let settled_at = SecpSettledView::parse(&env.data(&t.state())).settled_at;
        env.warp(settled_at + pex::RETENTION_S);
        let a0 = env.lamports(&t.alice);
        env.send(&[pex::secp_close_settled(t, false, false)]).expect("close after retention");
        assert_eq!(env.lamports(&t.alice) - a0, state_rent, "all state rent (incl. the shrink excess) to Alice");
        assert_eq!(env.lamports(&t.state()), 0);
        println!("{b:?}: claim path OK (fund {fund_cu} CU, claim {} CU, fee paid {fee_paid})", c.cu);
    }
}

#[test]
fn refund_windows_settle_to_pool_on_every_build() {
    for b in FeeBuild::ALL {
        let mut env = pex::env(b);
        let s = secp_swap(0);
        let t = &s.terms;
        open_shielded(&mut env, &s, "sfund0");
        env.warp(t.t0 + 5);
        env.send(&[pex::secp_set_ready(t, false)]).expect("set_ready");
        let tcd = full(&env, t).t_claim_deadline;
        // Disjoint windows: refund(u_a) at tcd - 1 is closed; claim at tcd is closed.
        env.set_time(tcd - 1);
        env.expect_custom(&[pex::secp_refund(t, Some(&s.u_a))], serr::WINDOW_CLOSED, "refund before tcd");
        env.warp(tcd);
        env.expect_custom(&[pex::secp_claim(t, &s.u_b)], serr::WINDOW_CLOSED, "claim at tcd");
        env.expect_custom(&[pex::secp_refund(t, Some(&s.u_b))], serr::SCALAR_MISMATCH, "wrong share");
        let r = env.send(&[pex::secp_refund(t, Some(&s.u_a))]).expect("refund");
        assert!(r.cu <= REVEAL_CU, "refund {} CU", r.cu);
        assert_eq!(full(&env, t).revealed_secret, s.u_a);
        // Alice settles into the pool: public_in = payout + fee (no fee on Refunded).
        let p = pex_proof(match b {
            FeeBuild::Bps0 => "ssettle0",
            FeeBuild::Bps5 => "ssettle0_f5",
            FeeBuild::Bps200 => "ssettle0_f200",
        });
        let dfr = b.deployer_fee_recipient();
        let (pv0, dfr0) = (env.lamports(&pool::pool_vault()), env.lamports(&dfr));
        let st = env
            .send(&[pex::secp_settle_to_pool(t, &t.alice, &dfr, false, &key(seed::FEE_PAYER), p, &key(seed::RELAYER))])
            .unwrap_or_else(|f| panic!("{b:?}: settle_to_pool {:?}\n{}", f.err, f.logs.join("\n")));
        assert!(st.cu <= POOL_CU, "{b:?}: settle_to_pool {} CU", st.cu);
        assert_eq!(env.lamports(&pool::pool_vault()) - pv0, t.payout + t.fee(b));
        assert_eq!(env.lamports(&dfr), dfr0, "no deployer fee on Refunded");
        assert_eq!(env.lamports(&t.vault()), 0);
        check_recovery(&env, &s, false);
        println!("{b:?}: refund path OK (refund {} CU, settle_to_pool {} CU)", r.cu, st.cu);
    }
}

#[test]
fn secretless_refund_after_cltv_margin_and_cancel() {
    let mut env = pex::env(FeeBuild::Bps5);
    let s = secp_swap(0);
    let t = &s.terms;
    env.send(&[pex::secp_open_public(&key(seed::PAYER), t)]).expect("open_swap_public");
    let at = t.t_target_refund + pex::SECRETLESS_MARGIN_S;
    env.warp(at - 1);
    env.expect_custom(&[pex::secp_refund(t, None)], serr::WINDOW_CLOSED, "secretless 1 s early");
    env.warp(at);
    env.send(&[pex::secp_refund(t, None)]).expect("secretless refund");
    let v = full(&env, t);
    assert_eq!((v.status, v.revealed_secret), (3, [0; 32]));
    env.expect_custom(&[pex::secp_cancel(t)], serr::WRONG_STATUS, "cancel after refund");
    let w0 = env.lamports(&key(seed::WALLET));
    env.send(&[pex::secp_settle_public(
        t,
        &t.alice,
        &key(seed::WALLET),
        &FeeBuild::Bps5.deployer_fee_recipient(),
        false,
        &key(seed::FEE_PAYER),
    )])
    .expect("settle refunded");
    assert_eq!(env.lamports(&key(seed::WALLET)) - w0, t.payout + t.fee(FeeBuild::Bps5));
    check_recovery(&env, &s, false);
    assert_eq!(SecpSettledView::parse(&env.data(&t.state())).revealed_secret, [0; 32]);
    // Opening after t0 is a window-guard violation (open_ts < t0).
    let t1 = secp_swap(1).terms;
    env.expect_custom(&[pex::secp_open_public(&key(seed::PAYER), &t1)], serr::WINDOW_GUARD, "open after t0");
}

#[test]
fn stipend_cancel_and_open_guards() {
    let mut env = pex::env(FeeBuild::Bps200);
    let s1 = secp_swap(1);
    let t1 = &s1.terms;
    open_shielded(&mut env, &s1, "sfund1");
    env.warp(t1.t0 + 1);
    // Bob holds 0 lamports; the stipend (rent_min(0)) is disbursed and requires bob writable.
    env.expect_custom(&[pex::secp_set_ready(t1, false)], serr::ACCOUNT_NOT_WRITABLE, "bob read-only");
    let bob0 = env.lamports(&t1.bob);
    env.send(&[pex::secp_set_ready(t1, true)]).expect("set_ready with stipend");
    assert_eq!(env.lamports(&t1.bob) - bob0, RENT_MIN_0);
    assert_eq!(full(&env, t1).flags & 1, 1, "STIPEND_DISBURSED");
    env.send(&[pex::secp_cancel(t1)]).expect("cancel_mutual");
    let a0 = env.lamports(&key(seed::WALLET));
    env.send(&[pex::secp_settle_public(
        t1,
        &t1.alice,
        &key(seed::WALLET),
        &FeeBuild::Bps200.deployer_fee_recipient(),
        false,
        &key(seed::FEE_PAYER),
    )])
    .expect("settle cancelled");
    assert_eq!(
        env.lamports(&key(seed::WALLET)) - a0,
        t1.payout + t1.fee(FeeBuild::Bps200),
        "stipend already disbursed"
    );
    assert_eq!(SecpSettledView::parse(&env.data(&t1.state())).status, 5);
    // Open-time guards (open_swap_public, before t0 of a fresh swap).
    let mut env = pex::env(FeeBuild::Bps0);
    let base = secp_swap(0).terms;
    let guard = |env: &mut Env, t: SecpTerms, code: u32, label: &str| {
        env.expect_custom(&[pex::secp_open_public(&key(seed::PAYER), &t)], code, label);
    };
    guard(
        &mut env,
        SecpTerms { t_target_refund: u32::MAX as i64 + 1, ..base.clone() },
        serr::WINDOW_GUARD,
        "t_target_refund > u32::MAX",
    );
    guard(&mut env, SecpTerms { t_target_refund: base.t_target_refund - 1, ..base.clone() }, serr::WINDOW_GUARD, "gap");
    guard(
        &mut env,
        SecpTerms { payout: RENT_MIN_0 - 1, ..base.clone() },
        serr::PAYOUT_BELOW_RENT,
        "payout < rent_min(0)",
    );
    guard(
        &mut env,
        SecpTerms { stipend: RENT_MIN_0 - 1, ..base.clone() },
        serr::STIPEND_BELOW_RENT,
        "sub-rent stipend",
    );
    guard(
        &mut env,
        SecpTerms {
            u_b: {
                let mut u = base.u_a;
                u[0] ^= 1;
                u
            },
            ..base.clone()
        },
        serr::ROGUE_KEY,
        "U_b = -U_a",
    );
    guard(
        &mut env,
        SecpTerms {
            u_a: {
                let mut u = base.u_a;
                u[0] = 4;
                u
            },
            ..base.clone()
        },
        serr::BAD_POINT,
        "0x04 prefix",
    );
    guard(
        &mut env,
        SecpTerms { bob_refund_xonly: base.u_b[1..].try_into().unwrap(), ..base.clone() },
        serr::BAD_REFUND_KEY,
        "refund key = U_b",
    );
    guard(
        &mut env,
        SecpTerms { tag: *b"bitcoinBTC\0\0\0\0\0\0", ..base.clone() },
        serr::BAD_ASSET_TAG,
        "tag without ':'",
    );
    guard(&mut env, SecpTerms { network_id: [0; 32], ..base.clone() }, serr::BAD_TERMS, "zero network id");
    // 0x04 (punish) is unconditionally rejected.
    env.expect_custom(
        &[Instruction { program_id: pex::secp_id(), accounts: vec![], data: vec![0x04] }],
        serr::INVALID_INSTRUCTION_DATA,
        "punish",
    );
    // The 5-byte CScriptNum range opens too (t_target_refund >= 2^31).
    let hi = SecpTerms { t_target_refund: 0x8000_0000 + 7, ..base.clone() };
    env.send(&[pex::secp_open_public(&key(seed::PAYER), &hi)]).expect("t_target_refund >= 2^31");
    assert_eq!(pex::cscriptnum_push(hi.t_target_refund).len(), 6);
    let _ = LAMPORTS_PER_SOL;
}

/// Live `sol_secp256k1_recover` coverage through `claim`: shares whose
/// `sig_s = u * G_x mod N` needs `v = 0` and `v = 1`, with odd-y and even-y
/// `U_b`, on swaps opened publicly (no proof needed).
#[test]
fn live_claims_cover_low_s_v0_v1_and_y_parity() {
    let gx = scalar(&hex32("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    let half = hex32("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0");
    let mut seen = [[false; 2]; 2];
    let mut max_cu = 0;
    let mut env = pex::env(FeeBuild::Bps0);
    let mut i = 0u8;
    while seen.iter().flatten().any(|x| !x) && i < 64 {
        i += 1;
        let mut s = secp_swap(0);
        let u_b = scalar_bytes(&scalar(&[i; 32]));
        s.u_b = u_b;
        s.terms.u_b = compressed(&scalar(&u_b));
        s.terms.alice_salt = [i; 16];
        let sig_s = scalar_bytes(&(scalar(&u_b) * gx));
        let v = (sig_s > half) as usize;
        let odd = (s.terms.u_b[0] & 1) as usize;
        if seen[v][odd] {
            continue;
        }
        let t = &s.terms;
        env.set_time(t.t0 - 100);
        env.send(&[pex::secp_open_public(&key(seed::PAYER), t)]).expect("open");
        env.set_time(t.t0 + 1);
        env.send(&[pex::secp_set_ready(t, false)]).expect("set_ready");
        let c = env.send(&[pex::secp_claim(t, &u_b)]).expect("claim");
        max_cu = max_cu.max(c.cu);
        seen[v][odd] = true;
        println!("claim with v = {v}, y_odd = {odd}: {} CU", c.cu);
    }
    assert!(seen.iter().flatten().all(|x| *x), "coverage {seen:?}");
    assert!(max_cu <= REVEAL_CU);
}

/// The harness Taproot re-implementation agrees with the spec vectors.
#[test]
fn harness_taproot_matches_spec_vectors() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/escrow_secp256k1_v2_vectors.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    for s in v["swaps"].as_array().unwrap() {
        let k = &s["key_handover"];
        let h = |x: &str| hex32(k[x].as_str().unwrap());
        let ua = compressed(&scalar(&h("u_a_hex")));
        let ub = compressed(&scalar(&h("u_b_hex")));
        let t_ref = k["t_target_refund"].as_i64().unwrap();
        let out = output_key(&ua, &ub, &h("terms_hash_hex"), t_ref, &h("bob_refund_xonly_hex"));
        assert_eq!(out, h("output_key_xonly_hex"));
        let d = spend_key(&h("u_a_hex"), &h("u_b_hex"), &h("terms_hash_hex"), t_ref, &h("bob_refund_xonly_hex"));
        assert_eq!(d, h("d_q_hex"));
    }
}
