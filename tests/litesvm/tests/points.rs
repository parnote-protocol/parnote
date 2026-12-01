// SPDX-License-Identifier: MIT OR Apache-2.0
//! Torsion, `-0`, rogue-key and scalar matrix (`ESCROW_ED25519.md` Sections 4.1
//! to 4.3, E-5 and E-6) on the compiled escrow ELF: every point of the frozen
//! `ed25519_point_check` vectors in each of the four key positions of both
//! `open_swap_public` and `create_swap`, mixed-order points `s * G + T` for all
//! seven non-trivial `E[8]` points, the rogue-key cancellations, and the
//! revealed-scalar matrix of `claim(s_b)` and `refund(s_a)`.

use parnote_litesvm_tests::{
    codes::escrow as e,
    consts::{FeeBuild, NOW0, S_A, S_A_SECRET, S_B, S_B_SECRET, key, seed},
    curve::{self, L_LE},
    escrow::{self, CLAIMED, REFUNDED, Terms, fixture_swap},
    hex32,
    svm::{Env, Opts},
};

/// A fresh swap (distinct PDAs per `salt`) with the given four keys.
fn terms(salt: u16, keys: [[u8; 32]; 4]) -> Terms {
    let mut t = fixture_swap(0);
    t.alice_salt[..2].copy_from_slice(&salt.to_le_bytes());
    [t.s_a, t.s_b, t.u_a, t.u_b] = keys;
    t
}

fn std_keys() -> [[u8; 32]; 4] {
    let t = fixture_swap(0);
    [t.s_a, t.s_b, t.u_a, t.u_b]
}

/// Expected on-chain verdict for a key set under Sections 4.1 and 4.2.
fn verdict(keys: &[[u8; 32]; 4]) -> Option<u32> {
    if !keys.iter().all(curve::point_check) {
        return Some(e::BAD_POINT);
    }
    let (sa, sb) = (keys[0], keys[1]);
    if sa == sb || sa == curve::neg(&sb) || curve::add(&sa, &sb) == curve::identity() {
        return Some(e::ROGUE_KEY);
    }
    None
}

#[test]
fn point_vectors_and_torsion_matrix_on_open_and_create() {
    let mut env = Env::fresh(FeeBuild::Bps0, Opts::default());
    env.cu_limit = Some(200_000);
    let payer = key(seed::PAYER);
    let vectors = curve::point_vectors();
    assert_eq!(vectors.len(), 42, "the 42 frozen ed25519_point_check vectors");
    // The independent check agrees with every frozen verdict.
    for v in &vectors {
        assert_eq!(curve::point_check(&v.point), v.accept, "{}", v.id);
    }
    // All 7 non-trivial E[8] points and the mixed-order points s*G + T.
    let torsion = curve::torsion_points();
    assert_eq!(torsion[0], curve::identity());
    let mut extra: Vec<(String, [u8; 32])> = Vec::new();
    for (i, t) in torsion.iter().enumerate() {
        extra.push((format!("E[8][{i}]"), *t));
        if i > 0 {
            extra.push((format!("S_a + E[8][{i}]"), curve::add(&hex32(S_A), t)));
        }
    }
    for (label, p) in &extra {
        assert!(!curve::point_check(p), "{label} must be rejected");
    }
    let mut points: Vec<(String, [u8; 32], bool)> = vectors.iter().map(|v| (v.id.clone(), v.point, v.accept)).collect();
    points.extend(extra.into_iter().map(|(l, p)| (l, p, false)));

    let (mut rejected, mut accepted, mut salt) = (0, 0, 0u16);
    for (label, p, accept) in &points {
        for pos in 0..4 {
            let mut keys = std_keys();
            keys[pos] = *p;
            let want = verdict(&keys);
            for public in [true, false] {
                salt += 1;
                let t = terms(salt, keys);
                let ix = if public { escrow::open_public(&payer, &t) } else { escrow::create(&payer, &t) };
                let what = format!("{} {label} at key {pos}", if public { "open_swap_public" } else { "create_swap" });
                match want {
                    Some(code) => {
                        env.expect_custom(&[ix], code, &what);
                        assert!(env.account(&t.state()).is_none(), "{what}: no state");
                        assert_eq!(env.lamports(&t.vault()), 0, "{what}: no vault lamports");
                        rejected += 1;
                    }
                    None => {
                        // verdict() is None only if every key passes point_check, so the point is accepted.
                        assert!(*accept, "{what}: accepted opening of a rejected point");
                        env.send(&[ix]).unwrap_or_else(|f| panic!("{what}: {:?}", f.err));
                        accepted += 1;
                    }
                }
            }
        }
    }
    println!("point matrix: {rejected} rejected, {accepted} accepted openings");
    assert!(rejected >= 8 * 46, "every malformed point in every position, both instructions");
}

#[test]
fn rogue_key_cancellation_on_open_and_create() {
    let mut env = Env::fresh(FeeBuild::Bps0, Opts::default());
    let payer = key(seed::PAYER);
    let (sa, sb) = (hex32(S_A), hex32(S_B));
    let neg_sa = curve::neg(&sa);
    assert_eq!(curve::add(&sa, &neg_sa), curve::identity(), "S_a + (-S_a) == O");
    assert!(curve::point_check(&neg_sa), "-S_a alone passes escrow_point_check");
    let t8 = curve::torsion_points()[1];
    let cases: [(&str, [u8; 32], [u8; 32], u32); 5] = [
        ("S_b == S_a", sa, sa, e::ROGUE_KEY),
        ("S_b == -S_a (S_a + S_b == O)", sa, neg_sa, e::ROGUE_KEY),
        ("S_a == -S_b", curve::neg(&sb), sb, e::ROGUE_KEY),
        ("S_b == -S_a + T (torsioned cancellation)", sa, curve::add(&neg_sa, &t8), e::BAD_POINT),
        ("S_b == S_a + T", sa, curve::add(&sa, &t8), e::BAD_POINT),
    ];
    for (i, (label, a, b, code)) in cases.into_iter().enumerate() {
        let mut keys = std_keys();
        keys[0] = a;
        keys[1] = b;
        for (j, public) in [true, false].into_iter().enumerate() {
            let t = terms(1_000 + (2 * i + j) as u16, keys);
            let ix = if public { escrow::open_public(&payer, &t) } else { escrow::create(&payer, &t) };
            env.expect_custom(&[ix], code, label);
        }
    }
}

fn l() -> [u8; 32] {
    hex32(L_LE)
}

/// The revealed-scalar matrix (Section 4.3): only `1 <= s <= l - 1` with `s * G == S_x`.
fn scalar_cases(secret: &[u8; 32], other: &[u8; 32]) -> Vec<(String, [u8; 32], u32)> {
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut flipped = *secret;
    flipped[0] ^= 1;
    let l_minus = |s: &[u8; 32]| {
        // l - s as a canonical scalar (the negation).
        curve::scalar_add(&[0; 32], &{
            let mut n = l();
            let mut borrow = 0i16;
            for i in 0..32 {
                let d = n[i] as i16 - s[i] as i16 - borrow;
                n[i] = d.rem_euclid(256) as u8;
                borrow = (d < 0) as i16;
            }
            n
        })
    };
    let mut v = vec![
        ("s = 0".to_string(), [0u8; 32], e::BAD_SCALAR),
        ("s = l".into(), l(), e::BAD_SCALAR),
        ("s = l + 1".into(), curve::add_le(&l(), &one), e::BAD_SCALAR),
        ("s = 2^256 - 1".into(), [0xff; 32], e::BAD_SCALAR),
        ("s = secret + l (same residue, non-canonical)".into(), curve::add_le(secret, &l()), e::BAD_SCALAR),
        ("s = the other party's secret".into(), *other, e::SCALAR_MISMATCH),
        ("s = l - secret (negation)".into(), l_minus(secret), e::SCALAR_MISMATCH),
        ("s = secret with bit 0 flipped".into(), flipped, e::SCALAR_MISMATCH),
        ("s = 1".into(), one, e::SCALAR_MISMATCH),
    ];
    // The frozen ed25519_scalar_check vectors.
    for x in curve::vectors()["vectors"].as_array().unwrap().iter().filter(|x| x["family"] == "ed25519_scalar_check") {
        let s = hex32(x["input"]["s_le_hex"].as_str().unwrap());
        let ok = x["expected"]["accept"].as_bool().unwrap();
        assert_eq!(curve::scalar_canonical(&s), ok, "{}", x["id"]);
        v.push((x["id"].as_str().unwrap().to_string(), s, if ok { e::SCALAR_MISMATCH } else { e::BAD_SCALAR }));
    }
    v
}

#[test]
fn revealed_scalar_matrix_on_claim_and_refund() {
    let mut env = Env::fresh(FeeBuild::Bps0, Opts::default());
    let payer = key(seed::PAYER);
    let (sa, sb) = (hex32(S_A_SECRET), hex32(S_B_SECRET));
    assert_eq!(curve::mul_base(&sa), hex32(S_A));
    assert_eq!(curve::mul_base(&sb), hex32(S_B));

    // claim(s_b) in Ready.
    let t = terms(2_000, std_keys());
    env.send(&[escrow::open_public(&payer, &t)]).expect("open");
    env.send(&[escrow::set_ready(&t)]).expect("set_ready");
    for (label, s, code) in scalar_cases(&sb, &sa) {
        env.expect_custom(&[escrow::claim(&t, &s)], code, &format!("claim: {label}"));
    }
    env.send(&[escrow::claim(&t, &sb)]).expect("claim(s_b)");
    assert_eq!(env.data(&t.state())[2], CLAIMED);
    assert_eq!(&env.data(&t.state())[344..376], &sb, "revealed_scalar = s_b");
    env.expect_custom(&[escrow::claim(&t, &sb)], e::WRONG_STATUS, "second claim (terminal, write-once)");

    // refund(s_a) in Open at t0.
    let t = terms(2_001, std_keys());
    env.send(&[escrow::open_public(&payer, &t)]).expect("open");
    env.warp(t.t0);
    for (label, s, code) in scalar_cases(&sa, &sb) {
        env.expect_custom(&[escrow::refund(&t, &s)], code, &format!("refund: {label}"));
    }
    env.send(&[escrow::refund(&t, &sa)]).expect("refund(s_a)");
    assert_eq!(env.data(&t.state())[2], REFUNDED);
    assert_eq!(&env.data(&t.state())[344..376], &sa, "revealed_scalar = s_a");
    env.expect_custom(&[escrow::refund(&t, &sa)], e::WRONG_STATUS, "second refund");
    env.warp(NOW0);
}
