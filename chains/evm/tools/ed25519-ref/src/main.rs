// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Reference Ed25519 helper for chains/evm, built on curve25519-dalek.
//
// It is the independent second implementation behind two gates:
//   1. tools/gen_ed25519_table.py compares its pure-Python comb table and
//      derived self-test points byte for byte with `table` and `affine`.
//   2. The Foundry differential tests call the `ffi-*` commands through
//      `vm.ffi` and compare `mulBaseEq` / `pointCheck` with dalek.
//
// All group arithmetic (scalar multiplication, point addition, torsion
// points) is done by curve25519-dalek. Affine coordinates are recovered from
// dalek's compressed encoding with the RFC 8032 Section 5.1.3 decoder below
// (num-bigint), so every output point is dalek's point.
//
// Commands (all integers are big-endian hex without 0x unless stated):
//   table                       -> 12_288-byte comb table as hex
//   affine <s>                  -> "<x> <y>" of (s mod L) * B
//   ffi-mulbase <seed> <n>      -> 0x abi(uint256[]) records [s, x, y, expected]
//   ffi-pointcheck <seed> <n>   -> 0x abi(uint256[]) records [x, y, qx, qy, expected]
//   ffi-point <s>               -> 0x abi(uint256[]) [x, y, qx, qy, expected] for (s mod L) * B
//   ffi-torsion                 -> 0x abi(uint256[]) records [x, y] of the 8 torsion points

use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use num_bigint::BigUint;
use std::env;
use std::process::ExitCode;

fn big(hex: &str) -> BigUint {
    BigUint::parse_bytes(hex.trim_start_matches("0x").as_bytes(), 16).expect("hex integer")
}

fn p() -> BigUint {
    (BigUint::from(1u8) << 255u32) - BigUint::from(19u8)
}

fn l() -> BigUint {
    big("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")
}

fn d() -> BigUint {
    big("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3")
}

fn sub_mod(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    ((a % m) + m - (b % m)) % m
}

fn inv(a: &BigUint, m: &BigUint) -> BigUint {
    a.modpow(&(m - BigUint::from(2u8)), m)
}

/// RFC 8032 Section 5.1.3 decoding of a canonical compressed point to affine (x, y).
fn affine(pt: &EdwardsPoint) -> (BigUint, BigUint) {
    let enc = pt.compress().to_bytes();
    let n = BigUint::from_bytes_le(&enc);
    let pm = p();
    let one = BigUint::from(1u8);
    let sign = ((&n >> 255u32) & &one) == one;
    let y = &n & ((&one << 255u32) - &one);
    assert!(y < pm, "non-canonical y from dalek");
    let yy = (&y * &y) % &pm;
    let num = sub_mod(&yy, &one, &pm);
    let den = ((d() * &yy) + &one) % &pm;
    let xx = (num * inv(&den, &pm)) % &pm;
    let exp = (&pm + BigUint::from(3u8)) >> 3u32;
    let mut x = xx.modpow(&exp, &pm);
    if (&x * &x) % &pm != xx {
        let sqrt_m1 = BigUint::from(2u8).modpow(&((&pm - &one) >> 2u32), &pm);
        x = (x * sqrt_m1) % &pm;
    }
    assert!((&x * &x) % &pm == xx, "no square root");
    let zero = BigUint::from(0u8);
    assert!(!(x == zero && sign), "-0 encoding from dalek");
    if ((&x & &one) == one) != sign {
        x = &pm - x;
    }
    (x % &pm, y)
}

fn scalar_of(s: &BigUint) -> Scalar {
    let mut le = s.to_bytes_le();
    le.resize(32, 0);
    let mut b = [0u8; 32];
    b.copy_from_slice(&le[..32]);
    Scalar::from_bytes_mod_order(b)
}

fn word(x: &BigUint) -> String {
    format!("{:0>64}", x.to_str_radix(16))
}

fn abi_array(words: &[BigUint]) -> String {
    let mut out = String::from("0x");
    out.push_str(&word(&BigUint::from(32u8)));
    out.push_str(&word(&BigUint::from(words.len())));
    for w in words {
        assert!(w.bits() <= 256, "word overflow");
        out.push_str(&word(w));
    }
    out
}

/// splitmix64, deterministic per seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn u256(&mut self) -> BigUint {
        let mut b = [0u8; 32];
        for c in b.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_le_bytes());
        }
        BigUint::from_bytes_le(&b)
    }
    fn below(&mut self, m: &BigUint) -> BigUint {
        self.u256() % m
    }
}

/// 8^-1 mod L (the cofactor witness scalar ED_INV8_L).
fn inv8() -> Scalar {
    Scalar::from(8u64).invert()
}

/// Comb table entry e(j, m) of 04-SPEC Section 5.5, as an integer.
fn comb_scalar(j: u32, m: u32) -> BigUint {
    let mut pos = BigUint::from(1u8) << 114u32;
    let mut neg = BigUint::from(0u8);
    for t in 0..6u32 {
        let w = BigUint::from(1u8) << (19 * t);
        if (m >> t) & 1 == 1 {
            pos += w;
        } else {
            neg += w;
        }
    }
    (pos - neg) << (133 * j)
}

fn cmd_table() -> String {
    let pm = p();
    let k2d = (BigUint::from(2u8) * d()) % &pm;
    let mut out = String::new();
    for j in 0..2u32 {
        for m in 0..64u32 {
            let e = comb_scalar(j, m);
            assert!(e < l());
            let pt = ED25519_BASEPOINT_POINT * scalar_of(&e);
            let (x, y) = affine(&pt);
            let ypx = (&y + &x) % &pm;
            let ymx = sub_mod(&y, &x, &pm);
            let t2d = (&k2d * &x % &pm) * &y % &pm;
            for v in [ypx, ymx, t2d] {
                out.push_str(&word(&v));
            }
        }
    }
    out
}

fn mulbase_record(s: &BigUint, out: &mut Vec<BigUint>) {
    let pt = ED25519_BASEPOINT_POINT * scalar_of(s);
    let expected = *s != BigUint::from(0u8) && *s < l();
    let (x, y) = affine(&pt);
    out.push(s.clone());
    out.push(x);
    out.push(y);
    out.push(BigUint::from(expected as u8));
}

fn cmd_ffi_mulbase(seed: u64, n: usize) -> String {
    let lm = l();
    let one = BigUint::from(1u8);
    let mut v = Vec::new();
    let bound: Vec<BigUint> = vec![
        BigUint::from(0u8),
        one.clone(),
        BigUint::from(2u8),
        &lm - BigUint::from(2u8),
        &lm - &one,
        lm.clone(),
        &lm + &one,
        &one << 252u32,
        &one << 253u32,
        (&one << 256u32) - &one,
        BigUint::from(3u8),
        (&lm - &one) >> 1u32,
        (&lm + &one) >> 1u32,
        (&one << 252u32) - &one,
        &lm << 1u32,
    ];
    for s in &bound {
        mulbase_record(s, &mut v);
    }
    let mut r = Rng(seed);
    for i in 0..n {
        let s = match i % 5 {
            0 | 1 => r.below(&lm),
            2 => r.u256(),
            3 => {
                let sh = r.next() % 64;
                BigUint::from(r.next() >> sh)
            }
            _ => &lm - BigUint::from(r.next() % 1_000_000 + 1),
        };
        mulbase_record(&s, &mut v);
    }
    abi_array(&v)
}

fn push_pc(v: &mut Vec<BigUint>, p: &EdwardsPoint, q: &EdwardsPoint, expected: bool) {
    let (x, y) = affine(p);
    let (qx, qy) = affine(q);
    v.extend([x, y, qx, qy, BigUint::from(expected as u8)]);
}

fn cmd_ffi_pointcheck(seed: u64, n: usize) -> String {
    let i8 = inv8();
    let lm = l();
    let pm = p();
    let one = BigUint::from(1u8);
    let zero = BigUint::from(0u8);
    let mut r = Rng(seed);
    let mut v: Vec<BigUint> = Vec::new();
    // The identity and all 8 torsion points, with themselves and with B as witness: always rejected.
    for t in EIGHT_TORSION.iter() {
        push_pc(&mut v, t, t, false);
        push_pc(&mut v, t, &ED25519_BASEPOINT_POINT, false);
    }
    let id = EdwardsPoint::identity();
    push_pc(&mut v, &id, &id, false);
    for _ in 0..n {
        let s = r.below(&lm);
        if s == zero {
            continue;
        }
        let pt = ED25519_BASEPOINT_POINT * scalar_of(&s);
        let q = pt * i8;
        // Honest witness, and Q + T for a random T in E[8].
        push_pc(&mut v, &pt, &q, true);
        let ti = (r.next() % 8) as usize;
        push_pc(&mut v, &pt, &(q + EIGHT_TORSION[ti]), true);
        // Mixed-order point P + T (T != O) with the natural witnesses: rejected.
        let tm = 1 + (r.next() % 7) as usize;
        let mixed = pt + EIGHT_TORSION[tm];
        push_pc(&mut v, &mixed, &q, false);
        push_pc(&mut v, &mixed, &(mixed * i8), false);
        // Wrong witnesses: Q of another point, Q = P, and the negated point.
        let other = ED25519_BASEPOINT_POINT * scalar_of(&r.below(&lm));
        push_pc(&mut v, &pt, &(other * i8), false);
        push_pc(&mut v, &pt, &pt, false);
        push_pc(&mut v, &(-pt), &q, false);
        let (x, y) = affine(&pt);
        let (qx, qy) = affine(&q);
        // Non-canonical x + P and qx + P (both fit a word): rejected.
        v.extend([&x + &pm, y.clone(), qx.clone(), qy.clone(), zero.clone()]);
        v.extend([x.clone(), y.clone(), &qx + &pm, qy.clone(), zero.clone()]);
        // Off-curve P (y + 1) and off-curve Q (qy + 1): rejected.
        v.extend([x.clone(), (&y + &one) % &pm, qx.clone(), qy.clone(), zero.clone()]);
        v.extend([x, y, qx, (qy + &one) % &pm, zero.clone()]);
    }
    abi_array(&v)
}

fn cmd_ffi_point(s: &BigUint) -> String {
    let sr = s % l();
    let pt = ED25519_BASEPOINT_POINT * scalar_of(&sr);
    let q = pt * inv8();
    let (x, y) = affine(&pt);
    let (qx, qy) = affine(&q);
    let ok = sr != BigUint::from(0u8);
    abi_array(&[x, y, qx, qy, BigUint::from(ok as u8)])
}

fn cmd_ffi_torsion() -> String {
    let mut v = Vec::new();
    for t in EIGHT_TORSION.iter() {
        let (x, y) = affine(t);
        v.push(x);
        v.push(y);
    }
    abi_array(&v)
}

fn main() -> ExitCode {
    let a: Vec<String> = env::args().collect();
    let arg = |i: usize| a.get(i).cloned().unwrap_or_default();
    let out = match a.get(1).map(String::as_str).unwrap_or("") {
        "table" => cmd_table(),
        "affine" => {
            let pt = ED25519_BASEPOINT_POINT * scalar_of(&(big(&arg(2)) % l()));
            let (x, y) = affine(&pt);
            format!("{} {}", word(&x), word(&y))
        }
        "ffi-mulbase" => cmd_ffi_mulbase(arg(2).parse().expect("seed"), arg(3).parse().expect("n")),
        "ffi-pointcheck" => cmd_ffi_pointcheck(arg(2).parse().expect("seed"), arg(3).parse().expect("n")),
        "ffi-point" => cmd_ffi_point(&big(&arg(2))),
        "ffi-torsion" => cmd_ffi_torsion(),
        _ => {
            eprintln!("usage: ed25519-ref table | affine <s> | ffi-mulbase <seed> <n> | ffi-pointcheck <seed> <n> | ffi-point <s> | ffi-torsion");
            return ExitCode::from(2);
        }
    };
    print!("{out}");
    ExitCode::SUCCESS
}
