// SPDX-License-Identifier: MIT OR Apache-2.0
//! Differential property test of `curve.rs` against `k256 0.14` over more than
//! 100,000 random and boundary scalars (the companion of the Kani harness
//! `kani_secp_mul_mod_n_compositional`).

mod common;

use common::*;
use parnote_escrow_secp256k1::curve::*;

#[test]
fn mul_mod_n_and_mul_base_eq_match_k256() {
    let n_minus = |k: u64| be_from_limbs(&sub_256(&N_LIMBS, &[k, 0, 0, 0]));
    let mut boundary: Vec<[u8; 32]> =
        vec![[0u8; 32], [0xff; 32], N_BE, n_minus(1), n_minus(2), HALF_N_BE, G_X_BE, P_BE];
    for k in [1u32, 31, 32, 63, 64, 65, 127, 128, 129, 191, 192, 193, 255] {
        let mut v = [0u8; 32];
        v[31 - (k / 8) as usize] = 1 << (k % 8);
        let l = limbs_from_be(&v);
        boundary.push(v);
        boundary.push(be_from_limbs(&sub_256(&l, &[1, 0, 0, 0])));
        boundary.push(be_from_limbs(&sub_256(&l, &[u64::MAX, u64::MAX, u64::MAX, u64::MAX]))); // 2^k + 1
    }
    let mut products = 0u64;
    for a in &boundary {
        for b in &boundary {
            let got = be_from_limbs(&mul_mod_n(&limbs_from_be(a), &limbs_from_be(b)).unwrap());
            assert_eq!(got, sbytes(&(red(a) * red(b))), "a = {} b = {}", to_hex(a), to_hex(b));
            products += 1;
        }
    }
    let mut rng = Rng(0x5eed_0000_c0de_0001);
    for _ in 0..120_000 {
        let a = rng.bytes32();
        let b = rng.bytes32();
        assert_eq!(
            be_from_limbs(&mul_mod_n(&limbs_from_be(&a), &limbs_from_be(&b)).unwrap()),
            sbytes(&(red(&a) * red(&b)))
        );
        assert_eq!(sig_s_for(&a).unwrap(), sbytes(&(red(&a) * red(&G_X_BE))));
        products += 2;
    }
    // mul_base_eq on the host recover path (k256 0.14 via solana-secp256k1-recover).
    let mut checked = 0;
    for i in 0..3_000u64 {
        let u = if i < boundary.len() as u64 { boundary[i as usize] } else { rng.bytes32() };
        if !scalar_is_canonical(&u) {
            assert!(!mul_base_eq(&SyscallSecp, &u, &point(&red(&G_X_BE)).0));
            continue;
        }
        let (c, _) = point(&red(&u));
        assert!(mul_base_eq(&SyscallSecp, &u, &c));
        let mut f = c;
        f[0] ^= 1;
        assert!(!mul_base_eq(&SyscallSecp, &u, &f));
        checked += 1;
    }
    println!("curve_k256: {products} mul_mod_n products and {checked} mul_base_eq keys match k256 0.14");
    assert!(products >= 100_000);
}
