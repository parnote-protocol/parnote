// SPDX-License-Identifier: MIT OR Apache-2.0
//! Exhaustive and boundary checks of `state::deployer_fee` (`BOND.md`
//! Section 4, ADR-003), the companion of the Kani harnesses.
//!
//! `deployer_fee(p, bps) = floor(p * bps / 10_000)` is computed in `u128`.
//! Writing `p = 10_000 * q + r` with `0 <= r < 10_000` gives exactly
//! `deployer_fee(p, bps) = q * bps + floor(r * bps / 10_000)`, so the function
//! is determined by its values on `r in 0..10_000` (checked exhaustively for
//! every `bps in 0..=200` below) plus the linear term `q * bps`, which is
//! checked at the boundary quotients `0`, `1`, `2`, `u32::MAX` and
//! `u64::MAX / 10_000`. The bond Kani fee harness stubs this function (its 128-bit
//! division is out of reach for CBMC); the division-free cases are
//! proven symbolically.

use parnote_bond::{cluster::MIN_BOND_LAMPORTS, state::deployer_fee};

const MAX_BPS: u16 = 200;

#[test]
fn deployer_fee_grid_stub_matches_real_deployer_fee() {
    let k_max = u64::MAX / MIN_BOND_LAMPORTS;
    let mut ks = vec![
        1u64,
        2,
        3,
        10,
        20,
        123,
        u16::MAX as u64 - 1,
        u16::MAX as u64,
        u16::MAX as u64 + 1,
        u32::MAX as u64,
        k_max - 2,
        k_max - 1,
        k_max,
    ];
    for k in 1u64..=1_024 {
        ks.push(k);
    }
    for bps in 0..=MAX_BPS {
        for &k in &ks {
            let bonded = k.checked_mul(MIN_BOND_LAMPORTS).expect("k * MIN_BOND_LAMPORTS fits in u64");
            let stub = (bonded / MIN_BOND_LAMPORTS) * 5_000 * bps as u64;
            let real = deployer_fee(bonded, bps);
            assert_eq!(stub, real, "grid stub mismatch: k={k}, bonded={bonded}, bps={bps}");
            assert!(stub <= bonded / 50, "grid stub 2% bound: k={k}, bps={bps}");
        }
    }
}

#[test]
fn deployer_fee_is_exact_on_every_residue_and_bps() {
    // 201 x 20,000 = 4,020,000 pairs: every bps of the ADR-003 range, two full
    // residue periods.
    for bps in 0..=MAX_BPS {
        for r in 0..20_000u64 {
            let fee = deployer_fee(r, bps);
            assert_eq!(fee, r * bps as u64 / 10_000, "exhaustive fee mismatch: payout {r}, bps {bps}");
            assert!(fee <= r / 50, "exhaustive 2% bound: payout {r}, bps {bps}");
        }
    }
}

#[test]
fn deployer_fee_is_linear_in_the_quotient_at_every_boundary() {
    let r_max = u64::MAX % 10_000;
    let quotients = [0u64, 1, 2, u32::MAX as u64, u64::MAX / 10_000];
    for bps in 0..=MAX_BPS {
        for q in quotients {
            // Every residue for which 10_000 * q + r still fits in u64.
            let r_end = if q == u64::MAX / 10_000 { r_max } else { 9_999 };
            let mut prev: Option<u64> = None;
            for r in 0..=r_end {
                let p = 10_000 * q + r;
                let fee = deployer_fee(p, bps);
                let wide = p as u128 * bps as u128 / 10_000;
                // No u128 -> u64 truncation: the exact quotient fits.
                assert!(wide <= u64::MAX as u128, "fee truncation: payout {p}, bps {bps}");
                assert_eq!(fee as u128, wide, "fee formula: payout {p}, bps {bps}");
                // Exact Euclidean linearity.
                assert_eq!(fee, q * bps as u64 + r * bps as u64 / 10_000, "fee linearity: payout {p}, bps {bps}");
                assert!(fee <= p / 50, "fee 2% bound: payout {p}, bps {bps}");
                // Step monotonicity, including across the quotient boundary below.
                if let Some(f) = prev {
                    assert!(fee >= f, "fee monotonicity: payout {p}, bps {bps}");
                }
                prev = Some(fee);
            }
            // Across the boundary into the next quotient (when it exists).
            if q < u64::MAX / 10_000 {
                let last = deployer_fee(10_000 * q + 9_999, bps);
                let next = deployer_fee(10_000 * (q + 1), bps);
                assert!(next >= last, "fee monotonicity across q = {q}, bps {bps}");
                assert_eq!(next, (q + 1) * bps as u64, "fee at a multiple of 10_000: q = {}, bps {bps}", q + 1);
            }
        }
    }
    // The largest payout at the largest fee.
    assert_eq!(deployer_fee(u64::MAX, MAX_BPS), (u64::MAX as u128 * 200 / 10_000) as u64);
    assert_eq!(deployer_fee(u64::MAX, 0), 0);
}
