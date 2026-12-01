// SPDX-License-Identifier: MIT OR Apache-2.0
//! Exhaustive check of the TVL ramp (`PROTOCOL_POOL.md` Section 8, P-5) on
//! every second of the 90-day ramp.
//!
//! `math::tvl_cap` reads its arguments only through
//! `elapsed = now_ts as i128 - deploy_ts as i128`. The Kani harness
//! `kani_tvl_ramp_unix_timestamp` proves the two outer branches
//! (`elapsed <= 0`, `elapsed >= 7,776,000`) and net-increase-only enforcement
//! symbolically; this test covers the ramp branch `0 < elapsed < 7,776,000`
//! completely (7,775,999 values), which together is a proof for every
//! `(deploy_ts, now_ts)` pair.

use parnote_pool::math::tvl_cap;

const START: u64 = 100_000_000_000;
const END: u64 = 10_000_000_000_000;
const RAMP: i64 = 7_776_000;

#[test]
fn tvl_cap_ramp_is_exact_bounded_and_monotone_on_every_second() {
    // (END - START) / RAMP = 1_273_148 + 1_152_000 / 7_776_000 = 1_273_148 + 4 / 27 exactly,
    // so floor((END - START) * e / RAMP) = 1_273_148 * e + floor(4 * e / 27).
    assert_eq!((END - START) as u128, 1_273_148u128 * RAMP as u128 + 1_152_000);
    assert_eq!(1_152_000u128 * 27, 4 * RAMP as u128);

    let mut prev = tvl_cap(0, 0);
    assert_eq!(prev, START);
    for e in 1..RAMP {
        let cap = tvl_cap(0, e);
        let spec = START + 1_273_148 * e as u64 + (4 * e as u64) / 27;
        assert_eq!(cap, spec, "elapsed = {e}");
        assert!(cap >= prev && cap < END, "elapsed = {e}");
        prev = cap;
    }
    assert!(prev < END);
    assert_eq!(tvl_cap(0, RAMP), u64::MAX);
    assert_eq!(tvl_cap(0, -1), START);
}

#[test]
fn tvl_cap_depends_only_on_elapsed() {
    let deploys = [i64::MIN, i64::MIN + RAMP, -1_700_000_000, -1, 0, 1, 1_700_000_000, i64::MAX - RAMP, i64::MAX];
    let elapsed = [i64::MIN, -RAMP, -1, 0, 1, 2, 26, 27, 28, RAMP / 2, RAMP - 1, RAMP, RAMP + 1, i64::MAX];
    for d in deploys {
        for e in elapsed {
            let Some(now) = d.checked_add(e) else { continue };
            assert_eq!(tvl_cap(d, now), tvl_cap(0, e), "deploy_ts = {d}, elapsed = {e}");
        }
    }
    // The i128 difference never overflows at the i64 extremes.
    assert_eq!(tvl_cap(i64::MAX, i64::MIN), START);
    assert_eq!(tvl_cap(i64::MIN, i64::MAX), u64::MAX);
}
