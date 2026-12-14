// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic replay of the Phase 5 PEX differential engines (no libFuzzer):
//! hand-written seeds that walk every happy path (the zero-fee bond ELF, and the
//! secp ELFs on all three fee builds), then seeded pseudo-random inputs. Any
//! divergence panics.

use parnote_fuzz_pex::{pex_bond, pex_secp};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24) as u8
    }
}

// Bond action encoders (see `pex_bond::decode`).
fn create() -> Vec<u8> {
    vec![0, 0, 0, 1, 0] // 1 SOL, HOT, onion, assets A
}
fn fund(proof: u8, flags: u8, rcpt: u8) -> Vec<u8> {
    vec![1, proof, flags, rcpt] // rcpt 1 = griefer, 4 = relayer
}
fn close_unfunded() -> Vec<u8> {
    vec![2, 1, 2]
}
fn update_by_hot() -> Vec<u8> {
    vec![3, 0, 1, 1]
}
fn rotate(new_hot: u8) -> Vec<u8> {
    vec![4, 1, new_hot]
}
fn unlock(request: bool) -> Vec<u8> {
    vec![5, if request { 1 } else { 0 }, 1]
}
fn slots_600() -> Vec<u8> {
    vec![8, 0x58, 0x02]
}
fn withdraw_public() -> Vec<u8> {
    vec![6, 1, 1, 2]
}
/// `proof`: 0 = `bdep_a_0`, 1 = `bdep_a_0_fee` (relayer 4 = relayer), 6 = `bdep_a_0` short by the v2.2 5 bps fee.
fn withdraw_to_pool(proof: u8) -> Vec<u8> {
    vec![7, 1, 2, proof, 0, 4]
}
fn donate_vault(amount: u8) -> Vec<u8> {
    vec![9, 1, amount]
}

/// Bond seeds: every transition on the single zero-fee ELF.
pub fn bond_seeds() -> Vec<Vec<u8>> {
    let parts = |p: &[Vec<u8>]| -> Vec<u8> { p.concat() };
    vec![
        parts(&[create(), fund(0, 0, 1), update_by_hot(), unlock(true), slots_600(), withdraw_public()]),
        parts(&[
            create(),
            donate_vault(3),
            fund(0, 0, 1),
            unlock(true),
            unlock(false),
            unlock(true),
            slots_600(),
            withdraw_to_pool(0),
        ]),
        parts(&[
            donate_vault(5),
            create(),
            close_unfunded(),
            create(),
            fund(1, 1, 4),
            unlock(true),
            slots_600(),
            withdraw_public(),
        ]),
        parts(&[create(), rotate(1), rotate(0), fund(0, 0, 1), unlock(true), slots_600(), withdraw_to_pool(1)]),
        // A v2.2 fee-deducted deposit is rejected (InvalidTransactArgs), then the full one lands.
        parts(&[create(), fund(0, 0, 1), unlock(true), slots_600(), withdraw_to_pool(6), withdraw_to_pool(0)]),
    ]
}

/// Secp seeds: open, set_ready, claim / refund / cancel, settle, close.
pub fn secp_seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    for build in 0u8..3 {
        // create, fund(sfund0), warp t0, set_ready, claim(u_b), settle_public(Bob), warp retention, close
        v.push(vec![build, 0, 1, 1, 0, 1, 10, 0, 2, 2, 1, 3, 0, 0, 0, 6, 0, 1, 10, 4, 2, 8, 0, 0]);
        // open_public, warp t0, set_ready, warp tcd, refund(u_a), settle_to_pool(build proof)
        v.push(vec![build, 0, 0, 10, 0, 2, 2, 1, 10, 2, 2, 4, 0, 7, build, 1, 1, 0]);
        // open_public, warp secretless edge, refund(None), settle_public to wallet
        v.push(vec![build, 0, 0, 10, 3, 2, 4, 3, 6, 2, 1]);
        // open_public, cancel, settle to Alice; create twice; close_unfunded after t0
        v.push(vec![build, 0, 0, 5, 6, 1, 0, 0, 1, 9, 10, 0, 3, 9]);
        // open_public, warp t0, set_ready, cluster restart (LastRestartSlot = slot,
        // then = 1) with a lagged Clock, claim(u_b) still succeeds, settle to Bob
        v.push(vec![build, 0, 0, 10, 0, 2, 2, 1, 10, 0x83, 4, 10, 0x83, 6, 3, 0, 0, 0, 6, 0, 1]);
    }
    v
}

#[test]
fn bond_engine_replay() {
    let mut steps = 0;
    for s in bond_seeds() {
        steps += pex_bond::run(&s);
    }
    let mut r = Rng(0x0b0d_5eed_0000_0001);
    for _ in 0..1_500 {
        let n = 8 + r.next() as usize % 120;
        let d: Vec<u8> = (0..n).map(|_| r.next()).collect();
        steps += pex_bond::run(&d);
    }
    let ok = pex_bond::ok_counts();
    println!("bond engine replay: {steps} actions, 0 divergences, successes per kind {ok:?}");
    for k in 0..9 {
        assert!(ok.get(k).copied().unwrap_or(0) > 0, "bond transition kind {k} never succeeded");
    }
}

#[test]
fn secp_engine_replay() {
    let mut steps = 0;
    for s in secp_seeds() {
        steps += pex_secp::run(&s);
    }
    let mut r = Rng(0x5ec0_5eed_0000_0002);
    for _ in 0..1_500 {
        let n = 8 + r.next() as usize % 120;
        let d: Vec<u8> = (0..n).map(|_| r.next()).collect();
        steps += pex_secp::run(&d);
    }
    let ok = pex_secp::ok_counts();
    println!("secp engine replay: {steps} actions, 0 divergences, successes per kind {ok:?}");
    for k in 0..10 {
        assert!(ok.get(k).copied().unwrap_or(0) > 0, "secp transition kind {k} never succeeded");
    }
}

/// Writes the seeds as the libFuzzer starting corpus (`seeds/<target>/`).
#[test]
#[ignore = "rewrites seeds/"]
fn write_seed_corpus() {
    for (dir, seeds) in [("seeds/bond_differential", bond_seeds()), ("seeds/secp_differential", secp_seeds())] {
        let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        std::fs::create_dir_all(&d).unwrap();
        for (i, s) in seeds.iter().enumerate() {
            std::fs::write(d.join(format!("seed-{i:02}")), s).unwrap();
        }
    }
}
