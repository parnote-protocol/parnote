// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic replay of the differential engine on the stable toolchain
//! (no libFuzzer): hand-built seed sequences that drive every instruction into
//! deep states on all three fee builds, then pseudo-random inputs. The seeds are
//! also the initial corpus of the campaign (`write_seed_corpus`).

use parnote_fuzz::{
    engine::proof_index as pi,
    input::{Action as A, Config, encode},
    run,
};

const P: u8 = 0; // signer menu: payer
const F: u8 = 1; // signer menu: fee_payer
const KR: u8 = 3; // key menu: relayer
const KX: u8 = 2; // key menu: recipient X
const KD: u8 = 1; // key menu: depositor D
const KP: u8 = 0; // key menu: payer P
const S_B: u8 = 0; // scalar menu: s_b
const S_A: u8 = 3; // scalar menu: s_a

fn warp(sel: u8) -> A {
    A::Warp { sel, raw: 0 }
}

#[allow(clippy::too_many_arguments)]
fn tx(
    proof: &str,
    payer: u8,
    depositor: u8,
    recipient: u8,
    fee_recipient: u8,
    signers: u8,
    mutation: u8,
    p1: u8,
    p2: u16,
) -> A {
    A::Transact { proof: pi(proof), payer, depositor, recipient, fee_recipient, signers, mutation, p1, p2 }
}

// Donation targets (engine menu) and amounts.
const D_POOL_VAULT: u8 = 0;
const D_POOL_STATE: u8 = 1;
const D_NF0: u8 = 2;
const D_ESCROW_VAULT: u8 = 4;
const D_ESCROW_STATE: u8 = 6;
const ONE_LAMPORT: u8 = 0;
const RENT_MIN_0: u8 = 3;
const DUST: u8 = 4;

fn donate(target: u8, amount: u8, which: u8) -> A {
    A::Donate { target, amount, which }
}

/// Named seed sequences.
pub fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for build in 0..3u8 {
        let pre = Config { build, fresh: false };
        let fresh = Config { build, fresh: true };
        let mut add =
            |name: &str, cfg: Config, acts: Vec<A>| out.push((format!("b{build}-{name}"), encode(cfg, &acts)));
        // SW0: create -> fund -> Ready -> Claimed -> settle_to_pool -> co-signed close.
        add(
            "sw0-pool-claimed",
            pre,
            vec![
                donate(D_ESCROW_VAULT, ONE_LAMPORT, 0),
                donate(D_ESCROW_STATE, ONE_LAMPORT, 0),
                A::Create { slot: 0, payer: P },
                A::Fund { slot: 0, proof: pi("fund0"), fee_recipient: 13, variant: 0 },
                A::Fund { slot: 0, proof: pi("fund0"), fee_recipient: KR, variant: 0 },
                warp(10),
                A::SetReady { slot: 0 },
                A::Claim { slot: 0, scalar: S_A, raw: [0; 32] },
                A::Claim { slot: 0, scalar: S_B, raw: [0; 32] },
                donate(D_ESCROW_VAULT, DUST, 0),
                A::SettleToPool {
                    slot: 0,
                    proof: pi("settle0_f5"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                },
                A::SettleToPool {
                    slot: 0,
                    proof: pi("settle0"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                },
                donate(D_ESCROW_VAULT, RENT_MIN_0, 0),
                A::CloseSettled { slot: 0, signers: 0, malformed: 0 },
                A::CloseSettled { slot: 0, signers: 3, malformed: 0 },
            ],
        );
        // SW1: public open, Ready, refund from Ready, settle_public, retention close.
        add(
            "sw1-public-refund",
            pre,
            vec![
                donate(D_ESCROW_STATE, ONE_LAMPORT, 1),
                donate(D_ESCROW_VAULT, ONE_LAMPORT, 1),
                A::Open { slot: 1, payer: P },
                A::Open { slot: 1, payer: P },
                A::SetReady { slot: 1 },
                warp(9),
                A::Refund { slot: 1, scalar: S_A, raw: [0; 32] },
                donate(D_ESCROW_VAULT, DUST, 1),
                A::SettlePublic { slot: 1, dest: 0, fee_payer: F, dfr_writable: 1 },
                A::SettlePublic { slot: 1, dest: 0, fee_payer: F, dfr_writable: 1 },
                warp(17),
                A::CloseSettled { slot: 1, signers: 0, malformed: 0 },
                A::Open { slot: 1, payer: P },
            ],
        );
        // SW1 funded from the pool with a bound relayer fee, then cancelled and settled to the pool.
        add(
            "sw1-fund-fee-cancel",
            pre,
            vec![
                A::Create { slot: 1, payer: P },
                A::Fund { slot: 1, proof: pi("fund1_fee"), fee_recipient: 0x13 + 1, variant: 0 },
                A::Fund { slot: 1, proof: pi("fund1_fee"), fee_recipient: KR, variant: 0 },
                A::Cancel { slot: 1 },
                A::SettleToPool {
                    slot: 1,
                    proof: pi("settle1_f200_st"),
                    fee_payer: P,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                },
                A::SettleToPool {
                    slot: 1,
                    proof: pi("settle1_f5_st"),
                    fee_payer: P,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                },
                A::SettleToPool {
                    slot: 1,
                    proof: pi("settle1_st"),
                    fee_payer: P,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                },
            ],
        );
        // SW2: unfunded, dust, fund too late, close_unfunded; reopen refused after t0.
        add(
            "sw2-unfunded",
            pre,
            vec![
                A::Create { slot: 2, payer: P },
                donate(D_ESCROW_VAULT, RENT_MIN_0, 2),
                A::CloseUnfunded { slot: 2, dest: 0 },
                warp(5),
                A::Fund { slot: 2, proof: pi("fund2"), fee_recipient: KR, variant: 0 },
                A::CloseUnfunded { slot: 2, dest: 3 },
                A::CloseUnfunded { slot: 2, dest: 0 },
                A::Create { slot: 2, payer: P },
            ],
        );
        // SW2 funded, underfunded variant, punished from Open, settled to the pool.
        add(
            "sw2-punish",
            pre,
            vec![
                A::Create { slot: 2, payer: P },
                A::Fund { slot: 2, proof: pi("fund2_short"), fee_recipient: KR, variant: 0 },
                A::Fund { slot: 2, proof: pi("fund2"), fee_recipient: KR, variant: 2 },
                warp(16),
                A::Punish { slot: 2 },
                A::SettleToPool {
                    slot: 2,
                    proof: pi("settle2_f200_st"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                },
                A::SettleToPool {
                    slot: 2,
                    proof: pi("settle2_f5_st"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                },
                A::SettleToPool {
                    slot: 2,
                    proof: pi("settle2_st"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                },
            ],
        );
        // Top-level transacts: withdrawals, deposits, the TVL cap, ripping and mutations.
        add(
            "pool-transacts",
            pre,
            vec![
                tx("wd4", KP, KP, KX, KR, 0, 0, 0, 0),
                tx("wd4", KP, KP, KX, KR, 0, 0, 0, 0),
                tx("fund0", KP, KP, 13, KP, 2, 0, 0, 0),
                tx("settle0", KP, 13, KP, KP, 0, 0, 0, 0),
                tx("dep_big", KP, KD, KP, KP, 0, 0, 0, 0),
                warp(14),
                warp(14),
                tx("dep_big", KP, KD, KP, KP, 0, 0, 0, 0),
                tx("dep_b", KP, KD, KP, 4, 0, 0, 0, 0),
                tx("dep_b", KP, KD, KP, KR, 0, 0, 0, 0),
                tx("wd2_adapter", KP, KP, KX, KP, 0, 0, 0, 0),
                tx("wd2_adapter", KP, KP, KX, KP, 2, 0, 0, 0),
                tx("wd5", KP, KP, 7, KR, 0, 7, 1, 0),
                tx("wd5", KP, KP, 7, KR, 0, 15, 0, 0),
                tx("wd5", KP, KP, 7, KR, 0, 0, 0, 0),
                A::SameSlot,
                tx("dep_payer", KP, KP, KP, KP, 0, 0, 0, 0),
                tx("wd6", 8, KP, KX, KP, 0, 0, 0, 0),
                tx("wd6", KP, KP, 10, KP, 0, 0, 0, 0),
                tx("wd6", KP, KP, KX, KP, 0, 0, 0, 0),
            ],
        );
        // Malformed transacts: every mutation kind on a valid withdrawal.
        let mut muts = Vec::new();
        for m in 4..16u8 {
            muts.push(tx("wd1", KP, KP, KX, KR, 0, m, m, 7 * m as u16));
        }
        muts.push(tx("wd1", KP, KP, KX, KR, 0, 0, 0, 0));
        add("pool-mutations", pre, muts);
        // Fresh start: 1-lamport griefing of the singletons and nullifiers, then the prefix.
        let mut fresh_acts = vec![
            tx("pre_1", KP, KD, KP, KP, 0, 0, 0, 0),
            donate(D_POOL_VAULT, ONE_LAMPORT, 0),
            donate(D_POOL_STATE, ONE_LAMPORT, 0),
            donate(D_NF0, ONE_LAMPORT, pi("pre_1")),
            A::Initialize { payer: P },
            A::Initialize { payer: P },
        ];
        for name in ["pre_1", "pre_2", "pre_3"] {
            fresh_acts.push(warp(0));
            fresh_acts.push(tx(name, KP, KD, KP, KP, 0, 0, 0, 0));
        }
        fresh_acts.push(tx("wd1_full", KP, KP, KX, KP, 0, 0, 0, 0));
        add("fresh-griefing-prefix", fresh, fresh_acts);
        // Custom terms: guard failures and a valid custom swap through every edge.
        add(
            "custom-guards",
            pre,
            vec![
                A::Define { slot: 0, p: [4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff] },
                A::Open { slot: 3, payer: P },
                A::Define { slot: 0, p: [6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff] },
                A::Create { slot: 3, payer: P },
                A::Define { slot: 0, p: [0xff, 0xff, 0xff, 0xff, 0, 0xff, 0xff, 0xff, 0xff, 0xff] },
                A::Open { slot: 3, payer: P },
                A::Define { slot: 0, p: [0xff, 0xff, 0xff, 0xff, 4, 5, 0xff, 0xff, 0xff, 0xff] },
                A::Open { slot: 3, payer: P },
                A::Define { slot: 0, p: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xff, 0, 0] },
                A::Open { slot: 3, payer: P },
                A::Define { slot: 1, p: [0xff, 0xff, 0xff, 0xff, 1, 3, 4, 1, 1, 1] },
                A::Open { slot: 4, payer: P },
                A::SetReady { slot: 4 },
                A::Claim { slot: 4, scalar: 6, raw: [0; 32] },
                A::Claim { slot: 4, scalar: 8, raw: [0; 32] },
                A::Claim { slot: 4, scalar: S_B, raw: [0; 32] },
                A::SettlePublic { slot: 4, dest: 7, fee_payer: F, dfr_writable: 0 },
                A::SettlePublic { slot: 4, dest: 7, fee_payer: F, dfr_writable: 1 },
            ],
        );
    }
    out
}

#[test]
fn seed_sequences_agree() {
    for (name, data) in seeds() {
        let n = run(&data);
        println!("{name}: {n} actions, parity OK");
    }
}

/// xorshift64*.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

#[test]
fn pseudo_random_inputs_agree() {
    let n: usize = std::env::var("PARNOTE_FUZZ_REPLAY_N").ok().and_then(|v| v.parse().ok()).unwrap_or(400);
    let mut rng = Rng(0x7061_726e_6f74_6532);
    let start = std::time::Instant::now();
    let mut actions = 0;
    for _ in 0..n {
        let len = 1 + (rng.next() % 320) as usize;
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        actions += run(&data);
    }
    let dt = start.elapsed().as_secs_f64();
    println!(
        "{n} random inputs, {actions} actions, {:.1} inputs/s, {:.0} actions/s",
        n as f64 / dt,
        actions as f64 / dt
    );
}

/// Writes the seed corpus (default `seeds/differential`): `PARNOTE_FUZZ_CORPUS=<dir> cargo test --release --test replay write_seed_corpus -- --ignored`.
#[test]
#[ignore = "writes the seed corpus"]
fn write_seed_corpus() {
    let dir = std::env::var("PARNOTE_FUZZ_CORPUS")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/seeds/differential").to_string());
    std::fs::create_dir_all(&dir).unwrap();
    for (name, data) in seeds() {
        std::fs::write(format!("{dir}/seed-{name}"), data).unwrap();
    }
}

#[test]
#[ignore = "prints the traces of the seed sequences"]
fn print_seed_traces() {
    for (name, data) in seeds() {
        if name.starts_with("b1-") {
            println!("== {name}");
            for l in parnote_fuzz::engine::run_traced(&data) {
                println!("  {l}");
            }
        }
    }
}

/// The engine is only as good as its ability to fail: each injected reference
/// fault must be reported as a divergence by at least one seed sequence.
#[test]
fn engine_detects_injected_reference_faults() {
    let seeds = seeds();
    // Build the snapshots without a fault first.
    for (_, data) in &seeds {
        run(data);
    }
    let faults = [
        (1u8, "rent-state rule ignored"),
        (2, "WindowClosed code off by one"),
        (3, "PoolState.tracked_tvl off by one"),
        (4, "settle_public pays fee_payer one extra lamport"),
        (5, "sync accumulator perturbed"),
        (6, "Groth16 oracle accepts every proof"),
        (7, "escrow_point_check accepts torsion points"),
        (8, "revealed_scalar byte flipped in the expected layout"),
    ];
    let quiet = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for (f, what) in faults {
        parnote_fuzz::engine::inject_fault(f);
        let caught = seeds.iter().find_map(|(name, data)| {
            std::panic::catch_unwind(|| run(data)).err().map(|e| {
                let msg = e.downcast_ref::<String>().cloned().unwrap_or_default();
                (name.clone(), msg)
            })
        });
        parnote_fuzz::engine::inject_fault(0);
        let (name, msg) = caught.unwrap_or_else(|| panic!("fault {f} ({what}) was not detected"));
        assert!(msg.contains("DIVERGENCE"), "fault {f}: {msg}");
        eprintln!("fault {f} ({what}): detected by {name}: {}", msg.lines().next().unwrap_or(""));
    }
    std::panic::set_hook(quiet);
}

/// Harness overhead: snapshot clone and a cheap action, versus a valid Groth16 step.
#[test]
#[ignore = "timing probe"]
fn timing_probe() {
    use std::time::Instant;
    let cfg = Config { build: 0, fresh: false };
    run(&encode(cfg, &[]));
    let n = 300;
    let t = Instant::now();
    for _ in 0..n {
        run(&encode(cfg, &[]));
    }
    println!("snapshot clone: {:.3} ms", t.elapsed().as_secs_f64() * 1e3 / n as f64);
    let t = Instant::now();
    for _ in 0..n {
        run(&encode(cfg, &[A::Punish { slot: 0 }]));
    }
    println!("clone + 1 cheap escrow tx: {:.3} ms", t.elapsed().as_secs_f64() * 1e3 / n as f64);
    let t = Instant::now();
    for _ in 0..n {
        run(&encode(cfg, &[tx("wd4", KP, KP, KX, KR, 0, 0, 0, 0)]));
    }
    println!("clone + 1 valid transact (Groth16 + 32 Poseidon): {:.3} ms", t.elapsed().as_secs_f64() * 1e3 / n as f64);
    let t = Instant::now();
    for _ in 0..n {
        run(&encode(cfg, &[tx("wd4", KP, KP, KX, KR, 0, 10, 1, 3)]));
    }
    println!("clone + 1 invalid-proof transact (pairing runs): {:.3} ms", t.elapsed().as_secs_f64() * 1e3 / n as f64);
}

/// Replays crash artifacts or corpus files with the full step trace:
/// `PARNOTE_FUZZ_INPUT=<file or dir> cargo test --release --test replay replay_input -- --ignored --nocapture`.
#[test]
#[ignore = "replays PARNOTE_FUZZ_INPUT"]
fn replay_input() {
    let path = std::path::PathBuf::from(std::env::var("PARNOTE_FUZZ_INPUT").expect("set PARNOTE_FUZZ_INPUT"));
    let files: Vec<std::path::PathBuf> = if path.is_dir() {
        let mut v: Vec<_> = std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()).collect();
        v.sort();
        v
    } else {
        vec![path]
    };
    for f in files {
        let data = std::fs::read(&f).unwrap();
        println!("== {} ({} bytes)", f.display(), data.len());
        for l in parnote_fuzz::engine::run_traced(&data) {
            println!("  {l}");
        }
    }
}
