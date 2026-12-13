// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic replay of the differential engine on the stable toolchain
//! (no libFuzzer): hand-built seed sequences that drive every instruction into
//! deep states on all three fee builds, then pseudo-random inputs. The seeds are
//! also the initial corpus of the campaign (`write_seed_corpus`).

use parnote_fuzz::{
    engine::{fk, proof_index as pi},
    input::{self, Action as A, Config, Fault, encode},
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
const NF: Fault = Fault::NONE;

fn f(kind: u8, arg: u8) -> Fault {
    Fault::new(kind, arg)
}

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
    A::Transact { proof: pi(proof), payer, depositor, recipient, fee_recipient, signers, mutation, p1, p2, fault: NF }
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

/// `wd4` (open fee) from payer `P` to `X`, fee to `R`, with an unused depositor `W`
/// (so no duplicate meta masks a read-only or unsigned payer).
fn wd4(fault: Fault) -> A {
    A::Transact {
        proof: pi("wd4"),
        payer: KP,
        depositor: 7,
        recipient: KX,
        fee_recipient: KR,
        signers: 0,
        mutation: 0,
        p1: 0,
        p2: 0,
        fault,
    }
}

fn batch(first: A, second: A) -> A {
    A::Batch2 { first: Box::new(first), second: Box::new(second) }
}

fn claim(slot: u8, fault: Fault) -> A {
    A::Claim { slot, scalar: S_B, raw: [0; 32], fault }
}

fn settle_public(slot: u8, fault: Fault) -> A {
    A::SettlePublic { slot, dest: 0, fee_payer: F, dfr_writable: 1, fault }
}

fn settle_to_pool(slot: u8, proof: &str, fault: Fault) -> A {
    A::SettleToPool { slot, proof: pi(proof), fee_payer: F, fee_recipient: KR, dfr_writable: 1, variant: 0, fault }
}

fn fund(slot: u8, proof: &str, payer: u8, fault: Fault) -> A {
    A::Fund { slot, proof: pi(proof), fee_recipient: KR, variant: 0, payer, fault }
}

/// Gate 2 Round-2 R2-B-P1-1: `transact` with `+ r` on `nf_0` (mutation 7) and a
/// non-canonical `nf_0` account (fault 13, arg 2) while `payer` is menu entry
/// 11. The planner used to name the untracked canonical PDA of `nf_0 + r` and
/// panic; entry 11 now is the instruction's account #3 (expected: `ForbiddenAlias`).
const R2_REPRO: [u8; 14] = [0x00, 0x04, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x07, 0x01, 0x00, 0x00, 0x0d, 0x02];

/// Named seed sequences.
pub fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = vec![("r2-key-menu-repro".to_string(), R2_REPRO.to_vec())];
    for build in 0..3u8 {
        let pre = Config { build, fresh: false, restart: 0 };
        let fresh = Config { build, fresh: true, restart: 0 };
        let mut add =
            |name: &str, cfg: Config, acts: Vec<A>| out.push((format!("b{build}-{name}"), encode(cfg, &acts)));
        // SW0: create -> fund -> Ready -> Claimed -> settle_to_pool -> co-signed close.
        add(
            "sw0-pool-claimed",
            pre,
            vec![
                donate(D_ESCROW_VAULT, ONE_LAMPORT, 0),
                donate(D_ESCROW_STATE, ONE_LAMPORT, 0),
                A::Create { slot: 0, payer: P, fault: NF },
                A::Fund { slot: 0, proof: pi("fund0"), fee_recipient: 13, variant: 0, payer: P, fault: NF },
                A::Fund { slot: 0, proof: pi("fund0"), fee_recipient: KR, variant: 0, payer: P, fault: NF },
                warp(10),
                A::SetReady { slot: 0, fault: NF },
                A::Claim { slot: 0, scalar: S_A, raw: [0; 32], fault: NF },
                A::Claim { slot: 0, scalar: S_B, raw: [0; 32], fault: NF },
                donate(D_ESCROW_VAULT, DUST, 0),
                // Sweeping sub-rent vault dust to 0-lamport ALICE triggers the runtime rent-state check (fault 1).
                A::SettlePublic { slot: 0, dest: 0, fee_payer: 5, dfr_writable: 1, fault: NF },
                A::SettleToPool {
                    slot: 0,
                    proof: pi("settle0_f5"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                    fault: NF,
                },
                A::SettleToPool {
                    slot: 0,
                    proof: pi("settle0"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                    fault: NF,
                },
                donate(D_ESCROW_VAULT, RENT_MIN_0, 0),
                A::CloseSettled { slot: 0, signers: 0, malformed: 0, fault: NF },
                A::CloseSettled { slot: 0, signers: 3, malformed: 0, fault: NF },
            ],
        );
        // SW1: public open, Ready, refund from Ready, settle_public, retention close.
        add(
            "sw1-public-refund",
            pre,
            vec![
                donate(D_ESCROW_STATE, ONE_LAMPORT, 1),
                donate(D_ESCROW_VAULT, ONE_LAMPORT, 1),
                A::Open { slot: 1, payer: P, fault: NF },
                A::Open { slot: 1, payer: P, fault: NF },
                A::SetReady { slot: 1, fault: NF },
                warp(9),
                A::Refund { slot: 1, scalar: S_A, raw: [0; 32], fault: NF },
                donate(D_ESCROW_VAULT, DUST, 1),
                A::SettlePublic { slot: 1, dest: 0, fee_payer: F, dfr_writable: 1, fault: NF },
                A::SettlePublic { slot: 1, dest: 0, fee_payer: F, dfr_writable: 1, fault: NF },
                warp(17),
                A::CloseSettled { slot: 1, signers: 0, malformed: 0, fault: NF },
                A::Open { slot: 1, payer: P, fault: NF },
            ],
        );
        // SW1 funded from the pool with a bound relayer fee, then cancelled and settled to the pool.
        add(
            "sw1-fund-fee-cancel",
            pre,
            vec![
                A::Create { slot: 1, payer: P, fault: NF },
                A::Fund { slot: 1, proof: pi("fund1_fee"), fee_recipient: 0x13 + 1, variant: 0, payer: P, fault: NF },
                A::Fund { slot: 1, proof: pi("fund1_fee"), fee_recipient: KR, variant: 0, payer: P, fault: NF },
                A::Cancel { slot: 1, fault: NF },
                A::SettleToPool {
                    slot: 1,
                    proof: pi("settle1_f200_st"),
                    fee_payer: P,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                    fault: NF,
                },
                A::SettleToPool {
                    slot: 1,
                    proof: pi("settle1_f5_st"),
                    fee_payer: P,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                    fault: NF,
                },
                A::SettleToPool {
                    slot: 1,
                    proof: pi("settle1_st"),
                    fee_payer: P,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                    fault: NF,
                },
            ],
        );
        // SW2: unfunded, dust, fund too late, close_unfunded; reopen refused after t0.
        add(
            "sw2-unfunded",
            pre,
            vec![
                A::Create { slot: 2, payer: P, fault: NF },
                donate(D_ESCROW_VAULT, RENT_MIN_0, 2),
                A::CloseUnfunded { slot: 2, dest: 0, fault: NF },
                warp(5),
                A::Fund { slot: 2, proof: pi("fund2"), fee_recipient: KR, variant: 0, payer: P, fault: NF },
                A::CloseUnfunded { slot: 2, dest: 3, fault: NF },
                A::CloseUnfunded { slot: 2, dest: 0, fault: NF },
                A::Create { slot: 2, payer: P, fault: NF },
            ],
        );
        // SW2 funded, underfunded variant, punished from Open, settled to the pool.
        add(
            "sw2-punish",
            pre,
            vec![
                A::Create { slot: 2, payer: P, fault: NF },
                A::Fund { slot: 2, proof: pi("fund2_short"), fee_recipient: KR, variant: 0, payer: P, fault: NF },
                A::Fund { slot: 2, proof: pi("fund2"), fee_recipient: KR, variant: 2, payer: P, fault: NF },
                warp(16),
                A::Punish { slot: 2, fault: NF },
                A::SettleToPool {
                    slot: 2,
                    proof: pi("settle2_f200_st"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                    fault: NF,
                },
                A::SettleToPool {
                    slot: 2,
                    proof: pi("settle2_f5_st"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                    fault: NF,
                },
                A::SettleToPool {
                    slot: 2,
                    proof: pi("settle2_st"),
                    fee_payer: F,
                    fee_recipient: KR,
                    dfr_writable: 1,
                    variant: 0,
                    fault: NF,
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
        // `+ r` on root, nf_0, nf_1, cm_0, cm_1; root = root + r, 0, R_BN254, 0xff..ff.
        for p1 in 0..5u8 {
            muts.push(tx("wd1", KP, KP, KX, KR, 0, 7, p1, 0));
        }
        for p1 in 0..4u8 {
            muts.push(tx("wd1", KP, KP, KX, KR, 0, 14, p1, 0));
        }
        muts.push(tx("wd1", KP, KP, KX, KR, 0, 0, 0, 0));
        add("pool-mutations", pre, muts);
        // Fresh start: 1-lamport griefing of the singletons and nullifiers, then the prefix.
        let mut fresh_acts = vec![
            tx("pre_1", KP, KD, KP, KP, 0, 0, 0, 0),
            donate(D_POOL_VAULT, ONE_LAMPORT, 0),
            donate(D_POOL_STATE, ONE_LAMPORT, 0),
            donate(D_NF0, ONE_LAMPORT, pi("pre_1")),
            A::Initialize { payer: P, fault: NF },
            A::Initialize { payer: P, fault: NF },
        ];
        for name in ["pre_1", "pre_2", "pre_3"] {
            fresh_acts.push(warp(0));
            fresh_acts.push(tx(name, KP, KD, KP, KP, 0, 0, 0, 0));
        }
        fresh_acts.push(tx("wd1_full", KP, KP, KX, KP, 0, 0, 0, 0));
        add("fresh-griefing-prefix", fresh, fresh_acts);
        // Authority and signer faults on every escrow instruction (Gate 2 audit B-P1-1).
        add(
            "fault-auth",
            pre,
            vec![
                A::Open { slot: 0, payer: P, fault: NF },
                A::SetReady { slot: 0, fault: f(fk::UNSIGNED, 0) },
                A::SetReady { slot: 0, fault: f(fk::WRONG_SIGNER, 0) },
                A::SetReady { slot: 0, fault: f(fk::WRONG_SIGNER, 1) },
                A::SetReady { slot: 0, fault: f(fk::READ_ONLY, 2) },
                A::SetReady { slot: 0, fault: f(fk::VAULT, 1) },
                A::SetReady { slot: 0, fault: f(fk::SYSTEM, 0) },
                A::SetReady { slot: 0, fault: f(fk::PLUS_ONE, 0) },
                A::SetReady { slot: 0, fault: NF },
                claim(0, f(fk::UNSIGNED, 0)),
                claim(0, f(fk::WRONG_SIGNER, 2)),
                claim(0, f(fk::READ_ONLY, 0)),
                claim(0, f(fk::MINUS_ONE, 0)),
                claim(0, NF),
                settle_public(0, f(fk::UNSIGNED, 0)),
                settle_public(0, f(fk::UNSIGNED, 1)),
                settle_public(0, f(fk::WRONG_SIGNER, 1)),
                settle_public(0, f(fk::WRONG_SIGNER, 0)),
                settle_public(0, f(fk::READ_ONLY, 2)),
                settle_public(0, f(fk::VAULT, 1)),
                settle_public(0, f(fk::SYSTEM, 1)),
                settle_to_pool(0, "settle0", f(fk::UNSIGNED, 0)),
                settle_to_pool(0, "settle0", f(fk::WRONG_SIGNER, 1)),
                settle_to_pool(0, "settle0", f(fk::POOL_PROGRAM, 0)),
                settle_to_pool(0, "settle0", f(fk::DATA_LEN, 0)),
                settle_public(0, NF),
                A::CloseSettled { slot: 0, signers: 3, malformed: 0, fault: f(fk::WRONG_SIGNER, 0) },
                A::CloseSettled { slot: 0, signers: 3, malformed: 0, fault: f(fk::WRONG_SIGNER, 1) },
                A::CloseSettled { slot: 0, signers: 3, malformed: 0, fault: f(fk::READ_ONLY, 1) },
                A::CloseSettled { slot: 0, signers: 1, malformed: 0, fault: NF },
                A::CloseSettled { slot: 0, signers: 3, malformed: 0, fault: NF },
                A::Open { slot: 1, payer: P, fault: NF },
                A::Cancel { slot: 1, fault: f(fk::UNSIGNED, 0) },
                A::Cancel { slot: 1, fault: f(fk::UNSIGNED, 1) },
                A::Cancel { slot: 1, fault: f(fk::WRONG_SIGNER, 2) },
                A::Cancel { slot: 1, fault: f(fk::WRONG_SIGNER, 3) },
                A::Refund { slot: 1, scalar: S_A, raw: [0; 32], fault: f(fk::WRONG_SIGNER, 6) },
                A::Cancel { slot: 1, fault: NF },
                A::Open { slot: 2, payer: P, fault: NF },
                warp(16),
                A::Punish { slot: 2, fault: f(fk::UNSIGNED, 0) },
                A::Punish { slot: 2, fault: f(fk::WRONG_SIGNER, 8) },
                A::Punish { slot: 2, fault: NF },
            ],
        );
        // Vault, program-ID, System program, writability, count, calldata and
        // pool-account faults on the funding and settlement CPIs.
        let settle1 = ["settle1_st", "settle1_f5_st", "settle1_f200_st"][build as usize];
        add(
            "fault-vault-program",
            pre,
            vec![
                A::Create { slot: 0, payer: P, fault: f(fk::READ_ONLY, 1) },
                A::Create { slot: 0, payer: P, fault: f(fk::SYSTEM, 2) },
                A::Create { slot: 0, payer: P, fault: f(fk::MINUS_ONE, 0) },
                A::Create { slot: 0, payer: P, fault: NF },
                fund(0, "fund0", P, f(fk::VAULT, 1)),
                fund(0, "fund0", P, f(fk::POOL_PROGRAM, 0)),
                fund(0, "fund0", P, f(fk::POOL_PROGRAM, 2)),
                fund(0, "fund0", P, f(fk::SYSTEM, 3)),
                fund(0, "fund0", P, f(fk::UNSIGNED, 0)),
                fund(0, "fund0", P, f(fk::READ_ONLY, 0)),
                fund(0, "fund0", P, f(fk::PLUS_ONE, 0)),
                fund(0, "fund0", P, f(fk::DATA_LEN, 0)),
                fund(0, "fund0", P, f(fk::DATA_LEN, 3)),
                fund(0, "fund0", 5, NF),
                fund(0, "fund0", P, f(fk::POOL_STATE, 0)),
                fund(0, "fund0", P, f(fk::ROOT_HISTORY, 1)),
                fund(0, "fund0", P, f(fk::POOL_VAULT, 4)),
                fund(0, "fund0", P, f(fk::NULLIFIER, 1)),
                fund(0, "fund0", P, f(fk::NULLIFIER, 2)),
                fund(0, "fund0", 2, f(fk::VAULT, 0)),
                A::Open { slot: 1, payer: P, fault: f(fk::VAULT, 2) },
                A::Open { slot: 1, payer: P, fault: f(fk::READ_ONLY, 2) },
                A::Open { slot: 1, payer: P, fault: f(fk::UNSIGNED, 0) },
                A::Open { slot: 1, payer: P, fault: NF },
                A::Create { slot: 2, payer: P, fault: NF },
                A::CloseUnfunded { slot: 2, dest: 0, fault: f(fk::VAULT, 0) },
                A::CloseUnfunded { slot: 2, dest: 0, fault: f(fk::READ_ONLY, 2) },
                A::CloseUnfunded { slot: 2, dest: 0, fault: f(fk::SYSTEM, 0) },
                A::CloseUnfunded { slot: 2, dest: 0, fault: f(fk::PLUS_ONE, 0) },
                A::Cancel { slot: 1, fault: NF },
                settle_to_pool(1, settle1, f(fk::VAULT, 0)),
                settle_to_pool(1, settle1, f(fk::POOL_PROGRAM, 1)),
                settle_to_pool(1, settle1, f(fk::SYSTEM, 0)),
                settle_to_pool(1, settle1, f(fk::READ_ONLY, 2)),
                settle_to_pool(1, settle1, f(fk::UNSIGNED, 1)),
                settle_to_pool(1, settle1, f(fk::PLUS_ONE, 0)),
                settle_to_pool(1, settle1, f(fk::POOL_STATE, 0)),
                settle_to_pool(1, settle1, f(fk::ROOT_HISTORY, 5)),
                settle_to_pool(1, settle1, f(fk::POOL_VAULT, 6)),
                settle_to_pool(1, settle1, f(fk::NULLIFIER, 2)),
                settle_to_pool(1, settle1, f(fk::NULLIFIER, 5)),
                settle_to_pool(1, settle1, NF),
            ],
        );
        // Pool account faults on a top-level withdrawal.
        let mut pool_faults: Vec<A> = (1..6).map(|a| wd4(f(fk::NULLIFIER, a))).collect();
        pool_faults.extend([
            wd4(f(fk::POOL_STATE, 0)),
            wd4(f(fk::POOL_STATE, 2)),
            wd4(f(fk::ROOT_HISTORY, 5)),
            wd4(f(fk::ROOT_HISTORY, 7)),
            wd4(f(fk::POOL_VAULT, 6)),
            wd4(f(fk::POOL_VAULT, 1)),
            wd4(f(fk::UNSIGNED, 0)),
            wd4(f(fk::PLUS_ONE, 0)),
            wd4(f(fk::MINUS_ONE, 0)),
        ]);
        pool_faults.extend((0..4).map(|a| wd4(f(fk::SYSTEM, a))));
        pool_faults.extend([0, 1, 2, 3, 4, 5, 7, 8].map(|a| wd4(f(fk::READ_ONLY, a))));
        pool_faults.push(wd4(f(fk::NULLIFIER, 0)));
        add("fault-pool-accounts", pre, pool_faults);
        // initialize faults on a fresh pool, then initialize and a deposit.
        add(
            "fault-initialize",
            fresh,
            vec![
                A::Initialize { payer: P, fault: f(fk::UNSIGNED, 0) },
                A::Initialize { payer: P, fault: f(fk::READ_ONLY, 0) },
                A::Initialize { payer: P, fault: f(fk::READ_ONLY, 1) },
                A::Initialize { payer: P, fault: f(fk::READ_ONLY, 2) },
                A::Initialize { payer: P, fault: f(fk::READ_ONLY, 3) },
                A::Initialize { payer: P, fault: f(fk::SYSTEM, 1) },
                A::Initialize { payer: P, fault: f(fk::POOL_STATE, 0) },
                A::Initialize { payer: P, fault: f(fk::POOL_VAULT, 6) },
                A::Initialize { payer: P, fault: f(fk::ROOT_HISTORY, 5) },
                A::Initialize { payer: P, fault: f(fk::ROOT_HISTORY, 1) },
                A::Initialize { payer: P, fault: f(fk::PLUS_ONE, 0) },
                A::Initialize { payer: P, fault: f(fk::MINUS_ONE, 0) },
                A::Initialize { payer: P, fault: NF },
                A::Initialize { payer: P, fault: NF },
                warp(0),
                tx("pre_1", KP, KD, KP, KP, 0, 0, 0, 0),
            ],
        );
        // Two instructions per transaction (Gate 2 audit B-P2-3): successes,
        // failures of either instruction with an atomic rollback, and merged signer privileges.
        add(
            "batch",
            pre,
            vec![
                batch(A::Create { slot: 0, payer: P, fault: NF }, fund(0, "fund0", P, NF)),
                batch(A::SetReady { slot: 0, fault: NF }, claim(0, NF)),
                batch(claim(0, NF), settle_public(0, NF)),
                batch(A::Create { slot: 1, payer: P, fault: NF }, fund(1, "fund1", P, f(fk::VAULT, 2))),
                A::Create { slot: 1, payer: P, fault: NF },
                batch(
                    settle_to_pool(0, "settle0", NF),
                    A::CloseSettled { slot: 0, signers: 3, malformed: 0, fault: NF },
                ),
                batch(tx("dep_a", KP, KD, KP, KP, 0, 0, 0, 0), wd4(NF)),
                batch(tx("wd5", KP, KP, 7, KR, 0, 0, 0, 0), tx("wd5", KP, KP, 7, KR, 0, 0, 0, 0)),
                tx("wd5", KP, KP, 7, KR, 0, 0, 0, 0),
                fund(1, "fund1", P, NF),
                A::Create { slot: 2, payer: P, fault: NF },
                fund(2, "fund2", P, NF),
                A::SetReady { slot: 1, fault: NF },
                A::SetReady { slot: 2, fault: NF },
                batch(claim(2, f(fk::UNSIGNED, 0)), claim(1, NF)),
                batch(warp(1), A::Cancel { slot: 3, fault: NF }),
            ],
        );
        // Custom terms: guard failures and a valid custom swap through every edge.
        add(
            "custom-guards",
            pre,
            vec![
                A::Define { slot: 0, p: [4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff] },
                A::Open { slot: 3, payer: P, fault: NF },
                A::Define { slot: 0, p: [6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff] },
                A::Create { slot: 3, payer: P, fault: NF },
                A::Define { slot: 0, p: [0xff, 0xff, 0xff, 0xff, 0, 0xff, 0xff, 0xff, 0xff, 0xff] },
                A::Open { slot: 3, payer: P, fault: NF },
                A::Define { slot: 0, p: [0xff, 0xff, 0xff, 0xff, 4, 5, 0xff, 0xff, 0xff, 0xff] },
                A::Open { slot: 3, payer: P, fault: NF },
                A::Define { slot: 0, p: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xff, 0, 0] },
                A::Open { slot: 3, payer: P, fault: NF },
                A::Define { slot: 1, p: [0xff, 0xff, 0xff, 0xff, 1, 3, 4, 1, 1, 1] },
                A::Open { slot: 4, payer: P, fault: NF },
                A::SetReady { slot: 4, fault: NF },
                A::Claim { slot: 4, scalar: 6, raw: [0; 32], fault: NF },
                A::Claim { slot: 4, scalar: 8, raw: [0; 32], fault: NF },
                A::Claim { slot: 4, scalar: S_B, raw: [0; 32], fault: NF },
                A::SettlePublic { slot: 4, dest: 7, fee_payer: F, dfr_writable: 0, fault: NF },
                A::SettlePublic { slot: 4, dest: 7, fee_payer: F, dfr_writable: 1, fault: NF },
            ],
        );
        // LastRestartSlot regimes (non-zero last_restart_slot, grace active and
        // elapsed): punish past t2 is rejected while the grace is active, Open
        // and Ready refunds and cancel_mutual past t2 are never blocked, and
        // regime 2 crosses the grace boundary after a few slots.
        for restart in 0..4u8 {
            let cfg = Config { build, fresh: false, restart };
            let mut acts = vec![
                A::Open { slot: 0, payer: P, fault: NF },
                A::Open { slot: 1, payer: P, fault: NF },
                A::Open { slot: 2, payer: P, fault: NF },
                warp(10),
                A::SetReady { slot: 1, fault: NF },
                warp(16),
                A::Punish { slot: 2, fault: NF },
                A::Punish { slot: 1, fault: NF },
                A::Refund { slot: 1, scalar: S_A, raw: [0; 32], fault: NF },
            ];
            for _ in 0..8 {
                acts.push(A::Warp { sel: 0, raw: 0 });
                acts.push(A::Punish { slot: 2, fault: NF });
            }
            acts.extend([
                A::Cancel { slot: 0, fault: NF },
                A::Punish { slot: 0, fault: NF },
                A::SettlePublic { slot: 2, dest: 0, fee_payer: F, dfr_writable: 1, fault: NF },
                A::SettlePublic { slot: 1, dest: 0, fee_payer: F, dfr_writable: 1, fault: NF },
            ]);
            out.push((format!("b{build}-restart{restart}-punish-grace"), encode(cfg, &acts)));
        }
    }
    out
}

/// Every seed under every `LastRestartSlot` regime (Config bits 3 and 4):
/// non-zero `last_restart_slot` values with the grace active and elapsed.
#[test]
fn seed_sequences_agree_under_restart_regimes() {
    for (name, data) in seeds() {
        for restart in 1..4u8 {
            let mut d = data.clone();
            d[0] = (d[0] & !0x18) | (restart << 3);
            let n = run(&d);
            println!("{name} (restart regime {restart}): {n} actions, parity OK");
        }
    }
}

#[test]
fn r2_key_menu_reproducer_agrees() {
    let trace = parnote_fuzz::engine::run_traced(&R2_REPRO);
    assert_eq!(trace.len(), 1);
    assert!(trace[0].contains("expect Custom(20492)"), "ForbiddenAlias (0x500C): {}", trace[0]);
}

/// The `transact` planner is total (Gate 2 Round-2 R2-B-P1-1): every mutation
/// (with each of its first five parameters), fault class, fault argument `0..6`
/// and account-menu selector 8 to 15 (pool accounts, nullifier accounts, escrow
/// PDAs, fee recipient), alone as `payer` and in all four account positions at
/// once, plans without a panic, for a withdrawal on the prefixed pool and a
/// deposit on a fresh pool.
#[test]
fn transact_planner_totality_sweep() {
    let start = std::time::Instant::now();
    let mut plans = 0;
    for (fresh, proof) in [(false, pi("wd4")), (true, pi("dep_a"))] {
        let cfg = Config { build: 0, fresh, restart: 0 };
        for mutation in 0..16u8 {
            for fault in 0..14u8 {
                for arg in 0..6u8 {
                    let mut acts = Vec::new();
                    for p1 in 0..5u8 {
                        for sel in 8..16u8 {
                            for k in [[sel, KD, KX, KR], [sel; 4]] {
                                acts.push(A::Transact {
                                    proof,
                                    payer: k[0],
                                    depositor: k[1],
                                    recipient: k[2],
                                    fee_recipient: k[3],
                                    signers: arg,
                                    mutation,
                                    p1,
                                    p2: arg as u16,
                                    fault: f(fault, arg),
                                });
                            }
                        }
                    }
                    for chunk in acts.chunks(input::MAX_ACTIONS) {
                        plans += parnote_fuzz::engine::plan_only(&encode(cfg, chunk));
                    }
                }
            }
        }
    }
    assert_eq!(plans, 2 * 16 * 14 * 6 * 5 * 8 * 2);
    println!("{plans} transact plans without a panic in {:.1} s", start.elapsed().as_secs_f64());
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
        if name.starts_with(std::env::var("PARNOTE_FUZZ_TRACE").as_deref().unwrap_or("b1-")) {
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
        (9, "an unsigned winner settlement is accepted"),
        (10, "a substituted escrow vault is accepted"),
        (11, "a non-canonical nullifier PDA is accepted"),
        (12, "read-only account metas are ignored"),
        (13, "trailing accounts are ignored"),
        (14, "a failed Batch2 keeps the first instruction's effects"),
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
        let Some((name, msg)) = caught else {
            std::panic::set_hook(quiet);
            panic!("fault {f} ({what}) was not detected");
        };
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
    // PARNOTE_FUZZ_SIGNED=1 signs every transaction (the pre-Gate-2-remediation behaviour).
    parnote_fuzz::engine::set_signed_sends(std::env::var("PARNOTE_FUZZ_SIGNED").is_ok_and(|v| v == "1"));
    let cfg = Config { build: 0, fresh: false, restart: 0 };
    run(&encode(cfg, &[]));
    let n = 300;
    let t = Instant::now();
    for _ in 0..n {
        run(&encode(cfg, &[]));
    }
    println!("snapshot clone: {:.3} ms", t.elapsed().as_secs_f64() * 1e3 / n as f64);
    let t = Instant::now();
    for _ in 0..n {
        run(&encode(cfg, &[A::Punish { slot: 0, fault: NF }]));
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

/// `Engine::send` skips host Ed25519 signing under `sigverify: false`. The
/// runtime results (status, error, compute units, return data) of every
/// transaction of the seeds and of pseudo-random inputs must be identical with
/// signed and unsigned transactions, so the message-header signer flags alone
/// drive the programs.
#[test]
fn unsigned_sends_match_signed_sends() {
    let mut inputs: Vec<Vec<u8>> = seeds().into_iter().map(|(_, d)| d).collect();
    let mut rng = Rng(0x7369_676e_6564_0001);
    for _ in 0..200 {
        let len = 1 + (rng.next() % 320) as usize;
        inputs.push((0..len).map(|_| rng.next() as u8).collect());
    }
    // Build the per-thread snapshots first, so both passes log the same transactions.
    for d in &inputs {
        run(d);
    }
    let mut logs = [Vec::new(), Vec::new()];
    for (i, signed) in [false, true].into_iter().enumerate() {
        parnote_fuzz::engine::set_signed_sends(signed);
        parnote_fuzz::engine::record_sends(true);
        for d in &inputs {
            run(d);
        }
        logs[i] = parnote_fuzz::engine::record_sends(false);
    }
    parnote_fuzz::engine::set_signed_sends(false);
    assert!(logs[0].len() > 1_000, "{} transactions", logs[0].len());
    assert_eq!(logs[0], logs[1], "unsigned and signed transactions must behave identically");
    println!("{} transactions identical signed and unsigned", logs[0].len());
}
