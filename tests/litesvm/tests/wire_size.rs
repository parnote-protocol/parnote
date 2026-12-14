// SPDX-License-Identifier: MIT OR Apache-2.0
//! Exact Gate 0 wire sizes and compute (`CPI_INTERFACE.md` Section 7,
//! `PROTOCOL_POOL.md` Section 16): every row is built as a real Tx v0 with the
//! frozen global address lookup table (or none, where the row says so), signed,
//! serialized byte for byte, executed on the compiled ELFs, and checked against
//! the Section 7 derivation, its budget and its limit, without and with both
//! `ComputeBudget` instructions (`+52 B`).

use parnote_litesvm_tests::{
    consts::{FeeBuild, S_B_SECRET, key, seed},
    escrow::{self, fixture_swap},
    hex32,
    pool::{self, Keys},
    svm::{Env, Opts, cu_limit_ix, cu_price_ix},
    wire::{self, Shape, derived_size, frozen_alt_addresses, install_alt, v0_tx, wire_size},
};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_message::AddressLookupTableAccount;

const MTU: usize = 1_232;
const CU_BUDGET: u64 = 280_000;

struct Row {
    label: &'static str,
    size: usize,
    with_cb: usize,
    shape: Shape,
    cu: Option<u64>,
}

/// Builds the row's transaction (no ComputeBudget), executes it if `exec`, and
/// measures it and its `[SetComputeUnitLimit, SetComputeUnitPrice, ix]` twin.
fn row(
    env: &mut Env,
    label: &'static str,
    ix: Instruction,
    fee_payer: u8,
    alts: &[AddressLookupTableAccount],
    exec: bool,
) -> Row {
    let bh = env.svm.latest_blockhash();
    let tx = v0_tx(fee_payer, std::slice::from_ref(&ix), alts, bh);
    let size = wire_size(&tx);
    let shape = wire::shape(&tx);
    let cb = v0_tx(fee_payer, &[cu_limit_ix(CU_BUDGET as u32), cu_price_ix(1_000), ix.clone()], alts, bh);
    let with_cb = wire_size(&cb);
    let cu = exec.then(|| env.send_tx(tx).unwrap_or_else(|f| panic!("{label}: {:?}\n{}", f.err, f.logs.join("\n"))).cu);
    // The Section 7 derivation reproduces every measured size.
    let derived = derived_size(
        shape.signers,
        shape.static_keys,
        ix.accounts.len(),
        ix.data.len(),
        (shape.tables > 0).then_some(shape.lookups),
    );
    assert_eq!(size, derived, "{label}: measured {size} B vs derived {derived} B ({shape:?})");
    assert_eq!(with_cb, size + 52, "{label}: both ComputeBudget instructions add exactly 52 B");
    println!(
        "{label:<58} {size:>5} B  (+CB {with_cb:>5} B)  {shape:?}  {}",
        cu.map(|c| format!("{c} CU")).unwrap_or_default()
    );
    Row { label, size, with_cb, shape, cu }
}

fn check(r: &Row, budget: usize, limit: usize) {
    assert!(r.size <= budget, "{}: {} B over the {budget} B budget", r.label, r.size);
    assert!(r.size <= limit, "{}: {} B over the {limit} B limit", r.label, r.size);
    assert!(r.with_cb <= 1_047, "{}: {} B with ComputeBudget over 1,047 B", r.label, r.with_cb);
    assert!(r.with_cb < MTU, "{}: {} B over the packet limit", r.label, r.with_cb);
    if let Some(cu) = r.cu {
        assert!(cu <= CU_BUDGET, "{}: {cu} CU over {CU_BUDGET}", r.label);
    }
}

fn run(build: FeeBuild) -> Vec<Row> {
    println!("== {build:?}");
    let mut env = Env::prefixed(build, Opts::default());
    let rh = env.root_history();
    let table = install_alt(&mut env.svm, Address::new_from_array([0xa1; 32]), &frozen_alt_addresses(build, &rh));
    let alts = std::slice::from_ref(&table);
    let (payer, bob, fee_payer, relayer) = (key(seed::PAYER), key(seed::BOB), key(seed::FEE_PAYER), key(seed::RELAYER));
    let (t0, t1) = (fixture_swap(0), fixture_swap(1));
    let dfr = escrow::dfr_meta(build);
    let mut rows = Vec::new();

    // create_swap and open_swap_public: 0 ALTs.
    rows.push(row(&mut env, "create_swap (payer, 0 ALT)", escrow::create(&payer, &t0), seed::PAYER, &[], true));
    rows.push(row(
        &mut env,
        "open_swap_public (payer, 0 ALT)",
        escrow::open_public(&payer, &t1),
        seed::PAYER,
        &[],
        true,
    ));
    // fund_swap_from_pool: payer only, pool fee_recipient = relayer.
    rows.push(row(
        &mut env,
        "fund_swap_from_pool (payer, 1 ALT)",
        escrow::fund(&t0, &payer, pool::proof("fund0"), &rh, &relayer),
        seed::PAYER,
        alts,
        true,
    ));
    env.warp(t0.t0);
    for t in [&t0, &t1] {
        env.send(&[escrow::set_ready(t)]).expect("set_ready");
        env.send(&[escrow::claim(t, &hex32(S_B_SECRET))]).expect("claim");
    }
    // settle_to_pool, 1 signer: Bob is the winner auth and fee_payer (and pays the transaction fee).
    let ix = escrow::settle_to_pool(&t1, &bob, &bob, dfr.clone(), pool::proof("settle1"), &rh, &relayer);
    rows.push(row(&mut env, "settle_to_pool (winner == fee_payer, 1 ALT)", ix, seed::BOB, alts, true));
    // settle_to_pool, 2 signers: Bob plus a separate fee_payer.
    let ix = escrow::settle_to_pool(&t0, &bob, &fee_payer, dfr, pool::proof("settle0"), &rh, &relayer);
    rows.push(row(&mut env, "settle_to_pool (separate fee_payer, 1 ALT)", ix, seed::FEE_PAYER, alts, true));

    // Top-level transact (1 ALT).
    let wd = Keys { recipient: key(seed::RECIPIENT), fee_recipient: relayer, ..Keys::payer_only(payer) };
    rows.push(row(
        &mut env,
        "transact: withdrawal, payer only",
        pool::transact(pool::proof("wd4"), &rh, &wd),
        seed::PAYER,
        alts,
        true,
    ));
    let dp = Keys { depositor: payer, depositor_signs: true, fee_recipient: relayer, ..Keys::payer_only(payer) };
    rows.push(row(
        &mut env,
        "transact: deposit, payer == depositor",
        pool::transact(pool::proof("dep_payer"), &rh, &dp),
        seed::PAYER,
        alts,
        true,
    ));
    let dd = Keys { depositor: key(seed::DEPOSITOR), depositor_signs: true, ..Keys::payer_only(payer) };
    rows.push(row(
        &mut env,
        "transact: deposit, separate depositor (2 signers)",
        pool::transact(pool::proof("dep_a"), &rh, &dd),
        seed::PAYER,
        alts,
        true,
    ));
    let ad = Keys { recipient: key(seed::RECIPIENT), recipient_signs: true, ..Keys::payer_only(payer) };
    rows.push(row(
        &mut env,
        "transact: adapter-bound withdrawal, 526 B (2 signers)",
        pool::transact(pool::proof("wd2_adapter"), &rh, &ad),
        seed::PAYER,
        alts,
        true,
    ));
    rows
}

#[test]
fn gate0_wire_sizes_and_compute() {
    for build in [FeeBuild::Bps5, FeeBuild::Bps0, FeeBuild::Bps200] {
        let rows = run(build);
        let get = |l: &str| rows.iter().find(|r| r.label.starts_with(l)).unwrap();
        // Rows of CPI_INTERFACE.md Section 7 (exact for a fee-charging build, whose
        // DEPLOYER_FEE_RECIPIENT is a distinct writable table entry; with
        // DEPLOYER_FEE_BPS = 0 the recipient is the System program, already in the
        // table, so settle_to_pool is one lookup byte smaller).
        let dfr_lookup = (build != FeeBuild::Bps0) as usize;
        // 308 B of terms (the opaque integrator_id adds 4 B to the 304 B Gate 0 terms).
        assert_eq!(get("create_swap").size, 548);
        assert_eq!(get("open_swap_public").size, 581);
        assert_eq!(get("fund_swap_from_pool").size, 876);
        assert_eq!(get("settle_to_pool (winner").size, 878 + dfr_lookup);
        assert_eq!(get("settle_to_pool (separate").size, 974 + dfr_lookup);
        check(get("create_swap"), 920, 920);
        check(get("open_swap_public"), 920, 920);
        check(get("fund_swap_from_pool"), 899, 920);
        check(get("settle_to_pool (winner"), 899, 920);
        check(get("settle_to_pool (separate"), 995, MTU);
        for r in rows.iter().filter(|r| r.label.starts_with("transact")) {
            if r.shape.signers == 1 {
                check(r, 899, 920);
            } else {
                check(r, 995, MTU);
            }
        }
        for r in &rows {
            assert!(r.shape.signers <= 2);
        }
    }
}
