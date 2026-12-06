// SPDX-License-Identifier: MIT OR Apache-2.0
//! Processor-level negative paths on the compiled SBPFv3 ELFs (Gate 2 audit
//! B-P1-1 / B-P1-2): every account, authority, signer, writability, program-ID
//! and account-count guard that the reference model abstracts (`[ext]`) is
//! driven to its exact `(instruction index, custom code)`.
//!
//! - `parnote-pool`: nullifier PDA substitution (swapped, non-canonical bump,
//!   another proof's PDA), `pool_state`, `pool_vault`, `root_history` and System
//!   program identity, read-only mutable accounts, account counts (including
//!   counts beyond the entrypoint cap), corrupt `PoolState`, `RootHistory` and
//!   nullifier accounts, and every `initialize` `RootHistory` rule.
//! - `parnote-escrow-ed25519`: the authority and signer matrix of every
//!   instruction (terminal settlement from all four winners), substituted
//!   vaults, spoofed `parnote-pool` program IDs, System program identity,
//!   read-only mutable accounts, account counts, corrupt `EscrowState` layouts
//!   and occupied state PDAs.
//!
//! Every rejected transaction is followed by the honest one, so each guard is
//! shown to be the only reason for the failure.

use parnote_litesvm_tests::{
    codes::{escrow as e, pool as pe},
    consts::{FeeBuild, NOW0, S_A_SECRET, S_B_SECRET, SYSTEM, escrow_id, key, pool_id, seed},
    escrow::{self, CANCELLED, CLAIMED, OPEN, PUNISHED, READY, REFUNDED, Terms, fixture_swap},
    hex32,
    pool::{self, Keys, ROOT_HISTORY_BYTES},
    svm::{Env, Opts},
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

const BUILD: FeeBuild = FeeBuild::Bps0;

/// A labelled in-place corruption of an account (state surgery).
type Surgery = (&'static str, fn(&mut Account));

fn non_canonical_pda(seeds: &[&[u8]], program: &Address) -> Address {
    let (_, canonical) = Address::find_program_address(seeds, program);
    for b in (0..canonical).rev() {
        let bump = [b];
        let mut s: Vec<&[u8]> = seeds.to_vec();
        s.push(&bump);
        if let Ok(a) = Address::create_program_address(&s, program) {
            return a;
        }
    }
    panic!("no non-canonical bump below {canonical}");
}

fn with_meta(ix: &Instruction, i: usize, m: AccountMeta) -> Instruction {
    let mut ix = ix.clone();
    ix.accounts[i] = m;
    ix
}

fn read_only(ix: &Instruction, i: usize) -> Instruction {
    let mut ix = ix.clone();
    ix.accounts[i].is_writable = false;
    ix
}

fn unsigned(ix: &Instruction, i: usize) -> Instruction {
    let mut ix = ix.clone();
    ix.accounts[i].is_signer = false;
    ix
}

fn plus_one(ix: &Instruction) -> Instruction {
    let mut ix = ix.clone();
    ix.accounts.push(AccountMeta::new(key(seed::WALLET), false));
    ix
}

fn minus_one(ix: &Instruction) -> Instruction {
    let mut ix = ix.clone();
    ix.accounts.pop();
    ix
}

fn rent(env: &Env, len: usize) -> u64 {
    env.svm.minimum_balance_for_rent_exemption(len)
}

fn put(env: &mut Env, a: Address, lamports: u64, data: Vec<u8>, owner: Address) {
    env.svm.set_account(a, Account { lamports, data, owner, executable: false, rent_epoch: 0 }).expect("set account");
}

fn restore(env: &mut Env, a: Address, acc: Option<Account>) {
    let acc = acc.unwrap_or(Account { lamports: 0, data: vec![], owner: SYSTEM, executable: false, rent_epoch: 0 });
    env.svm.set_account(a, acc).expect("restore account");
}

// ---------------------------------------------------------------------------
// parnote-pool
// ---------------------------------------------------------------------------

/// `wd4`: 4.5 SOL to `X` with an open 10,000 fee to `R` (flags 0, `RootHistory[4]`).
/// Every position holds a distinct account, so no duplicate meta merges privileges
/// (the runtime marks an address writable or signer if any of its metas is).
fn wd4_keys() -> Keys {
    Keys {
        payer: key(seed::PAYER),
        depositor: key(seed::WALLET),
        depositor_signs: false,
        recipient: key(seed::RECIPIENT),
        recipient_signs: false,
        fee_recipient: key(seed::RELAYER),
    }
}

fn spent(env: &Env, nf: &[u8; 32]) -> bool {
    env.owner(&pool::nf_pda(nf)) == pool_id()
}

#[test]
fn pool_nullifier_pda_substitutions() {
    let mut env = Env::prefixed(BUILD, Opts::default());
    let rh = env.root_history();
    let p = pool::proof("wd4");
    let k = wd4_keys();
    let (nf0, nf1) = p.nf_pdas();
    let nc0 = non_canonical_pda(&[b"nf", p.nf0()], &pool_id());
    let nc1 = non_canonical_pda(&[b"nf", p.nf1()], &pool_id());
    let other = pool::proof("wd5").nf_pdas();
    let cases = [
        ("swapped (nf_1, nf_0)", nf1, nf0),
        ("non-canonical bump for nf_0", nc0, nf1),
        ("non-canonical bump for nf_1", nf0, nc1),
        ("another proof's nf_0 PDA", other.0, nf1),
        ("another proof's nf_1 PDA", nf0, other.1),
        ("the nf_0 PDA twice", nf0, nf0),
    ];
    for (label, a, b) in cases {
        env.expect_custom(&[pool::transact_raw(p.data(), &rh, a, b, &k)], pe::NULLIFIER_PDA_MISMATCH, label);
    }
    assert!(!spent(&env, p.nf0()) && !spent(&env, p.nf1()), "nothing spent");
    assert_eq!(env.lamports(&nc0), 0, "the non-canonical PDA was never funded");

    // The same substitution inside the fund_swap_from_pool CPI surfaces at the escrow instruction.
    let payer = key(seed::PAYER);
    let t = fixture_swap(0);
    let f = pool::proof("fund0");
    env.send(&[escrow::create(&payer, &t)]).expect("create_swap");
    let mut tail = escrow::pool_tail(f, &rh, &key(seed::RELAYER));
    tail.swap(3, 4);
    let ix = escrow::fund_raw(&t, &payer, f.fields(f.flags & !0x02), tail);
    env.expect_custom(&[ix], pe::NULLIFIER_PDA_MISMATCH, "fund_swap_from_pool with swapped nullifier PDAs");

    env.send(&[pool::transact(p, &rh, &k)]).expect("the canonical nullifier PDAs");
    assert!(spent(&env, p.nf0()) && spent(&env, p.nf1()));
    env.send(&[escrow::fund(&t, &payer, f, &rh, &key(seed::RELAYER))]).expect("canonical fund_swap_from_pool");
}

#[test]
fn pool_transact_account_guards() {
    let mut env = Env::prefixed(BUILD, Opts::default());
    let rh = env.root_history();
    let p = pool::proof("wd4");
    let base = pool::transact(p, &rh, &wd4_keys());
    let wallet = AccountMeta::new(key(seed::WALLET), false);

    // A second pool-owned, rent-exempt, zero-filled RootHistory-sized account.
    let rh2 = key(0x60);
    let rent_rh = rent(&env, ROOT_HISTORY_BYTES);
    put(&mut env, rh2, rent_rh, vec![0; ROOT_HISTORY_BYTES], pool_id());

    let nc_vault = non_canonical_pda(&[b"pool-vault"], &pool_id());
    let nc_state = non_canonical_pda(&[b"pool-state"], &pool_id());
    let subs: Vec<(&str, Instruction, u32)> = vec![
        ("pool_state = wallet", with_meta(&base, 0, wallet.clone()), pe::INVALID_POOL_STATE),
        ("pool_state = RootHistory", with_meta(&base, 0, AccountMeta::new(rh, false)), pe::INVALID_POOL_STATE),
        (
            "pool_state = non-canonical PDA",
            with_meta(&base, 0, AccountMeta::new(nc_state, false)),
            pe::INVALID_POOL_STATE,
        ),
        ("root_history = wallet", with_meta(&base, 1, wallet.clone()), pe::INVALID_ROOT_HISTORY),
        (
            "root_history = other pool-owned history",
            with_meta(&base, 1, AccountMeta::new(rh2, false)),
            pe::INVALID_ROOT_HISTORY,
        ),
        ("pool_vault = wallet", with_meta(&base, 2, wallet.clone()), pe::INVALID_POOL_VAULT),
        (
            "pool_vault = non-canonical PDA",
            with_meta(&base, 2, AccountMeta::new(nc_vault, false)),
            pe::INVALID_POOL_VAULT,
        ),
        (
            "pool_vault = pool_state",
            with_meta(&base, 2, AccountMeta::new(pool::pool_state(), false)),
            pe::INVALID_POOL_VAULT,
        ),
        (
            "system_program = wallet",
            with_meta(&base, 9, AccountMeta::new_readonly(key(seed::WALLET), false)),
            pe::INVALID_SYSTEM_PROGRAM,
        ),
        (
            "system_program = escrow program",
            with_meta(&base, 9, AccountMeta::new_readonly(escrow_id(), false)),
            pe::INVALID_SYSTEM_PROGRAM,
        ),
    ];
    for (label, ix, code) in &subs {
        env.expect_custom(std::slice::from_ref(ix), *code, label);
    }

    // Read-only mutable accounts: the five pool accounts, then payer, recipient (withdrawal) and fee_recipient (fee > 0).
    for (i, name) in [
        (0, "pool_state"),
        (1, "root_history"),
        (2, "pool_vault"),
        (3, "nf_0"),
        (4, "nf_1"),
        (5, "payer"),
        (7, "recipient"),
        (8, "fee_recipient"),
    ] {
        env.expect_custom(&[read_only(&base, i)], pe::ACCOUNT_NOT_WRITABLE, &format!("read-only {name}"));
    }
    // A read-only depositor on a deposit; the payer unsigned.
    let dep = pool::proof("dep_a");
    let dep_keys =
        Keys { depositor: key(seed::DEPOSITOR), depositor_signs: true, ..Keys::payer_only(key(seed::PAYER)) };
    let dep_ix = pool::transact(dep, &rh, &dep_keys);
    env.expect_custom(&[read_only(&dep_ix, 6)], pe::ACCOUNT_NOT_WRITABLE, "read-only depositor on a deposit");
    env.expect_custom(&[unsigned(&dep_ix, 6)], pe::MISSING_SIGNATURE, "unsigned depositor on a deposit");
    env.expect_custom(&[unsigned(&base, 5)], pe::MISSING_SIGNATURE, "unsigned payer");

    // Account counts: 11 (the entrypoint cap), 12 (beyond the cap: still rejected), 9.
    env.expect_custom(&[plus_one(&base)], pe::WRONG_ACCOUNT_COUNT, "11 accounts");
    env.expect_custom(
        &[plus_one(&plus_one(&base))],
        pe::WRONG_ACCOUNT_COUNT,
        "12 accounts (beyond the entrypoint cap)",
    );
    env.expect_custom(&[minus_one(&base)], pe::WRONG_ACCOUNT_COUNT, "9 accounts");

    // Corrupt PoolState, RootHistory and pool_vault accounts (restored after each case).
    let ps = pool::pool_state();
    let ps_orig = env.account(&ps);
    let corrupt_state: [Surgery; 7] = [
        ("PoolState.kind = 2", |a| a.data[0] = 2),
        ("PoolState.version = 4", |a| a.data[1] = 4),
        ("PoolState.state_bump + 1", |a| a.data[2] = a.data[2].wrapping_add(1)),
        ("PoolState truncated to 1,143 bytes", |a| a.data.truncate(1_143)),
        ("PoolState extended to 1,145 bytes", |a| a.data.push(0)),
        ("PoolState owned by the System program", |a| a.owner = SYSTEM),
        ("PoolState owned by the escrow program", |a| a.owner = escrow_id()),
    ];
    for (label, f) in corrupt_state {
        let mut a = ps_orig.clone().expect("pool_state");
        f(&mut a);
        env.svm.set_account(ps, a).expect("corrupt pool_state");
        env.expect_custom(std::slice::from_ref(&base), pe::INVALID_POOL_STATE, label);
        restore(&mut env, ps, ps_orig.clone());
    }
    let rh_orig = env.account(&rh);
    let mut a = rh_orig.clone().expect("root_history");
    a.owner = SYSTEM;
    env.svm.set_account(rh, a).expect("corrupt root_history");
    env.expect_custom(std::slice::from_ref(&base), pe::INVALID_ROOT_HISTORY, "RootHistory owned by the System program");
    restore(&mut env, rh, rh_orig);
    let pv = pool::pool_vault();
    let pv_orig = env.account(&pv);
    let corrupt_vault: [Surgery; 2] = [
        ("pool_vault with 1 data byte", |a| a.data = vec![0]),
        ("pool_vault owned by the System program", |a| a.owner = SYSTEM),
    ];
    for (label, f) in corrupt_vault {
        let mut a = pv_orig.clone().expect("pool_vault");
        f(&mut a);
        env.svm.set_account(pv, a).expect("corrupt pool_vault");
        env.expect_custom(std::slice::from_ref(&base), pe::INVALID_POOL_VAULT, label);
        restore(&mut env, pv, pv_orig.clone());
    }
    // The PDA binding alone (Gate 2 Round-2 R2-B-P2-3): pool-owned, zero-data
    // accounts at another address pass the owner and data checks and fail only
    // on the address derived from the stored vault_bump.
    let rent_zero = env.rent0;
    put(&mut env, nc_vault, rent_zero, vec![], pool_id());
    let spent_nf = pool::proof("pre_1").nf_pdas().0;
    let spent = env.account(&spent_nf).expect("spent nullifier PDA");
    assert!(spent.owner == pool_id() && spent.data.is_empty(), "pre_1's nullifier PDA is pool-owned with zero data");
    for (label, a) in [
        ("pool_vault = pool-owned zero-data non-canonical PDA", nc_vault),
        ("pool_vault = spent nullifier PDA", spent_nf),
    ] {
        env.expect_custom(&[with_meta(&base, 2, AccountMeta::new(a, false))], pe::INVALID_POOL_VAULT, label);
    }
    restore(&mut env, nc_vault, None);
    let mut a = ps_orig.clone().expect("pool_state");
    a.data[3] = a.data[3].wrapping_add(1);
    env.svm.set_account(ps, a).expect("vault_bump surgery");
    env.expect_custom(std::slice::from_ref(&base), pe::INVALID_POOL_VAULT, "PoolState.vault_bump + 1");
    restore(&mut env, ps, ps_orig.clone());

    // Nullifier accounts that are neither pool-owned (spent) nor empty system accounts.
    let (nf0, _) = p.nf_pdas();
    let rent0 = env.rent0;
    let rent8 = rent(&env, 8);
    for (label, lamports, data, owner) in [
        ("nf_0 owned by the escrow program", rent0, vec![], escrow_id()),
        ("nf_0 system-owned with 8 data bytes", rent8, vec![0u8; 8], SYSTEM),
    ] {
        put(&mut env, nf0, lamports, data, owner);
        env.expect_custom(std::slice::from_ref(&base), pe::INVALID_NULLIFIER_ACCOUNT, label);
        restore(&mut env, nf0, None);
    }

    // Unused positions may hold a read-only account (a distinct wallet, so no
    // writable duplicate meta masks the flag); the honest transactions then succeed.
    let ro_wallet = AccountMeta::new_readonly(key(seed::WALLET), false);
    env.send(&[with_meta(&base, 6, ro_wallet.clone())]).expect("withdrawal with a read-only unused depositor");
    let mut ok = with_meta(&dep_ix, 7, ro_wallet.clone());
    ok.accounts[8] = ro_wallet;
    env.send(&[ok]).expect("deposit with read-only unused recipient and fee_recipient");
}

#[test]
fn pool_initialize_guards() {
    let mut env = Env::fresh(BUILD, Opts::default());
    let payer = key(seed::PAYER);
    let rh = env.root_history();
    let base = pool::init_ix(&payer, &rh);
    let wallet = key(seed::WALLET);

    env.expect_custom(&[plus_one(&base)], pe::WRONG_ACCOUNT_COUNT, "initialize with 6 accounts");
    env.expect_custom(&[minus_one(&base)], pe::WRONG_ACCOUNT_COUNT, "initialize with 4 accounts");
    env.expect_custom(&[unsigned(&base, 0)], pe::MISSING_SIGNATURE, "initialize with an unsigned payer");
    for (i, name) in [(0, "payer"), (1, "pool_state"), (2, "pool_vault"), (3, "root_history")] {
        env.expect_custom(
            &[read_only(&base, i)],
            pe::ACCOUNT_NOT_WRITABLE,
            &format!("initialize with read-only {name}"),
        );
    }
    env.expect_custom(
        &[with_meta(&base, 4, AccountMeta::new_readonly(wallet, false))],
        pe::INVALID_SYSTEM_PROGRAM,
        "initialize with a wrong System program",
    );
    env.expect_custom(
        &[with_meta(&base, 1, AccountMeta::new(wallet, false))],
        pe::INVALID_POOL_STATE,
        "pool_state = wallet",
    );
    let nc_state = non_canonical_pda(&[b"pool-state"], &pool_id());
    env.expect_custom(
        &[with_meta(&base, 1, AccountMeta::new(nc_state, false))],
        pe::INVALID_POOL_STATE,
        "pool_state = non-canonical PDA",
    );
    env.expect_custom(
        &[with_meta(&base, 2, AccountMeta::new(wallet, false))],
        pe::INVALID_POOL_VAULT,
        "pool_vault = wallet",
    );

    // Occupied singleton PDAs (neither empty nor system-owned zero-data).
    let rent1 = rent(&env, 1);
    let rent0 = env.rent0;
    for (label, a, lamports, data, owner) in [
        ("pool_state system-owned with 1 data byte", pool::pool_state(), rent1, vec![0u8], SYSTEM),
        ("pool_vault owned by the escrow program", pool::pool_vault(), rent0, vec![], escrow_id()),
    ] {
        put(&mut env, a, lamports, data, owner);
        env.expect_custom(std::slice::from_ref(&base), pe::INVALID_ACCOUNT_STATE, label);
        restore(&mut env, a, None);
    }

    // Every RootHistory rule (owner, exact length, rent exemption, all zero, distinct from payer).
    let rent_rh = rent(&env, ROOT_HISTORY_BYTES);
    let candidates: [(&str, u8, u64, usize, Address); 4] = [
        ("RootHistory owned by the System program", 0x61, rent_rh, ROOT_HISTORY_BYTES, SYSTEM),
        ("RootHistory of 131,071 bytes", 0x62, rent(&env, ROOT_HISTORY_BYTES - 1), ROOT_HISTORY_BYTES - 1, pool_id()),
        ("RootHistory one lamport below rent exemption", 0x63, rent_rh - 1, ROOT_HISTORY_BYTES, pool_id()),
        ("RootHistory with 0 lamports (no account)", 0x64, 0, 0, SYSTEM),
    ];
    for (label, s, lamports, len, owner) in candidates {
        if lamports > 0 {
            put(&mut env, key(s), lamports, vec![0; len], owner);
        }
        env.expect_custom(&[pool::init_ix(&payer, &key(s))], pe::INVALID_ROOT_HISTORY, label);
    }
    let rh_orig = env.account(&rh);
    for (label, at) in [("non-zero first byte", 0usize), ("non-zero last byte", ROOT_HISTORY_BYTES - 1)] {
        let mut a = rh_orig.clone().expect("root_history");
        a.data[at] = 1;
        env.svm.set_account(rh, a).expect("dirty root_history");
        env.expect_custom(
            std::slice::from_ref(&base),
            pe::INVALID_ROOT_HISTORY,
            &format!("RootHistory with a {label}"),
        );
        restore(&mut env, rh, rh_orig.clone());
    }
    // root_history == payer: a signing wallet that otherwise satisfies every rule.
    let w_orig = env.account(&wallet);
    put(&mut env, wallet, rent_rh, vec![0; ROOT_HISTORY_BYTES], pool_id());
    env.expect_custom(&[pool::init_ix(&wallet, &wallet)], pe::INVALID_ROOT_HISTORY, "root_history == payer");
    restore(&mut env, wallet, w_orig);

    env.send(std::slice::from_ref(&base)).expect("initialize");
    env.expect_custom(std::slice::from_ref(&base), pe::ALREADY_INITIALIZED, "second initialize");
}

// ---------------------------------------------------------------------------
// parnote-escrow-ed25519
// ---------------------------------------------------------------------------

/// SW0 terms with a distinct salt (2 SOL, no stipend).
fn swap(salt: u8) -> Terms {
    let mut t = fixture_swap(0);
    t.alice_salt = [salt; 16];
    t
}

fn open(env: &mut Env, t: &Terms) {
    env.send(&[escrow::open_public(&key(seed::PAYER), t)]).expect("open_swap_public");
}

fn status(env: &Env, t: &Terms) -> u8 {
    env.data(&t.state())[2]
}

fn s_a() -> [u8; 32] {
    hex32(S_A_SECRET)
}

fn s_b() -> [u8; 32] {
    hex32(S_B_SECRET)
}

#[test]
fn escrow_authority_and_signer_matrix() {
    let mut env = Env::prefixed(BUILD, Opts::default());
    let rh = env.root_history();
    let (alice, bob, wallet) = (key(seed::ALICE), key(seed::BOB), key(seed::WALLET));
    let (tc, tr, tx, tp) = (swap(0xb1), swap(0xb2), swap(0xb3), swap(0xb4));
    for t in [&tc, &tr, &tx, &tp] {
        open(&mut env, t);
    }

    // set_ready: unsigned Alice, wrong Alice, wrong bob_claim_auth, read-only Bob.
    // On a zero-stipend swap (tc), read-only bob_claim_auth is permitted and
    // stipend_disbursed stays false; on a positive-stipend swap with a payable
    // bob_claim_auth, read-only bob_claim_auth fails with ACCOUNT_NOT_WRITABLE.
    let mut ts = swap(0xb5);
    ts.stipend = 1_000_000;
    open(&mut env, &ts);
    let sr_stipend = escrow::set_ready(&ts);
    env.expect_custom(
        &[read_only(&sr_stipend, 3)],
        e::ACCOUNT_NOT_WRITABLE,
        "set_ready: read-only payable bob_claim_auth with stipend > 0",
    );
    env.send(std::slice::from_ref(&sr_stipend)).expect("set_ready with stipend");
    assert_eq!(status(&env, &ts), READY);
    assert_eq!(env.data(&ts.state())[3] & 0x01, 0x01, "stipend_disbursed == true when stipend > 0");

    let sr = escrow::set_ready(&tc);
    env.expect_custom(&[unsigned(&sr, 1)], e::MISSING_SIGNATURE, "set_ready: unsigned Alice");
    env.expect_custom(
        &[with_meta(&sr, 1, AccountMeta::new_readonly(wallet, true))],
        e::WRONG_AUTHORITY,
        "set_ready: third party signs as Alice",
    );
    env.expect_custom(
        &[with_meta(&sr, 1, AccountMeta::new_readonly(bob, true))],
        e::WRONG_AUTHORITY,
        "set_ready: Bob signs as Alice",
    );
    env.expect_custom(
        &[with_meta(&sr, 3, AccountMeta::new(wallet, false))],
        e::WRONG_AUTHORITY,
        "set_ready: wrong bob_claim_auth",
    );
    env.send(&[read_only(&sr, 3)]).expect("set_ready with zero stipend and read-only bob_claim_auth");
    assert_eq!(status(&env, &tc), READY);
    assert_eq!(env.data(&tc.state())[3] & 0x01, 0x00, "stipend_disbursed == false when stipend == 0");

    // claim (Ready), refund (Open), punish (Open).
    let cl = escrow::claim(&tc, &s_b());
    env.expect_custom(&[unsigned(&cl, 1)], e::MISSING_SIGNATURE, "claim: unsigned Bob");
    env.expect_custom(&[escrow::reveal(0x02, &tc, &alice, &s_b())], e::WRONG_AUTHORITY, "claim: Alice signs");
    env.expect_custom(&[escrow::reveal(0x02, &tc, &wallet, &s_b())], e::WRONG_AUTHORITY, "claim: third party signs");
    let rf = escrow::refund(&tr, &s_a());
    env.expect_custom(&[unsigned(&rf, 1)], e::MISSING_SIGNATURE, "refund: unsigned Alice");
    env.expect_custom(&[escrow::reveal(0x03, &tr, &bob, &s_a())], e::WRONG_AUTHORITY, "refund: Bob signs");
    let pu = escrow::punish(&tp);
    env.expect_custom(&[unsigned(&pu, 1)], e::MISSING_SIGNATURE, "punish: unsigned Bob");
    env.expect_custom(
        &[with_meta(&pu, 1, AccountMeta::new_readonly(alice, true))],
        e::WRONG_AUTHORITY,
        "punish: Alice signs",
    );

    // cancel_mutual: unilateral, wrong keys.
    let ca = escrow::cancel(&tx);
    env.expect_custom(&[unsigned(&ca, 2)], e::MISSING_SIGNATURE, "cancel_mutual: Alice only");
    env.expect_custom(&[unsigned(&ca, 1)], e::MISSING_SIGNATURE, "cancel_mutual: Bob only");
    env.expect_custom(
        &[with_meta(&ca, 1, AccountMeta::new_readonly(wallet, true))],
        e::WRONG_AUTHORITY,
        "cancel_mutual: wrong Alice key",
    );
    env.expect_custom(
        &[with_meta(&ca, 2, AccountMeta::new_readonly(wallet, true))],
        e::WRONG_AUTHORITY,
        "cancel_mutual: wrong Bob key",
    );
    env.expect_custom(
        &[with_meta(&ca, 2, AccountMeta::new_readonly(alice, true))],
        e::WRONG_AUTHORITY,
        "cancel_mutual: Alice in both slots",
    );

    // Drive to the four terminal states.
    env.send(&[cl]).expect("claim");
    env.send(&[ca]).expect("cancel_mutual");
    env.warp(tr.t0);
    env.send(&[rf]).expect("refund from Open");
    env.warp(tp.t2);
    env.send(&[pu]).expect("punish");
    let terminal = [
        (&tc, CLAIMED, bob, alice),
        (&tr, REFUNDED, alice, bob),
        (&tx, CANCELLED, alice, bob),
        (&tp, PUNISHED, bob, alice),
    ];

    // settle_public and settle_to_pool: unsigned winner, loser signed, third party signed, unsigned fee_payer.
    let fee_payer = key(seed::FEE_PAYER);
    for (t, st, winner, loser) in terminal {
        assert_eq!(status(&env, t), st);
        let public = escrow::settle_public(t, &winner, &wallet, &fee_payer, escrow::dfr_meta(BUILD));
        let to_pool = escrow::settle_to_pool(
            t,
            &winner,
            &fee_payer,
            escrow::dfr_meta(BUILD),
            pool::proof("settle0"),
            &rh,
            &key(seed::RELAYER),
        );
        for (route, ix, fee_payer_at) in [("settle_public", &public, 5), ("settle_to_pool", &to_pool, 4)] {
            let what = format!("{route} status {st}");
            env.expect_custom(&[unsigned(ix, 1)], e::MISSING_SIGNATURE, &format!("{what}: unsigned winner"));
            env.expect_custom(
                &[with_meta(ix, 1, AccountMeta::new_readonly(loser, true))],
                e::WRONG_AUTHORITY,
                &format!("{what}: loser signs"),
            );
            env.expect_custom(
                &[with_meta(ix, 1, AccountMeta::new_readonly(wallet, true))],
                e::WRONG_AUTHORITY,
                &format!("{what}: third party signs"),
            );
            env.expect_custom(
                &[unsigned(ix, fee_payer_at)],
                e::MISSING_SIGNATURE,
                &format!("{what}: unsigned fee_payer"),
            );
        }
        env.send(&[public]).expect("honest settle_public");
        assert_eq!(env.data(&t.state()).len(), escrow::SETTLED_LEN);
    }

    // close_settled_state: wrong keys, read-only Alice, early close without both signatures.
    let state = tc.state();
    env.expect_custom(
        &[escrow::close_settled_keys(&state, &wallet, &bob, true)],
        e::WRONG_AUTHORITY,
        "close: wrong alice_refund_auth",
    );
    env.expect_custom(
        &[escrow::close_settled_keys(&state, &alice, &wallet, true)],
        e::WRONG_AUTHORITY,
        "close: wrong bob_claim_auth",
    );
    let close = escrow::close_settled(&tc, true);
    env.expect_custom(&[read_only(&close, 1)], e::ACCOUNT_NOT_WRITABLE, "close: read-only alice_refund_auth");
    env.expect_custom(&[unsigned(&close, 2)], e::RETENTION_ACTIVE, "close: early, Bob did not sign");
    env.expect_custom(&[unsigned(&close, 1)], e::RETENTION_ACTIVE, "close: early, Alice did not sign");
    env.expect_custom(&[escrow::close_settled(&tc, false)], e::RETENTION_ACTIVE, "close: early, nobody signed");
    env.send(&[close]).expect("co-signed early close");
    assert!(env.account(&state).is_none_or(|a| a.lamports == 0), "state closed");
}

#[test]
fn escrow_vault_program_system_writability_and_count_guards() {
    let mut env = Env::prefixed(BUILD, Opts::default());
    let rh = env.root_history();
    let payer = key(seed::PAYER);
    let (alice, wallet) = (key(seed::ALICE), key(seed::WALLET));
    let other_vault = AccountMeta::new(swap(0xcf).vault(), false);
    let bad_system = AccountMeta::new_readonly(wallet, false);

    // open_swap_public and create_swap.
    let to = swap(0xc1);
    let op = escrow::open_public(&payer, &to);
    env.expect_custom(&[with_meta(&op, 2, other_vault.clone())], e::INVALID_ESCROW_VAULT, "open: another swap's vault");
    env.expect_custom(&[unsigned(&op, 0)], e::MISSING_SIGNATURE, "open: unsigned payer");
    for (i, name) in [(0, "payer"), (1, "escrow_state"), (2, "escrow_vault")] {
        env.expect_custom(&[read_only(&op, i)], e::ACCOUNT_NOT_WRITABLE, &format!("open: read-only {name}"));
    }
    env.expect_custom(
        &[with_meta(&op, 3, bad_system.clone())],
        e::INVALID_SYSTEM_PROGRAM,
        "open: wrong System program",
    );
    env.expect_custom(&[plus_one(&op)], e::WRONG_ACCOUNT_COUNT, "open: 5 accounts");
    env.expect_custom(&[minus_one(&op)], e::WRONG_ACCOUNT_COUNT, "open: 3 accounts");
    let tu = swap(0xc2);
    let cr = escrow::create(&payer, &tu);
    for (i, name) in [(0, "payer"), (1, "escrow_state")] {
        env.expect_custom(&[read_only(&cr, i)], e::ACCOUNT_NOT_WRITABLE, &format!("create: read-only {name}"));
    }
    env.expect_custom(
        &[with_meta(&cr, 2, bad_system.clone())],
        e::INVALID_SYSTEM_PROGRAM,
        "create: wrong System program",
    );
    env.expect_custom(&[plus_one(&cr)], e::WRONG_ACCOUNT_COUNT, "create: 4 accounts");
    env.send(&[op]).expect("open_swap_public");
    env.send(&[cr]).expect("create_swap");

    // set_ready and the two-account transitions.
    let sr = escrow::set_ready(&to);
    env.expect_custom(
        &[with_meta(&sr, 2, other_vault.clone())],
        e::INVALID_ESCROW_VAULT,
        "set_ready: another swap's vault",
    );
    for (i, name) in [(0, "escrow_state"), (2, "escrow_vault")] {
        env.expect_custom(&[read_only(&sr, i)], e::ACCOUNT_NOT_WRITABLE, &format!("set_ready: read-only {name}"));
    }
    env.expect_custom(
        &[with_meta(&sr, 4, bad_system.clone())],
        e::INVALID_SYSTEM_PROGRAM,
        "set_ready: wrong System program",
    );
    env.expect_custom(&[plus_one(&sr)], e::WRONG_ACCOUNT_COUNT, "set_ready: 6 accounts");
    env.expect_custom(&[minus_one(&sr)], e::WRONG_ACCOUNT_COUNT, "set_ready: 4 accounts");
    for (name, ix) in [
        ("claim", escrow::claim(&to, &s_b())),
        ("refund", escrow::refund(&to, &s_a())),
        ("punish", escrow::punish(&to)),
        ("cancel_mutual", escrow::cancel(&to)),
    ] {
        env.expect_custom(&[read_only(&ix, 0)], e::ACCOUNT_NOT_WRITABLE, &format!("{name}: read-only escrow_state"));
        env.expect_custom(&[plus_one(&ix)], e::WRONG_ACCOUNT_COUNT, &format!("{name}: one account too many"));
        env.expect_custom(&[minus_one(&ix)], e::WRONG_ACCOUNT_COUNT, &format!("{name}: one account too few"));
    }

    // fund_swap_from_pool (pre-CPI guards on the Unfunded custom swap).
    let f = pool::proof("fund0");
    let fund = escrow::fund_raw(&tu, &payer, f.fields(f.flags & !0x02), escrow::pool_tail(f, &rh, &key(seed::RELAYER)));
    env.expect_custom(
        &[with_meta(&fund, 2, other_vault.clone())],
        e::INVALID_ESCROW_VAULT,
        "fund: another swap's vault",
    );
    for (spoof, label) in [(escrow_id(), "the escrow program"), (SYSTEM, "the System program"), (wallet, "a wallet")] {
        env.expect_custom(
            &[with_meta(&fund, 4, AccountMeta::new_readonly(spoof, false))],
            e::INVALID_POOL_PROGRAM,
            &format!("fund: pool program = {label}"),
        );
    }
    env.expect_custom(
        &[with_meta(&fund, 3, bad_system.clone())],
        e::INVALID_SYSTEM_PROGRAM,
        "fund: wrong System program",
    );
    env.expect_custom(&[unsigned(&fund, 0)], e::MISSING_SIGNATURE, "fund: unsigned payer");
    for (i, name) in [(0, "payer"), (1, "escrow_state"), (2, "escrow_vault")] {
        env.expect_custom(&[read_only(&fund, i)], e::ACCOUNT_NOT_WRITABLE, &format!("fund: read-only {name}"));
    }
    env.expect_custom(&[plus_one(&fund)], e::WRONG_ACCOUNT_COUNT, "fund: 12 accounts");
    env.expect_custom(&[minus_one(&fund)], e::WRONG_ACCOUNT_COUNT, "fund: 10 accounts");
    let mut long = fund.clone();
    long.data.extend_from_slice(&tu.hash());
    env.expect_custom(&[long], e::INVALID_INSTRUCTION_DATA, "fund: 526-byte calldata");

    // close_unfunded (account guards come before the t0 window).
    let cu = escrow::close_unfunded(&tu, &alice);
    env.expect_custom(
        &[with_meta(&cu, 1, other_vault.clone())],
        e::INVALID_ESCROW_VAULT,
        "close_unfunded: another swap's vault",
    );
    for (i, name) in [(0, "escrow_state"), (1, "escrow_vault"), (2, "state_rent_dest")] {
        env.expect_custom(&[read_only(&cu, i)], e::ACCOUNT_NOT_WRITABLE, &format!("close_unfunded: read-only {name}"));
    }
    env.expect_custom(
        &[with_meta(&cu, 2, AccountMeta::new(wallet, false))],
        e::WRONG_AUTHORITY,
        "close_unfunded: wrong destination",
    );
    env.expect_custom(
        &[with_meta(&cu, 3, bad_system.clone())],
        e::INVALID_SYSTEM_PROGRAM,
        "close_unfunded: wrong System program",
    );
    env.expect_custom(&[plus_one(&cu)], e::WRONG_ACCOUNT_COUNT, "close_unfunded: 5 accounts");
    env.expect_custom(&[minus_one(&cu)], e::WRONG_ACCOUNT_COUNT, "close_unfunded: 3 accounts");

    // Corrupt EscrowState layouts (restored after each case): every load rejects them.
    env.send(&[sr]).expect("set_ready");
    let st = to.state();
    let st_orig = env.account(&st);
    let corrupt: [Surgery; 11] = [
        ("kind = 3", |a| a.data[0] = 3),
        ("kind = 2 on 400 bytes", |a| a.data[0] = 2),
        ("version = 2", |a| a.data[1] = 2),
        ("status = 0", |a| a.data[2] = 0),
        ("status = 8", |a| a.data[2] = 8),
        ("undefined flag bit 2", |a| a.data[3] |= 0x04),
        ("non-zero reserved byte 6", |a| a.data[6] = 1),
        ("non-zero reserved byte 332", |a| a.data[332] = 1),
        ("399 bytes", |a| a.data.truncate(399)),
        ("owned by the System program", |a| a.owner = SYSTEM),
        ("owned by parnote-pool", |a| a.owner = pool_id()),
    ];
    for (label, f) in corrupt {
        let mut a = st_orig.clone().expect("escrow_state");
        f(&mut a);
        env.svm.set_account(st, a).expect("corrupt escrow_state");
        env.expect_custom(&[escrow::claim(&to, &s_b())], e::INVALID_ESCROW_STATE, &format!("EscrowState {label}"));
        restore(&mut env, st, st_orig.clone());
    }

    // Settlement guards on a Cancelled swap (winner Alice).
    env.send(&[escrow::cancel(&to)]).expect("cancel_mutual");
    let fp = key(seed::FEE_PAYER);
    let sp = escrow::settle_public(&to, &alice, &wallet, &fp, escrow::dfr_meta(BUILD));
    env.expect_custom(
        &[with_meta(&sp, 2, other_vault.clone())],
        e::INVALID_ESCROW_VAULT,
        "settle_public: another swap's vault",
    );
    for (i, name) in [(0, "escrow_state"), (2, "escrow_vault"), (3, "destination"), (5, "fee_payer")] {
        env.expect_custom(&[read_only(&sp, i)], e::ACCOUNT_NOT_WRITABLE, &format!("settle_public: read-only {name}"));
    }
    env.expect_custom(
        &[with_meta(&sp, 6, bad_system.clone())],
        e::INVALID_SYSTEM_PROGRAM,
        "settle_public: wrong System program",
    );
    env.expect_custom(
        &[with_meta(&sp, 4, AccountMeta::new_readonly(wallet, false))],
        e::WRONG_DEPLOYER_FEE_RECIPIENT,
        "settle_public: wrong deployer_fee_recipient",
    );
    env.expect_custom(&[plus_one(&sp)], e::WRONG_ACCOUNT_COUNT, "settle_public: 8 accounts");
    env.expect_custom(&[minus_one(&sp)], e::WRONG_ACCOUNT_COUNT, "settle_public: 6 accounts");
    let stp = escrow::settle_to_pool(
        &to,
        &alice,
        &fp,
        escrow::dfr_meta(BUILD),
        pool::proof("settle0"),
        &rh,
        &key(seed::RELAYER),
    );
    env.expect_custom(
        &[with_meta(&stp, 2, other_vault.clone())],
        e::INVALID_ESCROW_VAULT,
        "settle_to_pool: another swap's vault",
    );
    for (spoof, label) in [(escrow_id(), "the escrow program"), (wallet, "a wallet")] {
        env.expect_custom(
            &[with_meta(&stp, 6, AccountMeta::new_readonly(spoof, false))],
            e::INVALID_POOL_PROGRAM,
            &format!("settle_to_pool: pool program = {label}"),
        );
    }
    env.expect_custom(
        &[with_meta(&stp, 5, bad_system.clone())],
        e::INVALID_SYSTEM_PROGRAM,
        "settle_to_pool: wrong System program",
    );
    for (i, name) in [(0, "escrow_state"), (2, "escrow_vault"), (4, "fee_payer")] {
        env.expect_custom(&[read_only(&stp, i)], e::ACCOUNT_NOT_WRITABLE, &format!("settle_to_pool: read-only {name}"));
    }
    env.expect_custom(&[plus_one(&stp)], e::WRONG_ACCOUNT_COUNT, "settle_to_pool: 14 accounts (the entrypoint cap)");
    env.expect_custom(
        &[plus_one(&plus_one(&stp))],
        e::WRONG_ACCOUNT_COUNT,
        "settle_to_pool: 15 accounts (beyond the cap)",
    );
    env.expect_custom(&[minus_one(&stp)], e::WRONG_ACCOUNT_COUNT, "settle_to_pool: 12 accounts");
    env.send(&[sp]).expect("honest settle_public");

    // Corrupt settled layouts reject close_settled_state.
    let st_orig = env.account(&st);
    let corrupt_settled: [Surgery; 4] = [
        ("settled kind = 1 on 216 bytes", |a| a.data[0] = 1),
        ("settled status = 2 (Ready)", |a| a.data[2] = 2),
        ("settled without the vault_settled flag", |a| a.data[3] &= !0x02),
        ("settled 217 bytes", |a| a.data.push(0)),
    ];
    for (label, f) in corrupt_settled {
        let mut a = st_orig.clone().expect("settled escrow_state");
        f(&mut a);
        env.svm.set_account(st, a).expect("corrupt settled state");
        env.expect_custom(&[escrow::close_settled(&to, true)], e::INVALID_ESCROW_STATE, label);
        restore(&mut env, st, st_orig.clone());
    }
    env.send(&[escrow::close_settled(&to, true)]).expect("co-signed close");

    // An occupied state PDA (neither empty nor a system-owned zero-data account).
    let tq = swap(0xc3);
    let rent1 = rent(&env, 1);
    let rent0 = env.rent0;
    for (label, lamports, data, owner) in [
        ("system-owned with 1 data byte", rent1, vec![0u8], SYSTEM),
        ("owned by parnote-pool", rent0, vec![], pool_id()),
    ] {
        put(&mut env, tq.state(), lamports, data, owner);
        env.expect_custom(
            &[escrow::open_public(&payer, &tq)],
            e::INVALID_ACCOUNT_STATE,
            &format!("open over a state PDA {label}"),
        );
        env.expect_custom(
            &[escrow::create(&payer, &tq)],
            e::INVALID_ACCOUNT_STATE,
            &format!("create over a state PDA {label}"),
        );
        restore(&mut env, tq.state(), None);
    }
    open(&mut env, &tq);
    assert_eq!(status(&env, &tq), OPEN);
    assert!(NOW0 < tq.t0);
}

#[test]
fn pool_payee_below_rent_rejected_and_aliased_payee_accepted() {
    let mut env = Env::prefixed(BUILD, Opts::default());
    let rh = env.root_history();
    let wd = pool::proof("wd4"); // public_out = 4.5 SOL to X, open fee = 10,000
    let dep = pool::proof("dep_b"); // public_in = 0.5 SOL, open fee = 10,000
    let x = key(seed::RECIPIENT);
    let fresh_zero = key(0xe1);
    assert_eq!(env.lamports(&fresh_zero), 0);

    // 1. fee_recipient at 0 lamports receiving fee = 10,000 < rent_min_0 -> PAYEE_BELOW_RENT.
    let k_fee_sub = Keys { fee_recipient: fresh_zero, ..wd4_keys() };
    env.expect_custom(&[pool::transact(wd, &rh, &k_fee_sub)], pe::PAYEE_BELOW_RENT, "wd4: fee_recipient below rent");
    assert!(!spent(&env, wd.nf0()) && !spent(&env, wd.nf1()), "nullifiers unspent on fee_recipient below rent");

    let k_dep_sub = Keys {
        depositor: key(seed::DEPOSITOR),
        depositor_signs: true,
        fee_recipient: fresh_zero,
        ..Keys::payer_only(key(seed::PAYER))
    };
    env.expect_custom(&[pool::transact(dep, &rh, &k_dep_sub)], pe::PAYEE_BELOW_RENT, "dep_b: fee_recipient below rent");
    assert!(!spent(&env, dep.nf0()) && !spent(&env, dep.nf1()));

    // 2. recipient below rent for its data_len (non-aliased) -> PAYEE_BELOW_RENT.
    //    Use a data-laden account whose rent floor exceeds public_out (4.5 SOL) + fee (10,000).
    let data_len = 900_000usize;
    let min_bal = rent(&env, data_len);
    assert!(min_bal > wd.public_out + wd.fee, "min_bal ({min_bal}) must exceed public_out + fee");
    let non_system_owner = key(0xef);
    let start_aliased_ok = min_bal - wd.public_out - (wd.fee / 2);
    put(&mut env, x, start_aliased_ok, vec![0u8; data_len], non_system_owner);
    env.expect_custom(&[pool::transact(wd, &rh, &wd4_keys())], pe::PAYEE_BELOW_RENT, "wd4: recipient below rent");
    assert!(!spent(&env, wd.nf0()) && !spent(&env, wd.nf1()));

    // 3. Aliased recipient == fee_recipient still below rent after both credits -> PAYEE_BELOW_RENT.
    let k_aliased = Keys { recipient: x, fee_recipient: x, ..wd4_keys() };
    put(&mut env, x, min_bal - wd.public_out - wd.fee - 1, vec![0u8; data_len], non_system_owner);
    env.expect_custom(
        &[pool::transact(wd, &rh, &k_aliased)],
        pe::PAYEE_BELOW_RENT,
        "wd4: aliased recipient == fee_recipient 1 lamport below rent",
    );
    assert!(!spent(&env, wd.nf0()) && !spent(&env, wd.nf1()));

    // 4. Aliased recipient == fee_recipient below rent after public_out alone,
    //    but >= min_bal after public_out + fee -> deferred check accepts!
    put(&mut env, x, start_aliased_ok, vec![0u8; data_len], non_system_owner);
    env.send(&[pool::transact(wd, &rh, &k_aliased)]).expect("wd4: aliased payee meets rent after public_out + fee");
    assert_eq!(env.lamports(&x), start_aliased_ok + wd.public_out + wd.fee);
    assert!(spent(&env, wd.nf0()) && spent(&env, wd.nf1()));

    // And dep_b succeeds once fee_recipient meets rent_min_0.
    env.set_lamports(&fresh_zero, env.rent0 - dep.fee);
    env.send(&[pool::transact(dep, &rh, &k_dep_sub)]).expect("dep_b: fee_recipient at exact rent boundary");
    assert_eq!(env.lamports(&fresh_zero), env.rent0);
}

#[test]
fn pool_state_nonzero_reserved_rejected() {
    let mut env = Env::prefixed(BUILD, Opts::default());
    let rh = env.root_history();
    let p = pool::proof("wd4");
    let base = pool::transact(p, &rh, &wd4_keys());
    let ps = pool::pool_state();
    let ps_orig = env.account(&ps);

    // PoolState reserved_0 occupies bytes 4..8; reserved_1 occupies bytes 74..80.
    for (label, offset) in [
        ("PoolState._reserved_0[0] = 1", 4usize),
        ("PoolState._reserved_0[3] = 1", 7usize),
        ("PoolState._reserved_1[0] = 1", 74usize),
        ("PoolState._reserved_1[5] = 1", 79usize),
    ] {
        let mut a = ps_orig.clone().expect("pool_state");
        a.data[offset] = 1;
        env.svm.set_account(ps, a).expect("corrupt reserved byte");
        env.expect_custom(std::slice::from_ref(&base), pe::INVALID_POOL_STATE, label);
        restore(&mut env, ps, ps_orig.clone());
    }
    env.send(&[base]).expect("honest transact succeeds with zero reserved bytes");
}

#[test]
fn pool_groth16_infinity_proof_rejected() {
    let mut env = Env::prefixed(BUILD, Opts::default());
    let rh = env.root_history();
    let p = pool::proof("wd4");
    let k = wd4_keys();
    let (nf0, nf1) = p.nf_pdas();

    // Byte 0 is discriminator 0x01; proof is bytes 1..129: -A (1..33), B (33..97), C (97..129).
    for (label, range) in [
        ("compressed infinity in -A", 1usize..33usize),
        ("compressed infinity in B", 33usize..97usize),
        ("compressed infinity in C", 97usize..129usize),
    ] {
        let mut d = p.data();
        d[range.clone()].fill(0);
        d[range.start] = 0x40;
        env.expect_custom(&[pool::transact_raw(d, &rh, nf0, nf1, &k)], pe::INVALID_PROOF, label);
    }
    assert!(!spent(&env, p.nf0()) && !spent(&env, p.nf1()));
    env.send(&[pool::transact(p, &rh, &k)]).expect("honest proof succeeds");
}
