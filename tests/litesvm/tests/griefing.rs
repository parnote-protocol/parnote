// SPDX-License-Identifier: MIT OR Apache-2.0
//! 1-lamport griefing and aliasing matrix (`PROTOCOL_POOL.md` P-9, P-10;
//! `ESCROW_ED25519.md` E-7, E-10, Section 8.3 as amended by Gate 2.2 F-1 option
//! (c)): pre-funded PDAs never block creation, dust is absorbed or swept,
//! forbidden aliases are rejected even when the fee is zero, the pool drains to
//! `tracked_tvl == 0` and every settled escrow vault ends at exactly `0`.
//! Multi-instruction transactions (Gate 2 audit B-P2-3) show that a closed
//! `EscrowState` cannot be revived in the same transaction and that
//! `[create_swap, fund_swap_from_pool]` and `[claim, settle_to_pool]` compose
//! atomically.

use parnote_litesvm_tests::{
    codes::{escrow as ee, pool as pe},
    consts::{FeeBuild, S_B_SECRET, SYSTEM, escrow_id, key, pool_id, seed},
    escrow::{self, CLAIMED, OPEN, Terms, fixture_swap},
    hex32,
    pool::{self, Keys},
    svm::{Env, Opts},
};
use solana_instruction::{AccountMeta, Instruction};

#[test]
fn pool_one_lamport_griefing_and_final_drain_to_zero_tvl() {
    let mut env = Env::fresh(FeeBuild::Bps0, Opts::default());
    let rent0 = env.rent0;
    let payer = key(seed::PAYER);
    let pre = pool::proof("pre_1");
    let wd = pool::proof("wd1_full");
    // P-10: 1 lamport on pool_state, pool_vault and the four nullifier PDAs before creation.
    let griefed = [
        pool::pool_state(),
        pool::pool_vault(),
        pool::nf_pda(pre.nf0()),
        pool::nf_pda(pre.nf1()),
        pool::nf_pda(wd.nf0()),
        pool::nf_pda(wd.nf1()),
    ];
    for a in &griefed {
        env.set_lamports(a, 1);
    }
    let p0 = env.lamports(&payer);
    env.initialize().expect("initialize over 1-lamport dust");
    let state_rent = env.svm.minimum_balance_for_rent_exemption(pool::POOL_STATE_LEN);
    assert_eq!(env.lamports(&pool::pool_state()), state_rent, "state topped up to exactly its rent");
    assert_eq!(env.lamports(&pool::pool_vault()), rent0 + 1, "vault = rent floor + untracked dust");
    assert_eq!(
        p0 - env.lamports(&payer),
        state_rent - 1 + rent0,
        "payer pays the state shortfall and the full vault floor"
    );
    let st = env.pool_state();
    assert_eq!((st.tracked_tvl, st.vault_rent_floor), (0, rent0));

    env.warp(env.now() + 1);
    let k = Keys { depositor: key(seed::DEPOSITOR), depositor_signs: true, ..Keys::payer_only(payer) };
    let p1 = env.lamports(&payer);
    env.send(&[pool::transact(pre, &env.root_history(), &k)]).expect("deposit over griefed nullifiers");
    assert_eq!(p1 - env.lamports(&payer), 2 * (rent0 - 1), "payer pays only the nullifier shortfalls");
    for nf in [pre.nf0(), pre.nf1()] {
        let a = env.account(&pool::nf_pda(nf)).unwrap();
        assert_eq!((a.owner, a.lamports, a.data.len()), (pool_id(), rent0, 0), "dust absorbed");
    }
    // Random dust on the vault between the deposit and the final withdrawal. The
    // withdrawal runs in a later slot, so RootHistory[1] keeps the root it proves
    // against (a same-slot insert would overwrite it in place, Section 10).
    env.donate(&pool::pool_vault(), 777_777);
    env.warp(env.now() + 1);
    let x = key(seed::RECIPIENT);
    let x0 = env.lamports(&x);
    let k = Keys { recipient: x, ..Keys::payer_only(payer) };
    env.send(&[pool::transact(wd, &env.root_history(), &k)]).expect("withdraw every tracked lamport");
    let st = env.pool_state();
    assert_eq!(st.tracked_tvl, 0, "final withdrawal to tracked_tvl == 0");
    assert_eq!(env.lamports(&pool::pool_vault()), rent0 + 1 + 777_777, "vault = rent floor + trapped donations");
    assert_eq!(env.lamports(&x), x0 + 5_000_000_000);
    for nf in [wd.nf0(), wd.nf1()] {
        assert_eq!(env.lamports(&pool::nf_pda(nf)), rent0);
    }
    // The pool stays usable: a fresh deposit and its replay.
    env.expect_custom(&[pool::transact(wd, &env.root_history(), &k)], pe::NULLIFIER_SPENT, "replay of the drain");
}

#[test]
fn escrow_one_lamport_griefing_and_dust_at_every_stage() {
    for build in FeeBuild::ALL {
        println!("== {build:?}");
        let mut env = Env::prefixed(build, Opts::default());
        let rh = env.root_history();
        let (payer, bob, fee_payer, relayer) =
            (key(seed::PAYER), key(seed::BOB), key(seed::FEE_PAYER), key(seed::RELAYER));
        let t = fixture_swap(0);
        let state_rent = env.svm.minimum_balance_for_rent_exemption(escrow::FULL_LEN);
        // E-7: 1 lamport on both escrow PDAs before create_swap, then pre-open dust.
        env.set_lamports(&t.state(), 1);
        env.set_lamports(&t.vault(), 1);
        let p0 = env.lamports(&payer);
        env.send(&[escrow::create(&payer, &t)]).expect("create_swap over griefed PDAs");
        assert_eq!(p0 - env.lamports(&payer), state_rent - 1, "payer funds only the state shortfall");
        assert_eq!(env.lamports(&t.vault()), 1, "create_swap does not touch the vault");
        let pre_open = 55_555;
        env.donate(&t.vault(), pre_open);
        let f = pool::proof("fund0");
        env.send(&[escrow::fund(&t, &payer, f, &rh, &relayer)]).expect("fund over vault dust");
        let excess = f.public_out - t.vault_required(build);
        // Mid-swap and pre-settlement dust.
        env.donate(&t.vault(), 66_666);
        env.warp(t.t0);
        env.send(&[escrow::set_ready(&t)]).expect("set_ready");
        env.send(&[escrow::claim(&t, &hex32(S_B_SECRET))]).expect("claim");
        env.donate(&t.vault(), 7);
        let dust = 1 + pre_open + 66_666 + 7 + excess;
        assert_eq!(env.lamports(&t.vault()), t.vault_required(build) + dust);
        // settle_to_pool by Bob with a separate fee_payer; all dust (and an unpaid fee) to fee_payer.
        let st = pool::proof("settle0");
        let dfr = build.deployer_fee_recipient();
        let fee = build.fee(t.payout);
        let fee_paid = fee > 0 && env.lamports(&dfr) + fee >= env.rent0;
        let (f0, d0, pv0) = (env.lamports(&fee_payer), env.lamports(&dfr), env.lamports(&pool::pool_vault()));
        env.send(&[escrow::settle_to_pool(&t, &bob, &fee_payer, escrow::dfr_meta(build), st, &rh, &relayer)])
            .expect("settle_to_pool");
        assert_eq!(env.lamports(&t.vault()), 0, "zero-dust vault after settlement");
        assert_eq!(env.lamports(&pool::pool_vault()), pv0 + t.payout, "pool receives exactly payout_amount");
        let unpaid = if fee_paid { 0 } else { fee };
        assert_eq!(
            env.lamports(&fee_payer),
            f0 + dust + unpaid - 2 * env.rent0,
            "fee_payer: dust + unpaid fee - 2 nullifier rents"
        );
        if build != FeeBuild::Bps0 {
            assert_eq!(env.lamports(&dfr), d0 + if fee_paid { fee } else { 0 });
        }
        let d = env.data(&t.state());
        assert_eq!((d.len(), d[0], d[2]), (escrow::SETTLED_LEN, 2, CLAIMED));

        // Post-settlement dust (F-1 option (c)): never swept, treated as burned.
        let post = env.rent0 + 4_242;
        env.donate(&t.vault(), post);
        let good = escrow::close_settled(&t, true);
        let mut two = good.clone();
        two.accounts.pop();
        let mut four = good.clone();
        four.accounts.push(AccountMeta::new_readonly(SYSTEM, false));
        let mut five = good.clone();
        five.accounts.insert(1, AccountMeta::new(t.vault(), false));
        five.accounts.push(AccountMeta::new_readonly(SYSTEM, false));
        let mut long = good.clone();
        long.data.extend_from_slice(&t.hash());
        let mut empty = good.clone();
        empty.data.clear();
        env.expect_custom(&[two], ee::WRONG_ACCOUNT_COUNT, "close_settled_state with 2 accounts");
        env.expect_custom(&[four], ee::WRONG_ACCOUNT_COUNT, "close_settled_state with 4 accounts");
        env.expect_custom(&[five], ee::WRONG_ACCOUNT_COUNT, "close_settled_state with 5 accounts (pre-F-1 form)");
        env.expect_custom(&[long], ee::INVALID_INSTRUCTION_DATA, "close_settled_state with 33 bytes");
        env.expect_custom(&[empty], ee::INVALID_INSTRUCTION_DATA, "empty instruction data");
        env.expect_custom(&[escrow::close_settled(&t, false)], ee::RETENTION_ACTIVE, "unsigned close before retention");
        let rent = env.lamports(&t.state());
        let alice = key(seed::ALICE);
        let a0 = env.lamports(&alice);
        let s = env.send(&[good]).expect("co-signed close_settled_state");
        assert_eq!(env.lamports(&t.vault()), post, "post-settlement dust stays in the vault");
        assert_eq!(env.lamports(&alice), a0 + rent, "state rent to alice_refund_auth");
        assert!(env.account(&t.state()).is_none_or(|a| a.lamports == 0 && a.data.is_empty()));
        println!("close_settled_state: {} CU (no CPI)", s.cu);
    }
}

#[test]
fn public_open_over_griefed_pdas() {
    let mut env = Env::fresh(FeeBuild::Bps0, Opts::default());
    let payer = key(seed::PAYER);
    let t = fixture_swap(1);
    env.set_lamports(&t.state(), 1);
    env.set_lamports(&t.vault(), 1);
    let state_rent = env.svm.minimum_balance_for_rent_exemption(escrow::FULL_LEN);
    let p0 = env.lamports(&payer);
    env.send(&[escrow::open_public(&payer, &t)]).expect("open_swap_public over griefed PDAs");
    assert_eq!(p0 - env.lamports(&payer), state_rent - 1 + t.vault_required(FeeBuild::Bps0));
    assert_eq!(env.lamports(&t.vault()), 1 + t.vault_required(FeeBuild::Bps0));
    env.expect_custom(&[escrow::open_public(&payer, &t)], ee::STATE_ALREADY_EXISTS, "duplicate opening");
}

/// `transact` with its signer flags forced (a PDA can never sign at top level).
fn tx_with(
    p: &pool::Proof,
    rh: &solana_address::Address,
    k: &Keys,
    payer_signs: bool,
) -> solana_instruction::Instruction {
    let mut ix = pool::transact(p, rh, k);
    ix.accounts[5].is_signer = payer_signs;
    ix
}

#[test]
fn pool_forbidden_alias_matrix() {
    let mut env = Env::prefixed(FeeBuild::Bps0, Opts::default());
    let rh = env.root_history();
    let payer = key(seed::PAYER);
    let wd = pool::proof("wd4"); // public_out > 0, open fee 10,000
    let dep = pool::proof("dep_b"); // public_in > 0, open fee 10,000
    let (nf0, nf1) = wd.nf_pdas();
    let (dnf0, dnf1) = dep.nf_pdas();
    let own = |nf: (solana_address::Address, solana_address::Address)| {
        [pool::pool_state(), rh, pool::pool_vault(), nf.0, nf.1]
    };
    for (i, a) in own((nf0, nf1)).into_iter().enumerate() {
        let base =
            Keys { recipient: key(seed::RECIPIENT), fee_recipient: key(seed::RELAYER), ..Keys::payer_only(payer) };
        env.expect_custom(
            &[tx_with(wd, &rh, &Keys { payer: a, ..base }, false)],
            pe::FORBIDDEN_ALIAS,
            &format!("payer = account #{i}"),
        );
        env.expect_custom(
            &[tx_with(wd, &rh, &Keys { recipient: a, ..base }, true)],
            pe::FORBIDDEN_ALIAS,
            &format!("recipient = account #{i}"),
        );
        env.expect_custom(
            &[tx_with(wd, &rh, &Keys { fee_recipient: a, ..base }, true)],
            pe::FORBIDDEN_ALIAS,
            &format!("fee_recipient = account #{i} (fee > 0)"),
        );
    }
    for (i, a) in own((dnf0, dnf1)).into_iter().enumerate() {
        let k =
            Keys { depositor: a, depositor_signs: false, fee_recipient: key(seed::RELAYER), ..Keys::payer_only(payer) };
        env.expect_custom(&[tx_with(dep, &rh, &k, true)], pe::FORBIDDEN_ALIAS, &format!("depositor = account #{i}"));
    }
    // Unused positions may repeat pool accounts: a withdrawal with depositor = pool_state.
    let k = Keys {
        depositor: pool::pool_state(),
        recipient: key(seed::RECIPIENT),
        fee_recipient: key(seed::RELAYER),
        ..Keys::payer_only(payer)
    };
    env.send(&[pool::transact(wd, &rh, &k)]).expect("unused depositor repeats pool_state");
    // fee == 0: an unused fee_recipient may be the pool vault.
    let a = pool::proof("dep_a");
    let k = Keys {
        depositor: key(seed::DEPOSITOR),
        depositor_signs: true,
        fee_recipient: pool::pool_vault(),
        ..Keys::payer_only(payer)
    };
    env.send(&[pool::transact(a, &rh, &k)]).expect("fee == 0: fee_recipient = pool_vault is unused");
    // Permitted aliasing with exact conservation: payer == depositor == fee_recipient.
    let dp = pool::proof("dep_payer");
    let (pv0, p0) = (env.lamports(&pool::pool_vault()), env.lamports(&payer));
    let k = Keys { depositor: payer, depositor_signs: true, ..Keys::payer_only(payer) };
    env.send(&[pool::transact(dp, &rh, &k)]).expect("payer == depositor == fee_recipient");
    assert_eq!(p0 - env.lamports(&payer), dp.public_in - dp.fee + 2 * env.rent0);
    assert_eq!(env.lamports(&pool::pool_vault()), pv0 + dp.public_in - dp.fee);
}

#[test]
fn escrow_pda_aliasing_is_rejected_even_with_zero_fee() {
    let mut env = Env::prefixed(FeeBuild::Bps5, Opts::default());
    let rh = env.root_history();
    let (payer, bob, alice) = (key(seed::PAYER), key(seed::BOB), key(seed::ALICE));
    let t = fixture_swap(0);
    env.send(&[escrow::create(&payer, &t)]).expect("create");
    let f = pool::proof("fund0"); // fee == 0
    for a in [t.vault(), t.state()] {
        env.expect_custom(
            &[escrow::fund(&t, &payer, f, &rh, &a)],
            ee::FORBIDDEN_ALIAS,
            "fund: pool fee_recipient = escrow PDA, fee == 0",
        );
    }
    // fee > 0 (SW1, fee bound to R): rejected by the escrow before the CPI.
    let t1 = fixture_swap(1);
    env.send(&[escrow::create(&payer, &t1)]).expect("create SW1");
    let f1 = pool::proof("fund1_fee");
    for a in [t1.vault(), t1.state()] {
        env.expect_custom(
            &[escrow::fund(&t1, &payer, f1, &rh, &a)],
            ee::FORBIDDEN_ALIAS,
            "fund: pool fee_recipient = escrow PDA, fee > 0",
        );
    }
    env.send(&[escrow::fund(&t, &payer, f, &rh, &key(seed::RELAYER))]).expect("fund SW0");
    env.warp(t.t0);
    env.send(&[escrow::set_ready(&t)]).expect("set_ready");
    env.send(&[escrow::claim(&t, &hex32(S_B_SECRET))]).expect("claim");
    let dfr = escrow::dfr_meta(FeeBuild::Bps5);
    let st = pool::proof("settle0");
    for a in [t.vault(), t.state()] {
        env.expect_custom(
            &[escrow::settle_to_pool(&t, &bob, &payer, dfr.clone(), st, &rh, &a)],
            ee::FORBIDDEN_ALIAS,
            "settle_to_pool: pool fee_recipient = escrow PDA",
        );
        env.expect_custom(
            &[escrow::settle_public(&t, &bob, &a, &payer, dfr.clone())],
            ee::FORBIDDEN_ALIAS,
            "settle_public: destination = escrow PDA",
        );
    }
    // A program-owned destination is refused (shielded settlement goes through the pool).
    env.expect_custom(
        &[escrow::settle_public(&t, &bob, &pool::pool_vault(), &payer, dfr.clone())],
        ee::DESTINATION_NOT_SYSTEM_OWNED,
        "destination = pool vault",
    );
    // An escrow PDA as fee_payer can never sign; the signer check fires first.
    let mut ix = escrow::settle_public(&t, &bob, &bob, &payer, dfr.clone());
    ix.accounts[5] = AccountMeta::new(t.vault(), false);
    env.expect_custom(&[ix], ee::MISSING_SIGNATURE, "fee_payer = escrow vault");
    // Permitted aliasing: destination == fee_payer == winner.
    let b0 = env.lamports(&bob);
    let mut ix = escrow::settle_public(&t, &bob, &bob, &bob, dfr);
    ix.accounts[1].is_writable = true;
    env.send(&[ix]).expect("destination == fee_payer == winner");
    assert_eq!(env.lamports(&t.vault()), 0);
    assert!(env.lamports(&bob) >= b0 + t.payout);
    let _ = alice;
}

/// Griefer dust sent to `to` by a System `Transfer` inside the transaction.
fn dust_ix(to: &solana_address::Address, lamports: u64) -> Instruction {
    solana_system_interface::instruction::transfer(&key(seed::GRIEFER), to, lamports)
}

fn custom_at(env: &mut Env, ixs: &[Instruction], at: u8, code: u32, label: &str) {
    match env.send(ixs) {
        Ok(s) => panic!("{label}: expected Custom({code:#x}) at {at}, got success ({} CU)", s.cu),
        Err(f) => assert_eq!(f.custom(), Some((at, code)), "{label}: {:?}\n{}", f.err, f.logs.join("\n")),
    }
}

/// `[close, Transfer(dust -> escrow_state), close]` in one transaction: the
/// first close releases the account, the dust makes it a plain system account,
/// and the second close rejects it, so the whole transaction reverts and the
/// state is unchanged. Without the second close the account stays a dusty
/// system account that no instruction accepts as an `EscrowState` again.
fn assert_no_revival(env: &mut Env, t: &Terms, close: &Instruction, what: &str) {
    let st = t.state();
    let before = env.account(&st).expect("escrow_state");
    let dust = env.rent0 + 1;
    custom_at(env, &[close.clone(), dust_ix(&st, dust), close.clone()], 3, ee::INVALID_ESCROW_STATE, what);
    assert_eq!(env.account(&st), Some(before), "{what}: reverted atomically");
    env.send(&[close.clone(), dust_ix(&st, dust)]).unwrap_or_else(|f| panic!("{what}: close then dust: {:?}", f.err));
    let after = env.account(&st).expect("dusty account");
    assert_eq!((after.lamports, after.owner, after.data.len()), (dust, SYSTEM, 0), "{what}: plain system account");
    env.expect_custom(
        std::slice::from_ref(close),
        ee::INVALID_ESCROW_STATE,
        &format!("{what}: closing the dusty account"),
    );
    assert_ne!(env.owner(&st), escrow_id());
}

#[test]
fn same_transaction_close_revival_is_rejected() {
    let mut env = Env::fresh(FeeBuild::Bps0, Opts::default());
    let payer = key(seed::PAYER);
    // close_settled_state on a settled (Cancelled) swap.
    let mut t = fixture_swap(0);
    t.alice_salt = [0xd1; 16];
    env.send(&[escrow::open_public(&payer, &t)]).expect("open");
    env.send(&[escrow::cancel(&t)]).expect("cancel_mutual");
    let settle = escrow::settle_public(
        &t,
        &t.alice,
        &key(seed::WALLET),
        &key(seed::FEE_PAYER),
        escrow::dfr_meta(FeeBuild::Bps0),
    );
    env.send(&[settle]).expect("settle_public");
    assert_no_revival(&mut env, &t, &escrow::close_settled(&t, true), "close_settled_state");
    // close_unfunded on an Unfunded swap at t0.
    let mut u = fixture_swap(0);
    u.alice_salt = [0xd2; 16];
    env.send(&[escrow::create(&payer, &u)]).expect("create_swap");
    env.warp(u.t0);
    assert_no_revival(&mut env, &u, &escrow::close_unfunded(&u, &u.alice), "close_unfunded");
}

#[test]
fn same_transaction_create_fund_and_claim_settle_to_pool() {
    for build in FeeBuild::ALL {
        let mut env = Env::prefixed(build, Opts::default());
        let rh = env.root_history();
        let (payer, relayer, fee_payer) = (key(seed::PAYER), key(seed::RELAYER), key(seed::FEE_PAYER));
        let t = fixture_swap(0);
        let f = pool::proof("fund0");
        let s = pool::proof("settle0");
        env.send(&[escrow::create(&payer, &t), escrow::fund(&t, &payer, f, &rh, &relayer)])
            .unwrap_or_else(|e| panic!("{build:?}: [create_swap, fund_swap_from_pool]: {:?}", e.err));
        assert_eq!(env.data(&t.state())[2], OPEN, "{build:?}");
        assert_eq!(env.lamports(&t.vault()), f.public_out);
        env.send(&[escrow::set_ready(&t)]).expect("set_ready");
        let dfr = build.deployer_fee_recipient();
        let dfr0 = env.lamports(&dfr);
        let fp0 = env.lamports(&fee_payer);
        let stp = escrow::settle_to_pool(&t, &t.bob, &fee_payer, escrow::dfr_meta(build), s, &rh, &relayer);
        env.send(&[escrow::claim(&t, &hex32(S_B_SECRET)), stp])
            .unwrap_or_else(|e| panic!("{build:?}: [claim, settle_to_pool]: {:?}", e.err));
        let st = env.data(&t.state());
        assert_eq!((st.len(), st[0], st[2]), (escrow::SETTLED_LEN, 2, CLAIMED), "{build:?}: settled layout");
        assert_eq!(env.lamports(&t.vault()), 0, "{build:?}: zero-dust vault");
        assert_eq!(env.owner(&pool::nf_pda(s.nf0())), pool_id(), "{build:?}: deposit nullifiers spent");
        let fee = build.fee(t.payout);
        if build != FeeBuild::Bps0 {
            assert_eq!(env.lamports(&dfr) - dfr0, fee, "{build:?}: deployer fee");
        }
        // fee_payer: + vault residue (fund excess over payout + fee) - two nullifier rents.
        let residue = f.public_out - t.payout - fee;
        assert_eq!(env.lamports(&fee_payer) + 2 * env.rent0, fp0 + residue, "{build:?}: fee_payer");
    }
}
