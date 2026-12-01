// SPDX-License-Identifier: MIT OR Apache-2.0
//! Instruction ripping and the `0x02` adapter-binding rule (Gate 2.1 audit P0-1
//! regression, `PROTOCOL_POOL.md` Section 5.2.1 rule 4, `CPI_INTERFACE.md`
//! Section 3 item 4, `ESCROW_ED25519.md` E-9): a top-level `transact` paying the
//! escrow vault reverts and spends nothing; `create_swap` then
//! `fund_swap_from_pool` succeeds with the same proof; `close_unfunded` reclaims
//! the state rent and the vault dust from `t0`.

use parnote_litesvm_tests::{
    codes::{escrow as ee, pool as pe},
    consts::{FeeBuild, key, pool_id, seed},
    escrow::{self, FullFields, OPEN, UNFUNDED, fixture_swap},
    pool::{self, Keys},
    svm::{Env, Opts},
};

fn spent(env: &Env, nf: &[u8; 32]) -> bool {
    env.owner(&pool::nf_pda(nf)) == pool_id()
}

#[test]
fn ripped_fund_transact_reverts_and_the_cpi_succeeds() {
    for build in FeeBuild::ALL {
        println!("== {build:?}");
        let mut env = Env::prefixed(build, Opts::default());
        let rh = env.root_history();
        let payer = key(seed::PAYER);
        let t = fixture_swap(0);
        let p = pool::proof("fund0");
        // The fixture's ext_hash binds recipient = SW0 vault and adapter_data_hash = terms_hash.
        let ext = pool::ext_hash(
            &pool_id(),
            0x02,
            &payer,
            &t.vault(),
            &payer,
            Some(&t.hash()),
            0,
            p.public_out,
            0,
            &p.ct0,
            &p.ct1,
        );
        assert_eq!(ext, p.publics[6], "fund0 binds the SW0 vault and terms_hash");
        assert_eq!(p.adapter_data_hash, Some(t.hash()));
        env.send(&[escrow::create(&payer, &t)]).expect("create_swap (Tx 1)");
        let tracked = env.pool_state().tracked_tvl;
        let acc = env.pool_state().sync_accumulator;

        // 1. The withdrawal ripped out as a top-level transact: recipient = vault (a PDA,
        //    cannot sign at top level), flags 0x02, adapter_data_hash = terms_hash.
        let ripped = Keys { recipient: t.vault(), recipient_signs: false, ..Keys::payer_only(payer) };
        env.expect_custom(&[pool::transact(p, &rh, &ripped)], pe::RECIPIENT_NOT_SIGNER, "ripped fund transact");
        // 2. The same without bit 1 (and without the hash): the proof binds 0x02, so it fails.
        let mut d = p.data();
        d.truncate(494);
        d[315] &= !0x02;
        let (nf0, nf1) = p.nf_pdas();
        env.expect_custom(
            &[pool::transact_raw(d, &rh, nf0, nf1, &ripped)],
            pe::INVALID_PROOF,
            "unbound copy of the fund proof",
        );
        // 3. A ripped settlement deposit (depositor = vault, unsigned at top level).
        let st = pool::proof("settle0");
        let dep = Keys { depositor: t.vault(), depositor_signs: false, ..Keys::payer_only(payer) };
        env.expect_custom(&[pool::transact(st, &rh, &dep)], pe::MISSING_SIGNATURE, "ripped settle_to_pool deposit");
        // Nothing moved: nullifiers unspent, vault empty, pool state unchanged.
        assert!(!spent(&env, p.nf0()) && !spent(&env, p.nf1()));
        assert_eq!(env.lamports(&t.vault()), 0, "no orphaned vault lamports");
        assert_eq!(env.pool_state().tracked_tvl, tracked);
        assert_eq!(env.pool_state().sync_accumulator, acc);
        assert_eq!(env.data(&t.state())[2], UNFUNDED);

        // 4. The proof is still usable through the adapter's invoke_signed CPI.
        let s = env.send(&[escrow::fund(&t, &payer, p, &rh, &key(seed::RELAYER))]).expect("fund_swap_from_pool (Tx 2)");
        assert!(s.cu <= 280_000, "CPI_INTERFACE.md Section 7: {} CU", s.cu);
        assert!(spent(&env, p.nf0()) && spent(&env, p.nf1()));
        assert_eq!(env.lamports(&t.vault()), p.public_out);
        assert!(p.public_out >= t.vault_required(build));
        assert_eq!(env.pool_state().tracked_tvl, tracked - p.public_out);
        let want = escrow::encode_full(
            &t,
            &FullFields {
                status: OPEN,
                deployer_fee: build.fee(t.payout),
                open_ts: env.data(&t.state())[296..304].try_into().map(i64::from_le_bytes).unwrap(),
                ..Default::default()
            },
        );
        assert_eq!(env.data(&t.state()), want.to_vec(), "Unfunded -> Open, full layout");
        // 5. After the CPI the ripped copy is a plain double spend.
        env.expect_custom(&[pool::transact(p, &rh, &ripped)], pe::RECIPIENT_NOT_SIGNER, "ripped copy after funding");
        env.expect_custom(&[escrow::fund(&t, &payer, p, &rh, &key(seed::RELAYER))], ee::WRONG_STATUS, "second fund");
        println!("fund_swap_from_pool: {} CU", s.cu);
    }
}

#[test]
fn fund_window_and_close_unfunded_reclaim_rent_and_dust() {
    let mut env = Env::prefixed(FeeBuild::Bps0, Opts::default());
    let rh = env.root_history();
    let payer = key(seed::PAYER);
    let alice = key(seed::ALICE);
    let relayer = key(seed::RELAYER);
    // SW1: created, funded too late (now >= t0) -> WindowClosed; then closed.
    let t = fixture_swap(1);
    env.send(&[escrow::create(&payer, &t)]).expect("create_swap");
    let dust = env.rent0 + 4_321;
    env.donate(&t.vault(), dust);
    env.expect_custom(&[escrow::close_unfunded(&t, &alice)], ee::WINDOW_CLOSED, "close_unfunded before t0");
    env.expect_custom(&[escrow::close_unfunded(&t, &key(seed::BOB))], ee::WRONG_AUTHORITY, "close_unfunded to bob");
    env.warp(t.t0);
    env.expect_custom(
        &[escrow::fund(&t, &payer, pool::proof("fund1"), &rh, &relayer)],
        ee::WINDOW_CLOSED,
        "fund at now == t0",
    );
    // No swap edge is enabled in Unfunded.
    env.expect_custom(&[escrow::set_ready(&t)], ee::WRONG_STATUS, "set_ready on Unfunded");
    env.expect_custom(&[escrow::punish(&t)], ee::WRONG_STATUS, "punish on Unfunded");
    env.expect_custom(&[escrow::cancel(&t)], ee::WRONG_STATUS, "cancel on Unfunded");
    env.expect_custom(&[escrow::refund(&t, &[1; 32])], ee::WRONG_STATUS, "refund on Unfunded");
    let rent = env.lamports(&t.state());
    let a0 = env.lamports(&alice);
    let s = env.send(&[escrow::close_unfunded(&t, &alice)]).expect("close_unfunded (permissionless at t0)");
    assert_eq!(env.lamports(&t.vault()), 0, "vault ends at exactly 0");
    assert_eq!(env.lamports(&alice), a0 + rent + dust, "state rent and vault dust to alice_refund_auth");
    assert!(env.account(&t.state()).is_none_or(|a| a.lamports == 0 && a.data.is_empty()), "state closed");
    // After t0 the same terms can never be opened again; the proof was never spent.
    env.expect_custom(&[escrow::create(&payer, &t)], ee::WINDOW_GUARD, "create_swap after t0");
    env.expect_custom(&[escrow::open_public(&payer, &t)], ee::WINDOW_GUARD, "open_swap_public after t0");
    let f = pool::proof("fund1");
    assert!(!spent(&env, f.nf0()) && !spent(&env, f.nf1()));
    println!("close_unfunded: {} CU", s.cu);
}
