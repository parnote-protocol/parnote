// SPDX-License-Identifier: MIT OR Apache-2.0
//! Adapter fee tests (ADR-003, `ESCROW_ED25519.md` Sections 3.1 and 7) on the
//! `DEPLOYER_FEE_BPS = 0`, `5` and `200` ELFs: exact `payout_amount` and
//! `deployer_fee` on `Claimed`, no fee on `Refunded`, `Cancelled` and `Punished`
//! (Bob receives `payout + fee` on `Punished`), the recipient is required
//! writable iff `status == Claimed && deployer_fee > 0 && payable`, and the
//! sub-rent fallback to `fee_payer` (Section 7.3) at its exact boundary, for
//! `settle_public` and `settle_to_pool`.

use parnote_litesvm_tests::{
    codes::escrow as e,
    consts::{FeeBuild, S_A_SECRET, S_B_SECRET, key, seed},
    escrow::{self, CANCELLED, CLAIMED, PUNISHED, REFUNDED, Terms, fixture_swap},
    hex32, pool,
    svm::{Env, Opts},
};
use solana_address::Address;
use solana_instruction::AccountMeta;
use solana_keypair::Keypair;
use solana_signer::Signer;

#[derive(Clone, Copy, Debug)]
enum Path {
    Claimed,
    RefundedOpen,
    RefundedReady,
    PunishedOpen,
    PunishedReady,
    CancelledOpen,
    CancelledReady,
}

const PATHS: [Path; 7] = [
    Path::Claimed,
    Path::RefundedOpen,
    Path::RefundedReady,
    Path::PunishedOpen,
    Path::PunishedReady,
    Path::CancelledOpen,
    Path::CancelledReady,
];

fn swap(salt: u8) -> Terms {
    let mut t = fixture_swap(0);
    t.alice_salt = [salt; 16];
    t.payout = 1_000_000_000;
    t.stipend = 1_000_000;
    t
}

/// Drives an opened swap to the terminal state of `path`; returns (status, stipend paid).
fn drive(env: &mut Env, t: &Terms, path: Path) -> (u8, bool) {
    let ready = matches!(path, Path::Claimed | Path::RefundedReady | Path::PunishedReady | Path::CancelledReady);
    if ready {
        env.send(&[escrow::set_ready(t)]).expect("set_ready");
    }
    let status = match path {
        Path::Claimed => {
            env.send(&[escrow::claim(t, &hex32(S_B_SECRET))]).expect("claim");
            CLAIMED
        }
        Path::RefundedOpen | Path::RefundedReady => {
            let at = if ready { env.now() + t.claim_window as i64 } else { t.t0 };
            env.warp(at.max(t.t0));
            env.send(&[escrow::refund(t, &hex32(S_A_SECRET))]).expect("refund");
            REFUNDED
        }
        Path::PunishedOpen | Path::PunishedReady => {
            env.warp(t.t2);
            env.send(&[escrow::punish(t)]).expect("punish");
            PUNISHED
        }
        Path::CancelledOpen | Path::CancelledReady => {
            env.send(&[escrow::cancel(t)]).expect("cancel_mutual");
            CANCELLED
        }
    };
    (status, ready)
}

#[test]
fn settle_public_fee_table_on_every_build_and_path() {
    for build in FeeBuild::ALL {
        let dfr = build.deployer_fee_recipient();
        for (i, path) in PATHS.into_iter().enumerate() {
            let mut env = Env::fresh(build, Opts::default());
            let (payer, fee_payer) = (key(seed::PAYER), key(seed::FEE_PAYER));
            let t = swap(0x70 + i as u8);
            let fee = build.fee(t.payout);
            env.send(&[escrow::open_public(&payer, &t)]).expect("open");
            assert_eq!(
                env.lamports(&t.vault()),
                t.payout + fee + t.stipend,
                "vault_required = payout + deployer_fee + stipend"
            );
            assert_eq!(escrow::u64_at(&env.data(&t.state()), 280), fee, "stored deployer_fee");
            let (status, stipend_paid) = drive(&mut env, &t, path);
            let dust = 12_345;
            env.donate(&t.vault(), dust);
            let winner = if matches!(status, CLAIMED | PUNISHED) { t.bob } else { t.alice };
            let dest = Keypair::new_from_array([0x90 + i as u8; 32]).pubkey();

            // Writable iff status == Claimed && deployer_fee > 0 (for a payable recipient).
            let ro = AccountMeta::new_readonly(dfr, false);
            if status == CLAIMED && fee > 0 {
                env.expect_custom(
                    &[escrow::settle_public(&t, &winner, &dest, &fee_payer, ro.clone())],
                    e::FEE_RECIPIENT_NOT_WRITABLE,
                    "read-only recipient, Claimed with fee > 0",
                );
            }
            let wrong = AccountMeta::new(key(seed::WALLET), false);
            env.expect_custom(
                &[escrow::settle_public(&t, &winner, &dest, &fee_payer, wrong)],
                e::WRONG_DEPLOYER_FEE_RECIPIENT,
                "wrong recipient",
            );

            let (f0, d0) = (env.lamports(&fee_payer), env.lamports(&dfr));
            let dfr_meta = if status == CLAIMED { escrow::dfr_meta(build) } else { ro };
            env.send(&[escrow::settle_public(&t, &winner, &dest, &fee_payer, dfr_meta)]).expect("settle_public");
            let winner_amount = t.winner_amount(status, stipend_paid, build);
            let paid = status == CLAIMED && fee > 0 && d0 + fee >= env.rent0;
            assert_eq!(env.lamports(&dest), winner_amount, "{build:?} {path:?}: destination");
            match status {
                CLAIMED => assert_eq!(winner_amount, t.payout),
                _ => assert_eq!(winner_amount, t.payout + fee + if stipend_paid { 0 } else { t.stipend }),
            }
            if build != FeeBuild::Bps0 {
                assert_eq!(env.lamports(&dfr), d0 + if paid { fee } else { 0 }, "{build:?} {path:?}: success-only fee");
            }
            let unpaid = if status == CLAIMED && !paid { fee } else { 0 };
            assert_eq!(
                env.lamports(&fee_payer),
                f0 + dust + unpaid,
                "{build:?} {path:?}: fee_payer gets dust + unpaid fee"
            );
            assert_eq!(env.lamports(&t.vault()), 0);
            println!(
                "{build:?} {path:?}: winner {winner_amount}, fee {fee} {}",
                if status == CLAIMED {
                    if paid { "paid" } else { "swept to fee_payer" }
                } else {
                    "returned to the winner"
                }
            );
        }
    }
}

/// Section 7.3 at its exact boundary, and `destination == DEPLOYER_FEE_RECIPIENT`.
#[test]
fn sub_rent_fee_fallback_boundary() {
    let build = FeeBuild::Bps5;
    let dfr = build.deployer_fee_recipient();
    let mut env = Env::fresh(build, Opts::default());
    let (payer, fee_payer) = (key(seed::PAYER), key(seed::FEE_PAYER));
    let fee = build.fee(1_000_000_000);
    assert!(fee < env.rent0, "a 5 bps fee on 1 SOL is below rent_min_0");
    let mut salt = 0x30;
    let mut claimed = |env: &mut Env| -> Terms {
        salt += 1;
        let t = swap(salt);
        env.send(&[escrow::open_public(&payer, &t)]).expect("open");
        drive(env, &t, Path::Claimed);
        t
    };
    for (start, paid) in [(0u64, false), (env.rent0 - fee - 1, false), (env.rent0 - fee, true), (env.rent0, true)] {
        let t = claimed(&mut env);
        env.set_lamports(&dfr, start);
        let f0 = env.lamports(&fee_payer);
        let dest = Keypair::new_from_array([0xb0 + (start % 7) as u8; 32]).pubkey();
        env.send(&[escrow::settle_public(&t, &t.bob, &dest, &fee_payer, escrow::dfr_meta(build))]).expect("settle");
        assert_eq!(env.lamports(&dfr), start + if paid { fee } else { 0 }, "recipient at {start}");
        assert_eq!(env.lamports(&fee_payer), f0 + if paid { 0 } else { fee });
        println!("recipient at {start}: fee {}", if paid { "paid" } else { "swept to fee_payer" });
    }
    // destination == DEPLOYER_FEE_RECIPIENT at 0 lamports: the fee condition reads the
    // live balance after the winner was paid, so the fee is paid.
    let t = claimed(&mut env);
    env.set_lamports(&dfr, 0);
    env.send(&[escrow::settle_public(&t, &t.bob, &dfr, &fee_payer, escrow::dfr_meta(build))])
        .expect("settle to the recipient itself");
    assert_eq!(env.lamports(&dfr), t.payout + fee, "exact conservation under aliasing");
}

#[test]
fn settle_to_pool_fees_with_real_proofs() {
    let relayer = key(seed::RELAYER);
    let (payer, fee_payer) = (key(seed::PAYER), key(seed::FEE_PAYER));
    // 5 bps: SW0 Claimed (fee paid even to a 0-lamport recipient: 1,000,000 >= rent)
    // and SW1 Refunded from Ready (winner = payout + fee, fee never paid).
    let build = FeeBuild::Bps5;
    let mut env = Env::prefixed(build, Opts::default());
    let rh = env.root_history();
    let dfr: Address = build.deployer_fee_recipient();
    let (t0, t1) = (fixture_swap(0), fixture_swap(1));
    for (t, f) in [(&t0, "fund0"), (&t1, "fund1")] {
        env.send(&[escrow::create(&payer, t)]).expect("create");
        env.send(&[escrow::fund(t, &payer, pool::proof(f), &rh, &relayer)]).expect("fund");
    }
    env.warp(t0.t0);
    env.send(&[escrow::set_ready(&t0)]).expect("set_ready");
    env.send(&[escrow::claim(&t0, &hex32(S_B_SECRET))]).expect("claim");
    let pv = env.lamports(&pool::pool_vault());
    env.send(&[escrow::settle_to_pool(
        &t0,
        &t0.bob,
        &fee_payer,
        escrow::dfr_meta(build),
        pool::proof("settle0"),
        &rh,
        &relayer,
    )])
    .expect("settle_to_pool Claimed");
    assert_eq!(env.lamports(&pool::pool_vault()), pv + t0.payout, "the pool receives exactly payout_amount");
    assert_eq!(env.lamports(&dfr), build.fee(t0.payout), "deployer_fee paid on Claimed");

    env.warp(t1.t0);
    env.send(&[escrow::set_ready(&t1)]).expect("set_ready");
    env.warp(env.now() + t1.claim_window as i64);
    env.send(&[escrow::refund(&t1, &hex32(S_A_SECRET))]).expect("refund from Ready");
    let d0 = env.lamports(&dfr);
    let dfr_meta = escrow::dfr_meta(build);
    env.expect_custom(
        &[escrow::settle_to_pool(&t1, &t1.alice, &fee_payer, dfr_meta.clone(), pool::proof("settle1"), &rh, &relayer)],
        e::DEPOSIT_REJECTED,
        "public_in = payout on Refunded",
    );
    env.expect_custom(
        &[escrow::settle_to_pool(
            &t1,
            &t1.alice,
            &fee_payer,
            dfr_meta.clone(),
            pool::proof("settle1_f5_st"),
            &rh,
            &relayer,
        )],
        e::DEPOSIT_REJECTED,
        "stipend already disbursed",
    );
    let pv = env.lamports(&pool::pool_vault());
    env.send(&[escrow::settle_to_pool(&t1, &t1.alice, &fee_payer, dfr_meta, pool::proof("settle1_f5"), &rh, &relayer)])
        .expect("settle_to_pool Refunded");
    assert_eq!(
        env.lamports(&pool::pool_vault()),
        pv + t1.payout + build.fee(t1.payout),
        "payout + fee back to Alice's notes"
    );
    assert_eq!(env.lamports(&dfr), d0, "no fee on Refunded");

    // 200 bps: SW2 Punished from Open (Bob gets payout + fee + stipend).
    let build = FeeBuild::Bps200;
    let mut env = Env::prefixed(build, Opts::default());
    let rh = env.root_history();
    let t2 = fixture_swap(2);
    env.send(&[escrow::create(&payer, &t2)]).expect("create");
    env.send(&[escrow::fund(&t2, &payer, pool::proof("fund2"), &rh, &relayer)]).expect("fund");
    env.warp(t2.t2);
    env.send(&[escrow::punish(&t2)]).expect("punish from Open");
    let pv = env.lamports(&pool::pool_vault());
    let d0 = env.lamports(&build.deployer_fee_recipient());
    env.send(&[escrow::settle_to_pool(
        &t2,
        &t2.bob,
        &fee_payer,
        escrow::dfr_meta(build),
        pool::proof("settle2_f200_st"),
        &rh,
        &relayer,
    )])
    .expect("settle_to_pool Punished");
    assert_eq!(
        env.lamports(&pool::pool_vault()),
        pv + t2.payout + build.fee(t2.payout) + t2.stipend,
        "Punished: Bob gets payout + fee + stipend"
    );
    assert_eq!(env.lamports(&build.deployer_fee_recipient()), d0, "no fee on Punished");
}
