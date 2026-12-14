// SPDX-License-Identifier: CC0-1.0
//! Property tests for the parnote-escrow-ed25519 reference model.

use parnote_spec_ref_state_machine::escrow::*;
use parnote_spec_ref_state_machine::toy::{Q, ToyGroup, ToyPoint};
use proptest::prelude::*;

type E = Escrow<ToyPoint, u64>;

const RENT: u64 = 890_880;
/// Rent-exempt minimum of a 400-byte account at the current rent parameters.
const STATE_RENT: u64 = 3_674_880;
const TAG: [u8; 16] = *b"zephyr:ZPH\0\0\0\0\0\0";
/// A non-zero opaque `integrator_id` (every value is valid; `0` = no integrator).
const INTEGRATOR: u32 = 0x0001_e240;

#[derive(Clone, Copy, Debug)]
struct Win {
    open_ts: i64,
    t0: i64,
    trd: i64,
    cw: u32,
    t2: i64,
}

/// Every parameter set accepted by the window guards (guards hold by construction),
/// biased towards the boundaries.
fn valid_windows() -> impl Strategy<Value = Win> {
    (
        1_600_000_000i64..2_000_000_000,
        prop_oneof![Just(1i64), 1i64..400_000],
        prop_oneof![Just(0i64), 0i64..400_000],
        prop_oneof![Just(MIN_CLAIM_WINDOW_S as u32), 1_200u32..400_000],
        prop_oneof![Just(0i64), 0i64..120, 0i64..3_000_000],
    )
        .prop_map(|(o, d0, d1, cw, d2)| {
        let t0 = o + d0;
        let trd = t0 + d1;
        Win { open_ts: o, t0, trd, cw, t2: trd + cw as i64 + MIN_REFUND_WINDOW_S + d2 }
    })
}

fn keys(sa: u64, sb: u64) -> (u64, u64, ToyPoint, ToyPoint, ToyPoint, ToyPoint) {
    (sa, sb, ToyPoint::new(sa), ToyPoint::new(sb), ToyPoint::new(sa.wrapping_mul(7) % Q + 1), ToyPoint::new(sb.wrapping_mul(11) % Q + 1))
}

fn terms(w: Win, sa: ToyPoint, sb: ToyPoint, ua: ToyPoint, ub: ToyPoint, payout: u64, stipend: u64) -> Terms<ToyPoint> {
    Terms { asset_chain_tag: TAG, s_a: sa, s_b: sb, u_a: ua, u_b: ub, payout_amount: payout, claim_stipend: stipend, t0: w.t0, t_ready_deadline: w.trd, claim_window: w.cw, t2: w.t2, integrator_id: INTEGRATOR }
}

fn rich() -> Ledger {
    Ledger::default().with(Acct::Payer, 100_000_000_000_000).with(Acct::PoolVault, 100_000_000_000_000)
}

/// A swap opened with `open_swap_public` (payout 1 SOL, no stipend, 5 bps).
fn open_public(w: Win, sa: ToyPoint, sb: ToyPoint, ua: ToyPoint, ub: ToyPoint, l: &mut Ledger) -> E {
    E::open_swap_public(&ToyGroup, terms(w, sa, sb, ua, ub, 1_000_000_000, 0), w.open_ts, 5, RENT, STATE_RENT, l).unwrap()
}

const PUBLIC: Settlement = Settlement::Public { destination: Acct::Wallet };
const ACC: SettleAccounts = SettleAccounts {
    fee_payer: Acct::FeePayer,
    deployer_fee_recipient_is_escrow_pda: false,
    deployer_fee_recipient_writable: true,
    deployer_fee_recipient_unpayable: false,
};

fn boundary_times(w: &Win, tcd: Option<i64>) -> Vec<i64> {
    let mut v = vec![i64::MIN, i64::MAX, 0];
    let mut pts = vec![w.open_ts, w.t0, w.trd, w.t2];
    if let Some(t) = tcd {
        pts.push(t);
        pts.push(t - SDK_CLAIM_CUTOFF_S);
        pts.push(t + SDK_REFUND_START_DELAY_S);
    }
    pts.push(w.t2 - SDK_REFUND_CUTOFF_S);
    for p in pts {
        for d in -2..=2 {
            v.push(p.saturating_add(d));
        }
    }
    v
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2048, .. ProptestConfig::default() })]

    /// The guards accept exactly the guarded windows; the generated ones always pass.
    #[test]
    fn generated_windows_pass_guards(w in valid_windows()) {
        prop_assert!(window_guards(w.open_ts, w.t0, w.trd, w.cw, w.t2));
    }

    /// Guard violations (one coordinate perturbed) are rejected.
    #[test]
    fn guard_violations_rejected(w in valid_windows(), k in 0usize..4, d in 1i64..10_000) {
        let (mut o, mut t0, trd, mut cw, mut t2) = (w.open_ts, w.t0, w.trd, w.cw as i64, w.t2);
        match k {
            0 => o = t0 + d - 1,                              // open_ts >= t0
            1 => t0 = trd + d,                                // t0 > t_ready_deadline
            2 => cw = (MIN_CLAIM_WINDOW_S - d).max(0),        // claim_window < 1200
            _ => t2 = trd + cw + MIN_REFUND_WINDOW_S - d,     // refund window shorter than 86400
        }
        prop_assert!(!window_guards(o, t0, trd, cw as u32, t2));
    }

    /// Strict window disjointness for ALL `now` and every reachable non-terminal state,
    /// a non-empty Ready refund window, non-empty SDK signing windows, and a real
    /// (non-punish) honest exit from every non-terminal state.
    #[test]
    fn windows_disjoint_and_refund_window_nonempty(w in valid_windows(), sr_off in prop_oneof![Just(i64::MAX / 4), 0i64..400_000], nows in proptest::collection::vec(any::<i64>(), 64)) {
        let g = ToyGroup;
        let (_, _, sa, sb, ua, ub) = keys(5, 9);
        let mut l = rich();
        // Unfunded: no swap edge is enabled; exactly one of fund / close_unfunded is, at every `now`.
        let mut u = E::create_swap(&g, terms(w, sa, sb, ua, ub, 1_000_000_000, 0), w.open_ts, 5, RENT, STATE_RENT, &mut l).unwrap();
        for now in nows.iter().copied().chain(boundary_times(&w, None)) {
            prop_assert!(!u.can_set_ready(now) && !u.can_claim(now) && !u.can_refund(now) && !u.can_punish(now, 0, 0) && !u.can_cancel());
            prop_assert!(u.can_fund(now) != u.can_close_unfunded(now));
            prop_assert_eq!(u.can_fund(now), now < w.t0);
        }
        prop_assert_eq!(u.set_ready(w.open_ts, RENT, false, &mut l), Err(EscrowError::WrongStatus));
        prop_assert_eq!(u.punish(i64::MAX, 0, 0), Err(EscrowError::WrongStatus));
        prop_assert_eq!(u.cancel_mutual(), Err(EscrowError::WrongStatus));
        prop_assert_eq!(u.settle(w.open_ts, PUBLIC, ACC, RENT, &mut l), Err(EscrowError::WrongStatus));

        let mut e = open_public(w, sa, sb, ua, ub, &mut rich());
        // Open: claim unreachable; refund and cancel stay enabled at/after t2 (overlap punish).
        for now in nows.iter().copied().chain(boundary_times(&w, None)) {
            prop_assert!(!e.can_claim(now));
            prop_assert!(!e.can_fund(now) && !e.can_close_unfunded(now));
            prop_assert!(e.can_cancel());
            if now < w.t2 {
                prop_assert!(e.can_refund(now.max(w.t0)), "Open: no honest exit at {now}");
                prop_assert!(!e.can_punish(now, 0, 0));
            } else {
                prop_assert!(e.can_punish(now, 0, 0));
                prop_assert!(!e.can_punish(now, 1_000 + RESTART_PUNISH_GRACE_SLOTS - 1, 1_000));
                prop_assert!(e.can_punish(now, 1_000 + RESTART_PUNISH_GRACE_SLOTS, 1_000));
                prop_assert!(e.can_refund(now) && e.can_cancel());
            }
        }
        // The SDK refund signing window from Open, [t0, t2 - 900], is non-empty.
        prop_assert!(w.t0 <= w.t2 - SDK_REFUND_CUTOFF_S && e.can_refund(w.t2 - SDK_REFUND_CUTOFF_S));
        // Ready, at an arbitrary valid set_ready time.
        let sr = (w.open_ts + 1).saturating_add(sr_off).min(w.trd);
        let mut l = rich().with(Acct::Vault, 10_000_000_000);
        e.set_ready(sr, RENT, false, &mut l).unwrap();
        let tcd = e.t_claim_deadline;
        for now in nows.iter().copied().chain(boundary_times(&w, Some(tcd))) {
            prop_assert!(!(e.can_claim(now) && e.can_refund(now)), "claim/refund overlap at {now}");
            prop_assert!(!(e.can_claim(now) && e.can_punish(now, 0, 0)), "claim/punish overlap at {now}");
            prop_assert!(e.can_cancel());
            if now < w.t2 {
                prop_assert!(e.can_claim(now) || e.can_refund(now), "Ready: neither claim nor refund at {now}");
                prop_assert!(e.can_refund(now.max(tcd)), "Ready: no honest refund exit at or after {now}");
                prop_assert!(!e.can_punish(now, 0, 0));
                // SDK liveness: any Alice online at some now <= t2 - 900 has a signable refund time.
                if now <= w.t2 - SDK_REFUND_CUTOFF_S {
                    let sign_at = now.max(tcd + SDK_REFUND_START_DELAY_S);
                    prop_assert!(sign_at <= w.t2 - SDK_REFUND_CUTOFF_S && e.can_refund(sign_at));
                }
            } else {
                prop_assert!(e.can_punish(now, 0, 0) && !e.can_claim(now));
                prop_assert!(!e.can_punish(now, 1_000 + RESTART_PUNISH_GRACE_SLOTS - 1, 1_000));
                prop_assert!(e.can_refund(now) && e.can_cancel());
            }
        }
        // Non-empty Ready refund window of at least 86,400 s; SDK signing window at least 85,440 s.
        prop_assert!(w.t2 - tcd >= MIN_REFUND_WINDOW_S);
        prop_assert!(e.can_refund(tcd) && e.can_refund(w.t2 - 1) && e.can_refund(w.t2));
        let (lo, hi) = e.sdk_refund_window_ready();
        prop_assert!(hi - lo >= MIN_REFUND_WINDOW_S - SDK_REFUND_CUTOFF_S - SDK_REFUND_START_DELAY_S, "SDK refund signing window too short");
        prop_assert!(hi - lo >= 85_440);
        // SDK claim signing window [set_ready, tcd - 600] is non-empty and inside the claim window.
        prop_assert!(sr <= tcd - SDK_CLAIM_CUTOFF_S && e.can_claim(tcd - SDK_CLAIM_CUTOFF_S));
    }
}

#[derive(Clone, Copy, Debug)]
enum Path {
    Claim,
    RefundOpen,
    RefundReady,
    PunishOpen,
    PunishReady,
    CancelOpen,
    CancelReady,
}

fn any_path() -> impl Strategy<Value = Path> {
    prop_oneof![
        Just(Path::Claim),
        Just(Path::RefundOpen),
        Just(Path::RefundReady),
        Just(Path::PunishOpen),
        Just(Path::PunishReady),
        Just(Path::CancelOpen),
        Just(Path::CancelReady),
    ]
}

/// Caller-chosen accounts that the rules allow (any aliasing among them and the fixed accounts).
fn any_free_acct() -> impl Strategy<Value = Acct> {
    prop_oneof![
        Just(Acct::Wallet), Just(Acct::FeePayer), Just(Acct::DeployerFeeRecipient), Just(Acct::Relayer),
        Just(Acct::AliceRefundAuth), Just(Acct::BobClaimAuth), Just(Acct::Payer), Just(Acct::Griefer),
    ]
}

fn any_acct() -> impl Strategy<Value = Acct> {
    proptest::sample::select(Acct::ALL.to_vec())
}

#[derive(Clone, Copy, Debug)]
struct Money {
    rent: u64,
    bps: u16,
    payout: u64,
    stipend: u64,
    pre_dust: u64,
    dust_mid: u64,
    dust_late: u64,
    dust_post: u64,
    fee_rcpt0: u64,
    bob0: u64,
    shielded: bool,
    frontrun_public: bool,
    to_pool: bool,
    pool_reject_first: bool,
    pool_fee: u64,
    bob_unpayable: bool,
    bob_rent_mult: u64,
    dfr_unpayable: bool,
    dfr_rent_mult: u64,
}

fn any_money() -> impl Strategy<Value = Money> {
    (
        prop_oneof![Just(890_880u64), 1u64..5_000_000],
        0u16..=MAX_DEPLOYER_FEE_BPS,
        0u64..20_000_000_000_000,
        prop_oneof![Just(0u64), 0u64..100_000_000],
        (prop_oneof![Just(0u64), Just(1u64), 0u64..10_000_000_000], prop_oneof![Just(0u64), Just(1u64), 0u64..10_000_000_000]),
        (prop_oneof![Just(0u64), Just(1u64), 0u64..10_000_000_000], prop_oneof![Just(0u64), Just(1u64), 0u64..10_000_000_000]),
        prop_oneof![Just(0u64), 0u64..2_000_000],
        prop_oneof![Just(0u64), 0u64..2_000_000],
        (any::<bool>(), any::<bool>()),
        (any::<bool>(), any::<bool>(), prop_oneof![Just(0u64), 0u64..20_000]),
        (any::<bool>(), prop_oneof![Just(1u64), Just(2u64), Just(4u64)], any::<bool>(), prop_oneof![Just(1u64), Just(2u64), Just(4u64)]),
    )
        .prop_map(|(rent, bps, payout, stipend, (pre_dust, dust_mid), (dust_late, dust_post), fee_rcpt0, bob0, (shielded, frontrun_public), (to_pool, pool_reject_first, pool_fee), (bob_unpayable, bob_rent_mult, dfr_unpayable, dfr_rent_mult))| Money {
            rent,
            bps,
            payout: payout.max(rent).max(20_000),
            stipend: if stipend == 0 { 0 } else { stipend.max(rent) },
            pre_dust,
            dust_mid,
            dust_late,
            dust_post,
            fee_rcpt0,
            bob0,
            shielded,
            frontrun_public,
            to_pool,
            pool_reject_first,
            pool_fee,
            bob_unpayable,
            bob_rent_mult,
            dfr_unpayable,
            dfr_rent_mult,
        })
}

fn donate(l: &mut Ledger, amt: u64) {
    assert!(l.transfer(Acct::Griefer, Acct::Vault, amt));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4096, .. ProptestConfig::default() })]

    /// Exact lamport conservation, exact ADR-003 payout table, and a 0-lamport final
    /// escrow_vault_pda across every terminal state, both opening flows (2-transaction
    /// shielded and single-instruction public), DEPLOYER_FEE_BPS in 0..=200, arbitrary griefer
    /// dust (before open, mid-swap, before settle and after settle), and EVERY permitted
    /// aliasing of `destination`, `fee_payer` and the pool `fee_recipient`.
    #[test]
    fn lamport_conservation_and_zero_vault(
        w in valid_windows(), path in any_path(), m in any_money(), sa in 1u64..Q, sb in 1u64..Q,
        destination in any_free_acct(), fee_payer in any_free_acct(), relayer in any_free_acct(),
    ) {
        prop_assume!(sa != sb && (sa + sb) % Q != 0);
        let g = ToyGroup;
        let (sa_s, sb_s, sa_p, sb_p, ua, ub) = keys(sa, sb);
        let fee = deployer_fee(m.payout, m.bps);
        let required = m.payout + fee + m.stipend;
        let mut l = Ledger::default()
            .with(Acct::Payer, required + STATE_RENT + 1_000_000)
            .with(Acct::PoolVault, required + 50_000_000)
            .with(Acct::Griefer, 40_000_000_000)
            .with(Acct::DeployerFeeRecipient, m.fee_rcpt0)
            .with(Acct::BobClaimAuth, m.bob0)
            .with(Acct::FeePayer, 5_000_000);
        donate(&mut l, m.pre_dust);
        let total0 = l.total();
        let t = terms(w, sa_p, sb_p, ua, ub, m.payout, m.stipend);
        let mut e = if m.shielded {
            // Tx 1 create_swap, then Tx 2 fund_swap_from_pool (CPI withdrawal into the vault).
            let mut e = E::create_swap(&g, t, w.open_ts, m.bps, m.rent, STATE_RENT, &mut l).unwrap();
            prop_assert_eq!(e.status, Status::Unfunded);
            prop_assert_eq!(l.get(Acct::Vault), m.pre_dust, "create_swap moves no swap funds");
            let wd = PoolWithdrawal { accepted: true, public_out: required, pool_fee: m.pool_fee, pool_fee_recipient: relayer };
            // A rejected pool withdrawal and a late funding are atomic no-ops.
            let snap = l;
            prop_assert_eq!(e.fund_swap_from_pool(w.open_ts, PoolWithdrawal { accepted: false, ..wd }, &mut l), Err(EscrowError::WithdrawalRejected));
            prop_assert_eq!(e.fund_swap_from_pool(w.t0, wd, &mut l), Err(EscrowError::WindowClosed));
            if required > m.pre_dust {
                let short = PoolWithdrawal { public_out: required - m.pre_dust - 1, ..wd };
                prop_assert!(e.fund_swap_from_pool(w.open_ts, short, &mut l).is_err(), "vault below vault_required");
            }
            prop_assert_eq!(l, snap);
            prop_assert_eq!(e.status, Status::Unfunded);
            e.fund_swap_from_pool(w.t0 - 1, wd, &mut l).unwrap();
            prop_assert_eq!(e.fund_swap_from_pool(w.t0 - 1, wd, &mut l), Err(EscrowError::WrongStatus));
            prop_assert_eq!(e.close_unfunded(w.t0, &mut l), Err(EscrowError::WrongStatus));
            e
        } else if m.frontrun_public {
            // Front-run create_swap followed by open_swap_public over Unfunded.
            let mut e = E::create_swap(&g, t, w.open_ts, m.bps, m.rent, STATE_RENT, &mut l).unwrap();
            prop_assert_eq!(e.status, Status::Unfunded);
            prop_assert_eq!(e.fund_unfunded_public(w.t0, STATE_RENT, &mut l), Err(EscrowError::WindowClosed));
            prop_assert_eq!(e.fund_unfunded_public(w.t0 - 1, STATE_RENT, &mut l), Ok(required));
            prop_assert_eq!(e.open_ts, w.open_ts);
            prop_assert_eq!(e.fund_unfunded_public(w.t0 - 1, STATE_RENT, &mut l), Err(EscrowError::WrongStatus));
            e
        } else {
            E::open_swap_public(&g, t, w.open_ts, m.bps, m.rent, STATE_RENT, &mut l).unwrap()
        };
        prop_assert_eq!(e.status, Status::Open);
        prop_assert_eq!(e.deployer_fee, fee);
        prop_assert_eq!(l.get(Acct::Vault), required + m.pre_dust);
        prop_assert_eq!(l.get(Acct::State), STATE_RENT);
        donate(&mut l, m.dust_mid);
        prop_assert_eq!(l.total(), total0);

        let ready = matches!(path, Path::Claim | Path::RefundReady | Path::PunishReady | Path::CancelReady);
        let bob_rent_min = m.rent.saturating_mul(m.bob_rent_mult);
        let dfr_rent_min = m.rent.saturating_mul(m.dfr_rent_mult);
        if ready {
            let bob_before = l.get(Acct::BobClaimAuth);
            let paid_st = e.set_ready(w.t0.min(w.trd), bob_rent_min, m.bob_unpayable, &mut l).unwrap();
            let expect_disburse = m.stipend > 0 && !m.bob_unpayable && (bob_before as u128 + m.stipend as u128 >= bob_rent_min as u128);
            prop_assert_eq!(e.stipend_disbursed, expect_disburse);
            prop_assert_eq!(paid_st, if expect_disburse { m.stipend } else { 0 });
            prop_assert_eq!(l.get(Acct::BobClaimAuth) - bob_before, paid_st);
            prop_assert!(l.get(Acct::Vault) >= m.payout && l.get(Acct::Vault) >= m.rent);
        }
        let tcd = e.t_claim_deadline;
        match path {
            Path::Claim => e.claim(&g, tcd - 1, sb_s).unwrap(),
            Path::RefundOpen => e.refund(&g, w.t0, sa_s).unwrap(),
            Path::RefundReady => e.refund(&g, tcd, sa_s).unwrap(),
            Path::PunishOpen | Path::PunishReady => e.punish(w.t2, 0, 0).unwrap(),
            Path::CancelOpen | Path::CancelReady => e.cancel_mutual().unwrap(),
        }
        // Terminal states are absorbing; the revealed scalar is write-once.
        let revealed = e.revealed;
        let st = e.status;
        prop_assert!(e.claim(&g, tcd - 1, sb_s).is_err());
        prop_assert!(e.refund(&g, w.t2 - 1, sa_s).is_err());
        prop_assert!(e.punish(w.t2, 0, 0).is_err() && e.cancel_mutual().is_err());
        prop_assert!(e.set_ready(w.t0, bob_rent_min, m.bob_unpayable, &mut l).is_err());
        prop_assert!(e.close_unfunded(w.t2, &mut l).is_err());
        prop_assert_eq!(e.revealed, revealed);
        prop_assert_eq!(e.status, st);

        donate(&mut l, m.dust_late);
        let before = l;
        let acc = SettleAccounts {
            fee_payer,
            deployer_fee_recipient_is_escrow_pda: false,
            deployer_fee_recipient_writable: true,
            deployer_fee_recipient_unpayable: m.dfr_unpayable,
        };
        let win = e.winner_amount();
        let pool_fee = m.pool_fee.min(win);
        let to_pool = Settlement::ToPool { deposit_accepted: true, pool_fee, pool_fee_recipient: relayer, has_adapter_data_hash: false };
        // A rejected pool deposit reverts atomically and leaves everything unchanged.
        if m.to_pool && m.pool_reject_first {
            let rej = Settlement::ToPool { deposit_accepted: false, pool_fee, pool_fee_recipient: relayer, has_adapter_data_hash: false };
            prop_assert_eq!(e.settle(w.t2 + 10, rej, acc, dfr_rent_min, &mut l), Err(EscrowError::DepositRejected));
            prop_assert_eq!(l, before);
            prop_assert!(!e.vault_settled);
        }
        // DEPLOYER_FEE_RECIPIENT must be writable iff Claimed && deployer_fee > 0 && !dfr_unpayable.
        let ro = SettleAccounts { deployer_fee_recipient_writable: false, ..acc };
        let need_writable = matches!(path, Path::Claim) && fee > 0 && !m.dfr_unpayable;
        if need_writable {
            prop_assert_eq!(e.settle(w.t2 + 10, Settlement::Public { destination }, ro, dfr_rent_min, &mut l), Err(EscrowError::FeeRecipientNotWritable));
            prop_assert_eq!(l, before);
        }
        let how = if m.to_pool { to_pool } else { Settlement::Public { destination } };
        e.settle(w.t2 + 10, how, if need_writable { acc } else { ro }, dfr_rent_min, &mut l).unwrap();
        prop_assert_eq!(l.get(Acct::Vault), 0, "escrow_vault_pda must end at exactly 0 lamports");
        prop_assert_eq!(l.total(), total0);

        // Exact payout table (ESCROW_ED25519.md Section 7.2), as per-account net changes so that
        // every aliasing is covered. The fee condition uses the LIVE balance after the winner
        // payment (Section 7.4 step order).
        let dust = m.pre_dust + m.dust_mid + m.dust_late;
        let undisbursed_stipend = if e.stipend_disbursed { 0 } else { m.stipend };
        let expect_win = match path {
            Path::Claim => m.payout,
            _ => m.payout + fee + undisbursed_stipend,
        };
        prop_assert_eq!(win, expect_win);
        let mut exp = before;
        *exp.at(Acct::Vault) = 0;
        if m.to_pool {
            *exp.at(Acct::PoolVault) += win - pool_fee;
            *exp.at(relayer) += pool_fee;
        } else {
            *exp.at(destination) += win;
        }
        let payable = matches!(path, Path::Claim)
            && fee > 0
            && !m.dfr_unpayable
            && exp.get(Acct::DeployerFeeRecipient) as u128 + fee as u128 >= dfr_rent_min as u128;
        if payable {
            *exp.at(Acct::DeployerFeeRecipient) += fee;
        }
        let residue = before.get(Acct::Vault) - win - if payable { fee } else { 0 };
        let claim_extra = if matches!(path, Path::Claim) {
            (if !payable { fee } else { 0 }) + undisbursed_stipend
        } else {
            0
        };
        prop_assert_eq!(residue, dust + claim_extra);
        *exp.at(fee_payer) += residue;
        prop_assert_eq!(l, exp);
        // No double settlement.
        prop_assert_eq!(e.settle(w.t2 + 20, PUBLIC, acc, dfr_rent_min, &mut l), Err(EscrowError::AlreadySettled));

        // Settled layout (220 B): counterparty_S matches the revealed scalar, chain tag and
        // integrator_id retained.
        let rec = e.settled_record().unwrap();
        prop_assert_eq!(rec.asset_chain_tag, TAG);
        prop_assert_eq!(rec.integrator_id, INTEGRATOR);
        match path {
            Path::Claim => {
                prop_assert_eq!(rec.counterparty_s, Some(sb_p));
                prop_assert_eq!(rec.counterparty_u, Some(ub));
                prop_assert_eq!(rec.revealed.map(ToyPoint::new), rec.counterparty_s);
            }
            Path::RefundOpen | Path::RefundReady => {
                prop_assert_eq!(rec.counterparty_s, Some(sa_p));
                prop_assert_eq!(rec.counterparty_u, Some(ua));
                prop_assert_eq!(rec.revealed.map(ToyPoint::new), rec.counterparty_s);
            }
            _ => prop_assert!(rec.counterparty_s.is_none() && rec.counterparty_u.is_none() && rec.revealed.is_none()),
        }

        // Post-settle griefing dust is never swept: close_settled_state returns only the state
        // rent and leaves the vault untouched (burned dust); close is gated by retention.
        donate(&mut l, m.dust_post);
        let settled_at = e.settled_at;
        prop_assert_eq!(e.close(settled_at + RETENTION_S - 1, false, &mut l), Err(EscrowError::RetentionActive));
        let alice_before = l.get(Acct::AliceRefundAuth);
        e.close(settled_at + RETENTION_S, false, &mut l).unwrap();
        prop_assert_eq!(l.get(Acct::Vault), m.dust_post);
        prop_assert_eq!(l.get(Acct::State), 0);
        prop_assert_eq!(l.get(Acct::AliceRefundAuth) - alice_before, STATE_RENT);
        prop_assert_eq!(l.total(), total0);
    }

    /// Escrow account aliasing rules: `destination`, `fee_payer`, `DEPLOYER_FEE_RECIPIENT`
    /// and the pool `fee_recipient` may never be `escrow_vault_pda` or `escrow_state_pda`; a `settle_public` destination
    /// must be system-owned; `settle_to_pool` must carry `has_adapter_data_hash = 0`. Every
    /// rejection is atomic and every accepted combination ends with a 0-lamport vault.
    #[test]
    fn settlement_account_aliasing(
        w in valid_windows(), destination in any_acct(), fee_payer in any_acct(), relayer in any_acct(),
        to_pool in any::<bool>(), adapter_flag in any::<bool>(), dust in prop_oneof![Just(0u64), 0u64..1_000_000],
        dfr_is_escrow_pda in prop_oneof![3 => Just(false), 1 => Just(true)],
    ) {
        let (_, _, sa, sb, ua, ub) = keys(3, 4);
        let mut l = rich().with(Acct::Griefer, 1_000_000);
        let mut e = open_public(w, sa, sb, ua, ub, &mut l);
        e.punish(w.t2, 0, 0).unwrap();
        donate(&mut l, dust);
        let before = l;
        let how = if to_pool {
            Settlement::ToPool { deposit_accepted: true, pool_fee: 5_000, pool_fee_recipient: relayer, has_adapter_data_hash: adapter_flag }
        } else {
            Settlement::Public { destination }
        };
        let acc = SettleAccounts {
            fee_payer,
            deployer_fee_recipient_is_escrow_pda: dfr_is_escrow_pda,
            deployer_fee_recipient_writable: false,
            deployer_fee_recipient_unpayable: false,
        };
        let expect = if fee_payer.is_escrow_pda() || dfr_is_escrow_pda {
            Err(EscrowError::ForbiddenAlias)
        } else if to_pool {
            if adapter_flag { Err(EscrowError::AdapterFlagForbidden) } else if relayer.is_escrow_pda() { Err(EscrowError::ForbiddenAlias) } else { Ok(()) }
        } else if destination.is_escrow_pda() {
            Err(EscrowError::ForbiddenAlias)
        } else if !destination.is_system_owned() {
            Err(EscrowError::DestinationNotSystemOwned)
        } else {
            Ok(())
        };
        let r = e.settle(w.t2, how, acc, RENT, &mut l);
        prop_assert_eq!(r, expect);
        if r.is_err() {
            prop_assert_eq!(l, before);
            prop_assert!(!e.vault_settled);
        } else {
            prop_assert_eq!(l.get(Acct::Vault), 0);
            prop_assert_eq!(l.get(Acct::State), before.get(Acct::State), "settlement never moves state rent");
            prop_assert_eq!(l.total(), before.total());
        }
    }

    /// Unfunded swaps: `fund_swap_from_pool` only before t0, `close_unfunded` only from t0,
    /// the pool fee recipient may not be an escrow PDA, and `close_unfunded` returns the state
    /// rent plus any griefer dust to `state_rent_dest = alice_refund_auth` (vault ends at 0).
    #[test]
    fn unfunded_lifecycle(w in valid_windows(), dust in prop_oneof![Just(0u64), Just(1u64), 0u64..5_000_000_000], pre_state in prop_oneof![Just(0u64), Just(1u64), 0u64..5_000_000], late in 0i64..10_000_000, relayer in any_acct()) {
        let g = ToyGroup;
        let (_, _, sa, sb, ua, ub) = keys(5, 6);
        let mut l = rich().with(Acct::Griefer, 20_000_000_000).with(Acct::State, pre_state);
        let payer0 = l.get(Acct::Payer);
        let mut e = E::create_swap(&g, terms(w, sa, sb, ua, ub, 1_000_000_000, 0), w.open_ts, 5, RENT, STATE_RENT, &mut l).unwrap();
        // Griefing-immune state creation: payer funds only the shortfall; pre-funded dust is absorbed.
        prop_assert_eq!(payer0 - l.get(Acct::Payer), STATE_RENT.saturating_sub(pre_state));
        prop_assert_eq!(l.get(Acct::State), STATE_RENT.max(pre_state));
        donate(&mut l, dust);
        let total0 = l.total();
        let snap = l;
        prop_assert_eq!(e.close_unfunded(w.t0 - 1, &mut l), Err(EscrowError::WindowClosed));
        let wd = PoolWithdrawal { accepted: true, public_out: e.vault_required(), pool_fee: 5_000, pool_fee_recipient: relayer };
        if relayer.is_escrow_pda() {
            prop_assert_eq!(e.fund_swap_from_pool(w.open_ts, wd, &mut l), Err(EscrowError::ForbiddenAlias));
            // The alias is rejected unconditionally, also when the pool fee is zero.
            prop_assert_eq!(e.fund_swap_from_pool(w.open_ts, PoolWithdrawal { pool_fee: 0, ..wd }, &mut l), Err(EscrowError::ForbiddenAlias));
            prop_assert_eq!(e.status, Status::Unfunded);
        }
        prop_assert_eq!(e.fund_swap_from_pool(w.t0 + late, wd, &mut l), Err(EscrowError::WindowClosed));
        prop_assert_eq!(l, snap);
        let alice0 = l.get(Acct::AliceRefundAuth);
        e.close_unfunded(w.t0 + late, &mut l).unwrap();
        prop_assert_eq!(l.get(Acct::Vault), 0, "no orphaned vault lamports");
        prop_assert_eq!(l.get(Acct::State), 0);
        prop_assert_eq!(l.get(Acct::AliceRefundAuth) - alice0, STATE_RENT.max(pre_state) + dust);
        prop_assert_eq!(l.total(), total0);
        // Closed is final: nothing is enabled afterwards.
        prop_assert!(e.closed && !e.can_fund(w.open_ts) && !e.can_close_unfunded(w.t0 + late));
        prop_assert_eq!(e.fund_swap_from_pool(w.open_ts, wd, &mut l), Err(EscrowError::WrongStatus));
        prop_assert_eq!(e.close_unfunded(w.t0 + late, &mut l), Err(EscrowError::WrongStatus));
    }

    /// Early close is possible only with both signatures.
    #[test]
    fn close_requires_retention_or_cosign(w in valid_windows(), dt in 0i64..RETENTION_S) {
        let (_, _, sa, sb, ua, ub) = keys(3, 4);
        let mut l = rich();
        let mut e = open_public(w, sa, sb, ua, ub, &mut l);
        prop_assert_eq!(e.close(w.t2, true, &mut l), Err(EscrowError::NotSettled));
        e.punish(w.t2, 0, 0).unwrap();
        e.settle(w.t2, PUBLIC, ACC, RENT, &mut l).unwrap();
        prop_assert_eq!(e.close(w.t2 + dt, false, &mut l), Err(EscrowError::RetentionActive));
        let mut e2 = e;
        let mut l2 = l;
        prop_assert!(e2.close(w.t2 + dt, true, &mut l2).is_ok());
        prop_assert!(e.close(w.t2 + RETENTION_S, false, &mut l).is_ok());
    }

    /// create_swap and open_swap_public reject torsion / non-canonical points and rogue-key
    /// cancellation, atomically.
    #[test]
    fn opening_rejects_bad_keys(w in valid_windows(), a in 1u64..Q, t in 1u8..8, which in 0usize..4, public in any::<bool>()) {
        let g = ToyGroup;
        let good = |x: u64| ToyPoint::new(x % (Q - 1) + 1);
        let mut pts = [good(a), good(a.wrapping_add(17)), good(a.wrapping_add(29)), good(a.wrapping_add(41))];
        prop_assume!(pts[0] != pts[1] && g.neg(&pts[0]) != pts[1]);
        let open = |p: [ToyPoint; 4]| {
            let mut l = rich();
            let te = terms(w, p[0], p[1], p[2], p[3], 1_000_000_000, 0);
            let r = if public { E::open_swap_public(&g, te, w.open_ts, 0, RENT, STATE_RENT, &mut l) } else { E::create_swap(&g, te, w.open_ts, 0, RENT, STATE_RENT, &mut l) };
            assert!(r.is_ok() || l == rich(), "failed opening must not move lamports");
            r.err()
        };
        prop_assert_eq!(open(pts), None);
        let mut torsioned = pts;
        torsioned[which].torsion = t;
        prop_assert_eq!(open(torsioned), Some(EscrowError::BadPoint));
        let mut nc = pts;
        nc[which].noncanonical = true;
        prop_assert_eq!(open(nc), Some(EscrowError::BadPoint));
        pts[1] = g.neg(&pts[0]);
        prop_assert_eq!(open(pts), Some(EscrowError::RogueKey));
        pts[1] = pts[0];
        prop_assert_eq!(open(pts), Some(EscrowError::RogueKey));
    }

    /// Revealed scalars must be canonical, non-zero and match the stored key.
    #[test]
    fn reveal_checks(w in valid_windows(), sa in 1u64..Q, sb in 1u64..Q) {
        prop_assume!(sa != sb && (sa + sb) % Q != 0);
        let g = ToyGroup;
        let (_, _, sa_p, sb_p, ua, ub) = keys(sa, sb);
        let mut l = rich();
        let mut e = open_public(w, sa_p, sb_p, ua, ub, &mut l);
        prop_assert_eq!(e.refund(&g, w.t0, 0), Err(EscrowError::BadScalar));
        prop_assert_eq!(e.refund(&g, w.t0, Q), Err(EscrowError::BadScalar));
        prop_assert_eq!(e.refund(&g, w.t0, sb), Err(EscrowError::ScalarMismatch));
        e.set_ready(w.t0, RENT, false, &mut l).unwrap();
        prop_assert_eq!(e.claim(&g, w.t0, 0), Err(EscrowError::BadScalar));
        prop_assert_eq!(e.claim(&g, w.t0, sa), Err(EscrowError::ScalarMismatch));
        prop_assert!(e.revealed.is_none());
        prop_assert!(e.claim(&g, w.t0, sb).is_ok());
        prop_assert_eq!(e.revealed, Some(sb));
    }
}

#[test]
fn spec_constants() {
    // ESCROW_ED25519.md Section 2.
    assert_eq!(MIN_CLAIM_WINDOW_S, 1_200);
    assert_eq!(MIN_REFUND_WINDOW_S, 86_400);
    assert_eq!(RESTART_PUNISH_GRACE_SLOTS, 216_000);
    assert!(MIN_CLAIM_WINDOW_S > SDK_CLAIM_CUTOFF_S);
    assert!(MIN_REFUND_WINDOW_S > SDK_REFUND_CUTOFF_S + SDK_REFUND_START_DELAY_S);
    assert_eq!(MIN_REFUND_WINDOW_S - SDK_REFUND_CUTOFF_S - SDK_REFUND_START_DELAY_S, 85_440);
    assert_eq!(RETENTION_S, 30 * 86_400);
    assert_eq!(Status::Unfunded as u8, 7);
}

/// ESCROW_ED25519.md Section 8: both layouts are gap-free, non-overlapping and sum to
/// exactly 400 B (full) and 216 B (settled); discovery offsets are stable.
#[test]
fn escrow_state_layouts() {
    fn check(layout: &[(&str, usize, usize)], total: usize) {
        let mut off = 0;
        for (name, o, size) in layout {
            assert_eq!(*o, off, "field {name} offset");
            assert!(*size > 0);
            off += size;
        }
        assert_eq!(off, total);
    }
    check(&FULL_LAYOUT, ESCROW_STATE_FULL_LEN);
    check(&SETTLED_LAYOUT, ESCROW_STATE_SETTLED_LEN);
    assert_eq!((ESCROW_STATE_FULL_LEN, ESCROW_STATE_SETTLED_LEN), (400, 220));
    let at = |l: &[(&str, usize, usize)], n: &str| l.iter().find(|f| f.0 == n).map(|f| (f.1, f.2)).unwrap();
    assert_eq!(at(&FULL_LAYOUT, "alice_refund_auth"), (40, 32));
    assert_eq!(at(&FULL_LAYOUT, "bob_claim_auth"), (72, 32));
    assert_eq!(at(&FULL_LAYOUT, "asset_chain_tag"), (384, 16));
    assert_eq!(at(&SETTLED_LAYOUT, "alice_refund_auth"), (24, 32));
    assert_eq!(at(&SETTLED_LAYOUT, "bob_claim_auth"), (56, 32));
    assert_eq!(at(&SETTLED_LAYOUT, "asset_chain_tag"), (168, 16));
    assert_eq!(at(&SETTLED_LAYOUT, "counterparty_S"), (184, 32));
    // integrator_id takes the former 4 reserved bytes of the full layout and is appended to the
    // settled layout; every other offset is unchanged.
    assert_eq!(at(&FULL_LAYOUT, "integrator_id"), (332, 4));
    assert_eq!(at(&SETTLED_LAYOUT, "integrator_id"), (216, 4));
    assert!(FULL_LAYOUT.iter().all(|f| f.0 != "reserved_1"));
    // The settled layout is the previous 168 B layout plus the three appended fields.
    assert_eq!(220, 168 + 16 + 32 + 4);
    assert_eq!(400, 384 + 16);
}

#[test]
fn amounts_guards() {
    let g = ToyGroup;
    let w = Win { open_ts: 100, t0: 200, trd: 300, cw: 1_200, t2: 300 + 1_200 + 86_400 };
    let (_, _, sa, sb, ua, ub) = keys(5, 6);
    let open = |payout: u64, stipend: u64, bps: u16, l: &mut Ledger| E::open_swap_public(&g, terms(w, sa, sb, ua, ub, payout, stipend), 100, bps, RENT, STATE_RENT, l);
    assert_eq!(open(890_879, 0, 0, &mut rich()).err(), Some(EscrowError::PayoutBelowRent));
    assert_eq!(open(890_880, 1, 0, &mut rich()).err(), Some(EscrowError::StipendBelowRent));
    assert!(open(890_880, 890_880, 0, &mut rich()).is_ok());
    // The payer must hold the state rent plus exactly vault_required; one lamport short is atomic.
    let mut poor = Ledger::default().with(Acct::Payer, STATE_RENT + 890_880 + 890_880 - 1);
    let snap = poor;
    assert_eq!(open(890_880, 890_880, 0, &mut poor).err(), Some(EscrowError::PayerFunds));
    assert_eq!(poor, snap);
    assert_eq!(open(u64::MAX, 890_880, 200, &mut rich()).err(), Some(EscrowError::Overflow));
    // The refund floor is 86,400 s: 86,399 s is rejected.
    let short = Win { t2: w.t2 - 1, ..w };
    assert_eq!(E::open_swap_public(&g, terms(short, sa, sb, ua, ub, 890_880, 0), 100, 0, RENT, STATE_RENT, &mut rich()).err(), Some(EscrowError::WindowGuard));
    // set_ready after the deadline is rejected; Open never exposes claim.
    let mut lg = rich();
    let mut e = open(890_880, 0, 0, &mut lg).unwrap();
    assert_eq!(e.set_ready(301, RENT, false, &mut lg), Err(EscrowError::WindowClosed));
    assert_eq!(e.claim(&g, 150, 6), Err(EscrowError::WrongStatus));
    assert_eq!(e.refund(&g, 199, 5), Err(EscrowError::WindowClosed));
    assert!(e.set_ready(300, RENT, false, &mut lg).is_ok());
    assert_eq!(e.t_claim_deadline, 1_500);
}
