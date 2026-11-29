// SPDX-License-Identifier: CC0-1.0
//! Property tests for the parnote-escrow-ed25519 reference model.

use parnote_spec_ref_state_machine::escrow::*;
use parnote_spec_ref_state_machine::toy::{Q, ToyGroup, ToyPoint};
use proptest::prelude::*;

type E = Escrow<ToyPoint, u64>;

#[derive(Clone, Copy, Debug)]
struct Win {
    open_ts: i64,
    t0: i64,
    trd: i64,
    cw: u32,
    t2: i64,
}

/// Every parameter set accepted by `open_swap` (guards hold by construction).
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
    Terms { s_a: sa, s_b: sb, u_a: ua, u_b: ub, payout_amount: payout, claim_stipend: stipend, t0: w.t0, t_ready_deadline: w.trd, claim_window: w.cw, t2: w.t2 }
}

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

    /// open_swap accepts exactly the guarded windows; the generated ones always pass.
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
            _ => t2 = trd + cw + MIN_REFUND_WINDOW_S - d,     // refund window too short
        }
        prop_assert!(!window_guards(o, t0, trd, cw as u32, t2));
    }

    /// Strict window disjointness for ALL `now` and every reachable non-terminal state,
    /// plus a non-empty Ready refund window and non-empty SDK signing windows.
    #[test]
    fn windows_disjoint_and_refund_window_nonempty(w in valid_windows(), sr_off in prop_oneof![Just(i64::MAX / 4), 0i64..400_000], nows in proptest::collection::vec(any::<i64>(), 64)) {
        let g = ToyGroup;
        let (_, _, sa, sb, ua, ub) = keys(5, 9);
        let l0 = Ledger { vault: 10_000_000_000, ..Ledger::default() };
        let mut e = E::open_swap(&g, terms(w, sa, sb, ua, ub, 1_000_000_000, 0), w.open_ts, 5, 890_880, &l0).unwrap();
        // Open: claim unreachable; refund and punish disjoint.
        for now in nows.iter().copied().chain(boundary_times(&w, None)) {
            prop_assert!(!e.can_claim(now));
            prop_assert!(!(e.can_refund(now) && e.can_punish(now)));
            prop_assert!(!(e.can_cancel(now) && e.can_punish(now)));
        }
        // Ready, at an arbitrary valid set_ready time.
        let sr = (w.open_ts + 1).saturating_add(sr_off).min(w.trd);
        let mut l = l0;
        e.set_ready(sr, 890_880, &mut l).unwrap();
        let tcd = e.t_claim_deadline;
        for now in nows.iter().copied().chain(boundary_times(&w, Some(tcd))) {
            prop_assert!(!(e.can_claim(now) && e.can_refund(now)), "claim/refund overlap at {now}");
            prop_assert!(!(e.can_refund(now) && e.can_punish(now)), "refund/punish overlap at {now}");
            prop_assert!(!(e.can_claim(now) && e.can_punish(now)), "claim/punish overlap at {now}");
            prop_assert!(!(e.can_cancel(now) && e.can_punish(now)));
        }
        // Non-empty Ready refund window, strictly longer than the 15 min SDK cutoff + drift.
        prop_assert!(w.t2 - tcd >= MIN_REFUND_WINDOW_S);
        prop_assert!(w.t2 - tcd > 960);
        prop_assert!(e.can_refund(tcd) && e.can_refund(w.t2 - 1) && !e.can_refund(w.t2));
        let (lo, hi) = e.sdk_refund_window_ready();
        prop_assert!(lo <= hi, "SDK refund signing window empty");
        // SDK claim signing window [set_ready, tcd - 600] is non-empty and inside the claim window.
        prop_assert!(sr <= tcd - SDK_CLAIM_CUTOFF_S && e.can_claim(tcd - SDK_CLAIM_CUTOFF_S));
        // Every non-terminal state retains an exit at some time >= now.
        for now in boundary_times(&w, Some(tcd)) {
            let later = now.max(w.t2);
            prop_assert!(e.can_claim(now) || e.can_refund(now.max(tcd).min(w.t2 - 1)) || e.can_punish(later));
        }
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
    to_pool: bool,
    pool_reject_first: bool,
}

fn any_money() -> impl Strategy<Value = Money> {
    (
        prop_oneof![Just(890_880u64), 1u64..5_000_000],
        0u16..=MAX_DEPLOYER_FEE_BPS,
        0u64..20_000_000_000_000,
        prop_oneof![Just(0u64), 0u64..100_000_000],
        prop_oneof![Just(0u64), Just(1u64), 0u64..10_000_000_000],
        prop_oneof![Just(0u64), Just(1u64), 0u64..10_000_000_000],
        prop_oneof![Just(0u64), Just(1u64), 0u64..10_000_000_000],
        prop_oneof![Just(0u64), Just(1u64), 0u64..10_000_000_000],
        prop_oneof![Just(0u64), 0u64..2_000_000],
        prop_oneof![Just(0u64), 0u64..2_000_000],
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(rent, bps, payout, stipend, pre_dust, dust_mid, dust_late, dust_post, fee_rcpt0, bob0, to_pool, pool_reject_first)| Money {
            rent,
            bps,
            payout: payout.max(rent),
            stipend: if stipend == 0 { 0 } else { stipend.max(rent) },
            pre_dust,
            dust_mid,
            dust_late,
            dust_post,
            fee_rcpt0,
            bob0,
            to_pool,
            pool_reject_first,
        })
}

fn donate(l: &mut Ledger, amt: u64) {
    l.griefer -= amt;
    l.vault += amt;
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4096, .. ProptestConfig::default() })]

    /// Exact lamport conservation, exact ADR-003 payout table, and a 0-lamport final
    /// escrow_vault_pda across every terminal state, DEPLOYER_FEE_BPS in 0..=50 and
    /// arbitrary griefer dust (before open, mid-swap, before settle and after settle).
    #[test]
    fn lamport_conservation_and_zero_vault(w in valid_windows(), path in any_path(), m in any_money(), sa in 1u64..Q, sb in 1u64..Q) {
        prop_assume!(sa != sb && (sa + sb) % Q != 0);
        let g = ToyGroup;
        let (sa_s, sb_s, sa_p, sb_p, ua, ub) = keys(sa, sb);
        let fee = deployer_fee(m.payout, m.bps);
        let required = m.payout + fee + m.stipend;
        let mut l = Ledger {
            alice_funder: required, griefer: 40_000_000_000, fee_recipient: m.fee_rcpt0, bob_claim_auth: m.bob0,
            fee_payer: 5_000_000, state_rent: 3_563_520, ..Ledger::default()
        };
        donate(&mut l, m.pre_dust);
        l.alice_funder -= required; // transact public_out -> escrow_vault_pda, same transaction as open_swap
        l.vault += required;
        let total0 = l.total();
        let mut e = E::open_swap(&g, terms(w, sa_p, sb_p, ua, ub, m.payout, m.stipend), w.open_ts, m.bps, m.rent, &l).unwrap();
        prop_assert_eq!(e.deployer_fee, fee);
        donate(&mut l, m.dust_mid);
        prop_assert_eq!(l.total(), total0);

        let ready = matches!(path, Path::Claim | Path::RefundReady | Path::PunishReady | Path::CancelReady);
        let mut stipend_paid = 0;
        if ready {
            let bob_before = l.bob_claim_auth;
            e.set_ready(w.t0.min(w.trd), m.rent, &mut l).unwrap();
            stipend_paid = l.bob_claim_auth - bob_before;
            prop_assert_eq!(stipend_paid, m.stipend);
            prop_assert!(l.vault >= m.payout && l.vault >= m.rent);
        }
        let tcd = e.t_claim_deadline;
        match path {
            Path::Claim => e.claim(&g, tcd - 1, sb_s).unwrap(),
            Path::RefundOpen => e.refund(&g, w.t0, sa_s).unwrap(),
            Path::RefundReady => e.refund(&g, tcd, sa_s).unwrap(),
            Path::PunishOpen | Path::PunishReady => e.punish(w.t2).unwrap(),
            Path::CancelOpen | Path::CancelReady => e.cancel_mutual(w.t2 - 1).unwrap(),
        }
        // Terminal states are absorbing; the revealed scalar is write-once.
        let revealed = e.revealed;
        let st = e.status;
        prop_assert!(e.claim(&g, tcd - 1, sb_s).is_err());
        prop_assert!(e.refund(&g, w.t2 - 1, sa_s).is_err());
        prop_assert!(e.punish(w.t2).is_err() && e.cancel_mutual(w.t0).is_err());
        prop_assert!(e.set_ready(w.t0, m.rent, &mut l).is_err());
        prop_assert_eq!(e.revealed, revealed);
        prop_assert_eq!(e.status, st);

        donate(&mut l, m.dust_late);
        let before = l;
        // A rejected pool deposit reverts atomically and leaves everything unchanged.
        if m.to_pool && m.pool_reject_first {
            prop_assert_eq!(e.settle(w.t2 + 10, Settlement::ToPool { deposit_accepted: false }, m.rent, &mut l), Err(EscrowError::DepositRejected));
            prop_assert_eq!(l, before);
            prop_assert!(!e.vault_settled);
        }
        let how = if m.to_pool { Settlement::ToPool { deposit_accepted: true } } else { Settlement::Public };
        e.settle(w.t2 + 10, how, m.rent, &mut l).unwrap();
        prop_assert_eq!(l.vault, 0, "escrow_vault_pda must end at exactly 0 lamports");
        prop_assert_eq!(l.total(), total0 + m.dust_late as u128 - m.dust_late as u128);

        // Exact payout table (ESCROW_ED25519.md Section 7.2).
        let received = (l.destination - before.destination) + (l.pool_vault - before.pool_vault);
        let fee_got = l.fee_recipient - before.fee_recipient;
        let payer_got = l.fee_payer - before.fee_payer;
        let dust = m.pre_dust + m.dust_mid + m.dust_late;
        let payable = fee > 0 && m.fee_rcpt0 as u128 + fee as u128 >= m.rent as u128;
        match path {
            Path::Claim => {
                prop_assert_eq!(received, m.payout);
                prop_assert_eq!(fee_got, if payable { fee } else { 0 });
                prop_assert_eq!(payer_got, dust + if payable { 0 } else { fee });
            }
            Path::RefundOpen | Path::PunishOpen | Path::CancelOpen => {
                prop_assert_eq!(received, m.payout + fee + m.stipend);
                prop_assert_eq!(fee_got, 0);
                prop_assert_eq!(payer_got, dust);
            }
            Path::RefundReady | Path::PunishReady | Path::CancelReady => {
                prop_assert_eq!(received, m.payout + fee);
                prop_assert_eq!(stipend_paid, m.stipend);
                prop_assert_eq!(fee_got, 0);
                prop_assert_eq!(payer_got, dust);
            }
        }
        // No double settlement.
        prop_assert_eq!(e.settle(w.t2 + 20, Settlement::Public, m.rent, &mut l), Err(EscrowError::AlreadySettled));

        // Post-settle griefing dust is swept by close_settled_state; close is gated by retention.
        donate(&mut l, m.dust_post);
        let settled_at = e.settled_at;
        prop_assert_eq!(e.close(settled_at + RETENTION_S - 1, false, &mut l), Err(EscrowError::RetentionActive));
        let alice_before = l.alice_refund_auth;
        e.close(settled_at + RETENTION_S, false, &mut l).unwrap();
        prop_assert_eq!(l.vault, 0);
        prop_assert_eq!(l.state_rent, 0);
        prop_assert_eq!(l.alice_refund_auth - alice_before, 3_563_520 + m.dust_post);
        prop_assert_eq!(l.total(), total0);
    }

    /// Early close is possible only with both signatures.
    #[test]
    fn close_requires_retention_or_cosign(w in valid_windows(), dt in 0i64..RETENTION_S) {
        let g = ToyGroup;
        let (_, _, sa, sb, ua, ub) = keys(3, 4);
        let mut l = Ledger { vault: 2_000_000_000, state_rent: 1, ..Ledger::default() };
        let mut e = E::open_swap(&g, terms(w, sa, sb, ua, ub, 1_000_000_000, 0), w.open_ts, 0, 890_880, &l).unwrap();
        prop_assert_eq!(e.close(w.t2, true, &mut l), Err(EscrowError::NotSettled));
        e.punish(w.t2).unwrap();
        e.settle(w.t2, Settlement::Public, 890_880, &mut l).unwrap();
        prop_assert_eq!(e.close(w.t2 + dt, false, &mut l), Err(EscrowError::RetentionActive));
        let mut e2 = e;
        let mut l2 = l;
        prop_assert!(e2.close(w.t2 + dt, true, &mut l2).is_ok());
        prop_assert!(e.close(w.t2 + RETENTION_S, false, &mut l).is_ok());
    }

    /// open_swap rejects torsion / non-canonical points and rogue-key cancellation.
    #[test]
    fn open_swap_rejects_bad_keys(w in valid_windows(), a in 1u64..Q, t in 1u8..8, which in 0usize..4) {
        let g = ToyGroup;
        let l = Ledger { vault: 10_000_000_000, ..Ledger::default() };
        let good = |x: u64| ToyPoint::new(x % (Q - 1) + 1);
        let mut pts = [good(a), good(a.wrapping_add(17)), good(a.wrapping_add(29)), good(a.wrapping_add(41))];
        prop_assume!(pts[0] != pts[1] && g.neg(&pts[0]) != pts[1]);
        let mut torsioned = pts;
        torsioned[which].torsion = t;
        let te = terms(w, torsioned[0], torsioned[1], torsioned[2], torsioned[3], 1_000_000_000, 0);
        prop_assert_eq!(E::open_swap(&g, te, w.open_ts, 0, 890_880, &l).err(), Some(EscrowError::BadPoint));
        let mut nc = pts;
        nc[which].noncanonical = true;
        let te = terms(w, nc[0], nc[1], nc[2], nc[3], 1_000_000_000, 0);
        prop_assert_eq!(E::open_swap(&g, te, w.open_ts, 0, 890_880, &l).err(), Some(EscrowError::BadPoint));
        pts[1] = g.neg(&pts[0]);
        let te = terms(w, pts[0], pts[1], pts[2], pts[3], 1_000_000_000, 0);
        prop_assert_eq!(E::open_swap(&g, te, w.open_ts, 0, 890_880, &l).err(), Some(EscrowError::RogueKey));
        pts[1] = pts[0];
        let te = terms(w, pts[0], pts[1], pts[2], pts[3], 1_000_000_000, 0);
        prop_assert_eq!(E::open_swap(&g, te, w.open_ts, 0, 890_880, &l).err(), Some(EscrowError::RogueKey));
    }

    /// Revealed scalars must be canonical, non-zero and match the stored key.
    #[test]
    fn reveal_checks(w in valid_windows(), sa in 1u64..Q, sb in 1u64..Q) {
        prop_assume!(sa != sb && (sa + sb) % Q != 0);
        let g = ToyGroup;
        let (_, _, sa_p, sb_p, ua, ub) = keys(sa, sb);
        let mut l = Ledger { vault: 10_000_000_000, ..Ledger::default() };
        let mut e = E::open_swap(&g, terms(w, sa_p, sb_p, ua, ub, 1_000_000_000, 0), w.open_ts, 0, 890_880, &l).unwrap();
        prop_assert_eq!(e.refund(&g, w.t0, 0), Err(EscrowError::BadScalar));
        prop_assert_eq!(e.refund(&g, w.t0, Q), Err(EscrowError::BadScalar));
        prop_assert_eq!(e.refund(&g, w.t0, sb), Err(EscrowError::ScalarMismatch));
        e.set_ready(w.t0, 890_880, &mut l).unwrap();
        prop_assert_eq!(e.claim(&g, w.t0, 0), Err(EscrowError::BadScalar));
        prop_assert_eq!(e.claim(&g, w.t0, sa), Err(EscrowError::ScalarMismatch));
        prop_assert!(e.revealed.is_none());
        prop_assert!(e.claim(&g, w.t0, sb).is_ok());
        prop_assert_eq!(e.revealed, Some(sb));
    }
}

#[test]
fn spec_constants() {
    // ESCROW_ED25519.md Section 5: windows strictly larger than the SDK cutoffs plus drift.
    assert_eq!(MIN_CLAIM_WINDOW_S, 1_200);
    assert_eq!(MIN_REFUND_WINDOW_S, 1_200);
    assert!(MIN_CLAIM_WINDOW_S > SDK_CLAIM_CUTOFF_S);
    assert!(MIN_REFUND_WINDOW_S > SDK_REFUND_CUTOFF_S + SDK_REFUND_START_DELAY_S);
    assert_eq!(RETENTION_S, 30 * 86_400);
}

#[test]
fn amounts_guards() {
    let g = ToyGroup;
    let w = Win { open_ts: 100, t0: 200, trd: 300, cw: 1_200, t2: 300 + 1_200 + 1_200 };
    let (_, _, sa, sb, ua, ub) = keys(5, 6);
    let l = Ledger { vault: 10_000_000_000, ..Ledger::default() };
    assert_eq!(E::open_swap(&g, terms(w, sa, sb, ua, ub, 890_879, 0), 100, 0, 890_880, &l).err(), Some(EscrowError::PayoutBelowRent));
    assert_eq!(E::open_swap(&g, terms(w, sa, sb, ua, ub, 890_880, 1), 100, 0, 890_880, &l).err(), Some(EscrowError::StipendBelowRent));
    assert!(E::open_swap(&g, terms(w, sa, sb, ua, ub, 890_880, 890_880), 100, 0, 890_880, &l).is_ok());
    let l2 = Ledger { vault: 890_880 + 890_880 - 1, ..Ledger::default() };
    assert_eq!(E::open_swap(&g, terms(w, sa, sb, ua, ub, 890_880, 890_880), 100, 0, 890_880, &l2).err(), Some(EscrowError::Underfunded));
    assert_eq!(E::open_swap(&g, terms(w, sa, sb, ua, ub, u64::MAX, 890_880), 100, 50, 890_880, &l).err(), Some(EscrowError::Overflow));
    // set_ready after the deadline is rejected; Open never exposes claim.
    let mut e = E::open_swap(&g, terms(w, sa, sb, ua, ub, 890_880, 0), 100, 0, 890_880, &l).unwrap();
    let mut lg = l;
    assert_eq!(e.set_ready(301, 890_880, &mut lg), Err(EscrowError::WindowClosed));
    assert_eq!(e.claim(&g, 150, 6), Err(EscrowError::WrongStatus));
    assert_eq!(e.refund(&g, 199, 5), Err(EscrowError::WindowClosed));
    assert!(e.set_ready(300, 890_880, &mut lg).is_ok());
    assert_eq!(e.t_claim_deadline, 1_500);
}
