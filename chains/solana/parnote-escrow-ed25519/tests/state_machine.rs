// SPDX-License-Identifier: MIT OR Apache-2.0
//! State machine, layout and curve checks that the reference model does not
//! express: strict layout decoding, the `public_in` / `public_out` rules of
//! the two pool CPIs, the ADR-003 payout table at `DEPLOYER_FEE_BPS = 0`, `5`
//! and `200`, the `0`-lamport final vault on every opening, cleanup and
//! settlement path under arbitrary griefer dust, window disjointness (E-1),
//! and the Ed25519 byte rules at their boundaries.

#[macro_use]
mod common;

use common::Rng;
use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, scalar::Scalar};
use parnote_escrow_ed25519::{
    EscrowError,
    config::{parse_bps, parse_key},
    constants::{
        ESCROW_STATE_FULL_LEN, ESCROW_STATE_SETTLED_LEN, LAST_RESTART_SLOT_SYSVAR_ID, MIN_REFUND_WINDOW_S,
        RESTART_PUNISH_GRACE_SLOTS, RETENTION_S, SYSVAR_OWNER_ID,
    },
    curve::{
        BASEPOINT, Ed25519Group, IDENTITY, L_LE, L_MINUS_1_LE, P_LE, P_MINUS_1_LE, SyscallCurve, is_negative_zero,
        negate_encoding, scalar_is_canonical, y_is_canonical,
    },
    layout::{LayoutKind, decode_full, decode_settled, encode_full, encode_settled, full, layout_kind, settled},
    state::{
        EscrowState, FundRequest, OpenPlan, SettleChecks, SettleLedger, SettleRoute, Status, deployer_fee,
        state_rent_shortfall, validate_open,
    },
    terms::SwapTerms,
};

const G: SyscallCurve = SyscallCurve;
const RENT: u64 = 890_880;
const STATE_RENT: u64 = 3_674_880;
const T0: i64 = 1_830_003_600;

fn point(n: u64) -> [u8; 32] {
    (Scalar::from(n) * ED25519_BASEPOINT_POINT).compress().to_bytes()
}

fn scalar(n: u64) -> [u8; 32] {
    Scalar::from(n).to_bytes()
}

fn terms(payout: u64, stipend: u64) -> SwapTerms {
    let c = cached();
    SwapTerms {
        asset_chain_tag: *b"zephyr:ZPH\0\0\0\0\0\0",
        alice_refund_auth: [0xa1; 32],
        bob_claim_auth: [0xb0; 32],
        s_a: c.pts[0],
        s_b: c.pts[1],
        u_a: c.pts[2],
        u_b: c.pts[3],
        alice_salt: [0xa5; 16],
        bob_salt: [0xb5; 16],
        zeph_height_hint: 481_990,
        payout_amount: payout,
        claim_stipend: stipend,
        target_amount: 5_000_000_000_000,
        t0: T0,
        t_ready_deadline: T0 + 7_200,
        t2: T0 + 7_200 + 1_800 + MIN_REFUND_WINDOW_S + 100_000,
        claim_window: 1_800,
        target_min_conf: 15,
        integrator_id: 0,
    }
}

/// The fixed test keys with every group result they need, computed once with
/// the real syscall implementation and then served from memory (debug-mode
/// scalar multiplication is slow; the random loops below run tens of thousands
/// of openings). Inputs outside the table fall through to [`SyscallCurve`].
struct Cached {
    pts: [[u8; 32]; 4],
    sum: [u8; 32],
}

fn cached() -> &'static Cached {
    static C: std::sync::OnceLock<Cached> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        let pts = [point(11), point(13), point(17), point(19)];
        assert!(pts.iter().all(|p| G.point_check(p)));
        assert_eq!(G.mul_base(&scalar(11)), Some(pts[0]));
        assert_eq!(G.mul_base(&scalar(13)), Some(pts[1]));
        Cached { pts, sum: G.add(&pts[0], &pts[1]).unwrap() }
    })
}

impl Ed25519Group for Cached {
    fn point_check(&self, p: &[u8; 32]) -> bool {
        self.pts.contains(p) || G.point_check(p)
    }
    fn add(&self, a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
        if (a, b) == (&self.pts[0], &self.pts[1]) { Some(self.sum) } else { G.add(a, b) }
    }
    fn neg(&self, a: &[u8; 32]) -> [u8; 32] {
        G.neg(a)
    }
    fn is_identity(&self, a: &[u8; 32]) -> bool {
        G.is_identity(a)
    }
    fn scalar_canonical(&self, s: &[u8; 32]) -> bool {
        G.scalar_canonical(s)
    }
    fn mul_base(&self, s: &[u8; 32]) -> Option<[u8; 32]> {
        if s == &scalar(11) {
            Some(self.pts[0])
        } else if s == &scalar(13) {
            Some(self.pts[1])
        } else {
            G.mul_base(s)
        }
    }
}

fn opened(payout: u64, stipend: u64, bps: u16) -> (EscrowState, OpenPlan) {
    let t = terms(payout, stipend);
    let plan = validate_open(cached(), &t, T0 - 3_600, bps, RENT).unwrap();
    (EscrowState::new_unfunded(&t, &[0xd1; 32], 255, 254, T0 - 3_600, &plan), plan)
}

// ---------------------------------------------------------------------------
// A model ledger with named accounts.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Bal {
    vault: u64,
    dest: u64,
    fee_rcpt: u64,
    fee_payer: u64,
    pool: u64,
}

impl Bal {
    fn total(&self) -> u128 {
        [self.vault, self.dest, self.fee_rcpt, self.fee_payer, self.pool].iter().map(|x| *x as u128).sum()
    }
}

/// Settlement flows; `alias` makes the destination and the fee recipient the same account.
struct Model<'a> {
    b: &'a mut Bal,
    to_pool: bool,
    dest_is_fee_rcpt: bool,
    trace: Vec<&'static str>,
}

impl SettleLedger for Model<'_> {
    type Error = EscrowError;
    fn pay_winner(&mut self, amount: u64) -> Result<(), EscrowError> {
        self.trace.push("winner");
        self.b.vault = self.b.vault.checked_sub(amount).ok_or(EscrowError::VaultBalanceMismatch)?;
        if self.to_pool {
            self.b.pool += amount;
        } else if self.dest_is_fee_rcpt {
            self.b.fee_rcpt += amount;
        } else {
            self.b.dest += amount;
        }
        Ok(())
    }
    fn deployer_fee_recipient_lamports(&self) -> u64 {
        self.b.fee_rcpt
    }
    fn pay_deployer_fee(&mut self, amount: u64) -> Result<(), EscrowError> {
        self.trace.push("fee");
        self.b.vault = self.b.vault.checked_sub(amount).ok_or(EscrowError::VaultBalanceMismatch)?;
        self.b.fee_rcpt += amount;
        Ok(())
    }
    fn vault_lamports(&self) -> u64 {
        self.b.vault
    }
    fn sweep_to_fee_payer(&mut self, amount: u64) -> Result<(), EscrowError> {
        self.trace.push("sweep");
        self.b.vault -= amount;
        self.b.fee_payer += amount;
        Ok(())
    }
}

const PUBLIC_OK: SettleRoute = SettleRoute::Public { destination_is_escrow_pda: false, destination_system_owned: true };

fn checks(route: SettleRoute) -> SettleChecks {
    SettleChecks {
        fee_payer_is_escrow_pda: false,
        deployer_fee_recipient_is_escrow_pda: false,
        deployer_fee_recipient_writable: true,
        deployer_fee_recipient_unpayable: false,
        route,
    }
}

/// Drives a funded swap to `terminal` (through `Ready` if `via_ready`).
fn drive(e: &mut EscrowState, terminal: Status, via_ready: bool, vault: &mut u64) {
    e.fund_finish(*vault).unwrap();
    if via_ready {
        let st = e.set_ready(T0 + 100, 0, RENT, false).unwrap();
        *vault -= st;
    }
    let tcd = e.t_claim_deadline;
    match (terminal, via_ready) {
        (Status::Claimed, true) => e.claim(cached(), T0 + 200, &scalar(13)).unwrap(),
        (Status::Refunded, false) => e.refund(cached(), T0, &scalar(11)).unwrap(),
        (Status::Refunded, true) => e.refund(cached(), tcd, &scalar(11)).unwrap(),
        (Status::Punished, _) => e.punish(e.t2, 0, 0).unwrap(),
        (Status::Cancelled, _) => e.cancel_mutual().unwrap(),
        other => panic!("unsupported path {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// ADR-003 payout table (Section 7.2) at 0, 5 and 200 bps.
// ---------------------------------------------------------------------------

#[test]
fn payout_table_all_rows_at_0_5_200_bps() {
    let rows = [
        (Status::Claimed, true),
        (Status::Refunded, false),
        (Status::Refunded, true),
        (Status::Punished, false),
        (Status::Punished, true),
        (Status::Cancelled, false),
        (Status::Cancelled, true),
    ];
    for bps in [0u16, 5, 200] {
        for stipend in [0u64, 3_000_000] {
            for (terminal, via_ready) in rows {
                for (dust, fee_rcpt0) in [(0u64, 0u64), (1, 0), (7_777_777, RENT), (0, RENT - 1), (2_000_000_000, 5)] {
                    let payout = 1_000_000_000;
                    let (mut e, plan) = opened(payout, stipend, bps);
                    let fee = deployer_fee(payout, bps);
                    assert_eq!(plan.vault_required, payout + fee + stipend);
                    let mut vault = plan.vault_required + dust;
                    drive(&mut e, terminal, via_ready, &mut vault);
                    let mut b = Bal { vault, fee_rcpt: fee_rcpt0, fee_payer: 5_000, ..Bal::default() };
                    let total0 = b.total();
                    let win = e.settle_check(&checks(PUBLIC_OK)).unwrap();
                    let mut m = Model { b: &mut b, to_pool: false, dest_is_fee_rcpt: false, trace: vec![] };
                    let out = e.settle_flows(&mut m, win, RENT).unwrap();
                    let trace = m.trace.clone();
                    // Exact table values.
                    let stipend_left = if via_ready { 0 } else { stipend };
                    let want_win = match terminal {
                        Status::Claimed => payout,
                        _ => payout + fee + stipend_left,
                    };
                    assert_eq!(win, want_win, "{terminal:?} via_ready={via_ready} bps={bps}");
                    let fee_payable = terminal == Status::Claimed && fee > 0 && fee_rcpt0 + fee >= RENT;
                    assert_eq!(out.deployer_fee_paid, fee_payable);
                    assert_eq!(b.dest, want_win);
                    assert_eq!(b.fee_rcpt, fee_rcpt0 + if fee_payable { fee } else { 0 });
                    let unpaid_fee = if terminal == Status::Claimed && !fee_payable { fee } else { 0 };
                    assert_eq!(b.fee_payer, 5_000 + dust + unpaid_fee);
                    assert_eq!(out.swept, dust + unpaid_fee);
                    assert_eq!(b.vault, 0, "zero-dust sweep");
                    assert_eq!(b.total(), total0, "conservation");
                    // Step order (Section 7.4).
                    let mut want = vec!["winner"];
                    if fee_payable {
                        want.push("fee");
                    }
                    if dust + unpaid_fee > 0 {
                        want.push("sweep");
                    }
                    assert_eq!(trace, want);
                }
            }
        }
    }
}

/// Section 7.3: the fee condition is evaluated on the LIVE balance after the
/// winner was paid, which matters when the destination is the fee recipient.
#[test]
fn fee_condition_uses_live_balance_after_winner() {
    let (mut e, plan) = opened(RENT, 0, 200);
    let fee = deployer_fee(RENT, 200);
    assert!(fee > 0 && fee < RENT);
    let mut vault = plan.vault_required;
    drive(&mut e, Status::Claimed, true, &mut vault);
    // Recipient starts at 0: 0 + fee < rent, but after receiving the payout it is rent-exempt.
    let mut b = Bal { vault, ..Bal::default() };
    let win = e.settle_check(&checks(PUBLIC_OK)).unwrap();
    let out = e
        .settle_flows(&mut Model { b: &mut b, to_pool: false, dest_is_fee_rcpt: true, trace: vec![] }, win, RENT)
        .unwrap();
    assert!(out.deployer_fee_paid);
    assert_eq!((b.fee_rcpt, b.vault, b.fee_payer), (RENT + fee, 0, 0));
    // Without the aliasing the same fee is unpayable and goes to fee_payer.
    let (mut e, plan) = opened(RENT, 0, 200);
    let mut vault = plan.vault_required;
    drive(&mut e, Status::Claimed, true, &mut vault);
    let mut b = Bal { vault, ..Bal::default() };
    let out = e
        .settle_flows(&mut Model { b: &mut b, to_pool: false, dest_is_fee_rcpt: false, trace: vec![] }, win, RENT)
        .unwrap();
    assert!(!out.deployer_fee_paid);
    assert_eq!((b.dest, b.fee_rcpt, b.fee_payer, b.vault), (RENT, 0, fee, 0));
}

#[test]
fn settle_checks_order_and_pool_amounts() {
    let (mut e, plan) = opened(1_000_000_000, 0, 5);
    let mut vault = plan.vault_required;
    drive(&mut e, Status::Claimed, true, &mut vault);
    let win = e.winner_amount();
    let pool = |has_adapter, alias, public_in, public_out| SettleRoute::ToPool {
        has_adapter_data_hash: has_adapter,
        pool_fee_recipient_is_escrow_pda: alias,
        public_in,
        public_out,
    };
    assert_eq!(e.settle_check(&checks(pool(false, false, win, 0))), Ok(win));
    assert_eq!(e.settle_check(&checks(pool(true, true, win + 1, 1))), Err(EscrowError::AdapterFlagForbidden));
    assert_eq!(e.settle_check(&checks(pool(false, true, win, 0))), Err(EscrowError::ForbiddenAlias));
    assert_eq!(e.settle_check(&checks(pool(false, false, win - 1, 0))), Err(EscrowError::DepositRejected));
    assert_eq!(e.settle_check(&checks(pool(false, false, win + 1, 0))), Err(EscrowError::DepositRejected));
    assert_eq!(e.settle_check(&checks(pool(false, false, win, 1))), Err(EscrowError::DepositRejected));
    let bad_fp = SettleChecks {
        fee_payer_is_escrow_pda: true,
        deployer_fee_recipient_is_escrow_pda: false,
        deployer_fee_recipient_writable: false,
        deployer_fee_recipient_unpayable: false,
        route: PUBLIC_OK,
    };
    assert_eq!(e.settle_check(&bad_fp), Err(EscrowError::ForbiddenAlias));
    // DEPLOYER_FEE_RECIPIENT aliasing escrow_vault or escrow_state is rejected
    // before any other check that depends on it, payable or not, on every route.
    for unpayable in [false, true] {
        for writable in [false, true] {
            for route in [PUBLIC_OK, pool(false, false, win, 0)] {
                let bad_dfr = SettleChecks {
                    deployer_fee_recipient_is_escrow_pda: true,
                    deployer_fee_recipient_writable: writable,
                    deployer_fee_recipient_unpayable: unpayable,
                    ..checks(route)
                };
                assert_eq!(e.settle_check(&bad_dfr), Err(EscrowError::ForbiddenAlias));
            }
        }
    }
    let ro = SettleChecks { deployer_fee_recipient_writable: false, ..checks(PUBLIC_OK) };
    assert_eq!(e.settle_check(&ro), Err(EscrowError::FeeRecipientNotWritable));
    // Unpayable deployer_fee_recipient is accepted read-only even on Claimed with fee > 0.
    let ro_unpayable = SettleChecks { deployer_fee_recipient_unpayable: true, ..ro };
    assert_eq!(e.settle_check(&ro_unpayable), Ok(win));
    // Non-Claimed terminal states accept read-only deployer_fee_recipient even when payable and fee > 0.
    for term in [Status::Refunded, Status::Punished, Status::Cancelled] {
        let (mut et, pt) = opened(1_000_000_000, 0, 5);
        let mut vt = pt.vault_required;
        drive(&mut et, term, false, &mut vt);
        assert_eq!(et.settle_check(&ro), Ok(et.winner_amount()));
    }
    let pda_dest = SettleRoute::Public { destination_is_escrow_pda: true, destination_system_owned: false };
    assert_eq!(e.settle_check(&checks(pda_dest)), Err(EscrowError::ForbiddenAlias));
    let prog_dest = SettleRoute::Public { destination_is_escrow_pda: false, destination_system_owned: false };
    assert_eq!(e.settle_check(&checks(prog_dest)), Err(EscrowError::DestinationNotSystemOwned));
    // deployer_fee == 0: a read-only fee recipient is accepted (E-7).
    let (mut e0, plan0) = opened(1_000_000_000, 0, 0);
    let mut v0 = plan0.vault_required;
    drive(&mut e0, Status::Claimed, true, &mut v0);
    assert_eq!(e0.settle_check(&ro), Ok(1_000_000_000));
    // Already settled, and non-terminal states.
    e.mark_settled(T0);
    assert_eq!(e.settle_check(&checks(PUBLIC_OK)), Err(EscrowError::AlreadySettled));
    let (open, _) = opened(1_000_000_000, 0, 5);
    assert_eq!(open.settle_check(&checks(PUBLIC_OK)), Err(EscrowError::WrongStatus));
}

#[test]
fn fund_check_rules() {
    let (e, plan) = opened(1_000_000_000, 3_000_000, 5);
    let req =
        |alias, public_in, public_out| FundRequest { pool_fee_recipient_is_escrow_pda: alias, public_in, public_out };
    let need = plan.vault_required;
    assert_eq!(e.fund_check(T0 - 1, &req(false, 0, need)), Ok(()));
    assert_eq!(e.fund_check(T0, &req(false, 0, need)), Err(EscrowError::WindowClosed));
    assert_eq!(e.fund_check(T0 - 1, &req(true, 0, need)), Err(EscrowError::ForbiddenAlias));
    assert_eq!(e.fund_check(T0 - 1, &req(false, 1, need)), Err(EscrowError::WithdrawalRejected));
    assert_eq!(e.fund_check(T0 - 1, &req(false, 0, 0)), Err(EscrowError::WithdrawalRejected));
    let mut f = e;
    assert_eq!(f.fund_finish(need - 1), Err(EscrowError::Underfunded));
    assert_eq!(f.status, Status::Unfunded);
    assert_eq!(f.fund_finish(need + 12_345), Ok(()));
    assert_eq!(f.status, Status::Open);
    assert_eq!(f.fund_check(T0 - 1, &req(false, 0, need)), Err(EscrowError::WrongStatus));
    // close_unfunded is enabled exactly when funding is not (now >= t0).
    for now in [i64::MIN, T0 - 1, T0, T0 + 1, i64::MAX] {
        assert_eq!(e.can_fund(now), !e.can_close_unfunded(now));
        assert_eq!(e.close_unfunded_check(now).is_ok(), now >= T0);
    }
    assert_eq!(f.close_unfunded_check(T0), Err(EscrowError::WrongStatus));
}

// ---------------------------------------------------------------------------
// Zero-dust final vault on every path (E-4, E-9) under arbitrary griefer dust.
// ---------------------------------------------------------------------------

#[test]
fn zero_vault_on_every_path_under_griefer_dust() {
    let mut rng = Rng(0x2e57_a7e5);
    for _ in 0..20_000 {
        let bps = pick!(rng, [0u16, 5, 200]);
        let payout = RENT + rng.below(50_000_000_000);
        let stipend = pick!(rng, [0, RENT + rng.below(5_000_000)]);
        let (mut e, plan) = opened(payout, stipend, bps);
        let pre = pick!(rng, [0, 1, rng.below(10_000_000_000)]);
        let state_pre = pick!(rng, [0, 1, rng.below(10_000_000)]);
        // Opening: the state rent shortfall absorbs pre-funded state dust.
        let shortfall = state_rent_shortfall(STATE_RENT, state_pre);
        assert_eq!(shortfall + state_pre, STATE_RENT.max(state_pre));
        // create_swap then close_unfunded (vault swept to Alice by the processor glue):
        // enabled exactly from t0.
        if rng.chance(1, 4) {
            assert!(e.close_unfunded_check(T0).is_ok() && e.close_unfunded_check(T0 - 1).is_err());
            continue;
        }
        // open_swap_public transfers exactly vault_required; fund_swap_from_pool may bring more.
        let extra = if rng.chance(1, 2) { pick!(rng, [0, rng.below(1_000)]) } else { 0 };
        let mid = pick!(rng, [0, 1, rng.below(10_000_000_000)]);
        let mut vault = pre + plan.vault_required + extra + mid;
        let terminal = pick!(rng, [Status::Claimed, Status::Refunded, Status::Punished, Status::Cancelled]);
        let via_ready = terminal == Status::Claimed || rng.chance(1, 2);
        drive(&mut e, terminal, via_ready, &mut vault);
        let late = pick!(rng, [0, 1, rng.below(10_000_000_000)]);
        vault += late;
        let to_pool = rng.chance(1, 2);
        let mut b = Bal { vault, fee_rcpt: pick!(rng, [0, 1, RENT - 1, RENT]), fee_payer: 5_000, ..Bal::default() };
        let total0 = b.total();
        let win = e.winner_amount();
        let route = if to_pool {
            SettleRoute::ToPool {
                has_adapter_data_hash: false,
                pool_fee_recipient_is_escrow_pda: false,
                public_in: win,
                public_out: 0,
            }
        } else {
            PUBLIC_OK
        };
        assert_eq!(e.settle_check(&checks(route)), Ok(win));
        let dest_is_fee_rcpt = !to_pool && rng.chance(1, 4);
        e.settle_flows(&mut Model { b: &mut b, to_pool, dest_is_fee_rcpt, trace: vec![] }, win, RENT).unwrap();
        assert_eq!(b.vault, 0);
        assert_eq!(b.total(), total0);
        // Vault never below what is owed before settlement (vault floor invariant).
        assert!(vault >= e.vault_floor_owed());
        e.mark_settled(T0 + 1);
        let st = e.settled_state();
        assert!(st.can_close(T0 + 1 + RETENTION_S, false));
        assert!(!st.can_close(T0 + RETENTION_S, false));
        assert!(st.can_close(T0 + 1, true));
    }
}

// ---------------------------------------------------------------------------
// Window disjointness (E-1) over random accepted parameter sets.
// ---------------------------------------------------------------------------

#[test]
fn windows_disjoint_for_all_reachable_states() {
    let mut rng = Rng(0x0d15_0157);
    for _ in 0..5_000 {
        let mut t = terms(1_000_000_000, 0);
        t.t0 = 1_700_000_000 + rng.below(1_000_000) as i64;
        t.t_ready_deadline = t.t0 + pick!(rng, [0, rng.below(400_000) as i64]);
        t.claim_window = pick!(rng, [1_200, 1_200 + rng.below(400_000) as u32]);
        t.t2 = t.t_ready_deadline
            + t.claim_window as i64
            + MIN_REFUND_WINDOW_S
            + pick!(rng, [0, rng.below(1_000_000) as i64]);
        let plan = validate_open(cached(), &t, t.t0 - 1, 0, RENT).unwrap();
        let mut e = EscrowState::new_unfunded(&t, &[1; 32], 1, 2, t.t0 - 1, &plan);
        let unfunded = e;
        e.mark_open();
        let open = e;
        let sr = t.t0 + rng.below((t.t_ready_deadline - t.t0 + 1) as u64) as i64;
        e.set_ready(sr, 0, RENT, false).unwrap();
        let ready = e;
        // The Ready refund window is never shorter than MIN_REFUND_WINDOW (E-3).
        assert!(t.t2 - ready.t_claim_deadline >= MIN_REFUND_WINDOW_S);
        let (lo, hi) = ready.sdk_refund_window_ready();
        assert!(hi - lo >= 85_440);
        let mut nows = vec![i64::MIN, i64::MAX, 0, rng.next() as i64];
        for p in [t.t0, t.t_ready_deadline, t.t2, ready.t_claim_deadline] {
            for d in -2..=2 {
                nows.push(p + d);
            }
        }
        for now in nows {
            for s in [unfunded, open, ready] {
                assert!(!(s.can_claim(now) && s.can_refund(now)));
                assert!(!(s.can_claim(now) && s.can_punish(now, 0, 0)));
                assert!(!(s.can_fund(now) && s.can_close_unfunded(now)));
            }
            assert!(!open.can_claim(now));
            assert!(!unfunded.can_set_ready(now) && !unfunded.can_claim(now) && !unfunded.can_refund(now));
            assert!(!unfunded.can_punish(now, 0, 0) && !unfunded.can_cancel() && !unfunded.can_settle());
            // Liveness: Open and Ready each have an honest non-punish exit before and at/after t2.
            assert!(open.can_refund(t.t0) && open.can_refund(t.t2) && open.can_cancel());
            assert!(
                ready.can_refund(ready.t_claim_deadline) && ready.can_refund(t.t2) && ready.t_claim_deadline < t.t2
            );
        }
    }
}

#[test]
fn terminal_states_absorbing_and_scalar_write_once() {
    let (mut e, plan) = opened(1_000_000_000, 0, 5);
    let mut vault = plan.vault_required;
    drive(&mut e, Status::Claimed, true, &mut vault);
    let snap = e;
    for now in [i64::MIN, T0, e.t_claim_deadline - 1, e.t2, i64::MAX] {
        assert_eq!(e.set_ready(now, 0, RENT, false), Err(EscrowError::WrongStatus));
        assert_eq!(e.claim(&G, now, &scalar(13)), Err(EscrowError::WrongStatus));
        assert_eq!(e.refund(&G, now, &scalar(11)), Err(EscrowError::WrongStatus));
        assert_eq!(e.punish(now, 0, 0), Err(EscrowError::WrongStatus));
        assert_eq!(e.cancel_mutual(), Err(EscrowError::WrongStatus));
        assert_eq!(e, snap);
    }
    // A failed reveal writes nothing: s = 0 (mul(0, G) = O succeeds in the syscall), s = l, wrong s.
    let (mut r, plan) = opened(1_000_000_000, 0, 5);
    let mut v = plan.vault_required;
    r.fund_finish(v).unwrap();
    v -= r.set_ready(T0, 0, RENT, false).unwrap();
    let before = r;
    let tcd = r.t_claim_deadline;
    assert_eq!(r.claim(&G, tcd - 1, &[0u8; 32]), Err(EscrowError::BadScalar));
    assert_eq!(r.claim(&G, tcd - 1, &L_LE), Err(EscrowError::BadScalar));
    assert_eq!(r.claim(&G, tcd - 1, &scalar(14)), Err(EscrowError::ScalarMismatch));
    assert_eq!(r.claim(&G, tcd, &scalar(13)), Err(EscrowError::WindowClosed));
    assert_eq!(r.refund(&G, tcd - 1, &scalar(11)), Err(EscrowError::WindowClosed));
    assert_eq!(r, before);
    assert_eq!(v, plan.vault_required);
}

// ---------------------------------------------------------------------------
// Layouts.
// ---------------------------------------------------------------------------

#[test]
fn layout_round_trip_and_strict_decoding() {
    let (mut e, plan) = opened(1_000_000_000, 3_000_000, 200);
    let mut vault = plan.vault_required;
    drive(&mut e, Status::Refunded, true, &mut vault);
    let mut buf = [0u8; ESCROW_STATE_FULL_LEN];
    assert!(encode_full(&e, &mut buf));
    assert_eq!(decode_full(&buf), Some(e));
    assert_eq!(layout_kind(&buf), Some(LayoutKind::Full));
    // Field placement (spot checks against Section 8.1).
    assert_eq!(&buf[full::ALICE_REFUND_AUTH..full::ALICE_REFUND_AUTH + 32], &[0xa1; 32]);
    assert_eq!(&buf[full::BOB_CLAIM_AUTH..full::BOB_CLAIM_AUTH + 32], &[0xb0; 32]);
    assert_eq!(&buf[full::ASSET_CHAIN_TAG..], b"zephyr:ZPH\0\0\0\0\0\0");
    assert_eq!(&buf[full::REVEALED_SCALAR..full::REVEALED_SCALAR + 32], &scalar(11));
    assert_eq!(buf[full::FLAGS], 0x01);
    // Strictness: every corruption is rejected.
    let reject = |f: &dyn Fn(&mut [u8; ESCROW_STATE_FULL_LEN])| {
        let mut b = buf;
        f(&mut b);
        assert_eq!(decode_full(&b), None);
    };
    reject(&|b| b[full::KIND] = 2);
    reject(&|b| b[full::VERSION] = 2);
    reject(&|b| b[full::STATUS] = 0);
    reject(&|b| b[full::STATUS] = 8);
    reject(&|b| b[full::FLAGS] = 0x04);
    reject(&|b| b[full::FLAGS] = 0x02);
    reject(&|b| b[full::RESERVED_0 + 1] = 1);
    assert_eq!(decode_full(&buf[..399]), None);
    assert!(!encode_full(&e, &mut [0u8; 401]));

    e.mark_settled(T0 + 99);
    let st = e.settled_state();
    let mut sb = [0u8; ESCROW_STATE_SETTLED_LEN];
    assert!(encode_settled(&st, &mut sb));
    assert_eq!(decode_settled(&sb), Some(st));
    assert_eq!(layout_kind(&sb), Some(LayoutKind::Settled));
    assert_eq!(&sb[settled::ALICE_REFUND_AUTH..settled::ALICE_REFUND_AUTH + 32], &[0xa1; 32]);
    assert_eq!(&sb[settled::BOB_CLAIM_AUTH..settled::BOB_CLAIM_AUTH + 32], &[0xb0; 32]);
    assert_eq!(&sb[settled::RECOVERY_SALT..settled::RECOVERY_SALT + 16], &[0xb5; 16]);
    assert_eq!(&sb[settled::COUNTERPARTY_U..settled::COUNTERPARTY_U + 32], &point(17));
    assert_eq!(&sb[settled::COUNTERPARTY_S..settled::COUNTERPARTY_S + 32], &point(11));
    assert_eq!(&sb[settled::INTEGRATOR_ID..], &[0u8; 4]);
    assert_eq!(&sb[settled::ASSET_CHAIN_TAG..settled::ASSET_CHAIN_TAG + 16], b"zephyr:ZPH\0\0\0\0\0\0");
    assert_eq!(sb[settled::FLAGS], 0x03);
    // Seed-only recovery from the settled layout alone: revealed * G == counterparty_S.
    let rec = decode_settled(&sb).unwrap();
    assert_eq!(G.mul_base(&rec.revealed_scalar), Some(rec.counterparty_s));
    let reject_s = |f: &dyn Fn(&mut [u8; ESCROW_STATE_SETTLED_LEN])| {
        let mut b = sb;
        f(&mut b);
        assert_eq!(decode_settled(&b), None);
    };
    reject_s(&|b| b[settled::KIND] = 1);
    reject_s(&|b| b[settled::STATUS] = Status::Ready as u8);
    reject_s(&|b| b[settled::STATUS] = Status::Unfunded as u8);
    reject_s(&|b| b[settled::FLAGS] = 0x01);
    reject_s(&|b| b[settled::RESERVED_0] = 9);
    assert_eq!(layout_kind(&[1u8; 220]), None);
    assert_eq!(layout_kind(&[2u8; 216]), None);
    assert_eq!(layout_kind(&[2u8; 400]), None);
    // Claimed keeps alice_salt, U_b and S_b; Punished and Cancelled keep zeros.
    for (terminal, salt, u, s) in [
        (Status::Claimed, [0xa5u8; 16], point(19), point(13)),
        (Status::Punished, [0; 16], [0; 32], [0; 32]),
        (Status::Cancelled, [0; 16], [0; 32], [0; 32]),
    ] {
        let (mut x, plan) = opened(1_000_000_000, 0, 5);
        let mut v = plan.vault_required;
        drive(&mut x, terminal, terminal == Status::Claimed, &mut v);
        x.mark_settled(1);
        let st = x.settled_state();
        assert_eq!((st.recovery_salt, st.counterparty_u, st.counterparty_s), (salt, u, s), "{terminal:?}");
    }
}

// ---------------------------------------------------------------------------
// Curve byte rules at their boundaries.
// ---------------------------------------------------------------------------

#[test]
fn curve_byte_rules_at_boundaries() {
    // y < p: p - 1 is canonical, p is not (either sign bit).
    assert!(y_is_canonical(&P_MINUS_1_LE));
    assert!(!y_is_canonical(&P_LE));
    let mut p_signed = P_LE;
    p_signed[31] |= 0x80;
    assert!(!y_is_canonical(&p_signed));
    let mut pm1_signed = P_MINUS_1_LE;
    pm1_signed[31] |= 0x80;
    assert!(y_is_canonical(&pm1_signed) && is_negative_zero(&pm1_signed));
    let mut id_signed = IDENTITY;
    id_signed[31] |= 0x80;
    assert!(is_negative_zero(&id_signed) && !is_negative_zero(&IDENTITY) && !is_negative_zero(&P_MINUS_1_LE));
    // 1 <= s <= l - 1.
    assert!(!scalar_is_canonical(&[0; 32]));
    assert!(scalar_is_canonical(&scalar(1)));
    assert!(scalar_is_canonical(&L_MINUS_1_LE));
    assert!(!scalar_is_canonical(&L_LE));
    assert!(!scalar_is_canonical(&[0xff; 32]));
    // The sign-bit negation equals the group negation for random points.
    let mut rng = Rng(42);
    for _ in 0..256 {
        let k = Scalar::from(rng.next()) * Scalar::from(rng.next() | 1);
        let p = k * ED25519_BASEPOINT_POINT;
        let enc = p.compress().to_bytes();
        assert_eq!(negate_encoding(&enc), (-p).compress().to_bytes());
        assert!(G.point_check(&enc) && G.point_check(&negate_encoding(&enc)));
        assert!(G.is_identity(&G.add(&enc, &negate_encoding(&enc)).unwrap()));
    }
    assert!(G.point_check(&BASEPOINT));
    assert_eq!(G.mul_base(&scalar(1)), Some(BASEPOINT));
}

#[test]
fn opening_rejects_bad_keys_and_amounts() {
    let ok = terms(1_000_000_000, 0);
    let now = T0 - 3_600;
    // The identity and an order-8 torsion point (vector `3-torsion.7_T8_order_8`), in each key slot.
    let mut t8 = [0u8; 32];
    for (i, b) in t8.iter_mut().enumerate() {
        *b = u8::from_str_radix(
            &"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"[2 * i..2 * i + 2],
            16,
        )
        .unwrap();
    }
    for bad in [IDENTITY, t8] {
        for which in 0..4 {
            let mut t = ok;
            let slot = [&mut t.s_a, &mut t.s_b, &mut t.u_a, &mut t.u_b];
            *slot.into_iter().nth(which).unwrap() = bad;
            assert_eq!(validate_open(&G, &t, now, 0, RENT).map(|_| ()), Err(EscrowError::BadPoint));
        }
    }
    let mut t = ok;
    t.s_b = t.s_a;
    assert_eq!(validate_open(&G, &t, now, 0, RENT).map(|_| ()), Err(EscrowError::RogueKey));
    t.s_b = negate_encoding(&t.s_a);
    assert_eq!(validate_open(&G, &t, now, 0, RENT).map(|_| ()), Err(EscrowError::RogueKey));
    let t = SwapTerms { payout_amount: RENT - 1, ..ok };
    assert_eq!(validate_open(&G, &t, now, 0, RENT).map(|_| ()), Err(EscrowError::PayoutBelowRent));
    let t = SwapTerms { claim_stipend: RENT - 1, ..ok };
    assert_eq!(validate_open(&G, &t, now, 0, RENT).map(|_| ()), Err(EscrowError::StipendBelowRent));
    let t = SwapTerms { claim_stipend: RENT, ..ok };
    assert!(validate_open(&G, &t, now, 0, RENT).is_ok());
    let t = SwapTerms { payout_amount: u64::MAX, claim_stipend: 0, ..ok };
    assert_eq!(validate_open(&G, &t, now, 5, RENT).map(|_| ()), Err(EscrowError::Overflow));
    assert!(validate_open(&G, &t, now, 0, RENT).is_ok());
    let t = SwapTerms { payout_amount: u64::MAX - RENT + 1, claim_stipend: RENT, ..ok };
    assert_eq!(validate_open(&G, &t, now, 0, RENT).map(|_| ()), Err(EscrowError::Overflow));
}

#[test]
fn config_parsers() {
    assert_eq!(parse_bps("0"), 0);
    assert_eq!(parse_bps("5"), 5);
    assert_eq!(parse_bps("200"), 200);
    assert_eq!(parse_bps("65535"), 65535);
    assert_eq!(parse_key("11111111111111111111111111111111"), [0u8; 32]);
    let hex = "fcfaeed2eb20906e7611b63b4024cbd05b517827fb97fda2c798a532f8396a16";
    let k = parse_key(hex);
    assert_eq!(k[0], 0xfc);
    assert_eq!(k[31], 0x16);
    // Base58 of the vectors' test escrow program ID.
    let b58 = parse_key("98mA9wDFmuQvaLnxU4LS6YEWNJxQyvPRLZV5am2AUh9m");
    assert_eq!(b58, parse_key("78da7d90c1e8c574dc9b9f4a1ac33c9e60b0879bf19b10b5f3b1e684eed21e84"));
    for bad in ["", "x", "123456", "-1", "65536", "+5"] {
        assert!(std::panic::catch_unwind(|| parse_bps(bad)).is_err(), "{bad}");
    }
    assert!(std::panic::catch_unwind(|| parse_key("0OIl")).is_err());
    assert!(std::panic::catch_unwind(|| parse_key("1111111111111111111111111111111111")).is_err());
    // SYSVAR_OWNER_ID matches the canonical Sysvar owner bytes and Address representation.
    let expected_bytes: [u8; 32] = [
        0x06, 0xa7, 0xd5, 0x17, 0x18, 0x75, 0xf7, 0x29, 0xc7, 0x3d, 0x93, 0x40, 0x8f, 0x21, 0x61, 0x20, 0x06, 0x7e,
        0xd8, 0x8c, 0x76, 0xe0, 0x8c, 0x28, 0x7f, 0xc1, 0x94, 0x60, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(SYSVAR_OWNER_ID, expected_bytes);
    assert_eq!(
        solana_address::Address::new_from_array(SYSVAR_OWNER_ID),
        solana_address::Address::new_from_array(expected_bytes)
    );
    assert_eq!(SYSVAR_OWNER_ID, parse_key("06a7d5171875f729c73d93408f216120067ed88c76e08c287fc1946000000000"));
    assert_eq!(
        LAST_RESTART_SLOT_SYSVAR_ID,
        parse_key("06a7d5171906dde1cd3f947dcab4c8f4f4f51bad0f9813b800d289471fc00000")
    );
    assert_eq!(RESTART_PUNISH_GRACE_SLOTS, 216_000);
}

#[test]
fn set_ready_unpayable_sub_rent_and_zero_stipend_flag() {
    // Zero stipend: stipend_disbursed remains false.
    let (mut e0, plan0) = opened(1_000_000_000, 0, 5);
    e0.fund_finish(plan0.vault_required).unwrap();
    assert_eq!(e0.set_ready(T0, 0, RENT, false), Ok(0));
    assert!(!e0.stipend_disbursed);

    // Non-zero stipend with unpayable Bob: skips transfer, stipend_disbursed = false.
    let (mut e1, plan1) = opened(1_000_000_000, 3_000_000, 5);
    e1.fund_finish(plan1.vault_required).unwrap();
    assert_eq!(e1.set_ready(T0, 10_000_000, RENT, true), Ok(0));
    assert!(!e1.stipend_disbursed);
    assert_eq!(e1.vault_floor_owed(), plan1.vault_required);

    // Non-zero stipend with sub-rent Bob (e.g. data-laden account): skips transfer, stipend_disbursed = false.
    let (mut e2, plan2) = opened(1_000_000_000, RENT, 5);
    e2.fund_finish(plan2.vault_required).unwrap();
    assert_eq!(e2.set_ready(T0, 0, 2 * RENT, false), Ok(0));
    assert!(!e2.stipend_disbursed);
    assert_eq!(e2.vault_floor_owed(), plan2.vault_required);

    // Non-zero stipend with payable rent-sufficient Bob: disburses, stipend_disbursed = true.
    let (mut e3, plan3) = opened(1_000_000_000, RENT, 5);
    e3.fund_finish(plan3.vault_required).unwrap();
    assert_eq!(e3.set_ready(T0, RENT, 2 * RENT, false), Ok(RENT));
    assert!(e3.stipend_disbursed);
    assert_eq!(e3.vault_floor_owed(), plan3.vault_required - RENT);
}

/// `integrator_id` is opaque: every `u32` opens a swap, it is bound in
/// `terms_hash` (a different value is a different swap), it is stored at
/// offset 332 of the full layout and offset 216 of the settled layout, and
/// the shrink keeps it.
#[test]
fn integrator_id_is_opaque_bound_and_stored() {
    use parnote_escrow_ed25519::terms::{offsets, terms_hash};
    let pid = [0x5e; 32];
    let base = terms(1_000_000_000, 0);
    assert_eq!(base.integrator_id, 0);
    let mut hashes = std::collections::BTreeSet::new();
    for id in [0u32, 1, 0x0001_e240, 0x8000_0000, u32::MAX] {
        let t = SwapTerms { integrator_id: id, ..base };
        let bytes = t.encode();
        assert_eq!(bytes.len(), 308);
        assert_eq!(&bytes[offsets::INTEGRATOR_ID..], &id.to_le_bytes());
        assert_eq!(&bytes[..offsets::INTEGRATOR_ID], &base.encode()[..offsets::INTEGRATOR_ID]);
        assert_eq!(SwapTerms::parse(&bytes), t);
        assert!(hashes.insert(terms_hash(&pid, &bytes)), "integrator_id {id} must change terms_hash");

        let plan = validate_open(cached(), &t, T0 - 3_600, 5, RENT).expect("every integrator_id is valid");
        let mut e = EscrowState::new_unfunded(&t, &[0xd1; 32], 255, 254, T0 - 3_600, &plan);
        assert_eq!(e.integrator_id, id);
        let mut buf = [0u8; ESCROW_STATE_FULL_LEN];
        assert!(encode_full(&e, &mut buf));
        assert_eq!(&buf[full::INTEGRATOR_ID..full::INTEGRATOR_ID + 4], &id.to_le_bytes());
        assert_eq!(decode_full(&buf).map(|d| d.integrator_id), Some(id));

        let mut vault = plan.vault_required;
        drive(&mut e, Status::Claimed, true, &mut vault);
        e.mark_settled(T0 + 99);
        let st = e.settled_state();
        assert_eq!(st.integrator_id, id);
        let mut sb = [0u8; ESCROW_STATE_SETTLED_LEN];
        assert!(encode_settled(&st, &mut sb));
        assert_eq!(&sb[settled::INTEGRATOR_ID..], &id.to_le_bytes());
        assert_eq!(decode_settled(&sb), Some(st));
    }
}
