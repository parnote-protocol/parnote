// SPDX-License-Identifier: MIT OR Apache-2.0
//! Differential test: the pure `parnote_escrow_ed25519::state` machine against
//! the frozen reference model `spec/ref-state-machine/src/escrow.rs`.
//!
//! Both machines run the same random operation sequences (every instruction,
//! clock positions at and around every window boundary, griefer dust at any
//! time, every account aliasing the reference model expresses) with the same
//! toy prime-order group (`ToyGroup` of the reference crate, byte-encoded for
//! this crate's `[u8; 32]` interface) and the same lamport ledger model
//! (`escrow::Ledger`). After every operation the test compares:
//!
//! - the result (accepted, or the exact error variant);
//! - every field of the state (full layout) or of the settled record;
//! - the seven edge predicates at the window boundaries;
//! - all eleven ledger balances (exact lamport conservation);
//! - the byte layouts (`encode` then `decode` is the identity).
//!
//! The ledger glue below mirrors the `processor` module one call for one call
//! (rent shortfall, System transfers, the vault sweep, the state close); the
//! runtime makes a failed instruction a no-op, which the glue models by
//! restoring the ledger snapshot on error.

#[macro_use]
mod common;

use common::Rng;
use parnote_escrow_ed25519::{
    EscrowError,
    curve::Ed25519Group,
    layout::{decode_full, decode_settled, encode_full, encode_settled},
    state::{
        EscrowState, FundRequest, SettleChecks, SettleLedger, SettleRoute, SettledState, Status, state_rent_shortfall,
        validate_open,
    },
    terms::SwapTerms,
};
use parnote_spec_ref_state_machine::{
    escrow::{self as r, Acct, Ledger},
    toy::{Q, ToyGroup, ToyPoint},
};

type E = r::Escrow<ToyPoint, u64>;

const STATE_RENT: u64 = 3_674_880;
const TAG: [u8; 16] = *b"zephyr:ZPH\0\0\0\0\0\0";

// ---------------------------------------------------------------------------
// Toy group, byte-encoded: points and scalars as this crate sees them.
// ---------------------------------------------------------------------------

fn enc_p(p: ToyPoint) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&p.dlog.to_le_bytes());
    b[8] = p.torsion;
    b[9] = p.noncanonical as u8;
    b[31] = 0x5a;
    b
}

fn dec_p(b: &[u8; 32]) -> ToyPoint {
    assert_eq!(b[31], 0x5a, "not a toy point encoding");
    ToyPoint { dlog: u64::from_le_bytes(b[..8].try_into().unwrap()), torsion: b[8], noncanonical: b[9] != 0 }
}

fn enc_s(s: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&s.to_le_bytes());
    b
}

fn dec_s(b: &[u8; 32]) -> Option<u64> {
    if b[8..].iter().any(|x| *x != 0) {
        return None;
    }
    Some(u64::from_le_bytes(b[..8].try_into().unwrap()))
}

struct ToyBytes;

impl Ed25519Group for ToyBytes {
    fn point_check(&self, p: &[u8; 32]) -> bool {
        r::EscrowGroup::point_check(&ToyGroup, &dec_p(p))
    }
    fn add(&self, a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
        Some(enc_p(r::EscrowGroup::add(&ToyGroup, &dec_p(a), &dec_p(b))))
    }
    fn neg(&self, a: &[u8; 32]) -> [u8; 32] {
        enc_p(r::EscrowGroup::neg(&ToyGroup, &dec_p(a)))
    }
    fn is_identity(&self, a: &[u8; 32]) -> bool {
        r::EscrowGroup::is_identity(&ToyGroup, &dec_p(a))
    }
    fn scalar_canonical(&self, s: &[u8; 32]) -> bool {
        dec_s(s).is_some_and(|v| r::EscrowGroup::scalar_canonical(&ToyGroup, &v))
    }
    fn mul_base(&self, s: &[u8; 32]) -> Option<[u8; 32]> {
        dec_s(s).map(|v| enc_p(r::EscrowGroup::mul_base(&ToyGroup, &v)))
    }
}

// ---------------------------------------------------------------------------
// The two machines.
// ---------------------------------------------------------------------------

/// This crate's on-chain account, as the processor sees it.
#[derive(Clone, Copy, Debug)]
enum Ours {
    /// `escrow_state_pda` does not exist yet.
    None,
    /// 400-byte full layout.
    Full(EscrowState),
    /// 216-byte settled layout.
    Settled(SettledState),
    /// Closed (`close_unfunded` or `close_settled_state`).
    Closed,
}

struct World {
    ours: Ours,
    lo: Ledger,
    reference: Option<E>,
    lr: Ledger,
    terms: SwapTerms,
    rterms: r::Terms<ToyPoint>,
    bps: u16,
    rent: u64,
    sa: u64,
    sb: u64,
}

/// [`SettleLedger`] over the reference `Ledger`, exactly as the reference
/// `settle` moves lamports.
struct ModelSettle<'a> {
    l: &'a mut Ledger,
    how: r::Settlement,
    fee_payer: Acct,
    dfr_unpayable: bool,
}

impl SettleLedger for ModelSettle<'_> {
    type Error = EscrowError;
    fn pay_winner(&mut self, amount: u64) -> Result<(), EscrowError> {
        match self.how {
            r::Settlement::Public { destination } => {
                assert!(self.l.transfer(Acct::Vault, destination, amount), "vault invariant");
            }
            r::Settlement::ToPool { deposit_accepted, pool_fee, pool_fee_recipient, .. } => {
                // The pool CPI fails (stale root, TVL cap, fee above the deposit): the whole
                // transaction reverts.
                if !deposit_accepted || pool_fee > amount {
                    return Err(EscrowError::DepositRejected);
                }
                assert!(self.l.transfer(Acct::Vault, Acct::PoolVault, amount), "vault invariant");
                assert!(self.l.transfer(Acct::PoolVault, pool_fee_recipient, pool_fee));
            }
        }
        Ok(())
    }
    fn deployer_fee_recipient_lamports(&self) -> u64 {
        self.l.get(Acct::DeployerFeeRecipient)
    }
    fn deployer_fee_recipient_unpayable(&self) -> bool {
        self.dfr_unpayable
    }
    fn pay_deployer_fee(&mut self, amount: u64) -> Result<(), EscrowError> {
        assert!(self.l.transfer(Acct::Vault, Acct::DeployerFeeRecipient, amount), "vault invariant");
        Ok(())
    }
    fn vault_lamports(&self) -> u64 {
        self.l.get(Acct::Vault)
    }
    fn sweep_to_fee_payer(&mut self, amount: u64) -> Result<(), EscrowError> {
        assert!(self.l.transfer(Acct::Vault, self.fee_payer, amount));
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Create { now: i64, public: bool },
    Fund { now: i64, w: r::PoolWithdrawal },
    CloseUnfunded { now: i64 },
    SetReady { now: i64, bob_rent_min: u64, bob_unpayable: bool },
    Claim { now: i64, s: u64 },
    Refund { now: i64, s: u64 },
    Punish { now: i64, slot: u64, last_restart_slot: u64 },
    Cancel,
    Settle { now: i64, how: r::Settlement, acc: r::SettleAccounts, dfr_rent_min: u64 },
    Close { now: i64, both_signed: bool },
    Donate { amount: u64 },
}

impl World {
    /// Processor glue for `create_swap` / `open_swap_public` (`processor::open`).
    fn ours_create(&mut self, now: i64, public: bool) -> Result<(), EscrowError> {
        let plan = validate_open(&ToyBytes, &self.terms, now, self.bps, self.rent)?;
        let shortfall = state_rent_shortfall(STATE_RENT, self.lo.get(Acct::State));
        let needed = if public { shortfall.checked_add(plan.vault_required) } else { Some(shortfall) };
        if needed.is_none_or(|n| self.lo.get(Acct::Payer) < n) {
            return Err(EscrowError::PayerFunds);
        }
        assert!(self.lo.transfer(Acct::Payer, Acct::State, shortfall));
        let mut s = EscrowState::new_unfunded(&self.terms, &[0xd1; 32], 255, 254, now, &plan);
        if public {
            assert!(self.lo.transfer(Acct::Payer, Acct::Vault, plan.vault_required));
            s.mark_open();
        }
        self.ours = Ours::Full(s);
        Ok(())
    }

    fn ours_full(&self, if_settled: EscrowError) -> Result<EscrowState, EscrowError> {
        match self.ours {
            Ours::Full(s) => Ok(s),
            Ours::Settled(_) => Err(if_settled),
            Ours::None | Ours::Closed => Err(EscrowError::InvalidEscrowState),
        }
    }

    fn ours_apply(&mut self, op: Op) -> Result<(), EscrowError> {
        let g = ToyBytes;
        match op {
            Op::Create { now, public } => match self.ours {
                Ours::None => self.ours_create(now, public),
                Ours::Full(mut s) if public => {
                    let needed = s.fund_unfunded_public_check(now)?;
                    let shortfall = state_rent_shortfall(STATE_RENT, self.lo.get(Acct::State));
                    let total = shortfall.checked_add(needed).ok_or(EscrowError::Overflow)?;
                    if self.lo.get(Acct::Payer) < total {
                        return Err(EscrowError::PayerFunds);
                    }
                    assert!(self.lo.transfer(Acct::Payer, Acct::State, shortfall));
                    assert!(self.lo.transfer(Acct::Payer, Acct::Vault, needed));
                    s.mark_open();
                    self.ours = Ours::Full(s);
                    Ok(())
                }
                _ => Err(EscrowError::StateAlreadyExists),
            },
            Op::Fund { now, w } => {
                let mut s = self.ours_full(EscrowError::WrongStatus)?;
                let req = FundRequest {
                    pool_fee_recipient_is_escrow_pda: w.pool_fee_recipient.is_escrow_pda(),
                    public_in: 0,
                    public_out: w.public_out,
                };
                s.fund_check(now, &req)?;
                // The pool CPI: any pool-side rejection reverts the transaction.
                if !w.accepted
                    || !(self.lo.transfer(Acct::PoolVault, Acct::Vault, w.public_out)
                        && self.lo.transfer(Acct::PoolVault, w.pool_fee_recipient, w.pool_fee))
                {
                    return Err(EscrowError::WithdrawalRejected);
                }
                s.fund_finish(self.lo.get(Acct::Vault))?;
                self.ours = Ours::Full(s);
                Ok(())
            }
            Op::CloseUnfunded { now } => {
                let s = self.ours_full(EscrowError::WrongStatus)?;
                s.close_unfunded_check(now)?;
                let v = self.lo.get(Acct::Vault);
                assert!(self.lo.transfer(Acct::Vault, Acct::AliceRefundAuth, v));
                let st = self.lo.get(Acct::State);
                assert!(self.lo.transfer(Acct::State, Acct::AliceRefundAuth, st));
                assert_eq!(self.lo.get(Acct::Vault), 0);
                self.ours = Ours::Closed;
                Ok(())
            }
            Op::SetReady { now, bob_rent_min, bob_unpayable } => {
                let mut s = self.ours_full(EscrowError::WrongStatus)?;
                let stipend = s.set_ready(now, self.lo.get(Acct::BobClaimAuth), bob_rent_min, bob_unpayable)?;
                if stipend > 0 {
                    assert!(self.lo.transfer(Acct::Vault, Acct::BobClaimAuth, stipend), "vault invariant");
                }
                self.ours = Ours::Full(s);
                Ok(())
            }
            Op::Claim { now, s: x } => {
                let mut s = self.ours_full(EscrowError::WrongStatus)?;
                s.claim(&g, now, &enc_s(x))?;
                self.ours = Ours::Full(s);
                Ok(())
            }
            Op::Refund { now, s: x } => {
                let mut s = self.ours_full(EscrowError::WrongStatus)?;
                s.refund(&g, now, &enc_s(x))?;
                self.ours = Ours::Full(s);
                Ok(())
            }
            Op::Punish { now, slot, last_restart_slot } => {
                let mut s = self.ours_full(EscrowError::WrongStatus)?;
                s.punish(now, slot, last_restart_slot)?;
                self.ours = Ours::Full(s);
                Ok(())
            }
            Op::Cancel => {
                let mut s = self.ours_full(EscrowError::WrongStatus)?;
                s.cancel_mutual()?;
                self.ours = Ours::Full(s);
                Ok(())
            }
            Op::Settle { now, how, acc, dfr_rent_min } => {
                let mut s = self.ours_full(EscrowError::AlreadySettled)?;
                let route = match how {
                    r::Settlement::Public { destination } => SettleRoute::Public {
                        destination_is_escrow_pda: destination.is_escrow_pda(),
                        destination_system_owned: destination.is_system_owned(),
                    },
                    r::Settlement::ToPool { pool_fee_recipient, has_adapter_data_hash, .. } => SettleRoute::ToPool {
                        has_adapter_data_hash,
                        pool_fee_recipient_is_escrow_pda: pool_fee_recipient.is_escrow_pda(),
                        public_in: s.winner_amount(),
                        public_out: 0,
                    },
                };
                let checks = SettleChecks {
                    fee_payer_is_escrow_pda: acc.fee_payer.is_escrow_pda(),
                    deployer_fee_recipient_is_escrow_pda: acc.deployer_fee_recipient_is_escrow_pda,
                    deployer_fee_recipient_writable: acc.deployer_fee_recipient_writable,
                    deployer_fee_recipient_unpayable: acc.deployer_fee_recipient_unpayable,
                    route,
                };
                let win = s.settle_check(&checks)?;
                s.settle_flows(
                    &mut ModelSettle {
                        l: &mut self.lo,
                        how,
                        fee_payer: acc.fee_payer,
                        dfr_unpayable: acc.deployer_fee_recipient_unpayable,
                    },
                    win,
                    dfr_rent_min,
                )?;
                assert_eq!(self.lo.get(Acct::Vault), 0, "zero-dust sweep");
                s.mark_settled(now);
                self.ours = Ours::Settled(s.settled_state());
                Ok(())
            }
            Op::Close { now, both_signed } => {
                let st = match self.ours {
                    Ours::Settled(st) => st,
                    Ours::Full(_) => return Err(EscrowError::NotSettled),
                    Ours::None | Ours::Closed => return Err(EscrowError::InvalidEscrowState),
                };
                st.close_check(now, both_signed)?;
                // No CPI and no vault access: post-settlement vault dust is burned (Section 8.3).
                let sl = self.lo.get(Acct::State);
                assert!(self.lo.transfer(Acct::State, Acct::AliceRefundAuth, sl));
                self.ours = Ours::Closed;
                Ok(())
            }
            Op::Donate { amount } => {
                assert!(self.lo.transfer(Acct::Griefer, Acct::Vault, amount));
                Ok(())
            }
        }
    }

    fn ref_apply(&mut self, op: Op) -> Result<(), r::EscrowError> {
        let g = ToyGroup;
        match op {
            Op::Create { now, public } => {
                if let Some(e) = self.reference.as_mut() {
                    if public {
                        e.fund_unfunded_public(now, STATE_RENT, &mut self.lr).map(|_| ())
                    } else {
                        Err(r::EscrowError::WrongStatus)
                    }
                } else {
                    let e = if public {
                        E::open_swap_public(&g, self.rterms, now, self.bps, self.rent, STATE_RENT, &mut self.lr)?
                    } else {
                        E::create_swap(&g, self.rterms, now, self.bps, self.rent, STATE_RENT, &mut self.lr)?
                    };
                    self.reference = Some(e);
                    Ok(())
                }
            }
            Op::Donate { amount } => {
                assert!(self.lr.transfer(Acct::Griefer, Acct::Vault, amount));
                Ok(())
            }
            _ => {
                let e = self.reference.as_mut().expect("reference escrow");
                let l = &mut self.lr;
                match op {
                    Op::Fund { now, w } => e.fund_swap_from_pool(now, w, l),
                    Op::CloseUnfunded { now } => e.close_unfunded(now, l),
                    Op::SetReady { now, bob_rent_min, bob_unpayable } => {
                        e.set_ready(now, bob_rent_min, bob_unpayable, l).map(|_| ())
                    }
                    Op::Claim { now, s } => e.claim(&g, now, s),
                    Op::Refund { now, s } => e.refund(&g, now, s),
                    Op::Punish { now, slot, last_restart_slot } => e.punish(now, slot, last_restart_slot),
                    Op::Cancel => e.cancel_mutual(),
                    Op::Settle { now, how, acc, dfr_rent_min } => e.settle(now, how, acc, dfr_rent_min, l),
                    Op::Close { now, both_signed } => e.close(now, both_signed, l),
                    Op::Create { .. } | Op::Donate { .. } => unreachable!(),
                }
            }
        }
    }

    /// Applies `op` to both machines with runtime atomicity and compares everything.
    fn step(&mut self, op: Op, stats: &mut Stats) {
        let (snap_o, snap_r) = (self.lo, self.lr);
        let exists_before = self.reference.is_some();
        let closed_before = self.reference.as_ref().is_some_and(|e| e.closed);
        let unfunded_before = matches!(self.ours, Ours::Full(s) if s.status == Status::Unfunded);
        let ours_before = self.ours;

        let ro = self.ours_apply(op);
        if ro.is_err() {
            self.lo = snap_o;
            self.ours = ours_before;
        }
        // Operations on a state that does not exist (yet, or any more) have no reference call,
        // except `open_swap_public` over an existing state which calls `fund_unfunded_public`.
        let no_reference_call = if exists_before {
            matches!(op, Op::Create { public: false, .. })
        } else {
            !matches!(op, Op::Create { .. } | Op::Donate { .. })
        };
        let rr = if no_reference_call { Err(None) } else { self.ref_apply(op).map_err(Some) };
        if rr.is_err() {
            self.lr = snap_r;
        }

        match (&ro, &rr) {
            (Ok(()), Ok(())) => {
                stats.ok += 1;
                if unfunded_before && matches!(op, Op::Create { public: true, .. }) {
                    stats.public_over_unfunded_ok += 1;
                }
                if let Op::SetReady { bob_unpayable: true, .. } = op {
                    stats.unpayable_bob_ready_ok += 1;
                }
                if let Op::Settle { acc, .. } = op {
                    if acc.deployer_fee_recipient_unpayable {
                        stats.unpayable_dfr_settle_ok += 1;
                    }
                    if !acc.deployer_fee_recipient_writable
                        && matches!(ours_before, Ours::Full(s) if s.status != Status::Claimed && s.deployer_fee > 0)
                    {
                        stats.ro_dfr_non_claimed_ok += 1;
                    }
                }
            }
            (Err(EscrowError::StateAlreadyExists), Err(Some(r::EscrowError::WrongStatus)))
                if exists_before && matches!(op, Op::Create { public: true, .. }) && !closed_before =>
            {
                // On-chain `open_swap_public` rejects non-Unfunded or Settled states with
                // `StateAlreadyExists`; the reference model uses `WrongStatus`.
                stats.gone += 1;
            }
            (Err(EscrowError::RestartGraceActive), Err(Some(r::EscrowError::RestartGraceActive))) if !closed_before => {
                stats.restart_grace_err += 1;
            }
            (Err(a), Err(Some(b))) if !closed_before => {
                assert_eq!(format!("{a:?}"), format!("{b:?}"), "error variant differs on {op:?}");
                assert!((*a as u32) < EscrowError::InvalidInstructionData as u32, "reference-model error expected");
                stats.err[*a as usize - EscrowError::WindowGuard as usize] += 1;
            }
            // On a closed or missing account the program fails on the account itself;
            // the reference fails with a model error. Both must reject.
            (Err(_), Err(_)) => stats.gone += 1,
            _ => panic!("result differs on {op:?}: ours {ro:?}, reference {rr:?}"),
        }
        self.compare();
    }

    fn compare(&self) {
        assert_eq!(self.lo, self.lr, "ledgers differ");
        let e = match (&self.ours, &self.reference) {
            (Ours::None, None) => return,
            (_, Some(e)) => e,
            (o, None) => panic!("ours {o:?} exists without a reference escrow"),
        };
        match &self.ours {
            Ours::None => panic!("reference exists, ours does not"),
            Ours::Closed => assert!(e.closed),
            Ours::Full(s) => {
                assert!(!e.closed && !e.vault_settled);
                compare_full(s, e);
                let mut buf = [0u8; 400];
                assert!(encode_full(s, &mut buf));
                assert_eq!(decode_full(&buf).as_ref(), Some(s));
            }
            Ours::Settled(st) => {
                assert!(!e.closed && e.vault_settled);
                assert_eq!(st.status as u8, e.status as u8);
                assert_eq!(st.settled_at, e.settled_at);
                assert_eq!(st.stipend_disbursed, e.stipend_disbursed);
                let rec = e.settled_record().unwrap();
                assert_eq!(st.asset_chain_tag, rec.asset_chain_tag);
                assert_eq!(st.integrator_id, rec.integrator_id);
                assert_eq!(nz_p(&st.counterparty_s), rec.counterparty_s);
                assert_eq!(nz_p(&st.counterparty_u), rec.counterparty_u);
                assert_eq!(nz_s(&st.revealed_scalar), rec.revealed);
                let want_salt = match e.status {
                    r::Status::Claimed => self.terms.alice_salt,
                    r::Status::Refunded => self.terms.bob_salt,
                    _ => [0; 16],
                };
                assert_eq!(st.recovery_salt, want_salt);
                assert_eq!(st.alice_refund_auth, self.terms.alice_refund_auth);
                assert_eq!(st.bob_claim_auth, self.terms.bob_claim_auth);
                assert_eq!(st.zeph_height_hint, self.terms.zeph_height_hint);
                // Recovery check from the settled layout alone: revealed * G == counterparty_S.
                if let Some(s) = rec.revealed {
                    assert_eq!(ToyBytes.mul_base(&enc_s(s)), Some(st.counterparty_s));
                }
                let mut buf = [0u8; 220];
                assert!(encode_settled(st, &mut buf));
                assert_eq!(decode_settled(&buf).as_ref(), Some(st));
            }
        }
    }
}

fn nz_p(b: &[u8; 32]) -> Option<ToyPoint> {
    if b.iter().all(|x| *x == 0) { None } else { Some(dec_p(b)) }
}

fn nz_s(b: &[u8; 32]) -> Option<u64> {
    if b.iter().all(|x| *x == 0) { None } else { dec_s(b) }
}

fn compare_full(s: &EscrowState, e: &E) {
    assert_eq!(s.status as u8, e.status as u8);
    assert_eq!(s.deployer_fee, e.deployer_fee);
    assert_eq!(s.open_ts, e.open_ts);
    assert_eq!(s.t_claim_deadline, e.t_claim_deadline);
    assert_eq!(s.stipend_disbursed, e.stipend_disbursed);
    assert_eq!(nz_s(&s.revealed_scalar), e.revealed);
    assert_eq!(s.vault_settled, e.vault_settled);
    assert_eq!(s.settled_at, e.settled_at);
    let t = &e.terms;
    assert_eq!(s.asset_chain_tag, t.asset_chain_tag);
    assert_eq!(s.integrator_id, t.integrator_id);
    assert_eq!((dec_p(&s.s_a), dec_p(&s.s_b), dec_p(&s.u_a), dec_p(&s.u_b)), (t.s_a, t.s_b, t.u_a, t.u_b));
    assert_eq!((s.payout_amount, s.claim_stipend), (t.payout_amount, t.claim_stipend));
    assert_eq!((s.t0, s.t_ready_deadline, s.claim_window, s.t2), (t.t0, t.t_ready_deadline, t.claim_window, t.t2));
    assert_eq!(s.vault_required(), e.vault_required());
    assert_eq!(s.vault_floor_owed(), e.vault_floor_owed());
    assert_eq!(s.winner_amount(), e.winner_amount());
    assert_eq!(s.can_settle(), e.can_settle());
    if e.status == r::Status::Ready {
        assert_eq!(s.sdk_refund_window_ready(), e.sdk_refund_window_ready());
    }
    // Every edge predicate at and around every boundary.
    let mut times = vec![i64::MIN, i64::MAX, 0, s.open_ts];
    for p in [s.t0, s.t_ready_deadline, s.t2, s.t_claim_deadline] {
        for d in -2..=2 {
            times.push(p.saturating_add(d));
        }
    }
    assert_eq!(s.can_cancel(), e.can_cancel(), "can_cancel");
    for now in times {
        assert_eq!(s.can_set_ready(now), e.can_set_ready(now), "can_set_ready({now})");
        assert_eq!(s.can_claim(now), e.can_claim(now), "can_claim({now})");
        assert_eq!(s.can_refund(now), e.can_refund(now), "can_refund({now})");
        for (slot, lrs) in [(0, 0), (1_000, 0), (1_000, 1_000), (216_999, 1_000), (217_000, 1_000)] {
            assert_eq!(s.can_punish(now, slot, lrs), e.can_punish(now, slot, lrs), "can_punish({now}, {slot}, {lrs})");
        }
        assert_eq!(s.can_fund(now), e.can_fund(now), "can_fund({now})");
        assert_eq!(s.can_close_unfunded(now), e.can_close_unfunded(now), "can_close_unfunded({now})");
    }
}

// ---------------------------------------------------------------------------
// Random generation.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Stats {
    ok: u64,
    gone: u64,
    err: [u64; 22],
    sequences: u64,
    reached: [u64; 8],
    public_over_unfunded_ok: u64,
    unpayable_bob_ready_ok: u64,
    unpayable_dfr_settle_ok: u64,
    ro_dfr_non_claimed_ok: u64,
    restart_grace_err: u64,
}

fn gen_world(rng: &mut Rng) -> World {
    let rent = if rng.chance(3, 4) { 890_880 } else { 1 + rng.below(5_000_000) };
    let bps = pick!(rng, [0u16, 0, 5, 5, 50, 200, (rng.below(201)) as u16]);
    // Windows: valid by construction, sometimes perturbed across a boundary.
    let open_ts = 1_600_000_000 + rng.below(400_000_000) as i64;
    let t0 = open_ts + pick!(rng, [1i64, 1 + rng.below(400_000) as i64]);
    let trd = t0 + pick!(rng, [0i64, rng.below(400_000) as i64]);
    let cw = pick!(rng, [1_200u32, 1_200 + rng.below(400_000) as u32]);
    let mut t2 = trd
        + cw as i64
        + r::MIN_REFUND_WINDOW_S
        + pick!(rng, [0i64, rng.below(120) as i64, rng.below(3_000_000) as i64]);
    let (mut t0m, mut trdm, mut cwm) = (t0, trd, cw);
    match rng.below(12) {
        0 => t0m = open_ts,
        1 => trdm = t0 - 1,
        2 => cwm = 1_199,
        3 => t2 -= 1,
        4 => trdm = i64::MAX - rng.below(10_000) as i64,
        _ => {}
    }
    // Keys: valid and distinct, sometimes sabotaged.
    let sa = 1 + rng.below(Q - 1);
    let mut sb = 1 + rng.below(Q - 1);
    if sb == sa || (sa + sb).is_multiple_of(Q) {
        sb = sa % (Q - 2) + 1;
        if sb == sa || (sa + sb).is_multiple_of(Q) {
            sb = (sa + 1) % (Q - 1) + 1;
        }
    }
    let mut pts = [ToyPoint::new(sa), ToyPoint::new(sb), ToyPoint::new(sa * 7 % Q + 1), ToyPoint::new(sb * 11 % Q + 1)];
    match rng.below(14) {
        0 => pts[rng.below(4) as usize].torsion = 1 + rng.below(7) as u8,
        1 => pts[rng.below(4) as usize].noncanonical = true,
        2 => pts[rng.below(4) as usize] = ToyPoint::new(0),
        3 => pts[1] = pts[0],
        4 => pts[1] = ToyPoint::new(Q - sa),
        _ => {}
    }
    let payout = match rng.below(10) {
        0 => rng.below(rent.max(1)),
        1 => u64::MAX - rng.below(1_000),
        _ => rent.max(20_000) + rng.below(20_000_000_000_000),
    };
    let stipend = match rng.below(6) {
        0..=2 => 0,
        3 => 1 + rng.below(rent.max(2) - 1),
        _ => rent + rng.below(100_000_000),
    };
    // Opaque integrator_id: zero, the extremes and random values are all valid.
    let integrator_id = match rng.below(4) {
        0 => 0,
        1 => u32::MAX,
        _ => rng.next() as u32,
    };
    let rterms = r::Terms {
        asset_chain_tag: TAG,
        s_a: pts[0],
        s_b: pts[1],
        u_a: pts[2],
        u_b: pts[3],
        payout_amount: payout,
        claim_stipend: stipend,
        t0: t0m,
        t_ready_deadline: trdm,
        claim_window: cwm,
        t2,
        integrator_id,
    };
    let terms = SwapTerms {
        asset_chain_tag: TAG,
        alice_refund_auth: [0xa1; 32],
        bob_claim_auth: [0xb0; 32],
        s_a: enc_p(pts[0]),
        s_b: enc_p(pts[1]),
        u_a: enc_p(pts[2]),
        u_b: enc_p(pts[3]),
        alice_salt: [0xa5; 16],
        bob_salt: [0xb5; 16],
        zeph_height_hint: rng.below(10_000_000),
        payout_amount: payout,
        claim_stipend: stipend,
        target_amount: rng.next(),
        t0: t0m,
        t_ready_deadline: trdm,
        t2,
        claim_window: cwm,
        target_min_conf: 10,
        integrator_id,
    };
    let required = payout.saturating_add(r::deployer_fee(payout, bps)).saturating_add(stipend);
    let payer = if rng.chance(1, 10) {
        rng.below(required.saturating_add(STATE_RENT))
    } else {
        required.saturating_add(STATE_RENT + 5_000_000)
    }
    .min(u64::MAX / 4);
    let mut l = Ledger::default()
        .with(Acct::Payer, payer)
        .with(Acct::PoolVault, required.saturating_add(50_000_000).min(u64::MAX / 4))
        .with(Acct::Griefer, 1u64 << 60)
        .with(Acct::DeployerFeeRecipient, pick!(rng, [0, 1, rent - 1, rng.below(2_000_000)]))
        .with(Acct::BobClaimAuth, pick!(rng, [0, rng.below(2_000_000)]))
        .with(Acct::FeePayer, 5_000_000)
        .with(Acct::Wallet, rng.below(3))
        .with(Acct::State, pick!(rng, [0, 1, rng.below(5_000_000)]))
        .with(Acct::Vault, pick!(rng, [0, 1, rng.below(10_000_000_000)]));
    *l.at(Acct::Relayer) = rng.below(1_000_000);
    World { ours: Ours::None, lo: l, reference: None, lr: l, terms, rterms, bps, rent, sa, sb }
}

fn gen_now(rng: &mut Rng, w: &World) -> i64 {
    let t = &w.terms;
    let mut pts = vec![t.t0, t.t_ready_deadline, t.t2, t.t0 - 1_000];
    if let Some(e) = &w.reference {
        pts.push(e.open_ts);
        if e.t_claim_deadline != 0 {
            pts.push(e.t_claim_deadline);
        }
        if e.vault_settled {
            pts.push(e.settled_at.saturating_add(r::RETENTION_S));
        }
    }
    match rng.below(10) {
        0 => rng.next() as i64,
        1 => pick!(rng, [i64::MIN, i64::MAX, 0]),
        _ => rng.pick(&pts).saturating_add(pick!(rng, [-2i64, -1, 0, 0, 1, 2, rng.below(5_000) as i64 - 2_500])),
    }
}

fn gen_acct(rng: &mut Rng) -> Acct {
    if rng.chance(1, 8) {
        rng.pick(&Acct::ALL)
    } else {
        pick!(
            rng,
            [
                Acct::Wallet,
                Acct::FeePayer,
                Acct::DeployerFeeRecipient,
                Acct::Relayer,
                Acct::AliceRefundAuth,
                Acct::BobClaimAuth,
                Acct::Payer,
                Acct::Griefer
            ]
        )
    }
}

fn gen_op(rng: &mut Rng, w: &World) -> Op {
    let now = gen_now(rng, w);
    let scalar = |rng: &mut Rng, right: u64| pick!(rng, [right, right, right, 0, Q, Q + right, 1 + rng.below(Q - 1)]);
    match rng.below(if w.reference.is_none() { 1 } else { 14 }) {
        0 => {
            // Mostly a valid opening time (before t0), sometimes any boundary time.
            let now = if rng.chance(3, 4) { w.terms.t0 - 1 - rng.below(400_000) as i64 } else { now };
            Op::Create { now, public: rng.chance(1, 2) }
        }
        1 => {
            let required = w.reference.as_ref().map_or(0, |e| e.vault_required());
            let public_out = pick!(
                rng,
                [
                    required,
                    required,
                    required.saturating_sub(1 + rng.below(1_000)),
                    0,
                    required.saturating_add(rng.below(1_000))
                ]
            );
            Op::Fund {
                now,
                w: r::PoolWithdrawal {
                    accepted: !rng.chance(1, 6),
                    public_out,
                    pool_fee: pick!(rng, [0, rng.below(20_000)]),
                    pool_fee_recipient: gen_acct(rng),
                },
            }
        }
        2 => Op::CloseUnfunded { now },
        // The rent parameters and unpayable status may vary (data-laden, executable, or sysvar accounts).
        3 | 4 => Op::SetReady {
            now,
            bob_rent_min: pick!(rng, [w.rent, w.rent, w.rent, w.rent.saturating_mul(3)]),
            bob_unpayable: rng.chance(1, 4),
        },
        5 => Op::Claim { now, s: scalar(rng, w.sb) },
        6 => Op::Refund { now, s: scalar(rng, w.sa) },
        7 => {
            let lrs = pick!(rng, [0u64, 0, 10_000, u64::MAX - 10]);
            let slot = match lrs {
                0 => rng.below(500_000),
                _ => pick!(
                    rng,
                    [
                        lrs,
                        lrs.saturating_add(r::RESTART_PUNISH_GRACE_SLOTS - 1),
                        lrs.saturating_add(r::RESTART_PUNISH_GRACE_SLOTS),
                        u64::MAX
                    ]
                ),
            };
            Op::Punish { now, slot, last_restart_slot: lrs }
        }
        8 => Op::Cancel,
        9 | 10 => {
            let how = if rng.chance(1, 2) {
                r::Settlement::Public { destination: gen_acct(rng) }
            } else {
                r::Settlement::ToPool {
                    deposit_accepted: !rng.chance(1, 6),
                    pool_fee: pick!(rng, [0, rng.below(20_000), u64::MAX]),
                    pool_fee_recipient: gen_acct(rng),
                    has_adapter_data_hash: rng.chance(1, 8),
                }
            };
            let fee_payer = if rng.chance(1, 10) { pick!(rng, [Acct::Vault, Acct::State]) } else { gen_acct(rng) };
            let acc = r::SettleAccounts {
                fee_payer,
                deployer_fee_recipient_is_escrow_pda: rng.chance(1, 12),
                deployer_fee_recipient_writable: !rng.chance(1, 3),
                deployer_fee_recipient_unpayable: rng.chance(1, 4),
            };
            Op::Settle { now, how, acc, dfr_rent_min: pick!(rng, [w.rent, w.rent, w.rent.saturating_mul(3)]) }
        }
        11 => Op::Close { now, both_signed: rng.chance(1, 3) },
        _ => Op::Donate { amount: pick!(rng, [1, rng.below(10_000_000_000)]) },
    }
}

#[test]
fn differential_random_sequences() {
    let mut rng = Rng(0x7061_726e_6f74_6533);
    let mut stats = Stats::default();
    let mut total_ops = 0u64;
    for _ in 0..20_000 {
        let mut w = gen_world(&mut rng);
        stats.sequences += 1;
        for _ in 0..48 {
            let op = gen_op(&mut rng, &w);
            w.step(op, &mut stats);
            total_ops += 1;
            if let Some(e) = &w.reference {
                let idx = if e.closed { 0 } else { e.status as usize };
                stats.reached[idx] += 1;
            }
        }
    }
    eprintln!(
        "ref_parity: {} sequences, {} operations ({} accepted, {} rejected on a missing or closed account)",
        stats.sequences, total_ops, stats.ok, stats.gone
    );
    eprintln!("ref_parity: reference errors hit (in variant order): {:?}", stats.err);
    eprintln!("ref_parity: steps per reached status [closed, Open..Unfunded]: {:?}", stats.reached);
    // Every active reference-model error variant and every status is exercised.
    // Variant #15 (RecipientRent) is retired (kept for discriminant stability).
    let retired_recipient_rent = EscrowError::RecipientRent as usize - EscrowError::WindowGuard as usize;
    for (i, n) in stats.err.iter().enumerate() {
        if i == retired_recipient_rent {
            assert_eq!(*n, 0, "retired RecipientRent variant should never fire");
        } else {
            assert!(*n > 0, "reference error variant #{i} never exercised");
        }
    }
    for (i, n) in stats.reached.iter().enumerate() {
        assert!(*n > 0, "status #{i} never reached");
    }
    assert!(stats.public_over_unfunded_ok > 0, "open_swap_public over Unfunded never exercised");
    assert!(stats.unpayable_bob_ready_ok > 0, "unpayable bob set_ready never exercised");
    assert!(stats.unpayable_dfr_settle_ok > 0, "unpayable DFR settle never exercised");
    assert!(stats.ro_dfr_non_claimed_ok > 0, "read-only DFR non-Claimed settle never exercised");
    assert!(stats.restart_grace_err > 0, "RestartGraceActive never exercised");
}

/// Opening with `bps > 200` is a compile-time error on chain; the pure layer
/// rejects it instead of panicking like the reference model's `assert!`.
#[test]
fn bps_above_cap_rejected() {
    let mut rng = Rng(1);
    let w = gen_world(&mut rng);
    assert_eq!(validate_open(&ToyBytes, &w.terms, 0, 201, 1).map(|_| ()), Err(EscrowError::FeeBpsOutOfRange));
}

#[test]
fn status_codes_match_reference() {
    for (o, r) in [
        (Status::Open, r::Status::Open),
        (Status::Ready, r::Status::Ready),
        (Status::Claimed, r::Status::Claimed),
        (Status::Refunded, r::Status::Refunded),
        (Status::Punished, r::Status::Punished),
        (Status::Cancelled, r::Status::Cancelled),
        (Status::Unfunded, r::Status::Unfunded),
    ] {
        assert_eq!(o as u8, r as u8);
        assert_eq!(o.is_terminal(), r.is_terminal());
        assert_eq!(o.is_live(), r.is_live());
        assert_eq!(Status::from_u8(o as u8), Some(o));
    }
    assert_eq!(Status::from_u8(0), None);
    assert_eq!(Status::from_u8(8), None);
}

#[test]
fn constants_match_reference() {
    use parnote_escrow_ed25519::constants as c;
    assert_eq!(c::MIN_CLAIM_WINDOW_S, r::MIN_CLAIM_WINDOW_S);
    assert_eq!(c::MIN_REFUND_WINDOW_S, r::MIN_REFUND_WINDOW_S);
    assert_eq!(c::RESTART_PUNISH_GRACE_SLOTS, r::RESTART_PUNISH_GRACE_SLOTS);
    assert_eq!(c::RETENTION_S, r::RETENTION_S);
    assert_eq!(c::MAX_DEPLOYER_FEE_BPS, r::MAX_DEPLOYER_FEE_BPS);
    assert_eq!(parnote_escrow_ed25519::state::SDK_REFUND_CUTOFF_S, r::SDK_REFUND_CUTOFF_S);
    assert_eq!(parnote_escrow_ed25519::state::SDK_REFUND_START_DELAY_S, r::SDK_REFUND_START_DELAY_S);
    assert_eq!(c::ESCROW_STATE_FULL_LEN, r::ESCROW_STATE_FULL_LEN);
    assert_eq!(c::ESCROW_STATE_SETTLED_LEN, r::ESCROW_STATE_SETTLED_LEN);
    // Section 12 as amended (F-1 option (c)): close_settled_state takes exactly 3 accounts.
    assert_eq!(c::IX_ACCOUNTS[c::IX_CLOSE_SETTLED_STATE as usize], 3);
    // Layout tables, field for field.
    assert_eq!(parnote_escrow_ed25519::layout::full::FIELDS, r::FULL_LAYOUT);
    assert_eq!(parnote_escrow_ed25519::layout::settled::FIELDS, r::SETTLED_LAYOUT);
    // Reference error variant order is preserved (first 22 variants).
    let names = [
        "WindowGuard",
        "BadPoint",
        "RogueKey",
        "PayoutBelowRent",
        "StipendBelowRent",
        "Overflow",
        "Underfunded",
        "PayerFunds",
        "WrongStatus",
        "WindowClosed",
        "BadScalar",
        "ScalarMismatch",
        "AlreadySettled",
        "NotSettled",
        "RetentionActive",
        "RecipientRent",
        "DepositRejected",
        "WithdrawalRejected",
        "ForbiddenAlias",
        "DestinationNotSystemOwned",
        "FeeRecipientNotWritable",
        "AdapterFlagForbidden",
    ];
    for (i, n) in names.iter().enumerate() {
        let e = variant_at(i);
        assert_eq!(format!("{e:?}"), *n);
        assert_eq!(e as u32, EscrowError::WindowGuard as u32 + i as u32);
    }
}

fn variant_at(i: usize) -> EscrowError {
    use EscrowError::*;
    [
        WindowGuard,
        BadPoint,
        RogueKey,
        PayoutBelowRent,
        StipendBelowRent,
        Overflow,
        Underfunded,
        PayerFunds,
        WrongStatus,
        WindowClosed,
        BadScalar,
        ScalarMismatch,
        AlreadySettled,
        NotSettled,
        RetentionActive,
        RecipientRent,
        DepositRejected,
        WithdrawalRejected,
        ForbiddenAlias,
        DestinationNotSystemOwned,
        FeeRecipientNotWritable,
        AdapterFlagForbidden,
    ][i]
}
