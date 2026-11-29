// SPDX-License-Identifier: CC0-1.0
//! `parnote-escrow-ed25519` reference model (ESCROW_ED25519.md Sections 5 to 8).
//!
//! Vocabulary (unified with ADR-003): `payout_amount` is the exact amount the
//! winning counterparty receives on `Claimed`; `deployer_fee` is the success-only
//! adapter fee; `claim_stipend` is disbursed to `bob_claim_auth` inside `set_ready`;
//! `vault_required = payout_amount + deployer_fee + claim_stipend`; `griefer_dust`
//! is any lamport amount anyone sends to `escrow_vault_pda` at any time.

pub const MIN_CLAIM_WINDOW_S: i64 = 1_200;
pub const MIN_REFUND_WINDOW_S: i64 = 1_200;
pub const SDK_CLAIM_CUTOFF_S: i64 = 600;
pub const SDK_REFUND_CUTOFF_S: i64 = 900;
pub const SDK_REFUND_START_DELAY_S: i64 = 60;
pub const RETENTION_S: i64 = 2_592_000;
pub const MAX_DEPLOYER_FEE_BPS: u16 = 50;

/// Abstract prime-order group interface (curve25519 syscalls in production).
pub trait EscrowGroup {
    type Point: Copy + Eq + std::fmt::Debug;
    type Scalar: Copy + Eq + std::fmt::Debug;
    /// escrow_point_check: canonical, not identity, prime-order subgroup.
    fn point_check(&self, p: &Self::Point) -> bool;
    fn add(&self, a: &Self::Point, b: &Self::Point) -> Self::Point;
    fn neg(&self, a: &Self::Point) -> Self::Point;
    fn is_identity(&self, a: &Self::Point) -> bool;
    /// `1 <= s <= l - 1`.
    fn scalar_canonical(&self, s: &Self::Scalar) -> bool;
    fn mul_base(&self, s: &Self::Scalar) -> Self::Point;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Open = 1,
    Ready = 2,
    Claimed = 3,
    Refunded = 4,
    Punished = 5,
    Cancelled = 6,
}

impl Status {
    pub fn is_terminal(self) -> bool {
        matches!(self, Status::Claimed | Status::Refunded | Status::Punished | Status::Cancelled)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Terms<P> {
    pub s_a: P,
    pub s_b: P,
    pub u_a: P,
    pub u_b: P,
    pub payout_amount: u64,
    pub claim_stipend: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub claim_window: u32,
    pub t2: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscrowError {
    WindowGuard,
    BadPoint,
    RogueKey,
    PayoutBelowRent,
    StipendBelowRent,
    Overflow,
    Underfunded,
    WrongStatus,
    WindowClosed,
    BadScalar,
    ScalarMismatch,
    AlreadySettled,
    NotSettled,
    RetentionActive,
    RecipientRent,
    DepositRejected,
}

/// Lamport ledger of every account an escrow instruction can touch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    pub vault: u64,
    pub alice_funder: u64,
    pub alice_refund_auth: u64,
    pub bob_claim_auth: u64,
    pub destination: u64,
    pub pool_vault: u64,
    pub fee_recipient: u64,
    pub fee_payer: u64,
    pub griefer: u64,
    pub state_rent: u64,
}

impl Ledger {
    pub fn total(&self) -> u128 {
        [self.vault, self.alice_funder, self.alice_refund_auth, self.bob_claim_auth, self.destination, self.pool_vault, self.fee_recipient, self.fee_payer, self.griefer, self.state_rent]
            .iter()
            .map(|x| *x as u128)
            .sum()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    Public,
    ToPool { deposit_accepted: bool },
}

#[derive(Clone, Copy, Debug)]
pub struct Escrow<P, S> {
    pub terms: Terms<P>,
    pub deployer_fee: u64,
    pub status: Status,
    pub open_ts: i64,
    pub t_claim_deadline: i64,
    pub stipend_disbursed: bool,
    pub revealed: Option<S>,
    pub vault_settled: bool,
    pub settled_at: i64,
    pub closed: bool,
}

pub fn deployer_fee(payout_amount: u64, bps: u16) -> u64 {
    ((payout_amount as u128 * bps as u128) / 10_000) as u64
}

/// open_swap window guards (ESCROW_ED25519.md Section 5.1), checked arithmetic.
pub fn window_guards(open_ts: i64, t0: i64, t_ready_deadline: i64, claim_window: u32, t2: i64) -> bool {
    let cw = claim_window as i64;
    let Some(end) = t_ready_deadline.checked_add(cw).and_then(|x| x.checked_add(MIN_REFUND_WINDOW_S)) else {
        return false;
    };
    open_ts < t0 && t0 <= t_ready_deadline && cw >= MIN_CLAIM_WINDOW_S && end <= t2
}

impl<P: Copy + Eq + std::fmt::Debug, S: Copy + Eq + std::fmt::Debug> Escrow<P, S> {
    // ---------------- predicates (one per edge, ESCROW_ED25519.md Section 6) ----------------
    pub fn can_set_ready(&self, now: i64) -> bool {
        self.status == Status::Open && now <= self.terms.t_ready_deadline
    }
    pub fn can_claim(&self, now: i64) -> bool {
        self.status == Status::Ready && now < self.t_claim_deadline
    }
    pub fn can_refund(&self, now: i64) -> bool {
        (self.status == Status::Open && self.terms.t0 <= now && now < self.terms.t2)
            || (self.status == Status::Ready && self.t_claim_deadline <= now && now < self.terms.t2)
    }
    pub fn can_punish(&self, now: i64) -> bool {
        matches!(self.status, Status::Open | Status::Ready) && now >= self.terms.t2
    }
    pub fn can_cancel(&self, now: i64) -> bool {
        matches!(self.status, Status::Open | Status::Ready) && now < self.terms.t2
    }
    pub fn can_settle(&self) -> bool {
        self.status.is_terminal() && !self.vault_settled && !self.closed
    }
    pub fn can_close(&self, now: i64, both_signed: bool) -> bool {
        self.vault_settled && !self.closed && (both_signed || now as i128 >= self.settled_at as i128 + RETENTION_S as i128)
    }

    /// The SDK may sign `refund` (Ready) only inside `[t_claim_deadline + 60, t2 - 900]`.
    pub fn sdk_refund_window_ready(&self) -> (i64, i64) {
        (self.t_claim_deadline + SDK_REFUND_START_DELAY_S, self.terms.t2 - SDK_REFUND_CUTOFF_S)
    }

    /// The amount owed to the winner on settlement.
    pub fn winner_amount(&self) -> u64 {
        let t = &self.terms;
        match self.status {
            Status::Claimed => t.payout_amount,
            Status::Refunded | Status::Punished | Status::Cancelled => {
                t.payout_amount + self.deployer_fee + if self.stipend_disbursed { 0 } else { t.claim_stipend }
            }
            _ => 0,
        }
    }

    pub fn vault_floor_owed(&self) -> u64 {
        let t = &self.terms;
        t.payout_amount + self.deployer_fee + if self.stipend_disbursed { 0 } else { t.claim_stipend }
    }

    // ---------------- instructions ----------------

    /// `open_swap`. `ledger.vault` must already hold at least `vault_required`
    /// (funded in the same transaction, e.g. by a preceding `transact` withdrawal).
    pub fn open_swap<G: EscrowGroup<Point = P, Scalar = S>>(
        g: &G,
        terms: Terms<P>,
        now: i64,
        bps: u16,
        rent_min_0: u64,
        ledger: &Ledger,
    ) -> Result<Self, EscrowError> {
        assert!(bps <= MAX_DEPLOYER_FEE_BPS, "compile-time constant out of range");
        for p in [&terms.s_a, &terms.s_b, &terms.u_a, &terms.u_b] {
            if !g.point_check(p) {
                return Err(EscrowError::BadPoint);
            }
        }
        if terms.s_a == terms.s_b || terms.s_a == g.neg(&terms.s_b) || g.is_identity(&g.add(&terms.s_a, &terms.s_b)) {
            return Err(EscrowError::RogueKey);
        }
        if !window_guards(now, terms.t0, terms.t_ready_deadline, terms.claim_window, terms.t2) {
            return Err(EscrowError::WindowGuard);
        }
        if terms.payout_amount < rent_min_0 {
            return Err(EscrowError::PayoutBelowRent);
        }
        if terms.claim_stipend != 0 && terms.claim_stipend < rent_min_0 {
            return Err(EscrowError::StipendBelowRent);
        }
        let fee = deployer_fee(terms.payout_amount, bps);
        let required = terms.payout_amount.checked_add(fee).and_then(|x| x.checked_add(terms.claim_stipend)).ok_or(EscrowError::Overflow)?;
        if ledger.vault < required {
            return Err(EscrowError::Underfunded);
        }
        Ok(Escrow {
            terms,
            deployer_fee: fee,
            status: Status::Open,
            open_ts: now,
            t_claim_deadline: 0,
            stipend_disbursed: false,
            revealed: None,
            vault_settled: false,
            settled_at: 0,
            closed: false,
        })
    }

    pub fn set_ready(&mut self, now: i64, rent_min_0: u64, l: &mut Ledger) -> Result<(), EscrowError> {
        if !self.can_set_ready(now) {
            return Err(if self.status == Status::Open { EscrowError::WindowClosed } else { EscrowError::WrongStatus });
        }
        let tcd = now.checked_add(self.terms.claim_window as i64).ok_or(EscrowError::Overflow)?;
        let st = self.terms.claim_stipend;
        if st > 0 {
            if l.bob_claim_auth as u128 + (st as u128) < rent_min_0 as u128 {
                return Err(EscrowError::RecipientRent);
            }
            l.vault -= st;
            l.bob_claim_auth += st;
        }
        self.t_claim_deadline = tcd;
        self.stipend_disbursed = true;
        self.status = Status::Ready;
        Ok(())
    }

    fn check_reveal<G: EscrowGroup<Point = P, Scalar = S>>(g: &G, s: &S, big: &P) -> Result<(), EscrowError> {
        if !g.scalar_canonical(s) {
            return Err(EscrowError::BadScalar);
        }
        if g.mul_base(s) != *big {
            return Err(EscrowError::ScalarMismatch);
        }
        Ok(())
    }

    pub fn claim<G: EscrowGroup<Point = P, Scalar = S>>(&mut self, g: &G, now: i64, s_b: S) -> Result<(), EscrowError> {
        if !self.can_claim(now) {
            return Err(if self.status == Status::Ready { EscrowError::WindowClosed } else { EscrowError::WrongStatus });
        }
        Self::check_reveal(g, &s_b, &self.terms.s_b)?;
        self.revealed = Some(s_b);
        self.status = Status::Claimed;
        Ok(())
    }

    pub fn refund<G: EscrowGroup<Point = P, Scalar = S>>(&mut self, g: &G, now: i64, s_a: S) -> Result<(), EscrowError> {
        if !self.can_refund(now) {
            return Err(if matches!(self.status, Status::Open | Status::Ready) { EscrowError::WindowClosed } else { EscrowError::WrongStatus });
        }
        Self::check_reveal(g, &s_a, &self.terms.s_a)?;
        self.revealed = Some(s_a);
        self.status = Status::Refunded;
        Ok(())
    }

    pub fn punish(&mut self, now: i64) -> Result<(), EscrowError> {
        if !self.can_punish(now) {
            return Err(if matches!(self.status, Status::Open | Status::Ready) { EscrowError::WindowClosed } else { EscrowError::WrongStatus });
        }
        self.status = Status::Punished;
        Ok(())
    }

    pub fn cancel_mutual(&mut self, now: i64) -> Result<(), EscrowError> {
        if !self.can_cancel(now) {
            return Err(if matches!(self.status, Status::Open | Status::Ready) { EscrowError::WindowClosed } else { EscrowError::WrongStatus });
        }
        self.status = Status::Cancelled;
        Ok(())
    }

    /// `settle_public` / `settle_to_pool` (ESCROW_ED25519.md Section 7). Deadline-free.
    pub fn settle(&mut self, now: i64, how: Settlement, rent_min_0: u64, l: &mut Ledger) -> Result<(), EscrowError> {
        if self.vault_settled || self.closed {
            return Err(EscrowError::AlreadySettled);
        }
        if !self.status.is_terminal() {
            return Err(EscrowError::WrongStatus);
        }
        if let Settlement::ToPool { deposit_accepted: false } = how {
            // e.g. TVL cap or stale root inside parnote-pool: the whole tx reverts, no secret is involved.
            return Err(EscrowError::DepositRejected);
        }
        let win = self.winner_amount();
        let fee_paid = if self.status == Status::Claimed
            && self.deployer_fee > 0
            && l.fee_recipient as u128 + self.deployer_fee as u128 >= rent_min_0 as u128
        {
            self.deployer_fee
        } else {
            0
        };
        let vault = l.vault;
        let residue = vault.checked_sub(win).and_then(|x| x.checked_sub(fee_paid)).expect("vault invariant: vault >= owed");
        match how {
            Settlement::Public => l.destination += win,
            Settlement::ToPool { .. } => l.pool_vault += win,
        }
        l.fee_recipient += fee_paid;
        l.fee_payer += residue;
        l.vault = 0;
        self.vault_settled = true;
        self.settled_at = now;
        Ok(())
    }

    /// `close_settled_state`: returns state rent and any post-settle vault donations to `alice_refund_auth`.
    pub fn close(&mut self, now: i64, both_signed: bool, l: &mut Ledger) -> Result<(), EscrowError> {
        if !self.vault_settled {
            return Err(EscrowError::NotSettled);
        }
        if self.closed {
            return Err(EscrowError::AlreadySettled);
        }
        if !self.can_close(now, both_signed) {
            return Err(EscrowError::RetentionActive);
        }
        l.alice_refund_auth += l.state_rent + l.vault;
        l.state_rent = 0;
        l.vault = 0;
        self.closed = true;
        Ok(())
    }
}
