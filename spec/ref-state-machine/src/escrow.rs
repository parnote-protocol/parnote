// SPDX-License-Identifier: CC0-1.0
//! `parnote-escrow-ed25519` reference model (ESCROW_ED25519.md Sections 5 to 8 and 12).
//!
//! Vocabulary (unified with ADR-003): `payout_amount` is the exact amount the
//! winning counterparty receives on `Claimed`; `deployer_fee` is the success-only
//! adapter fee; `claim_stipend` is disbursed to `bob_claim_auth` inside `set_ready`;
//! `vault_required = payout_amount + deployer_fee + claim_stipend`; `griefer_dust`
//! is any lamport amount anyone sends to `escrow_vault_pda` at any time.

pub const MIN_CLAIM_WINDOW_S: i64 = 1_200;
pub const MIN_REFUND_WINDOW_S: i64 = 86_400;
pub const RESTART_PUNISH_GRACE_SLOTS: u64 = 216_000;
pub const SDK_CLAIM_CUTOFF_S: i64 = 600;
pub const SDK_REFUND_CUTOFF_S: i64 = 900;
pub const SDK_REFUND_START_DELAY_S: i64 = 60;
pub const RETENTION_S: i64 = 2_592_000;
pub const MAX_DEPLOYER_FEE_BPS: u16 = 200;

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
    /// Created by `create_swap`, not yet funded by `fund_swap_from_pool`.
    Unfunded = 7,
}

impl Status {
    pub fn is_terminal(self) -> bool {
        matches!(self, Status::Claimed | Status::Refunded | Status::Punished | Status::Cancelled)
    }
    pub fn is_live(self) -> bool {
        matches!(self, Status::Open | Status::Ready)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Terms<P> {
    pub asset_chain_tag: [u8; 16],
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
    /// Opaque integrator (affiliate) identifier: bound in `terms_hash`, copied to both
    /// `EscrowState` layouts, never validated (`0` = no integrator).
    pub integrator_id: u32,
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
    PayerFunds,
    WrongStatus,
    WindowClosed,
    BadScalar,
    ScalarMismatch,
    AlreadySettled,
    NotSettled,
    RetentionActive,
    /// Retired (kept for discriminant parity): `set_ready` skips sub-rent/unpayable stipend disbursement.
    RecipientRent,
    DepositRejected,
    WithdrawalRejected,
    /// A caller-chosen account equals `escrow_vault_pda` or `escrow_state_pda` where forbidden.
    ForbiddenAlias,
    /// `settle_public` destination is not a system-owned account.
    DestinationNotSystemOwned,
    /// `Claimed` with `deployer_fee > 0` and payable `DEPLOYER_FEE_RECIPIENT`, not passed writable.
    FeeRecipientNotWritable,
    /// `settle_to_pool` must carry `has_adapter_data_hash = 0`.
    AdapterFlagForbidden,
    /// `punish` rejected because the post-restart grace delay (`RESTART_PUNISH_GRACE_SLOTS`) is active.
    RestartGraceActive,
}

/// Every account an escrow instruction can touch. Caller-chosen accounts
/// (`destination`, `fee_payer`, the pool `fee_recipient`) may alias one another and the
/// fixed accounts, subject to the rules in ESCROW_ED25519.md Sections 7.1 and 12.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Acct {
    /// `escrow_vault_pda` (system-owned, zero data).
    Vault,
    /// `escrow_state_pda` (owned by the escrow program).
    State,
    /// Rent / funding payer of `create_swap`, `open_swap_public`, `fund_swap_from_pool`.
    Payer,
    AliceRefundAuth,
    BobClaimAuth,
    /// A generic system-owned wallet.
    Wallet,
    /// `parnote-pool` vault (pool-owned).
    PoolVault,
    /// The compile-time `DEPLOYER_FEE_RECIPIENT`.
    DeployerFeeRecipient,
    FeePayer,
    /// A relayer account used as the pool `fee_recipient`.
    Relayer,
    Griefer,
}

impl Acct {
    pub const ALL: [Acct; 11] = [
        Acct::Vault, Acct::State, Acct::Payer, Acct::AliceRefundAuth, Acct::BobClaimAuth, Acct::Wallet,
        Acct::PoolVault, Acct::DeployerFeeRecipient, Acct::FeePayer, Acct::Relayer, Acct::Griefer,
    ];
    pub fn is_escrow_pda(self) -> bool {
        matches!(self, Acct::Vault | Acct::State)
    }
    pub fn is_system_owned(self) -> bool {
        !matches!(self, Acct::State | Acct::PoolVault)
    }
}

/// Lamport ledger indexed by [`Acct`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    pub lamports: [u64; 11],
}

impl Ledger {
    pub fn get(&self, a: Acct) -> u64 {
        self.lamports[a as usize]
    }
    pub fn at(&mut self, a: Acct) -> &mut u64 {
        &mut self.lamports[a as usize]
    }
    pub fn with(mut self, a: Acct, v: u64) -> Self {
        *self.at(a) = v;
        self
    }
    pub fn total(&self) -> u128 {
        self.lamports.iter().map(|x| *x as u128).sum()
    }
    /// System `Transfer`: fails (returns false) without side effects if `from` lacks the amount.
    /// `from == to` is a no-op, exactly as on chain.
    pub fn transfer(&mut self, from: Acct, to: Acct, amount: u64) -> bool {
        if self.get(from) < amount {
            return false;
        }
        *self.at(from) -= amount;
        *self.at(to) += amount;
        true
    }
}

/// Accounts and options of a settlement instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleAccounts {
    pub fee_payer: Acct,
    /// Whether `DEPLOYER_FEE_RECIPIENT` equals `escrow_vault_pda` or
    /// `escrow_state_pda` (rejected with `ForbiddenAlias`, like `fee_payer`).
    pub deployer_fee_recipient_is_escrow_pda: bool,
    /// Whether `DEPLOYER_FEE_RECIPIENT` was passed writable (required iff
    /// `Claimed && deployer_fee > 0 && !deployer_fee_recipient_unpayable`).
    pub deployer_fee_recipient_writable: bool,
    /// Whether `DEPLOYER_FEE_RECIPIENT` is unpayable (`executable || !owned_by(SYSTEM)`).
    pub deployer_fee_recipient_unpayable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// `settle_public`: System `Transfer` of `winner_amount` to a system-owned `destination`.
    Public { destination: Acct },
    /// `settle_to_pool`: `transact` CPI with `depositor = escrow_vault_pda`,
    /// `public_in == winner_amount`, `public_out == 0`, `has_adapter_data_hash = 0`.
    ToPool { deposit_accepted: bool, pool_fee: u64, pool_fee_recipient: Acct, has_adapter_data_hash: bool },
}

/// The pool side of `fund_swap_from_pool` as seen by the escrow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolWithdrawal {
    /// `false` models any pool rejection (stale root, spent nullifier, invalid proof).
    pub accepted: bool,
    pub public_out: u64,
    pub pool_fee: u64,
    pub pool_fee_recipient: Acct,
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

/// Byte lengths of the two `EscrowState` layouts (ESCROW_ED25519.md Section 8).
pub const ESCROW_STATE_FULL_LEN: usize = 400;
pub const ESCROW_STATE_SETTLED_LEN: usize = 220;

/// `(name, offset, size)` of every field of the full layout (`kind = 1`).
pub const FULL_LAYOUT: [(&str, usize, usize); 30] = [
    ("kind", 0, 1), ("version", 1, 1), ("status", 2, 1), ("flags", 3, 1), ("state_bump", 4, 1), ("vault_bump", 5, 1),
    ("reserved_0", 6, 2), ("terms_hash", 8, 32), ("alice_refund_auth", 40, 32), ("bob_claim_auth", 72, 32),
    ("S_a", 104, 32), ("S_b", 136, 32), ("U_a", 168, 32), ("U_b", 200, 32), ("alice_salt", 232, 16), ("bob_salt", 248, 16),
    ("zeph_height_hint", 264, 8), ("payout_amount", 272, 8), ("deployer_fee", 280, 8), ("claim_stipend", 288, 8),
    ("open_ts", 296, 8), ("t0", 304, 8), ("t_ready_deadline", 312, 8), ("t2", 320, 8), ("claim_window", 328, 4),
    ("integrator_id", 332, 4), ("t_claim_deadline", 336, 8), ("revealed_scalar", 344, 32), ("settled_at", 376, 8),
    ("asset_chain_tag", 384, 16),
];

/// `(name, offset, size)` of every field of the settled layout (`kind = 2`).
pub const SETTLED_LAYOUT: [(&str, usize, usize); 17] = [
    ("kind", 0, 1), ("version", 1, 1), ("status", 2, 1), ("flags", 3, 1), ("state_bump", 4, 1), ("vault_bump", 5, 1),
    ("reserved_0", 6, 2), ("settled_at", 8, 8), ("zeph_height_hint", 16, 8), ("alice_refund_auth", 24, 32),
    ("bob_claim_auth", 56, 32), ("recovery_salt", 88, 16), ("counterparty_U", 104, 32), ("revealed_scalar", 136, 32),
    ("asset_chain_tag", 168, 16), ("counterparty_S", 184, 32), ("integrator_id", 216, 4),
];

/// What the settled layout keeps for seed-only recovery (ESCROW_ED25519.md Sections 8.2 and 11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettledRecord<P, S> {
    pub status: Status,
    pub asset_chain_tag: [u8; 16],
    /// `integrator_id` of the terms, unchanged.
    pub integrator_id: u32,
    /// `S_b` on `Claimed`, `S_a` on `Refunded`, `None` (zero bytes) otherwise.
    pub counterparty_s: Option<P>,
    /// `U_b` on `Claimed`, `U_a` on `Refunded`, `None` (zero bytes) otherwise.
    pub counterparty_u: Option<P>,
    pub revealed: Option<S>,
}

pub fn deployer_fee(payout_amount: u64, bps: u16) -> u64 {
    ((payout_amount as u128 * bps as u128) / 10_000) as u64
}

/// Window guards of `create_swap` / `open_swap_public` (ESCROW_ED25519.md Section 5.1), checked arithmetic.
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
        (self.status == Status::Open && self.terms.t0 <= now)
            || (self.status == Status::Ready && self.t_claim_deadline <= now)
    }
    pub fn can_punish(&self, now: i64, slot: u64, last_restart_slot: u64) -> bool {
        self.status.is_live()
            && now >= self.terms.t2
            && (last_restart_slot == 0 || slot >= last_restart_slot.saturating_add(RESTART_PUNISH_GRACE_SLOTS))
    }
    pub fn can_cancel(&self) -> bool {
        self.status.is_live()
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

    /// Guards shared by `create_swap` and `open_swap_public` (ESCROW_ED25519.md Section 5),
    /// followed by griefing-immune creation of `escrow_state_pda` paid by `payer`.
    fn validate_and_create<G: EscrowGroup<Point = P, Scalar = S>>(
        g: &G,
        terms: Terms<P>,
        now: i64,
        bps: u16,
        rent_min_0: u64,
        state_rent_min: u64,
        l: &mut Ledger,
    ) -> Result<(Self, u64), EscrowError> {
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
        // Griefing-immune state creation: payer funds only the rent shortfall.
        let shortfall = state_rent_min.saturating_sub(l.get(Acct::State));
        if !l.transfer(Acct::Payer, Acct::State, shortfall) {
            return Err(EscrowError::PayerFunds);
        }
        Ok((
            Escrow {
                terms,
                deployer_fee: fee,
                status: Status::Unfunded,
                open_ts: now,
                t_claim_deadline: 0,
                stipend_disbursed: false,
                revealed: None,
                vault_settled: false,
                settled_at: 0,
                closed: false,
            },
            required,
        ))
    }

    /// `create_swap` (Tx 1 of a shielded opening): validates everything and leaves the state
    /// `Unfunded`. Moves no swap funds; the vault is not touched.
    pub fn create_swap<G: EscrowGroup<Point = P, Scalar = S>>(
        g: &G,
        terms: Terms<P>,
        now: i64,
        bps: u16,
        rent_min_0: u64,
        state_rent_min: u64,
        l: &mut Ledger,
    ) -> Result<Self, EscrowError> {
        let before = *l;
        Self::validate_and_create(g, terms, now, bps, rent_min_0, state_rent_min, l).map(|(e, _)| e).inspect_err(|_| *l = before)
    }

    /// `open_swap_public`: single instruction; the System `Transfer` of exactly
    /// `vault_required` from `payer` happens inside it, so vault lamports can never exist
    /// without an `Open` state for the same terms.
    pub fn open_swap_public<G: EscrowGroup<Point = P, Scalar = S>>(
        g: &G,
        terms: Terms<P>,
        now: i64,
        bps: u16,
        rent_min_0: u64,
        state_rent_min: u64,
        l: &mut Ledger,
    ) -> Result<Self, EscrowError> {
        let before = *l;
        let r = Self::validate_and_create(g, terms, now, bps, rent_min_0, state_rent_min, l).and_then(|(mut e, required)| {
            if !l.transfer(Acct::Payer, Acct::Vault, required) {
                return Err(EscrowError::PayerFunds);
            }
            e.status = Status::Open;
            Ok(e)
        });
        r.inspect_err(|_| *l = before)
    }

    pub fn vault_required(&self) -> u64 {
        self.terms.payout_amount + self.deployer_fee + self.terms.claim_stipend
    }

    pub fn can_fund(&self, now: i64) -> bool {
        self.status == Status::Unfunded && !self.closed && now < self.terms.t0
    }
    pub fn can_close_unfunded(&self, now: i64) -> bool {
        self.status == Status::Unfunded && !self.closed && now >= self.terms.t0
    }

    /// `fund_swap_from_pool` (Tx 2): `transact` CPI with `recipient = escrow_vault_pda`
    /// (signed with the vault seeds), `flags | FLAG_HAS_ADAPTER_DATA_HASH` and
    /// `adapter_data_hash = terms_hash`. Atomic: any failure leaves the ledger unchanged.
    pub fn fund_swap_from_pool(&mut self, now: i64, w: PoolWithdrawal, l: &mut Ledger) -> Result<(), EscrowError> {
        if self.status != Status::Unfunded || self.closed {
            return Err(EscrowError::WrongStatus);
        }
        if now >= self.terms.t0 {
            return Err(EscrowError::WindowClosed);
        }
        // Unconditional: a duplicate escrow PDA meta is rejected even when `pool_fee == 0`.
        if w.pool_fee_recipient.is_escrow_pda() {
            return Err(EscrowError::ForbiddenAlias);
        }
        if !w.accepted || w.public_out == 0 {
            return Err(EscrowError::WithdrawalRejected);
        }
        let before = *l;
        let ok = l.transfer(Acct::PoolVault, Acct::Vault, w.public_out) && l.transfer(Acct::PoolVault, w.pool_fee_recipient, w.pool_fee);
        if !ok {
            *l = before;
            return Err(EscrowError::WithdrawalRejected);
        }
        if l.get(Acct::Vault) < self.vault_required() {
            *l = before;
            return Err(EscrowError::Underfunded);
        }
        self.status = Status::Open;
        Ok(())
    }

    /// `open_swap_public` over an existing `Unfunded` state (ESCROW_ED25519.md Section 5.5):
    /// requires `Unfunded` and `now < t0`, tops up any state rent shortfall, transfers
    /// `vault_required` from `payer` to `escrow_vault_pda`, and transitions `Unfunded -> Open`
    /// (preserving `open_ts`). Atomic: any failure leaves the ledger unchanged.
    pub fn fund_unfunded_public(
        &mut self,
        now: i64,
        state_rent_min: u64,
        l: &mut Ledger,
    ) -> Result<u64, EscrowError> {
        if self.status != Status::Unfunded || self.closed {
            return Err(EscrowError::WrongStatus);
        }
        if now >= self.terms.t0 {
            return Err(EscrowError::WindowClosed);
        }
        let shortfall = state_rent_min.saturating_sub(l.get(Acct::State));
        let needed = self.vault_required();
        let total = shortfall.checked_add(needed).ok_or(EscrowError::Overflow)?;
        if l.get(Acct::Payer) < total {
            return Err(EscrowError::PayerFunds);
        }
        assert!(l.transfer(Acct::Payer, Acct::State, shortfall));
        assert!(l.transfer(Acct::Payer, Acct::Vault, needed));
        self.status = Status::Open;
        Ok(needed)
    }

    /// `close_unfunded`: permissionless once `now >= t0`. Closes the state and sweeps the
    /// vault (only griefer dust can be there) to `state_rent_dest = alice_refund_auth`.
    pub fn close_unfunded(&mut self, now: i64, l: &mut Ledger) -> Result<(), EscrowError> {
        if self.status != Status::Unfunded || self.closed {
            return Err(EscrowError::WrongStatus);
        }
        if now < self.terms.t0 {
            return Err(EscrowError::WindowClosed);
        }
        let (v, s) = (l.get(Acct::Vault), l.get(Acct::State));
        l.transfer(Acct::Vault, Acct::AliceRefundAuth, v);
        l.transfer(Acct::State, Acct::AliceRefundAuth, s);
        self.closed = true;
        Ok(())
    }

    pub fn set_ready(
        &mut self,
        now: i64,
        bob_rent_min: u64,
        bob_unpayable: bool,
        l: &mut Ledger,
    ) -> Result<u64, EscrowError> {
        if !self.can_set_ready(now) {
            return Err(if self.status == Status::Open { EscrowError::WindowClosed } else { EscrowError::WrongStatus });
        }
        let tcd = now.checked_add(self.terms.claim_window as i64).ok_or(EscrowError::Overflow)?;
        let st = self.terms.claim_stipend;
        let disburse =
            st > 0 && !bob_unpayable && (l.get(Acct::BobClaimAuth) as u128 + st as u128 >= bob_rent_min as u128);
        if disburse {
            assert!(l.transfer(Acct::Vault, Acct::BobClaimAuth, st), "vault invariant");
        }
        self.t_claim_deadline = tcd;
        self.stipend_disbursed = disburse;
        self.status = Status::Ready;
        Ok(if disburse { st } else { 0 })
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
            return Err(if self.status.is_live() { EscrowError::WindowClosed } else { EscrowError::WrongStatus });
        }
        Self::check_reveal(g, &s_a, &self.terms.s_a)?;
        self.revealed = Some(s_a);
        self.status = Status::Refunded;
        Ok(())
    }

    pub fn punish(&mut self, now: i64, slot: u64, last_restart_slot: u64) -> Result<(), EscrowError> {
        if !self.status.is_live() {
            return Err(EscrowError::WrongStatus);
        }
        if now < self.terms.t2 {
            return Err(EscrowError::WindowClosed);
        }
        if last_restart_slot != 0 && slot < last_restart_slot.saturating_add(RESTART_PUNISH_GRACE_SLOTS) {
            return Err(EscrowError::RestartGraceActive);
        }
        self.status = Status::Punished;
        Ok(())
    }

    pub fn cancel_mutual(&mut self) -> Result<(), EscrowError> {
        if !self.can_cancel() {
            return Err(EscrowError::WrongStatus);
        }
        self.status = Status::Cancelled;
        Ok(())
    }

    /// `settle_public` / `settle_to_pool` (ESCROW_ED25519.md Section 7). Deadline-free and
    /// atomic. Step order against live balances: (1) winner, (2) deployer fee if payable,
    /// (3) the entire remaining vault balance to `fee_payer`.
    pub fn settle(&mut self, now: i64, how: Settlement, acc: SettleAccounts, dfr_rent_min: u64, l: &mut Ledger) -> Result<(), EscrowError> {
        if self.vault_settled || self.closed {
            return Err(EscrowError::AlreadySettled);
        }
        if !self.status.is_terminal() {
            return Err(EscrowError::WrongStatus);
        }
        if acc.fee_payer.is_escrow_pda() || acc.deployer_fee_recipient_is_escrow_pda {
            return Err(EscrowError::ForbiddenAlias);
        }
        if self.status == Status::Claimed
            && self.deployer_fee > 0
            && !acc.deployer_fee_recipient_unpayable
            && !acc.deployer_fee_recipient_writable
        {
            return Err(EscrowError::FeeRecipientNotWritable);
        }
        let win = self.winner_amount();
        match how {
            Settlement::Public { destination } => {
                if destination.is_escrow_pda() {
                    return Err(EscrowError::ForbiddenAlias);
                }
                if !destination.is_system_owned() {
                    return Err(EscrowError::DestinationNotSystemOwned);
                }
                assert!(l.transfer(Acct::Vault, destination, win), "vault invariant: vault >= owed");
            }
            Settlement::ToPool { deposit_accepted, pool_fee, pool_fee_recipient, has_adapter_data_hash } => {
                if has_adapter_data_hash {
                    return Err(EscrowError::AdapterFlagForbidden);
                }
                if pool_fee_recipient.is_escrow_pda() {
                    return Err(EscrowError::ForbiddenAlias);
                }
                // e.g. TVL cap, stale root or a fee above the deposit inside parnote-pool:
                // the whole transaction reverts; no secret is involved.
                if !deposit_accepted || pool_fee > win {
                    return Err(EscrowError::DepositRejected);
                }
                assert!(l.transfer(Acct::Vault, Acct::PoolVault, win), "vault invariant: vault >= owed");
                assert!(l.transfer(Acct::PoolVault, pool_fee_recipient, pool_fee));
            }
        }
        // (2) Payable & rent-exempt fee condition on the LIVE balance (after the winner was paid).
        if self.status == Status::Claimed
            && self.deployer_fee > 0
            && !acc.deployer_fee_recipient_unpayable
            && l.get(Acct::DeployerFeeRecipient) as u128 + self.deployer_fee as u128 >= dfr_rent_min as u128
        {
            assert!(l.transfer(Acct::Vault, Acct::DeployerFeeRecipient, self.deployer_fee), "vault invariant: vault >= owed");
        }
        // (3) Zero-dust sweep.
        let residue = l.get(Acct::Vault);
        l.transfer(Acct::Vault, acc.fee_payer, residue);
        self.vault_settled = true;
        self.settled_at = now;
        Ok(())
    }

    /// The settled layout written by the shrink at settlement.
    pub fn settled_record(&self) -> Option<SettledRecord<P, S>> {
        if !self.vault_settled {
            return None;
        }
        let t = &self.terms;
        let (cs, cu) = match self.status {
            Status::Claimed => (Some(t.s_b), Some(t.u_b)),
            Status::Refunded => (Some(t.s_a), Some(t.u_a)),
            _ => (None, None),
        };
        Some(SettledRecord { status: self.status, asset_chain_tag: t.asset_chain_tag, integrator_id: t.integrator_id, counterparty_s: cs, counterparty_u: cu, revealed: self.revealed })
    }

    /// `close_settled_state`: returns the state rent to `alice_refund_auth`. It does not touch the
    /// vault: settlement left it at 0, and post-settlement donations are burned (Section 8.3).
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
        let s = l.get(Acct::State);
        l.transfer(Acct::State, Acct::AliceRefundAuth, s);
        self.closed = true;
        Ok(())
    }
}
