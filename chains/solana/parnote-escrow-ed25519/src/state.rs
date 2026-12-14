// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `parnote-escrow-ed25519` state machine (`ESCROW_ED25519.md` Sections 5
//! to 8), 1-for-1 with the frozen reference model
//! `spec/ref-state-machine/src/escrow.rs`.
//!
//! This module has no syscall, never touches an `AccountView`, and reaches the
//! runtime only through [`Ed25519Group`] (curve operations) and
//! [`SettleLedger`] (the settlement lamport flows), so the Phase 2.3 Kani
//! harnesses can model both. The crate is `forbid(unsafe_code)`.
//!
//! | Reference model (`escrow.rs`) | This module |
//! | :--- | :--- |
//! | `deployer_fee`, `window_guards` | [`deployer_fee`], [`window_guards`] |
//! | `Status` (`is_terminal`, `is_live`) | [`Status`] |
//! | `Escrow` fields | [`EscrowState`] (the decoded 400-byte full layout); `closed` is the on-chain non-existence of the account |
//! | `can_set_ready`, `can_claim`, `can_refund`, `can_punish`, `can_cancel`, `can_settle`, `can_fund`, `can_close_unfunded` | same names on [`EscrowState`] |
//! | `can_close`, `close` | [`SettledState::can_close`], [`SettledState::close_check`] |
//! | `winner_amount`, `vault_floor_owed`, `vault_required`, `sdk_refund_window_ready` | same names on [`EscrowState`] |
//! | `validate_and_create` (guards) | [`validate_open`] then [`EscrowState::new_unfunded`]; the rent shortfall is [`state_rent_shortfall`] |
//! | `create_swap`, `open_swap_public` | `processor` glue around [`validate_open`] (`open_swap_public` adds the `vault_required` transfer and [`EscrowState::mark_open`]) |
//! | `fund_swap_from_pool` | [`EscrowState::fund_check`] (pre-CPI) and [`EscrowState::fund_finish`] (post-CPI) |
//! | `close_unfunded` | [`EscrowState::close_unfunded_check`]; the sweep and close are lamport glue |
//! | `set_ready` | [`EscrowState::set_ready`] (returns the stipend to transfer) |
//! | `claim`, `refund` (with `check_reveal`) | [`EscrowState::claim`], [`EscrowState::refund`] |
//! | `punish`, `cancel_mutual` | same names |
//! | `settle` | [`EscrowState::settle_check`], [`EscrowState::settle_flows`] (steps 1 to 3 in one function), [`EscrowState::mark_settled`] |
//! | `settled_record` | [`EscrowState::settled_state`] (the 220-byte settled layout) |
//!
//! Checks that the reference model abstracts (account identity, signers,
//! writability, PDA derivation, program IDs) are done by the `processor`
//! before the corresponding function here is called.

use crate::{
    constants::{
        MAX_DEPLOYER_FEE_BPS, MIN_CLAIM_WINDOW_S, MIN_REFUND_WINDOW_S, RESTART_PUNISH_GRACE_SLOTS, RETENTION_S,
    },
    curve::Ed25519Group,
    error::EscrowError,
    terms::SwapTerms,
};

/// SDK refund start delay after `t_claim_deadline` (Section 2, SDK constant).
pub const SDK_REFUND_START_DELAY_S: i64 = 60;
/// SDK cutoff before `t2` for the initial `refund` broadcast (Section 2, SDK constant).
pub const SDK_REFUND_CUTOFF_S: i64 = 900;

/// `EscrowState.status` (Section 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Status {
    /// Funded, waiting for `set_ready`.
    Open = 1,
    /// `set_ready` executed; Bob may `claim` until `t_claim_deadline`.
    Ready = 2,
    /// Terminal: Bob revealed `s_b`.
    Claimed = 3,
    /// Terminal: Alice revealed `s_a`.
    Refunded = 4,
    /// Terminal: `punish` at `now >= t2`.
    Punished = 5,
    /// Terminal: co-signed `cancel_mutual`.
    Cancelled = 6,
    /// Created by `create_swap`, not yet funded by `fund_swap_from_pool`.
    Unfunded = 7,
}

impl Status {
    /// Decodes a status byte (`1..=7`).
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Status::Open,
            2 => Status::Ready,
            3 => Status::Claimed,
            4 => Status::Refunded,
            5 => Status::Punished,
            6 => Status::Cancelled,
            7 => Status::Unfunded,
            _ => return None,
        })
    }

    /// `Claimed`, `Refunded`, `Punished` or `Cancelled`.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Status::Claimed | Status::Refunded | Status::Punished | Status::Cancelled)
    }

    /// `Open` or `Ready`.
    pub const fn is_live(self) -> bool {
        matches!(self, Status::Open | Status::Ready)
    }
}

/// The party that signs settlement (Section 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Winner {
    /// `alice_refund_auth` (`Refunded`, `Cancelled`).
    Alice,
    /// `bob_claim_auth` (`Claimed`, `Punished`).
    Bob,
}

/// `((payout_amount as u128 * bps as u128) / 10_000) as u64` (Section 3.1).
#[inline]
pub const fn deployer_fee(payout_amount: u64, bps: u16) -> u64 {
    ((payout_amount as u128 * bps as u128) / 10_000) as u64
}

/// Window guards of `create_swap` / `open_swap_public` (Section 5.1), checked arithmetic.
pub const fn window_guards(open_ts: i64, t0: i64, t_ready_deadline: i64, claim_window: u32, t2: i64) -> bool {
    let cw = claim_window as i64;
    let end = match t_ready_deadline.checked_add(cw) {
        Some(x) => match x.checked_add(MIN_REFUND_WINDOW_S) {
            Some(e) => e,
            None => return false,
        },
        None => return false,
    };
    open_ts < t0 && t0 <= t_ready_deadline && cw >= MIN_CLAIM_WINDOW_S && end <= t2
}

/// Amounts fixed by a successful [`validate_open`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenPlan {
    /// `deployer_fee(payout_amount, bps)`.
    pub deployer_fee: u64,
    /// `payout_amount + deployer_fee + claim_stipend` (checked).
    pub vault_required: u64,
}

/// Guards shared by `create_swap` and `open_swap_public` (Sections 5.1 and 5.2),
/// in the order of the reference model: points, rogue key, windows, payout rent,
/// stipend rent, `vault_required` overflow.
pub fn validate_open<G: Ed25519Group>(
    g: &G,
    terms: &SwapTerms,
    now: i64,
    bps: u16,
    rent_min_0: u64,
) -> Result<OpenPlan, EscrowError> {
    if bps > MAX_DEPLOYER_FEE_BPS {
        return Err(EscrowError::FeeBpsOutOfRange);
    }
    for p in [&terms.s_a, &terms.s_b, &terms.u_a, &terms.u_b] {
        if !g.point_check(p) {
            return Err(EscrowError::BadPoint);
        }
    }
    let sum_is_identity = match g.add(&terms.s_a, &terms.s_b) {
        Some(sum) => g.is_identity(&sum),
        // Unreachable for points that passed the point check; fail closed.
        None => true,
    };
    if terms.s_a == terms.s_b || terms.s_a == g.neg(&terms.s_b) || sum_is_identity {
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
    let vault_required = terms
        .payout_amount
        .checked_add(fee)
        .and_then(|x| x.checked_add(terms.claim_stipend))
        .ok_or(EscrowError::Overflow)?;
    Ok(OpenPlan { deployer_fee: fee, vault_required })
}

/// Griefing-immune state creation (Section 5.3): `payer` funds only the rent
/// shortfall of `escrow_state_pda`; pre-funded dust is absorbed.
#[inline]
pub const fn state_rent_shortfall(state_rent_min: u64, state_lamports: u64) -> u64 {
    state_rent_min.saturating_sub(state_lamports)
}

/// The pool side of `fund_swap_from_pool` as checked before the CPI (Section 5.4 item 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundRequest {
    /// The pool `fee_recipient` equals `escrow_vault_pda` or `escrow_state_pda`.
    pub pool_fee_recipient_is_escrow_pda: bool,
    /// `transact.public_in` (MUST be `0`).
    pub public_in: u64,
    /// `transact.public_out` (MUST be `> 0`).
    pub public_out: u64,
}

/// How the winner settles (Section 7.1), with the account facts the checks need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettleRoute {
    /// `settle_public`: System `Transfer` of `winner_amount` to `destination`.
    Public {
        /// `destination` equals `escrow_vault_pda` or `escrow_state_pda`.
        destination_is_escrow_pda: bool,
        /// `destination` is owned by the System program.
        destination_system_owned: bool,
    },
    /// `settle_to_pool`: `transact` CPI with `depositor = escrow_vault_pda`.
    ToPool {
        /// `flags & FLAG_HAS_ADAPTER_DATA_HASH != 0` (MUST be `false`).
        has_adapter_data_hash: bool,
        /// The pool `fee_recipient` equals `escrow_vault_pda` or `escrow_state_pda`.
        pool_fee_recipient_is_escrow_pda: bool,
        /// `transact.public_in` (MUST equal `winner_amount`).
        public_in: u64,
        /// `transact.public_out` (MUST be `0`).
        public_out: u64,
    },
}

/// Account facts common to both settlement instructions (Section 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleChecks {
    /// `fee_payer` equals `escrow_vault_pda` or `escrow_state_pda`.
    pub fee_payer_is_escrow_pda: bool,
    /// `DEPLOYER_FEE_RECIPIENT` equals `escrow_vault` or `escrow_state` (never
    /// payable: rejected with `ForbiddenAlias` before any lamport moves).
    pub deployer_fee_recipient_is_escrow_pda: bool,
    /// `DEPLOYER_FEE_RECIPIENT` was passed writable.
    pub deployer_fee_recipient_writable: bool,
    /// `DEPLOYER_FEE_RECIPIENT` is unpayable (`executable || !owned_by(SYSTEM)`).
    pub deployer_fee_recipient_unpayable: bool,
    /// The chosen route.
    pub route: SettleRoute,
}

/// The live-balance lamport flows of settlement (Section 7.4 steps 1 to 3).
///
/// The on-chain implementation moves lamports with System `Transfer` signed by
/// the vault seeds (or the `settle_to_pool` CPI for step 1) and reads live
/// account balances; tests and Kani harnesses implement it with a model ledger.
pub trait SettleLedger {
    /// The error type of a failed flow (aborts the whole instruction).
    type Error: From<EscrowError>;
    /// Step 1: pay `amount` from the vault to the winner's chosen destination.
    fn pay_winner(&mut self, amount: u64) -> Result<(), Self::Error>;
    /// Live lamports of `DEPLOYER_FEE_RECIPIENT` (read after step 1).
    fn deployer_fee_recipient_lamports(&self) -> u64;
    /// `true` iff `DEPLOYER_FEE_RECIPIENT` is unpayable (`executable || !owned_by(SYSTEM)`).
    fn deployer_fee_recipient_unpayable(&self) -> bool {
        false
    }
    /// Step 2: pay `amount` from the vault to `DEPLOYER_FEE_RECIPIENT`.
    fn pay_deployer_fee(&mut self, amount: u64) -> Result<(), Self::Error>;
    /// Live lamports of `escrow_vault_pda`.
    fn vault_lamports(&self) -> u64;
    /// Step 3: transfer `amount` (the entire remaining vault balance) to `fee_payer`.
    fn sweep_to_fee_payer(&mut self, amount: u64) -> Result<(), Self::Error>;
}

/// What [`EscrowState::settle_flows`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleOutcome {
    /// The deployer fee was paid (`Claimed`, `deployer_fee > 0`, rent-payable).
    pub deployer_fee_paid: bool,
    /// Lamports swept to `fee_payer` in step 3 (griefer dust plus any unpaid fee).
    pub swept: u64,
}

/// The decoded full `EscrowState` (400 bytes, `kind = 1`, Section 8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowState {
    /// `status`.
    pub status: Status,
    /// `flags` bit 0.
    pub stipend_disbursed: bool,
    /// `flags` bit 1. Always `false` in a stored full layout: settlement shrinks the account.
    pub vault_settled: bool,
    /// Canonical bump of `escrow_state_pda`.
    pub state_bump: u8,
    /// Canonical bump of `escrow_vault_pda`.
    pub vault_bump: u8,
    /// `terms_hash`.
    pub terms_hash: [u8; 32],
    /// `alice_refund_auth`.
    pub alice_refund_auth: [u8; 32],
    /// `bob_claim_auth`.
    pub bob_claim_auth: [u8; 32],
    /// `S_a`.
    pub s_a: [u8; 32],
    /// `S_b`.
    pub s_b: [u8; 32],
    /// `U_a`.
    pub u_a: [u8; 32],
    /// `U_b`.
    pub u_b: [u8; 32],
    /// `alice_salt`.
    pub alice_salt: [u8; 16],
    /// `bob_salt`.
    pub bob_salt: [u8; 16],
    /// `zeph_height_hint`.
    pub zeph_height_hint: u64,
    /// `payout_amount`.
    pub payout_amount: u64,
    /// `deployer_fee` (fixed at opening from the compile-time `DEPLOYER_FEE_BPS`).
    pub deployer_fee: u64,
    /// `claim_stipend`.
    pub claim_stipend: u64,
    /// `open_ts` (`Clock::unix_timestamp` at `create_swap` / `open_swap_public`).
    pub open_ts: i64,
    /// `t0`.
    pub t0: i64,
    /// `t_ready_deadline`.
    pub t_ready_deadline: i64,
    /// `t2`.
    pub t2: i64,
    /// `claim_window`.
    pub claim_window: u32,
    /// `integrator_id` (opaque, copied from the terms; `0` = no integrator).
    pub integrator_id: u32,
    /// `t_claim_deadline` (`0` until `Ready`).
    pub t_claim_deadline: i64,
    /// `revealed_scalar` (zero until `Claimed` / `Refunded`; a valid scalar is never zero).
    pub revealed_scalar: [u8; 32],
    /// `settled_at` (`0` until settled).
    pub settled_at: i64,
    /// `asset_chain_tag`.
    pub asset_chain_tag: [u8; 16],
}

impl EscrowState {
    /// The state created by `create_swap` / `open_swap_public` after
    /// [`validate_open`] succeeded: `status = Unfunded`.
    pub fn new_unfunded(
        terms: &SwapTerms,
        terms_hash: &[u8; 32],
        state_bump: u8,
        vault_bump: u8,
        open_ts: i64,
        plan: &OpenPlan,
    ) -> Self {
        EscrowState {
            status: Status::Unfunded,
            stipend_disbursed: false,
            vault_settled: false,
            state_bump,
            vault_bump,
            terms_hash: *terms_hash,
            alice_refund_auth: terms.alice_refund_auth,
            bob_claim_auth: terms.bob_claim_auth,
            s_a: terms.s_a,
            s_b: terms.s_b,
            u_a: terms.u_a,
            u_b: terms.u_b,
            alice_salt: terms.alice_salt,
            bob_salt: terms.bob_salt,
            zeph_height_hint: terms.zeph_height_hint,
            payout_amount: terms.payout_amount,
            deployer_fee: plan.deployer_fee,
            claim_stipend: terms.claim_stipend,
            open_ts,
            t0: terms.t0,
            t_ready_deadline: terms.t_ready_deadline,
            t2: terms.t2,
            claim_window: terms.claim_window,
            integrator_id: terms.integrator_id,
            t_claim_deadline: 0,
            revealed_scalar: [0u8; 32],
            settled_at: 0,
            asset_chain_tag: terms.asset_chain_tag,
        }
    }

    /// `open_swap_public`: `Unfunded -> Open` after the in-instruction transfer of
    /// `vault_required` (Section 5.5).
    pub fn mark_open(&mut self) {
        self.status = Status::Open;
    }

    // ---------------- predicates (one per edge, Section 6.2) ----------------

    /// `set_ready`: `Open` and `now <= t_ready_deadline`.
    pub fn can_set_ready(&self, now: i64) -> bool {
        self.status == Status::Open && now <= self.t_ready_deadline
    }

    /// `claim`: `Ready` and `now < t_claim_deadline`.
    pub fn can_claim(&self, now: i64) -> bool {
        self.status == Status::Ready && now < self.t_claim_deadline
    }

    /// `refund`: `(Open && t0 <= now) || (Ready && t_claim_deadline <= now)`.
    /// No `now < t2` upper bound: Alice may still refund until `punish` actually lands.
    pub fn can_refund(&self, now: i64) -> bool {
        (self.status == Status::Open && self.t0 <= now)
            || (self.status == Status::Ready && self.t_claim_deadline <= now)
    }

    /// `punish`: `Open` or `Ready`, `now >= t2`, and either `last_restart_slot == 0`
    /// or `slot >= last_restart_slot.saturating_add(RESTART_PUNISH_GRACE_SLOTS)`.
    pub fn can_punish(&self, now: i64, slot: u64, last_restart_slot: u64) -> bool {
        self.status.is_live()
            && now >= self.t2
            && (last_restart_slot == 0 || slot >= last_restart_slot.saturating_add(RESTART_PUNISH_GRACE_SLOTS))
    }

    /// `cancel_mutual`: `Open` or `Ready` (no `now < t2` upper bound).
    pub fn can_cancel(&self) -> bool {
        self.status.is_live()
    }

    /// Settlement: terminal and not yet settled.
    pub fn can_settle(&self) -> bool {
        self.status.is_terminal() && !self.vault_settled
    }

    /// `fund_swap_from_pool`: `Unfunded` and `now < t0`.
    pub fn can_fund(&self, now: i64) -> bool {
        self.status == Status::Unfunded && now < self.t0
    }

    /// `close_unfunded`: `Unfunded` and `now >= t0`.
    pub fn can_close_unfunded(&self, now: i64) -> bool {
        self.status == Status::Unfunded && now >= self.t0
    }

    /// The SDK may sign `refund` (Ready) only inside `[t_claim_deadline + 60, t2 - 900]`.
    pub fn sdk_refund_window_ready(&self) -> (i64, i64) {
        (self.t_claim_deadline.saturating_add(SDK_REFUND_START_DELAY_S), self.t2.saturating_sub(SDK_REFUND_CUTOFF_S))
    }

    // ---------------- amounts ----------------

    /// `payout_amount + deployer_fee + claim_stipend`. Bounded at opening, so it
    /// never saturates for a stored state.
    pub fn vault_required(&self) -> u64 {
        self.payout_amount.saturating_add(self.deployer_fee).saturating_add(self.claim_stipend)
    }

    /// What the vault owes while the swap is unsettled: `vault_required` minus
    /// the stipend once disbursed.
    pub fn vault_floor_owed(&self) -> u64 {
        let stipend = if self.stipend_disbursed { 0 } else { self.claim_stipend };
        self.payout_amount.saturating_add(self.deployer_fee).saturating_add(stipend)
    }

    /// The amount owed to the winner on settlement (Section 7.2).
    pub fn winner_amount(&self) -> u64 {
        match self.status {
            Status::Claimed => self.payout_amount,
            Status::Refunded | Status::Punished | Status::Cancelled => self.vault_floor_owed(),
            _ => 0,
        }
    }

    /// The winner of a terminal state (Section 7.1).
    pub fn winner(&self) -> Option<Winner> {
        match self.status {
            Status::Claimed | Status::Punished => Some(Winner::Bob),
            Status::Refunded | Status::Cancelled => Some(Winner::Alice),
            _ => None,
        }
    }

    // ---------------- transitions ----------------

    /// `fund_swap_from_pool` before the CPI (Section 5.4 items 1 and 2), in the
    /// order of the reference model.
    pub fn fund_check(&self, now: i64, req: &FundRequest) -> Result<(), EscrowError> {
        if self.status != Status::Unfunded {
            return Err(EscrowError::WrongStatus);
        }
        if now >= self.t0 {
            return Err(EscrowError::WindowClosed);
        }
        // Unconditional: a duplicate escrow PDA meta is rejected even when `fee == 0`.
        if req.pool_fee_recipient_is_escrow_pda {
            return Err(EscrowError::ForbiddenAlias);
        }
        if req.public_in != 0 || req.public_out == 0 {
            return Err(EscrowError::WithdrawalRejected);
        }
        Ok(())
    }

    /// `fund_swap_from_pool` after the CPI (Section 5.4 items 4 and 5): the live
    /// vault balance covers `vault_required` (any excess is griefer dust), then
    /// `Unfunded -> Open`.
    ///
    /// The status is re-checked here although [`EscrowState::fund_check`] runs
    /// first in the same instruction (defence in depth, Phase 2.3 O-1): this
    /// function alone can never move a state other than `Unfunded` to `Open`.
    pub fn fund_finish(&mut self, vault_lamports: u64) -> Result<(), EscrowError> {
        if self.status != Status::Unfunded {
            return Err(EscrowError::WrongStatus);
        }
        if vault_lamports < self.vault_required() {
            return Err(EscrowError::Underfunded);
        }
        self.status = Status::Open;
        Ok(())
    }

    /// `open_swap_public` over an existing `Unfunded` state (Section 5.5):
    /// requires `Unfunded` and `now < t0`, returning `vault_required`.
    ///
    /// Rejects any non-`Unfunded` status with [`EscrowError::StateAlreadyExists`]
    /// and `now >= t0` with [`EscrowError::WindowClosed`] (strictly disjoint from
    /// `close_unfunded`).
    pub fn fund_unfunded_public_check(&self, now: i64) -> Result<u64, EscrowError> {
        if self.status != Status::Unfunded {
            return Err(EscrowError::StateAlreadyExists);
        }
        if now >= self.t0 {
            return Err(EscrowError::WindowClosed);
        }
        Ok(self.vault_required())
    }

    /// `close_unfunded` (Section 5.4): `Unfunded` and `now >= t0`.
    pub fn close_unfunded_check(&self, now: i64) -> Result<(), EscrowError> {
        if self.status != Status::Unfunded {
            return Err(EscrowError::WrongStatus);
        }
        if now < self.t0 {
            return Err(EscrowError::WindowClosed);
        }
        Ok(())
    }

    /// `set_ready`: `Open -> Ready`, `t_claim_deadline = now + claim_window`.
    /// Disburses `claim_stipend` iff `claim_stipend > 0`, `!bob_unpayable`, and
    /// `bob_lamports + claim_stipend >= bob_rent_min`; otherwise skips transfer
    /// (`stipend_disbursed = false`) and returns `0`.
    pub fn set_ready(
        &mut self,
        now: i64,
        bob_lamports: u64,
        bob_rent_min: u64,
        bob_unpayable: bool,
    ) -> Result<u64, EscrowError> {
        if !self.can_set_ready(now) {
            return Err(if self.status == Status::Open { EscrowError::WindowClosed } else { EscrowError::WrongStatus });
        }
        let tcd = now.checked_add(self.claim_window as i64).ok_or(EscrowError::Overflow)?;
        let disburse = self.claim_stipend > 0
            && !bob_unpayable
            && (bob_lamports as u128) + (self.claim_stipend as u128) >= bob_rent_min as u128;
        self.t_claim_deadline = tcd;
        self.stipend_disbursed = disburse;
        self.status = Status::Ready;
        Ok(if disburse { self.claim_stipend } else { 0 })
    }

    fn check_reveal<G: Ed25519Group>(g: &G, s: &[u8; 32], big: &[u8; 32]) -> Result<(), EscrowError> {
        if !g.scalar_canonical(s) {
            return Err(EscrowError::BadScalar);
        }
        match g.mul_base(s) {
            Some(p) if p == *big => Ok(()),
            _ => Err(EscrowError::ScalarMismatch),
        }
    }

    /// `claim(s_b)`: `Ready -> Claimed`, `now < t_claim_deadline` (Section 4.3 on `s_b`, `S_b`).
    pub fn claim<G: Ed25519Group>(&mut self, g: &G, now: i64, s_b: &[u8; 32]) -> Result<(), EscrowError> {
        if !self.can_claim(now) {
            return Err(if self.status == Status::Ready {
                EscrowError::WindowClosed
            } else {
                EscrowError::WrongStatus
            });
        }
        Self::check_reveal(g, s_b, &self.s_b)?;
        self.revealed_scalar = *s_b;
        self.status = Status::Claimed;
        Ok(())
    }

    /// `refund(s_a)`: `Open|Ready -> Refunded` (Section 4.3 on `s_a`, `S_a`).
    pub fn refund<G: Ed25519Group>(&mut self, g: &G, now: i64, s_a: &[u8; 32]) -> Result<(), EscrowError> {
        if !self.can_refund(now) {
            return Err(if self.status.is_live() { EscrowError::WindowClosed } else { EscrowError::WrongStatus });
        }
        Self::check_reveal(g, s_a, &self.s_a)?;
        self.revealed_scalar = *s_a;
        self.status = Status::Refunded;
        Ok(())
    }

    /// `punish`: `Open|Ready -> Punished` at `now >= t2` after any post-restart grace delay.
    pub fn punish(&mut self, now: i64, slot: u64, last_restart_slot: u64) -> Result<(), EscrowError> {
        if !self.status.is_live() {
            return Err(EscrowError::WrongStatus);
        }
        if now < self.t2 {
            return Err(EscrowError::WindowClosed);
        }
        if last_restart_slot != 0 && slot < last_restart_slot.saturating_add(RESTART_PUNISH_GRACE_SLOTS) {
            return Err(EscrowError::RestartGraceActive);
        }
        self.status = Status::Punished;
        Ok(())
    }

    /// `cancel_mutual`: `Open|Ready -> Cancelled` (no secret revealed, no `now < t2` cutoff).
    pub fn cancel_mutual(&mut self) -> Result<(), EscrowError> {
        if !self.can_cancel() {
            return Err(EscrowError::WrongStatus);
        }
        self.status = Status::Cancelled;
        Ok(())
    }

    /// Settlement checks before any lamport moves (Section 7.1), in the order of
    /// the reference model. Returns `winner_amount`.
    pub fn settle_check(&self, acc: &SettleChecks) -> Result<u64, EscrowError> {
        if self.vault_settled {
            return Err(EscrowError::AlreadySettled);
        }
        if !self.status.is_terminal() {
            return Err(EscrowError::WrongStatus);
        }
        if acc.fee_payer_is_escrow_pda {
            return Err(EscrowError::ForbiddenAlias);
        }
        if acc.deployer_fee_recipient_is_escrow_pda {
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
        match acc.route {
            SettleRoute::Public { destination_is_escrow_pda, destination_system_owned } => {
                if destination_is_escrow_pda {
                    return Err(EscrowError::ForbiddenAlias);
                }
                if !destination_system_owned {
                    return Err(EscrowError::DestinationNotSystemOwned);
                }
            }
            SettleRoute::ToPool { has_adapter_data_hash, pool_fee_recipient_is_escrow_pda, public_in, public_out } => {
                if has_adapter_data_hash {
                    return Err(EscrowError::AdapterFlagForbidden);
                }
                if pool_fee_recipient_is_escrow_pda {
                    return Err(EscrowError::ForbiddenAlias);
                }
                if public_in != win || public_out != 0 {
                    return Err(EscrowError::DepositRejected);
                }
            }
        }
        Ok(win)
    }

    /// Section 7.4 steps 1 to 3 on live balances: (1) pay the winner, (2) pay the
    /// deployer fee iff `Claimed`, `deployer_fee > 0`, `!deployer_fee_recipient_unpayable`,
    /// and `DEPLOYER_FEE_RECIPIENT.lamports() + deployer_fee >= dfr_rent_min` (Section 7.3),
    /// (3) sweep the entire remaining vault balance to `fee_payer`.
    pub fn settle_flows<L: SettleLedger>(
        &self,
        ledger: &mut L,
        winner_amount: u64,
        dfr_rent_min: u64,
    ) -> Result<SettleOutcome, L::Error> {
        ledger.pay_winner(winner_amount)?;
        let fee = self.deployer_fee;
        let deployer_fee_paid = self.status == Status::Claimed
            && fee > 0
            && !ledger.deployer_fee_recipient_unpayable()
            && (ledger.deployer_fee_recipient_lamports() as u128) + (fee as u128) >= dfr_rent_min as u128;
        if deployer_fee_paid {
            ledger.pay_deployer_fee(fee)?;
        }
        let swept = ledger.vault_lamports();
        if swept > 0 {
            ledger.sweep_to_fee_payer(swept)?;
        }
        Ok(SettleOutcome { deployer_fee_paid, swept })
    }

    /// Section 7.4 step 4: `vault_settled = true`, `settled_at = now`.
    pub fn mark_settled(&mut self, now: i64) {
        self.vault_settled = true;
        self.settled_at = now;
    }

    /// The 220-byte settled layout written by the shrink at settlement (Section 8.2).
    pub fn settled_state(&self) -> SettledState {
        let (recovery_salt, counterparty_u, counterparty_s) = match self.status {
            Status::Claimed => (self.alice_salt, self.u_b, self.s_b),
            Status::Refunded => (self.bob_salt, self.u_a, self.s_a),
            _ => ([0u8; 16], [0u8; 32], [0u8; 32]),
        };
        SettledState {
            status: self.status,
            stipend_disbursed: self.stipend_disbursed,
            vault_settled: self.vault_settled,
            state_bump: self.state_bump,
            vault_bump: self.vault_bump,
            settled_at: self.settled_at,
            zeph_height_hint: self.zeph_height_hint,
            alice_refund_auth: self.alice_refund_auth,
            bob_claim_auth: self.bob_claim_auth,
            recovery_salt,
            counterparty_u,
            revealed_scalar: self.revealed_scalar,
            asset_chain_tag: self.asset_chain_tag,
            counterparty_s,
            integrator_id: self.integrator_id,
        }
    }
}

/// The decoded settled `EscrowState` (220 bytes, `kind = 2`, Section 8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettledState {
    /// The terminal `status`.
    pub status: Status,
    /// `flags` bit 0 (kept from the full layout).
    pub stipend_disbursed: bool,
    /// `flags` bit 1 (always set in a stored settled layout).
    pub vault_settled: bool,
    /// Canonical bump of `escrow_state_pda`.
    pub state_bump: u8,
    /// Canonical bump of `escrow_vault_pda`.
    pub vault_bump: u8,
    /// `settled_at`.
    pub settled_at: i64,
    /// `zeph_height_hint`.
    pub zeph_height_hint: u64,
    /// `alice_refund_auth` (`memcmp` offset 24).
    pub alice_refund_auth: [u8; 32],
    /// `bob_claim_auth` (`memcmp` offset 56).
    pub bob_claim_auth: [u8; 32],
    /// `alice_salt` if `Claimed`, `bob_salt` if `Refunded`, zero otherwise.
    pub recovery_salt: [u8; 16],
    /// `U_b` if `Claimed`, `U_a` if `Refunded`, zero otherwise.
    pub counterparty_u: [u8; 32],
    /// `revealed_scalar`.
    pub revealed_scalar: [u8; 32],
    /// `asset_chain_tag`.
    pub asset_chain_tag: [u8; 16],
    /// `S_b` if `Claimed`, `S_a` if `Refunded`, zero otherwise.
    pub counterparty_s: [u8; 32],
    /// `integrator_id` (kept from the full layout).
    pub integrator_id: u32,
}

impl SettledState {
    /// `vault_settled && (both_signed || now >= settled_at + RETENTION)` (Section 8.3).
    pub fn can_close(&self, now: i64, both_signed: bool) -> bool {
        self.vault_settled && (both_signed || now as i128 >= self.settled_at as i128 + RETENTION_S as i128)
    }

    /// `close_settled_state` checks, in the order of the reference model.
    pub fn close_check(&self, now: i64, both_signed: bool) -> Result<(), EscrowError> {
        if !self.vault_settled {
            return Err(EscrowError::NotSettled);
        }
        if !self.can_close(now, both_signed) {
            return Err(EscrowError::RetentionActive);
        }
        Ok(())
    }
}
