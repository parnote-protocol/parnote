// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `parnote-escrow-secp256k1` state machine (`ESCROW_SECP256K1.md`
//! Sections 4 to 6), 1-for-1 with the reference model
//! `spec/ref-state-machine-pex/src/escrow_secp256k1.rs`.
//!
//! No syscall and no `AccountView`: the runtime is reached only through
//! [`Secp256k1Group`] (one public key recovery) and [`SettleLedger`] (the
//! settlement lamport flows), so the Kani harnesses can model both. Checks that
//! the reference model abstracts (account identity, signers, writability, PDA
//! derivation, program IDs) are done by the `processor` first.

use crate::{
    constants::{
        MAX_DEPLOYER_FEE_BPS, MAX_T_TARGET_REFUND, MIN_CLAIM_WINDOW_S, MIN_T_TARGET_REFUND, MIN_TARGET_REFUND_GAP_S,
        RETENTION_S, SECRETLESS_REFUND_MARGIN_S,
    },
    curve::{
        Secp256k1Group, compressed_is_canonical, compressed_x, eq32, mul_base_eq, scalar_is_canonical, x_is_canonical,
    },
    error::SecpEscrowError,
    terms::SwapTerms,
};

/// `EscrowStateFull.status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    /// Funded, waiting for `set_ready`.
    Open = 0,
    /// `set_ready` executed; Bob may `claim` until `t_claim_deadline`.
    Ready = 1,
    /// Terminal: Bob revealed `u_b`.
    Claimed = 2,
    /// Terminal: Alice revealed `u_a` (or used the secretless fallback).
    Refunded = 3,
    /// Terminal: co-signed `cancel_mutual`.
    Cancelled = 5,
    /// Created by `create_swap`, not yet funded.
    Unfunded = 7,
}

impl Status {
    /// Decodes `0, 1, 2, 3, 5, 7`.
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Status::Open,
            1 => Status::Ready,
            2 => Status::Claimed,
            3 => Status::Refunded,
            5 => Status::Cancelled,
            7 => Status::Unfunded,
            _ => return None,
        })
    }

    /// `Claimed`, `Refunded` or `Cancelled`.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Status::Claimed | Status::Refunded | Status::Cancelled)
    }

    /// `Open` or `Ready`.
    pub const fn is_live(self) -> bool {
        matches!(self, Status::Open | Status::Ready)
    }
}

/// The party that signs settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Winner {
    /// `alice_refund_auth` (`Refunded`, `Cancelled`).
    Alice,
    /// `bob_claim_auth` (`Claimed`).
    Bob,
}

/// `floor(payout_amount * bps / 10_000)`, in `u128`.
#[inline]
pub const fn deployer_fee(payout_amount: u64, bps: u16) -> u64 {
    ((payout_amount as u128 * bps as u128) / 10_000) as u64
}

/// `asset_chain_tag`: a non-empty printable (`0x21..=0x7E`) prefix containing
/// `:`, followed only by `0x00` bytes.
pub const fn asset_tag_is_valid(t: &[u8; 16]) -> bool {
    let mut len = 0;
    while len < 16 && t[len] != 0 {
        len += 1;
    }
    if len == 0 {
        return false;
    }
    let mut colon = false;
    let mut i = 0;
    while i < 16 {
        if i < len {
            if t[i] < 0x21 || t[i] > 0x7e {
                return false;
            }
            colon |= t[i] == b':';
        } else if t[i] != 0 {
            return false;
        }
        i += 1;
    }
    colon
}

/// Window guards (Section 4), checked `i64` arithmetic.
pub const fn window_guards(
    open_ts: i64,
    t0: i64,
    t_ready_deadline: i64,
    claim_window: u32,
    t_target_refund: i64,
) -> bool {
    let cw = claim_window as i64;
    let floor = match t_ready_deadline.checked_add(cw) {
        Some(x) => match x.checked_add(MIN_TARGET_REFUND_GAP_S) {
            Some(f) => f,
            None => return false,
        },
        None => return false,
    };
    open_ts < t0
        && t0 < t_ready_deadline
        && cw >= MIN_CLAIM_WINDOW_S
        && t_target_refund >= MIN_T_TARGET_REFUND
        && t_target_refund <= MAX_T_TARGET_REFUND
        && t_target_refund >= floor
}

/// Amounts fixed by a successful [`validate_open`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenPlan {
    /// `deployer_fee(payout_amount, bps)`.
    pub deployer_fee: u64,
    /// `payout_amount + deployer_fee + claim_stipend` (checked).
    pub vault_required: u64,
}

/// Terms validation of `create_swap` and `open_swap_public`, in the reference
/// order: fee bps, asset tag, `U_a` / `U_b` encodings, `U_a != +/- U_b`,
/// `bob_refund_xonly`, the remaining field rules, windows, payout rent,
/// stipend rent, `vault_required` overflow. No syscall (`open_swap_public`
/// makes no point check).
pub fn validate_open(t: &SwapTerms, open_ts: i64, bps: u16, rent_min_0: u64) -> Result<OpenPlan, SecpEscrowError> {
    if bps > MAX_DEPLOYER_FEE_BPS {
        return Err(SecpEscrowError::FeeBpsOutOfRange);
    }
    if !asset_tag_is_valid(&t.asset_chain_tag) {
        return Err(SecpEscrowError::BadAssetTag);
    }
    if !compressed_is_canonical(&t.u_a) || !compressed_is_canonical(&t.u_b) {
        return Err(SecpEscrowError::BadPoint);
    }
    let (xa, xb) = (compressed_x(&t.u_a), compressed_x(&t.u_b));
    if eq32(&xa, &xb) {
        return Err(SecpEscrowError::RogueKey);
    }
    if !x_is_canonical(&t.bob_refund_xonly) || eq32(&t.bob_refund_xonly, &xa) || eq32(&t.bob_refund_xonly, &xb) {
        return Err(SecpEscrowError::BadRefundKey);
    }
    if t.pad != [0; 6] || t.target_amount == 0 || t.target_min_conf == 0 || t.target_network_id == [0; 32] {
        return Err(SecpEscrowError::BadTerms);
    }
    if !window_guards(open_ts, t.t0, t.t_ready_deadline, t.claim_window, t.t_target_refund) {
        return Err(SecpEscrowError::WindowGuard);
    }
    if t.payout_amount < rent_min_0 {
        return Err(SecpEscrowError::PayoutBelowRent);
    }
    if t.claim_stipend != 0 && t.claim_stipend < rent_min_0 {
        return Err(SecpEscrowError::StipendBelowRent);
    }
    let fee = deployer_fee(t.payout_amount, bps);
    let vault_required = t
        .payout_amount
        .checked_add(fee)
        .and_then(|x| x.checked_add(t.claim_stipend))
        .ok_or(SecpEscrowError::Overflow)?;
    Ok(OpenPlan { deployer_fee: fee, vault_required })
}

/// Griefing-immune state creation: `payer` funds only the rent shortfall.
#[inline]
pub const fn state_rent_shortfall(state_rent_min: u64, state_lamports: u64) -> u64 {
    state_rent_min.saturating_sub(state_lamports)
}

/// The pool side of `fund_swap_from_pool` as checked before the CPI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundRequest {
    /// The pool `fee_recipient` equals `escrow_vault` or `escrow_state`.
    pub pool_fee_recipient_is_escrow_pda: bool,
    /// `transact.public_in` (MUST be `0`).
    pub public_in: u64,
    /// `transact.public_out` (MUST be `> 0`).
    pub public_out: u64,
}

/// How the winner settles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettleRoute {
    /// `settle_public`.
    Public {
        /// `destination` equals `escrow_vault` or `escrow_state`.
        destination_is_escrow_pda: bool,
        /// `destination` is owned by the System program.
        destination_system_owned: bool,
    },
    /// `settle_to_pool`.
    ToPool {
        /// `flags & FLAG_HAS_ADAPTER_DATA_HASH != 0` (MUST be `false`).
        has_adapter_data_hash: bool,
        /// The pool `fee_recipient` equals `escrow_vault` or `escrow_state`.
        pool_fee_recipient_is_escrow_pda: bool,
        /// `transact.public_in` (MUST equal `winner_amount`).
        public_in: u64,
        /// `transact.public_out` (MUST be `0`).
        public_out: u64,
    },
}

/// Account facts common to both settlement instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleChecks {
    /// `fee_payer` equals `escrow_vault` or `escrow_state`.
    pub fee_payer_is_escrow_pda: bool,
    /// `DEPLOYER_FEE_RECIPIENT` equals `escrow_vault` or `escrow_state` (never
    /// payable: rejected with `ForbiddenAlias` before any lamport moves).
    pub deployer_fee_recipient_is_escrow_pda: bool,
    /// `DEPLOYER_FEE_RECIPIENT` was passed writable.
    pub deployer_fee_recipient_writable: bool,
    /// `DEPLOYER_FEE_RECIPIENT` is unpayable (`BOND-D7`: executable or not System-owned).
    pub deployer_fee_recipient_unpayable: bool,
    /// The chosen route.
    pub route: SettleRoute,
}

/// The live-balance lamport flows of settlement.
pub trait SettleLedger {
    /// The error type of a failed flow (aborts the whole instruction).
    type Error: From<SecpEscrowError>;
    /// Step 1: pay `amount` from the vault to the winner's destination.
    fn pay_winner(&mut self, amount: u64) -> Result<(), Self::Error>;
    /// Live lamports of `DEPLOYER_FEE_RECIPIENT` (read after step 1).
    fn deployer_fee_recipient_lamports(&self) -> u64;
    /// `true` iff `DEPLOYER_FEE_RECIPIENT` is unpayable.
    fn deployer_fee_recipient_unpayable(&self) -> bool {
        false
    }
    /// Step 2: pay `amount` from the vault to `DEPLOYER_FEE_RECIPIENT`.
    fn pay_deployer_fee(&mut self, amount: u64) -> Result<(), Self::Error>;
    /// Live lamports of `escrow_vault`.
    fn vault_lamports(&self) -> u64;
    /// Step 3: the entire remaining vault balance to `fee_payer`.
    fn sweep_to_fee_payer(&mut self, amount: u64) -> Result<(), Self::Error>;
}

/// What [`EscrowState::settle_flows`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleOutcome {
    /// The deployer fee was paid.
    pub deployer_fee_paid: bool,
    /// Lamports swept to `fee_payer` in step 3.
    pub swept: u64,
}

/// The decoded `EscrowStateFull` (448 bytes, `kind = 1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowState {
    pub status: Status,
    /// `flags` bit 0.
    pub stipend_disbursed: bool,
    /// `flags` bit 1 (always `false` in a stored full layout: settlement shrinks the account).
    pub vault_settled: bool,
    pub state_bump: u8,
    pub vault_bump: u8,
    pub terms_hash: [u8; 32],
    pub alice_refund_auth: [u8; 32],
    pub bob_claim_auth: [u8; 32],
    pub u_a: [u8; 33],
    pub u_b: [u8; 33],
    pub bob_refund_xonly: [u8; 32],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    /// `[0; 32]` until `claim` or `refund`.
    pub revealed_secret: [u8; 32],
    pub payout_amount: u64,
    pub deployer_fee: u64,
    pub claim_stipend: u64,
    pub target_amount: u64,
    pub target_height_hint: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    /// `0` until `set_ready`.
    pub t_claim_deadline: i64,
    pub t_target_refund: i64,
    /// `0` until settled (the settled layout carries it afterwards).
    pub settled_at: i64,
    pub claim_window: u32,
    pub target_min_conf: u32,
    pub asset_chain_tag: [u8; 16],
    pub target_network_id: [u8; 32],
    /// Opaque, copied from the terms (`0` = no integrator).
    pub integrator_id: u32,
}

impl EscrowState {
    /// The state written by `create_swap` / `open_swap_public` after [`validate_open`].
    pub fn new_unfunded(t: &SwapTerms, terms_hash: &[u8; 32], state_bump: u8, vault_bump: u8, plan: &OpenPlan) -> Self {
        EscrowState {
            status: Status::Unfunded,
            stipend_disbursed: false,
            vault_settled: false,
            state_bump,
            vault_bump,
            terms_hash: *terms_hash,
            alice_refund_auth: t.alice_refund_auth,
            bob_claim_auth: t.bob_claim_auth,
            u_a: t.u_a,
            u_b: t.u_b,
            bob_refund_xonly: t.bob_refund_xonly,
            alice_salt: t.alice_salt,
            bob_salt: t.bob_salt,
            revealed_secret: [0; 32],
            payout_amount: t.payout_amount,
            deployer_fee: plan.deployer_fee,
            claim_stipend: t.claim_stipend,
            target_amount: t.target_amount,
            target_height_hint: t.target_height_hint,
            t0: t.t0,
            t_ready_deadline: t.t_ready_deadline,
            t_claim_deadline: 0,
            t_target_refund: t.t_target_refund,
            settled_at: 0,
            claim_window: t.claim_window,
            target_min_conf: t.target_min_conf,
            asset_chain_tag: t.asset_chain_tag,
            target_network_id: t.target_network_id,
            integrator_id: t.integrator_id,
        }
    }

    /// `open_swap_public`: `Unfunded -> Open` after the in-instruction transfer.
    pub fn mark_open(&mut self) {
        self.status = Status::Open;
    }

    // ---------------- predicates ----------------

    /// `set_ready`: `Open` and `now < t_ready_deadline`.
    pub fn can_set_ready(&self, now: i64) -> bool {
        self.status == Status::Open && now < self.t_ready_deadline
    }

    /// `claim`: `Ready` and `now < t_claim_deadline`.
    pub fn can_claim(&self, now: i64) -> bool {
        self.status == Status::Ready && now < self.t_claim_deadline
    }

    /// `refund(u_a)`: `(Open && now >= t0) || (Ready && now >= t_claim_deadline)`.
    pub fn can_refund_with_secret(&self, now: i64) -> bool {
        (self.status == Status::Open && now >= self.t0)
            || (self.status == Status::Ready && now >= self.t_claim_deadline)
    }

    /// Secretless `refund`: `(Open || Ready) && now >= t_target_refund + 3_600`.
    pub fn can_refund_secretless(&self, now: i64) -> bool {
        self.status.is_live() && now >= self.t_target_refund.saturating_add(SECRETLESS_REFUND_MARGIN_S)
    }

    /// `fund_swap_from_pool`: `Unfunded` and `now < t0`.
    pub fn can_fund(&self, now: i64) -> bool {
        self.status == Status::Unfunded && now < self.t0
    }

    /// `close_unfunded`: `Unfunded` and `now >= t0`.
    pub fn can_close_unfunded(&self, now: i64) -> bool {
        self.status == Status::Unfunded && now >= self.t0
    }

    // ---------------- amounts ----------------

    /// `payout_amount + deployer_fee + claim_stipend` (bounded at opening).
    pub fn vault_required(&self) -> u64 {
        self.payout_amount.saturating_add(self.deployer_fee).saturating_add(self.claim_stipend)
    }

    /// What the vault owes while unsettled: `vault_required` minus the stipend once disbursed.
    pub fn vault_floor_owed(&self) -> u64 {
        let stipend = if self.stipend_disbursed { 0 } else { self.claim_stipend };
        self.payout_amount.saturating_add(self.deployer_fee).saturating_add(stipend)
    }

    /// `SECP-D6`: `payout_amount` on `Claimed`, `vault_floor_owed` on `Refunded` / `Cancelled`.
    pub fn winner_amount(&self) -> u64 {
        match self.status {
            Status::Claimed => self.payout_amount,
            Status::Refunded | Status::Cancelled => self.vault_floor_owed(),
            _ => 0,
        }
    }

    /// The winner of a terminal state.
    pub fn winner(&self) -> Option<Winner> {
        match self.status {
            Status::Claimed => Some(Winner::Bob),
            Status::Refunded | Status::Cancelled => Some(Winner::Alice),
            _ => None,
        }
    }

    // ---------------- transitions ----------------

    /// `fund_swap_from_pool` before the CPI: status, window, alias, amounts.
    pub fn fund_check(&self, now: i64, req: &FundRequest) -> Result<(), SecpEscrowError> {
        if self.status != Status::Unfunded {
            return Err(SecpEscrowError::WrongStatus);
        }
        if now >= self.t0 {
            return Err(SecpEscrowError::WindowClosed);
        }
        if req.pool_fee_recipient_is_escrow_pda {
            return Err(SecpEscrowError::ForbiddenAlias);
        }
        if req.public_in != 0 || req.public_out == 0 {
            return Err(SecpEscrowError::WithdrawalRejected);
        }
        Ok(())
    }

    /// `fund_swap_from_pool` after the CPI: the live vault covers
    /// `vault_required`, then `Unfunded -> Open` (status re-checked).
    pub fn fund_finish(&mut self, vault_lamports: u64) -> Result<(), SecpEscrowError> {
        if self.status != Status::Unfunded {
            return Err(SecpEscrowError::WrongStatus);
        }
        if vault_lamports < self.vault_required() {
            return Err(SecpEscrowError::Underfunded);
        }
        self.status = Status::Open;
        Ok(())
    }

    /// `open_swap_public` over an existing `Unfunded` state (`SECP-D3`): returns `vault_required`.
    pub fn fund_unfunded_public_check(&self, now: i64) -> Result<u64, SecpEscrowError> {
        if self.status != Status::Unfunded {
            return Err(SecpEscrowError::StateAlreadyExists);
        }
        if now >= self.t0 {
            return Err(SecpEscrowError::WindowClosed);
        }
        Ok(self.vault_required())
    }

    /// `close_unfunded`: `Unfunded` and `now >= t0`.
    pub fn close_unfunded_check(&self, now: i64) -> Result<(), SecpEscrowError> {
        if self.status != Status::Unfunded {
            return Err(SecpEscrowError::WrongStatus);
        }
        if now < self.t0 {
            return Err(SecpEscrowError::WindowClosed);
        }
        Ok(())
    }

    /// `set_ready`: `Open -> Ready`, `t_claim_deadline = now + claim_window`.
    /// Returns the stipend to transfer (`SECP-D2`: skipped for an unpayable or
    /// sub-rent `bob_claim_auth`).
    pub fn set_ready(
        &mut self,
        now: i64,
        bob_lamports: u64,
        bob_rent_min: u64,
        bob_unpayable: bool,
    ) -> Result<u64, SecpEscrowError> {
        if !self.can_set_ready(now) {
            return Err(if self.status == Status::Open {
                SecpEscrowError::WindowClosed
            } else {
                SecpEscrowError::WrongStatus
            });
        }
        let tcd = now.checked_add(self.claim_window as i64).ok_or(SecpEscrowError::Overflow)?;
        let disburse = self.claim_stipend > 0
            && !bob_unpayable
            && (bob_lamports as u128) + (self.claim_stipend as u128) >= bob_rent_min as u128;
        self.t_claim_deadline = tcd;
        self.stipend_disbursed = disburse;
        self.status = Status::Ready;
        Ok(if disburse { self.claim_stipend } else { 0 })
    }

    fn check_reveal<G: Secp256k1Group>(g: &G, s: &[u8; 32], big: &[u8; 33]) -> Result<(), SecpEscrowError> {
        if !scalar_is_canonical(s) {
            return Err(SecpEscrowError::BadScalar);
        }
        if !mul_base_eq(g, s, big) {
            return Err(SecpEscrowError::ScalarMismatch);
        }
        Ok(())
    }

    /// `claim(u_b)`: `Ready -> Claimed` while `now < t_claim_deadline`. No
    /// `LastRestartSlot` gate: a cluster restart that rolls back an unfinalized
    /// `claim` must never block Bob's re-claim (`ESCROW_SECP256K1.md` Section 6).
    pub fn claim<G: Secp256k1Group>(&mut self, g: &G, now: i64, u_b: &[u8; 32]) -> Result<(), SecpEscrowError> {
        if !self.can_claim(now) {
            return Err(if self.status == Status::Ready {
                SecpEscrowError::WindowClosed
            } else {
                SecpEscrowError::WrongStatus
            });
        }
        Self::check_reveal(g, u_b, &self.u_b)?;
        self.revealed_secret = *u_b;
        self.status = Status::Claimed;
        Ok(())
    }

    /// `refund(u_a)` (`Some`) or the secretless 1-byte form (`None`).
    pub fn refund<G: Secp256k1Group>(
        &mut self,
        g: &G,
        now: i64,
        u_a: Option<&[u8; 32]>,
    ) -> Result<(), SecpEscrowError> {
        let window_open = match u_a {
            Some(_) => self.can_refund_with_secret(now),
            None => self.can_refund_secretless(now),
        };
        if !window_open {
            return Err(if self.status.is_live() {
                SecpEscrowError::WindowClosed
            } else {
                SecpEscrowError::WrongStatus
            });
        }
        match u_a {
            Some(u_a) => {
                Self::check_reveal(g, u_a, &self.u_a)?;
                self.revealed_secret = *u_a;
            }
            None => self.revealed_secret = [0; 32],
        }
        self.status = Status::Refunded;
        Ok(())
    }

    /// `cancel_mutual`: `Open|Ready -> Cancelled` (`SECP-D10`).
    pub fn cancel_mutual(&mut self) -> Result<(), SecpEscrowError> {
        if !self.status.is_live() {
            return Err(SecpEscrowError::WrongStatus);
        }
        self.status = Status::Cancelled;
        Ok(())
    }

    /// Settlement checks before any lamport moves, in the reference order. Returns `winner_amount`.
    pub fn settle_check(&self, acc: &SettleChecks) -> Result<u64, SecpEscrowError> {
        if self.vault_settled {
            return Err(SecpEscrowError::AlreadySettled);
        }
        if !self.status.is_terminal() {
            return Err(SecpEscrowError::WrongStatus);
        }
        if acc.fee_payer_is_escrow_pda {
            return Err(SecpEscrowError::ForbiddenAlias);
        }
        if acc.deployer_fee_recipient_is_escrow_pda {
            return Err(SecpEscrowError::ForbiddenAlias);
        }
        if self.status == Status::Claimed
            && self.deployer_fee > 0
            && !acc.deployer_fee_recipient_unpayable
            && !acc.deployer_fee_recipient_writable
        {
            return Err(SecpEscrowError::FeeRecipientNotWritable);
        }
        let win = self.winner_amount();
        match acc.route {
            SettleRoute::Public { destination_is_escrow_pda, destination_system_owned } => {
                if destination_is_escrow_pda {
                    return Err(SecpEscrowError::ForbiddenAlias);
                }
                if !destination_system_owned {
                    return Err(SecpEscrowError::DestinationNotSystemOwned);
                }
            }
            SettleRoute::ToPool { has_adapter_data_hash, pool_fee_recipient_is_escrow_pda, public_in, public_out } => {
                if has_adapter_data_hash {
                    return Err(SecpEscrowError::AdapterFlagForbidden);
                }
                if pool_fee_recipient_is_escrow_pda {
                    return Err(SecpEscrowError::ForbiddenAlias);
                }
                if public_in != win || public_out != 0 {
                    return Err(SecpEscrowError::DepositRejected);
                }
            }
        }
        Ok(win)
    }

    /// The flows on live balances: (1) winner, (2) deployer fee iff `Claimed`,
    /// `deployer_fee > 0`, payable and rent-exempt after the credit, (3) the
    /// entire remaining vault balance to `fee_payer`.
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

    /// `vault_settled = true`, `settled_at = now`.
    pub fn mark_settled(&mut self, now: i64) {
        self.vault_settled = true;
        self.settled_at = now;
    }

    /// The 312-byte settled layout written by the shrink (Section 5.2, `SECP-D12`).
    pub fn settled_state(&self) -> SettledState {
        let (counterparty_u, recovery_salt) = match self.status {
            Status::Claimed => (self.u_b, self.alice_salt),
            _ => (self.u_a, self.bob_salt),
        };
        SettledState {
            status: self.status,
            stipend_disbursed: self.stipend_disbursed,
            vault_settled: self.vault_settled,
            settled_at: self.settled_at,
            target_height_hint: self.target_height_hint,
            alice_refund_auth: self.alice_refund_auth,
            bob_claim_auth: self.bob_claim_auth,
            terms_hash: self.terms_hash,
            bob_refund_xonly: self.bob_refund_xonly,
            t_target_refund: self.t_target_refund,
            counterparty_u,
            recovery_salt,
            revealed_secret: self.revealed_secret,
            asset_chain_tag: self.asset_chain_tag,
            target_network_id: self.target_network_id,
            integrator_id: self.integrator_id,
        }
    }
}

/// The decoded `EscrowStateSettled` (312 bytes, `kind = 2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettledState {
    pub status: Status,
    pub stipend_disbursed: bool,
    /// Always set in a stored settled layout.
    pub vault_settled: bool,
    pub settled_at: i64,
    pub target_height_hint: u64,
    /// `memcmp` offset 24.
    pub alice_refund_auth: [u8; 32],
    /// `memcmp` offset 56.
    pub bob_claim_auth: [u8; 32],
    pub terms_hash: [u8; 32],
    pub bob_refund_xonly: [u8; 32],
    pub t_target_refund: i64,
    /// `U_b` on `Claimed`, `U_a` on `Refunded` / `Cancelled`.
    pub counterparty_u: [u8; 33],
    /// `alice_salt` on `Claimed`, `bob_salt` on `Refunded` / `Cancelled`.
    pub recovery_salt: [u8; 16],
    pub revealed_secret: [u8; 32],
    pub asset_chain_tag: [u8; 16],
    pub target_network_id: [u8; 32],
    /// Kept from the full layout.
    pub integrator_id: u32,
}

impl SettledState {
    /// `vault_settled && (both_signed || now >= settled_at + RETENTION_S)`.
    pub fn can_close(&self, now: i64, both_signed: bool) -> bool {
        self.vault_settled && (both_signed || now as i128 >= self.settled_at as i128 + RETENTION_S as i128)
    }

    /// `close_settled_state` checks, in the reference order.
    pub fn close_check(&self, now: i64, both_signed: bool) -> Result<(), SecpEscrowError> {
        if !self.vault_settled {
            return Err(SecpEscrowError::NotSettled);
        }
        if !self.can_close(now, both_signed) {
            return Err(SecpEscrowError::RetentionActive);
        }
        Ok(())
    }
}
