// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reference model of `parnote-escrow-secp256k1` (`spec/ESCROW_SECP256K1.md`).
//!
//! Account-level checks (exact data length and account count, signers,
//! writability, program IDs, PDA derivation, layout decoding) are not
//! modelled. Every semantic check is modelled in the normative order, with
//! every lamport movement on an indexed account ledger. Curve operations go
//! through [`SecpGroup`]; byte-level encoding rules (canonical scalars, SEC1
//! prefixes, `1 <= x < P`) are modelled exactly.

/// Escrow errors, implementation-defined `u32` codes from `0x7000` (`SECP-D4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SecpEscrowError {
    // ---- semantic errors (modelled) ----
    WindowGuard = 0x7000,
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
    DepositRejected,
    WithdrawalRejected,
    ForbiddenAlias,
    DestinationNotSystemOwned,
    FeeRecipientNotWritable,
    AdapterFlagForbidden,
    BadAssetTag,
    BadRefundKey,
    BadTerms,
    FeeBpsOutOfRange,
    // ---- account-level errors (on-chain processor only) ----
    InvalidInstructionData,
    WrongAccountCount,
    MissingSignature,
    AccountNotWritable,
    InvalidEscrowState,
    InvalidEscrowVault,
    WrongAuthority,
    WrongDeployerFeeRecipient,
    InvalidSystemProgram,
    InvalidPoolProgram,
    StateAlreadyExists,
    InvalidAccountState,
    VaultBalanceMismatch,
}

/// Constants (`ESCROW_SECP256K1.md` Section 3).
pub const MIN_CLAIM_WINDOW_S: i64 = 1_200;
pub const MIN_TARGET_REFUND_GAP_S: i64 = 86_400;
pub const SECRETLESS_REFUND_MARGIN_S: i64 = 3_600;
pub const RETENTION_S: i64 = 2_592_000;
pub const MAX_DEPLOYER_FEE_BPS: u16 = 200;
pub const MIN_T_TARGET_REFUND: i64 = 500_000_000;
pub const MAX_T_TARGET_REFUND: i64 = u32::MAX as i64;

/// `N`, big-endian.
pub const N_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
/// `P`, big-endian.
pub const P_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];

/// `1 <= u256_be(s) < N`.
pub fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    s != &[0u8; 32] && s < &N_BE
}

/// `1 <= u256_be(x) < P`.
pub fn x_is_canonical(x: &[u8; 32]) -> bool {
    x != &[0u8; 32] && x < &P_BE
}

/// SEC1 compressed encoding check: prefix `0x02`/`0x03` and `1 <= x < P`.
pub fn compressed_is_canonical(p: &[u8; 33]) -> bool {
    (p[0] == 2 || p[0] == 3) && x_is_canonical(&x_of(p))
}

/// `p[1..33]`.
pub fn x_of(p: &[u8; 33]) -> [u8; 32] {
    let mut x = [0u8; 32];
    x.copy_from_slice(&p[1..]);
    x
}

/// `asset_chain_tag`: a non-empty printable (`0x21..=0x7E`) prefix containing
/// `:`, then only `0x00` bytes.
pub fn asset_tag_is_valid(t: &[u8; 16]) -> bool {
    let len = t.iter().position(|&b| b == 0).unwrap_or(16);
    len > 0
        && t[..len].iter().all(|&b| (0x21..=0x7e).contains(&b))
        && t[..len].contains(&b':')
        && t[len..].iter().all(|&b| b == 0)
}

/// `floor(payout_amount * bps / 10_000)`.
pub fn deployer_fee(payout_amount: u64, bps: u16) -> u64 {
    ((payout_amount as u128 * bps as u128) / 10_000) as u64
}

/// The only curve operation the state machine needs: `u * G == U`, for a
/// canonical scalar `u` and a canonical SEC1 encoding `U`.
pub trait SecpGroup {
    fn mul_base_eq(&self, u: &[u8; 32], big: &[u8; 33]) -> bool;
}

/// `EscrowStateFull.status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Open = 0,
    Ready = 1,
    Claimed = 2,
    Refunded = 3,
    Cancelled = 5,
    Unfunded = 7,
}

impl Status {
    pub fn is_terminal(self) -> bool {
        matches!(self, Status::Claimed | Status::Refunded | Status::Cancelled)
    }
    pub fn is_live(self) -> bool {
        matches!(self, Status::Open | Status::Ready)
    }
}

/// `SwapTermsSecp256k1` (Section 4), decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms {
    pub asset_chain_tag: [u8; 16],
    pub alice_refund_auth: [u8; 32],
    pub bob_claim_auth: [u8; 32],
    pub u_a: [u8; 33],
    pub u_b: [u8; 33],
    pub bob_refund_xonly: [u8; 32],
    pub pad: [u8; 6],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub target_height_hint: u64,
    pub payout_amount: u64,
    pub claim_stipend: u64,
    pub target_amount: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t_target_refund: i64,
    pub claim_window: u32,
    pub target_min_conf: u32,
    pub target_network_id: [u8; 32],
    /// Opaque integrator (affiliate) identifier: bound in `terms_hash`, copied to both
    /// `EscrowState` layouts, never validated (`0` = no integrator).
    pub integrator_id: u32,
}

/// Amounts fixed by a successful [`validate_open`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenPlan {
    pub deployer_fee: u64,
    pub vault_required: u64,
}

/// Window guards (Section 4): `open_ts < t0 < t_ready_deadline`,
/// `claim_window >= 1_200`, `500_000_000 <= t_target_refund <= u32::MAX` and
/// `t_target_refund >= t_ready_deadline + claim_window + 86_400` (checked).
pub fn window_guards(open_ts: i64, t: &Terms) -> bool {
    let cw = t.claim_window as i64;
    let floor = match t.t_ready_deadline.checked_add(cw).and_then(|x| x.checked_add(MIN_TARGET_REFUND_GAP_S)) {
        Some(f) => f,
        None => return false,
    };
    open_ts < t.t0
        && t.t0 < t.t_ready_deadline
        && cw >= MIN_CLAIM_WINDOW_S
        && (MIN_T_TARGET_REFUND..=MAX_T_TARGET_REFUND).contains(&t.t_target_refund)
        && t.t_target_refund >= floor
}

/// Terms validation shared by `create_swap` and `open_swap_public`, in order:
/// fee bps, asset tag, `U_a`/`U_b` encodings, `U_a != +/- U_b`,
/// `bob_refund_xonly`, the remaining field rules, windows, payout rent,
/// stipend rent, `vault_required` overflow.
pub fn validate_open(t: &Terms, open_ts: i64, bps: u16, rent_min_0: u64) -> Result<OpenPlan, SecpEscrowError> {
    if bps > MAX_DEPLOYER_FEE_BPS {
        return Err(SecpEscrowError::FeeBpsOutOfRange);
    }
    if !asset_tag_is_valid(&t.asset_chain_tag) {
        return Err(SecpEscrowError::BadAssetTag);
    }
    if !compressed_is_canonical(&t.u_a) || !compressed_is_canonical(&t.u_b) {
        return Err(SecpEscrowError::BadPoint);
    }
    let (xa, xb) = (x_of(&t.u_a), x_of(&t.u_b));
    if xa == xb {
        return Err(SecpEscrowError::RogueKey);
    }
    if !x_is_canonical(&t.bob_refund_xonly) || t.bob_refund_xonly == xa || t.bob_refund_xonly == xb {
        return Err(SecpEscrowError::BadRefundKey);
    }
    if t.pad != [0; 6] || t.target_amount == 0 || t.target_min_conf == 0 || t.target_network_id == [0; 32] {
        return Err(SecpEscrowError::BadTerms);
    }
    if !window_guards(open_ts, t) {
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

/// Every account an escrow instruction can touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Acct {
    Vault = 0,
    State = 1,
    Payer = 2,
    AliceRefundAuth = 3,
    BobClaimAuth = 4,
    Wallet = 5,
    PoolVault = 6,
    DeployerFeeRecipient = 7,
    FeePayer = 8,
    Relayer = 9,
    Griefer = 10,
}

impl Acct {
    pub const ALL: [Acct; 11] = [
        Acct::Vault,
        Acct::State,
        Acct::Payer,
        Acct::AliceRefundAuth,
        Acct::BobClaimAuth,
        Acct::Wallet,
        Acct::PoolVault,
        Acct::DeployerFeeRecipient,
        Acct::FeePayer,
        Acct::Relayer,
        Acct::Griefer,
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
    pub fn transfer(&mut self, from: Acct, to: Acct, amount: u64) -> bool {
        if self.get(from) < amount {
            return false;
        }
        *self.at(from) -= amount;
        *self.at(to) += amount;
        true
    }
}

/// The pool side of `fund_swap_from_pool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolWithdrawal {
    pub accepted: bool,
    pub public_in: u64,
    pub public_out: u64,
    pub pool_fee: u64,
    pub pool_fee_recipient: Acct,
}

/// Accounts and options of a settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleAccounts {
    pub fee_payer: Acct,
    /// `DEPLOYER_FEE_RECIPIENT` equals `escrow_vault` or `escrow_state` (`ForbiddenAlias`).
    pub deployer_fee_recipient_is_escrow_pda: bool,
    pub deployer_fee_recipient_writable: bool,
    pub deployer_fee_recipient_unpayable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    Public {
        destination: Acct,
    },
    ToPool {
        deposit_accepted: bool,
        public_in: u64,
        public_out: u64,
        pool_fee: u64,
        pool_fee_recipient: Acct,
        has_adapter_data_hash: bool,
    },
}

/// The modelled escrow (`EscrowStateFull` plus existence and the settled view).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Escrow {
    pub exists: bool,
    pub settled: bool,
    pub status: Status,
    pub stipend_disbursed: bool,
    pub terms: Terms,
    pub deployer_fee: u64,
    pub t_claim_deadline: i64,
    pub revealed_secret: [u8; 32],
    pub settled_at: i64,
}

/// `EscrowStateSettled` (Section 5.2) recovery fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettledRecord {
    pub status: Status,
    pub stipend_disbursed: bool,
    pub settled_at: i64,
    pub target_height_hint: u64,
    pub alice_refund_auth: [u8; 32],
    pub bob_claim_auth: [u8; 32],
    pub terms_hash_source: Terms,
    pub bob_refund_xonly: [u8; 32],
    pub t_target_refund: i64,
    pub counterparty_u: [u8; 33],
    pub recovery_salt: [u8; 16],
    pub revealed_secret: [u8; 32],
    pub asset_chain_tag: [u8; 16],
    pub target_network_id: [u8; 32],
    pub integrator_id: u32,
}

impl Escrow {
    pub fn absent(t: Terms) -> Self {
        Escrow {
            exists: false,
            settled: false,
            status: Status::Unfunded,
            stipend_disbursed: false,
            terms: t,
            deployer_fee: 0,
            t_claim_deadline: 0,
            revealed_secret: [0; 32],
            settled_at: 0,
        }
    }

    pub fn vault_required(&self) -> u64 {
        self.terms.payout_amount.saturating_add(self.deployer_fee).saturating_add(self.terms.claim_stipend)
    }

    pub fn vault_floor_owed(&self) -> u64 {
        let stipend = if self.stipend_disbursed { 0 } else { self.terms.claim_stipend };
        self.terms.payout_amount.saturating_add(self.deployer_fee).saturating_add(stipend)
    }

    /// `SECP-D6`.
    pub fn winner_amount(&self) -> u64 {
        match self.status {
            Status::Claimed => self.terms.payout_amount,
            Status::Refunded | Status::Cancelled => self.vault_floor_owed(),
            _ => 0,
        }
    }

    pub fn can_set_ready(&self, now: i64) -> bool {
        self.status == Status::Open && now < self.terms.t_ready_deadline
    }
    pub fn can_claim(&self, now: i64) -> bool {
        self.status == Status::Ready && now < self.t_claim_deadline
    }
    pub fn can_refund_with_secret(&self, now: i64) -> bool {
        (self.status == Status::Open && now >= self.terms.t0)
            || (self.status == Status::Ready && now >= self.t_claim_deadline)
    }
    pub fn can_refund_secretless(&self, now: i64) -> bool {
        self.status.is_live() && now >= self.terms.t_target_refund.saturating_add(SECRETLESS_REFUND_MARGIN_S)
    }

    fn live_full(&self) -> Result<(), SecpEscrowError> {
        if !self.exists {
            return Err(SecpEscrowError::InvalidEscrowState);
        }
        if self.settled {
            return Err(SecpEscrowError::WrongStatus);
        }
        Ok(())
    }

    /// `create_swap` (`public = false`) and `open_swap_public` (`public = true`)
    /// on a non-existent state. Rent is modelled by `state_rent_min`.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        &mut self,
        public: bool,
        open_ts: i64,
        bps: u16,
        rent_min_0: u64,
        state_rent_min: u64,
        l: &mut Ledger,
    ) -> Result<(), SecpEscrowError> {
        if self.exists {
            if !public || self.settled || self.status != Status::Unfunded {
                return Err(SecpEscrowError::StateAlreadyExists);
            }
            // `SECP-D3`: fund the front-run `Unfunded` state before `t0`.
            if open_ts >= self.terms.t0 {
                return Err(SecpEscrowError::WindowClosed);
            }
            let needed = self.vault_required();
            let shortfall = state_rent_min.saturating_sub(l.get(Acct::State));
            if (l.get(Acct::Payer) as u128) < shortfall as u128 + needed as u128 {
                return Err(SecpEscrowError::PayerFunds);
            }
            assert!(l.transfer(Acct::Payer, Acct::State, shortfall));
            assert!(l.transfer(Acct::Payer, Acct::Vault, needed));
            self.status = Status::Open;
            return Ok(());
        }
        let plan = validate_open(&self.terms, open_ts, bps, rent_min_0)?;
        let shortfall = state_rent_min.saturating_sub(l.get(Acct::State));
        let needed = if public { shortfall as u128 + plan.vault_required as u128 } else { shortfall as u128 };
        if (l.get(Acct::Payer) as u128) < needed {
            return Err(SecpEscrowError::PayerFunds);
        }
        assert!(l.transfer(Acct::Payer, Acct::State, shortfall));
        self.exists = true;
        self.settled = false;
        self.status = Status::Unfunded;
        self.deployer_fee = plan.deployer_fee;
        self.stipend_disbursed = false;
        self.t_claim_deadline = 0;
        self.revealed_secret = [0; 32];
        self.settled_at = 0;
        if public {
            assert!(l.transfer(Acct::Payer, Acct::Vault, plan.vault_required));
            self.status = Status::Open;
        }
        Ok(())
    }

    /// `fund_swap_from_pool`: `Unfunded -> Open` while `now < t0`.
    pub fn fund_swap_from_pool(&mut self, now: i64, w: PoolWithdrawal, l: &mut Ledger) -> Result<(), SecpEscrowError> {
        self.live_full()?;
        if self.status != Status::Unfunded {
            return Err(SecpEscrowError::WrongStatus);
        }
        if now >= self.terms.t0 {
            return Err(SecpEscrowError::WindowClosed);
        }
        if w.pool_fee_recipient.is_escrow_pda() {
            return Err(SecpEscrowError::ForbiddenAlias);
        }
        if w.public_in != 0 || w.public_out == 0 {
            return Err(SecpEscrowError::WithdrawalRejected);
        }
        // Atomic: the CPI and the post-CPI check commit together or not at all.
        let mut tmp = *l;
        if !w.accepted
            || !tmp.transfer(Acct::PoolVault, Acct::Vault, w.public_out)
            || !tmp.transfer(Acct::PoolVault, w.pool_fee_recipient, w.pool_fee)
        {
            return Err(SecpEscrowError::WithdrawalRejected);
        }
        if tmp.get(Acct::Vault) < self.vault_required() {
            return Err(SecpEscrowError::Underfunded);
        }
        *l = tmp;
        self.status = Status::Open;
        Ok(())
    }

    /// `close_unfunded`: permissionless once `now >= t0` on `Unfunded`.
    pub fn close_unfunded(&mut self, now: i64, l: &mut Ledger) -> Result<(), SecpEscrowError> {
        self.live_full()?;
        if self.status != Status::Unfunded {
            return Err(SecpEscrowError::WrongStatus);
        }
        if now < self.terms.t0 {
            return Err(SecpEscrowError::WindowClosed);
        }
        let dust = l.get(Acct::Vault);
        assert!(l.transfer(Acct::Vault, Acct::AliceRefundAuth, dust));
        let rent = l.get(Acct::State);
        assert!(l.transfer(Acct::State, Acct::AliceRefundAuth, rent));
        self.exists = false;
        Ok(())
    }

    /// `set_ready`: `Open -> Ready` while `now < t_ready_deadline`; returns the
    /// stipend moved to `bob_claim_auth` (`SECP-D2` skip rule).
    pub fn set_ready(
        &mut self,
        now: i64,
        bob_unpayable: bool,
        bob_rent_min: u64,
        l: &mut Ledger,
    ) -> Result<u64, SecpEscrowError> {
        self.live_full()?;
        if !self.can_set_ready(now) {
            return Err(if self.status == Status::Open {
                SecpEscrowError::WindowClosed
            } else {
                SecpEscrowError::WrongStatus
            });
        }
        let tcd = now.checked_add(self.terms.claim_window as i64).ok_or(SecpEscrowError::Overflow)?;
        let stipend = self.terms.claim_stipend;
        let disburse = stipend > 0
            && !bob_unpayable
            && (l.get(Acct::BobClaimAuth) as u128) + (stipend as u128) >= bob_rent_min as u128;
        if disburse {
            assert!(l.transfer(Acct::Vault, Acct::BobClaimAuth, stipend), "vault >= vault_required");
        }
        self.t_claim_deadline = tcd;
        self.stipend_disbursed = disburse;
        self.status = Status::Ready;
        Ok(if disburse { stipend } else { 0 })
    }

    fn check_reveal<G: SecpGroup>(g: &G, s: &[u8; 32], big: &[u8; 33]) -> Result<(), SecpEscrowError> {
        if !scalar_is_canonical(s) {
            return Err(SecpEscrowError::BadScalar);
        }
        if !g.mul_base_eq(s, big) {
            return Err(SecpEscrowError::ScalarMismatch);
        }
        Ok(())
    }

    /// `claim(u_b)`: `Ready -> Claimed` while `now < t_claim_deadline`. There is
    /// deliberately no `LastRestartSlot` gate: a cluster restart that rolls back
    /// an unfinalized `claim` must never block Bob's re-claim.
    pub fn claim<G: SecpGroup>(&mut self, g: &G, now: i64, u_b: &[u8; 32]) -> Result<(), SecpEscrowError> {
        self.live_full()?;
        if !self.can_claim(now) {
            return Err(if self.status == Status::Ready {
                SecpEscrowError::WindowClosed
            } else {
                SecpEscrowError::WrongStatus
            });
        }
        Self::check_reveal(g, u_b, &self.terms.u_b)?;
        self.revealed_secret = *u_b;
        self.status = Status::Claimed;
        Ok(())
    }

    /// `refund(u_a)` (33-byte form) or the secretless 1-byte form (`u_a = None`).
    pub fn refund<G: SecpGroup>(&mut self, g: &G, now: i64, u_a: Option<&[u8; 32]>) -> Result<(), SecpEscrowError> {
        self.live_full()?;
        match u_a {
            Some(u_a) => {
                if !self.can_refund_with_secret(now) {
                    return Err(if self.status.is_live() {
                        SecpEscrowError::WindowClosed
                    } else {
                        SecpEscrowError::WrongStatus
                    });
                }
                Self::check_reveal(g, u_a, &self.terms.u_a)?;
                self.revealed_secret = *u_a;
            }
            None => {
                if !self.can_refund_secretless(now) {
                    return Err(if self.status.is_live() {
                        SecpEscrowError::WindowClosed
                    } else {
                        SecpEscrowError::WrongStatus
                    });
                }
                self.revealed_secret = [0; 32];
            }
        }
        self.status = Status::Refunded;
        Ok(())
    }

    /// `cancel_mutual`: `Open|Ready -> Cancelled` (`SECP-D10`: no time bound).
    pub fn cancel_mutual(&mut self) -> Result<(), SecpEscrowError> {
        self.live_full()?;
        if !self.status.is_live() {
            return Err(SecpEscrowError::WrongStatus);
        }
        self.status = Status::Cancelled;
        Ok(())
    }

    /// `settle_public` / `settle_to_pool`. Check order: already settled, terminal
    /// status, `fee_payer` alias, fee recipient writability, route checks.
    /// Flows on live balances: winner, deployer fee (`Claimed` only), sweep.
    pub fn settle(
        &mut self,
        now: i64,
        how: Settlement,
        acc: SettleAccounts,
        dfr_rent_min: u64,
        l: &mut Ledger,
    ) -> Result<(), SecpEscrowError> {
        if !self.exists {
            return Err(SecpEscrowError::InvalidEscrowState);
        }
        if self.settled {
            return Err(SecpEscrowError::AlreadySettled);
        }
        if !self.status.is_terminal() {
            return Err(SecpEscrowError::WrongStatus);
        }
        if acc.fee_payer.is_escrow_pda() || acc.deployer_fee_recipient_is_escrow_pda {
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
        match how {
            Settlement::Public { destination } => {
                if destination.is_escrow_pda() {
                    return Err(SecpEscrowError::ForbiddenAlias);
                }
                if !destination.is_system_owned() {
                    return Err(SecpEscrowError::DestinationNotSystemOwned);
                }
                assert!(l.transfer(Acct::Vault, destination, win), "vault >= owed");
            }
            Settlement::ToPool {
                deposit_accepted,
                public_in,
                public_out,
                pool_fee,
                pool_fee_recipient,
                has_adapter_data_hash,
            } => {
                if has_adapter_data_hash {
                    return Err(SecpEscrowError::AdapterFlagForbidden);
                }
                if pool_fee_recipient.is_escrow_pda() {
                    return Err(SecpEscrowError::ForbiddenAlias);
                }
                if public_in != win || public_out != 0 {
                    return Err(SecpEscrowError::DepositRejected);
                }
                if !deposit_accepted || pool_fee > win {
                    return Err(SecpEscrowError::DepositRejected);
                }
                assert!(l.transfer(Acct::Vault, Acct::PoolVault, win), "vault >= owed");
                assert!(l.transfer(Acct::PoolVault, pool_fee_recipient, pool_fee));
            }
        }
        if self.status == Status::Claimed
            && self.deployer_fee > 0
            && !acc.deployer_fee_recipient_unpayable
            && (l.get(Acct::DeployerFeeRecipient) as u128) + (self.deployer_fee as u128) >= dfr_rent_min as u128
        {
            assert!(l.transfer(Acct::Vault, Acct::DeployerFeeRecipient, self.deployer_fee), "vault >= owed");
        }
        let residue = l.get(Acct::Vault);
        assert!(l.transfer(Acct::Vault, acc.fee_payer, residue));
        // `SECP-D1`: the shrink keeps the excess state rent in `escrow_state`.
        self.settled = true;
        self.settled_at = now;
        Ok(())
    }

    /// The settled layout (Section 5.2), `SECP-D12` included.
    pub fn settled_record(&self) -> Option<SettledRecord> {
        if !self.exists || !self.settled {
            return None;
        }
        let t = &self.terms;
        let (counterparty_u, recovery_salt) = match self.status {
            Status::Claimed => (t.u_b, t.alice_salt),
            _ => (t.u_a, t.bob_salt),
        };
        Some(SettledRecord {
            status: self.status,
            stipend_disbursed: self.stipend_disbursed,
            settled_at: self.settled_at,
            target_height_hint: t.target_height_hint,
            alice_refund_auth: t.alice_refund_auth,
            bob_claim_auth: t.bob_claim_auth,
            terms_hash_source: *t,
            bob_refund_xonly: t.bob_refund_xonly,
            t_target_refund: t.t_target_refund,
            counterparty_u,
            recovery_salt,
            revealed_secret: self.revealed_secret,
            asset_chain_tag: t.asset_chain_tag,
            target_network_id: t.target_network_id,
            integrator_id: t.integrator_id,
        })
    }

    /// `close_settled_state`: after `settled_at + RETENTION_S`, or with both signatures.
    pub fn close_settled(&mut self, now: i64, both_signed: bool, l: &mut Ledger) -> Result<(), SecpEscrowError> {
        if !self.exists {
            return Err(SecpEscrowError::InvalidEscrowState);
        }
        if !self.settled {
            return Err(SecpEscrowError::NotSettled);
        }
        if !(both_signed || now as i128 >= self.settled_at as i128 + RETENTION_S as i128) {
            return Err(SecpEscrowError::RetentionActive);
        }
        let rent = l.get(Acct::State);
        assert!(l.transfer(Acct::State, Acct::AliceRefundAuth, rent));
        self.exists = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Toy group: `U = [0x02, u]` (a canonical encoding whenever `1 <= u < P`).
    pub struct Toy;
    impl SecpGroup for Toy {
        fn mul_base_eq(&self, u: &[u8; 32], big: &[u8; 33]) -> bool {
            big[0] == 2 && &big[1..] == u
        }
    }
    fn pt(b: u8) -> [u8; 33] {
        let mut p = [0u8; 33];
        p[0] = 2;
        p[32] = b;
        p
    }
    fn sc(b: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[31] = b;
        s
    }
    const RENT0: u64 = 890_880;
    const T0: i64 = 1_800_000_000;

    pub fn terms() -> Terms {
        let mut tag = [0u8; 16];
        tag[..12].copy_from_slice(b"litecoin:LTC");
        Terms {
            asset_chain_tag: tag,
            alice_refund_auth: [0xa1; 32],
            bob_claim_auth: [0xb0; 32],
            u_a: pt(7),
            u_b: pt(9),
            bob_refund_xonly: sc(11),
            pad: [0; 6],
            alice_salt: [0xaa; 16],
            bob_salt: [0xbb; 16],
            target_height_hint: 2_800_000,
            payout_amount: 2_000_000_000,
            claim_stipend: 1_000_000,
            target_amount: 50_000_000,
            t0: T0,
            t_ready_deadline: T0 + 3_600,
            t_target_refund: T0 + 3_600 + 1_800 + 86_400,
            claim_window: 1_800,
            target_min_conf: 3,
            target_network_id: [0x4c; 32],
            integrator_id: 0,
        }
    }

    fn opened(l: &mut Ledger) -> Escrow {
        let mut e = Escrow::absent(terms());
        e.open(true, T0 - 10, 200, RENT0, 4_000_000, l).unwrap();
        e
    }

    #[test]
    fn happy_path_claim_pays_fee_and_keeps_state_rent() {
        let mut l = Ledger::default().with(Acct::Payer, 10_000_000_000).with(Acct::DeployerFeeRecipient, RENT0);
        let total = l.total();
        let mut e = opened(&mut l);
        assert_eq!(l.get(Acct::Vault), 2_000_000_000 + 40_000_000 + 1_000_000);
        assert_eq!(e.set_ready(T0 + 1, false, RENT0, &mut l), Ok(1_000_000));
        assert_eq!(e.claim(&Toy, e.t_claim_deadline, &sc(9)), Err(SecpEscrowError::WindowClosed));
        assert_eq!(e.claim(&Toy, T0 + 2, &sc(8)), Err(SecpEscrowError::ScalarMismatch));
        assert_eq!(e.claim(&Toy, T0 + 2, &N_BE), Err(SecpEscrowError::BadScalar));
        e.claim(&Toy, T0 + 2, &sc(9)).unwrap();
        // DEPLOYER_FEE_RECIPIENT aliasing an escrow PDA is rejected atomically.
        let snapshot = (e, l);
        assert_eq!(
            e.settle(
                T0 + 5,
                Settlement::Public { destination: Acct::BobClaimAuth },
                SettleAccounts {
                    fee_payer: Acct::FeePayer,
                    deployer_fee_recipient_is_escrow_pda: true,
                    deployer_fee_recipient_writable: true,
                    deployer_fee_recipient_unpayable: false,
                },
                RENT0,
                &mut l,
            ),
            Err(SecpEscrowError::ForbiddenAlias)
        );
        assert_eq!((e, l), snapshot);
        e.settle(
            T0 + 5,
            Settlement::Public { destination: Acct::BobClaimAuth },
            SettleAccounts {
                fee_payer: Acct::FeePayer,
                deployer_fee_recipient_is_escrow_pda: false,
                deployer_fee_recipient_writable: true,
                deployer_fee_recipient_unpayable: false,
            },
            RENT0,
            &mut l,
        )
        .unwrap();
        assert_eq!(l.get(Acct::Vault), 0);
        assert_eq!(l.get(Acct::DeployerFeeRecipient), RENT0 + 40_000_000);
        assert_eq!(l.get(Acct::BobClaimAuth), 2_001_000_000);
        assert_eq!(l.get(Acct::State), 4_000_000);
        let r = e.settled_record().unwrap();
        assert_eq!(r.counterparty_u, pt(9));
        assert_eq!(r.recovery_salt, [0xaa; 16]);
        assert_eq!(r.revealed_secret, sc(9));
        assert_eq!(e.close_settled(T0 + 5 + RETENTION_S - 1, false, &mut l), Err(SecpEscrowError::RetentionActive));
        e.close_settled(T0 + 5 + RETENTION_S, false, &mut l).unwrap();
        assert_eq!(l.get(Acct::AliceRefundAuth), 4_000_000);
        assert_eq!(l.total(), total);
    }

    #[test]
    fn disjoint_claim_and_refund_windows() {
        let mut l = Ledger::default().with(Acct::Payer, 10_000_000_000);
        let mut e = opened(&mut l);
        e.set_ready(T0 + 1, false, RENT0, &mut l).unwrap();
        let tcd = e.t_claim_deadline;
        let mut c = e;
        assert!(c.claim(&Toy, tcd - 1, &sc(9)).is_ok());
        assert_eq!(e.refund(&Toy, tcd - 1, Some(&sc(7))), Err(SecpEscrowError::WindowClosed));
        let mut c = e;
        assert_eq!(c.claim(&Toy, tcd, &sc(9)), Err(SecpEscrowError::WindowClosed));
        e.refund(&Toy, tcd, Some(&sc(7))).unwrap();
        assert_eq!(e.revealed_secret, sc(7));
    }

    #[test]
    fn secretless_refund_after_cltv_margin() {
        let mut l = Ledger::default().with(Acct::Payer, 10_000_000_000);
        let mut e = opened(&mut l);
        let t = e.terms.t_target_refund + SECRETLESS_REFUND_MARGIN_S;
        assert_eq!(e.refund(&Toy, t - 1, None), Err(SecpEscrowError::WindowClosed));
        e.refund(&Toy, t, None).unwrap();
        assert_eq!(e.revealed_secret, [0; 32]);
        assert_eq!(e.status, Status::Refunded);
    }

    #[test]
    fn terms_validation_order() {
        let ok = terms();
        let v = |t: Terms| validate_open(&t, T0 - 1, 5, RENT0);
        assert!(v(ok).is_ok());
        let mut t = ok;
        t.asset_chain_tag = *b"litecoinLTC\0\0\0\0\0";
        assert_eq!(v(t), Err(SecpEscrowError::BadAssetTag));
        let mut t = ok;
        t.asset_chain_tag[13] = b'x';
        assert_eq!(v(t), Err(SecpEscrowError::BadAssetTag));
        let mut t = ok;
        t.u_a[0] = 4;
        assert_eq!(v(t), Err(SecpEscrowError::BadPoint));
        let mut t = ok;
        t.u_b = t.u_a;
        t.u_b[0] = 3;
        assert_eq!(v(t), Err(SecpEscrowError::RogueKey));
        let mut t = ok;
        t.bob_refund_xonly = x_of(&t.u_b);
        assert_eq!(v(t), Err(SecpEscrowError::BadRefundKey));
        let mut t = ok;
        t.bob_refund_xonly = P_BE;
        assert_eq!(v(t), Err(SecpEscrowError::BadRefundKey));
        let mut t = ok;
        t.target_network_id = [0; 32];
        assert_eq!(v(t), Err(SecpEscrowError::BadTerms));
        let mut t = ok;
        t.t_target_refund -= 1;
        assert_eq!(v(t), Err(SecpEscrowError::WindowGuard));
        let mut t = ok;
        t.t_target_refund = MAX_T_TARGET_REFUND + 1;
        assert_eq!(v(t), Err(SecpEscrowError::WindowGuard));
        let mut t = ok;
        t.t_ready_deadline = t.t0;
        assert_eq!(v(t), Err(SecpEscrowError::WindowGuard));
        let mut t = ok;
        t.payout_amount = RENT0 - 1;
        assert_eq!(v(t), Err(SecpEscrowError::PayoutBelowRent));
        let mut t = ok;
        t.claim_stipend = RENT0 - 1;
        assert_eq!(v(t), Err(SecpEscrowError::StipendBelowRent));
        let mut t = ok;
        t.payout_amount = u64::MAX;
        assert_eq!(v(t), Err(SecpEscrowError::Overflow));
    }
}
