// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `parnote-bond` state machine (`BOND.md` Section 7), 1-for-1 with the
//! reference model `spec/ref-state-machine-pex/src/bond.rs`.
//!
//! This module has no syscall and never touches an `AccountView`; it reaches
//! the runtime only through [`WithdrawLedger`] (the withdrawal lamport flows),
//! so the Kani harnesses can model it. Account-level checks (data length,
//! account count, signers, writability, program IDs, PDA derivation, layout
//! decoding) are done by the `processor` before these functions run.
//!
//! | Reference model (`bond.rs`) | This module |
//! | :--- | :--- |
//! | `validate_create`, `check_onion`, `fund_cpi_flags`, `deployer_fee` | same names |
//! | `Bond::create` | [`validate_create`], the alias check, [`create_top_up`], [`BondState::new_unfunded`] |
//! | `Bond::fund` | [`BondState::fund_check`] (pre-CPI) and [`BondState::fund_finish`] (post-CPI delta) |
//! | `Bond::close_unfunded` | [`BondState::close_unfunded_check`]; the sweep and close are lamport glue |
//! | `Bond::update_descriptor`, `rotate_hot_key`, `request_unlock`, `cancel_unlock` | same names on [`BondState`] |
//! | `Bond::withdraw` | [`BondState::withdraw_check`] then [`BondState::withdraw_flows`] |

use crate::{
    cluster::{UNBONDING_DELAY_SLOTS, bond_amount_ok},
    constants::{MAX_DEPLOYER_FEE_BPS, SALT_LEN},
    error::BondError,
};
use parnote_cpi::{FLAG_BIND_FEE_RECIPIENT, FLAG_HAS_ADAPTER_DATA_HASH, FLAGS_DEFINED};

/// `BondState.state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BondStatus {
    /// Created, not funded.
    Unfunded = 0,
    /// Funded from the pool; advertised to discovery clients.
    Active = 1,
    /// `request_unlock` executed; withdrawable after `UNBONDING_DELAY_SLOTS`.
    Unlocking = 2,
}

impl BondStatus {
    /// Decodes `0..=2`.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(BondStatus::Unfunded),
            1 => Some(BondStatus::Active),
            2 => Some(BondStatus::Unlocking),
            _ => None,
        }
    }
}

/// `floor(bonded_lamports * bps / 10_000)` (`BOND.md` Section 4), in `u128`.
#[inline]
pub const fn deployer_fee(bonded_lamports: u64, bps: u16) -> u64 {
    ((bonded_lamports as u128 * bps as u128) / 10_000) as u64
}

/// The `transact` flags of the `fund_bond_from_pool` CPI: the caller's bit 0
/// only, plus `FLAG_HAS_ADAPTER_DATA_HASH`.
#[inline]
pub const fn fund_cpi_flags(caller_flags: u8) -> u8 {
    (caller_flags & FLAG_BIND_FEE_RECIPIENT) | FLAG_HAS_ADAPTER_DATA_HASH
}

/// `onion_v3_pubkey != 0`.
#[inline]
pub fn check_onion(onion: &[u8; 32]) -> Result<(), BondError> {
    if onion == &[0u8; 32] { Err(BondError::InvalidOnionPubkey) } else { Ok(()) }
}

/// Semantic checks of `create_bond` (`BOND.md` Section 7.1, `BOND-D9`), in
/// order: bond amount (floor, rounding step), `cold != hot`, onion. Every
/// `u64` `supported_assets_bitmask` is accepted: `0` is the discovery
/// soft-pause and bits `7..=63` are forward-compatible future assets.
pub fn validate_create(
    bonded_lamports: u64,
    cold: &[u8; 32],
    hot: &[u8; 32],
    onion: &[u8; 32],
    _assets: u64,
) -> Result<(), BondError> {
    if !bond_amount_ok(bonded_lamports) {
        return Err(BondError::InvalidBondAmount);
    }
    if cold == hot {
        return Err(BondError::InvalidAuthority);
    }
    check_onion(onion)
}

/// Griefing-immune creation: `fee_payer` funds only the rent shortfall of
/// `bond_pda` (`0` for an over-funded PDA).
#[inline]
pub const fn create_top_up(rent_min_state: u64, bond_lamports: u64) -> u64 {
    rent_min_state.saturating_sub(bond_lamports)
}

/// The decoded 168-byte `BondState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BondState {
    /// `state`.
    pub state: BondStatus,
    /// `bonded_lamports` (`>= MIN_BOND_LAMPORTS`, a multiple of it).
    pub bonded_lamports: u64,
    /// Canonical bump of `bond_pda`.
    pub bond_bump: u8,
    /// Canonical bump of `vault_pda`.
    pub vault_bump: u8,
    /// `cold_authority`.
    pub cold_authority: [u8; 32],
    /// `hot_pubkey`.
    pub hot_pubkey: [u8; 32],
    /// `onion_v3_pubkey`.
    pub onion_v3_pubkey: [u8; 32],
    /// `supported_assets_bitmask`.
    pub supported_assets_bitmask: u64,
    /// `descriptor_rev` (starts at `1`).
    pub descriptor_rev: u64,
    /// `funded_slot`.
    pub funded_slot: u64,
    /// `unlock_requested_slot`.
    pub unlock_requested_slot: u64,
    /// `salt`.
    pub salt: [u8; SALT_LEN],
    /// `descriptor_updated_slot` (`0` until the first setter, `BOND-D3`).
    pub descriptor_updated_slot: u64,
}

/// The pool side of `fund_bond_from_pool` as checked before the CPI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundRequest {
    /// The pool `fee_recipient` equals `bond_pda` or `vault_pda`.
    pub fee_recipient_is_bond_pda: bool,
    /// The caller's `transact.flags`.
    pub flags: u8,
    /// `transact.public_in` (MUST be `0`).
    pub public_in: u64,
    /// `transact.public_out` (MUST equal `bonded_lamports`).
    pub public_out: u64,
}

/// How a withdrawal leaves the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawRoute {
    /// `withdraw_public`.
    Public {
        /// `exit_recipient` equals `bond_pda` or `vault_pda`.
        exit_recipient_is_bond_pda: bool,
    },
    /// `withdraw_to_pool`.
    ToPool {
        /// The pool `fee_recipient` equals `bond_pda` or `vault_pda`.
        fee_recipient_is_bond_pda: bool,
        /// `transact.flags`.
        flags: u8,
        /// `transact.public_in` (MUST be `bonded_lamports - fee`).
        public_in: u64,
        /// `transact.public_out` (MUST be `0`).
        public_out: u64,
    },
}

/// Account facts of a withdrawal (`BOND.md` Sections 4, 7.8, 7.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawChecks {
    /// The account passed equals the compile-time `DEPLOYER_FEE_RECIPIENT`.
    pub deployer_fee_recipient_matches: bool,
    /// `deployer_fee_recipient` equals `bond_pda` or `vault_pda`.
    pub deployer_fee_recipient_is_bond_pda: bool,
    /// `deployer_fee_recipient` was passed writable.
    pub deployer_fee_recipient_writable: bool,
    /// `deployer_fee_recipient` is executable or not System-owned.
    pub deployer_fee_recipient_unpayable: bool,
    /// `rent_recipient` equals `bond_pda` or `vault_pda`.
    pub rent_recipient_is_bond_pda: bool,
    /// The route.
    pub route: WithdrawRoute,
}

/// The live-balance lamport flows of a withdrawal.
pub trait WithdrawLedger {
    /// The error of a failed flow (aborts the whole instruction).
    type Error: From<BondError>;
    /// Live lamports of `deployer_fee_recipient`.
    fn deployer_fee_recipient_lamports(&self) -> u64;
    /// Step 1: `fee` from the vault to `deployer_fee_recipient`.
    fn pay_deployer_fee(&mut self, amount: u64) -> Result<(), Self::Error>;
    /// Step 2 (`withdraw_to_pool` only): the `transact` deposit of `public_in` from the vault.
    fn deposit_to_pool(&mut self, public_in: u64) -> Result<(), Self::Error>;
    /// Live lamports of `vault_pda`.
    fn vault_lamports(&self) -> u64;
    /// Step 3: the entire remaining vault balance to `exit_recipient` (public) or `rent_recipient` (to pool).
    fn sweep(&mut self, amount: u64) -> Result<(), Self::Error>;
}

/// What [`BondState::withdraw_flows`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawOutcome {
    /// The deployer fee was paid (`fee > 0`, payable, rent-exempt after the credit).
    pub fee_paid: bool,
    /// Lamports moved by the final sweep.
    pub swept: u64,
}

impl BondState {
    /// The state written by `create_bond`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_unfunded(
        bonded_lamports: u64,
        bond_bump: u8,
        vault_bump: u8,
        cold_authority: &[u8; 32],
        hot_pubkey: &[u8; 32],
        onion_v3_pubkey: &[u8; 32],
        supported_assets_bitmask: u64,
        salt: &[u8; SALT_LEN],
    ) -> Self {
        BondState {
            state: BondStatus::Unfunded,
            bonded_lamports,
            bond_bump,
            vault_bump,
            cold_authority: *cold_authority,
            hot_pubkey: *hot_pubkey,
            onion_v3_pubkey: *onion_v3_pubkey,
            supported_assets_bitmask,
            descriptor_rev: 1,
            funded_slot: 0,
            unlock_requested_slot: 0,
            salt: *salt,
            descriptor_updated_slot: 0,
        }
    }

    /// The deployer fee of this bond at `bps`.
    #[inline]
    pub fn fee(&self, bps: u16) -> u64 {
        deployer_fee(self.bonded_lamports, bps)
    }

    /// `fund_bond_from_pool` before the CPI, in order: state, `fee_recipient`
    /// alias, reserved flag bits, `public_in == 0`, `public_out == bonded_lamports`.
    pub fn fund_check(&self, req: &FundRequest) -> Result<(), BondError> {
        if self.state != BondStatus::Unfunded {
            return Err(BondError::InvalidState);
        }
        if req.fee_recipient_is_bond_pda {
            return Err(BondError::AliasedRecipient);
        }
        if req.flags & !FLAGS_DEFINED != 0 || req.public_in != 0 || req.public_out != self.bonded_lamports {
            return Err(BondError::InvalidTransactArgs);
        }
        Ok(())
    }

    /// `fund_bond_from_pool` after the CPI: the vault grew by exactly
    /// `bonded_lamports` (`None` if it shrank), then `Unfunded -> Active`.
    /// The status is re-checked (defence in depth).
    pub fn fund_finish(&mut self, vault_delta: Option<u64>, slot: u64) -> Result<(), BondError> {
        if self.state != BondStatus::Unfunded {
            return Err(BondError::InvalidState);
        }
        if vault_delta != Some(self.bonded_lamports) {
            return Err(BondError::VaultBalanceMismatch);
        }
        self.state = BondStatus::Active;
        self.funded_slot = slot;
        self.descriptor_updated_slot = slot;
        Ok(())
    }

    /// `close_unfunded`, in order: state, cold authority, `rent_recipient` alias.
    pub fn close_unfunded_check(&self, cold_matches: bool, rent_recipient_is_bond_pda: bool) -> Result<(), BondError> {
        if self.state != BondStatus::Unfunded {
            return Err(BondError::InvalidState);
        }
        if !cold_matches {
            return Err(BondError::InvalidAuthority);
        }
        if rent_recipient_is_bond_pda {
            return Err(BondError::AliasedRecipient);
        }
        Ok(())
    }

    /// `update_descriptor`, in order: state, authority (hot or cold), onion, revision.
    /// Every `u64` `assets` is accepted (`0` is the discovery soft-pause);
    /// `state` and `funded_slot` are never changed, so an `Active` bond stays
    /// `Active` (bond SOL still locked under `unbonding_delay`) across
    /// `0 <-> non-zero` updates.
    pub fn update_descriptor(
        &mut self,
        slot: u64,
        authority: &[u8; 32],
        onion: &[u8; 32],
        assets: u64,
    ) -> Result<(), BondError> {
        if self.state == BondStatus::Unlocking {
            return Err(BondError::InvalidState);
        }
        if authority != &self.hot_pubkey && authority != &self.cold_authority {
            return Err(BondError::InvalidAuthority);
        }
        check_onion(onion)?;
        let rev = self.descriptor_rev.checked_add(1).ok_or(BondError::ArithmeticOverflow)?;
        self.onion_v3_pubkey = *onion;
        self.supported_assets_bitmask = assets;
        self.descriptor_rev = rev;
        self.descriptor_updated_slot = slot;
        Ok(())
    }

    /// `rotate_hot_key`, in order: state, cold authority, `new_hot != cold`, `new_hot != old_hot`, revision.
    pub fn rotate_hot_key(&mut self, slot: u64, cold_matches: bool, new_hot: &[u8; 32]) -> Result<(), BondError> {
        if self.state == BondStatus::Unlocking {
            return Err(BondError::InvalidState);
        }
        if !cold_matches || new_hot == &self.cold_authority || new_hot == &self.hot_pubkey {
            return Err(BondError::InvalidAuthority);
        }
        let rev = self.descriptor_rev.checked_add(1).ok_or(BondError::ArithmeticOverflow)?;
        self.hot_pubkey = *new_hot;
        self.descriptor_rev = rev;
        self.descriptor_updated_slot = slot;
        Ok(())
    }

    /// `request_unlock`: `Active -> Unlocking`.
    pub fn request_unlock(&mut self, slot: u64, cold_matches: bool) -> Result<(), BondError> {
        if self.state != BondStatus::Active {
            return Err(BondError::InvalidState);
        }
        if !cold_matches {
            return Err(BondError::InvalidAuthority);
        }
        self.state = BondStatus::Unlocking;
        self.unlock_requested_slot = slot;
        Ok(())
    }

    /// `cancel_unlock`: `Unlocking -> Active`, `funded_slot = slot`.
    pub fn cancel_unlock(&mut self, slot: u64, cold_matches: bool) -> Result<(), BondError> {
        if self.state != BondStatus::Unlocking {
            return Err(BondError::InvalidState);
        }
        if !cold_matches {
            return Err(BondError::InvalidAuthority);
        }
        self.state = BondStatus::Active;
        self.unlock_requested_slot = 0;
        self.funded_slot = slot;
        Ok(())
    }

    /// `withdraw_public` / `withdraw_to_pool` checks, in order: state, cold
    /// authority, unbonding delay, `deployer_fee_recipient` identity, aliasing
    /// (`exit_recipient` or pool `fee_recipient`, `rent_recipient`,
    /// `deployer_fee_recipient`), `deployer_fee_recipient` writability, then (to
    /// pool) the `transact` arguments. Returns the fee owed at `bps`.
    pub fn withdraw_check(
        &self,
        slot: u64,
        cold_matches: bool,
        bps: u16,
        c: &WithdrawChecks,
    ) -> Result<u64, BondError> {
        if self.state != BondStatus::Unlocking {
            return Err(BondError::InvalidState);
        }
        if !cold_matches {
            return Err(BondError::InvalidAuthority);
        }
        if slot < self.unlock_requested_slot.saturating_add(UNBONDING_DELAY_SLOTS) {
            return Err(BondError::UnbondingNotElapsed);
        }
        if !c.deployer_fee_recipient_matches {
            return Err(BondError::InvalidAuthority);
        }
        let first_is_pda = match c.route {
            WithdrawRoute::Public { exit_recipient_is_bond_pda } => exit_recipient_is_bond_pda,
            WithdrawRoute::ToPool { fee_recipient_is_bond_pda, .. } => fee_recipient_is_bond_pda,
        };
        if first_is_pda || c.rent_recipient_is_bond_pda || c.deployer_fee_recipient_is_bond_pda {
            return Err(BondError::AliasedRecipient);
        }
        if bps > MAX_DEPLOYER_FEE_BPS {
            return Err(BondError::ArithmeticOverflow);
        }
        let bonded = self.bonded_lamports;
        let fee = deployer_fee(bonded, bps);
        if fee > 0 && !c.deployer_fee_recipient_unpayable && !c.deployer_fee_recipient_writable {
            return Err(BondError::AccountNotWritable);
        }
        if let WithdrawRoute::ToPool { flags, public_in, public_out, .. } = c.route
            && (flags & FLAG_HAS_ADAPTER_DATA_HASH != 0
                || flags & !FLAGS_DEFINED != 0
                || public_in != bonded - fee
                || public_out != 0)
        {
            return Err(BondError::InvalidTransactArgs);
        }
        Ok(fee)
    }

    /// The withdrawal flows on live balances: (1) the deployer fee iff
    /// `fee > 0`, payable, and `dfr.lamports() + fee >= dfr_rent_min`; (2) the
    /// pool deposit (`withdraw_to_pool`); (3) the entire remaining vault balance
    /// to `exit_recipient` or `rent_recipient`.
    pub fn withdraw_flows<L: WithdrawLedger>(
        &self,
        ledger: &mut L,
        fee: u64,
        dfr_unpayable: bool,
        dfr_rent_min: u64,
        deposit: Option<u64>,
    ) -> Result<WithdrawOutcome, L::Error> {
        let fee_paid = fee > 0
            && !dfr_unpayable
            && (ledger.deployer_fee_recipient_lamports() as u128) + (fee as u128) >= dfr_rent_min as u128;
        if fee_paid {
            ledger.pay_deployer_fee(fee)?;
        }
        if let Some(public_in) = deposit {
            ledger.deposit_to_pool(public_in)?;
        }
        let swept = ledger.vault_lamports();
        if swept > 0 {
            ledger.sweep(swept)?;
        }
        Ok(WithdrawOutcome { fee_paid, swept })
    }
}
