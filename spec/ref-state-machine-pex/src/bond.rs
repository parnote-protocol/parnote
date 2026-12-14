// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reference model of `parnote-bond` (`spec/BOND.md`).
//!
//! Account-level checks that the on-chain processor performs before any
//! semantic check (exact data length, exact account count, signers,
//! writability, program IDs, PDA derivation, `BondState` decoding) are not
//! modelled; a transition here receives their outcome as typed inputs
//! (`AccountId` choices and `bool` facts). Every semantic check is modelled,
//! in the normative order, together with every lamport movement.

/// Bond errors (`BOND.md` Section 8), `u32` codes `0x1000..=0x1012`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum BondError {
    InvalidInstructionData = 0x1000,
    WrongAccountCount = 0x1001,
    MissingSigner = 0x1002,
    AccountNotWritable = 0x1003,
    InvalidSystemProgram = 0x1004,
    InvalidPoolProgram = 0x1005,
    InvalidPda = 0x1006,
    InvalidOwner = 0x1007,
    AccountAlreadyInitialized = 0x1008,
    InvalidState = 0x1009,
    InvalidBondAmount = 0x100A,
    InvalidAuthority = 0x100B,
    InvalidOnionPubkey = 0x100C,
    /// Reserved: never returned since v2.3 (`0` is the discovery soft-pause).
    InvalidAssetsBitmask = 0x100D,
    AliasedRecipient = 0x100E,
    InvalidTransactArgs = 0x100F,
    VaultBalanceMismatch = 0x1010,
    UnbondingNotElapsed = 0x1011,
    ArithmeticOverflow = 0x1012,
}

/// `BondState.state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BondStatus {
    Unfunded = 0,
    Active = 1,
    Unlocking = 2,
}

/// Initially assigned supported-asset bits `0..=6` (`ZPH, ZSD, ZRS, ZYS, XMR, LTC, BTC`).
/// Bits `7..=63` are permitted on chain for forward-compatible future assets.
pub const ASSETS_DEFINED: u64 = 0x7f;
/// `transact` `flags` bit 0.
pub const FLAG_BIND_FEE_RECIPIENT: u8 = 0x01;
/// `transact` `flags` bit 1.
pub const FLAG_HAS_ADAPTER_DATA_HASH: u8 = 0x02;
/// All defined `transact` flag bits.
pub const FLAGS_DEFINED: u8 = 0x03;
/// `BondState` length.
pub const BOND_STATE_LEN: usize = 168;

/// Cluster parameters (`BOND.md` Section 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cluster {
    /// `MIN_BOND_LAMPORTS`: the floor and the rounding step of `bonded_lamports`.
    pub min_bond_lamports: u64,
    pub unbonding_delay_slots: u64,
}

/// The `devnet` cluster.
pub const DEVNET: Cluster = Cluster { min_bond_lamports: 50_000_000, unbonding_delay_slots: 600 };
/// The `mainnet` cluster (TBD pre-audit).
pub const MAINNET: Cluster = Cluster { min_bond_lamports: 50_000_000, unbonding_delay_slots: 1_512_000 };

impl Cluster {
    /// `bonded_lamports >= MIN_BOND_LAMPORTS && bonded_lamports % MIN_BOND_LAMPORTS == 0`.
    pub fn bond_amount_ok(&self, bonded_lamports: u64) -> bool {
        bonded_lamports >= self.min_bond_lamports && bonded_lamports.is_multiple_of(self.min_bond_lamports)
    }
}

/// Every account a bond instruction can move lamports between. Caller-chosen
/// accounts (`exit_recipient`, `rent_recipient`, `fee_recipient`, ...) may
/// alias one another; only the rules of `BOND.md` Section 7 forbid aliases.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccountId {
    BondPda = 0,
    VaultPda = 1,
    ColdAuthority = 2,
    HotKey = 3,
    FeePayer = 4,
    WalletA = 5,
    WalletB = 6,
    PoolVault = 7,
    Relayer = 8,
    Griefer = 9,
}

impl AccountId {
    pub const ALL: [AccountId; 10] = [
        AccountId::BondPda,
        AccountId::VaultPda,
        AccountId::ColdAuthority,
        AccountId::HotKey,
        AccountId::FeePayer,
        AccountId::WalletA,
        AccountId::WalletB,
        AccountId::PoolVault,
        AccountId::Relayer,
        AccountId::Griefer,
    ];
    pub fn is_bond_pda(self) -> bool {
        matches!(self, AccountId::BondPda | AccountId::VaultPda)
    }
}

/// Lamport ledger indexed by [`AccountId`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    pub lamports: [u64; 10],
}

impl Ledger {
    pub fn get(&self, a: AccountId) -> u64 {
        self.lamports[a as usize]
    }
    pub fn at(&mut self, a: AccountId) -> &mut u64 {
        &mut self.lamports[a as usize]
    }
    pub fn with(mut self, a: AccountId, v: u64) -> Self {
        *self.at(a) = v;
        self
    }
    pub fn total(&self) -> u128 {
        self.lamports.iter().map(|x| *x as u128).sum()
    }
    /// System `Transfer`: `false` without side effects if `from` lacks the amount;
    /// `from == to` is a no-op, as on chain.
    pub fn transfer(&mut self, from: AccountId, to: AccountId, amount: u64) -> bool {
        if self.get(from) < amount {
            return false;
        }
        *self.at(from) -= amount;
        *self.at(to) += amount;
        true
    }
}

/// Static facts of one deployment (`parnote-bond` is zero-fee, `BOND-D12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub cluster: Cluster,
    /// `Rent::minimum_balance(168)`.
    pub rent_min_state: u64,
}

/// The modelled `BondState` (keys as opaque 32-byte values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bond {
    /// `false` before `create_bond` and after a close.
    pub exists: bool,
    pub state: BondStatus,
    pub bonded_lamports: u64,
    pub cold_authority: [u8; 32],
    pub hot_pubkey: [u8; 32],
    pub onion_v3_pubkey: [u8; 32],
    pub supported_assets_bitmask: u64,
    pub descriptor_rev: u64,
    pub funded_slot: u64,
    pub unlock_requested_slot: u64,
    pub descriptor_updated_slot: u64,
}

/// `create_bond` arguments after the account-level checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateArgs {
    pub bonded_lamports: u64,
    pub cold_authority: [u8; 32],
    pub hot_pubkey: [u8; 32],
    pub onion_v3_pubkey: [u8; 32],
    pub supported_assets_bitmask: u64,
    pub fee_payer: AccountId,
}

/// The pool side of `fund_bond_from_pool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolWithdrawal {
    /// `false` models any pool rejection (invalid proof, spent nullifier, ...).
    pub accepted: bool,
    pub public_in: u64,
    pub public_out: u64,
    pub pool_fee: u64,
    pub flags: u8,
    pub fee_recipient: AccountId,
}

/// How a withdrawal leaves the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawRoute {
    /// `withdraw_public`: the entire vault goes to `exit_recipient`.
    Public { exit_recipient: AccountId },
    /// `withdraw_to_pool`: a `transact` deposit from the vault.
    ToPool { deposit: PoolDeposit },
}

/// The pool side of `withdraw_to_pool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolDeposit {
    pub accepted: bool,
    pub public_in: u64,
    pub public_out: u64,
    pub pool_fee: u64,
    pub flags: u8,
    pub fee_recipient: AccountId,
}

/// What a withdrawal did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawOutcome {
    /// The final sweep to `exit_recipient` (public) or `rent_recipient` (to pool).
    pub swept: u64,
}

impl Bond {
    pub fn absent() -> Self {
        Bond {
            exists: false,
            state: BondStatus::Unfunded,
            bonded_lamports: 0,
            cold_authority: [0; 32],
            hot_pubkey: [0; 32],
            onion_v3_pubkey: [0; 32],
            supported_assets_bitmask: 0,
            descriptor_rev: 0,
            funded_slot: 0,
            unlock_requested_slot: 0,
            descriptor_updated_slot: 0,
        }
    }

    /// `create_bond` (`BOND.md` Section 7.1). Check order: bond amount, `cold != hot`,
    /// onion, assets, `fee_payer != bond_pda`, uninitialized `bond_pda`; then
    /// the rent top-up from `fee_payer`.
    pub fn create(&mut self, p: &Params, a: CreateArgs, l: &mut Ledger) -> Result<(), BondError> {
        validate_create(
            &p.cluster,
            a.bonded_lamports,
            &a.cold_authority,
            &a.hot_pubkey,
            &a.onion_v3_pubkey,
            a.supported_assets_bitmask,
        )?;
        if a.fee_payer == AccountId::BondPda {
            return Err(BondError::AliasedRecipient);
        }
        if self.exists {
            return Err(BondError::AccountAlreadyInitialized);
        }
        let top_up = p.rent_min_state.saturating_sub(l.get(AccountId::BondPda));
        if top_up > 0 && !l.transfer(a.fee_payer, AccountId::BondPda, top_up) {
            // The System `Transfer` fails inside the CPI and the whole instruction
            // reverts with a System program error (no `BondError`). The
            // differential fuzzer always funds `fee_payer`, so this arm is only a
            // fail-closed placeholder.
            return Err(BondError::ArithmeticOverflow);
        }
        *self = Bond {
            exists: true,
            state: BondStatus::Unfunded,
            bonded_lamports: a.bonded_lamports,
            cold_authority: a.cold_authority,
            hot_pubkey: a.hot_pubkey,
            onion_v3_pubkey: a.onion_v3_pubkey,
            supported_assets_bitmask: a.supported_assets_bitmask,
            descriptor_rev: 1,
            funded_slot: 0,
            unlock_requested_slot: 0,
            descriptor_updated_slot: 0,
        };
        Ok(())
    }

    /// `fund_bond_from_pool` (`BOND.md` Section 7.2). Check order: state,
    /// `fee_recipient` aliasing, reserved flag bits, `public_in == 0`,
    /// `public_out == bonded_lamports`; then the CPI and the vault delta.
    pub fn fund(&mut self, _p: &Params, slot: u64, w: PoolWithdrawal, l: &mut Ledger) -> Result<(), BondError> {
        if !self.exists {
            return Err(BondError::InvalidOwner);
        }
        if self.state != BondStatus::Unfunded {
            return Err(BondError::InvalidState);
        }
        if w.fee_recipient.is_bond_pda() {
            return Err(BondError::AliasedRecipient);
        }
        let bonded = self.bonded_lamports;
        if w.flags & !FLAGS_DEFINED != 0 || w.public_in != 0 || w.public_out != bonded {
            return Err(BondError::InvalidTransactArgs);
        }
        if !w.accepted {
            return Err(BondError::InvalidTransactArgs);
        }
        // Atomic: the CPI and the post-CPI delta check commit together or not at all.
        let mut tmp = *l;
        let before = tmp.get(AccountId::VaultPda);
        if !tmp.transfer(AccountId::PoolVault, AccountId::VaultPda, w.public_out)
            || !tmp.transfer(AccountId::PoolVault, w.fee_recipient, w.pool_fee)
        {
            return Err(BondError::InvalidTransactArgs);
        }
        if tmp.get(AccountId::VaultPda) - before != bonded {
            return Err(BondError::VaultBalanceMismatch);
        }
        *l = tmp;
        self.state = BondStatus::Active;
        self.funded_slot = slot;
        self.descriptor_updated_slot = slot;
        Ok(())
    }

    /// `close_unfunded` (`BOND.md` Section 7.3).
    pub fn close_unfunded(
        &mut self,
        cold_matches: bool,
        rent_recipient: AccountId,
        l: &mut Ledger,
    ) -> Result<(), BondError> {
        if !self.exists {
            return Err(BondError::InvalidOwner);
        }
        if self.state != BondStatus::Unfunded {
            return Err(BondError::InvalidState);
        }
        if !cold_matches {
            return Err(BondError::InvalidAuthority);
        }
        if rent_recipient.is_bond_pda() {
            return Err(BondError::AliasedRecipient);
        }
        let dust = l.get(AccountId::VaultPda);
        assert!(l.transfer(AccountId::VaultPda, rent_recipient, dust));
        let rent = l.get(AccountId::BondPda);
        assert!(l.transfer(AccountId::BondPda, rent_recipient, rent));
        *self = Bond::absent();
        Ok(())
    }

    /// `update_descriptor` (`BOND.md` Section 7.4). Every `u64` `assets` is
    /// accepted (`0` is the soft-pause); `state` and `funded_slot` never change.
    pub fn update_descriptor(
        &mut self,
        slot: u64,
        authority: &[u8; 32],
        onion_v3_pubkey: &[u8; 32],
        assets: u64,
    ) -> Result<(), BondError> {
        if !self.exists {
            return Err(BondError::InvalidOwner);
        }
        if self.state == BondStatus::Unlocking {
            return Err(BondError::InvalidState);
        }
        if authority != &self.hot_pubkey && authority != &self.cold_authority {
            return Err(BondError::InvalidAuthority);
        }
        check_onion(onion_v3_pubkey)?;
        let rev = self.descriptor_rev.checked_add(1).ok_or(BondError::ArithmeticOverflow)?;
        self.onion_v3_pubkey = *onion_v3_pubkey;
        self.supported_assets_bitmask = assets;
        self.descriptor_rev = rev;
        self.descriptor_updated_slot = slot;
        Ok(())
    }

    /// `rotate_hot_key` (`BOND.md` Section 7.5).
    pub fn rotate_hot_key(&mut self, slot: u64, cold_matches: bool, new_hot: &[u8; 32]) -> Result<(), BondError> {
        if !self.exists {
            return Err(BondError::InvalidOwner);
        }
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

    /// `request_unlock` (`BOND.md` Section 7.6).
    pub fn request_unlock(&mut self, slot: u64, cold_matches: bool) -> Result<(), BondError> {
        if !self.exists {
            return Err(BondError::InvalidOwner);
        }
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

    /// `cancel_unlock` (`BOND.md` Section 7.7).
    pub fn cancel_unlock(&mut self, slot: u64, cold_matches: bool) -> Result<(), BondError> {
        if !self.exists {
            return Err(BondError::InvalidOwner);
        }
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

    /// `withdraw_public` / `withdraw_to_pool` (`BOND.md` Sections 4, 7.8 and
    /// 7.9, zero fee). Check order: state, cold authority, unbonding delay,
    /// aliasing (`exit_recipient` or the pool `fee_recipient`, then
    /// `rent_recipient`), then (to pool) the `transact` arguments with
    /// `public_in == bonded_lamports`. Flows on live balances: deposit (to
    /// pool), sweep to exactly `0`, close.
    pub fn withdraw(
        &mut self,
        p: &Params,
        slot: u64,
        cold_matches: bool,
        route: WithdrawRoute,
        rent_recipient: AccountId,
        l: &mut Ledger,
    ) -> Result<WithdrawOutcome, BondError> {
        if !self.exists {
            return Err(BondError::InvalidOwner);
        }
        if self.state != BondStatus::Unlocking {
            return Err(BondError::InvalidState);
        }
        if !cold_matches {
            return Err(BondError::InvalidAuthority);
        }
        if slot < self.unlock_requested_slot.saturating_add(p.cluster.unbonding_delay_slots) {
            return Err(BondError::UnbondingNotElapsed);
        }
        let first = match route {
            WithdrawRoute::Public { exit_recipient } => exit_recipient,
            WithdrawRoute::ToPool { deposit } => deposit.fee_recipient,
        };
        if first.is_bond_pda() || rent_recipient.is_bond_pda() {
            return Err(BondError::AliasedRecipient);
        }
        let bonded = self.bonded_lamports;
        if let WithdrawRoute::ToPool { deposit } = route {
            if deposit.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0
                || deposit.flags & !FLAGS_DEFINED != 0
                || deposit.public_in != bonded
                || deposit.public_out != 0
            {
                return Err(BondError::InvalidTransactArgs);
            }
            if !deposit.accepted || deposit.pool_fee > deposit.public_in {
                return Err(BondError::InvalidTransactArgs);
            }
        }
        // (1) Route, (2) sweep to exactly 0.
        let sweep_to = match route {
            WithdrawRoute::Public { exit_recipient } => exit_recipient,
            WithdrawRoute::ToPool { deposit } => {
                assert!(l.transfer(AccountId::VaultPda, AccountId::PoolVault, deposit.public_in), "vault >= bonded");
                assert!(l.transfer(AccountId::PoolVault, deposit.fee_recipient, deposit.pool_fee));
                rent_recipient
            }
        };
        let swept = l.get(AccountId::VaultPda);
        assert!(l.transfer(AccountId::VaultPda, sweep_to, swept));
        // (3) Close `bond_pda` to `rent_recipient`.
        let rent = l.get(AccountId::BondPda);
        assert!(l.transfer(AccountId::BondPda, rent_recipient, rent));
        *self = Bond::absent();
        Ok(WithdrawOutcome { swept })
    }
}

/// Semantic checks of `create_bond` (`BOND-D9` order): bond amount (floor,
/// rounding step), `cold != hot`, onion. Every `u64` assets bitmask is
/// accepted: `0` is the discovery soft-pause, bits `7..=63` are
/// forward-compatible future assets.
pub fn validate_create(
    cluster: &Cluster,
    bonded_lamports: u64,
    cold: &[u8; 32],
    hot: &[u8; 32],
    onion: &[u8; 32],
    _assets: u64,
) -> Result<(), BondError> {
    if !cluster.bond_amount_ok(bonded_lamports) {
        return Err(BondError::InvalidBondAmount);
    }
    if cold == hot {
        return Err(BondError::InvalidAuthority);
    }
    check_onion(onion)
}

/// `onion_v3_pubkey != 0`.
pub fn check_onion(onion: &[u8; 32]) -> Result<(), BondError> {
    if onion == &[0u8; 32] { Err(BondError::InvalidOnionPubkey) } else { Ok(()) }
}

/// The `transact` flags the bond sends on `fund_bond_from_pool`.
pub fn fund_cpi_flags(caller_flags: u8) -> u8 {
    (caller_flags & FLAG_BIND_FEE_RECIPIENT) | FLAG_HAS_ADAPTER_DATA_HASH
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Params = Params { cluster: DEVNET, rent_min_state: 2_060_160 };
    const COLD: [u8; 32] = [1; 32];
    const HOT: [u8; 32] = [2; 32];
    const ONION: [u8; 32] = [3; 32];

    fn create() -> (Bond, Ledger) {
        let mut b = Bond::absent();
        let mut l =
            Ledger::default().with(AccountId::FeePayer, 10_000_000_000).with(AccountId::PoolVault, 100_000_000_000);
        b.create(
            &P,
            CreateArgs {
                bonded_lamports: 1_000_000_000,
                cold_authority: COLD,
                hot_pubkey: HOT,
                onion_v3_pubkey: ONION,
                supported_assets_bitmask: 0b110_0000,
                fee_payer: AccountId::FeePayer,
            },
            &mut l,
        )
        .unwrap();
        (b, l)
    }

    fn fund(b: &mut Bond, l: &mut Ledger, slot: u64) {
        b.fund(
            &P,
            slot,
            PoolWithdrawal {
                accepted: true,
                public_in: 0,
                public_out: 1_000_000_000,
                pool_fee: 0,
                flags: 0,
                fee_recipient: AccountId::Relayer,
            },
            l,
        )
        .unwrap();
    }

    #[test]
    fn lifecycle_public_conserves_lamports() {
        let (mut b, mut l) = create();
        let total = l.total();
        fund(&mut b, &mut l, 10);
        assert_eq!(b.state, BondStatus::Active);
        b.request_unlock(20, true).unwrap();
        assert_eq!(
            b.withdraw(
                &P,
                619,
                true,
                WithdrawRoute::Public { exit_recipient: AccountId::WalletA },
                AccountId::WalletB,
                &mut l
            ),
            Err(BondError::UnbondingNotElapsed)
        );
        let out = b
            .withdraw(
                &P,
                620,
                true,
                WithdrawRoute::Public { exit_recipient: AccountId::WalletA },
                AccountId::WalletB,
                &mut l,
            )
            .unwrap();
        // Zero fee: the whole bond goes to the exit recipient.
        assert_eq!(out.swept, 1_000_000_000);
        assert_eq!(l.get(AccountId::WalletA), 1_000_000_000);
        assert_eq!(l.get(AccountId::VaultPda), 0);
        assert_eq!(l.get(AccountId::BondPda), 0);
        assert_eq!(l.get(AccountId::WalletB), P.rent_min_state);
        assert_eq!(l.total(), total);
        assert!(!b.exists);
    }

    #[test]
    fn public_sweeps_griefer_dust_to_the_exit_recipient() {
        let (mut b, mut l) = create();
        l = l.with(AccountId::VaultPda, 7);
        fund(&mut b, &mut l, 10);
        b.request_unlock(20, true).unwrap();
        let out = b
            .withdraw(
                &P,
                1_000,
                true,
                WithdrawRoute::Public { exit_recipient: AccountId::WalletA },
                AccountId::WalletA,
                &mut l,
            )
            .unwrap();
        assert_eq!(out.swept, 1_000_000_007);
        assert_eq!(l.get(AccountId::WalletA), 1_000_000_007 + P.rent_min_state);
        assert_eq!(l.get(AccountId::VaultPda), 0);
    }

    #[test]
    fn unlocking_rejects_descriptor_updates_and_rotation() {
        let (mut b, mut l) = create();
        fund(&mut b, &mut l, 10);
        b.request_unlock(20, true).unwrap();
        assert_eq!(b.update_descriptor(21, &HOT, &ONION, 1), Err(BondError::InvalidState));
        assert_eq!(b.rotate_hot_key(21, true, &[9; 32]), Err(BondError::InvalidState));
        b.cancel_unlock(22, true).unwrap();
        assert_eq!(b.funded_slot, 22);
        assert_eq!(b.unlock_requested_slot, 0);
    }

    #[test]
    fn rotate_preserves_unfunded() {
        let (mut b, _) = create();
        b.rotate_hot_key(5, true, &[9; 32]).unwrap();
        assert_eq!(b.state, BondStatus::Unfunded);
        assert_eq!(b.descriptor_rev, 2);
        assert_eq!(b.rotate_hot_key(6, true, &COLD), Err(BondError::InvalidAuthority));
        assert_eq!(b.rotate_hot_key(6, true, &[9; 32]), Err(BondError::InvalidAuthority));
        assert_eq!(b.rotate_hot_key(6, false, &[8; 32]), Err(BondError::InvalidAuthority));
    }

    #[test]
    fn create_rejections_in_order() {
        let mut b = Bond::absent();
        let mut l = Ledger::default().with(AccountId::FeePayer, 10_000_000_000);
        let ok = CreateArgs {
            bonded_lamports: 5_000_000_000,
            cold_authority: COLD,
            hot_pubkey: HOT,
            onion_v3_pubkey: ONION,
            supported_assets_bitmask: 1,
            fee_payer: AccountId::FeePayer,
        };
        assert_eq!(
            b.create(&P, CreateArgs { bonded_lamports: 49_999_999, hot_pubkey: COLD, ..ok }, &mut l),
            Err(BondError::InvalidBondAmount)
        );
        assert_eq!(
            b.create(&P, CreateArgs { bonded_lamports: 75_000_000, ..ok }, &mut l),
            Err(BondError::InvalidBondAmount)
        );
        assert_eq!(b.create(&P, CreateArgs { bonded_lamports: 0, ..ok }, &mut l), Err(BondError::InvalidBondAmount));
        assert_eq!(
            b.create(&P, CreateArgs { hot_pubkey: COLD, onion_v3_pubkey: [0; 32], ..ok }, &mut l),
            Err(BondError::InvalidAuthority)
        );
        assert_eq!(
            b.create(&P, CreateArgs { onion_v3_pubkey: [0; 32], supported_assets_bitmask: 0, ..ok }, &mut l),
            Err(BondError::InvalidOnionPubkey)
        );
        assert_eq!(
            b.create(&P, CreateArgs { fee_payer: AccountId::BondPda, ..ok }, &mut l),
            Err(BondError::AliasedRecipient)
        );
        // Over-funded PDA: no top-up. High asset bits (7..=63) are accepted for forward compatibility.
        l = l.with(AccountId::BondPda, 5_000_000);
        b.create(&P, CreateArgs { supported_assets_bitmask: 1u64 << 7, ..ok }, &mut l).unwrap();
        assert_eq!(l.get(AccountId::FeePayer), 10_000_000_000);
        assert_eq!(b.supported_assets_bitmask, 1u64 << 7);
        b.update_descriptor(10, &HOT, &ONION, 1u64 << 63).unwrap();
        assert_eq!(b.supported_assets_bitmask, 1u64 << 63);
        // Soft-pause: `assets == 0` is accepted and never touches `state` or `funded_slot`.
        let (state, funded) = (b.state, b.funded_slot);
        b.update_descriptor(11, &HOT, &ONION, 0).unwrap();
        assert_eq!((b.supported_assets_bitmask, b.state, b.funded_slot), (0, state, funded));
        b.update_descriptor(12, &HOT, &ONION, 1).unwrap();
        assert_eq!((b.supported_assets_bitmask, b.state, b.funded_slot), (1, state, funded));
        assert_eq!(b.create(&P, ok, &mut l), Err(BondError::AccountAlreadyInitialized));
    }

    #[test]
    fn to_pool_requires_the_full_bond_and_sweeps_dust() {
        let (mut b, mut l) = create();
        l = l.with(AccountId::VaultPda, 3);
        fund(&mut b, &mut l, 10);
        b.request_unlock(20, true).unwrap();
        let dep = PoolDeposit {
            accepted: true,
            public_in: 1_000_000_000,
            public_out: 0,
            pool_fee: 0,
            flags: 0,
            fee_recipient: AccountId::Relayer,
        };
        // A deposit short of the full bonded amount is rejected (no fee is ever deducted).
        let short = PoolDeposit { public_in: 1_000_000_000 - 1, ..dep };
        assert_eq!(
            b.withdraw(&P, 700, true, WithdrawRoute::ToPool { deposit: short }, AccountId::WalletB, &mut l),
            Err(BondError::InvalidTransactArgs)
        );
        let out =
            b.withdraw(&P, 700, true, WithdrawRoute::ToPool { deposit: dep }, AccountId::WalletB, &mut l).unwrap();
        assert_eq!(out.swept, 3);
        assert_eq!(l.get(AccountId::WalletB), 3 + P.rent_min_state);
        assert_eq!(l.get(AccountId::VaultPda), 0);
    }
}
