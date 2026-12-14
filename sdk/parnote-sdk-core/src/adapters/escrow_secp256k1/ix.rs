// SPDX-License-Identifier: MIT OR Apache-2.0
//! The 12 `parnote-escrow-secp256k1` instructions (`ESCROW_SECP256K1.md`
//! Section 6): discriminators, data lengths and account metas identical to the
//! on-chain processor. `0x04` (`punish`) does not exist on this program.

use alloc::vec::Vec;

use super::{
    state::Status,
    terms::{MAX_DEPLOYER_FEE_BPS, SecpSwapAddresses, SwapTermsSecp256k1},
};
use crate::{
    adapters::escrow_ed25519::escrow::ix::pool_tail,
    consts::FLAG_HAS_ADAPTER_DATA_HASH,
    error::{Result, err},
    pool::{PoolAccounts, TransactArgs},
    solana::{
        message::{AccountMeta, Instruction},
        pubkey::{Pubkey, well_known::SYSTEM_PROGRAM},
    },
};

pub const IX_OPEN_SWAP_PUBLIC: u8 = 0x00;
pub const IX_SET_READY: u8 = 0x01;
pub const IX_CLAIM: u8 = 0x02;
pub const IX_REFUND: u8 = 0x03;
pub const IX_CANCEL_MUTUAL: u8 = 0x05;
pub const IX_SETTLE_PUBLIC: u8 = 0x06;
pub const IX_SETTLE_TO_POOL: u8 = 0x07;
pub const IX_CLOSE_SETTLED_STATE: u8 = 0x08;
pub const IX_CREATE_SWAP: u8 = 0x09;
pub const IX_FUND_SWAP_FROM_POOL: u8 = 0x0a;
pub const IX_CLOSE_UNFUNDED: u8 = 0x0b;
/// Account counts per discriminator (`0x04` is rejected on chain).
pub const IX_ACCOUNTS: [usize; 12] = [4, 5, 2, 2, 0, 3, 7, 13, 3, 3, 11, 4];
pub const MAX_IX_ACCOUNTS: usize = 13;

/// One `parnote-escrow-secp256k1` deployment as pinned by the SDK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecpDeployment {
    pub program_id: Pubkey,
    /// Compile-time `DEPLOYER_FEE_BPS` (`0..=200`).
    pub deployer_fee_bps: u16,
    /// Compile-time `DEPLOYER_FEE_RECIPIENT` (the System program for a 0-bps build).
    pub deployer_fee_recipient: Pubkey,
}

impl SecpDeployment {
    pub fn new(program_id: Pubkey, deployer_fee_bps: u16, deployer_fee_recipient: Pubkey) -> Result<Self> {
        if deployer_fee_bps > MAX_DEPLOYER_FEE_BPS {
            return Err(err!(Config, "DEPLOYER_FEE_BPS {deployer_fee_bps} exceeds 200"));
        }
        if (deployer_fee_bps == 0) != (deployer_fee_recipient == SYSTEM_PROGRAM) {
            return Err(err!(Config, "a 0-bps build, and only it, uses the System program as DEPLOYER_FEE_RECIPIENT"));
        }
        Ok(SecpDeployment { program_id, deployer_fee_bps, deployer_fee_recipient })
    }

    pub fn addresses(&self, t: &SwapTermsSecp256k1) -> SecpSwapAddresses {
        t.addresses(&self.program_id)
    }

    /// `deployer_fee_recipient` is writable iff the fee is actually paid:
    /// `status == Claimed && deployer_fee > 0 && !is_unpayable(dfr)` (`SECP-D13`, `BOND-D7`).
    pub fn deployer_fee_recipient_meta(&self, status: Status, deployer_fee: u64, dfr_unpayable: bool) -> AccountMeta {
        if status == Status::Claimed && deployer_fee > 0 && !dfr_unpayable {
            AccountMeta::writable(self.deployer_fee_recipient, false)
        } else {
            AccountMeta::readonly(self.deployer_fee_recipient, false)
        }
    }

    fn ix(&self, data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
        Instruction { program_id: self.program_id, accounts, data }
    }
}

fn with(disc: u8, rest: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(1 + rest.len());
    d.push(disc);
    d.extend_from_slice(rest);
    d
}

fn check_secret(s: &[u8; 32]) -> Result<()> {
    if !super::curve::scalar_is_canonical(s) {
        return Err(err!(Refused, "revealed secret is not a canonical scalar (1 <= x < N)"));
    }
    Ok(())
}

/// `open_swap_public` (`0x00`, 313 B): `payer` (w, s), `escrow_state` (w), `escrow_vault` (w), System.
pub fn open_swap_public(d: &SecpDeployment, payer: &Pubkey, t: &SwapTermsSecp256k1) -> Instruction {
    let a = d.addresses(t);
    d.ix(
        with(IX_OPEN_SWAP_PUBLIC, &t.to_bytes()),
        alloc::vec![
            AccountMeta::writable(*payer, true),
            AccountMeta::writable(a.state, false),
            AccountMeta::writable(a.vault, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    )
}

/// `create_swap` (`0x09`, 313 B): `payer` (w, s), `escrow_state` (w), System.
pub fn create_swap(d: &SecpDeployment, payer: &Pubkey, t: &SwapTermsSecp256k1) -> Instruction {
    let a = d.addresses(t);
    d.ix(
        with(IX_CREATE_SWAP, &t.to_bytes()),
        alloc::vec![
            AccountMeta::writable(*payer, true),
            AccountMeta::writable(a.state, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    )
}

/// `fund_swap_from_pool` (`0x0a`, 494 B; a 526-byte CPI with `adapter_data_hash = terms_hash`).
/// `args` is the proof generated with `flags | 0x02`, `recipient = escrow_vault` and
/// `adapter_data_hash = terms_hash` in `ext_hash`; the instruction carries the caller
/// flags without bit 1 (the program ORs it in and appends `terms_hash`).
pub fn fund_swap_from_pool(
    d: &SecpDeployment,
    pool: &PoolAccounts,
    payer: &Pubkey,
    a: &SecpSwapAddresses,
    args: &TransactArgs,
    pool_fee_recipient: &Pubkey,
) -> Result<Instruction> {
    args.validate_static()?;
    if args.public_in != 0 || args.public_out == 0 {
        return Err(err!(Refused, "fund_swap_from_pool is a withdrawal (public_in == 0, public_out > 0)"));
    }
    if args.flags & FLAG_HAS_ADAPTER_DATA_HASH == 0 || args.adapter_data_hash != Some(a.terms_hash) {
        return Err(err!(Refused, "the funding proof must bind flags bit 1 and adapter_data_hash = terms_hash"));
    }
    if pool_fee_recipient == &a.vault || pool_fee_recipient == &a.state {
        return Err(err!(Refused, "pool fee_recipient aliases an escrow PDA"));
    }
    let mut acc = alloc::vec![
        AccountMeta::writable(*payer, true),
        AccountMeta::writable(a.state, false),
        AccountMeta::writable(a.vault, false),
        AccountMeta::readonly(SYSTEM_PROGRAM, false),
        AccountMeta::readonly(pool.program_id, false),
    ];
    acc.extend(pool_tail(pool, args, pool_fee_recipient));
    Ok(d.ix(with(IX_FUND_SWAP_FROM_POOL, &args.fields(args.flags & !FLAG_HAS_ADAPTER_DATA_HASH)), acc))
}

/// `set_ready` (`0x01`): `escrow_state` (w), `escrow_vault` (w), `alice_refund_auth` (s),
/// `bob_claim_auth` (w iff `claim_stipend > 0 && !is_unpayable_bob`), System.
pub fn set_ready(d: &SecpDeployment, t: &SwapTermsSecp256k1, bob_unpayable: bool) -> Instruction {
    let a = d.addresses(t);
    let bob = if t.claim_stipend > 0 && !bob_unpayable {
        AccountMeta::writable(t.bob_claim_auth, false)
    } else {
        AccountMeta::readonly(t.bob_claim_auth, false)
    };
    d.ix(
        alloc::vec![IX_SET_READY],
        alloc::vec![
            AccountMeta::writable(a.state, false),
            AccountMeta::writable(a.vault, false),
            AccountMeta::readonly(t.alice_refund_auth, true),
            bob,
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    )
}

/// `claim(u_b)` (`0x02`, 33 B): exactly `escrow_state` (w), `bob_claim_auth` (s).
pub fn claim(d: &SecpDeployment, state: &Pubkey, bob_claim_auth: &Pubkey, u_b: &[u8; 32]) -> Result<Instruction> {
    check_secret(u_b)?;
    Ok(d.ix(
        with(IX_CLAIM, u_b),
        alloc::vec![AccountMeta::writable(*state, false), AccountMeta::readonly(*bob_claim_auth, true)],
    ))
}

/// `refund(u_a)` (`0x03`, 33 B): exactly `escrow_state` (w), `alice_refund_auth` (s).
pub fn refund(d: &SecpDeployment, state: &Pubkey, alice_refund_auth: &Pubkey, u_a: &[u8; 32]) -> Result<Instruction> {
    check_secret(u_a)?;
    Ok(d.ix(
        with(IX_REFUND, u_a),
        alloc::vec![AccountMeta::writable(*state, false), AccountMeta::readonly(*alice_refund_auth, true)],
    ))
}

/// The secretless `refund` (`0x03`, 1 B; `SECP-D14`), valid on chain from
/// `t_target_refund + 3_600` (Section 8.3 governs when the SDK signs it).
pub fn refund_secretless(d: &SecpDeployment, state: &Pubkey, alice_refund_auth: &Pubkey) -> Instruction {
    d.ix(
        alloc::vec![IX_REFUND],
        alloc::vec![AccountMeta::writable(*state, false), AccountMeta::readonly(*alice_refund_auth, true)],
    )
}

/// `cancel_mutual` (`0x05`): `escrow_state` (w), both authorities (s).
pub fn cancel_mutual(d: &SecpDeployment, state: &Pubkey, alice: &Pubkey, bob: &Pubkey) -> Instruction {
    d.ix(
        alloc::vec![IX_CANCEL_MUTUAL],
        alloc::vec![
            AccountMeta::writable(*state, false),
            AccountMeta::readonly(*alice, true),
            AccountMeta::readonly(*bob, true),
        ],
    )
}

/// The terminal facts that select the settlement metas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleContext {
    pub status: Status,
    /// The `deployer_fee` stored at opening.
    pub deployer_fee: u64,
    /// `is_unpayable(DEPLOYER_FEE_RECIPIENT)` as read by the quorum (`BOND-D7`).
    pub dfr_unpayable: bool,
}

/// `settle_public` (`0x06`): `escrow_state` (w), winner (s), `escrow_vault` (w),
/// `destination` (w, System-owned), `deployer_fee_recipient`, `fee_payer` (w, s), System.
pub fn settle_public(
    d: &SecpDeployment,
    a: &SecpSwapAddresses,
    winner: &Pubkey,
    destination: &Pubkey,
    fee_payer: &Pubkey,
    c: &SettleContext,
) -> Result<Instruction> {
    if !c.status.is_terminal() {
        return Err(err!(Refused, "settle_public needs a terminal state"));
    }
    for k in [destination, fee_payer] {
        if k == &a.state || k == &a.vault {
            return Err(err!(Refused, "settle_public account aliases an escrow PDA"));
        }
    }
    Ok(d.ix(
        alloc::vec![IX_SETTLE_PUBLIC],
        alloc::vec![
            AccountMeta::writable(a.state, false),
            AccountMeta::readonly(*winner, true),
            AccountMeta::writable(a.vault, false),
            AccountMeta::writable(*destination, false),
            d.deployer_fee_recipient_meta(c.status, c.deployer_fee, c.dfr_unpayable),
            AccountMeta::writable(*fee_payer, true),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    ))
}

/// `settle_to_pool` (`0x07`, 494 B): 13 accounts; `args` is a deposit
/// (`public_in == winner_amount`, `public_out == 0`) with `has_adapter_data_hash == 0`.
#[allow(clippy::too_many_arguments)]
pub fn settle_to_pool(
    d: &SecpDeployment,
    pool: &PoolAccounts,
    a: &SecpSwapAddresses,
    winner: &Pubkey,
    fee_payer: &Pubkey,
    args: &TransactArgs,
    pool_fee_recipient: &Pubkey,
    c: &SettleContext,
) -> Result<Instruction> {
    args.validate_static()?;
    if !c.status.is_terminal() {
        return Err(err!(Refused, "settle_to_pool needs a terminal state"));
    }
    if args.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0 || args.adapter_data_hash.is_some() {
        return Err(err!(Refused, "settle_to_pool requires has_adapter_data_hash = 0"));
    }
    if args.public_out != 0 || args.public_in == 0 {
        return Err(err!(Refused, "settle_to_pool is a deposit (public_in > 0, public_out == 0)"));
    }
    for k in [fee_payer, pool_fee_recipient] {
        if k == &a.state || k == &a.vault {
            return Err(err!(Refused, "settle_to_pool account aliases an escrow PDA"));
        }
    }
    let mut acc = alloc::vec![
        AccountMeta::writable(a.state, false),
        AccountMeta::readonly(*winner, true),
        AccountMeta::writable(a.vault, false),
        d.deployer_fee_recipient_meta(c.status, c.deployer_fee, c.dfr_unpayable),
        AccountMeta::writable(*fee_payer, true),
        AccountMeta::readonly(SYSTEM_PROGRAM, false),
        AccountMeta::readonly(pool.program_id, false),
    ];
    acc.extend(pool_tail(pool, args, pool_fee_recipient));
    Ok(d.ix(with(IX_SETTLE_TO_POOL, &args.fields(args.flags)), acc))
}

/// `close_settled_state` (`0x08`): `escrow_state` (w), `alice_refund_auth` (w; signer
/// for an early close), `bob_claim_auth` (signer for an early close).
pub fn close_settled_state(
    d: &SecpDeployment,
    state: &Pubkey,
    alice: &Pubkey,
    bob: &Pubkey,
    cosigned: bool,
) -> Instruction {
    d.ix(
        alloc::vec![IX_CLOSE_SETTLED_STATE],
        alloc::vec![
            AccountMeta::writable(*state, false),
            AccountMeta::writable(*alice, cosigned),
            AccountMeta::readonly(*bob, cosigned),
        ],
    )
}

/// `close_unfunded` (`0x0b`, permissionless from `t0`): `escrow_state` (w),
/// `escrow_vault` (w), `alice_refund_auth` (w), System.
pub fn close_unfunded(d: &SecpDeployment, a: &SecpSwapAddresses, alice: &Pubkey) -> Instruction {
    d.ix(
        alloc::vec![IX_CLOSE_UNFUNDED],
        alloc::vec![
            AccountMeta::writable(a.state, false),
            AccountMeta::writable(a.vault, false),
            AccountMeta::writable(*alice, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    )
}

/// Instruction kinds, for the one-kind-in-flight rule and message inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum SecpIxKind {
    OpenSwapPublic,
    SetReady,
    Claim,
    Refund,
    RefundSecretless,
    CancelMutual,
    SettlePublic,
    SettleToPool,
    CloseSettledState,
    CreateSwap,
    FundSwapFromPool,
    CloseUnfunded,
}

impl SecpIxKind {
    /// Classifies instruction data (the data length disambiguates the two refund forms, `SECP-D14`).
    pub fn from_data(data: &[u8]) -> Option<Self> {
        use SecpIxKind::*;
        Some(match (data.first()?, data.len()) {
            (0x00, 313) => OpenSwapPublic,
            (0x01, 1) => SetReady,
            (0x02, 33) => Claim,
            (0x03, 33) => Refund,
            (0x03, 1) => RefundSecretless,
            (0x05, 1) => CancelMutual,
            (0x06, 1) => SettlePublic,
            (0x07, 494) => SettleToPool,
            (0x08, 1) => CloseSettledState,
            (0x09, 313) => CreateSwap,
            (0x0a, 494) => FundSwapFromPool,
            (0x0b, 1) => CloseUnfunded,
            _ => return None,
        })
    }

    /// `true` for the two secret-carrying instructions.
    pub fn carries_secret(&self) -> bool {
        matches!(self, SecpIxKind::Claim | SecpIxKind::Refund)
    }
}
