// SPDX-License-Identifier: MIT OR Apache-2.0
//! The 12 `parnote-escrow-ed25519` instructions (`ESCROW_ED25519.md` Section 12),
//! byte- and meta-identical to the Gate 2 frozen ELFs (`d01e224`).

use alloc::vec::Vec;

use crate::{
    consts::{FLAG_HAS_ADAPTER_DATA_HASH, MAX_DEPLOYER_FEE_BPS},
    error::{Result, err},
    escrow::{Status, SwapAddresses, SwapTerms, deployer_fee},
    pool::{PoolAccounts, TransactArgs, nullifier_pda, recipient_signer_required},
    solana::{
        message::{AccountMeta, Instruction},
        pubkey::{Pubkey, well_known::SYSTEM_PROGRAM},
    },
};

/// Solana sysvar owner program ID (`Sysvar1111111111111111111111111111111111111`).
pub const SYSVAR_OWNER: [u8; 32] = [
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0x75, 0xf7, 0x29, 0xc7, 0x3d, 0x93, 0x40, 0x8f, 0x21, 0x61, 0x20, 0x06, 0x7e, 0xd8,
    0x8c, 0x76, 0xe0, 0x8c, 0x28, 0x7f, 0xc1, 0x94, 0x60, 0x00, 0x00, 0x00, 0x00,
];

/// Returns `true` iff the Solana runtime refuses to credit lamports to an
/// account with this `(executable, owner)` pair (Track 1 `ESCROW_ED25519.md`
/// Sections 5.4, 6.5, 7.1-7.3).
pub fn is_account_unpayable(executable: bool, owner: &[u8; 32]) -> bool {
    executable || *owner == SYSVAR_OWNER
}

/// One escrow deployment as pinned by the SDK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowDeployment {
    pub program_id: Pubkey,
    /// Compile-time `DEPLOYER_FEE_BPS` (`0..=200`), always shown to the user before signing.
    pub deployer_fee_bps: u16,
    /// Compile-time `DEPLOYER_FEE_RECIPIENT` (the System program for a 0-bps build).
    pub deployer_fee_recipient: Pubkey,
}

impl EscrowDeployment {
    /// Constructs [`EscrowDeployment`] from a verified on-chain
    /// [`crate::pins::VerifiedPins`] witness. Production and FFI callers
    /// should use this constructor.
    pub fn from_verified(pins: &crate::pins::VerifiedPins) -> Result<Self> {
        pins.escrow_deployment()
    }

    /// Raw constructor for tests and devnet harnesses; production callers
    /// should use [`EscrowDeployment::from_verified`].
    pub fn new(program_id: Pubkey, deployer_fee_bps: u16, deployer_fee_recipient: Pubkey) -> Result<Self> {
        if deployer_fee_bps > MAX_DEPLOYER_FEE_BPS {
            return Err(err!(Config, "DEPLOYER_FEE_BPS {deployer_fee_bps} exceeds 200"));
        }
        if deployer_fee_bps == 0 && deployer_fee_recipient != SYSTEM_PROGRAM {
            return Err(err!(Config, "a 0-bps build uses the System program as DEPLOYER_FEE_RECIPIENT"));
        }
        Ok(EscrowDeployment { program_id, deployer_fee_bps, deployer_fee_recipient })
    }

    /// Writable iff the build charges a fee (read-only System program for 0 bps).
    pub fn deployer_fee_recipient_meta(&self) -> AccountMeta {
        if self.deployer_fee_bps > 0 {
            AccountMeta::writable(self.deployer_fee_recipient, false)
        } else {
            AccountMeta::readonly(self.deployer_fee_recipient, false)
        }
    }

    /// Context-aware `AccountMeta` for `deployer_fee_recipient` matching Track 1
    /// `ESCROW_ED25519.md` Sections 5.4 and 7.1-7.3: writable iff
    /// `status == Status::Claimed && deployer_fee > 0 && !dfr_unpayable`.
    pub fn deployer_fee_recipient_meta_for(
        &self,
        status: Status,
        payout_amount: u64,
        dfr_unpayable: bool,
    ) -> AccountMeta {
        let fee_nonzero = deployer_fee(payout_amount, self.deployer_fee_bps).is_ok_and(|f| f > 0);
        if status == Status::Claimed && fee_nonzero && !dfr_unpayable {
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

/// `open_swap_public` (`0x00`): `payer` (w, s), `escrow_state` (w), `escrow_vault` (w), System.
pub fn open_swap_public(d: &EscrowDeployment, payer: &Pubkey, t: &SwapTerms, a: &SwapAddresses) -> Instruction {
    d.ix(
        with(0x00, &t.to_bytes()),
        alloc::vec![
            AccountMeta::writable(*payer, true),
            AccountMeta::writable(a.state, false),
            AccountMeta::writable(a.vault, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    )
}

/// `set_ready` (`0x01`), marking `bob_claim_auth` writable iff
/// `t.claim_stipend > 0 && !bob_unpayable` (Track 1 `ESCROW_ED25519.md`
/// Sections 5.4 and 6.5).
pub fn set_ready_ex(d: &EscrowDeployment, t: &SwapTerms, a: &SwapAddresses, bob_unpayable: bool) -> Instruction {
    let bob_meta = if t.claim_stipend > 0 && !bob_unpayable {
        AccountMeta::writable(t.bob_claim_auth, false)
    } else {
        AccountMeta::readonly(t.bob_claim_auth, false)
    };
    d.ix(
        alloc::vec![0x01],
        alloc::vec![
            AccountMeta::writable(a.state, false),
            AccountMeta::readonly(t.alice_refund_auth, true),
            AccountMeta::writable(a.vault, false),
            bob_meta,
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    )
}

/// `set_ready` (`0x01`). Delegates to [`set_ready_ex`] with `bob_unpayable = false`
/// so `claim_stipend == 0` swaps automatically pass `bob_claim_auth` read-only.
pub fn set_ready(d: &EscrowDeployment, t: &SwapTerms, a: &SwapAddresses) -> Instruction {
    set_ready_ex(d, t, a, false)
}

/// `claim(s_b)` (`0x02`): exactly 2 accounts.
pub fn claim(d: &EscrowDeployment, t: &SwapTerms, a: &SwapAddresses, s_b: &[u8; 32]) -> Instruction {
    d.ix(
        with(0x02, s_b),
        alloc::vec![AccountMeta::writable(a.state, false), AccountMeta::readonly(t.bob_claim_auth, true)],
    )
}

/// `refund(s_a)` (`0x03`): exactly 2 accounts.
pub fn refund(d: &EscrowDeployment, t: &SwapTerms, a: &SwapAddresses, s_a: &[u8; 32]) -> Instruction {
    d.ix(
        with(0x03, s_a),
        alloc::vec![AccountMeta::writable(a.state, false), AccountMeta::readonly(t.alice_refund_auth, true)],
    )
}

/// `punish` (`0x04`).
pub fn punish(d: &EscrowDeployment, t: &SwapTerms, a: &SwapAddresses) -> Instruction {
    d.ix(
        alloc::vec![0x04],
        alloc::vec![AccountMeta::writable(a.state, false), AccountMeta::readonly(t.bob_claim_auth, true)],
    )
}

/// `cancel_mutual` (`0x05`).
pub fn cancel_mutual(d: &EscrowDeployment, t: &SwapTerms, a: &SwapAddresses) -> Instruction {
    d.ix(
        alloc::vec![0x05],
        alloc::vec![
            AccountMeta::writable(a.state, false),
            AccountMeta::readonly(t.alice_refund_auth, true),
            AccountMeta::readonly(t.bob_claim_auth, true),
        ],
    )
}

/// `settle_public` (`0x06`) with explicit terminal `status`, `payout_amount`,
/// and `dfr_unpayable` awareness (Track 1 `ESCROW_ED25519.md` Sections 5.4, 7.1-7.3).
#[allow(clippy::too_many_arguments)]
pub fn settle_public_ex(
    d: &EscrowDeployment,
    state: &Pubkey,
    vault: &Pubkey,
    winner: &Pubkey,
    destination: &Pubkey,
    fee_payer: &Pubkey,
    status: Status,
    payout_amount: u64,
    dfr_unpayable: bool,
) -> Result<Instruction> {
    if destination == state || destination == vault {
        return Err(err!(Refused, "settle_public destination aliases an escrow PDA"));
    }
    Ok(d.ix(
        alloc::vec![0x06],
        alloc::vec![
            AccountMeta::writable(*state, false),
            AccountMeta::readonly(*winner, true),
            AccountMeta::writable(*vault, false),
            AccountMeta::writable(*destination, false),
            d.deployer_fee_recipient_meta_for(status, payout_amount, dfr_unpayable),
            AccountMeta::writable(*fee_payer, true),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    ))
}

/// `settle_public` (`0x06`).
pub fn settle_public(
    d: &EscrowDeployment,
    state: &Pubkey,
    vault: &Pubkey,
    winner: &Pubkey,
    destination: &Pubkey,
    fee_payer: &Pubkey,
) -> Result<Instruction> {
    if destination == state || destination == vault {
        return Err(err!(Refused, "settle_public destination aliases an escrow PDA"));
    }
    Ok(d.ix(
        alloc::vec![0x06],
        alloc::vec![
            AccountMeta::writable(*state, false),
            AccountMeta::readonly(*winner, true),
            AccountMeta::writable(*vault, false),
            AccountMeta::writable(*destination, false),
            d.deployer_fee_recipient_meta(),
            AccountMeta::writable(*fee_payer, true),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    ))
}

/// The pool's six trailing accounts of `fund_swap_from_pool` / `settle_to_pool`.
pub fn pool_tail(pool: &PoolAccounts, args: &TransactArgs, pool_fee_recipient: &Pubkey) -> Vec<AccountMeta> {
    let (nf0, _) = nullifier_pda(&pool.program_id, &args.nf_0);
    let (nf1, _) = nullifier_pda(&pool.program_id, &args.nf_1);
    alloc::vec![
        AccountMeta::writable(pool.pool_state, false),
        AccountMeta::writable(pool.root_history, false),
        AccountMeta::writable(pool.pool_vault, false),
        AccountMeta::writable(nf0, false),
        AccountMeta::writable(nf1, false),
        AccountMeta::writable(*pool_fee_recipient, false),
    ]
}

/// `settle_to_pool` (`0x07`) with explicit terminal `status`, `payout_amount`,
/// and `dfr_unpayable` awareness (Track 1 `ESCROW_ED25519.md` Sections 5.4, 7.1-7.3).
#[allow(clippy::too_many_arguments)]
pub fn settle_to_pool_ex(
    d: &EscrowDeployment,
    pool: &PoolAccounts,
    state: &Pubkey,
    vault: &Pubkey,
    winner: &Pubkey,
    fee_payer: &Pubkey,
    args: &TransactArgs,
    pool_fee_recipient: &Pubkey,
    status: Status,
    payout_amount: u64,
    dfr_unpayable: bool,
) -> Result<Instruction> {
    args.validate_static()?;
    if args.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0 || args.adapter_data_hash.is_some() {
        return Err(err!(Refused, "settle_to_pool requires has_adapter_data_hash = 0"));
    }
    if args.public_out != 0 || args.public_in == 0 {
        return Err(err!(Refused, "settle_to_pool is a deposit (public_in > 0, public_out == 0)"));
    }
    if pool_fee_recipient == vault || pool_fee_recipient == state {
        return Err(err!(Refused, "pool fee_recipient aliases an escrow PDA"));
    }
    let mut acc = alloc::vec![
        AccountMeta::writable(*state, false),
        AccountMeta::readonly(*winner, true),
        AccountMeta::writable(*vault, false),
        d.deployer_fee_recipient_meta_for(status, payout_amount, dfr_unpayable),
        AccountMeta::writable(*fee_payer, true),
        AccountMeta::readonly(SYSTEM_PROGRAM, false),
        AccountMeta::readonly(pool.program_id, false),
    ];
    acc.extend(pool_tail(pool, args, pool_fee_recipient));
    Ok(d.ix(with(0x07, &args.fields(args.flags)), acc))
}

/// `settle_to_pool` (`0x07`): 493 field bytes with `flags & 0x02 == 0`.
#[allow(clippy::too_many_arguments)]
pub fn settle_to_pool(
    d: &EscrowDeployment,
    pool: &PoolAccounts,
    state: &Pubkey,
    vault: &Pubkey,
    winner: &Pubkey,
    fee_payer: &Pubkey,
    args: &TransactArgs,
    pool_fee_recipient: &Pubkey,
) -> Result<Instruction> {
    args.validate_static()?;
    if args.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0 || args.adapter_data_hash.is_some() {
        return Err(err!(Refused, "settle_to_pool requires has_adapter_data_hash = 0"));
    }
    if args.public_out != 0 || args.public_in == 0 {
        return Err(err!(Refused, "settle_to_pool is a deposit (public_in > 0, public_out == 0)"));
    }
    if pool_fee_recipient == vault || pool_fee_recipient == state {
        return Err(err!(Refused, "pool fee_recipient aliases an escrow PDA"));
    }
    let mut acc = alloc::vec![
        AccountMeta::writable(*state, false),
        AccountMeta::readonly(*winner, true),
        AccountMeta::writable(*vault, false),
        d.deployer_fee_recipient_meta(),
        AccountMeta::writable(*fee_payer, true),
        AccountMeta::readonly(SYSTEM_PROGRAM, false),
        AccountMeta::readonly(pool.program_id, false),
    ];
    acc.extend(pool_tail(pool, args, pool_fee_recipient));
    Ok(d.ix(with(0x07, &args.fields(args.flags)), acc))
}

/// `close_settled_state` (`0x08`): exactly 3 accounts and 1 byte (Gate 2.2
/// `F-1` option (c)). No CPI, never touches `escrow_vault_pda`.
pub fn close_settled_state(
    d: &EscrowDeployment,
    state: &Pubkey,
    alice_refund_auth: &Pubkey,
    bob_claim_auth: &Pubkey,
    cosigned: bool,
) -> Instruction {
    d.ix(
        alloc::vec![0x08],
        alloc::vec![
            AccountMeta::writable(*state, false),
            AccountMeta::writable(*alice_refund_auth, cosigned),
            AccountMeta::readonly(*bob_claim_auth, cosigned),
        ],
    )
}

/// `create_swap` (`0x09`).
pub fn create_swap(d: &EscrowDeployment, payer: &Pubkey, t: &SwapTerms, a: &SwapAddresses) -> Instruction {
    d.ix(
        with(0x09, &t.to_bytes()),
        alloc::vec![
            AccountMeta::writable(*payer, true),
            AccountMeta::writable(a.state, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    )
}

/// `fund_swap_from_pool` (`0x0a`). `args` is the proof the user generated with
/// `flags | 0x02`, `recipient = escrow_vault_pda` and `adapter_data_hash =
/// terms_hash` bound in `ext_hash`; the instruction carries the caller flags
/// without bit 1 (the escrow ORs it in and appends `terms_hash`).
pub fn fund_swap_from_pool(
    d: &EscrowDeployment,
    pool: &PoolAccounts,
    payer: &Pubkey,
    a: &SwapAddresses,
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
    debug_assert!(recipient_signer_required(args.flags, args.public_out));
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
    Ok(d.ix(with(0x0a, &args.fields(args.flags & !FLAG_HAS_ADAPTER_DATA_HASH)), acc))
}

/// `close_unfunded` (`0x0b`); `state_rent_dest` is the stored `alice_refund_auth`.
pub fn close_unfunded(d: &EscrowDeployment, t: &SwapTerms, a: &SwapAddresses) -> Instruction {
    d.ix(
        alloc::vec![0x0b],
        alloc::vec![
            AccountMeta::writable(a.state, false),
            AccountMeta::writable(a.vault, false),
            AccountMeta::writable(t.alice_refund_auth, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    )
}

/// The frozen global lookup table contents (`CPI_INTERFACE.md` Section 7):
/// System program, `parnote-pool`, `pool_state`, `root_history`, `pool_vault`,
/// `DEPLOYER_FEE_RECIPIENT`.
pub fn frozen_alt_addresses(pool: &PoolAccounts, d: &EscrowDeployment) -> Vec<Pubkey> {
    alloc::vec![
        SYSTEM_PROGRAM,
        pool.program_id,
        pool.pool_state,
        pool.root_history,
        pool.pool_vault,
        d.deployer_fee_recipient
    ]
}

/// The escrow instruction kinds, for the one-kind-in-flight rule and message inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum EscrowIxKind {
    OpenSwapPublic,
    SetReady,
    Claim,
    Refund,
    Punish,
    CancelMutual,
    SettlePublic,
    SettleToPool,
    CloseSettledState,
    CreateSwap,
    FundSwapFromPool,
    CloseUnfunded,
}

impl EscrowIxKind {
    pub fn from_disc(b: u8) -> Option<Self> {
        use EscrowIxKind::*;
        Some(match b {
            0x00 => OpenSwapPublic,
            0x01 => SetReady,
            0x02 => Claim,
            0x03 => Refund,
            0x04 => Punish,
            0x05 => CancelMutual,
            0x06 => SettlePublic,
            0x07 => SettleToPool,
            0x08 => CloseSettledState,
            0x09 => CreateSwap,
            0x0a => FundSwapFromPool,
            0x0b => CloseUnfunded,
            _ => return None,
        })
    }

    /// `true` for the two secret-carrying instructions.
    pub fn carries_secret(&self) -> bool {
        matches!(self, EscrowIxKind::Claim | EscrowIxKind::Refund)
    }
}
