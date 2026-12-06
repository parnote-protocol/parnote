// SPDX-License-Identifier: MIT OR Apache-2.0
//! `transact` (`0x01`, `PROTOCOL_POOL.md` Section 5.2): runtime glue around
//! the pure state machine in [`crate::state`].
//!
//! | # | Account | Flags |
//! | ---: | :--- | :--- |
//! | 0 | `pool_state` PDA | writable |
//! | 1 | `root_history` | writable; MUST equal `PoolState.root_history` |
//! | 2 | `pool_vault` PDA | writable |
//! | 3 | `nf_0` PDA | writable |
//! | 4 | `nf_1` PDA | writable |
//! | 5 | `payer` | writable, signer |
//! | 6 | `depositor` | writable; signer iff `public_in > 0` |
//! | 7 | `recipient` | writable; signer iff `public_out > 0 && flags & 0x02 != 0` |
//! | 8 | `fee_recipient` | writable |
//! | 9 | System program | |

use parnote_cpi::{TransactView, encode_return_data};
use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::{Seed, Signer, set_return_data},
    error::ProgramError,
    sysvars::{Sysvar, clock::Clock, rent::Rent},
};

use super::system;
use crate::{
    constants::{NULLIFIER_SEED, POOL_STATE_SEED, POOL_VAULT_SEED},
    crypto::ChainCrypto,
    error::PoolError,
    layout::{PoolStateAccount, root_history, root_history_mut},
    state::{
        LamportLedger, NfAccount, NullifierAccounts, Payee, Trace, TransactEnv, TransactKeys, check_pool_state_header,
        commit_transact, execute_lamport_flows, validate_transact,
    },
    vk::EMBEDDED_VK,
};

/// Processes `transact`.
#[inline(never)]
pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    // Step 1: fixed layout and exact length (494 or 526 bytes).
    let input = TransactView::parse(data).map_err(|_| PoolError::InvalidInstructionData)?;
    // Exactly 10 accounts: trailing accounts are rejected, not ignored, so the
    // instruction mirrors parse has a single shape.
    let [
        pool_state,
        root_history_acc,
        pool_vault,
        nf_0,
        nf_1,
        payer,
        depositor,
        recipient,
        fee_recipient,
        system_program,
    ] = accounts
    else {
        return Err(PoolError::WrongAccountCount.into());
    };
    // `AccountView` is a pointer to the runtime account; copies of a view (and
    // views of duplicated keys) share one live account, so balances are live.
    let (mut pool_state, mut root_history_acc, pool_vault) = (*pool_state, *root_history_acc, *pool_vault);
    let (nf_0, nf_1, payer, depositor, recipient, fee_recipient) =
        (*nf_0, *nf_1, *payer, *depositor, *recipient, *fee_recipient);

    check_pool_accounts(program_id, &pool_state, &root_history_acc, &pool_vault, &nf_0, &nf_1, system_program)?;

    let clock = Clock::get()?;
    let rent = Rent::get()?;
    let rent_min_0 = rent.try_minimum_balance(0)?;
    let crypto = ChainCrypto { program_id: program_id.as_array(), vk: &EMBEDDED_VK };
    let mut chain = ChainAccounts {
        program_id,
        nf: [nf_0, nf_1],
        nf_keys: [input.nf_0, input.nf_1],
        nf_bumps: [0; 2],
        payer,
        depositor,
        recipient,
        fee_recipient,
        vault: pool_vault,
        rent,
        fee: input.fee,
    };

    // Steps 2 to 12 (pure, no state change).
    let plan = {
        let keys = TransactKeys {
            program_id: program_id.as_array(),
            own: [
                pool_state.address().as_array(),
                root_history_acc.address().as_array(),
                pool_vault.address().as_array(),
                nf_0.address().as_array(),
                nf_1.address().as_array(),
            ],
            payer: payer.address().as_array(),
            depositor: depositor.address().as_array(),
            recipient: recipient.address().as_array(),
            fee_recipient: fee_recipient.address().as_array(),
            payer_is_signer: payer.is_signer(),
            depositor_is_signer: depositor.is_signer(),
            recipient_is_signer: recipient.is_signer(),
            payer_is_writable: payer.is_writable(),
            depositor_is_writable: depositor.is_writable(),
            recipient_is_writable: recipient.is_writable(),
            fee_recipient_is_writable: fee_recipient.is_writable(),
        };
        let env = TransactEnv { now_ts: clock.unix_timestamp, vault_lamports: pool_vault.lamports(), rent_min_0 };
        let state_data = pool_state.try_borrow()?;
        let history_data = root_history_acc.try_borrow()?;
        let state = PoolStateAccount::from_bytes(&state_data).ok_or(PoolError::InvalidPoolState)?;
        let history = root_history(&history_data).ok_or(PoolError::InvalidRootHistory)?;
        validate_transact(state, history, &input, &keys, &env, &crypto, &mut chain, &mut Trace::default())?
    };

    // Step 13: lamport flows (a) to (d) against live balances.
    execute_lamport_flows(&mut chain, &plan, &input)?;
    if pool_vault.lamports() != plan.new_vault {
        return Err(PoolError::VaultBalanceMismatch.into());
    }

    // Steps 13 (tracked_tvl) to 15.
    let (leaf_idx, new_root) = {
        let mut state_data = pool_state.try_borrow_mut()?;
        let mut history_data = root_history_acc.try_borrow_mut()?;
        let state = PoolStateAccount::from_bytes_mut(&mut state_data).ok_or(PoolError::InvalidPoolState)?;
        let history = root_history_mut(&mut history_data).ok_or(PoolError::InvalidRootHistory)?;
        commit_transact(state, history, &plan, &input, clock.slot, &crypto)?
    };

    // Step 16.
    set_return_data(&encode_return_data(leaf_idx, &new_root));
    Ok(())
}

/// Identity and ownership of the pool's own accounts and the System program.
///
/// The reference model assumes these; they are checked before step 2 so that
/// the state machine only ever sees the real `PoolState` and `RootHistory`.
#[inline(never)]
fn check_pool_accounts(
    program_id: &Address,
    pool_state: &AccountView,
    root_history_acc: &AccountView,
    pool_vault: &AccountView,
    nf_0: &AccountView,
    nf_1: &AccountView,
    system_program: &AccountView,
) -> ProgramResult {
    if !system::is_system_program(system_program) {
        return Err(PoolError::InvalidSystemProgram.into());
    }
    if !(pool_state.is_writable()
        && root_history_acc.is_writable()
        && pool_vault.is_writable()
        && nf_0.is_writable()
        && nf_1.is_writable())
    {
        return Err(PoolError::AccountNotWritable.into());
    }
    if !pool_state.owned_by(program_id) {
        return Err(PoolError::InvalidPoolState.into());
    }
    let data = pool_state.try_borrow()?;
    let state = PoolStateAccount::from_bytes(&data).ok_or(PoolError::InvalidPoolState)?;
    check_pool_state_header(state)?;
    // The bumps were found canonically by `initialize` and are stored by the
    // pool itself, so re-deriving with them (no curve check) is sound.
    if Address::derive_address(&[POOL_STATE_SEED], Some(state.state_bump), program_id) != *pool_state.address() {
        return Err(PoolError::InvalidPoolState.into());
    }
    if root_history_acc.address().as_array() != &state.root_history || !root_history_acc.owned_by(program_id) {
        return Err(PoolError::InvalidRootHistory.into());
    }
    if !pool_vault.owned_by(program_id)
        || !pool_vault.is_data_empty()
        || Address::derive_address(&[POOL_VAULT_SEED], Some(state.vault_bump), program_id) != *pool_vault.address()
    {
        return Err(PoolError::InvalidPoolVault.into());
    }
    Ok(())
}

/// Runtime implementation of the step-11 and step-13 traits.
struct ChainAccounts<'a> {
    program_id: &'a Address,
    nf: [AccountView; 2],
    nf_keys: [&'a [u8; 32]; 2],
    nf_bumps: [u8; 2],
    payer: AccountView,
    depositor: AccountView,
    recipient: AccountView,
    fee_recipient: AccountView,
    vault: AccountView,
    rent: Rent,
    fee: u64,
}

impl NullifierAccounts for ChainAccounts<'_> {
    #[inline(never)]
    fn load(&mut self, nf_0: &[u8; 32], nf_1: &[u8; 32]) -> Result<[NfAccount; 2], PoolError> {
        // Canonical derivation: full bump search, never a caller-supplied bump.
        let (pda_0, bump_0) = Address::find_program_address(&[NULLIFIER_SEED, nf_0], self.program_id);
        let (pda_1, bump_1) = Address::find_program_address(&[NULLIFIER_SEED, nf_1], self.program_id);
        if self.nf[0].address() != &pda_0 || self.nf[1].address() != &pda_1 || pda_0 == pda_1 {
            return Err(PoolError::NullifierPdaMismatch);
        }
        self.nf_bumps = [bump_0, bump_1];
        let mut out = [NfAccount::Spent; 2];
        for (o, acc) in out.iter_mut().zip(self.nf.iter()) {
            *o = if acc.owned_by(self.program_id) {
                NfAccount::Spent
            } else if system::is_empty_system_account(acc) {
                NfAccount::System { lamports: acc.lamports() }
            } else {
                return Err(PoolError::InvalidNullifierAccount);
            };
        }
        Ok(out)
    }
}

impl LamportLedger for ChainAccounts<'_> {
    type Error = ProgramError;

    fn fund_nullifier(&mut self, i: usize, amount: u64) -> Result<(), ProgramError> {
        let nf = self.nf.get(i).ok_or(PoolError::NullifierPdaMismatch)?;
        system::transfer(&self.payer, nf, amount)
    }

    fn assign_nullifier(&mut self, i: usize) -> Result<(), ProgramError> {
        let (Some(nf), Some(key), Some(bump)) = (self.nf.get(i), self.nf_keys.get(i), self.nf_bumps.get(i)) else {
            return Err(PoolError::NullifierPdaMismatch.into());
        };
        let bump = [*bump];
        let seeds = [Seed::from(NULLIFIER_SEED), Seed::from(*key), Seed::from(&bump)];
        system::assign(nf, self.program_id, Signer::from(&seeds))
    }

    fn deposit(&mut self, amount: u64) -> Result<(), ProgramError> {
        system::transfer(&self.depositor, &self.vault, amount)
    }

    fn pay_from_vault(&mut self, to: Payee, amount: u64) -> Result<(), ProgramError> {
        if amount == 0 {
            return Ok(());
        }
        let defer_aliased_rent =
            matches!(to, Payee::Recipient) && self.fee > 0 && self.recipient.address() == self.fee_recipient.address();
        let dst = match to {
            Payee::Recipient => &mut self.recipient,
            Payee::FeeRecipient => &mut self.fee_recipient,
        };
        let post = dst.lamports().checked_add(amount).ok_or(PoolError::ArithmeticOverflow)?;
        if !defer_aliased_rent {
            let min_bal = self.rent.try_minimum_balance(dst.data_len())?;
            if post < min_bal {
                return Err(PoolError::PayeeBelowRent.into());
            }
        }
        let vault = self.vault.lamports().checked_sub(amount).ok_or(PoolError::Insolvent)?;
        self.vault.set_lamports(vault);
        dst.set_lamports(post);
        Ok(())
    }
}
