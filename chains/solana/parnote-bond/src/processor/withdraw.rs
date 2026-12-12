// SPDX-License-Identifier: MIT OR Apache-2.0
//! `close_unfunded` (`0x02`), `withdraw_public` (`0x07`) and `withdraw_to_pool`
//! (`0x08`) (`BOND.md` Sections 4, 7.3, 7.8 and 7.9).
//!
//! | # | `close_unfunded` | `withdraw_public` | `withdraw_to_pool` |
//! | ---: | :--- | :--- | :--- |
//! | 0 | `cold_authority` (s) | `cold_authority` (s) | `payer` (w, s) |
//! | 1 | `bond_pda` (w) | `bond_pda` (w) | `cold_authority` (s) |
//! | 2 | `vault_pda` (w) | `vault_pda` (w) | `bond_pda` (w) |
//! | 3 | `rent_recipient` (w) | `exit_recipient` (w) | `vault_pda` (w) |
//! | 4 | System program | `rent_recipient` (w) | `rent_recipient` (w) |
//! | 5 | | `deployer_fee_recipient` | `deployer_fee_recipient` |
//! | 6 | | System program | System program |
//! | 7 to 13 | | | `parnote-pool` program, `pool_state`, `root_history`, `pool_vault`, `nf_0`, `nf_1`, `fee_recipient` |
//!
//! Every path ends with `vault_pda.lamports() == 0` and `bond_pda` closed to
//! `rent_recipient`. The deployer fee is charged only by the two withdrawals.

use parnote_cpi::{TransactAccounts, TransactView, invoke_transact_signed};
use pinocchio::{AccountView, Address, ProgramResult, cpi::Signer, error::ProgramError};

use super::{
    accounts::{
        check_vault, close_state_to, is_bond_pda, is_unpayable, load_bond, rent_min, require_pool_program,
        require_signer, require_system_program, require_writable, slot, vault_seeds,
    },
    system,
};
use crate::{
    config::{DEPLOYER_FEE_BPS, DEPLOYER_FEE_RECIPIENT},
    error::BondError,
    pool_args::{deposit_args, parse_transact, transact_data},
    state::{BondState, WithdrawChecks, WithdrawLedger, WithdrawRoute},
};

/// System `Transfer` of `amount` from the vault (signed with its seeds).
fn pay_from_vault(vault: &AccountView, to: &AccountView, bond: &Address, vault_bump: u8, amount: u64) -> ProgramResult {
    let bump = [vault_bump];
    let seeds = vault_seeds(bond, &bump);
    system::transfer(vault, to, amount, &[Signer::from(&seeds)])
}

/// `close_unfunded`: sweeps vault dust and closes an `Unfunded` bond (no fee).
#[inline(never)]
pub fn close_unfunded(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 1 {
        return Err(BondError::InvalidInstructionData.into());
    }
    let [cold, bond, vault, rent_recipient, system_program] = accounts else {
        return Err(BondError::WrongAccountCount.into());
    };
    require_signer(cold)?;
    require_writable(bond)?;
    require_writable(rent_recipient)?;
    require_system_program(system_program)?;
    let s = load_bond(program_id, bond)?;
    check_vault(program_id, vault, bond, s.vault_bump)?;
    s.close_unfunded_check(cold.address().as_array() == &s.cold_authority, is_bond_pda(rent_recipient, bond, vault))?;
    let dust = vault.lamports();
    if dust > 0 {
        pay_from_vault(vault, rent_recipient, bond.address(), s.vault_bump, dust)?;
    }
    if vault.lamports() != 0 {
        return Err(BondError::VaultBalanceMismatch.into());
    }
    close_state_to(bond, rent_recipient)
}

/// Runtime implementation of [`WithdrawLedger`].
struct ChainWithdraw<'a> {
    bond: &'a Address,
    vault: &'a AccountView,
    vault_bump: u8,
    deployer_fee_recipient: &'a AccountView,
    sweep_to: &'a AccountView,
    pool: Option<(TransactView<'a>, TransactAccounts<'a>)>,
}

impl WithdrawLedger for ChainWithdraw<'_> {
    type Error = ProgramError;

    fn deployer_fee_recipient_lamports(&self) -> u64 {
        self.deployer_fee_recipient.lamports()
    }

    fn pay_deployer_fee(&mut self, amount: u64) -> Result<(), ProgramError> {
        pay_from_vault(self.vault, self.deployer_fee_recipient, self.bond, self.vault_bump, amount)
    }

    fn deposit_to_pool(&mut self, public_in: u64) -> Result<(), ProgramError> {
        let Some((view, accounts)) = &self.pool else {
            return Err(BondError::InvalidTransactArgs.into());
        };
        let before = self.vault.lamports();
        invoke_deposit(view, self.bond, self.vault_bump, accounts)?;
        // The pool debits exactly `public_in` from the depositor.
        if before.checked_sub(self.vault.lamports()) != Some(public_in) {
            return Err(BondError::VaultBalanceMismatch.into());
        }
        Ok(())
    }

    fn vault_lamports(&self) -> u64 {
        self.vault.lamports()
    }

    fn sweep(&mut self, amount: u64) -> Result<(), ProgramError> {
        pay_from_vault(self.vault, self.sweep_to, self.bond, self.vault_bump, amount)
    }
}

/// The `withdraw_to_pool` CPI, isolated so the 494-byte argument copy has its own frame.
#[inline(never)]
fn invoke_deposit(
    view: &TransactView<'_>,
    bond: &Address,
    vault_bump: u8,
    accounts: &TransactAccounts<'_>,
) -> ProgramResult {
    let args = deposit_args(view);
    let bump = [vault_bump];
    let seeds = vault_seeds(bond, &bump);
    invoke_transact_signed(&args, accounts, &[Signer::from(&seeds)])
}

/// Checks shared by both withdrawals; returns the loaded bond.
fn load_for_withdrawal(
    program_id: &Address,
    cold: &AccountView,
    bond: &AccountView,
    vault: &AccountView,
    rent_recipient: &AccountView,
    system_program: &AccountView,
) -> Result<BondState, ProgramError> {
    require_signer(cold)?;
    require_writable(bond)?;
    require_writable(rent_recipient)?;
    require_system_program(system_program)?;
    let s = load_bond(program_id, bond)?;
    check_vault(program_id, vault, bond, s.vault_bump)?;
    Ok(s)
}

/// Runs the flows on live balances (fee, deposit, sweep).
#[inline(never)]
fn run_flows(s: &BondState, ledger: &mut ChainWithdraw<'_>, fee: u64, deposit: Option<u64>) -> ProgramResult {
    let dfr = ledger.deployer_fee_recipient;
    let dfr_rent_min = rent_min(dfr.data_len())?;
    s.withdraw_flows(ledger, fee, is_unpayable(dfr), dfr_rent_min, deposit)?;
    Ok(())
}

/// The zero-dust invariant, then `bond_pda` closed to `rent_recipient`.
fn close_after_withdrawal(
    vault: &AccountView,
    bond: &mut AccountView,
    rent_recipient: &mut AccountView,
) -> ProgramResult {
    if vault.lamports() != 0 {
        return Err(BondError::VaultBalanceMismatch.into());
    }
    close_state_to(bond, rent_recipient)
}

/// `withdraw_public`.
#[inline(never)]
pub fn withdraw_public(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 1 {
        return Err(BondError::InvalidInstructionData.into());
    }
    let [cold, bond, vault, exit_recipient, rent_recipient, deployer_fee_recipient, system_program] = accounts else {
        return Err(BondError::WrongAccountCount.into());
    };
    let s = load_for_withdrawal(program_id, cold, bond, vault, rent_recipient, system_program)?;
    require_writable(exit_recipient)?;
    let checks = WithdrawChecks {
        deployer_fee_recipient_matches: deployer_fee_recipient.address() == &DEPLOYER_FEE_RECIPIENT,
        deployer_fee_recipient_is_bond_pda: is_bond_pda(deployer_fee_recipient, bond, vault),
        deployer_fee_recipient_writable: deployer_fee_recipient.is_writable(),
        deployer_fee_recipient_unpayable: is_unpayable(deployer_fee_recipient),
        rent_recipient_is_bond_pda: is_bond_pda(rent_recipient, bond, vault),
        route: WithdrawRoute::Public { exit_recipient_is_bond_pda: is_bond_pda(exit_recipient, bond, vault) },
    };
    let fee = s.withdraw_check(slot()?, cold.address().as_array() == &s.cold_authority, DEPLOYER_FEE_BPS, &checks)?;
    let bond_key = *bond.address();
    {
        let mut ledger = ChainWithdraw {
            bond: &bond_key,
            vault,
            vault_bump: s.vault_bump,
            deployer_fee_recipient,
            sweep_to: exit_recipient,
            pool: None,
        };
        run_flows(&s, &mut ledger, fee, None)?;
    }
    close_after_withdrawal(vault, bond, rent_recipient)
}

/// `withdraw_to_pool`.
#[inline(never)]
pub fn withdraw_to_pool(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let buf = transact_data(data)?;
    let [
        payer,
        cold,
        bond,
        vault,
        rent_recipient,
        deployer_fee_recipient,
        system_program,
        pool_program,
        pool_state,
        root_history,
        pool_vault,
        nf_0,
        nf_1,
        fee_recipient,
    ] = accounts
    else {
        return Err(BondError::WrongAccountCount.into());
    };
    require_signer(payer)?;
    require_writable(payer)?;
    let s = load_for_withdrawal(program_id, cold, bond, vault, rent_recipient, system_program)?;
    require_pool_program(pool_program)?;
    let view = parse_transact(&buf)?;
    let checks = WithdrawChecks {
        deployer_fee_recipient_matches: deployer_fee_recipient.address() == &DEPLOYER_FEE_RECIPIENT,
        deployer_fee_recipient_is_bond_pda: is_bond_pda(deployer_fee_recipient, bond, vault),
        deployer_fee_recipient_writable: deployer_fee_recipient.is_writable(),
        deployer_fee_recipient_unpayable: is_unpayable(deployer_fee_recipient),
        rent_recipient_is_bond_pda: is_bond_pda(rent_recipient, bond, vault),
        route: WithdrawRoute::ToPool {
            fee_recipient_is_bond_pda: is_bond_pda(fee_recipient, bond, vault),
            flags: view.flags,
            public_in: view.public_in,
            public_out: view.public_out,
        },
    };
    let fee = s.withdraw_check(slot()?, cold.address().as_array() == &s.cold_authority, DEPLOYER_FEE_BPS, &checks)?;
    let public_in = view.public_in;
    let bond_key = *bond.address();
    {
        let mut ledger = ChainWithdraw {
            bond: &bond_key,
            vault,
            vault_bump: s.vault_bump,
            deployer_fee_recipient,
            sweep_to: rent_recipient,
            pool: Some((
                view,
                TransactAccounts {
                    pool_state,
                    root_history,
                    pool_vault,
                    nf_0,
                    nf_1,
                    payer,
                    depositor: vault,
                    recipient: payer,
                    fee_recipient,
                    system_program,
                },
            )),
        };
        run_flows(&s, &mut ledger, fee, Some(public_in))?;
    }
    close_after_withdrawal(vault, bond, rent_recipient)
}
