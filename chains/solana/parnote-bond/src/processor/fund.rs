// SPDX-License-Identifier: MIT OR Apache-2.0
//! `fund_bond_from_pool` (`0x01`, permissionless, `BOND.md` Section 7.2).
//!
//! | # | Account | Flags |
//! | ---: | :--- | :--- |
//! | 0 | `payer` | writable, signer (pool `payer` and unused `depositor`) |
//! | 1 | `bond_pda` | writable; `Unfunded` |
//! | 2 | `vault_pda` | writable; pool `recipient`, signed with the vault seeds |
//! | 3 | System program | |
//! | 4 | `parnote-pool` program | MUST equal `POOL_PROGRAM_ID` |
//! | 5 to 10 | `pool_state`, `root_history`, `pool_vault`, `nf_0`, `nf_1`, `fee_recipient` | checked by the pool |
//!
//! The bond sends `flags = (flags & 0x01) | 0x02` and appends its own 32-byte
//! `adapter_data_hash` (526-byte CPI).

use parnote_cpi::{TransactAccounts, TransactView, invoke_transact_signed};
use pinocchio::{AccountView, Address, ProgramResult, cpi::Signer};

use super::{
    accounts::{
        check_vault, is_bond_pda, load_bond, require_pool_program, require_signer, require_system_program,
        require_writable, slot, store_bond, vault_seeds,
    },
    system,
};
use crate::{
    adapter::adapter_data_hash,
    error::BondError,
    pool_args::{fund_args, parse_transact, transact_data},
    state::FundRequest,
};

/// Processes `fund_bond_from_pool`.
#[inline(never)]
pub fn fund_bond_from_pool(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let buf = transact_data(data)?;
    let [
        payer,
        bond,
        vault,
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
    require_writable(bond)?;
    require_system_program(system_program)?;
    require_pool_program(pool_program)?;

    let mut s = load_bond(program_id, bond)?;
    check_vault(program_id, vault, bond, s.vault_bump)?;

    let view = parse_transact(&buf)?;
    s.fund_check(&FundRequest {
        fee_recipient_is_bond_pda: is_bond_pda(fee_recipient, bond, vault),
        flags: view.flags,
        public_in: view.public_in,
        public_out: view.public_out,
    })?;

    let hash = adapter_data_hash(
        program_id.as_array(),
        bond.address().as_array(),
        vault.address().as_array(),
        s.tier_id,
        s.tier_lamports(),
        &s.cold_authority,
        &s.hot_pubkey,
    );
    let before = vault.lamports();
    invoke_fund(
        &view,
        &hash,
        bond.address(),
        s.vault_bump,
        &TransactAccounts {
            pool_state,
            root_history,
            pool_vault,
            nf_0,
            nf_1,
            payer,
            depositor: payer,
            recipient: vault,
            fee_recipient,
            system_program,
        },
    )?;
    // The vault must still be a zero-data System account.
    if !system::is_empty_system_account(vault) {
        return Err(BondError::InvalidOwner.into());
    }
    s.fund_finish(vault.lamports().checked_sub(before), slot()?)?;
    store_bond(bond, &s)
}

/// The `transact` CPI, isolated so the 526-byte argument copy has its own frame.
#[inline(never)]
fn invoke_fund(
    view: &TransactView<'_>,
    adapter_hash: &[u8; 32],
    bond: &Address,
    vault_bump: u8,
    accounts: &TransactAccounts<'_>,
) -> ProgramResult {
    let args = fund_args(view, adapter_hash);
    let bump = [vault_bump];
    let seeds = vault_seeds(bond, &bump);
    invoke_transact_signed(&args, accounts, &[Signer::from(&seeds)])
}
