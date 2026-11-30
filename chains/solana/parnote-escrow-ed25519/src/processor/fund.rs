// SPDX-License-Identifier: MIT OR Apache-2.0
//! `fund_swap_from_pool` (`0x0a`, `ESCROW_ED25519.md` Section 5.4 Tx 2).
//!
//! | # | Account | Flags |
//! | ---: | :--- | :--- |
//! | 0 | `payer` | writable, signer (pool `payer` and unused `depositor`) |
//! | 1 | `escrow_state` | writable; `Unfunded` |
//! | 2 | `escrow_vault` | writable; pool `recipient`, signed with the vault seeds |
//! | 3 | System program | |
//! | 4 | `parnote-pool` program | MUST equal `POOL_PROGRAM_ID` |
//! | 5 to 10 | `pool_state`, `root_history`, `pool_vault`, `nf_0`, `nf_1`, `fee_recipient` | writable (checked by the pool) |
//!
//! Data: discriminator then the 493 `transact` field bytes (see [`crate::pool_args`]). The escrow sets
//! `flags |= FLAG_HAS_ADAPTER_DATA_HASH` and appends `adapter_data_hash =
//! terms_hash` itself (never taken from the caller), so the CPI data is 526 B.

use parnote_cpi::{POOL_PROGRAM_ID, TransactAccounts, TransactView, invoke_transact_signed};
use pinocchio::{AccountView, Address, ProgramResult, cpi::Signer};

use super::{
    accounts::{
        check_vault, is_escrow_pda, load_full, now, require_signer, require_system_program, require_writable,
        store_full, vault_seeds,
    },
    system,
};
use crate::{
    error::EscrowError,
    pool_args::{fund_args, parse_transact, transact_data},
    state::FundRequest,
};

/// `parnote-pool` program account check.
#[inline]
pub fn require_pool_program(account: &AccountView) -> ProgramResult {
    if account.address() == &POOL_PROGRAM_ID { Ok(()) } else { Err(EscrowError::InvalidPoolProgram.into()) }
}

/// Processes `fund_swap_from_pool`.
#[inline(never)]
pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let buf = transact_data(data)?;
    let [
        payer,
        state,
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
        return Err(EscrowError::WrongAccountCount.into());
    };

    require_signer(payer)?;
    require_writable(payer)?;
    require_writable(state)?;
    require_system_program(system_program)?;
    require_pool_program(pool_program)?;

    let mut escrow = load_full(program_id, state, EscrowError::WrongStatus)?;
    check_vault(program_id, vault, &escrow.terms_hash, escrow.vault_bump)?;

    let view = parse_transact(&buf)?;
    let req = FundRequest {
        pool_fee_recipient_is_escrow_pda: is_escrow_pda(fee_recipient, vault, state),
        public_in: view.public_in,
        public_out: view.public_out,
    };
    escrow.fund_check(now()?, &req)?;

    invoke_fund(
        &view,
        &escrow.terms_hash,
        escrow.vault_bump,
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

    // Section 5.4 item 4: live balance, still system-owned with zero data.
    if !system::is_empty_system_account(vault) {
        return Err(EscrowError::InvalidEscrowVault.into());
    }
    escrow.fund_finish(vault.lamports())?;
    store_full(state, &escrow)
}

/// The `transact` CPI of `fund_swap_from_pool`: `flags | 0x02`,
/// `adapter_data_hash = terms_hash`, `recipient = escrow_vault` signed with the
/// vault seeds. Isolated so the 526-byte argument copy has its own frame.
#[inline(never)]
fn invoke_fund(
    view: &TransactView<'_>,
    terms_hash: &[u8; 32],
    vault_bump: u8,
    accounts: &TransactAccounts<'_>,
) -> ProgramResult {
    let args = fund_args(view, terms_hash);
    let bump = [vault_bump];
    let seeds = vault_seeds(terms_hash, &bump);
    invoke_transact_signed(&args, accounts, &[Signer::from(&seeds)])
}
