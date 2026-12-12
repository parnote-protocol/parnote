// SPDX-License-Identifier: MIT OR Apache-2.0
//! `open_swap_public` (`0x00`) and `create_swap` (`0x09`) (`ESCROW_SECP256K1.md` Section 6).
//!
//! | # | `open_swap_public` | `create_swap` |
//! | ---: | :--- | :--- |
//! | 0 | `payer` (w, s) | `payer` (w, s) |
//! | 1 | `escrow_state` (w) | `escrow_state` (w) |
//! | 2 | `escrow_vault` (w) | System program |
//! | 3 | System program | |
//!
//! Data: discriminator then `SwapTermsSecp256k1` (312 B). Both run the terms
//! validation of `ESCROW_SECP256K1.md` Section 4 (no point-check syscall) and
//! the griefing-immune state creation (rent shortfall from `payer`, `Allocate`
//! 448 B, `Assign`). `create_swap`
//! leaves the state `Unfunded` and never touches the vault; `open_swap_public`
//! transfers exactly `vault_required` from `payer` to the vault inside the same
//! instruction and sets `Open`, so vault lamports that count towards
//! `vault_required` can never exist without an `EscrowState`.

use pinocchio::{AccountView, Address, ProgramResult, cpi::Signer};

use super::{
    accounts::{
        check_vault, load_full, now, rent_min, require_signer, require_system_program, require_writable, state_seeds,
        store_full,
    },
    system,
};
use crate::{
    config::DEPLOYER_FEE_BPS,
    constants::{ESCROW_STATE_FULL_LEN, ESCROW_STATE_SEED, ESCROW_VAULT_SEED, SWAP_TERMS_LEN},
    error::SecpEscrowError,
    state::{EscrowState, Status, state_rent_shortfall, validate_open},
    terms::{SwapTerms, terms_hash},
};

/// Processes `open_swap_public` (`public = true`) or `create_swap` (`public = false`).
#[inline(never)]
pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8], public: bool) -> ProgramResult {
    let terms_bytes: &[u8; SWAP_TERMS_LEN] = match data.split_first() {
        Some((_, rest)) => rest.try_into().map_err(|_| SecpEscrowError::InvalidInstructionData)?,
        None => return Err(SecpEscrowError::InvalidInstructionData.into()),
    };
    // Exact account counts: trailing accounts are rejected, not ignored.
    let (payer, state, vault, system_program) = match (public, accounts) {
        (true, [payer, state, vault, system_program]) => (payer, state, Some(vault), system_program),
        (false, [payer, state, system_program]) => (payer, state, None, system_program),
        _ => return Err(SecpEscrowError::WrongAccountCount.into()),
    };

    require_signer(payer)?;
    require_writable(payer)?;
    require_writable(state)?;
    require_system_program(system_program)?;

    let terms = SwapTerms::parse(terms_bytes);
    let th = terms_hash(program_id.as_array(), terms_bytes);
    let (state_pda, state_bump) = Address::find_program_address(&[ESCROW_STATE_SEED, &th], program_id);
    if state.address() != &state_pda {
        return Err(SecpEscrowError::InvalidEscrowState.into());
    }

    // `SECP-D3`: if `escrow_state` already exists in `Status::Unfunded` for the
    // same `terms_hash` (e.g. front-run by `create_swap`), `open_swap_public`
    // funds it before `t0` instead of failing with `StateAlreadyExists`.
    if state.owned_by(program_id) {
        let Some(vault) = vault else {
            return Err(SecpEscrowError::StateAlreadyExists.into());
        };
        let mut escrow = load_full(program_id, state, SecpEscrowError::StateAlreadyExists)?;
        if escrow.status != Status::Unfunded {
            return Err(SecpEscrowError::StateAlreadyExists.into());
        }
        if escrow.terms_hash != th {
            return Err(SecpEscrowError::InvalidEscrowState.into());
        }
        let needed = escrow.fund_unfunded_public_check(now()?)?;
        check_vault(program_id, vault, &th, escrow.vault_bump)?;
        let shortfall = state_rent_shortfall(rent_min(ESCROW_STATE_FULL_LEN)?, state.lamports());
        let total = shortfall.checked_add(needed).ok_or(SecpEscrowError::Overflow)?;
        if payer.lamports() < total {
            return Err(SecpEscrowError::PayerFunds.into());
        }
        if shortfall > 0 {
            system::transfer(payer, state, shortfall, &[])?;
        }
        system::transfer(payer, vault, needed, &[])?;
        if !system::is_empty_system_account(vault) {
            return Err(SecpEscrowError::InvalidEscrowVault.into());
        }
        escrow.mark_open();
        return store_full(state, &escrow);
    }

    let (vault_pda, vault_bump) = Address::find_program_address(&[ESCROW_VAULT_SEED, &th], program_id);

    // The state must not exist yet; pre-funded dust is accepted.
    if !system::is_empty_system_account(state) {
        return Err(SecpEscrowError::InvalidAccountState.into());
    }
    if let Some(vault) = vault.as_deref() {
        if vault.address() != &vault_pda || !system::is_empty_system_account(vault) {
            return Err(SecpEscrowError::InvalidEscrowVault.into());
        }
        require_writable(vault)?;
    }

    // Section 4 terms validation (pure, no syscall).
    let open_ts = now()?;
    let rent_min_0 = rent_min(0)?;
    let plan = validate_open(&terms, open_ts, DEPLOYER_FEE_BPS, rent_min_0)?;

    // Griefing-immune creation (top up, Allocate, Assign).
    // A failing System `Transfer` aborts the transaction inside the CPI; check
    // the payer first so the failure carries this program's error code.
    let shortfall = state_rent_shortfall(rent_min(ESCROW_STATE_FULL_LEN)?, state.lamports());
    let needed = if vault.is_some() { shortfall.checked_add(plan.vault_required) } else { Some(shortfall) };
    if needed.is_none_or(|n| payer.lamports() < n) {
        return Err(SecpEscrowError::PayerFunds.into());
    }
    if shortfall > 0 {
        system::transfer(payer, state, shortfall, &[])?;
    }
    let bump = [state_bump];
    let seeds = state_seeds(&th, &bump);
    system::allocate(state, ESCROW_STATE_FULL_LEN as u64, Signer::from(&seeds))?;
    system::assign(state, program_id, Signer::from(&seeds))?;

    let mut escrow = EscrowState::new_unfunded(&terms, &th, state_bump, vault_bump, &plan);

    // `open_swap_public`: the swap funds move inside this instruction.
    if let Some(vault) = vault.as_deref() {
        system::transfer(payer, vault, plan.vault_required, &[])?;
        if !system::is_empty_system_account(vault) {
            return Err(SecpEscrowError::InvalidEscrowVault.into());
        }
        escrow.mark_open();
    }

    store_full(state, &escrow)
}
