// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deadline-free settlement (`ESCROW_SECP256K1.md` Section 6.1).
//!
//! | # | `settle_public` (`0x06`) | `settle_to_pool` (`0x07`) |
//! | ---: | :--- | :--- |
//! | 0 | `escrow_state` (w) | `escrow_state` (w) |
//! | 1 | winner auth (s) | winner auth (s) |
//! | 2 | `escrow_vault` (w) | `escrow_vault` (w) |
//! | 3 | `destination` (w, system-owned) | `deployer_fee_recipient` |
//! | 4 | `deployer_fee_recipient` | `fee_payer` (w, s) |
//! | 5 | `fee_payer` (w, s) | System program |
//! | 6 | System program | `parnote-pool` program |
//! | 7 to 12 | | `pool_state`, `root_history`, `pool_vault`, `nf_0`, `nf_1`, `fee_recipient` |
//!
//! `deployer_fee_recipient` MUST equal `DEPLOYER_FEE_RECIPIENT` and MUST be
//! writable iff `status == Claimed`, the stored `deployer_fee > 0`, and it is
//! payable (`BOND-D7`: neither executable nor non-System-owned). `settle_to_pool`
//! data is the 493 `transact` field bytes with `flags & 0x02 == 0`, `public_in ==
//! winner_amount` and `public_out == 0`; the CPI passes `payer = fee_payer`,
//! `depositor = escrow_vault` (signed), `recipient = fee_payer` (unused).
//!
//! Lamport flows, in this order on live balances ([`EscrowState::settle_flows`]):
//! (1) winner, (2) deployer fee if rent-payable, (3) the entire remaining vault
//! balance to `fee_payer`. The vault then holds exactly `0` lamports, the state
//! records `settled_at` and shrinks to the 312-byte settled layout. The excess
//! rent of the shrink stays in `escrow_state` and reaches `alice_refund_auth`
//! at `close_settled_state` (`SECP-D1`).

use parnote_cpi::{FLAG_HAS_ADAPTER_DATA_HASH, TransactAccounts, TransactView, invoke_transact_signed};
use pinocchio::{AccountView, Address, ProgramResult, Resize, cpi::Signer, error::ProgramError};

use super::{
    accounts::{
        check_vault, is_escrow_pda, is_unpayable_fee_recipient, load_full, now, rent_min, require_auth, require_signer,
        require_system_program, require_writable, vault_seeds,
    },
    fund::require_pool_program,
    system,
};
use crate::{
    config::DEPLOYER_FEE_RECIPIENT,
    constants::ESCROW_STATE_SETTLED_LEN,
    error::SecpEscrowError,
    layout::encode_settled,
    pool_args::{deposit_args, parse_transact, transact_data},
    state::{EscrowState, SettleChecks, SettleLedger, SettleRoute, Winner},
};

/// Where step 1 sends the winner amount.
enum Payout<'a> {
    /// `settle_public`: System `Transfer` to `destination`.
    Public { destination: &'a AccountView },
    /// `settle_to_pool`: `transact` CPI depositing from the vault.
    Pool { view: TransactView<'a>, accounts: TransactAccounts<'a> },
}

/// Runtime implementation of [`SettleLedger`].
struct ChainSettle<'a> {
    vault: &'a AccountView,
    deployer_fee_recipient: &'a AccountView,
    fee_payer: &'a AccountView,
    terms_hash: &'a [u8; 32],
    vault_bump: u8,
    payout: Payout<'a>,
}

impl ChainSettle<'_> {
    fn pay_from_vault(&self, to: &AccountView, amount: u64) -> ProgramResult {
        let bump = [self.vault_bump];
        let seeds = vault_seeds(self.terms_hash, &bump);
        system::transfer(self.vault, to, amount, &[Signer::from(&seeds)])
    }
}

impl SettleLedger for ChainSettle<'_> {
    type Error = ProgramError;

    fn pay_winner(&mut self, amount: u64) -> Result<(), ProgramError> {
        match &self.payout {
            Payout::Public { destination } => self.pay_from_vault(destination, amount),
            Payout::Pool { view, accounts } => {
                let before = self.vault.lamports();
                invoke_deposit(view, self.terms_hash, self.vault_bump, accounts)?;
                // The pool debits exactly `public_in` from the depositor.
                if before.checked_sub(self.vault.lamports()) != Some(amount) {
                    return Err(SecpEscrowError::VaultBalanceMismatch.into());
                }
                Ok(())
            }
        }
    }

    fn deployer_fee_recipient_lamports(&self) -> u64 {
        self.deployer_fee_recipient.lamports()
    }

    fn deployer_fee_recipient_unpayable(&self) -> bool {
        is_unpayable_fee_recipient(self.deployer_fee_recipient)
    }

    fn pay_deployer_fee(&mut self, amount: u64) -> Result<(), ProgramError> {
        self.pay_from_vault(self.deployer_fee_recipient, amount)
    }

    fn vault_lamports(&self) -> u64 {
        self.vault.lamports()
    }

    fn sweep_to_fee_payer(&mut self, amount: u64) -> Result<(), ProgramError> {
        self.pay_from_vault(self.fee_payer, amount)
    }
}

/// The `settle_to_pool` CPI, isolated so the 526-byte argument copy has its own frame.
#[inline(never)]
fn invoke_deposit(
    view: &TransactView<'_>,
    terms_hash: &[u8; 32],
    vault_bump: u8,
    accounts: &TransactAccounts<'_>,
) -> ProgramResult {
    let args = deposit_args(view);
    let bump = [vault_bump];
    let seeds = vault_seeds(terms_hash, &bump);
    invoke_transact_signed(&args, accounts, &[Signer::from(&seeds)])
}

/// Checks common to both settlement instructions; returns the loaded state.
fn load_for_settlement(
    program_id: &Address,
    state: &AccountView,
    winner: &AccountView,
    vault: &AccountView,
    deployer_fee_recipient: &AccountView,
    fee_payer: &AccountView,
    system_program: &AccountView,
) -> Result<EscrowState, ProgramError> {
    require_writable(state)?;
    require_signer(fee_payer)?;
    require_writable(fee_payer)?;
    require_system_program(system_program)?;
    if deployer_fee_recipient.address() != &DEPLOYER_FEE_RECIPIENT {
        return Err(SecpEscrowError::WrongDeployerFeeRecipient.into());
    }
    let escrow = load_full(program_id, state, SecpEscrowError::AlreadySettled)?;
    match escrow.winner() {
        Some(Winner::Alice) => require_auth(winner, &escrow.alice_refund_auth)?,
        Some(Winner::Bob) => require_auth(winner, &escrow.bob_claim_auth)?,
        None => return Err(SecpEscrowError::WrongStatus.into()),
    }
    check_vault(program_id, vault, &escrow.terms_hash, escrow.vault_bump)?;
    Ok(escrow)
}

/// Runs the flows, checks the zero-dust invariant, and shrinks the state.
#[inline(never)]
fn finish(
    escrow: &mut EscrowState,
    ledger: &mut ChainSettle<'_>,
    winner_amount: u64,
    state: &mut AccountView,
) -> ProgramResult {
    let dfr_rent_min = rent_min(ledger.deployer_fee_recipient.data_len())?;
    escrow.settle_flows(ledger, winner_amount, dfr_rent_min)?;
    if ledger.vault.lamports() != 0 {
        return Err(SecpEscrowError::VaultBalanceMismatch.into());
    }
    escrow.mark_settled(now()?);
    let mut settled_buf = [0u8; ESCROW_STATE_SETTLED_LEN];
    if !encode_settled(&escrow.settled_state(), &mut settled_buf) {
        return Err(SecpEscrowError::InvalidEscrowState.into());
    }
    {
        let mut data = state.try_borrow_mut()?;
        if data.len() < ESCROW_STATE_SETTLED_LEN {
            return Err(SecpEscrowError::InvalidEscrowState.into());
        }
        data[..ESCROW_STATE_SETTLED_LEN].copy_from_slice(&settled_buf);
    }
    state.resize(ESCROW_STATE_SETTLED_LEN)?;
    Ok(())
}

/// `settle_public` (`0x06`).
#[inline(never)]
pub fn settle_public(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 1 {
        return Err(SecpEscrowError::InvalidInstructionData.into());
    }
    let [state, winner, vault, destination, deployer_fee_recipient, fee_payer, system_program] = accounts else {
        return Err(SecpEscrowError::WrongAccountCount.into());
    };
    let mut escrow =
        load_for_settlement(program_id, state, winner, vault, deployer_fee_recipient, fee_payer, system_program)?;
    let checks = SettleChecks {
        fee_payer_is_escrow_pda: is_escrow_pda(fee_payer, vault, state),
        deployer_fee_recipient_is_escrow_pda: is_escrow_pda(deployer_fee_recipient, vault, state),
        deployer_fee_recipient_writable: deployer_fee_recipient.is_writable(),
        deployer_fee_recipient_unpayable: is_unpayable_fee_recipient(deployer_fee_recipient),
        route: SettleRoute::Public {
            destination_is_escrow_pda: is_escrow_pda(destination, vault, state),
            destination_system_owned: destination.owned_by(&system::SYSTEM_PROGRAM),
        },
    };
    let winner_amount = escrow.settle_check(&checks)?;
    require_writable(destination)?;

    let terms_hash = escrow.terms_hash;
    let mut ledger = ChainSettle {
        vault,
        deployer_fee_recipient,
        fee_payer,
        terms_hash: &terms_hash,
        vault_bump: escrow.vault_bump,
        payout: Payout::Public { destination },
    };
    finish(&mut escrow, &mut ledger, winner_amount, state)
}

/// `settle_to_pool` (`0x07`).
#[inline(never)]
pub fn settle_to_pool(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let buf = transact_data(data)?;
    let [
        state,
        winner,
        vault,
        deployer_fee_recipient,
        fee_payer,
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
        return Err(SecpEscrowError::WrongAccountCount.into());
    };
    let mut escrow =
        load_for_settlement(program_id, state, winner, vault, deployer_fee_recipient, fee_payer, system_program)?;
    require_pool_program(pool_program)?;
    let view = parse_transact(&buf)?;
    let checks = SettleChecks {
        fee_payer_is_escrow_pda: is_escrow_pda(fee_payer, vault, state),
        deployer_fee_recipient_is_escrow_pda: is_escrow_pda(deployer_fee_recipient, vault, state),
        deployer_fee_recipient_writable: deployer_fee_recipient.is_writable(),
        deployer_fee_recipient_unpayable: is_unpayable_fee_recipient(deployer_fee_recipient),
        route: SettleRoute::ToPool {
            has_adapter_data_hash: view.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0,
            pool_fee_recipient_is_escrow_pda: is_escrow_pda(fee_recipient, vault, state),
            public_in: view.public_in,
            public_out: view.public_out,
        },
    };
    let winner_amount = escrow.settle_check(&checks)?;

    let terms_hash = escrow.terms_hash;
    let mut ledger = ChainSettle {
        vault,
        deployer_fee_recipient,
        fee_payer,
        terms_hash: &terms_hash,
        vault_bump: escrow.vault_bump,
        payout: Payout::Pool {
            view,
            accounts: TransactAccounts {
                pool_state,
                root_history,
                pool_vault,
                nf_0,
                nf_1,
                payer: fee_payer,
                depositor: vault,
                recipient: fee_payer,
                fee_recipient,
                system_program,
            },
        },
    };
    finish(&mut escrow, &mut ledger, winner_amount, state)
}
