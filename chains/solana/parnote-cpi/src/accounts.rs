// SPDX-License-Identifier: MIT OR Apache-2.0
//! `transact` accounts and CPI wrappers (`PROTOCOL_POOL.md` Section 5.2.1,
//! `CPI_INTERFACE.md` Section 3).

use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::{Signer, invoke_signed},
    instruction::{InstructionAccount, InstructionView},
};

use crate::{POOL_PROGRAM_ID, TRANSACT_ACCOUNTS_LEN, TransactArgs, recipient_signer_required};

/// The 10 `transact` accounts in the frozen order of `PROTOCOL_POOL.md`
/// Section 5.2.1.
///
/// Unused positions (6 to 8) may repeat any key; repeating `payer` keeps
/// address lookup tables small (rule 1). The pool program and the System
/// program must also be present in the outer instruction (`CPI_INTERFACE.md`
/// Section 3 item 1).
#[derive(Clone, Copy)]
pub struct TransactAccounts<'a> {
    /// #0 `pool_state` PDA, writable.
    pub pool_state: &'a AccountView,
    /// #1 `root_history`, writable; MUST equal `PoolState.root_history`.
    pub root_history: &'a AccountView,
    /// #2 `pool_vault` PDA, writable.
    pub pool_vault: &'a AccountView,
    /// #3 `nf_0` PDA, writable.
    pub nf_0: &'a AccountView,
    /// #4 `nf_1` PDA, writable.
    pub nf_1: &'a AccountView,
    /// #5 `payer`, writable signer; MUST NOT be a pool account (rule 2).
    pub payer: &'a AccountView,
    /// #6 `depositor`; writable signer iff `public_in > 0`.
    pub depositor: &'a AccountView,
    /// #7 `recipient`; writable iff `public_out > 0`, signer iff
    /// [`recipient_signer_required`].
    pub recipient: &'a AccountView,
    /// #8 `fee_recipient`; writable iff `fee > 0`.
    pub fee_recipient: &'a AccountView,
    /// #9 System program.
    pub system_program: &'a AccountView,
}

impl<'a> TransactAccounts<'a> {
    /// The account metas for `args`.
    ///
    /// Positions 6 to 8 are writable only when used, so an adapter can fill an
    /// unused position with a read-only account without a privilege escalation.
    /// `depositor` is a signer iff `public_in > 0` and `recipient` is a signer
    /// iff [`recipient_signer_required`]; a PDA in either position must then be
    /// signed by its owning program through [`invoke_transact_signed`].
    pub fn instruction_accounts(&self, args: &TransactArgs) -> [InstructionAccount<'a>; TRANSACT_ACCOUNTS_LEN] {
        crate::program_id::retain_devnet_sentinel();
        let deposit = args.public_in > 0;
        [
            InstructionAccount::writable(self.pool_state.address()),
            InstructionAccount::writable(self.root_history.address()),
            InstructionAccount::writable(self.pool_vault.address()),
            InstructionAccount::writable(self.nf_0.address()),
            InstructionAccount::writable(self.nf_1.address()),
            InstructionAccount::writable_signer(self.payer.address()),
            InstructionAccount::new(self.depositor.address(), deposit, deposit),
            InstructionAccount::new(
                self.recipient.address(),
                args.public_out > 0,
                recipient_signer_required(args.flags, args.public_out),
            ),
            InstructionAccount::new(self.fee_recipient.address(), args.fee > 0, false),
            InstructionAccount::readonly(self.system_program.address()),
        ]
    }

    fn views(&self) -> [&'a AccountView; TRANSACT_ACCOUNTS_LEN] {
        [
            self.pool_state,
            self.root_history,
            self.pool_vault,
            self.nf_0,
            self.nf_1,
            self.payer,
            self.depositor,
            self.recipient,
            self.fee_recipient,
            self.system_program,
        ]
    }
}

/// `invoke` of `transact` on [`POOL_PROGRAM_ID`].
#[inline]
pub fn invoke_transact(args: &TransactArgs, accounts: &TransactAccounts<'_>) -> ProgramResult {
    invoke_transact_signed(args, accounts, &[])
}

/// `invoke_signed` of `transact` on [`POOL_PROGRAM_ID`].
///
/// Use this when the adapter's own PDA is the `depositor` (a deposit it
/// controls) or the `recipient` of an adapter-bound withdrawal
/// (`flags | FLAG_HAS_ADAPTER_DATA_HASH`, `CPI_INTERFACE.md` Section 3 item 4).
pub fn invoke_transact_signed(
    args: &TransactArgs,
    accounts: &TransactAccounts<'_>,
    signers: &[Signer<'_, '_>],
) -> ProgramResult {
    invoke_transact_on(&POOL_PROGRAM_ID, args, accounts, signers)
}

#[inline(never)]
fn invoke_transact_on(
    program_id: &Address,
    args: &TransactArgs,
    accounts: &TransactAccounts<'_>,
    signers: &[Signer<'_, '_>],
) -> ProgramResult {
    crate::program_id::retain_devnet_sentinel();
    let data = args.encode()?;
    let metas = accounts.instruction_accounts(args);
    let ix = InstructionView { program_id, data: data.as_slice(), accounts: &metas };
    invoke_signed(&ix, &accounts.views(), signers)
}
