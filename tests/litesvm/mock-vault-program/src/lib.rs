// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test-only SBPFv3 mock-vault CPI caller program.
//!
//! Signs on behalf of one or two 0-data System-owned vault PDAs derived with
//! seeds `["mock-vault", &[tag], &[bump]]` and forwards an arbitrary inner
//! instruction (`accounts[0]` = target escrow program, `accounts[1..]` = inner
//! accounts) via `invoke_signed`. Any inner account whose address matches one
//! of the derived vault PDAs is upgraded to `is_signer = true`.
//!
//! Wire format of `data`:
//! - `data[0]`: `num_signers` (`1` or `2`)
//! - `data[1 .. 1 + 2 * num_signers]`: pairs `[tag, bump]`
//! - `data[1 + 2 * num_signers ..]`: inner instruction data forwarded verbatim.

#![cfg_attr(target_os = "solana", no_std)]
#![forbid(unsafe_code)]

use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::{Seed, Signer, invoke_signed},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
};

const SEED_PREFIX: &[u8] = b"mock-vault";

#[cfg(target_os = "solana")]
mod entrypoint {
    pinocchio::program_entrypoint!(super::process_instruction, 10);
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

fn dispatch<const N: usize>(
    target: &Address,
    inner_data: &[u8],
    rest: &[AccountView],
    pda_a: &Address,
    pda_b: Option<&Address>,
    signers: &[Signer<'_, '_>],
) -> ProgramResult {
    let metas: [InstructionAccount<'_>; N] = core::array::from_fn(|i| {
        let a = &rest[i];
        let is_pda = a.address() == pda_a || pda_b.is_some_and(|b| a.address() == b);
        InstructionAccount::new(a.address(), a.is_writable(), a.is_signer() || is_pda)
    });
    let views: [&AccountView; N] = core::array::from_fn(|i| &rest[i]);
    let ix = InstructionView { program_id: target, data: inner_data, accounts: &metas };
    invoke_signed(&ix, &views, signers)
}

/// Entrypoint processor.
pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let Some((&n_signers, after_n)) = data.split_first() else {
        return Err(ProgramError::InvalidInstructionData);
    };
    if n_signers == 0 || n_signers > 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let hdr_len = (n_signers as usize) * 2;
    if after_n.len() < hdr_len {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (hdr, inner_data) = after_n.split_at(hdr_len);
    let Some((target_acc, rest)) = accounts.split_first() else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let target = target_acc.address();

    let tag0 = [hdr[0]];
    let bump0 = [hdr[1]];
    let pda0 = Address::create_program_address(&[SEED_PREFIX, &tag0, &bump0], program_id)
        .map_err(|_| ProgramError::InvalidSeeds)?;
    let seeds0 = [Seed::from(SEED_PREFIX), Seed::from(&tag0), Seed::from(&bump0)];

    if n_signers == 1 {
        let signers = [Signer::from(&seeds0)];
        return match rest.len() {
            2 => dispatch::<2>(target, inner_data, rest, &pda0, None, &signers),
            3 => dispatch::<3>(target, inner_data, rest, &pda0, None, &signers),
            4 => dispatch::<4>(target, inner_data, rest, &pda0, None, &signers),
            5 => dispatch::<5>(target, inner_data, rest, &pda0, None, &signers),
            6 => dispatch::<6>(target, inner_data, rest, &pda0, None, &signers),
            7 => dispatch::<7>(target, inner_data, rest, &pda0, None, &signers),
            _ => Err(ProgramError::InvalidArgument),
        };
    }

    let tag1 = [hdr[2]];
    let bump1 = [hdr[3]];
    let pda1 = Address::create_program_address(&[SEED_PREFIX, &tag1, &bump1], program_id)
        .map_err(|_| ProgramError::InvalidSeeds)?;
    let seeds1 = [Seed::from(SEED_PREFIX), Seed::from(&tag1), Seed::from(&bump1)];
    let signers = [Signer::from(&seeds0), Signer::from(&seeds1)];
    match rest.len() {
        2 => dispatch::<2>(target, inner_data, rest, &pda0, Some(&pda1), &signers),
        3 => dispatch::<3>(target, inner_data, rest, &pda0, Some(&pda1), &signers),
        4 => dispatch::<4>(target, inner_data, rest, &pda0, Some(&pda1), &signers),
        5 => dispatch::<5>(target, inner_data, rest, &pda0, Some(&pda1), &signers),
        6 => dispatch::<6>(target, inner_data, rest, &pda0, Some(&pda1), &signers),
        7 => dispatch::<7>(target, inner_data, rest, &pda0, Some(&pda1), &signers),
        _ => Err(ProgramError::InvalidArgument),
    }
}
