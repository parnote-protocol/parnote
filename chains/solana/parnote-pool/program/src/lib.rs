// SPDX-License-Identifier: MIT OR Apache-2.0
//! The deployable `parnote-pool` SBPFv3 program.
//!
//! This crate only declares the Pinocchio entrypoint, the no-heap allocator
//! (`no_allocator!`: any allocation aborts the transaction) and the `no_std`
//! panic handler. All instruction logic lives in the `parnote-pool` crate
//! (`parnote_pool::processor::process_instruction`). Deployed `--final`.

#![cfg_attr(target_os = "solana", no_std)]

#[cfg(target_os = "solana")]
mod entrypoint {
    pinocchio::program_entrypoint!(parnote_pool::processor::process_instruction, {
        parnote_cpi::TRANSACT_ACCOUNTS_LEN
    });
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}
