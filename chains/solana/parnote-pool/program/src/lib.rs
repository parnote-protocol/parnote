// SPDX-License-Identifier: MIT OR Apache-2.0
//! The deployable `parnote-pool` SBPFv3 program.
//!
//! This crate only declares the Pinocchio entrypoint, the no-heap allocator
//! (`no_allocator!`: any allocation aborts the transaction) and the `no_std`
//! panic handler. All instruction logic lives in the `parnote-pool` crate
//! (`parnote_pool::processor::process_instruction`). Deployed `--final`.

#![cfg_attr(target_os = "solana", no_std)]
#![deny(unsafe_code)]

// The `unsafe` inside Pinocchio's `program_entrypoint!`, `no_allocator!` and
// `nostd_panic_handler!` comes from external macro expansions, which rustc
// does not lint, so no `allow(unsafe_code)` is needed: any hand-written
// `unsafe` in this crate is a compile error.
#[cfg(target_os = "solana")]
mod entrypoint {
    // One more than the largest instruction (10 accounts): Pinocchio ignores
    // accounts beyond this maximum, so an 11th account must stay visible for
    // the processors to reject it (they match exact account counts).
    pinocchio::program_entrypoint!(parnote_pool::processor::process_instruction, {
        parnote_cpi::TRANSACT_ACCOUNTS_LEN + 1
    });
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}
