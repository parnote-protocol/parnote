// SPDX-License-Identifier: MIT OR Apache-2.0
//! The deployable `parnote-escrow-secp256k1` SBPFv3 program.
//!
//! This crate only declares the Pinocchio entrypoint, the no-heap allocator
//! (`no_allocator!`: any allocation aborts the transaction) and the `no_std`
//! panic handler. All instruction logic lives in the `parnote-escrow-secp256k1` crate
//! (`parnote_escrow_secp256k1::processor::process_instruction`). Deployed `--final`.
//! Build with exactly one of the forwarded cluster features `devnet` or
//! `mainnet`.

#![cfg_attr(target_os = "solana", no_std)]
#![deny(unsafe_code)]

#[cfg(target_os = "solana")]
mod entrypoint {
    // One more than the largest instruction (`settle_to_pool`, 13 accounts):
    // Pinocchio ignores accounts beyond this maximum, so a trailing account
    // must stay visible for the processors to reject it (exact account counts).
    pinocchio::program_entrypoint!(parnote_escrow_secp256k1::processor::process_instruction, {
        parnote_escrow_secp256k1::constants::MAX_IX_ACCOUNTS + 1
    });
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();

    // Neodyme SECURITY.TXT V1 metadata embedded in `.rodata` (0 CU runtime overhead).
    #[used]
    static SECURITY_TXT: &[u8] = concat!(
        "=======BEGIN SECURITY.TXT V1=======\0",
        "name\0Parnote Escrow secp256k1\0",
        "project_url\0https://parnote.org\0",
        "contacts\0email:info@parnote.org\0",
        "policy\0https://github.com/parnote-protocol/parnote/blob/main/SECURITY.md\0",
        "source_code\0https://github.com/parnote-protocol/parnote\0",
        "preferred_languages\0en\0",
        "=======END SECURITY.TXT V1=======\0",
    )
    .as_bytes();
}
