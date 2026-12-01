// SPDX-License-Identifier: MIT OR Apache-2.0
//! Parnote v3 Gate 2 stateful differential fuzzer.
//!
//! Each fuzz input is a configuration byte (escrow fee build, fresh or
//! prefixed start) followed by an arbitrary interleaving of actions:
//! `initialize`, top-level `transact` (valid fixture proofs and malformed
//! variants), `open_swap_public`, `create_swap`, `fund_swap_from_pool`,
//! `close_unfunded`, `set_ready`, `claim`, `refund`, `punish`,
//! `cancel_mutual`, `settle_to_pool`, `settle_public`, `close_settled_state`,
//! clock warps, same-slot transactions, griefer dust donations, custom swap
//! terms and two-instruction transactions (`Batch2`). Every transaction action
//! carries a processor-guard fault (signers, authorities, vaults, program IDs,
//! pool accounts, nullifier PDAs, writability, account counts, calldata
//! length) whose exact error the engine predicts in the programs' check order.
//! Every action runs on the compiled SBPFv3 ELFs in `LiteSVM` and on
//! `spec/ref-state-machine`, and the two must agree exactly after every step
//! (see [`engine`]). See `README.md` for the proof-pool design and the
//! campaign runner.

#![forbid(unsafe_code)]

pub mod engine;
pub mod input;

pub use engine::run;
