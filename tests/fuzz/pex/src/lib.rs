// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 5 PEX stateful differential fuzzers: the compiled SBPFv3 ELFs of
//! `parnote-bond` ([`pex_bond`], target `bond_differential`) and
//! `parnote-escrow-secp256k1` ([`pex_secp`], target `secp_differential`) in
//! `LiteSVM` versus `spec/ref-state-machine-pex`.
//!
//! A separate crate from the Gate 2 fuzzer in `..` (whose engine does not
//! compile against the current `spec/ref-state-machine` API on `main` since
//! commit `f4f726b`; see the Phase 5 overnight report), so these targets build
//! and run independently of it.

#![forbid(unsafe_code)]

pub mod pex_bond;
pub mod pex_secp;
