// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared harness of the Parnote v3 Gate 2 `LiteSVM` adversarial suite
//! (`tests/litesvm/tests/`) and of the stateful differential fuzzer
//! (`tests/fuzz/`).
//!
//! Everything here is written against the frozen specification (`spec/`), not
//! against the production crates: the instruction encoders, `ext_hash`, the
//! sync accumulator, the `PoolState` and `EscrowState` layouts and the Ed25519
//! point rules are independent re-implementations, so a test that compares them
//! with the compiled ELFs is a genuine differential check.
//!
//! - [`codes`]: the programs' custom error codes.
//! - [`consts`]: program IDs, test actors, ELF builds and fixture swap terms.
//! - [`svm`]: the mainnet-parity `LiteSVM` runtime (KS1-F10), the test
//!   environment, the canonical pool prefix and transaction helpers.
//! - [`pool`]: `parnote-pool` instruction builders, the `DEVNET_TEST_ONLY` proof
//!   fixtures, `ext_hash`, the sync accumulator and the `PoolState` view.
//! - [`escrow`]: `SwapTermsV3`, `parnote-escrow-ed25519` instruction builders and
//!   the 400-byte and 220-byte `EscrowState` layouts.
//! - [`curve`]: Ed25519 helpers (`escrow_point_check`, `H_s`, Section 9 keys).
//! - [`wire`]: Tx v0 with the frozen address lookup table and exact sizes.
//! - [`pex`]: Phase 5 PEX `parnote-bond` and `parnote-escrow-secp256k1` builders,
//!   layouts and Taproot reconstruction (draft specs).

#![forbid(unsafe_code)]

pub mod codes;
pub mod consts;
pub mod curve;
pub mod escrow;
pub mod pex;
pub mod pool;
pub mod svm;
pub mod wire;

/// Lower-case hex encoding.
pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Hex decoding (panics on malformed input: fixtures are trusted test data).
pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit")).collect()
}

/// Decodes exactly 32 bytes of hex.
pub fn hex32(s: &str) -> [u8; 32] {
    hex(s).try_into().expect("32 bytes")
}
