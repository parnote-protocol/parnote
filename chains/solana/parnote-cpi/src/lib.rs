// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-cpi`: the only supported way for an on-chain adapter to call
//! `parnote-pool` `transact` (`spec/CPI_INTERFACE.md`).
//!
//! The crate contains no logic that the pool trusts. `parnote-pool` re-parses
//! and re-checks every byte (`spec/PROTOCOL_POOL.md` Section 5.2.3); the pool
//! reuses this crate only for the frozen wire layout and the `ext_hash`
//! formula, so that adapters, the SDK and the pool share one implementation of
//! each byte encoding.
//!
//! | Item | Spec |
//! | :--- | :--- |
//! | [`POOL_PROGRAM_ID`] | `CPI_INTERFACE.md` Section 2 |
//! | [`TransactArgs`], [`TransactArgs::encode`], [`TransactView`] | `PROTOCOL_POOL.md` Section 5.2.2 |
//! | [`TransactAccounts`] | `PROTOCOL_POOL.md` Section 5.2.1 |
//! | [`ext_hash`], [`ext_hash_from_inputs`] | `PROTOCOL_POOL.md` Section 6 |
//! | [`pack_amounts`], [`unpack_amounts`] | `PROTOCOL_POOL.md` Section 7.1 |
//! | [`parse_return_data`], [`read_transact_return_data`] | `PROTOCOL_POOL.md` Section 12, `CPI_INTERFACE.md` Section 4 |
//! | [`invoke_transact`], [`invoke_transact_signed`] | `CPI_INTERFACE.md` Section 3 |
//! | [`recipient_signer_required`] | `PROTOCOL_POOL.md` Section 5.2.1 rule 4 |
//!
//! The crate is `no_std`, never allocates, and compiles for SBPF and host targets.

#![no_std]
#![forbid(unsafe_code)]

mod accounts;
mod amounts;
mod args;
mod error;
mod ext;
pub mod hash;
mod return_data;

pub use accounts::{TransactAccounts, invoke_transact, invoke_transact_signed};
pub use amounts::{pack_amounts, unpack_amounts};
pub use args::{EncodedTransact, TransactArgs, TransactView};
pub use error::CpiError;
pub use ext::{ExtHashInputs, ct_hash, ext_hash, ext_hash_from_inputs, ext_preimage};
pub use pinocchio::Address;
pub use return_data::{encode_return_data, parse_return_data, read_transact_return_data};

/// The pinned `parnote-pool` program ID.
///
/// **Placeholder until the Phase 5 `--final` deployment.** The 32 bytes are the
/// ASCII string `parnote-pool-UNSET-PHASE5-DEPLOY`, which is neither the System
/// program nor any deployed program. Phase 5 replaces it with the real program
/// ID in the same signed commit that records the deployed ELF hash. The pool
/// itself never reads this constant: it always uses the runtime `program_id`.
pub const POOL_PROGRAM_ID: Address = Address::new_from_array(*b"parnote-pool-UNSET-PHASE5-DEPLOY");

/// `initialize` discriminator (`PROTOCOL_POOL.md` Section 5.1).
pub const IX_INITIALIZE: u8 = 0x00;
/// `transact` discriminator (`PROTOCOL_POOL.md` Section 5.2).
pub const IX_TRANSACT: u8 = 0x01;

/// Compressed Groth16 proof length, `-A || B || C` (`PROTOCOL_POOL.md` Section 7.2).
pub const PROOF_LEN: usize = 128;
/// Fixed note ciphertext length (`PROTOCOL_POOL.md` Section 14).
pub const CT_LEN: usize = 89;
/// `flags` bit 0: the fee recipient is bound into `ext_hash`.
pub const FLAG_BIND_FEE_RECIPIENT: u8 = 0x01;
/// `flags` bit 1: a 32-byte `adapter_data_hash` is appended and bound.
pub const FLAG_HAS_ADAPTER_DATA_HASH: u8 = 0x02;
/// All defined `flags` bits; every other bit is reserved and MUST be zero.
pub const FLAGS_DEFINED: u8 = FLAG_BIND_FEE_RECIPIENT | FLAG_HAS_ADAPTER_DATA_HASH;

/// `transact` instruction data length without `adapter_data_hash`.
pub const TRANSACT_DATA_LEN: usize = 494;
/// `transact` instruction data length with `adapter_data_hash`.
pub const TRANSACT_DATA_LEN_WITH_ADAPTER: usize = 526;
/// Number of accounts of `transact` (`PROTOCOL_POOL.md` Section 5.2.1).
pub const TRANSACT_ACCOUNTS_LEN: usize = 10;
/// Length of the `transact` return data `u64_le(leaf_idx) || new_root`.
pub const RETURN_DATA_LEN: usize = 40;

/// `ext_hash` domain tag (14 bytes, no NUL terminator).
pub const EXT_TAG: &[u8; 14] = b"parnote-ext-v3";
/// Ciphertext digest domain tag (13 bytes).
pub const CT_TAG: &[u8; 13] = b"parnote-ct-v3";
/// Sync accumulator domain tag (15 bytes).
pub const SYNC_TAG: &[u8; 15] = b"parnote-sync-v3";
/// The `ext_hash` SHA-256 preimage is always 231 bytes (`PROTOCOL_POOL.md` Section 6).
pub const EXT_PREIMAGE_LEN: usize = 231;

/// Byte offsets of the `transact` instruction data (`PROTOCOL_POOL.md` Section 5.2.2).
pub mod offsets {
    /// Discriminator `0x01`.
    pub const DISCRIMINATOR: usize = 0;
    /// `proof[128]`.
    pub const PROOF: usize = 1;
    /// `root` (BE).
    pub const ROOT: usize = 129;
    /// `nf_0` (BE).
    pub const NF_0: usize = 161;
    /// `nf_1` (BE).
    pub const NF_1: usize = 193;
    /// `cm_0` (BE).
    pub const CM_0: usize = 225;
    /// `cm_1` (BE).
    pub const CM_1: usize = 257;
    /// `public_in` (`u64` LE).
    pub const PUBLIC_IN: usize = 289;
    /// `public_out` (`u64` LE).
    pub const PUBLIC_OUT: usize = 297;
    /// `fee` (`u64` LE).
    pub const FEE: usize = 305;
    /// `root_index` (`u16` LE).
    pub const ROOT_INDEX: usize = 313;
    /// `flags`.
    pub const FLAGS: usize = 315;
    /// `ct_0[89]`.
    pub const CT_0: usize = 316;
    /// `ct_1[89]`.
    pub const CT_1: usize = 405;
    /// `adapter_data_hash[32]`, present iff `flags & FLAG_HAS_ADAPTER_DATA_HASH != 0`.
    pub const ADAPTER_DATA_HASH: usize = 494;
}

/// `public_out > 0 && (flags & FLAG_HAS_ADAPTER_DATA_HASH != 0)`: account #7
/// (`recipient`) MUST then be a signer (`PROTOCOL_POOL.md` Section 5.2.1 rule 4).
#[inline]
pub const fn recipient_signer_required(flags: u8, public_out: u64) -> bool {
    public_out > 0 && (flags & FLAG_HAS_ADAPTER_DATA_HASH) != 0
}

const _: () = {
    assert!(offsets::PROOF + PROOF_LEN == offsets::ROOT);
    assert!(offsets::CT_0 + CT_LEN == offsets::CT_1);
    assert!(offsets::CT_1 + CT_LEN == TRANSACT_DATA_LEN);
    assert!(offsets::ADAPTER_DATA_HASH + 32 == TRANSACT_DATA_LEN_WITH_ADAPTER);
    assert!(EXT_TAG.len() + 32 + 1 + 4 * 32 + 3 * 8 + 32 == EXT_PREIMAGE_LEN);
};
