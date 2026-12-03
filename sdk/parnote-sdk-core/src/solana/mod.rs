// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimal, dependency-light Solana wire layer (addresses, PDAs, messages,
//! transactions, compute budget, rent rules). It never touches the network.

pub mod build;
pub mod compute_budget;
pub mod message;
pub mod pubkey;
pub mod rent;

pub use message::{AccountMeta, Instruction, LookupTable, Message, Transaction};
pub use pubkey::Pubkey;

/// Ed25519 keypair helpers.
pub mod keypair {
    use ed25519_dalek::SigningKey;

    use super::Pubkey;

    /// The address of a signing key.
    pub fn pubkey(k: &SigningKey) -> Pubkey {
        Pubkey(k.verifying_key().to_bytes())
    }
}
