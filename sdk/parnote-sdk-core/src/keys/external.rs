// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wallet root from an external Solana wallet (Wallet Standard `signMessage`),
//! so browser and hardware-wallet users keep their main seed in Phantom,
//! Backpack or Solflare.
//!
//! Ed25519 signatures are deterministic (RFC 8032), so the same wallet signing
//! the same message always yields the same root. The SDK verifies the
//! signature against the wallet key before using it, and the setup flow asks
//! for the signature twice and refuses a wallet whose two signatures differ
//! (a non-deterministic signer would lose the user's shielded funds).

use alloc::{string::String, vec::Vec};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::Sha512;

use crate::{
    error::{Result, err},
    keys::WalletRoot,
    solana::pubkey::Pubkey,
};

/// Domain separator of the derivation message.
pub const DERIVATION_DOMAIN: &str = "parnote-derive-v3";

/// The exact UTF-8 message the external wallet signs.
pub fn derivation_message(wallet: &Pubkey) -> Vec<u8> {
    let s: String = alloc::format!(
        "Parnote wallet key derivation\n\nSign this message to derive your Parnote shielded keys. It is not a transaction and costs nothing. Only sign it on a Parnote client.\n\nWallet: {}\nDomain: {}",
        wallet.to_base58(),
        DERIVATION_DOMAIN
    );
    s.into_bytes()
}

/// Verifies `sig` over [`derivation_message`] and derives the wallet root.
pub fn root_from_signature(wallet: &Pubkey, sig: &[u8; 64]) -> Result<WalletRoot> {
    let vk = VerifyingKey::from_bytes(&wallet.0).map_err(|e| err!(Crypto, "wallet key: {e}"))?;
    vk.verify(&derivation_message(wallet), &Signature::from_bytes(sig))
        .map_err(|_| err!(Crypto, "derivation signature does not verify"))?;
    let mut m = Hmac::<Sha512>::new_from_slice(b"parnote-ext-signer-root-v3").expect("key");
    m.update(sig);
    m.update(&wallet.0);
    Ok(WalletRoot::from_bytes(m.finalize().into_bytes().into()))
}

/// First-time setup: two signatures over the same message must be identical.
pub fn root_from_signatures_checked(wallet: &Pubkey, first: &[u8; 64], second: &[u8; 64]) -> Result<WalletRoot> {
    if first != second {
        return Err(err!(Refused, "the wallet signs non-deterministically; it cannot hold a Parnote root"));
    }
    root_from_signature(wallet, first)
}
