// SPDX-License-Identifier: MIT OR Apache-2.0
//! # `parnote-ffi-uniffi`
//!
//! Thin, zero-business-logic UniFFI mobile FFI layer over `parnote-sdk-core`
//! targeting Android (Kotlin/Java) and iOS (Swift) wallets.
//!
//! Every cryptographic primitive, wire encoder, quorum check, WAL integrity
//! invariant, swap state transition, pin verification, and Origin Receipt rule
//! runs inside `parnote-sdk-core`.

uniffi::setup_scaffolding!();

pub mod callbacks;
pub mod client;
pub mod error;
mod router_actor;
pub mod session;
mod transport;
pub mod types;
mod wallet_state;

pub use callbacks::{
    CryptoNoteChainWalletCallback, CryptoNoteChainWalletTwoPhaseCallback, HttpTransportCallback,
    MonotonicClockCallback, WalHeadStore,
};
pub use client::ParnoteClient;
pub use error::{FfiResult, ParnoteError};
pub use session::ParnoteSwapSession;
pub use types::*;

use parnote_sdk_core::{
    hex,
    keys::{
        WalletRoot, derive_bip39_mnemonic_from_external,
        external::{ExternalRootPolicy, derivation_message, root_from_signature},
        generate_mnemonic,
    },
    note::address::ShieldedAddress,
    platform::native::OsRng,
    rpc::validate_wss_url,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{error::guard_ffi, types::parse_pubkey};

/// Returns the crate version of `parnote-ffi-uniffi`.
#[uniffi::export]
pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

/// Generates a fresh 24-word English BIP-39 mnemonic using `OsRng`.
#[uniffi::export]
pub fn generate_mnemonic_24() -> String {
    generate_mnemonic(&mut OsRng)
}

/// One-way ADR-004 bridge from a canonical 32-byte external wallet secret
/// (such as a Zephyr or Monero private spend key) to a deterministic 24-word
/// English BIP-39 mnemonic for Parnote and Solana.
#[uniffi::export]
pub fn derive_parnote_mnemonic_from_external(chain_tag: String, external_secret_32: Vec<u8>) -> FfiResult<String> {
    guard_ffi(move || {
        let mut raw = external_secret_32;
        let mut secret = Zeroizing::new([0u8; 32]);
        let valid = if raw.len() == 32 {
            secret.copy_from_slice(&raw);
            Ok(())
        } else {
            Err(ParnoteError::Encoding { message: "external_secret_32 must be 32 bytes".into() })
        };
        raw.zeroize();
        valid?;
        let mut phrase = derive_bip39_mnemonic_from_external(&chain_tag, &secret).map_err(ParnoteError::from)?;
        Ok(std::mem::take(&mut *phrase))
    })
}

/// Derives a generic 32-byte deterministic target-chain wallet seed from a
/// 24-word Parnote BIP-39 mnemonic and passphrase (ADR-004).
#[uniffi::export]
pub fn derive_target_wallet_seed_from_mnemonic(
    mnemonic: String,
    passphrase: String,
    chain_tag: String,
) -> FfiResult<Vec<u8>> {
    guard_ffi(move || {
        let mut phrase = mnemonic;
        let mut pass = passphrase;
        let root_res = WalletRoot::from_mnemonic(&phrase, &pass);
        phrase.zeroize();
        pass.zeroize();
        let root = root_res.map_err(ParnoteError::from)?;
        let seed = root.derive_target_wallet_seed(&chain_tag).map_err(ParnoteError::from)?;
        Ok(seed.to_vec())
    })
}

/// Derives a canonical non-zero Ed25519 scalar spend key (`sc_reduce32`) for
/// CryptoNote chains (`"ZPH"`, `"XMR"`) from a 24-word Parnote BIP-39 mnemonic
/// and passphrase (ADR-004).
#[uniffi::export]
pub fn derive_cryptonote_spend_key_from_mnemonic(
    mnemonic: String,
    passphrase: String,
    chain_tag: String,
) -> FfiResult<Vec<u8>> {
    guard_ffi(move || {
        let mut phrase = mnemonic;
        let mut pass = passphrase;
        let root_res = WalletRoot::from_mnemonic(&phrase, &pass);
        phrase.zeroize();
        pass.zeroize();
        let root = root_res.map_err(ParnoteError::from)?;
        let key = root.derive_cryptonote_spend_key(&chain_tag).map_err(ParnoteError::from)?;
        Ok(key.to_vec())
    })
}

/// Returns the exact UTF-8 message an external Solana wallet signs for
/// `derive_external_signer_root`.
#[uniffi::export]
pub fn external_signer_derivation_message(
    wallet_pubkey: String,
    network: FfiNetwork,
    pool_program_id: String,
) -> FfiResult<Vec<u8>> {
    guard_ffi(|| {
        let w = parse_pubkey(&wallet_pubkey)?;
        let p = parse_pubkey(&pool_program_id)?;
        Ok(derivation_message(&w, network.into(), &p))
    })
}

/// Derives a 64-byte `WalletRoot` from an external Solana wallet's Ed25519
/// signature over `external_signer_derivation_message` (strict Ed25519 verify +
/// scrypt passphrase stretch unless `allow_signature_only` is opted in).
#[uniffi::export]
pub fn derive_external_signer_root(
    wallet_pubkey: String,
    network: FfiNetwork,
    pool_program_id: String,
    signature_bytes: Vec<u8>,
    passphrase: Option<String>,
    allow_signature_only: bool,
) -> FfiResult<Vec<u8>> {
    guard_ffi(|| {
        let w = parse_pubkey(&wallet_pubkey)?;
        let p = parse_pubkey(&pool_program_id)?;
        let sig: [u8; 64] = signature_bytes
            .as_slice()
            .try_into()
            .map_err(|_| ParnoteError::Encoding { message: "Ed25519 signature must be 64 bytes".into() })?;
        let policy = ExternalRootPolicy { passphrase: passphrase.as_deref(), allow_signature_only };
        let root = root_from_signature(&w, &sig, network.into(), &p, &policy).map_err(ParnoteError::from)?;
        Ok(root.as_bytes().to_vec())
    })
}

/// Decodes and validates a base58 Parnote shielded payment address (`0x50`
/// prefix + double-SHA256 checksum + canonical BN254 `owner_pk`).
#[uniffi::export]
pub fn decode_shielded_address(address: String) -> FfiResult<FfiDecodedShieldedAddress> {
    guard_ffi(|| {
        let a = ShieldedAddress::decode(&address).map_err(ParnoteError::from)?;
        Ok(FfiDecodedShieldedAddress { owner_pk_hex: hex::encode(&a.owner_pk), view_pub_hex: hex::encode(&a.view_pub) })
    })
}

/// Validates a WebSocket RPC URL against `MIRROR_AND_REGISTRY.md` Section 5.4
/// (`wss://` to public host, or `ws(s)://` to `.onion`, or private when
/// `allow_private` is true).
#[uniffi::export]
pub fn validate_wss_endpoint_url(url: String, allow_private: bool) -> FfiResult<()> {
    guard_ffi(|| validate_wss_url(&url, allow_private).map_err(ParnoteError::from))
}
