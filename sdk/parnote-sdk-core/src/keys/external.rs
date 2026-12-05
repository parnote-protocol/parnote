// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wallet root from an external Solana wallet (Wallet Standard `signMessage`),
//! so browser and hardware-wallet users keep their main seed in Phantom,
//! Backpack or Solflare (`MIRROR_AND_REGISTRY.md` Section 8.1).
//!
//! Ed25519 signatures are deterministic (RFC 8032), so the same wallet signing
//! the same message always yields the same signature. The message binds the
//! network (`mainnet-beta` / `devnet`) and the pinned pool program, so a
//! signature given to a devnet demo never derives a mainnet root.
//!
//! **Residual risk (Wallet Standard):** `signMessage` carries no origin a
//! wallet enforces. Any website can ask for the same text, and a user who
//! approves hands it the signature. The signature alone therefore never is
//! the root: the root mixes in a user passphrase through scrypt (`N = 2^16`,
//! `r = 8`, `p = 1`, 64 MiB), so a phished signature without the passphrase
//! derives nothing. Signature-only roots are possible only with an explicit
//! opt-in ([`ExternalRootPolicy::allow_signature_only`]) and are phishable.
//!
//! The SDK verifies the signature strictly against the wallet key (weak keys
//! rejected) before using it, and the setup flow asks for the signature twice
//! and refuses a wallet whose two signatures differ (a non-deterministic
//! signer would lose the user's shielded funds). Hardware wallets that wrap
//! `signMessage` in the off-chain message envelope produce a different
//! signature and cannot use this path: [`classify_derivation_signature`]
//! recognises such a signature so a client can explain the refusal and fall
//! back to a local seed instead of reporting a generic verification failure.

use alloc::{string::String, vec::Vec};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::{Result, err},
    keys::WalletRoot,
    solana::{message::verify_strict, pubkey::Pubkey},
};

/// Domain separator of the derivation message.
pub const DERIVATION_DOMAIN: &str = "parnote-derive-v3";
/// HMAC key of the root.
pub const ROOT_TAG: &[u8] = b"parnote-ext-signer-root-v3";
/// scrypt salt tag of the passphrase stretch.
pub const PASSPHRASE_TAG: &[u8] = b"parnote-ext-passphrase-v1";
/// scrypt parameters: `log2(N) = 16`, `r = 8`, `p = 1`, 32-byte output.
pub const SCRYPT_LOG_N: u8 = 16;
pub const SCRYPT_R: u32 = 8;
pub const SCRYPT_P: u32 = 1;

/// The Solana cluster the root belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Network {
    MainnetBeta,
    Devnet,
}

impl Network {
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::MainnetBeta => "mainnet-beta",
            Network::Devnet => "devnet",
        }
    }
}

/// How the root may be derived.
#[derive(Clone, Copy, Debug)]
pub struct ExternalRootPolicy<'a> {
    /// The user passphrase mixed in through scrypt (`None` or empty: none).
    pub passphrase: Option<&'a str>,
    /// Opt in to a signature-only root (phishable by any site that obtains
    /// the same signature). Off by default.
    pub allow_signature_only: bool,
}

/// The exact UTF-8 message the external wallet signs.
pub fn derivation_message(wallet: &Pubkey, network: Network, pool_program: &Pubkey) -> Vec<u8> {
    let s: String = alloc::format!(
        "Parnote wallet key derivation\n\nSign this message to derive your Parnote shielded keys. It is not a transaction and costs nothing. Only sign it on a Parnote client.\n\nWallet: {}\nNetwork: {}\nPool: {}\nDomain: {}",
        wallet.to_base58(),
        network.as_str(),
        pool_program.to_base58(),
        DERIVATION_DOMAIN
    );
    s.into_bytes()
}

fn binding(wallet: &Pubkey, network: Network, pool_program: &Pubkey) -> Vec<u8> {
    let mut b = Vec::with_capacity(96);
    b.extend_from_slice(&wallet.0);
    b.push(network.as_str().len() as u8);
    b.extend_from_slice(network.as_str().as_bytes());
    b.extend_from_slice(&pool_program.0);
    b
}

/// `scrypt(passphrase, SHA256("parnote-ext-passphrase-v1" || binding), N = 2^16, r = 8, p = 1, 32)`.
pub fn stretch_passphrase(
    passphrase: &str,
    wallet: &Pubkey,
    network: Network,
    pool_program: &Pubkey,
) -> Result<Zeroizing<[u8; 32]>> {
    let salt: [u8; 32] = Sha256::new()
        .chain_update(PASSPHRASE_TAG)
        .chain_update(binding(wallet, network, pool_program))
        .finalize()
        .into();
    let params = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, 32).map_err(|e| err!(Config, "scrypt: {e}"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), &salt, &params, out.as_mut()).map_err(|e| err!(Crypto, "scrypt: {e}"))?;
    Ok(out)
}

/// Verifies `sig` strictly over [`derivation_message`] and derives the root:
/// `HMAC-SHA512("parnote-ext-signer-root-v3", sig || binding || stretched)`,
/// where `stretched` is the scrypt output of the passphrase (absent only
/// with the signature-only opt-in).
pub fn root_from_signature(
    wallet: &Pubkey,
    sig: &[u8; 64],
    network: Network,
    pool_program: &Pubkey,
    policy: &ExternalRootPolicy<'_>,
) -> Result<WalletRoot> {
    if !verify_strict(wallet, &derivation_message(wallet, network, pool_program), sig) {
        return Err(err!(Crypto, "derivation signature does not verify (or the wallet key is weak)"));
    }
    let pass = policy.passphrase.filter(|p| !p.is_empty());
    if pass.is_none() && !policy.allow_signature_only {
        return Err(err!(
            Refused,
            "an external-wallet root needs a passphrase; a signature-only root is phishable and needs an explicit opt-in"
        ));
    }
    let mut m = Hmac::<Sha512>::new_from_slice(ROOT_TAG).expect("key");
    m.update(sig);
    m.update(&binding(wallet, network, pool_program));
    if let Some(p) = pass {
        let st = stretch_passphrase(p, wallet, network, pool_program)?;
        m.update(st.as_ref());
    }
    let mut out: [u8; 64] = m.finalize().into_bytes().into();
    let root = WalletRoot::from_bytes(out);
    out.zeroize();
    Ok(root)
}

/// First-time setup: two signatures over the same message must be identical.
pub fn root_from_signatures_checked(
    wallet: &Pubkey,
    first: &[u8; 64],
    second: &[u8; 64],
    network: Network,
    pool_program: &Pubkey,
    policy: &ExternalRootPolicy<'_>,
) -> Result<WalletRoot> {
    if first != second {
        return Err(err!(Refused, "the wallet signs non-deterministically; it cannot hold a Parnote root"));
    }
    root_from_signature(wallet, first, network, pool_program, policy)
}

/// Signing domain of the Solana off-chain message envelope.
pub const OFFCHAIN_SIGNING_DOMAIN: &[u8; 16] = b"\xffsolana offchain";

/// What a signature returned by a wallet's `signMessage` covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DerivationSignatureKind {
    /// It verifies strictly over the raw derivation message: usable.
    Raw,
    /// It verifies only over an off-chain message envelope of the derivation
    /// message (hardware wallets, some Ledger flows): never usable for a root
    /// (Section 8.1); the client falls back to a local seed.
    OffchainEnvelope,
    /// It verifies over neither (wrong wallet, weak key, tampered bytes).
    Invalid,
}

/// Every envelope encoding a wallet may have signed instead of `message`:
/// the version 0 header of `solana sign-offchain-message`
/// (`domain || 0x00 || format || u16_le(len) || message`) and the extended
/// version 0 header with a zero application domain and the signer list
/// (`domain || 0x00 || app_domain[32] || format || 0x01 || signer || u16_le(len) || message`),
/// each for the three message formats (restricted ASCII, limited UTF-8,
/// extended UTF-8). Used only for detection.
pub fn offchain_envelope_candidates(message: &[u8], signer: &Pubkey) -> Vec<Vec<u8>> {
    let Ok(len) = u16::try_from(message.len()) else { return Vec::new() };
    let mut out = Vec::with_capacity(6);
    for format in 0u8..=2 {
        let mut legacy = Vec::with_capacity(20 + message.len());
        legacy.extend_from_slice(OFFCHAIN_SIGNING_DOMAIN);
        legacy.push(0);
        legacy.push(format);
        legacy.extend_from_slice(&len.to_le_bytes());
        legacy.extend_from_slice(message);
        out.push(legacy);

        let mut extended = Vec::with_capacity(86 + message.len());
        extended.extend_from_slice(OFFCHAIN_SIGNING_DOMAIN);
        extended.push(0);
        extended.extend_from_slice(&[0u8; 32]);
        extended.push(format);
        extended.push(1);
        extended.extend_from_slice(&signer.0);
        extended.extend_from_slice(&len.to_le_bytes());
        extended.extend_from_slice(message);
        out.push(extended);
    }
    out
}

/// Classifies a `signMessage` result for [`derivation_message`]
/// (Section 8.1 off-chain envelope detection).
pub fn classify_derivation_signature(
    wallet: &Pubkey,
    sig: &[u8; 64],
    network: Network,
    pool_program: &Pubkey,
) -> DerivationSignatureKind {
    let msg = derivation_message(wallet, network, pool_program);
    if verify_strict(wallet, &msg, sig) {
        return DerivationSignatureKind::Raw;
    }
    if offchain_envelope_candidates(&msg, wallet).iter().any(|env| verify_strict(wallet, env, sig)) {
        return DerivationSignatureKind::OffchainEnvelope;
    }
    DerivationSignatureKind::Invalid
}
