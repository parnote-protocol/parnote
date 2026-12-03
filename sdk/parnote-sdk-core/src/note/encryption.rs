// SPDX-License-Identifier: MIT OR Apache-2.0
//! Frozen `89 B` note encryption (`ND-25`, normative in
//! `MIRROR_AND_REGISTRY.md` Section 7).
//!
//! ```text
//! epk      = X25519(esk, 9)                                   esk: 32 bytes from a CSPRNG
//! shared   = X25519(esk, view_pub)                            all-zero output rejects
//! okm      = HKDF-SHA256(salt = "parnote-note-v3", ikm = shared, info = epk || view_pub, L = 45)
//! key      = okm[0..32]; nonce = okm[32..44]; view_tag = okm[44]
//! pt       = u64_le(amount) || blind[32]                      blind big-endian, < r
//! aad      = "parnote-note-v3" || epk || view_tag
//! ct       = epk[32] || view_tag[1] || ChaCha20-Poly1305(key, nonce, pt, aad)[40 + 16]   = 89 bytes
//! ```
//!
//! The KDF tag `parnote-note-v3` is distinct from `parnote-ct-v3` (the
//! `ext_hash` ciphertext digest tag). Every key is single-use (fresh `esk`),
//! so the derived nonce never repeats under one key. The recipient computes
//! one X25519 per ciphertext and compares `view_tag` before running the AEAD.

use chacha20poly1305::{
    ChaCha20Poly1305, Key, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use rand_core::{CryptoRng, RngCore};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::{
    consts::CT_LEN,
    crypto::bn254::is_canonical,
    error::{Result, err},
};

pub const NOTE_KDF_TAG: &[u8] = b"parnote-note-v3";
pub const PLAINTEXT_LEN: usize = 40;

struct Derived {
    key: [u8; 32],
    nonce: [u8; 12],
    view_tag: u8,
}

impl Drop for Derived {
    fn drop(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
    }
}

fn derive(shared: &[u8; 32], epk: &[u8; 32], view_pub: &[u8; 32]) -> Derived {
    let hk = Hkdf::<Sha256>::new(Some(NOTE_KDF_TAG), shared);
    let mut info = [0u8; 64];
    info[..32].copy_from_slice(epk);
    info[32..].copy_from_slice(view_pub);
    let mut okm = [0u8; 45];
    hk.expand(&info, &mut okm).expect("45 bytes is a valid HKDF length");
    let d = Derived {
        key: okm[..32].try_into().expect("32"),
        nonce: okm[32..44].try_into().expect("12"),
        view_tag: okm[44],
    };
    okm.zeroize();
    d
}

fn aad(epk: &[u8; 32], view_tag: u8) -> [u8; 48] {
    let mut a = [0u8; 48];
    a[..15].copy_from_slice(NOTE_KDF_TAG);
    a[15..47].copy_from_slice(epk);
    a[47] = view_tag;
    a
}

/// Encrypts `(amount, blind)` to `view_pub` with an explicit ephemeral secret.
/// Only for vector generation (`test-vectors` feature): reusing an `esk` for
/// one recipient reuses the key and nonce. Production code uses [`encrypt`].
#[cfg(feature = "test-vectors")]
pub fn encrypt_with_esk(esk: &[u8; 32], view_pub: &[u8; 32], amount: u64, blind: &[u8; 32]) -> Result<[u8; CT_LEN]> {
    encrypt_esk(esk, view_pub, amount, blind)
}

fn encrypt_esk(esk: &[u8; 32], view_pub: &[u8; 32], amount: u64, blind: &[u8; 32]) -> Result<[u8; CT_LEN]> {
    if !is_canonical(blind) {
        return Err(err!(Encoding, "blinding factor is not a canonical BN254 scalar"));
    }
    let sk = StaticSecret::from(*esk);
    let epk = PublicKey::from(&sk).to_bytes();
    let shared = sk.diffie_hellman(&PublicKey::from(*view_pub));
    if !shared.was_contributory() {
        return Err(err!(Crypto, "low-order view key"));
    }
    let d = derive(shared.as_bytes(), &epk, view_pub);
    let mut pt = [0u8; PLAINTEXT_LEN];
    pt[..8].copy_from_slice(&amount.to_le_bytes());
    pt[8..].copy_from_slice(blind);
    let body = ChaCha20Poly1305::new(Key::from_slice(&d.key))
        .encrypt(Nonce::from_slice(&d.nonce), Payload { msg: &pt, aad: &aad(&epk, d.view_tag) })
        .map_err(|_| err!(Crypto, "AEAD encryption failed"))?;
    pt.zeroize();
    let mut out = [0u8; CT_LEN];
    out[..32].copy_from_slice(&epk);
    out[32] = d.view_tag;
    out[33..].copy_from_slice(&body);
    Ok(out)
}

/// Encrypts a note to `view_pub` with a fresh ephemeral key from a CSPRNG.
pub fn encrypt<R: RngCore + CryptoRng>(
    rng: &mut R,
    view_pub: &[u8; 32],
    amount: u64,
    blind: &[u8; 32],
) -> Result<[u8; CT_LEN]> {
    let mut esk = [0u8; 32];
    rng.fill_bytes(&mut esk);
    let r = encrypt_esk(&esk, view_pub, amount, blind);
    esk.zeroize();
    r
}

/// A ciphertext of a zero-value note to a throwaway key: indistinguishable
/// filler for unused output slots and terminal exits.
pub fn filler<R: RngCore + CryptoRng>(rng: &mut R) -> [u8; CT_LEN] {
    let mut throwaway = [0u8; 32];
    rng.fill_bytes(&mut throwaway);
    let view_pub = PublicKey::from(&StaticSecret::from(throwaway)).to_bytes();
    throwaway.zeroize();
    encrypt(rng, &view_pub, 0, &[0u8; 32]).expect("canonical zero blind and a contributory key")
}

/// Trial decryption with the recipient's view secret. `None` for a ciphertext
/// that is not addressed to this key (view tag, AEAD or field check fails).
pub fn decrypt(view_secret: &StaticSecret, ct: &[u8; CT_LEN]) -> Option<(u64, [u8; 32])> {
    let epk: [u8; 32] = ct[..32].try_into().expect("32");
    let shared = view_secret.diffie_hellman(&PublicKey::from(epk));
    if !shared.was_contributory() {
        return None;
    }
    let view_pub = PublicKey::from(view_secret).to_bytes();
    let d = derive(shared.as_bytes(), &epk, &view_pub);
    if d.view_tag != ct[32] {
        return None;
    }
    let mut pt = ChaCha20Poly1305::new(Key::from_slice(&d.key))
        .decrypt(Nonce::from_slice(&d.nonce), Payload { msg: &ct[33..], aad: &aad(&epk, d.view_tag) })
        .ok()?;
    let amount = u64::from_le_bytes(pt[..8].try_into().ok()?);
    let blind: [u8; 32] = pt[8..40].try_into().ok()?;
    pt.zeroize();
    is_canonical(&blind).then_some((amount, blind))
}

/// Per-ciphertext disclosure key for the Origin Receipt: the X25519 shared
/// secret of one note. It decrypts exactly that ciphertext and nothing else.
pub fn disclosure_key(view_secret: &StaticSecret, ct: &[u8; CT_LEN]) -> Option<[u8; 32]> {
    let epk: [u8; 32] = ct[..32].try_into().expect("32");
    let shared = view_secret.diffie_hellman(&PublicKey::from(epk));
    shared.was_contributory().then(|| *shared.as_bytes())
}

/// Decrypts with a disclosed shared secret (receipt verifiers).
pub fn decrypt_with_shared(shared: &[u8; 32], view_pub: &[u8; 32], ct: &[u8; CT_LEN]) -> Option<(u64, [u8; 32])> {
    if *shared == [0u8; 32] {
        // A non-contributory shared secret is never a valid disclosure (Section 7.2).
        return None;
    }
    let epk: [u8; 32] = ct[..32].try_into().expect("32");
    let d = derive(shared, &epk, view_pub);
    if d.view_tag != ct[32] {
        return None;
    }
    let pt = ChaCha20Poly1305::new(Key::from_slice(&d.key))
        .decrypt(Nonce::from_slice(&d.nonce), Payload { msg: &ct[33..], aad: &aad(&epk, d.view_tag) })
        .ok()?;
    let amount = u64::from_le_bytes(pt[..8].try_into().ok()?);
    let blind: [u8; 32] = pt[8..40].try_into().ok()?;
    is_canonical(&blind).then_some((amount, blind))
}

/// X25519 public key of a view secret.
pub fn view_public(view_secret: &StaticSecret) -> [u8; 32] {
    PublicKey::from(view_secret).to_bytes()
}
