// SPDX-License-Identifier: MIT OR Apache-2.0
//! Password vault for the wallet secret at rest.
//!
//! Layer 1 (here, inside the Worker's `.wasm`): `scrypt(password, salt,
//! N = 2^16, r = 8, p = 1)` derives a 32-byte key that seals the secret with
//! ChaCha20-Poly1305. Layer 2 (in the Worker's JavaScript): the sealed blob is
//! wrapped again with a non-extractable WebCrypto AES-GCM device key kept in
//! IndexedDB, so the stored bytes are useless outside this browser profile
//! even with the password, and the password is useless without the profile.
//!
//! Blob layout: `"PNVAULT1" || salt[16] || nonce[12] || ciphertext || tag[16]`,
//! AAD = the 36-byte header. Plaintext: `kind u8 || len u16_le || secret ||
//! root[64]` where `kind` 0 is a BIP-39 phrase (UTF-8, its passphrase-free
//! root follows), 1 an external-wallet root (no phrase, `len = 0`).

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use rand_core::RngCore;
use zeroize::{Zeroize, Zeroizing};

pub const MAGIC: &[u8; 8] = b"PNVAULT1";
pub const SCRYPT_LOG_N: u8 = 16;
pub const SCRYPT_R: u32 = 8;
pub const SCRYPT_P: u32 = 1;
const HEADER_LEN: usize = 8 + 16 + 12;
/// Minimum password length accepted by [`seal`].
pub const MIN_PASSWORD_CHARS: usize = 10;

/// What the vault holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretKind {
    Mnemonic = 0,
    ExternalRoot = 1,
}

/// An opened vault. Zeroized on drop.
pub struct Opened {
    pub kind: SecretKind,
    pub phrase: Zeroizing<String>,
    pub root: Zeroizing<[u8; 64]>,
}

impl core::fmt::Debug for Opened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened").field("kind", &self.kind).finish_non_exhaustive()
    }
}

fn kdf(password: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, 32).map_err(|e| format!("scrypt: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(password.as_bytes(), salt, &params, key.as_mut()).map_err(|e| format!("scrypt: {e}"))?;
    Ok(key)
}

/// Seals `(kind, phrase, root)` under `password`.
pub fn seal<R: RngCore + rand_core::CryptoRng>(
    rng: &mut R,
    password: &str,
    kind: SecretKind,
    phrase: &str,
    root: &[u8; 64],
) -> Result<Vec<u8>, String> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!("the wallet password needs at least {MIN_PASSWORD_CHARS} characters"));
    }
    let phrase_len = u16::try_from(phrase.len()).map_err(|_| "recovery phrase too long".to_string())?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    let key = kdf(password, &salt)?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let mut pt = Zeroizing::new(Vec::with_capacity(3 + phrase.len() + 64));
    pt.push(kind as u8);
    pt.extend_from_slice(&phrase_len.to_le_bytes());
    pt.extend_from_slice(phrase.as_bytes());
    pt.extend_from_slice(root);
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|e| format!("cipher: {e}"))?;
    let ct = cipher
        .encrypt((&nonce).into(), Payload { msg: &pt, aad: &header })
        .map_err(|_| "vault encryption failed".to_string())?;
    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a vault; a wrong password and a tampered blob fail identically.
pub fn open(blob: &[u8], password: &str) -> Result<Opened, String> {
    if blob.len() < HEADER_LEN + 16 + 3 + 64 || &blob[..8] != MAGIC {
        return Err("not a Parnote vault".into());
    }
    let header = &blob[..HEADER_LEN];
    let salt: [u8; 16] = blob[8..24].try_into().map_err(|_| "salt")?;
    let nonce: [u8; 12] = blob[24..36].try_into().map_err(|_| "nonce")?;
    let key = kdf(password, &salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|e| format!("cipher: {e}"))?;
    let pt = Zeroizing::new(
        cipher
            .decrypt((&nonce).into(), Payload { msg: &blob[HEADER_LEN..], aad: header })
            .map_err(|_| "wrong password or damaged vault".to_string())?,
    );
    let kind = match pt[0] {
        0 => SecretKind::Mnemonic,
        1 => SecretKind::ExternalRoot,
        _ => return Err("unknown vault kind".into()),
    };
    let len = u16::from_le_bytes([pt[1], pt[2]]) as usize;
    if pt.len() != 3 + len + 64 {
        return Err("malformed vault payload".into());
    }
    let mut phrase_bytes = pt[3..3 + len].to_vec();
    let phrase = match String::from_utf8(core::mem::take(&mut phrase_bytes)) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            let mut b = e.into_bytes();
            b.zeroize();
            return Err("malformed vault phrase".into());
        }
    };
    let mut root = Zeroizing::new([0u8; 64]);
    root.copy_from_slice(&pt[3 + len..]);
    Ok(Opened { kind, phrase, root })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_wrong_password_and_tamper() {
        let mut rng = rand_core::OsRng;
        let root = [7u8; 64];
        let blob = seal(&mut rng, "correct horse battery", SecretKind::Mnemonic, "abandon art", &root).unwrap();
        let o = open(&blob, "correct horse battery").unwrap();
        assert_eq!(o.kind, SecretKind::Mnemonic);
        assert_eq!(o.phrase.as_str(), "abandon art");
        assert_eq!(*o.root, root);
        assert!(open(&blob, "wrong password!!").is_err());
        let mut t = blob.clone();
        let n = t.len();
        t[n - 1] ^= 1;
        assert!(open(&t, "correct horse battery").is_err());
        let mut h = blob;
        h[10] ^= 1;
        assert!(open(&h, "correct horse battery").is_err());
        assert!(seal(&mut rng, "short", SecretKind::ExternalRoot, "", &root).is_err());
    }
}
