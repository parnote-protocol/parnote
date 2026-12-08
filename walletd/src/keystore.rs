// SPDX-License-Identifier: AGPL-3.0-or-later
//! Encrypted on-disk keystore.
//!
//! The keystore holds the Ed25519 device key (it signs every
//! [`crate::receipt::OriginReceipt`]) and a 64-byte wallet seed. Both are
//! sealed with ChaCha20-Poly1305 under a scrypt key derived from the user's
//! passphrase. The authenticated header (format, version, KDF parameters,
//! salt, nonce and the device public key) is the AEAD associated data, so no
//! header field can be swapped without failing decryption. The device public
//! key stays readable while locked, so receipts verify offline without the
//! passphrase.
//!
//! The passphrase never crosses the IPC socket: walletd is unlocked out of
//! band (TTY prompt or `--passphrase-file` at start). The file is written
//! with mode `0600` through an atomic rename.

use std::fs;
use std::io::Write as _;
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{SigningKey, VerifyingKey};
use parnote_sdk_core::hex;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const FORMAT: &str = "parnote-walletd-keystore";
pub const VERSION: u64 = 1;
const PLAIN_MAGIC: &[u8; 8] = b"PNWDKS01";
const SEED_LEN: usize = 64;
const PLAIN_LEN: usize = 8 + 32 + SEED_LEN;

/// Accepted scrypt cost range (`log2 N`).
pub const LOG_N_MIN: u8 = 10;
pub const LOG_N_MAX: u8 = 22;
/// Cost used by `parnote-walletd init`.
pub const LOG_N_DEFAULT: u8 = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeystoreError {
    /// Wrong passphrase or tampered file (indistinguishable by design).
    Decrypt,
    /// The file is not a keystore of this format and version.
    Format(&'static str),
    /// KDF parameters outside the accepted range.
    Params,
    Io(String),
}

impl core::fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            KeystoreError::Decrypt => f.write_str("wrong passphrase or corrupted keystore"),
            KeystoreError::Format(w) => write!(f, "not a walletd keystore: {w}"),
            KeystoreError::Params => f.write_str("keystore KDF parameters out of range"),
            KeystoreError::Io(e) => write!(f, "keystore I/O: {e}"),
        }
    }
}

impl std::error::Error for KeystoreError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
}

impl KdfParams {
    pub const fn standard() -> Self {
        KdfParams { log_n: LOG_N_DEFAULT, r: 8, p: 1 }
    }

    fn check(&self) -> Result<scrypt::Params, KeystoreError> {
        if !(LOG_N_MIN..=LOG_N_MAX).contains(&self.log_n) || self.r != 8 || self.p != 1 {
            return Err(KeystoreError::Params);
        }
        scrypt::Params::new(self.log_n, self.r, self.p, 32).map_err(|_| KeystoreError::Params)
    }
}

/// The on-disk JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeystoreFile {
    pub format: String,
    pub v: u64,
    pub kdf: KdfParams,
    pub salt: String,
    pub nonce: String,
    pub device_pubkey: String,
    pub ct: String,
}

/// Unlocked secrets. `Debug` never prints them; memory is wiped on drop.
pub struct UnlockedKeys {
    device: SigningKey,
    seed: Zeroizing<[u8; SEED_LEN]>,
}

impl core::fmt::Debug for UnlockedKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnlockedKeys")
            .field("device_pubkey", &hex::encode(self.device.verifying_key().as_bytes()))
            .finish_non_exhaustive()
    }
}

impl UnlockedKeys {
    pub fn device(&self) -> &SigningKey {
        &self.device
    }

    pub fn device_pubkey(&self) -> VerifyingKey {
        self.device.verifying_key()
    }

    /// The wallet seed (consumed by the Part 2 wallet backend).
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// Fresh random keys.
    pub fn generate() -> Self {
        let mut sk = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(sk.as_mut());
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        OsRng.fill_bytes(seed.as_mut());
        UnlockedKeys { device: SigningKey::from_bytes(&sk), seed }
    }

    #[cfg(test)]
    pub fn from_parts(device_sk: [u8; 32], seed: [u8; SEED_LEN]) -> Self {
        UnlockedKeys { device: SigningKey::from_bytes(&device_sk), seed: Zeroizing::new(seed) }
    }
}

fn aad(kdf: &KdfParams, salt: &[u8; 32], nonce: &[u8; 12], device_pubkey: &[u8; 32]) -> Vec<u8> {
    let mut a = Vec::with_capacity(128);
    a.extend_from_slice(FORMAT.as_bytes());
    a.push(0);
    a.extend_from_slice(&VERSION.to_be_bytes());
    a.push(kdf.log_n);
    a.extend_from_slice(&kdf.r.to_be_bytes());
    a.extend_from_slice(&kdf.p.to_be_bytes());
    a.extend_from_slice(salt);
    a.extend_from_slice(nonce);
    a.extend_from_slice(device_pubkey);
    a
}

fn derive(passphrase: &[u8], salt: &[u8; 32], kdf: &KdfParams) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let params = kdf.check()?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase, salt, &params, key.as_mut()).map_err(|_| KeystoreError::Params)?;
    Ok(key)
}

impl KeystoreFile {
    /// Seals `keys` under `passphrase`.
    pub fn seal(keys: &UnlockedKeys, passphrase: &[u8], kdf: KdfParams) -> Result<Self, KeystoreError> {
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let key = derive(passphrase, &salt, &kdf)?;
        let pubkey = keys.device_pubkey().to_bytes();
        let mut plain = Zeroizing::new(Vec::with_capacity(PLAIN_LEN));
        plain.extend_from_slice(PLAIN_MAGIC);
        plain.extend_from_slice(keys.device.as_bytes());
        plain.extend_from_slice(keys.seed.as_ref());
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &aad(&kdf, &salt, &nonce, &pubkey) })
            .map_err(|_| KeystoreError::Decrypt)?;
        Ok(KeystoreFile {
            format: FORMAT.to_owned(),
            v: VERSION,
            kdf,
            salt: hex::encode(&salt),
            nonce: hex::encode(&nonce),
            device_pubkey: hex::encode(&pubkey),
            ct: hex::encode(&ct),
        })
    }

    /// The device public key, readable while locked.
    pub fn device_pubkey(&self) -> Result<VerifyingKey, KeystoreError> {
        let b: [u8; 32] = hex::decode_n(&self.device_pubkey).map_err(|_| KeystoreError::Format("device_pubkey"))?;
        VerifyingKey::from_bytes(&b).map_err(|_| KeystoreError::Format("device_pubkey"))
    }

    /// Opens the keystore.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<UnlockedKeys, KeystoreError> {
        if self.format != FORMAT {
            return Err(KeystoreError::Format("format"));
        }
        if self.v != VERSION {
            return Err(KeystoreError::Format("v"));
        }
        let salt: [u8; 32] = hex::decode_n(&self.salt).map_err(|_| KeystoreError::Format("salt"))?;
        let nonce: [u8; 12] = hex::decode_n(&self.nonce).map_err(|_| KeystoreError::Format("nonce"))?;
        let pubkey = self.device_pubkey()?.to_bytes();
        let ct = hex::decode(&self.ct).map_err(|_| KeystoreError::Format("ct"))?;
        let key = derive(passphrase, &salt, &self.kdf)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
        let mut plain = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad(&self.kdf, &salt, &nonce, &pubkey) })
                .map_err(|_| KeystoreError::Decrypt)?,
        );
        if plain.len() != PLAIN_LEN || &plain[..8] != PLAIN_MAGIC {
            plain.zeroize();
            return Err(KeystoreError::Decrypt);
        }
        let mut sk = Zeroizing::new([0u8; 32]);
        sk.copy_from_slice(&plain[8..40]);
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&plain[40..]);
        let device = SigningKey::from_bytes(&sk);
        if device.verifying_key().to_bytes() != pubkey {
            return Err(KeystoreError::Decrypt);
        }
        Ok(UnlockedKeys { device, seed })
    }

    pub fn to_json(&self) -> String {
        // A struct of strings and integers always serializes.
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    pub fn from_json(s: &str) -> Result<Self, KeystoreError> {
        serde_json::from_str(s).map_err(|_| KeystoreError::Format("json"))
    }

    pub fn load(path: &Path) -> Result<Self, KeystoreError> {
        let s = fs::read_to_string(path).map_err(|e| KeystoreError::Io(e.kind().to_string()))?;
        Self::from_json(&s)
    }

    /// Atomic `0600` write: a temporary file in the same directory, `fsync`,
    /// then rename. Refuses to replace an existing keystore.
    pub fn save_new(&self, path: &Path) -> Result<(), KeystoreError> {
        let io = |e: std::io::Error| KeystoreError::Io(e.kind().to_string());
        if path.exists() {
            return Err(KeystoreError::Io("keystore already exists".into()));
        }
        let dir = path.parent().ok_or_else(|| KeystoreError::Io("no parent directory".into()))?;
        crate::paths::ensure_private_dir(dir).map_err(|e| KeystoreError::Io(e.to_string()))?;
        let tmp = dir.join(format!(".keystore.{}.tmp", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(io)?;
        f.write_all(self.to_json().as_bytes()).map_err(io)?;
        f.sync_all().map_err(io)?;
        drop(f);
        fs::rename(&tmp, path).map_err(io)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { log_n: LOG_N_MIN, r: 8, p: 1 };

    #[test]
    fn seal_unlock_roundtrip() {
        let keys = UnlockedKeys::from_parts([7u8; 32], [9u8; 64]);
        let f = KeystoreFile::seal(&keys, b"correct horse", FAST).unwrap();
        let back = KeystoreFile::from_json(&f.to_json()).unwrap().unlock(b"correct horse").unwrap();
        assert_eq!(back.device().as_bytes(), &[7u8; 32]);
        assert_eq!(back.seed(), &[9u8; 64]);
        assert_eq!(f.device_pubkey().unwrap(), keys.device_pubkey());
    }

    #[test]
    fn wrong_passphrase_fails() {
        let f = KeystoreFile::seal(&UnlockedKeys::generate(), b"a", FAST).unwrap();
        assert_eq!(f.unlock(b"b").unwrap_err(), KeystoreError::Decrypt);
    }

    #[test]
    fn header_tampering_fails_decryption() {
        let keys = UnlockedKeys::generate();
        let f = KeystoreFile::seal(&keys, b"pw", FAST).unwrap();
        let other = UnlockedKeys::generate();
        let mut swapped = f.clone();
        swapped.device_pubkey = hex::encode(other.device_pubkey().as_bytes());
        assert_eq!(swapped.unlock(b"pw").unwrap_err(), KeystoreError::Decrypt);
        let mut ct = f.clone();
        let mut raw = hex::decode(&ct.ct).unwrap();
        raw[0] ^= 1;
        ct.ct = hex::encode(&raw);
        assert_eq!(ct.unlock(b"pw").unwrap_err(), KeystoreError::Decrypt);
    }

    #[test]
    fn kdf_params_are_bounded_and_unknown_fields_rejected() {
        let mut f = KeystoreFile::seal(&UnlockedKeys::generate(), b"pw", FAST).unwrap();
        f.kdf.log_n = 30;
        assert_eq!(f.unlock(b"pw").unwrap_err(), KeystoreError::Params);
        f.kdf.log_n = 9;
        assert_eq!(f.unlock(b"pw").unwrap_err(), KeystoreError::Params);
        let mut j: serde_json::Value = serde_json::from_str(&f.to_json()).unwrap();
        j["extra"] = 1.into();
        assert!(KeystoreFile::from_json(&j.to_string()).is_err());
    }

    #[test]
    fn debug_never_prints_secrets() {
        let keys = UnlockedKeys::from_parts([0xab; 32], [0xcd; 64]);
        let s = format!("{keys:?}");
        assert!(!s.contains("abababab") && !s.contains("cdcdcdcd"), "{s}");
    }

    #[cfg(unix)]
    #[test]
    fn save_new_is_0600_and_refuses_overwrite() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ks").join("keystore.json");
        let f = KeystoreFile::seal(&UnlockedKeys::generate(), b"pw", FAST).unwrap();
        f.save_new(&p).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(p.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(f.save_new(&p).is_err());
        assert_eq!(KeystoreFile::load(&p).unwrap(), f);
    }
}
