// SPDX-License-Identifier: MIT OR Apache-2.0
//! Portable encrypted wallet file `parnote-wallet-v1` (cross-browser backup).
//!
//! A keys-only backup of a local phrase wallet that any browser can import,
//! protected only by the wallet password (it has no WebCrypto device-key
//! wrap, which is what makes it portable). Note state and swap logs are not
//! in the file: they are rebuilt from the chain after import.
//!
//! **File.** One JSON object with exactly two string members:
//!
//! ```text
//! {"header_b64":"<canonical base64 of the header>","ciphertext_b64":"<base64>"}
//! ```
//!
//! **Header.** Canonical JSON (keys sorted, no whitespace), base64 encoded
//! (RFC 4648 standard alphabet, padded, canonical):
//!
//! ```text
//! {"address":"<solana pubkey>","format":"parnote-wallet-v1",
//!  "kdf":{"n":65536,"name":"scrypt","p":1,"r":8,"salt_b64":"<32 bytes>"},
//!  "kind":"local","network":"devnet","nonce_b64":"<12 bytes>","version":1}
//! ```
//!
//! **Cipher.** `key = scrypt(password, salt, n, r = 8, p = 1, 32)`,
//! ChaCha20-Poly1305 with that key and nonce; the AAD is exactly the ASCII
//! bytes of `header_b64`, so every header bit is authenticated. The plaintext
//! is the exact inner vault record this browser stores (the `PNVAULT1`
//! blob of [`crate::vault`], sealed under the same password), so the
//! recovery phrase survives the round trip.
//!
//! **Opening order.** Size (`<= 64 KiB`), then the strict outer and header
//! schema (unknown members, duplicate members, non-canonical base64 or JSON
//! are refused), then the supported values (`format`, `version`, `network`,
//! `kind`) and the KDF bounds (`n` a power of two in `2^15..=2^18`, `r = 8`,
//! `p = 1`), all before the KDF allocates any memory. These pre-decryption
//! checks have distinct errors. Then one scrypt and the AEAD: any failure
//! from here on (wrong password, any flipped bit, an inner vault that does
//! not open, a wallet that does not match the header address) is the single
//! error [`DECRYPT_ERROR`]. The header values are only *acted on* (the
//! address binding) after the AEAD has authenticated them.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use rand_core::{CryptoRng, RngCore};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::vault::{self, MIN_PASSWORD_CHARS, SecretKind};

pub const FORMAT: &str = "parnote-wallet-v1";
pub const VERSION: u64 = 1;
pub const NETWORK: &str = crate::profile::NETWORK;
pub const KIND_LOCAL: &str = "local";
/// Largest file accepted (checked by the page before reading, by the Worker
/// and here).
pub const MAX_FILE_BYTES: usize = 65_536;
pub const MIN_LOG_N: u32 = 15;
pub const MAX_LOG_N: u32 = 18;
/// Default export cost: `N = 2^16`.
pub const DEFAULT_LOG_N: u8 = 16;
pub const KDF_R: u64 = 8;
pub const KDF_P: u64 = 1;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// The one error for every failure at or after decryption.
pub const DECRYPT_ERROR: &str = "Wrong password or damaged file";

/// Why a file was refused. [`FileError::code`] and [`FileError::message`]
/// are what the Worker sees; `Decrypt` and `AddressMismatch` share one
/// message so the file cannot be used as a password or tamper oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileError {
    TooLarge,
    Format(String),
    Unsupported(String),
    Kdf(String),
    Password(String),
    NotLocal,
    Decrypt,
    AddressMismatch,
}

impl FileError {
    pub fn code(&self) -> &'static str {
        match self {
            FileError::TooLarge => "FILE_TOO_LARGE",
            FileError::Format(_) => "FILE_FORMAT",
            FileError::Unsupported(_) => "FILE_UNSUPPORTED",
            FileError::Kdf(_) => "FILE_KDF",
            FileError::Password(_) => "PASSWORD",
            FileError::NotLocal => "NO_FILE_EXPORT",
            FileError::Decrypt | FileError::AddressMismatch => "FILE_DECRYPT",
        }
    }

    pub fn message(&self) -> String {
        match self {
            FileError::TooLarge => format!("the wallet file is larger than {} KiB", MAX_FILE_BYTES / 1024),
            FileError::Format(m) => format!("not a Parnote wallet file: {m}"),
            FileError::Unsupported(m) => format!("unsupported wallet file: {m}"),
            FileError::Kdf(m) => format!("wallet file key derivation parameters out of bounds: {m}"),
            FileError::Password(m) => m.clone(),
            FileError::NotLocal => {
                "a wallet derived from a Solana wallet has no local phrase to export: recover it with the same \
                 Solana wallet and passphrase"
                    .into()
            }
            FileError::Decrypt | FileError::AddressMismatch => DECRYPT_ERROR.into(),
        }
    }
}

impl core::fmt::Display for FileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Outer {
    header_b64: String,
    ciphertext_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    address: String,
    format: String,
    kdf: Kdf,
    kind: String,
    network: String,
    nonce_b64: String,
    version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    n: u64,
    name: String,
    p: u64,
    r: u64,
    salt_b64: String,
}

/// The canonical header text (the only accepted serialization).
fn canonical_header(address: &str, n: u64, salt_b64: &str, nonce_b64: &str) -> String {
    let q = |s: &str| serde_json::to_string(s).unwrap_or_default();
    format!(
        "{{\"address\":{},\"format\":\"{FORMAT}\",\"kdf\":{{\"n\":{n},\"name\":\"scrypt\",\"p\":{KDF_P},\"r\":{KDF_R},\
         \"salt_b64\":{}}},\"kind\":\"{KIND_LOCAL}\",\"network\":\"{NETWORK}\",\"nonce_b64\":{},\"version\":{VERSION}}}",
        q(address),
        q(salt_b64),
        q(nonce_b64)
    )
}

/// Strict base64: standard alphabet, canonical padding and trailing bits.
fn b64_strict(s: &str, what: &str) -> Result<Vec<u8>, FileError> {
    let v = B64.decode(s).map_err(|_| FileError::Format(format!("{what} is not canonical base64")))?;
    if B64.encode(&v) != s {
        return Err(FileError::Format(format!("{what} is not canonical base64")));
    }
    Ok(v)
}

/// `log2(n)` when `n` is an accepted scrypt cost; checked before any KDF
/// memory is allocated.
fn kdf_log_n(n: u64, r: u64, p: u64) -> Result<u8, FileError> {
    if !n.is_power_of_two() || !(MIN_LOG_N..=MAX_LOG_N).contains(&n.trailing_zeros()) {
        return Err(FileError::Kdf(format!("n = {n} (a power of two from 2^{MIN_LOG_N} to 2^{MAX_LOG_N} required)")));
    }
    if r != KDF_R || p != KDF_P {
        return Err(FileError::Kdf(format!("r = {r}, p = {p} (r = {KDF_R}, p = {KDF_P} required)")));
    }
    Ok(n.trailing_zeros() as u8)
}

fn derive_key(password: &str, salt: &[u8], log_n: u8) -> Result<Zeroizing<[u8; 32]>, FileError> {
    let params = scrypt::Params::new(log_n, KDF_R as u32, KDF_P as u32, 32)
        .map_err(|e| FileError::Kdf(format!("scrypt: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(password.as_bytes(), salt, &params, key.as_mut())
        .map_err(|e| FileError::Kdf(format!("scrypt: {e}")))?;
    Ok(key)
}

fn check_password(password: &str) -> Result<(), FileError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(FileError::Password(format!("the wallet password needs at least {MIN_PASSWORD_CHARS} characters")));
    }
    Ok(())
}

/// Seals `payload` (the inner vault record) for `address` with fresh salt and
/// nonce at the default cost.
pub fn seal<R: RngCore + CryptoRng>(
    rng: &mut R,
    password: &str,
    payload: &[u8],
    address: &str,
) -> Result<Vec<u8>, FileError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    seal_with(password, payload, address, DEFAULT_LOG_N, &salt, &nonce)
}

/// The deterministic core of [`seal`]. Private: fixed salts and nonces are
/// reachable only from this module's known-answer test, never from the
/// `.wasm` exports.
fn seal_with(
    password: &str,
    payload: &[u8],
    address: &str,
    log_n: u8,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, FileError> {
    check_password(password)?;
    kdf_log_n(1u64 << log_n, KDF_R, KDF_P)?;
    let header = canonical_header(address, 1u64 << log_n, &B64.encode(salt), &B64.encode(nonce));
    let header_b64 = B64.encode(header.as_bytes());
    let key = derive_key(password, salt, log_n)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| FileError::Decrypt)?;
    let ct = cipher
        .encrypt(nonce.into(), Payload { msg: payload, aad: header_b64.as_bytes() })
        .map_err(|_| FileError::Decrypt)?;
    let out = format!("{{\"header_b64\":\"{header_b64}\",\"ciphertext_b64\":\"{}\"}}\n", B64.encode(&ct));
    Ok(out.into_bytes())
}

/// An authenticated file: the header address and the decrypted payload.
#[derive(Debug)]
pub struct Opened {
    pub address: String,
    pub payload: Zeroizing<Vec<u8>>,
}

/// The pre-decryption checks: size, strict schema, supported values and KDF
/// bounds. Returns `(header_b64, header, log_n, salt, nonce, ciphertext)`.
#[allow(clippy::type_complexity)]
fn precheck(file: &[u8]) -> Result<(String, Header, u8, Vec<u8>, Vec<u8>, Vec<u8>), FileError> {
    if file.len() > MAX_FILE_BYTES {
        return Err(FileError::TooLarge);
    }
    let outer: Outer =
        serde_json::from_slice(file).map_err(|e| FileError::Format(format!("invalid file JSON ({e})")))?;
    let header_bytes = b64_strict(&outer.header_b64, "header_b64")?;
    let h: Header =
        serde_json::from_slice(&header_bytes).map_err(|e| FileError::Format(format!("invalid header JSON ({e})")))?;
    if h.format != FORMAT {
        return Err(FileError::Unsupported(format!("format {:?}", h.format)));
    }
    if h.version != VERSION {
        return Err(FileError::Unsupported(format!("version {}", h.version)));
    }
    if h.network != NETWORK {
        return Err(FileError::Unsupported(format!("network {:?} (this wallet is {NETWORK})", h.network)));
    }
    if h.kind != KIND_LOCAL {
        return Err(FileError::Unsupported(format!("kind {:?}", h.kind)));
    }
    if h.kdf.name != "scrypt" {
        return Err(FileError::Unsupported(format!("kdf {:?}", h.kdf.name)));
    }
    let log_n = kdf_log_n(h.kdf.n, h.kdf.r, h.kdf.p)?;
    if header_bytes != canonical_header(&h.address, h.kdf.n, &h.kdf.salt_b64, &h.nonce_b64).as_bytes() {
        return Err(FileError::Format("the header is not in canonical form".into()));
    }
    let salt = b64_strict(&h.kdf.salt_b64, "salt_b64")?;
    let nonce = b64_strict(&h.nonce_b64, "nonce_b64")?;
    if salt.len() != SALT_LEN || nonce.len() != NONCE_LEN {
        return Err(FileError::Format(format!("salt must be {SALT_LEN} bytes and nonce {NONCE_LEN} bytes")));
    }
    let ct = b64_strict(&outer.ciphertext_b64, "ciphertext_b64")?;
    if ct.len() < TAG_LEN {
        return Err(FileError::Format("ciphertext shorter than its tag".into()));
    }
    Ok((outer.header_b64, h, log_n, salt, nonce, ct))
}

/// Opens a file: every pre-decryption check, then one scrypt and the AEAD.
pub fn open(file: &[u8], password: &str) -> Result<Opened, FileError> {
    let (header_b64, h, log_n, salt, nonce, ct) = precheck(file)?;
    let key = derive_key(password, &salt, log_n)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| FileError::Decrypt)?;
    let nonce: [u8; NONCE_LEN] = nonce.as_slice().try_into().map_err(|_| FileError::Decrypt)?;
    let payload = Zeroizing::new(
        cipher
            .decrypt((&nonce).into(), Payload { msg: &ct, aad: header_b64.as_bytes() })
            .map_err(|_| FileError::Decrypt)?,
    );
    Ok(Opened { address: h.address, payload })
}

/// A verified import: the inner vault record, its opened secrets and the
/// address they derive (equal to the authenticated header address).
#[derive(Debug)]
pub struct Imported {
    pub sealed: Zeroizing<Vec<u8>>,
    pub opened: vault::Opened,
    pub address: String,
}

/// The Solana main address a root derives (`m/44'/501'/0'/0'`).
pub fn address_of(root: &[u8; 64]) -> String {
    let r = parnote_sdk_core::keys::WalletRoot::from_bytes(*root);
    parnote_sdk_core::keys::address(&r.solana_main_account()).to_base58()
}

/// [`open`], then the inner vault, then the wallet-substitution guard: the
/// phrase must re-derive the stored root, and the root must derive exactly
/// the header address. Every failure after the AEAD is [`FileError::Decrypt`]
/// or [`FileError::AddressMismatch`] (one message).
pub fn import(file: &[u8], password: &str) -> Result<Imported, FileError> {
    let f = open(file, password)?;
    let opened = vault::open(&f.payload, password).map_err(|_| FileError::Decrypt)?;
    if opened.kind != SecretKind::Mnemonic {
        return Err(FileError::Decrypt);
    }
    let root = parnote_sdk_core::keys::WalletRoot::from_mnemonic(&opened.phrase, "").map_err(|_| FileError::Decrypt)?;
    if root.as_bytes() != &*opened.root {
        return Err(FileError::Decrypt);
    }
    let address = address_of(&opened.root);
    if address != f.address {
        return Err(FileError::AddressMismatch);
    }
    Ok(Imported { sealed: f.payload, opened, address })
}

/// Export guard: only a local phrase vault, under a policy-length password.
pub fn export_allowed(kind: SecretKind, password: &str) -> Result<(), FileError> {
    if kind != SecretKind::Mnemonic {
        return Err(FileError::NotLocal);
    }
    check_password(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "correct horse battery staple";
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon art";

    /// A deterministic RNG for the known-answer vector only.
    struct Counter(u8);
    impl RngCore for Counter {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for d in dest {
                *d = self.0;
                self.0 = self.0.wrapping_add(1);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for Counter {}

    fn kat_vault() -> (Vec<u8>, String) {
        let root = parnote_sdk_core::keys::WalletRoot::from_mnemonic(PHRASE, "").unwrap();
        let sealed = vault::seal(&mut Counter(0x40), PASSWORD, SecretKind::Mnemonic, PHRASE, root.as_bytes()).unwrap();
        (sealed, address_of(root.as_bytes()))
    }

    fn kat_file() -> Vec<u8> {
        let (sealed, address) = kat_vault();
        let salt: [u8; SALT_LEN] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; NONCE_LEN] = core::array::from_fn(|i| 0xa0 + i as u8);
        seal_with(PASSWORD, &sealed, &address, DEFAULT_LOG_N, &salt, &nonce).unwrap()
    }

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/fixtures/wallet_file_v1_kat.json")).unwrap()
    }

    #[test]
    fn known_answer_vector() {
        let file = kat_file();
        let fx = fixture();
        let (sealed, address) = kat_vault();
        assert_eq!(fx["address"], address);
        assert_eq!(fx["password"], PASSWORD);
        assert_eq!(fx["inner_vault_hex"], parnote_sdk_core::hex::encode(&sealed));
        assert_eq!(fx["file"], String::from_utf8(file.clone()).unwrap(), "the file bytes are pinned");
        assert_eq!(fx["file_sha256"], crate::pure::sha256_hex(&file));
        let im = import(&file, PASSWORD).unwrap();
        assert_eq!(im.address, address);
        assert_eq!(im.opened.phrase.as_str(), PHRASE);
        assert_eq!(&*im.sealed, &sealed);
    }

    /// One tamper case: a rewrite of the header JSON text.
    type HeaderEdit = Box<dyn Fn(&str) -> String>;

    /// Rewrites one header field (as JSON text) and re-encodes the header.
    fn with_header(file: &[u8], edit: impl Fn(&str) -> String) -> Vec<u8> {
        let outer: serde_json::Value = serde_json::from_slice(file).unwrap();
        let h = String::from_utf8(B64.decode(outer["header_b64"].as_str().unwrap()).unwrap()).unwrap();
        let h2 = edit(&h);
        assert_ne!(h, h2, "the edit must change the header");
        format!("{{\"header_b64\":\"{}\",\"ciphertext_b64\":{}}}", B64.encode(h2.as_bytes()), outer["ciphertext_b64"])
            .into_bytes()
    }

    #[test]
    fn every_header_field_and_ciphertext_bit_is_authenticated() {
        let file = kat_file();
        let fx = fixture();
        let addr = fx["address"].as_str().unwrap().to_string();
        let other = address_of(&[9u8; 64]);
        let salt: [u8; SALT_LEN] = core::array::from_fn(|i| i as u8);
        let mut salt2 = salt;
        salt2[0] ^= 1;
        let nonce: [u8; NONCE_LEN] = core::array::from_fn(|i| 0xa0 + i as u8);
        let mut nonce2 = nonce;
        nonce2[11] ^= 0x80;
        let (salt_b64, salt2_b64) = (B64.encode(salt), B64.encode(salt2));
        let (nonce_b64, nonce2_b64) = (B64.encode(nonce), B64.encode(nonce2));
        let cases: Vec<(&str, HeaderEdit, &str)> = vec![
            ("format", Box::new(|h: &str| h.replace("parnote-wallet-v1", "parnote-wallet-v2")), "FILE_UNSUPPORTED"),
            ("version", Box::new(|h: &str| h.replace("\"version\":1", "\"version\":2")), "FILE_UNSUPPORTED"),
            ("network", Box::new(|h: &str| h.replace("\"devnet\"", "\"mainnet\"")), "FILE_UNSUPPORTED"),
            ("kind", Box::new(|h: &str| h.replace("\"local\"", "\"external\"")), "FILE_UNSUPPORTED"),
            ("address", Box::new(move |h: &str| h.replace(&addr, &other)), "FILE_DECRYPT"),
            ("kdf.n (in bounds)", Box::new(|h: &str| h.replace("\"n\":65536", "\"n\":32768")), "FILE_DECRYPT"),
            ("kdf.n (2^30)", Box::new(|h: &str| h.replace("\"n\":65536", "\"n\":1073741824")), "FILE_KDF"),
            ("kdf.n (not a power of two)", Box::new(|h: &str| h.replace("\"n\":65536", "\"n\":65537")), "FILE_KDF"),
            ("kdf.r", Box::new(|h: &str| h.replace("\"r\":8", "\"r\":16")), "FILE_KDF"),
            ("kdf.p", Box::new(|h: &str| h.replace("\"p\":1", "\"p\":2")), "FILE_KDF"),
            ("kdf.name", Box::new(|h: &str| h.replace("\"scrypt\"", "\"argon2id\"")), "FILE_UNSUPPORTED"),
            ("salt", Box::new(move |h: &str| h.replacen(&salt_b64, &salt2_b64, 1)), "FILE_DECRYPT"),
            ("nonce", Box::new(move |h: &str| h.replacen(&nonce_b64, &nonce2_b64, 1)), "FILE_DECRYPT"),
            ("unknown field", Box::new(|h: &str| h.replacen('{', "{\"comment\":\"x\",", 1)), "FILE_FORMAT"),
            ("duplicate field", Box::new(|h: &str| h.replacen('{', "{\"version\":1,", 1)), "FILE_FORMAT"),
            ("whitespace", Box::new(|h: &str| h.replacen(':', ": ", 1)), "FILE_FORMAT"),
        ];
        for (what, edit, code) in cases {
            let t = with_header(&file, edit);
            let e = import(&t, PASSWORD).unwrap_err();
            assert_eq!(e.code(), code, "{what}: {e}");
        }
        // Every single ciphertext bit (a sample across the whole range).
        let outer: serde_json::Value = serde_json::from_slice(&file).unwrap();
        let ct = B64.decode(outer["ciphertext_b64"].as_str().unwrap()).unwrap();
        for bit in (0..ct.len() * 8).step_by(97).chain([ct.len() * 8 - 1]) {
            let mut c = ct.clone();
            c[bit / 8] ^= 1 << (bit % 8);
            let t = format!("{{\"header_b64\":{},\"ciphertext_b64\":\"{}\"}}", outer["header_b64"], B64.encode(&c));
            let e = import(t.as_bytes(), PASSWORD).unwrap_err();
            assert_eq!(e, FileError::Decrypt, "ciphertext bit {bit}");
            assert_eq!(e.message(), DECRYPT_ERROR);
        }
        // The wrong password: the same single error.
        let e = import(&file, "correct horse battery stapler").unwrap_err();
        assert_eq!((e.code(), e.message().as_str()), ("FILE_DECRYPT", DECRYPT_ERROR));
    }

    #[test]
    fn outer_schema_size_and_base64_are_strict() {
        let file = kat_file();
        let s = String::from_utf8(file.clone()).unwrap();
        assert_eq!(import(&vec![b' '; MAX_FILE_BYTES + 1], PASSWORD).unwrap_err(), FileError::TooLarge);
        for (what, bad) in [
            ("not JSON", "parnote".to_string()),
            ("array", "[]".to_string()),
            ("unknown member", s.replacen('{', "{\"x\":1,", 1)),
            ("duplicate member", s.replacen('{', "{\"header_b64\":\"\",", 1)),
            ("missing member", "{\"header_b64\":\"e30=\"}".to_string()),
            ("non-canonical base64", s.replacen("\"header_b64\":\"", "\"header_b64\":\" ", 1)),
            ("header not JSON", "{\"header_b64\":\"eA==\",\"ciphertext_b64\":\"\"}".to_string()),
        ] {
            assert_eq!(import(bad.as_bytes(), PASSWORD).unwrap_err().code(), "FILE_FORMAT", "{what}");
        }
        // Trailing whitespace (an editor newline) is fine; a trailing value is not.
        assert!(import(format!("{s}  \n").as_bytes(), PASSWORD).is_ok());
        assert_eq!(import(format!("{s}{{}}").as_bytes(), PASSWORD).unwrap_err().code(), "FILE_FORMAT");
    }

    #[test]
    fn kdf_bounds_are_checked_before_any_allocation() {
        assert!(kdf_log_n(1 << 15, 8, 1).is_ok());
        assert!(kdf_log_n(1 << 18, 8, 1).is_ok());
        for (n, r, p) in
            [(1u64 << 30, 8, 1), (1 << 14, 8, 1), (1 << 19, 8, 1), (0, 8, 1), (65_536, 16, 1), (65_536, 8, 2)]
        {
            assert_eq!(kdf_log_n(n, r, p).unwrap_err().code(), "FILE_KDF", "n={n} r={r} p={p}");
        }
    }

    #[test]
    fn substituted_wallet_is_refused_after_decryption() {
        // A file whose authenticated header names another address than the
        // wallet it carries (crafted by someone who knows the password).
        let (sealed, _) = kat_vault();
        let other = address_of(&[9u8; 64]);
        let salt = [1u8; SALT_LEN];
        let nonce = [2u8; NONCE_LEN];
        let file = seal_with(PASSWORD, &sealed, &other, DEFAULT_LOG_N, &salt, &nonce).unwrap();
        assert!(open(&file, PASSWORD).is_ok(), "the AEAD itself is valid");
        let e = import(&file, PASSWORD).unwrap_err();
        assert_eq!(e, FileError::AddressMismatch);
        assert_eq!(e.message(), DECRYPT_ERROR);
    }

    #[test]
    fn export_is_local_phrase_only_and_needs_a_policy_password() {
        assert_eq!(export_allowed(SecretKind::ExternalRoot, PASSWORD).unwrap_err(), FileError::NotLocal);
        assert_eq!(export_allowed(SecretKind::Mnemonic, "short").unwrap_err().code(), "PASSWORD");
        assert!(export_allowed(SecretKind::Mnemonic, PASSWORD).is_ok());
        assert_eq!(seal(&mut rand_core::OsRng, "short", b"x", "x").unwrap_err().code(), "PASSWORD");
    }

    #[test]
    fn fresh_salt_and_nonce_per_export() {
        let (sealed, address) = kat_vault();
        let a = seal(&mut rand_core::OsRng, PASSWORD, &sealed, &address).unwrap();
        let b = seal(&mut rand_core::OsRng, PASSWORD, &sealed, &address).unwrap();
        assert_ne!(a, b);
        assert_eq!(import(&a, PASSWORD).unwrap().address, address);
        assert!(a.len() < 4096, "a phrase wallet file is small: {} bytes", a.len());
    }
}
