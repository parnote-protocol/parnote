// SPDX-License-Identifier: MIT OR Apache-2.0
//! Key derivation (`ND-24`, normative in `MIRROR_AND_REGISTRY.md` Section 8).
//!
//! One 64-byte root drives every key of a Parnote wallet:
//!
//! | Root source | Root |
//! | :--- | :--- |
//! | BIP-39 mnemonic (24 words, optional passphrase) | the BIP-39 seed (PBKDF2-HMAC-SHA512, 2,048 rounds) |
//! | External Solana wallet `signMessage` | `HMAC-SHA512("parnote-ext-signer-root-v3", signature[64] \|\| binding \|\| scrypt(passphrase))` (Section 8.1) |
//!
//! | Key | Derivation |
//! | :--- | :--- |
//! | `alice_refund_auth` #i | SLIP-0010 Ed25519 `m/44'/501'/20558'/1'/i'` |
//! | `bob_claim_auth` #i | SLIP-0010 Ed25519 `m/44'/501'/20558'/2'/i'` |
//! | maker announcement key | SLIP-0010 Ed25519 `m/44'/501'/20558'/4'/0'` |
//! | `seed_X` (swap seed) | `HMAC-SHA512("parnote-swap-seed-v3", root)[0..32]` |
//! | pool `sk_j` | `HMAC-SHA512("parnote-pool-sk-v3", root \|\| u32_be(j))` read big-endian, `mod r` (wide) |
//! | note view key, account 0 | X25519 secret `HMAC-SHA512("parnote-note-view-v3", root)[0..32]` |
//! | note view key, account `a > 0` | X25519 secret `HMAC-SHA512("parnote-note-view-v3", root \|\| u32_be(a))[0..32]` |
//! | WAL key | `HMAC-SHA512("parnote-wal-key-v3", root)[0..32]` |
//!
//! `20558 = 0x504e` ("PN"). Swap authorities live on their own account so
//! that a shielded Alice never links a funded wallet to her swap keys.

pub mod external;

use alloc::string::String;

use ark_bn254::Fr;
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use rand_core::{CryptoRng, RngCore};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    crypto::bn254::{fr_from_wide, fr_to_be},
    error::{Result, err},
    solana::pubkey::Pubkey,
};

/// SLIP-0010 / BIP-44 account of the Parnote swap keys.
pub const PARNOTE_ACCOUNT: u32 = 20_558;
pub const ROLE_ALICE_REFUND_AUTH: u32 = 1;
pub const ROLE_BOB_CLAIM_AUTH: u32 = 2;
pub const ROLE_MAKER_KEY: u32 = 4;
/// Roles reserved for the next swap adapter (`MIRROR_AND_REGISTRY.md` Section 8.2).
pub const RESERVED_NEXT_ADAPTER_ROLES: [u32; 2] = [5, 6];
/// Default recovery gap limit (consecutive unused indices scanned per role).
pub const DEFAULT_GAP_LIMIT: u32 = 20;
const HARDENED: u32 = 0x8000_0000;

type HmacSha512 = Hmac<Sha512>;

fn hmac512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut m = HmacSha512::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// The 64-byte wallet root.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WalletRoot([u8; 64]);

impl core::fmt::Debug for WalletRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WalletRoot(<redacted>)")
    }
}

/// A fresh 24-word English mnemonic from a cryptographic RNG.
pub fn generate_mnemonic<R: RngCore + CryptoRng>(rng: &mut R) -> String {
    let mut entropy = [0u8; 32];
    rng.fill_bytes(&mut entropy);
    let m = bip39::Mnemonic::from_entropy(&entropy).expect("32 bytes of entropy");
    entropy.zeroize();
    m.to_string()
}

impl WalletRoot {
    /// From a BIP-39 mnemonic (English, checksum verified) and passphrase.
    pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self> {
        let m =
            bip39::Mnemonic::parse_in(bip39::Language::English, phrase).map_err(|e| err!(Crypto, "mnemonic: {e}"))?;
        if m.word_count() != 24 {
            return Err(err!(Refused, "Parnote wallets use 24-word mnemonics"));
        }
        Ok(WalletRoot(m.to_seed(passphrase)))
    }

    /// From raw root bytes (tests, FFI).
    pub fn from_bytes(b: [u8; 64]) -> Self {
        WalletRoot(b)
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// SLIP-0010 Ed25519 derivation along a fully hardened path.
    pub fn slip10_ed25519(&self, path: &[u32]) -> SigningKey {
        let mut i = hmac512(b"ed25519 seed", &[&self.0]);
        for idx in path {
            let (k, c) = i.split_at(32);
            let child = idx | HARDENED;
            let next = hmac512(c, &[&[0u8], k, &child.to_be_bytes()]);
            i.zeroize();
            i = next;
        }
        let mut k: [u8; 32] = i[..32].try_into().expect("32");
        i.zeroize();
        let sk = SigningKey::from_bytes(&k);
        k.zeroize();
        sk
    }

    /// `m/44'/501'/20558'/role'/index'`.
    pub fn swap_auth(&self, role: u32, index: u32) -> SigningKey {
        self.slip10_ed25519(&[44, 501, PARNOTE_ACCOUNT, role, index])
    }

    pub fn alice_refund_auth(&self, index: u32) -> SigningKey {
        self.swap_auth(ROLE_ALICE_REFUND_AUTH, index)
    }

    pub fn bob_claim_auth(&self, index: u32) -> SigningKey {
        self.swap_auth(ROLE_BOB_CLAIM_AUTH, index)
    }

    pub fn maker_key(&self) -> SigningKey {
        self.swap_auth(ROLE_MAKER_KEY, 0)
    }

    /// The standard Solana account `m/44'/501'/0'/0'` (Phantom, Solflare, Backpack).
    pub fn solana_main_account(&self) -> SigningKey {
        self.slip10_ed25519(&[44, 501, 0, 0])
    }

    /// `seed_X` of `ESCROW_ED25519.md` Section 9.2.
    pub fn swap_seed(&self) -> SwapSeed {
        let mut h = hmac512(b"parnote-swap-seed-v3", &[&self.0]);
        let s = SwapSeed(h[..32].try_into().expect("32"));
        h.zeroize();
        s
    }

    /// Pool spending key `sk_j` (BN254 scalar, big-endian, never zero),
    /// zeroized on drop.
    pub fn pool_sk(&self, j: u32) -> Result<Zeroizing<[u8; 32]>> {
        let mut h = hmac512(b"parnote-pool-sk-v3", &[&self.0, &j.to_be_bytes()]);
        let f: Fr = fr_from_wide(&h);
        h.zeroize();
        if f == Fr::from(0u64) {
            return Err(err!(Crypto, "pool sk_{j} is zero"));
        }
        Ok(Zeroizing::new(fr_to_be(&f)))
    }

    /// X25519 note view secret of the default view account `0`.
    pub fn note_view_secret(&self) -> x25519_dalek::StaticSecret {
        self.note_view_secret_for(0)
    }

    /// X25519 note view secret of view account `account` (a persona). Each
    /// account has its own `view_pub`, so addresses of different accounts do
    /// not link; the wallet scans every account it uses.
    pub fn note_view_secret_for(&self, account: u32) -> x25519_dalek::StaticSecret {
        let be = account.to_be_bytes();
        let parts: [&[u8]; 2] = [&self.0, &be];
        let mut h = hmac512(b"parnote-note-view-v3", if account == 0 { &parts[..1] } else { &parts[..] });
        let mut k: [u8; 32] = h[..32].try_into().expect("32");
        h.zeroize();
        let s = x25519_dalek::StaticSecret::from(k);
        k.zeroize();
        s
    }

    /// Key of the encrypted write-ahead log, zeroized on drop.
    pub fn wal_key(&self) -> Zeroizing<[u8; 32]> {
        let mut h = hmac512(b"parnote-wal-key-v3", &[&self.0]);
        let k = Zeroizing::new(h[..32].try_into().expect("32"));
        h.zeroize();
        k
    }
}

/// `seed_X` (32 bytes).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SwapSeed(pub [u8; 32]);

impl core::fmt::Debug for SwapSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SwapSeed(<redacted>)")
    }
}

/// Address of a signing key.
pub fn address(k: &SigningKey) -> Pubkey {
    Pubkey(k.verifying_key().to_bytes())
}
