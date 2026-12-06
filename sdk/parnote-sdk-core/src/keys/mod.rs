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

use alloc::{collections::BTreeSet, string::String};

use ark_bn254::Fr;
use curve25519_dalek::Scalar;
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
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
/// Maximum length in bytes of a normalized ADR-004 chain tag (`"ZPH"`, `"XMR"`, `"BTC"`).
pub const MAX_CHAIN_TAG_LEN: usize = 16;
const HARDENED: u32 = 0x8000_0000;
const BIP39_FROM_EXTERNAL_TAG: &[u8] = b"parnote-bip39-from-external-v1";
const TARGET_WALLET_SEED_TAG: &[u8] = b"parnote-target-wallet-seed-v1";

type HmacSha512 = Hmac<Sha512>;

fn hmac512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut m = HmacSha512::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    Zeroizing::new(m.finalize().into_bytes().into())
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc | b) == 0
}

/// Validates a normalized ADR-004 chain tag: non-empty, at most 16 bytes,
/// strictly ASCII uppercase letters (`A..=Z`) or digits (`0..=9`).
fn validate_chain_tag(chain_tag: &str) -> Result<()> {
    if chain_tag.is_empty() || chain_tag.len() > MAX_CHAIN_TAG_LEN {
        return Err(err!(Refused, "chain_tag must be 1..=16 ASCII uppercase alphanumeric bytes"));
    }
    if !chain_tag.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
        return Err(err!(Refused, "chain_tag must contain only ASCII A-Z or 0-9"));
    }
    Ok(())
}

/// The 64-byte wallet root.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WalletRoot([u8; 64]);

impl core::fmt::Debug for WalletRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WalletRoot(<redacted>)")
    }
}

/// A fresh 24-word English mnemonic from a cryptographic RNG, zeroized on drop.
pub fn generate_mnemonic<R: RngCore + CryptoRng>(rng: &mut R) -> Zeroizing<String> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut entropy[..]);
    let mut m = bip39::Mnemonic::from_entropy(&entropy[..]).expect("32 bytes of entropy");
    let s = Zeroizing::new(m.to_string());
    m.zeroize();
    s
}

/// One-way ADR-004 bridge from a canonical 32-byte external wallet secret to a
/// deterministic 24-word English BIP-39 mnemonic for Parnote and Solana.
///
/// Computes `HMAC-SHA512("parnote-bip39-from-external-v1", chain_tag || 0x00 || external_secret)[0..32]`
/// as BIP-39 entropy. Passing the returned mnemonic to [`WalletRoot::from_mnemonic`]
/// with an empty passphrase yields the standard `m/44'/501'/0'/0'` Solana account
/// (compatible with Phantom, Solflare, and Backpack) along with all Parnote pool
/// and swap keys.
pub fn derive_bip39_mnemonic_from_external(chain_tag: &str, external_secret: &[u8; 32]) -> Result<Zeroizing<String>> {
    validate_chain_tag(chain_tag)?;
    if is_all_zero(external_secret) {
        return Err(err!(Refused, "external_secret must not be all-zero"));
    }
    if matches!(chain_tag, "ZPH" | "XMR")
        && Option::<Scalar>::from(Scalar::from_canonical_bytes(*external_secret)).is_none()
    {
        return Err(err!(Refused, "CryptoNote external_secret must be a canonical Ed25519 scalar (< L)"));
    }
    let mac = hmac512(BIP39_FROM_EXTERNAL_TAG, &[chain_tag.as_bytes(), &[0u8], external_secret]);
    let mut entropy = Zeroizing::new([0u8; 32]);
    entropy.copy_from_slice(&mac[..32]);
    let mut mnemonic =
        bip39::Mnemonic::from_entropy(&entropy[..]).map_err(|e| err!(Crypto, "bip39 from_entropy: {e}"))?;
    let s = Zeroizing::new(mnemonic.to_string());
    mnemonic.zeroize();
    Ok(s)
}

impl WalletRoot {
    /// From a BIP-39 mnemonic (English, checksum verified) and passphrase.
    pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self> {
        let mut m =
            bip39::Mnemonic::parse_in(bip39::Language::English, phrase).map_err(|e| err!(Crypto, "mnemonic: {e}"))?;
        if m.word_count() != 24 {
            m.zeroize();
            return Err(err!(Refused, "Parnote wallets use 24-word mnemonics"));
        }
        let seed = m.to_seed(passphrase);
        m.zeroize();
        Ok(WalletRoot(seed))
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
            i = next;
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&i[..32]);
        SigningKey::from_bytes(&k)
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
        let h = hmac512(b"parnote-swap-seed-v3", &[&self.0]);
        SwapSeed(h[..32].try_into().expect("32"))
    }

    /// Pool spending key `sk_j` (BN254 scalar, big-endian, never zero),
    /// zeroized on drop.
    pub fn pool_sk(&self, j: u32) -> Result<Zeroizing<[u8; 32]>> {
        let h = hmac512(b"parnote-pool-sk-v3", &[&self.0, &j.to_be_bytes()]);
        let f: Fr = fr_from_wide(&h);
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
        let h = hmac512(b"parnote-note-view-v3", if account == 0 { &parts[..1] } else { &parts[..] });
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&h[..32]);
        x25519_dalek::StaticSecret::from(*k)
    }

    /// Key of the encrypted write-ahead log, zeroized on drop.
    pub fn wal_key(&self) -> Zeroizing<[u8; 32]> {
        let h = hmac512(b"parnote-wal-key-v3", &[&self.0]);
        Zeroizing::new(h[..32].try_into().expect("32"))
    }

    /// Generic 32-byte deterministic target-chain wallet seed (ADR-004).
    ///
    /// Computes `HMAC-SHA512("parnote-target-wallet-seed-v1", root || 0x00 || chain_tag)[0..32]`
    /// and rejects an all-zero output.
    pub fn derive_target_wallet_seed(&self, chain_tag: &str) -> Result<Zeroizing<[u8; 32]>> {
        validate_chain_tag(chain_tag)?;
        let raw = hmac512(TARGET_WALLET_SEED_TAG, &[&self.0, &[0u8], chain_tag.as_bytes()]);
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw[..32]);
        if is_all_zero(&seed[..]) {
            return Err(err!(Crypto, "derived target wallet seed is zero"));
        }
        Ok(seed)
    }

    /// Canonical non-zero Ed25519 scalar spend key (`sc_reduce32`) for CryptoNote
    /// chains (`"ZPH"`, `"XMR"`, ADR-004).
    ///
    /// Reduces the full 64-byte `HMAC-SHA512("parnote-target-wallet-seed-v1", root || 0x00 || chain_tag)`
    /// wide output modulo the Ed25519 group order `L` and rejects zero.
    pub fn derive_cryptonote_spend_key(&self, chain_tag: &str) -> Result<Zeroizing<[u8; 32]>> {
        validate_chain_tag(chain_tag)?;
        let raw = hmac512(TARGET_WALLET_SEED_TAG, &[&self.0, &[0u8], chain_tag.as_bytes()]);
        let mut scalar = Scalar::from_bytes_mod_order_wide(&raw);
        let bytes = Zeroizing::new(scalar.to_bytes());
        scalar.zeroize();
        if is_all_zero(&bytes[..]) {
            return Err(err!(Crypto, "derived CryptoNote spend key is zero"));
        }
        Ok(bytes)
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

/// Deterministic swap authority key-index allocator enforcing the recovery gap
/// limit (`MIRROR_AND_REGISTRY.md` Section 8.3, `R3-F-P2-04`).
///
/// Tracks negotiations per role so that:
/// - Indices from abandoned or never-opened swaps (including Bob indices after
///   `create_swap -> close_unfunded`, which leaves no Bob signature history)
///   are deterministically recycled in ascending order via [`Self::mark_abandoned`].
/// - No fresh index is ever allocated `>= gap_limit` past the highest index
///   with confirmed on-chain evidence (or `>= gap_limit` when no index has
///   on-chain evidence yet), preventing a counterparty from exhausting the
///   recovery gap window and stranding later swaps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyIndexAllocator {
    gap_limit: u32,
    highest_evidenced: Option<u32>,
    evidenced: BTreeSet<u32>,
    in_use: BTreeSet<u32>,
    reusable: BTreeSet<u32>,
    next_fresh: u32,
}

impl Default for KeyIndexAllocator {
    fn default() -> Self {
        Self::with_default_gap()
    }
}

impl KeyIndexAllocator {
    /// Creates a new allocator with an explicit `gap_limit` (must be `>= 1`).
    pub fn new(gap_limit: u32) -> Result<Self> {
        if gap_limit == 0 {
            return Err(err!(Refused, "gap_limit must be at least 1"));
        }
        Ok(Self {
            gap_limit,
            highest_evidenced: None,
            evidenced: BTreeSet::new(),
            in_use: BTreeSet::new(),
            reusable: BTreeSet::new(),
            next_fresh: 0,
        })
    }

    /// Creates a new allocator using [`DEFAULT_GAP_LIMIT`] (`20`).
    pub fn with_default_gap() -> Self {
        Self {
            gap_limit: DEFAULT_GAP_LIMIT,
            highest_evidenced: None,
            evidenced: BTreeSet::new(),
            in_use: BTreeSet::new(),
            reusable: BTreeSet::new(),
            next_fresh: 0,
        }
    }

    pub fn gap_limit(&self) -> u32 {
        self.gap_limit
    }

    pub fn highest_evidenced(&self) -> Option<u32> {
        self.highest_evidenced
    }

    pub fn evidenced(&self) -> &BTreeSet<u32> {
        &self.evidenced
    }

    pub fn in_use(&self) -> &BTreeSet<u32> {
        &self.in_use
    }

    pub fn reusable(&self) -> &BTreeSet<u32> {
        &self.reusable
    }

    /// Highest index that may be allocated without exceeding `gap_limit - 1`
    /// indices beyond `highest_evidenced` (or `gap_limit - 1` from `0` when no
    /// index has on-chain evidence yet).
    pub fn max_allocatable(&self) -> u32 {
        match self.highest_evidenced {
            Some(h) => h.saturating_add(self.gap_limit.saturating_sub(1)),
            None => self.gap_limit.saturating_sub(1),
        }
    }

    /// Allocates the lowest reusable abandoned index, or the next fresh index
    /// within the recovery gap window. Fails closed with `Error::Refused` if
    /// allocating a fresh index would place it `>= gap_limit` past the highest
    /// on-chain-evidenced index.
    pub fn allocate(&mut self) -> Result<u32> {
        let max_allowed = self.max_allocatable();
        if let Some(&idx) = self
            .reusable
            .iter()
            .find(|&&i| !self.evidenced.contains(&i) && !self.in_use.contains(&i) && i <= max_allowed)
        {
            self.reusable.remove(&idx);
            self.in_use.insert(idx);
            return Ok(idx);
        }
        while self.evidenced.contains(&self.next_fresh) || self.in_use.contains(&self.next_fresh) {
            self.next_fresh =
                self.next_fresh.checked_add(1).ok_or_else(|| err!(Refused, "key index space exhausted"))?;
        }
        if self.next_fresh > max_allowed {
            return Err(err!(
                Refused,
                "key index {} would exceed recovery gap limit {} beyond highest on-chain evidenced index {:?}",
                self.next_fresh,
                self.gap_limit,
                self.highest_evidenced
            ));
        }
        let idx = self.next_fresh;
        self.next_fresh = idx.checked_add(1).ok_or_else(|| err!(Refused, "key index space exhausted"))?;
        self.in_use.insert(idx);
        Ok(idx)
    }

    /// Validates and reserves a caller-chosen `key_index` against the gap window,
    /// refusing any index already `in_use` or permanently retired (`evidenced`)
    /// (`P32-F-P2-02`).
    pub fn reserve_explicit(&mut self, index: u32) -> Result<()> {
        if self.in_use.contains(&index) {
            return Err(err!(Refused, "explicit key index {index} is already in use"));
        }
        if self.evidenced.contains(&index) {
            return Err(err!(Refused, "explicit key index {index} already has on-chain evidence and cannot be reused"));
        }
        if index > self.max_allocatable() {
            return Err(err!(
                Refused,
                "explicit key index {index} exceeds recovery gap limit {} beyond highest on-chain evidenced index {:?}",
                self.gap_limit,
                self.highest_evidenced
            ));
        }
        self.reusable.remove(&index);
        self.in_use.insert(index);
        if index >= self.next_fresh {
            self.next_fresh = index.saturating_add(1);
        }
        Ok(())
    }

    /// Marks an index whose negotiation was abandoned or never produced
    /// on-chain evidence (for example a dropped negotiation or Bob after
    /// `close_unfunded`) as reusable for future allocations.
    pub fn mark_abandoned(&mut self, index: u32) {
        self.in_use.remove(&index);
        if !self.evidenced.contains(&index) {
            self.reusable.insert(index);
        }
    }

    /// Records confirmed on-chain evidence (a quorum-verified live/retained
    /// escrow account or finalized signature history) for `index`, permanently
    /// retiring it from reuse and advancing the recovery gap window.
    pub fn record_on_chain_evidence(&mut self, index: u32) {
        self.reusable.remove(&index);
        self.in_use.remove(&index);
        self.evidenced.insert(index);
        self.highest_evidenced = Some(self.highest_evidenced.map_or(index, |h| h.max(index)));
        if index >= self.next_fresh {
            self.next_fresh = index.saturating_add(1);
        }
    }
}
