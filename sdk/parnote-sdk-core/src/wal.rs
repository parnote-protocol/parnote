// SPDX-License-Identifier: MIT OR Apache-2.0
//! Crash-safe encrypted write-ahead log framing, shared by every adapter.
//!
//! Frame: `u32_le(len) || nonce[24] || XChaCha20-Poly1305(key, nonce, plaintext, aad)`
//! with
//!
//! ```text
//! aad       = "parnote-wal-v2" || u8(len(adapter_id)) || adapter_id
//!             || u16_le(schema_version) || swap_id[32] || u64_le(seq)
//! plaintext = u64_le(seq) || prev_hash[32] || json
//! ```
//!
//! where `prev_hash = SHA256(previous plaintext)` (zero for the first frame).
//! Frame `0` is a [`WalHeader`] naming the adapter, the record schema version
//! and the swap; frames `1..` are records of the adapter's own schema `R`
//! ([`WalSchema`]). The nonce is random per frame, so a rewritten log never
//! reuses a nonce.
//!
//! A record is acted upon only after [`SwapWal::append`] returned, i.e. after
//! `fsync`. On open:
//!
//! - an incomplete **final** frame (its in-range length prefix runs past the
//!   end of the file) or an all-zero tail (a file extended with zeros by a
//!   power loss) is an interrupted append and is truncated away;
//! - anything else, including a length prefix outside `40..=65,536` in the
//!   middle of the log and a complete frame that fails to decrypt, fails
//!   closed, and the swap must continue under the seed-only recovery rules;
//! - when the storage keeps a head commitment ([`WalStorage::read_head`]), the
//!   log must extend the MAC-ed `(count, prev_hash)` it last committed, by at
//!   most one frame. A shorter log (a restored backup, a truncated file) or a
//!   diverging one fails closed.

use alloc::{string::String, vec::Vec};
use core::marker::PhantomData;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    adapters::AdapterId,
    error::{Result, err},
    hex,
    platform::WalStorage,
};

pub const WAL_AAD_TAG: &[u8] = b"parnote-wal-v2";
/// Domain tag of the head commitment MAC.
pub const WAL_HEAD_TAG: &[u8] = b"parnote-wal-head-v1";
/// Largest frame body (`nonce || ciphertext`). Sized for multi-input target-chain
/// `tx_metadata` payloads (base64-encoded inside the encrypted frame) while still
/// enforcing a strict bounded allocation ceiling.
pub const MAX_FRAME: usize = 512 * 1024;
/// Smallest frame body: nonce plus the AEAD tag.
pub const MIN_FRAME: usize = 24 + 16;
/// Serialized head commitment: `u64_le(count) || prev_hash[32] || mac[32]`.
pub const HEAD_LEN: usize = 8 + 32 + 32;

/// A record schema of one adapter. `SCHEMA_VERSION` changes whenever an
/// existing record changes meaning; adding records keeps the version.
pub trait WalSchema: Serialize + DeserializeOwned + AdapterId {
    const SCHEMA_VERSION: u16;
}

/// Frame `0` of every log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalHeader {
    pub adapter_id: String,
    pub schema_version: u16,
    pub swap_id_hex: String,
}

/// An open WAL for one swap, generic over the adapter's record schema.
pub struct SwapWal<S: WalStorage, R: WalSchema = crate::swap::wal::Ed25519WalRecord> {
    storage: S,
    key: [u8; 32],
    swap_id: [u8; 32],
    seq: u64,
    prev_hash: [u8; 32],
    /// Durable byte length of the log; used to roll back partial appends on `sync` failure.
    good_len: usize,
    /// Set if a `sync()` or `commit_head()` failure leaves the WAL in an
    /// uncertain state; prevents subsequent in-memory retries from corrupting
    /// the log until it is reopened and verified.
    poisoned: bool,
    _r: PhantomData<fn() -> R>,
}

impl<S: WalStorage + core::fmt::Debug, R: WalSchema> core::fmt::Debug for SwapWal<S, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SwapWal")
            .field("adapter_id", &R::ADAPTER_ID)
            .field("schema_version", &R::SCHEMA_VERSION)
            .field("swap_id", &hex::encode(&self.swap_id))
            .field("frames", &self.seq)
            .field("key", &"<redacted>")
            .field("storage", &self.storage)
            .finish()
    }
}

impl<S: WalStorage, R: WalSchema> Drop for SwapWal<S, R> {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn aad<R: WalSchema>(swap_id: &[u8; 32], seq: u64) -> Vec<u8> {
    let id = R::ADAPTER_ID.as_bytes();
    let mut a = WAL_AAD_TAG.to_vec();
    a.push(id.len() as u8);
    a.extend_from_slice(id);
    a.extend_from_slice(&R::SCHEMA_VERSION.to_le_bytes());
    a.extend_from_slice(swap_id);
    a.extend_from_slice(&seq.to_le_bytes());
    a
}

fn derive_head_mac_key(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(WAL_HEAD_TAG), key);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"parnote-wal-head-mac-key-v1", &mut mac_key[..]).expect("32-byte HKDF output");
    mac_key
}

fn head_mac<R: WalSchema>(key: &[u8; 32], swap_id: &[u8; 32], count: u64, prev_hash: &[u8; 32]) -> [u8; 32] {
    let mac_key = derive_head_mac_key(key);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key[..]).expect("hmac key");
    m.update(WAL_HEAD_TAG);
    m.update(&aad::<R>(swap_id, count));
    m.update(prev_hash);
    m.finalize().into_bytes().into()
}

fn verify_head_mac<R: WalSchema>(
    key: &[u8; 32],
    swap_id: &[u8; 32],
    count: u64,
    prev_hash: &[u8; 32],
    expected_mac: &[u8; 32],
) -> bool {
    let mac_key = derive_head_mac_key(key);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key[..]).expect("hmac key");
    m.update(WAL_HEAD_TAG);
    m.update(&aad::<R>(swap_id, count));
    m.update(prev_hash);
    m.verify_slice(expected_mac).is_ok()
}

/// Classification of the bytes that failed to parse as a frame.
fn is_torn_tail(rest: &[u8]) -> bool {
    if rest.iter().all(|b| *b == 0) {
        // A file extended with zeros (power loss after a size update).
        return true;
    }
    if rest.len() < 4 {
        return true;
    }
    let len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as u64;
    if !(MIN_FRAME as u64..=MAX_FRAME as u64).contains(&len) {
        // A length outside the frame bounds is corruption, never a torn append.
        return false;
    }
    (rest.len() as u64) < 4 + len
}

impl<S: WalStorage, R: WalSchema> SwapWal<S, R> {
    /// Creates a fresh WAL by writing frame `0` (the [`WalHeader`]), `fsync`ing
    /// it, and committing its `.head` (`count = 1`) before any record is
    /// appended. This eliminates any unopenable crash window between `fsync`
    /// and `.head` on the first record append (`R3-F-I-01`).
    ///
    /// If the storage already holds a valid header-only WAL matching the exact
    /// same `swap_id`, adapter, and schema version (`seq == 1`, zero records;
    /// for example after a crash between header commit and writing `Negotiated`,
    /// `P32-F-I-02`), adopts and returns it cleanly. Any non-empty WAL (`>= 1`
    /// records) or mismatched/corrupt header is refused.
    pub fn create<G: RngCore + CryptoRng>(storage: S, key: [u8; 32], swap_id: [u8; 32], rng: &mut G) -> Result<Self> {
        let existing_bytes = storage.read_all()?;
        let existing_head = storage.read_head()?;
        if !existing_bytes.is_empty() || existing_head.is_some() {
            let (wal, recs) = Self::open(storage, key, swap_id)?;
            if recs.is_empty() && wal.seq == 1 {
                return Ok(wal);
            }
            return Err(err!(Wal, "WAL storage is not empty; use SwapWal::open"));
        }
        let mut w = SwapWal {
            storage,
            key,
            swap_id,
            seq: 0,
            prev_hash: [0u8; 32],
            good_len: 0,
            poisoned: false,
            _r: PhantomData,
        };
        w.write_header_and_commit(rng)?;
        Ok(w)
    }

    fn write_header_and_commit<G: RngCore + CryptoRng>(&mut self, rng: &mut G) -> Result<()> {
        let hdr = WalHeader {
            adapter_id: R::ADAPTER_ID.into(),
            schema_version: R::SCHEMA_VERSION,
            swap_id_hex: hex::encode(&self.swap_id),
        };
        let json = serde_json::to_vec(&hdr).map_err(|e| err!(Wal, "encode header: {e}"))?;
        let (f, h) = self.frame(0, &[0u8; 32], &json, rng)?;
        if let Err(e) = self.storage.append(&f).and_then(|()| self.storage.sync()) {
            let _ = self.storage.truncate_to(self.good_len);
            self.poisoned = true;
            return Err(e);
        }
        self.good_len = self.good_len.saturating_add(f.len());
        self.prev_hash = h;
        self.seq = 1;
        if let Err(e) = self.commit_head() {
            self.poisoned = true;
            return Err(e);
        }
        Ok(())
    }

    /// Opens (or creates) the log and returns every durable record (the
    /// header excluded).
    pub fn open(mut storage: S, key: [u8; 32], swap_id: [u8; 32]) -> Result<(Self, Vec<R>)> {
        let bytes = storage.read_all()?;
        let cipher = XChaCha20Poly1305::new((&key).into());
        let mut i = 0usize;
        let mut seq = 0u64;
        let mut prev_hash = [0u8; 32];
        // prev_hash after each frame count, to check the head commitment.
        let mut hashes: Vec<[u8; 32]> = alloc::vec![[0u8; 32]];
        let mut out = Vec::new();
        let mut good_len = 0usize;
        while i < bytes.len() {
            let parsed = (|| -> Option<(usize, Vec<u8>)> {
                let len = u32::from_le_bytes(bytes.get(i..i.checked_add(4)?)?.try_into().ok()?) as usize;
                if !(MIN_FRAME..=MAX_FRAME).contains(&len) {
                    return None;
                }
                let end = i.checked_add(4)?.checked_add(len)?;
                let frame = bytes.get(i + 4..end)?;
                let nonce = XNonce::from_slice(&frame[..24]);
                let pt = cipher.decrypt(nonce, Payload { msg: &frame[24..], aad: &aad::<R>(&swap_id, seq) }).ok()?;
                Some((4 + len, pt))
            })();
            let Some((n, pt)) = parsed else {
                if is_torn_tail(&bytes[i..]) {
                    break;
                }
                return Err(err!(Wal, "corrupt WAL frame {seq} (not a torn tail)"));
            };
            if pt.len() < 40 || u64::from_le_bytes(pt[..8].try_into().expect("8")) != seq || pt[8..40] != prev_hash {
                return Err(err!(Wal, "WAL chain broken at frame {seq}"));
            }
            if seq == 0 {
                let h: WalHeader =
                    serde_json::from_slice(&pt[40..]).map_err(|e| err!(Wal, "WAL header undecodable: {e}"))?;
                if h.adapter_id != R::ADAPTER_ID
                    || h.schema_version != R::SCHEMA_VERSION
                    || h.swap_id_hex != hex::encode(&swap_id)
                {
                    return Err(err!(
                        Wal,
                        "WAL header names {} v{} for another swap or schema",
                        h.adapter_id,
                        h.schema_version
                    ));
                }
            } else {
                let rec: R =
                    serde_json::from_slice(&pt[40..]).map_err(|e| err!(Wal, "WAL record {seq} undecodable: {e}"))?;
                out.push(rec);
            }
            prev_hash = Sha256::digest(&pt).into();
            hashes.push(prev_hash);
            seq += 1;
            i += n;
            good_len = i;
        }
        // Head commitment: the log must extend what was last committed.
        // If the backend supports head commitments and the WAL already holds
        // durable records (`seq > 1`), a missing head fails closed so deleting
        // `.head` can never bypass rollback protection.
        match storage.read_head()? {
            Some(h) => {
                if h.len() != HEAD_LEN {
                    return Err(err!(Wal, "malformed WAL head commitment"));
                }
                let count = u64::from_le_bytes(h[..8].try_into().expect("8"));
                let ph: [u8; 32] = h[8..40].try_into().expect("32");
                let mac: [u8; 32] = h[40..72].try_into().expect("32");
                if !verify_head_mac::<R>(&key, &swap_id, count, &ph, &mac) {
                    return Err(err!(Wal, "WAL head commitment MAC mismatch"));
                }
                if seq < count {
                    return Err(err!(Wal, "WAL rolled back: {seq} frames, head committed {count}"));
                }
                if seq > count.saturating_add(1) {
                    return Err(err!(Wal, "WAL is {seq} frames, more than one past the committed head {count}"));
                }
                let at = usize::try_from(count).map_err(|_| err!(Wal, "head count"))?;
                if hashes.get(at) != Some(&ph) {
                    return Err(err!(Wal, "WAL diverges from its committed head"));
                }
            }
            None if storage.supports_head() && seq >= 1 => {
                return Err(err!(Wal, "WAL head commitment missing for non-empty WAL ({seq} frames)"));
            }
            None => {}
        }
        if good_len < bytes.len() {
            storage.truncate_to(good_len)?;
        }
        let mut w = SwapWal { storage, key, swap_id, seq, prev_hash, good_len, poisoned: false, _r: PhantomData };
        if seq > 0 {
            w.commit_head()?;
        }
        Ok((w, out))
    }

    fn commit_head(&mut self) -> Result<()> {
        if !self.storage.supports_head() {
            return Ok(());
        }
        let mut h = Vec::with_capacity(HEAD_LEN);
        h.extend_from_slice(&self.seq.to_le_bytes());
        h.extend_from_slice(&self.prev_hash);
        h.extend_from_slice(&head_mac::<R>(&self.key, &self.swap_id, self.seq, &self.prev_hash));
        self.storage.write_head(&h)
    }

    fn frame(
        &self,
        seq: u64,
        prev: &[u8; 32],
        json: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Vec<u8>, [u8; 32])> {
        let mut pt = Vec::with_capacity(40 + json.len());
        pt.extend_from_slice(&seq.to_le_bytes());
        pt.extend_from_slice(prev);
        pt.extend_from_slice(json);
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);
        let ct = XChaCha20Poly1305::new((&self.key).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &pt, aad: &aad::<R>(&self.swap_id, seq) })
            .map_err(|_| err!(Wal, "encrypt"))?;
        let body = 24 + ct.len();
        if body > MAX_FRAME {
            return Err(err!(Wal, "WAL record of {body} bytes exceeds MAX_FRAME"));
        }
        let mut frame = Vec::with_capacity(4 + body);
        frame.extend_from_slice(&(body as u32).to_le_bytes());
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&ct);
        let h: [u8; 32] = Sha256::digest(&pt).into();
        pt.zeroize();
        Ok((frame, h))
    }

    /// Appends one record and `fsync`s it. If the WAL has not yet committed its
    /// header frame (`seq == 0`), the header frame and its `.head` (`count = 1`)
    /// are committed first so a crash between `fsync` and `commit_head` on the
    /// first record always reopens cleanly (`seq = 2 <= count + 1`). Only after
    /// this returns may the caller act on the record. On `append`, `sync`, or
    /// `commit_head` failure, attempts rollback to `good_len` and poisons the
    /// handle so an in-memory retry cannot append duplicate sequence frames
    /// before reopening.
    pub fn append<G: RngCore + CryptoRng>(&mut self, rec: &R, rng: &mut G) -> Result<()> {
        if self.poisoned {
            return Err(err!(Wal, "WAL handle poisoned after an earlier I/O or head failure; reopen before appending"));
        }
        let mut json = serde_json::to_vec(rec).map_err(|e| err!(Wal, "encode: {e}"))?;
        let est_body = 24usize.saturating_add(40).saturating_add(json.len()).saturating_add(16);
        if est_body > MAX_FRAME {
            json.zeroize();
            return Err(err!(Wal, "WAL record of {est_body} bytes exceeds MAX_FRAME"));
        }
        if self.seq == 0
            && let Err(e) = self.write_header_and_commit(rng)
        {
            json.zeroize();
            return Err(e);
        }
        let framed = self.frame(self.seq, &self.prev_hash, &json, rng);
        json.zeroize();
        let (bytes, h) = framed?;
        if let Err(e) = self.storage.append(&bytes).and_then(|()| self.storage.sync()) {
            let _ = self.storage.truncate_to(self.good_len);
            self.poisoned = true;
            return Err(e);
        }
        self.good_len = self.good_len.saturating_add(bytes.len());
        self.prev_hash = h;
        self.seq += 1;
        if let Err(e) = self.commit_head() {
            self.poisoned = true;
            return Err(e);
        }
        Ok(())
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Number of durable records (the header excluded).
    pub fn len(&self) -> u64 {
        self.seq.saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.seq <= 1
    }

    pub fn swap_id(&self) -> [u8; 32] {
        self.swap_id
    }
}
