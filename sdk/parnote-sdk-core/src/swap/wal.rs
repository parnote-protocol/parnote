// SPDX-License-Identifier: MIT OR Apache-2.0
//! Crash-safe encrypted write-ahead log of one swap.
//!
//! Frame: `u32_le(len) || nonce[24] || XChaCha20-Poly1305(key, nonce, plaintext, aad)`
//! with `aad = "parnote-wal-v1" || swap_id[32] || u64_le(seq)` and
//! `plaintext = u64_le(seq) || prev_hash[32] || record_json`, where
//! `prev_hash = SHA256(previous plaintext)` (zero for the first frame). The
//! nonce is random per frame, so a rewritten log never reuses a nonce.
//!
//! A record is acted upon only after [`SwapWal::append`] returned, i.e. after
//! `fsync`. On open, a torn or undecryptable **final** frame (a write that
//! never completed its `fsync`) is truncated away; corruption anywhere else
//! fails closed and the swap must continue under the seed-only recovery rules.

use alloc::{string::String, vec::Vec};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    error::{Result, err},
    escrow::ix::EscrowIxKind,
    platform::WalStorage,
};

pub const WAL_AAD_TAG: &[u8] = b"parnote-wal-v1";
const MAX_FRAME: usize = 64 * 1024;

/// Which party this device plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Alice,
    Bob,
}

/// The secret a party broadcasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretKind {
    Claim,
    Refund,
}

/// WAL records (the transitions of the Section 6.4 state machine).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalRecord {
    /// First record: agreed terms (304 bytes, hex), role and auth key index.
    Negotiated {
        role: Role,
        terms_hex: String,
        key_index: u32,
        opening: Option<EscrowIxKind>,
    },
    /// `INTENT_ZEPH_LOCK` (Bob): written and synced before the target-chain lock is sent.
    IntentZephLock {
        address: String,
        amount: u64,
    },
    /// The lock transaction hash returned by the wallet.
    ZephLockSent {
        tx_hash: String,
    },
    /// Reconciliation after a crash between `IntentZephLock` and `ZephLockSent`
    /// found no lock on the target chain (terminal states only).
    LockAbsent,
    /// `SECRET_BROADCAST(kind)`: written and synced before the first send of
    /// `claim(s_b)` / `refund(s_a)`. Irrevocable.
    SecretBroadcast {
        kind: SecretKind,
    },
    /// An escrow transaction was signed (written before it is sent): in flight
    /// until finalized or expired.
    TxSigned {
        kind: EscrowIxKind,
        sig_hex: String,
        last_valid_block_height: u64,
    },
    /// The transaction was observed in a finalized block (`landed`) or expired.
    TxResolved {
        sig_hex: String,
        landed: bool,
    },
    /// `LOCAL_ABORTED` (Bob): written and synced before co-signing `cancel_mutual`.
    LocalAborted,
    /// A terminal status observed at `"finalized"` on `>= 2` RPCs.
    TerminalObserved {
        status: u8,
    },
    /// Target-chain sweep scheduled (jitter `+5..30 min`).
    SweepPlanned {
        not_before_utc: i64,
    },
    SweepConfirmed {
        tx_hash: String,
    },
    /// This party co-signed an early `close_settled_state`.
    CloseCosigned,
    /// `StateAlreadyExists` on an `Unfunded` state (Gate 2 audit `A-P2-1`): these terms are dead.
    Abandoned {
        reason: String,
    },
}

/// An open WAL for one swap.
#[derive(Debug)]
pub struct SwapWal<S: WalStorage> {
    storage: S,
    key: [u8; 32],
    swap_id: [u8; 32],
    seq: u64,
    prev_hash: [u8; 32],
}

impl<S: WalStorage> Drop for SwapWal<S> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
    }
}

fn aad(swap_id: &[u8; 32], seq: u64) -> Vec<u8> {
    let mut a = WAL_AAD_TAG.to_vec();
    a.extend_from_slice(swap_id);
    a.extend_from_slice(&seq.to_le_bytes());
    a
}

impl<S: WalStorage> SwapWal<S> {
    /// Opens (or creates) the log and returns every durable record.
    pub fn open(mut storage: S, key: [u8; 32], swap_id: [u8; 32]) -> Result<(Self, Vec<WalRecord>)> {
        let bytes = storage.read_all()?;
        let cipher = XChaCha20Poly1305::new((&key).into());
        let mut i = 0usize;
        let mut seq = 0u64;
        let mut prev_hash = [0u8; 32];
        let mut out = Vec::new();
        let mut good_len = 0usize;
        while i < bytes.len() {
            let parsed = (|| -> Option<(usize, Vec<u8>)> {
                let len = u32::from_le_bytes(bytes.get(i..i + 4)?.try_into().ok()?) as usize;
                if !(24 + 16..=MAX_FRAME).contains(&len) {
                    return None;
                }
                let frame = bytes.get(i + 4..i + 4 + len)?;
                let nonce = XNonce::from_slice(&frame[..24]);
                let pt = cipher.decrypt(nonce, Payload { msg: &frame[24..], aad: &aad(&swap_id, seq) }).ok()?;
                Some((4 + len, pt))
            })();
            let Some((n, pt)) = parsed else {
                // Only a torn final frame may be dropped.
                let is_tail = Self::is_torn_tail(&bytes[i..]);
                if is_tail {
                    break;
                }
                return Err(err!(Wal, "corrupt WAL frame {seq} (not a torn tail)"));
            };
            if pt.len() < 40 || u64::from_le_bytes(pt[..8].try_into().expect("8")) != seq || pt[8..40] != prev_hash {
                return Err(err!(Wal, "WAL chain broken at frame {seq}"));
            }
            let rec: WalRecord =
                serde_json::from_slice(&pt[40..]).map_err(|e| err!(Wal, "WAL record {seq} undecodable: {e}"))?;
            prev_hash = Sha256::digest(&pt).into();
            out.push(rec);
            seq += 1;
            i += n;
            good_len = i;
        }
        if good_len < bytes.len() {
            storage.truncate_to(good_len)?;
        }
        Ok((SwapWal { storage, key, swap_id, seq, prev_hash }, out))
    }

    /// A tail is "torn" only if it is shorter than its declared frame: an
    /// interrupted append. A complete final frame that fails to decrypt is
    /// corruption of a record that may already have been acted upon, so it
    /// fails closed.
    fn is_torn_tail(rest: &[u8]) -> bool {
        if rest.len() < 4 {
            return true;
        }
        let len = u32::from_le_bytes(rest[..4].try_into().expect("4")) as usize;
        rest.len() < 4 + len
    }

    /// Appends one record and `fsync`s it. Only after this returns may the
    /// caller act on the record.
    pub fn append<R: RngCore + CryptoRng>(&mut self, rec: &WalRecord, rng: &mut R) -> Result<()> {
        let body = serde_json::to_vec(rec).map_err(|e| err!(Wal, "encode: {e}"))?;
        let mut pt = Vec::with_capacity(40 + body.len());
        pt.extend_from_slice(&self.seq.to_le_bytes());
        pt.extend_from_slice(&self.prev_hash);
        pt.extend_from_slice(&body);
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);
        let ct = XChaCha20Poly1305::new((&self.key).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &pt, aad: &aad(&self.swap_id, self.seq) })
            .map_err(|_| err!(Wal, "encrypt"))?;
        let mut frame = Vec::with_capacity(4 + 24 + ct.len());
        frame.extend_from_slice(&((24 + ct.len()) as u32).to_le_bytes());
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&ct);
        self.storage.append(&frame)?;
        self.storage.sync()?;
        self.prev_hash = Sha256::digest(&pt).into();
        self.seq += 1;
        Ok(())
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    pub fn len(&self) -> u64 {
        self.seq
    }

    pub fn is_empty(&self) -> bool {
        self.seq == 0
    }
}
