// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shielded notes: commitments and nullifiers (`PROTOCOL_POOL.md` Section 13),
//! the frozen `89 B` note encryption (`ND-25`), shielded addresses and the
//! Read-Only Origin Receipt.

pub mod address;
pub mod burned;
pub mod encryption;
pub mod receipt;

use crate::{
    consts::domain,
    crypto::{
        bn254::{is_canonical, u64_be32},
        poseidon::hash_be,
    },
    error::{Result, err},
};

/// `owner_pk = Poseidon(DOMAIN_PK, sk)`.
pub fn owner_pk(sk: &[u8; 32]) -> Result<[u8; 32]> {
    hash_be(&[domain::PK, *sk])
}

/// `cm = Poseidon(DOMAIN_CM, amount, owner_pk, blind)`.
pub fn commitment(amount: u64, owner_pk: &[u8; 32], blind: &[u8; 32]) -> Result<[u8; 32]> {
    hash_be(&[domain::CM, u64_be32(amount), *owner_pk, *blind])
}

/// `nf = Poseidon(DOMAIN_REAL_NF, sk, cm, leaf_index)`.
pub fn real_nullifier(sk: &[u8; 32], cm: &[u8; 32], leaf_index: u64) -> Result<[u8; 32]> {
    hash_be(&[domain::REAL_NF, *sk, *cm, u64_be32(leaf_index)])
}

/// `nf = Poseidon(DOMAIN_DUMMY_NF, dummy_nonce)`.
pub fn dummy_nullifier(nonce: &[u8; 32]) -> Result<[u8; 32]> {
    hash_be(&[domain::DUMMY_NF, *nonce])
}

/// The opening of a note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteOpening {
    pub amount: u64,
    pub owner_pk: [u8; 32],
    pub blind: [u8; 32],
}

impl NoteOpening {
    pub fn commitment(&self) -> Result<[u8; 32]> {
        if !is_canonical(&self.blind) || !is_canonical(&self.owner_pk) {
            return Err(err!(Encoding, "note field not canonical"));
        }
        commitment(self.amount, &self.owner_pk, &self.blind)
    }
}

/// A note owned by this wallet, located in the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnedNote {
    pub opening: NoteOpening,
    /// Index `j` of the pool spending key `sk_j` that owns it.
    pub key_index: u32,
    pub leaf_index: u64,
    pub cm: [u8; 32],
}

/// Trial-decrypts one output ciphertext and matches the opening against the
/// wallet's one-time owner keys `(j, owner_pk_j)` (the gap window of unused
/// indices). The plaintext carries only `(amount, blind)`, so ownership is
/// established by recomputing the on-chain commitment.
pub fn scan_output(
    view_secret: &x25519_dalek::StaticSecret,
    owner_keys: &[(u32, [u8; 32])],
    cm: &[u8; 32],
    ct: &[u8; crate::consts::CT_LEN],
    leaf_index: u64,
) -> Option<OwnedNote> {
    let (amount, blind) = encryption::decrypt(view_secret, ct)?;
    owner_keys.iter().find_map(|(j, pk)| {
        let opening = NoteOpening { amount, owner_pk: *pk, blind };
        (opening.commitment().ok()? == *cm).then_some(OwnedNote { opening, key_index: *j, leaf_index, cm: *cm })
    })
}

/// A scanned note with its credit status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScannedNote {
    pub note: OwnedNote,
    pub safety: burned::NoteSafety,
}

/// [`scan_output`] plus the burned-key rule: a note on a burned index is
/// returned as [`burned::NoteSafety::BurnedUnsafe`] (found, never credited).
pub fn scan_output_checked(
    view_secret: &x25519_dalek::StaticSecret,
    owner_keys: &[(u32, [u8; 32])],
    cm: &[u8; 32],
    ct: &[u8; crate::consts::CT_LEN],
    leaf_index: u64,
    burned: &burned::BurnedKeys,
) -> Option<ScannedNote> {
    let note = scan_output(view_secret, owner_keys, cm, ct, leaf_index)?;
    Some(ScannedNote { note, safety: burned.classify(note.key_index) })
}
