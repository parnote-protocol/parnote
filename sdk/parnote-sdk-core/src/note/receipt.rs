// SPDX-License-Identifier: MIT OR Apache-2.0
//! Read-Only Origin Receipt v1 (ADR-001; `MIRROR_AND_REGISTRY.md` Section 9).
//!
//! A user proves that the value leaving the pool in one `transact` (normally a
//! public withdrawal) originated from specific earlier deposits, without a
//! new circuit and without exposing any key that still controls funds.
//!
//! Parnote wallets give every note its own one-time spending key `sk_j`
//! (Section 8). Once a note is spent its key controls nothing: its nullifier
//! is already on chain. The receipt therefore discloses, for every spent note
//! on the path from the deposits to the target transaction, the note opening
//! **and** its spent one-time key. A verifier recomputes
//! `owner_pk = Poseidon(DOMAIN_PK, sk)`, `cm = Poseidon(DOMAIN_CM, amount,
//! owner_pk, blind)` and `nf = Poseidon(DOMAIN_REAL_NF, sk, cm, leaf_index)`
//! and checks them against the mirror-verified sync records: `cm` was created
//! by the cited transaction at `leaf_index`, and `nf` was spent by the next
//! hop. Dummy inputs are disclosed by their `dummy_nonce`. Recursion ends at
//! transactions whose inputs are all dummies, which are deposits
//! (`public_in > 0`). An optional per-note X25519 disclosure key shows that the
//! on-chain ciphertext decrypts to the disclosed opening, and an optional
//! Ed25519 signature by a depositor attests who presents the receipt.
//!
//! The generator refuses to disclose a key that still owns an unspent note.
//! A disclosed index is burned: the wallet never issues its address again
//! and spends at once any note that later arrives for it, since every holder
//! of the receipt could spend it.

use alloc::{collections::BTreeMap, vec::Vec};

use sha2::{Digest, Sha256};

use crate::{
    consts::CT_LEN,
    error::{Result, err},
    note::{commitment, dummy_nullifier, encryption::decrypt_with_shared, owner_pk, real_nullifier},
    solana::pubkey::Pubkey,
};

pub const RECEIPT_MAGIC: &[u8; 8] = b"PNRCPT01";
pub const RECEIPT_BINDING_TAG: &[u8] = b"parnote-receipt-v1";

/// One spent note disclosed by the receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisclosedNote {
    /// Signature of the transaction whose `transact` created the note.
    pub created_in: [u8; 64],
    pub leaf_index: u64,
    pub amount: u64,
    pub blind: [u8; 32],
    /// The spent one-time spending key.
    pub sk: [u8; 32],
    /// Optional `(view_pub, shared_secret)` that decrypts the note's ciphertext.
    pub ct_disclosure: Option<([u8; 32], [u8; 32])>,
}

/// A disclosed dummy input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisclosedDummy {
    pub spent_in: [u8; 64],
    pub nonce: [u8; 32],
}

/// The receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginReceipt {
    pub pool_program: Pubkey,
    /// Signature of the target transaction (the withdrawal).
    pub target: [u8; 64],
    pub notes: Vec<DisclosedNote>,
    pub dummies: Vec<DisclosedDummy>,
    /// Optional `(depositor, signature over binding())`.
    pub attestation: Option<(Pubkey, [u8; 64])>,
}

impl OriginReceipt {
    /// Canonical body (everything except the attestation).
    pub fn body(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(RECEIPT_MAGIC);
        b.extend_from_slice(&self.pool_program.0);
        b.extend_from_slice(&self.target);
        b.extend_from_slice(&(self.notes.len() as u32).to_le_bytes());
        for n in &self.notes {
            b.extend_from_slice(&n.created_in);
            b.extend_from_slice(&n.leaf_index.to_le_bytes());
            b.extend_from_slice(&n.amount.to_le_bytes());
            b.extend_from_slice(&n.blind);
            b.extend_from_slice(&n.sk);
            match &n.ct_disclosure {
                Some((v, s)) => {
                    b.push(1);
                    b.extend_from_slice(v);
                    b.extend_from_slice(s);
                }
                None => b.push(0),
            }
        }
        b.extend_from_slice(&(self.dummies.len() as u32).to_le_bytes());
        for d in &self.dummies {
            b.extend_from_slice(&d.spent_in);
            b.extend_from_slice(&d.nonce);
        }
        b
    }

    /// `SHA256("parnote-receipt-v1" || body)`: what a depositor attestation signs.
    pub fn binding(&self) -> [u8; 32] {
        Sha256::new().chain_update(RECEIPT_BINDING_TAG).chain_update(self.body()).finalize().into()
    }

    /// Wire form: body, then `0x00` or `0x01 || depositor[32] || signature[64]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.body();
        match &self.attestation {
            Some((k, s)) => {
                b.push(1);
                b.extend_from_slice(&k.0);
                b.extend_from_slice(s);
            }
            None => b.push(0),
        }
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader { b, i: 0 };
        if r.take(8)? != RECEIPT_MAGIC {
            return Err(err!(Encoding, "not an Origin Receipt v1"));
        }
        let pool_program = Pubkey(r.arr()?);
        let target = r.arr()?;
        let n = r.u32()? as usize;
        if n > 4096 {
            return Err(err!(Encoding, "too many notes"));
        }
        let mut notes = Vec::with_capacity(n);
        for _ in 0..n {
            let created_in = r.arr()?;
            let leaf_index = r.u64()?;
            let amount = r.u64()?;
            let blind = r.arr()?;
            let sk = r.arr()?;
            let ct_disclosure = match r.take(1)?[0] {
                0 => None,
                1 => Some((r.arr()?, r.arr()?)),
                _ => return Err(err!(Encoding, "bad option tag")),
            };
            notes.push(DisclosedNote { created_in, leaf_index, amount, blind, sk, ct_disclosure });
        }
        let m = r.u32()? as usize;
        if m > 8192 {
            return Err(err!(Encoding, "too many dummies"));
        }
        let mut dummies = Vec::with_capacity(m);
        for _ in 0..m {
            dummies.push(DisclosedDummy { spent_in: r.arr()?, nonce: r.arr()? });
        }
        let attestation = match r.take(1)?[0] {
            0 => None,
            1 => Some((Pubkey(r.arr()?), r.arr()?)),
            _ => return Err(err!(Encoding, "bad option tag")),
        };
        if r.i != b.len() {
            return Err(err!(Encoding, "trailing bytes after receipt"));
        }
        Ok(OriginReceipt { pool_program, target, notes, dummies, attestation })
    }
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let end = self.i.checked_add(n).ok_or_else(|| err!(Encoding, "length overflow"))?;
        let s = self.b.get(self.i..end).ok_or_else(|| err!(Encoding, "receipt truncated"))?;
        self.i = end;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N"))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
}

/// A `transact` as reconstructed from a finalized transaction (verifier input).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactEvent {
    pub signature: [u8; 64],
    pub slot: u64,
    /// Leaf index of `cm_0` (`cm_1` is at `+1`); `None` for a terminal exit.
    pub leaf_idx: Option<u64>,
    pub cm: [[u8; 32]; 2],
    pub nf: [[u8; 32]; 2],
    pub ct: [[u8; CT_LEN]; 2],
    pub public_in: u64,
    pub public_out: u64,
    pub fee: u64,
    /// `depositor` when `public_in > 0`.
    pub depositor: Option<Pubkey>,
    /// `recipient` when `public_out > 0`.
    pub recipient: Option<Pubkey>,
}

/// Source of verified events (mirror records plus finalized transactions).
pub trait ReceiptChainView {
    /// Every pool `transact` of a finalized transaction, in execution order.
    fn events(&self, signature: &[u8; 64]) -> Option<Vec<TransactEvent>>;
}

/// One deposit the target value traces back to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub deposit: [u8; 64],
    pub depositor: Pubkey,
    pub public_in: u64,
}

/// Verification result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptReport {
    pub target: TransactEvent,
    pub origins: Vec<Origin>,
    /// Every input on every path is disclosed (no undisclosed provenance).
    pub fully_covered: bool,
    /// Nullifiers whose notes were not disclosed.
    pub undisclosed: Vec<[u8; 32]>,
    /// The attestation key, if it signed the binding and is one of the depositors.
    pub attested_by: Option<Pubkey>,
}

/// Verifies a receipt against a chain view.
pub fn verify(receipt: &OriginReceipt, view: &dyn ReceiptChainView) -> Result<ReceiptReport> {
    // Index the disclosures by the nullifier they open.
    let mut by_nf: BTreeMap<[u8; 32], (DisclosedNote, [u8; 32])> = BTreeMap::new();
    for n in &receipt.notes {
        let pk = owner_pk(&n.sk)?;
        let cm = commitment(n.amount, &pk, &n.blind)?;
        let nf = real_nullifier(&n.sk, &cm, n.leaf_index)?;
        if by_nf.insert(nf, (*n, cm)).is_some() {
            return Err(err!(Refused, "duplicate disclosed note"));
        }
    }
    let mut dummy_nf: BTreeMap<[u8; 32], [u8; 64]> = BTreeMap::new();
    for d in &receipt.dummies {
        dummy_nf.insert(dummy_nullifier(&d.nonce)?, d.spent_in);
    }
    let target_evs = view.events(&receipt.target).ok_or_else(|| err!(Refused, "target transaction not found"))?;
    // The target transact is the one whose nullifiers the receipt opens.
    let target = target_evs
        .iter()
        .find(|e| e.nf.iter().any(|nf| by_nf.contains_key(nf) || dummy_nf.contains_key(nf)))
        .cloned()
        .ok_or_else(|| err!(Refused, "receipt opens no input of the target transaction"))?;

    let mut origins = Vec::new();
    let mut undisclosed = Vec::new();
    let mut used = 0usize;
    // Work list of (event, signature) whose inputs must be traced.
    let mut work: Vec<(TransactEvent, [u8; 64])> = alloc::vec![(target.clone(), receipt.target)];
    let mut visited: BTreeMap<[u8; 32], ()> = BTreeMap::new();
    let mut seen_events: BTreeMap<([u8; 64], [u8; 32]), ()> = BTreeMap::new();
    while let Some((ev, sig)) = work.pop() {
        // Two branches may reach the same transaction (two notes of one deposit).
        if seen_events.insert((sig, ev.nf[0]), ()).is_some() {
            continue;
        }
        let mut all_dummy = true;
        for nf in &ev.nf {
            if let Some(spent_in) = dummy_nf.get(nf) {
                if *spent_in != sig {
                    return Err(err!(Refused, "dummy disclosed for the wrong transaction"));
                }
                continue;
            }
            all_dummy = false;
            let Some((note, cm)) = by_nf.get(nf).copied() else {
                undisclosed.push(*nf);
                continue;
            };
            if visited.insert(*nf, ()).is_some() {
                return Err(err!(Refused, "cycle in receipt"));
            }
            used += 1;
            let evs = view.events(&note.created_in).ok_or_else(|| err!(Refused, "creating transaction not found"))?;
            let creator = evs
                .iter()
                .find(|e| {
                    e.leaf_idx.is_some_and(|l| {
                        (e.cm[0] == cm && l == note.leaf_index) || (e.cm[1] == cm && l + 1 == note.leaf_index)
                    })
                })
                .cloned()
                .ok_or_else(|| err!(Refused, "disclosed note not created by the cited transaction"))?;
            if let Some((view_pub, shared)) = note.ct_disclosure {
                let slot = if creator.cm[0] == cm { 0 } else { 1 };
                match decrypt_with_shared(&shared, &view_pub, &creator.ct[slot]) {
                    Some((a, b)) if a == note.amount && b == note.blind => {}
                    _ => return Err(err!(Refused, "ciphertext disclosure does not decrypt to the opening")),
                }
            }
            // The creating event must precede the spend (slot order).
            if creator.slot > ev.slot {
                return Err(err!(Refused, "note created after it was spent"));
            }
            work.push((creator, note.created_in));
        }
        if all_dummy {
            if ev.public_in == 0 {
                return Err(err!(Refused, "all-dummy transaction without a deposit"));
            }
            let depositor = ev.depositor.ok_or_else(|| err!(Refused, "deposit without depositor"))?;
            origins.push(Origin { deposit: sig, depositor, public_in: ev.public_in });
        }
    }
    if used != receipt.notes.len() {
        return Err(err!(Refused, "receipt discloses notes off the traced path"));
    }
    let attested_by = match &receipt.attestation {
        Some((k, s)) => {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&k.0).map_err(|e| err!(Crypto, "attestation key: {e}"))?;
            use ed25519_dalek::Verifier;
            vk.verify(&receipt.binding(), &ed25519_dalek::Signature::from_bytes(s))
                .map_err(|_| err!(Crypto, "attestation signature does not verify"))?;
            if !origins.iter().any(|o| o.depositor == *k) {
                return Err(err!(Refused, "attestation key is not a depositor of the traced origins"));
            }
            Some(*k)
        }
        None => None,
    };
    Ok(ReceiptReport { target, origins, fully_covered: undisclosed.is_empty(), undisclosed, attested_by })
}

/// Generator-side safety check: refuses to disclose `sk_j` while any note
/// owned by key `j` is unspent (`spent(cm)` answers from the local wallet DB
/// and the mirror-verified nullifier set).
pub fn check_disclosable(key_index: u32, notes_of_key: &[([u8; 32], bool)]) -> Result<()> {
    if notes_of_key.iter().any(|(_, spent)| !spent) {
        return Err(err!(Refused, "key {key_index} still owns an unspent note; it cannot be disclosed"));
    }
    Ok(())
}
