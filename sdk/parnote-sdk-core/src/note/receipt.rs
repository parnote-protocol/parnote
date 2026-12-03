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
//! (`public_in > 0`). **Every** traced event with `public_in > 0` is reported
//! as an origin, whatever its inputs (a deposit can top up a real note), and
//! every fully disclosed event must conserve value. An optional per-note
//! X25519 disclosure key shows that the on-chain ciphertext decrypts to the
//! disclosed opening, and an optional Ed25519 signature by a depositor,
//! bound to a verifier challenge, attests who presents the receipt.
//!
//! The verifier needs **authenticated** events: `(cm, nf, ct)` are covered by
//! the mirror-verified sync accumulator, but `depositor`, `recipient`,
//! `public_in`, `public_out` and `fee` are not, so a [`ReceiptChainView`]
//! must take them from `>= 2` distinct-operator, distinct-host byte-identical
//! `getTransaction` answers ([`QuorumChainView`]) or from a verified proof.
//!
//! The generator refuses to disclose a key that still owns an unspent note or
//! whose spends are not finalized. A disclosed index is burned
//! ([`crate::note::burned::BurnedKeys`]): the wallet never issues its address
//! again and never credits a note that later arrives for it, since every
//! holder of the receipt (and the payer who knows the note opening) could
//! spend it.

use alloc::{collections::BTreeMap, vec::Vec};

use sha2::{Digest, Sha256};

use crate::{
    consts::CT_LEN,
    error::{Result, err},
    mirror::chunk::SyncRecord,
    note::{commitment, dummy_nullifier, encryption::decrypt_with_shared, owner_pk, real_nullifier},
    solana::{message::verify_strict, pubkey::Pubkey},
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
    /// Index of the target `transact` among the pool events of that
    /// transaction (execution order).
    pub target_event: u32,
    /// The verifier's challenge (audience nonce) the attestation is bound
    /// to; all zero when the receipt carries no attestation.
    pub challenge: [u8; 32],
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
        b.extend_from_slice(&self.target_event.to_le_bytes());
        b.extend_from_slice(&self.challenge);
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
        let target_event = r.u32()?;
        let challenge = r.arr()?;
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
        if attestation.is_none() && challenge != [0u8; 32] {
            return Err(err!(Encoding, "unattested receipt must have all-zero challenge"));
        }
        Ok(OriginReceipt { pool_program, target, target_event, challenge, notes, dummies, attestation })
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

/// How a [`ReceiptChainView`] authenticated the fields of its events that
/// the sync accumulator does not cover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventAuth {
    /// `>= 2` distinct-operator, distinct-host byte-identical `getTransaction`
    /// answers, with `(cm, nf, ct)` matched against mirror-verified records.
    QuorumTransactions,
    /// The Groth16 proof verified against the pinned pool key with the
    /// reconstructed `ext_hash`.
    ProofVerified,
    /// Not authenticated (a single endpoint): [`verify`] refuses it.
    Unauthenticated,
}

/// Source of verified events (mirror records plus finalized transactions).
pub trait ReceiptChainView {
    /// Every pool `transact` of a finalized transaction, in execution order.
    fn events(&self, signature: &[u8; 64]) -> Option<Vec<TransactEvent>>;
    /// How [`ReceiptChainView::events`] authenticated its fields.
    fn authentication(&self) -> EventAuth;
}

/// A chain view built from quorum `getTransaction` answers, with every
/// event's `(cm, nf, ct)` matched against mirror-verified sync records (which
/// also fix the leaf indices).
#[derive(Clone, Debug, Default)]
pub struct QuorumChainView {
    events: BTreeMap<[u8; 64], Vec<TransactEvent>>,
}

impl QuorumChainView {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one transaction from [`crate::rpc::Router::quorum_transaction`].
    /// Each of its pool events must equal a mirror-verified record in
    /// `(cm_0, cm_1, nf_0, nf_1, ct_0, ct_1)`; the record gives the leaf index.
    pub fn add_quorum_transaction(
        &mut self,
        tx_json: &serde_json::Value,
        pool_program: &Pubkey,
        records: &[SyncRecord],
    ) -> Result<()> {
        let (slot, sig, found) = crate::mirror::tail::parse_transacts(tx_json, pool_program)?;
        let mut out = Vec::with_capacity(found.len());
        for f in &found {
            let a = &f.args;
            let r = records
                .iter()
                .find(|r| {
                    r.nf_0 == a.nf_0
                        && r.nf_1 == a.nf_1
                        && r.cm_0 == a.cm_0
                        && r.cm_1 == a.cm_1
                        && r.ct_0 == a.ct_0
                        && r.ct_1 == a.ct_1
                })
                .ok_or_else(|| err!(Refused, "event not found among mirror-verified records"))?;
            let mut evs = crate::mirror::tail::events_from(sig, slot, r.leaf_idx, core::slice::from_ref(f));
            let mut e = evs.pop().ok_or_else(|| err!(Refused, "no event"))?;
            if !r.inserted {
                e.leaf_idx = None;
            }
            out.push(e);
        }
        self.events.insert(sig, out);
        Ok(())
    }
}

impl ReceiptChainView for QuorumChainView {
    fn events(&self, signature: &[u8; 64]) -> Option<Vec<TransactEvent>> {
        self.events.get(signature).cloned()
    }
    fn authentication(&self) -> EventAuth {
        EventAuth::QuorumTransactions
    }
}

/// One deposit the target value traces back to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub deposit: [u8; 64],
    pub depositor: Pubkey,
    pub public_in: u64,
}

/// Value accounting of a verified receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptTotals {
    /// `sum(origin.public_in)`.
    pub origins_public_in: u128,
    /// Sum of the `fee` of every traced event.
    pub traced_fees: u128,
    /// The target event's `public_out`.
    pub target_public_out: u64,
    /// Every traced event had all inputs disclosed and conserved value.
    pub conservation_checked: bool,
}

/// Verification result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptReport {
    pub target: TransactEvent,
    /// Every traced event with `public_in > 0`, whatever its inputs.
    pub origins: Vec<Origin>,
    /// Every input on every path is disclosed (no undisclosed provenance).
    pub fully_covered: bool,
    /// Nullifiers whose notes were not disclosed.
    pub undisclosed: Vec<[u8; 32]>,
    pub totals: ReceiptTotals,
    /// The attestation key, if it signed the binding (with the expected
    /// challenge) and is one of the depositors.
    pub attested_by: Option<Pubkey>,
    /// `true` when every origin has the attesting depositor (one attestation
    /// speaks for one key only).
    pub attestation_covers_all: bool,
}

/// What the verifier expects.
#[derive(Clone, Copy, Debug)]
pub struct VerifyContext<'a> {
    /// The pinned `parnote-pool` program.
    pub pool_program: &'a Pubkey,
    /// The challenge this verifier issued; required when the receipt carries
    /// an attestation.
    pub challenge: Option<[u8; 32]>,
}

/// Verifies a receipt against an authenticated chain view.
pub fn verify(receipt: &OriginReceipt, view: &dyn ReceiptChainView, cx: &VerifyContext<'_>) -> Result<ReceiptReport> {
    if view.authentication() == EventAuth::Unauthenticated {
        return Err(err!(Refused, "receipt events are not authenticated beyond the sync accumulator"));
    }
    if receipt.pool_program != *cx.pool_program {
        return Err(err!(Refused, "receipt names another pool program"));
    }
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
        if dummy_nf.insert(dummy_nullifier(&d.nonce)?, d.spent_in).is_some() {
            return Err(err!(Refused, "duplicate disclosed dummy"));
        }
    }
    let target_evs = view.events(&receipt.target).ok_or_else(|| err!(Refused, "target transaction not found"))?;
    let target = target_evs
        .get(receipt.target_event as usize)
        .cloned()
        .ok_or_else(|| err!(Refused, "target event index out of range"))?;
    if !target.nf.iter().any(|nf| by_nf.contains_key(nf) || dummy_nf.contains_key(nf)) {
        return Err(err!(Refused, "receipt opens no input of the target event"));
    }

    let mut origins = Vec::new();
    let mut undisclosed = Vec::new();
    let mut used = 0usize;
    let mut used_dummies = 0usize;
    let mut traced_fees: u128 = 0;
    let mut conservation_checked = true;
    // event key -> (inputs fully disclosed, disclosed input sum, traced output sum, event)
    type Key = ([u8; 64], [u8; 32]);
    let mut acct: BTreeMap<Key, (bool, u128, u128, TransactEvent)> = BTreeMap::new();
    type Work = (TransactEvent, [u8; 64], Option<(Key, u64)>);
    let mut work: Vec<Work> = alloc::vec![(target.clone(), receipt.target, None)];
    let mut visited: BTreeMap<[u8; 32], ()> = BTreeMap::new();
    while let Some((ev, sig, child)) = work.pop() {
        let key: Key = (sig, ev.nf[0]);
        if let Some(e) = acct.get_mut(&key) {
            // Two branches reach the same event (two notes of one transaction).
            if let Some((_, amount)) = child {
                e.2 += amount as u128;
            }
            continue;
        }
        let mut all_dummy = true;
        let mut complete = true;
        let mut in_sum: u128 = 0;
        for nf in &ev.nf {
            if let Some(spent_in) = dummy_nf.get(nf) {
                if *spent_in != sig {
                    return Err(err!(Refused, "dummy disclosed for the wrong transaction"));
                }
                used_dummies += 1;
                continue;
            }
            all_dummy = false;
            let Some((note, cm)) = by_nf.get(nf).copied() else {
                undisclosed.push(*nf);
                complete = false;
                continue;
            };
            if visited.insert(*nf, ()).is_some() {
                return Err(err!(Refused, "cycle in receipt"));
            }
            used += 1;
            in_sum += note.amount as u128;
            let evs = view.events(&note.created_in).ok_or_else(|| err!(Refused, "creating transaction not found"))?;
            // The output slot follows from the leaf index, never from cm equality alone.
            let (creator, slot) = evs
                .iter()
                .find_map(|e| {
                    let l = e.leaf_idx?;
                    if l == note.leaf_index && e.cm[0] == cm {
                        Some((e.clone(), 0usize))
                    } else if l.checked_add(1) == Some(note.leaf_index) && e.cm[1] == cm {
                        Some((e.clone(), 1usize))
                    } else {
                        None
                    }
                })
                .ok_or_else(|| err!(Refused, "disclosed note not created by the cited transaction"))?;
            if let Some((view_pub, shared)) = note.ct_disclosure {
                match decrypt_with_shared(&shared, &view_pub, &creator.ct[slot]) {
                    Some((a, b)) if a == note.amount && b == note.blind => {}
                    _ => return Err(err!(Refused, "ciphertext disclosure does not decrypt to the opening")),
                }
            }
            if creator.slot > ev.slot {
                return Err(err!(Refused, "note created after it was spent"));
            }
            work.push((creator, note.created_in, Some((key, note.amount))));
        }
        if all_dummy && ev.public_in == 0 {
            return Err(err!(Refused, "all-dummy transaction without a deposit"));
        }
        if ev.public_in > 0 {
            let depositor = ev.depositor.ok_or_else(|| err!(Refused, "deposit without depositor"))?;
            origins.push(Origin { deposit: sig, depositor, public_in: ev.public_in });
        }
        traced_fees += ev.fee as u128;
        // `child` carries the amount of the traced note this event created.
        acct.insert(key, (complete, in_sum, child.map_or(0, |c| c.1 as u128), ev));
    }
    for (complete, in_sum, traced_out, ev) in acct.values() {
        if !complete {
            conservation_checked = false;
            continue;
        }
        let avail = in_sum + ev.public_in as u128;
        let spent = ev.public_out as u128 + ev.fee as u128 + traced_out;
        if spent > avail {
            return Err(err!(Refused, "a traced event does not conserve value"));
        }
    }
    if used != receipt.notes.len() {
        return Err(err!(Refused, "receipt discloses notes off the traced path"));
    }
    if used_dummies != receipt.dummies.len() {
        return Err(err!(Refused, "receipt discloses dummies off the traced path"));
    }
    let (attested_by, attestation_covers_all) = match &receipt.attestation {
        Some((k, s)) => {
            let Some(ch) = cx.challenge else {
                return Err(err!(Refused, "attested receipt verified without a challenge"));
            };
            if receipt.challenge != ch {
                return Err(err!(Refused, "attestation is bound to another challenge"));
            }
            if !verify_strict(k, &receipt.binding(), s) {
                return Err(err!(Crypto, "attestation signature does not verify"));
            }
            if !origins.iter().any(|o| o.depositor == *k) {
                return Err(err!(Refused, "attestation key is not a depositor of the traced origins"));
            }
            (Some(*k), origins.iter().all(|o| o.depositor == *k))
        }
        None => {
            if receipt.challenge != [0u8; 32] {
                return Err(err!(Refused, "unattested receipt must have all-zero challenge"));
            }
            (None, false)
        }
    };
    let totals = ReceiptTotals {
        origins_public_in: origins.iter().map(|o| o.public_in as u128).sum(),
        traced_fees,
        target_public_out: target.public_out,
        conservation_checked: conservation_checked && undisclosed.is_empty(),
    };
    Ok(ReceiptReport {
        target,
        origins,
        fully_covered: undisclosed.is_empty(),
        undisclosed,
        totals,
        attested_by,
        attestation_covers_all,
    })
}

/// Generator-side safety check: refuses to disclose `sk_j` unless `target_cm`
/// is present among `notes_of_key` and **every** note owned by key `j` is
/// finalized spent (`spent_finalized(cm)` answers from the local wallet DB and
/// the mirror-verified nullifier set at `"finalized"`): a rolled-back spend
/// would hand the note to every receipt holder. Requiring `target_cm` prevents
/// an empty slice from bypassing the check. On success the index is burned in
/// `burned`.
pub fn check_disclosable(
    key_index: u32,
    target_cm: &[u8; 32],
    notes_of_key: &[([u8; 32], bool)],
    burned: &mut crate::note::burned::BurnedKeys,
) -> Result<()> {
    if !notes_of_key.iter().any(|(cm, _)| cm == target_cm) {
        return Err(err!(Refused, "target note commitment is missing from notes_of_key for key {key_index}"));
    }
    if notes_of_key.iter().any(|(_, spent_finalized)| !spent_finalized) {
        return Err(err!(
            Refused,
            "key {key_index} still owns a note that is unspent or not finalized spent; it cannot be disclosed"
        ));
    }
    burned.burn(key_index);
    Ok(())
}
