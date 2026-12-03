// SPDX-License-Identifier: MIT OR Apache-2.0
//! Thin in-memory mirror/wallet sync state delegating all note scanning,
//! Merkle tree updates, burned-key tracking, and Groth16 proving directly to
//! `parnote-sdk-core`.

use std::collections::BTreeSet;

use parnote_sdk_core::{
    crypto::merkle::MerkleTree,
    keys::{DEFAULT_GAP_LIMIT, WalletRoot},
    mirror::chunk::{ReplayHead, SyncRecord},
    note::{
        OwnedNote,
        burned::{BurnedKeys, NoteSafety},
        owner_pk, real_nullifier, scan_output_checked,
    },
};

#[cfg(feature = "witnesscalc")]
use parnote_sdk_core::prover::witnesscalc::CircomWitnessCalc;
#[cfg(feature = "prover")]
use parnote_sdk_core::prover::{Prover, ProverKey};

use crate::{
    error::{FfiResult, ParnoteError},
    types::{FfiOwnedNote, FfiShieldedBalance},
};

pub(crate) struct TrackedNote {
    pub note: OwnedNote,
    pub safety: NoteSafety,
    pub nullifier: [u8; 32],
}

pub(crate) struct WalletState {
    pub head: ReplayHead,
    pub tree: MerkleTree,
    pub burned: BurnedKeys,
    pub records: Vec<SyncRecord>,
    pub notes: Vec<TrackedNote>,
    pub spent_nfs: BTreeSet<[u8; 32]>,
    pub highest_used_key: u32,
    #[cfg(feature = "prover")]
    pub prover: Option<Prover>,
    #[cfg(feature = "witnesscalc")]
    pub witness_calc: Option<CircomWitnessCalc>,
}

impl WalletState {
    pub(crate) fn new() -> Self {
        WalletState {
            head: ReplayHead::genesis(),
            tree: MerkleTree::new(),
            burned: BurnedKeys::default(),
            records: Vec::new(),
            notes: Vec::new(),
            spent_nfs: BTreeSet::new(),
            highest_used_key: 0,
            #[cfg(feature = "prover")]
            prover: None,
            #[cfg(feature = "witnesscalc")]
            witness_calc: None,
        }
    }

    pub(crate) fn apply_records(
        &mut self,
        root: &WalletRoot,
        new_head: ReplayHead,
        recs: &[SyncRecord],
        view_accounts: &[u32],
    ) -> FfiResult<(u64, u64)> {
        let mut new_notes = 0u64;
        let mut burned_found = 0u64;
        let accounts: Vec<u32> = if view_accounts.is_empty() { vec![0] } else { view_accounts.to_vec() };
        let secrets: Vec<_> = accounts.iter().map(|&a| root.note_view_secret_for(a)).collect();

        for r in recs {
            self.spent_nfs.insert(r.nf_0);
            self.spent_nfs.insert(r.nf_1);
            if r.inserted {
                let (leaf_idx, _new_root) = self.tree.insert_pair(r.cm_0, r.cm_1).map_err(ParnoteError::from)?;
                let scan_limit = self.highest_used_key.saturating_add(DEFAULT_GAP_LIMIT);
                let mut owner_keys = Vec::with_capacity(scan_limit as usize + 1);
                for j in 0..=scan_limit {
                    let sk = root.pool_sk(j).map_err(ParnoteError::from)?;
                    let pk = owner_pk(&sk).map_err(ParnoteError::from)?;
                    owner_keys.push((j, pk));
                }
                for (slot_off, (cm, ct)) in [(0u64, (&r.cm_0, &r.ct_0)), (1u64, (&r.cm_1, &r.ct_1))] {
                    for sec in &secrets {
                        if let Some(scanned) =
                            scan_output_checked(sec, &owner_keys, cm, ct, leaf_idx + slot_off, &self.burned)
                        {
                            if scanned.note.key_index >= self.highest_used_key {
                                self.highest_used_key = scanned.note.key_index.saturating_add(1);
                            }
                            let sk = root.pool_sk(scanned.note.key_index).map_err(ParnoteError::from)?;
                            let nf = real_nullifier(&sk, &scanned.note.cm, scanned.note.leaf_index)
                                .map_err(ParnoteError::from)?;
                            match scanned.safety {
                                NoteSafety::Credited => new_notes += 1,
                                _ => burned_found += 1,
                            }
                            self.notes.push(TrackedNote { note: scanned.note, safety: scanned.safety, nullifier: nf });
                            break;
                        }
                    }
                }
            }
            self.records.push(r.clone());
        }
        self.head = new_head;
        Ok((new_notes, burned_found))
    }

    pub(crate) fn balance(&self) -> FfiShieldedBalance {
        let mut spendable = 0u64;
        let mut unspent_count = 0u32;
        let mut burned_count = 0u32;
        for tn in &self.notes {
            if self.spent_nfs.contains(&tn.nullifier) {
                continue;
            }
            match tn.safety {
                NoteSafety::Credited => {
                    spendable = spendable.saturating_add(tn.note.opening.amount);
                    unspent_count += 1;
                }
                _ => {
                    burned_count += 1;
                }
            }
        }
        FfiShieldedBalance {
            spendable_lamports: spendable,
            unspent_note_count: unspent_count,
            burned_unsafe_count: burned_count,
            next_leaf_index: self.tree.len(),
            last_slot: self.head.last_slot,
        }
    }

    pub(crate) fn unspent_notes(&self) -> Vec<FfiOwnedNote> {
        self.notes
            .iter()
            .filter(|tn| !self.spent_nfs.contains(&tn.nullifier))
            .map(|tn| FfiOwnedNote::from_core(&tn.note, tn.safety))
            .collect()
    }

    pub(crate) fn select_spendable_inputs(&self, needed: u64) -> FfiResult<Vec<TrackedNoteCopy>> {
        let mut avail: Vec<TrackedNoteCopy> = self
            .notes
            .iter()
            .filter(|tn| tn.safety == NoteSafety::Credited && !self.spent_nfs.contains(&tn.nullifier))
            .map(|tn| TrackedNoteCopy { note: tn.note })
            .collect();
        avail.sort_by_key(|a| std::cmp::Reverse(a.note.opening.amount));
        // Try a single note first, then a pair (circuit takes at most 2 inputs).
        if let Some(one) = avail.iter().find(|n| n.note.opening.amount >= needed) {
            return Ok(vec![*one]);
        }
        if avail.len() >= 2 && avail[0].note.opening.amount.saturating_add(avail[1].note.opening.amount) >= needed {
            return Ok(vec![avail[0], avail[1]]);
        }
        Err(ParnoteError::Refused {
            message: format!("insufficient spendable shielded notes (2-input circuit needs {needed} lamports)"),
        })
    }

    #[cfg(feature = "prover")]
    pub(crate) fn load_prover(
        &mut self,
        pk_ark_bytes: &[u8],
        pk_sha256: &[u8; 32],
        wcd_bytes: Option<Vec<u8>>,
        wcd_sha256: Option<[u8; 32]>,
    ) -> FfiResult<()> {
        let pk = ProverKey::from_bytes_pinned(pk_ark_bytes, pk_sha256).map_err(ParnoteError::from)?;
        let prover = Prover::new(pk).map_err(ParnoteError::from)?;
        #[cfg(feature = "witnesscalc")]
        if let (Some(bytes), Some(pin)) = (wcd_bytes, wcd_sha256) {
            let calc = CircomWitnessCalc::new_pinned(bytes, &pin).map_err(ParnoteError::from)?;
            self.witness_calc = Some(calc);
        }
        #[cfg(not(feature = "witnesscalc"))]
        let _ = (wcd_bytes, wcd_sha256);
        self.prover = Some(prover);
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TrackedNoteCopy {
    pub note: OwnedNote,
}
