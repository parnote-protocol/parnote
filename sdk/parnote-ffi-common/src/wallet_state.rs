// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wallet sync state, authenticated prefix application (`P32-C-P1-1`),
//! durable `BurnedKeys` persistence (`P32-C-P1-2`), and deterministic swap
//! `KeyIndexAllocator` tracking (`R3-F-P2-04`).

use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use parnote_sdk_core::{
    crypto::merkle::MerkleTree,
    keys::{DEFAULT_GAP_LIMIT, KeyIndexAllocator, WalletRoot},
    mirror::{
        chunk::{ReplayHead, SyncRecord},
        tail::Verified,
    },
    note::{
        OwnedNote,
        burned::{BurnedKeys, NoteSafety},
        owner_pk, real_nullifier, scan_output_checked,
    },
    swap::wal::Role,
};

#[cfg(feature = "witnesscalc")]
use parnote_sdk_core::prover::witnesscalc::CircomWitnessCalc;
#[cfg(feature = "prover")]
use parnote_sdk_core::prover::{Prover, ProverKey};

use crate::{
    callbacks::HostBurnedKeysStore,
    error::{CommonError, CommonResult},
    types::{CommonOwnedNote, CommonShieldedBalance},
};

pub struct TrackedNote {
    pub note: OwnedNote,
    pub safety: NoteSafety,
    pub nullifier: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct TrackedNoteCopy {
    pub note: OwnedNote,
}

pub enum BurnedKeysBackend {
    File(PathBuf),
    Store(Arc<dyn HostBurnedKeysStore>),
    None,
}

impl BurnedKeysBackend {
    pub fn load(&self) -> CommonResult<BurnedKeys> {
        match self {
            BurnedKeysBackend::File(p) => {
                if !p.exists() {
                    return Ok(BurnedKeys::new());
                }
                let bytes = fs::read(p)
                    .map_err(|e| CommonError::Config { message: format!("read burned_keys {}: {e}", p.display()) })?;
                BurnedKeys::from_bytes(&bytes).map_err(CommonError::from)
            }
            BurnedKeysBackend::Store(s) => match s.load_burned_keys()? {
                Some(bytes) => BurnedKeys::from_bytes(&bytes).map_err(CommonError::from),
                None => Ok(BurnedKeys::new()),
            },
            BurnedKeysBackend::None => Ok(BurnedKeys::new()),
        }
    }

    pub fn save_atomic(&self, burned: &BurnedKeys) -> CommonResult<()> {
        let bytes = burned.to_bytes();
        match self {
            BurnedKeysBackend::File(p) => atomic_write_file(p, &bytes),
            BurnedKeysBackend::Store(s) => s.save_burned_keys(bytes),
            BurnedKeysBackend::None => {
                #[cfg(not(feature = "devnet"))]
                {
                    Err(CommonError::Config {
                        message: "burned_keys_path or BurnedKeysStore is required in production before burning keys"
                            .into(),
                    })
                }
                #[cfg(feature = "devnet")]
                {
                    let _ = bytes;
                    Ok(())
                }
            }
        }
    }
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> CommonResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| CommonError::Other { message: format!("create dir {}: {e}", parent.display()) })?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| CommonError::Other { message: format!("open {}: {e}", tmp.display()) })?;
        f.write_all(bytes).map_err(|e| CommonError::Other { message: format!("write {}: {e}", tmp.display()) })?;
        f.sync_all().map_err(|e| CommonError::Other { message: format!("sync {}: {e}", tmp.display()) })?;
    }
    fs::rename(&tmp, path)
        .map_err(|e| CommonError::Other { message: format!("rename {} -> {}: {e}", tmp.display(), path.display()) })?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub struct WalletState {
    pub head: ReplayHead,
    pub last_synced_signature: Option<[u8; 64]>,
    pub tree: MerkleTree,
    pub burned: BurnedKeys,
    pub burned_backend: BurnedKeysBackend,
    pub records: Vec<SyncRecord>,
    pub notes: Vec<TrackedNote>,
    pub spent_nfs: BTreeSet<[u8; 32]>,
    pub highest_used_key: u32,
    pub alice_key_alloc: KeyIndexAllocator,
    pub bob_key_alloc: KeyIndexAllocator,
    #[cfg(feature = "prover")]
    pub prover: Option<Prover>,
    #[cfg(feature = "witnesscalc")]
    pub witness_calc: Option<CircomWitnessCalc>,
}

impl WalletState {
    pub fn new(
        burned_keys_path: Option<&str>,
        burned_keys_store: Option<Arc<dyn HostBurnedKeysStore>>,
    ) -> CommonResult<Self> {
        if burned_keys_path.is_some() && burned_keys_store.is_some() {
            return Err(CommonError::Config {
                message: "provide either burned_keys_path or burned_keys_store, not both".into(),
            });
        }
        let burned_backend = match (burned_keys_path, burned_keys_store) {
            (Some(p), None) => BurnedKeysBackend::File(PathBuf::from(p)),
            (None, Some(s)) => BurnedKeysBackend::Store(s),
            (None, None) => BurnedKeysBackend::None,
            (Some(_), Some(_)) => unreachable!(),
        };
        let burned = burned_backend.load()?;
        Ok(WalletState {
            head: ReplayHead::genesis(),
            last_synced_signature: None,
            tree: MerkleTree::new(),
            burned,
            burned_backend,
            records: Vec::new(),
            notes: Vec::new(),
            spent_nfs: BTreeSet::new(),
            highest_used_key: 0,
            alice_key_alloc: KeyIndexAllocator::with_default_gap(),
            bob_key_alloc: KeyIndexAllocator::with_default_gap(),
            #[cfg(feature = "prover")]
            prover: None,
            #[cfg(feature = "witnesscalc")]
            witness_calc: None,
        })
    }

    pub fn key_alloc_mut(&mut self, role: Role) -> &mut KeyIndexAllocator {
        match role {
            Role::Alice => &mut self.alice_key_alloc,
            _ => &mut self.bob_key_alloc,
        }
    }

    /// Applies ONLY the quorum-authenticated records (`P32-C-P1-1`):
    /// - On `Verified::Head`: applies all `recs` and advances `self.head = new_head`.
    /// - On `Verified::Prefix(p)`: slices `&recs[..p]` (0 records when `p == 0`),
    ///   recomputes `auth_head` from `start_head`, and never applies unverified
    ///   suffix records `recs[p..]`.
    ///
    /// Updates `last_synced_signature` from the last applied authenticated record.
    pub fn apply_authenticated_records(
        &mut self,
        root: &WalletRoot,
        start_head: ReplayHead,
        new_head: ReplayHead,
        recs: &[SyncRecord],
        verified: Verified,
        view_accounts: &[u32],
    ) -> CommonResult<(u64, u64, u64)> {
        if self.head != start_head {
            return Err(CommonError::Refused {
                message: "wallet sync head changed concurrently; retry sync_wallet".into(),
            });
        }
        let (auth_head, auth_recs): (ReplayHead, &[SyncRecord]) = match verified {
            Verified::Head => (new_head, recs),
            Verified::Prefix(p) => {
                let slice = &recs[..p.min(recs.len())];
                let mut h = start_head;
                for r in slice {
                    h.apply(r).map_err(CommonError::from)?;
                }
                (h, slice)
            }
            _ => (start_head, &[]),
        };
        if auth_recs.is_empty() {
            return Ok((0, 0, 0));
        }

        let mut new_notes = 0u64;
        let mut burned_found = 0u64;
        let accounts: Vec<u32> = if view_accounts.is_empty() { vec![0] } else { view_accounts.to_vec() };
        let secrets: Vec<_> = accounts.iter().map(|&a| root.note_view_secret_for(a)).collect();

        for r in auth_recs {
            self.spent_nfs.insert(r.nf_0);
            self.spent_nfs.insert(r.nf_1);
            if r.inserted {
                let (leaf_idx, _new_root) = self.tree.insert_pair(r.cm_0, r.cm_1).map_err(CommonError::from)?;
                let scan_limit = self.highest_used_key.saturating_add(DEFAULT_GAP_LIMIT);
                let mut owner_keys = Vec::with_capacity(scan_limit as usize + 1);
                for j in 0..=scan_limit {
                    let sk = root.pool_sk(j).map_err(CommonError::from)?;
                    let pk = owner_pk(&sk).map_err(CommonError::from)?;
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
                            let sk = root.pool_sk(scanned.note.key_index).map_err(CommonError::from)?;
                            let nf = real_nullifier(&sk, &scanned.note.cm, scanned.note.leaf_index)
                                .map_err(CommonError::from)?;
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
        if let Some(last) = auth_recs.last() {
            self.last_synced_signature = Some(last.signature);
        }
        self.head = auth_head;
        Ok((auth_recs.len() as u64, new_notes, burned_found))
    }

    pub fn balance(&self) -> CommonShieldedBalance {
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
        CommonShieldedBalance {
            spendable_lamports: spendable,
            unspent_note_count: unspent_count,
            burned_unsafe_count: burned_count,
            next_leaf_index: self.tree.len(),
            last_slot: self.head.last_slot,
        }
    }

    pub fn unspent_notes(&self) -> Vec<CommonOwnedNote> {
        self.notes
            .iter()
            .filter(|tn| !self.spent_nfs.contains(&tn.nullifier))
            .map(|tn| CommonOwnedNote::from_core(&tn.note, tn.safety))
            .collect()
    }

    pub fn select_spendable_inputs(&self, needed: u64) -> CommonResult<Vec<TrackedNoteCopy>> {
        let mut avail: Vec<TrackedNoteCopy> = self
            .notes
            .iter()
            .filter(|tn| tn.safety == NoteSafety::Credited && !self.spent_nfs.contains(&tn.nullifier))
            .map(|tn| TrackedNoteCopy { note: tn.note })
            .collect();
        avail.sort_by_key(|a| std::cmp::Reverse(a.note.opening.amount));
        if let Some(one) = avail.iter().find(|n| n.note.opening.amount >= needed) {
            return Ok(vec![*one]);
        }
        if avail.len() >= 2 && avail[0].note.opening.amount.saturating_add(avail[1].note.opening.amount) >= needed {
            return Ok(vec![avail[0], avail[1]]);
        }
        Err(CommonError::Refused {
            message: format!("insufficient spendable shielded notes (2-input circuit needs {needed} lamports)"),
        })
    }

    #[cfg(feature = "prover")]
    pub fn load_prover(
        &mut self,
        pk_ark_bytes: &[u8],
        pk_sha256: &[u8; 32],
        wcd_bytes: Option<Vec<u8>>,
        wcd_sha256: Option<[u8; 32]>,
    ) -> CommonResult<()> {
        let pk = ProverKey::from_bytes_pinned(pk_ark_bytes, pk_sha256).map_err(CommonError::from)?;
        let prover = Prover::new(pk).map_err(CommonError::from)?;
        #[cfg(feature = "witnesscalc")]
        if let (Some(bytes), Some(pin)) = (wcd_bytes, wcd_sha256) {
            let calc = CircomWitnessCalc::new_pinned(bytes, &pin).map_err(CommonError::from)?;
            self.witness_calc = Some(calc);
        }
        #[cfg(not(feature = "witnesscalc"))]
        let _ = (wcd_bytes, wcd_sha256);
        self.prover = Some(prover);
        Ok(())
    }
}
