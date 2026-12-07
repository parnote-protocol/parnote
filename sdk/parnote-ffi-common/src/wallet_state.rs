// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wallet sync state, staged atomic prefix application (`P32-C-P1-1`,
//! `P32-F-I-10`), durable `BurnedKeys` persistence (`P32-C-P1-2`), and
//! durable enforced swap `KeyIndexAllocator` persistence (`P32-F-P2-02`,
//! `R3-F-P2-04`).

use std::{
    collections::{BTreeMap, BTreeSet},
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
use serde::{Deserialize, Serialize};

#[cfg(feature = "witnesscalc")]
use parnote_sdk_core::prover::witnesscalc::CircomWitnessCalc;
#[cfg(feature = "prover")]
use parnote_sdk_core::prover::{Prover, ProverKey};

use crate::{
    callbacks::{HostBurnedKeysStore, HostKeyAllocatorStore},
    error::{CommonError, CommonResult},
    types::{CommonOwnedNote, CommonShieldedBalance},
};

#[derive(Clone)]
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

/// Persisted snapshot of both Alice and Bob `KeyIndexAllocator` instances plus
/// pending-allocation / bound-swap ownership maps (`P32-F-P2-02`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedKeyAllocators {
    pub alice: KeyIndexAllocator,
    pub bob: KeyIndexAllocator,
    #[serde(default)]
    pub alice_pending_alloc: BTreeSet<u32>,
    #[serde(default)]
    pub bob_pending_alloc: BTreeSet<u32>,
    #[serde(default)]
    pub alice_bound_swaps: BTreeMap<u32, String>,
    #[serde(default)]
    pub bob_bound_swaps: BTreeMap<u32, String>,
}

impl PersistedKeyAllocators {
    fn role_parts_mut(
        &mut self,
        role: Role,
    ) -> (&mut KeyIndexAllocator, &mut BTreeSet<u32>, &mut BTreeMap<u32, String>) {
        match role {
            Role::Alice => (&mut self.alice, &mut self.alice_pending_alloc, &mut self.alice_bound_swaps),
            _ => (&mut self.bob, &mut self.bob_pending_alloc, &mut self.bob_bound_swaps),
        }
    }

    fn role_alloc(&self, role: Role) -> &KeyIndexAllocator {
        match role {
            Role::Alice => &self.alice,
            _ => &self.bob,
        }
    }
}

pub enum KeyAllocatorBackend {
    File(PathBuf),
    Store(Arc<dyn HostKeyAllocatorStore>),
    None,
}

impl KeyAllocatorBackend {
    pub fn load(&self) -> CommonResult<PersistedKeyAllocators> {
        let raw_opt = match self {
            KeyAllocatorBackend::File(p) => {
                if !p.exists() {
                    None
                } else {
                    Some(fs::read(p).map_err(|e| CommonError::Config {
                        message: format!("read key_allocator {}: {e}", p.display()),
                    })?)
                }
            }
            KeyAllocatorBackend::Store(s) => s.load_key_allocator()?,
            KeyAllocatorBackend::None => None,
        };
        match raw_opt {
            Some(bytes) if !bytes.is_empty() => serde_json::from_slice(&bytes)
                .map_err(|e| CommonError::Encoding { message: format!("decode key_allocator state: {e}") }),
            _ => Ok(PersistedKeyAllocators::default()),
        }
    }

    pub fn save_atomic(&self, state: &PersistedKeyAllocators) -> CommonResult<()> {
        let bytes = serde_json::to_vec(state)
            .map_err(|e| CommonError::Encoding { message: format!("encode key_allocator state: {e}") })?;
        match self {
            KeyAllocatorBackend::File(p) => atomic_write_file(p, &bytes),
            KeyAllocatorBackend::Store(s) => s.save_key_allocator(bytes),
            KeyAllocatorBackend::None => {
                #[cfg(not(feature = "devnet"))]
                {
                    Err(CommonError::Config {
                        message: "key_allocator_path or KeyAllocatorStore is required in production builds".into(),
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

/// Durable, staged-commit manager for Alice and Bob `KeyIndexAllocator`
/// instances (`P32-F-P2-02`, lifting Phase 3.1 `C2`).
pub struct KeyAllocatorManager {
    state: PersistedKeyAllocators,
    backend: KeyAllocatorBackend,
}

impl KeyAllocatorManager {
    pub fn new(
        key_allocator_path: Option<&str>,
        key_allocator_store: Option<Arc<dyn HostKeyAllocatorStore>>,
    ) -> CommonResult<Self> {
        if key_allocator_path.is_some() && key_allocator_store.is_some() {
            return Err(CommonError::Config {
                message: "provide either key_allocator_path or key_allocator_store, not both".into(),
            });
        }
        let backend = match (key_allocator_path, key_allocator_store) {
            (Some(p), None) => KeyAllocatorBackend::File(PathBuf::from(p)),
            (None, Some(s)) => KeyAllocatorBackend::Store(s),
            (None, None) => {
                #[cfg(not(feature = "devnet"))]
                {
                    return Err(CommonError::Config {
                        message: "key_allocator_path or KeyAllocatorStore is required in production builds".into(),
                    });
                }
                #[cfg(feature = "devnet")]
                {
                    KeyAllocatorBackend::None
                }
            }
            (Some(_), Some(_)) => unreachable!(),
        };
        let state = backend.load()?;
        Ok(KeyAllocatorManager { state, backend })
    }

    /// Allocates and durably persists the next deterministic swap `key_index`.
    pub fn allocate(&mut self, role: Role) -> CommonResult<u32> {
        let mut staged = self.state.clone();
        let (alloc, pending, _) = staged.role_parts_mut(role);
        let idx = alloc.allocate().map_err(CommonError::from)?;
        pending.insert(idx);
        self.backend.save_atomic(&staged)?;
        self.state = staged;
        Ok(idx)
    }

    /// Enforces allocator reservation when opening a new swap session:
    /// - If `key_index` is already bound to the exact same `swap_id_hex` and
    ///   has no on-chain evidence (`P32-R3-F-I-03` / `R3-P32-C-I-1`), allows an
    ///   idempotent retry (for example after a crash between reservation and
    ///   header-only WAL creation) and returns `Ok(false)` (meaning this call
    ///   did NOT newly reserve the key, so an error during WAL open must NOT
    ///   release/abandon the key).
    /// - If `key_index` was previously returned by [`Self::allocate`] and not
    ///   yet bound to any swap, binds it to `swap_id_hex` and returns `Ok(true)`.
    /// - Otherwise calls `KeyIndexAllocator::reserve_explicit(key_index)` (which
    ///   rejects in-use, evidenced, or out-of-gap-window indices), binds it, and
    ///   returns `Ok(true)`.
    ///
    /// Persists atomically before committing in memory.
    pub fn bind_or_reserve_for_open(&mut self, role: Role, key_index: u32, swap_id_hex: &str) -> CommonResult<bool> {
        let mut staged = self.state.clone();
        let (alloc, pending, bound) = staged.role_parts_mut(role);
        if bound.get(&key_index).map(String::as_str) == Some(swap_id_hex) {
            if alloc.evidenced().contains(&key_index) {
                return Err(CommonError::Refused {
                    message: format!("key index {key_index} already has on-chain evidence and cannot be reused"),
                });
            }
            let mut changed = pending.remove(&key_index);
            if !alloc.in_use().contains(&key_index) {
                alloc.reserve_explicit(key_index).map_err(CommonError::from)?;
                changed = true;
            }
            if changed {
                self.backend.save_atomic(&staged)?;
                self.state = staged;
            }
            return Ok(false);
        }
        if pending.remove(&key_index) {
            if alloc.evidenced().contains(&key_index) {
                return Err(CommonError::Refused {
                    message: format!("key index {key_index} already has on-chain evidence and cannot be reused"),
                });
            }
            if let Some(prev) = bound.get(&key_index) {
                return Err(CommonError::Refused {
                    message: format!("key index {key_index} is already bound to swap {prev}"),
                });
            }
            bound.insert(key_index, swap_id_hex.to_string());
        } else {
            alloc.reserve_explicit(key_index).map_err(CommonError::from)?;
            bound.insert(key_index, swap_id_hex.to_string());
        }
        self.backend.save_atomic(&staged)?;
        self.state = staged;
        Ok(true)
    }

    /// Re-reserves or validates `key_index` when resuming an existing swap WAL.
    pub fn reserve_for_resume(&mut self, role: Role, key_index: u32, swap_id_hex: &str) -> CommonResult<()> {
        let mut staged = self.state.clone();
        let (alloc, pending, bound) = staged.role_parts_mut(role);
        if let Some(existing) = bound.get(&key_index)
            && existing != swap_id_hex
        {
            return Err(CommonError::Refused {
                message: format!("key index {key_index} is bound to another swap ({existing})"),
            });
        }
        let mut changed = false;
        if alloc.evidenced().contains(&key_index) {
            if bound.get(&key_index).map(String::as_str) != Some(swap_id_hex) {
                bound.insert(key_index, swap_id_hex.to_string());
                changed = true;
            }
        } else if bound.get(&key_index).map(String::as_str) == Some(swap_id_hex) && alloc.in_use().contains(&key_index)
        {
            // Already reserved and bound to this exact swap.
        } else if pending.remove(&key_index) {
            bound.insert(key_index, swap_id_hex.to_string());
            changed = true;
        } else {
            alloc.reserve_explicit(key_index).map_err(CommonError::from)?;
            bound.insert(key_index, swap_id_hex.to_string());
            changed = true;
        }
        if changed {
            self.backend.save_atomic(&staged)?;
            self.state = staged;
        }
        Ok(())
    }

    /// Marks an abandoned swap `key_index` reusable and persists atomically.
    pub fn mark_abandoned(&mut self, role: Role, key_index: u32) -> CommonResult<()> {
        let mut staged = self.state.clone();
        let (alloc, pending, bound) = staged.role_parts_mut(role);
        pending.remove(&key_index);
        if !alloc.evidenced().contains(&key_index) {
            bound.remove(&key_index);
        }
        alloc.mark_abandoned(key_index);
        self.backend.save_atomic(&staged)?;
        self.state = staged;
        Ok(())
    }

    /// Records confirmed on-chain evidence for `key_index` and persists atomically.
    pub fn record_on_chain_evidence(&mut self, role: Role, key_index: u32) -> CommonResult<()> {
        if self.state.role_alloc(role).evidenced().contains(&key_index) {
            return Ok(());
        }
        let mut staged = self.state.clone();
        let (alloc, pending, _) = staged.role_parts_mut(role);
        pending.remove(&key_index);
        alloc.record_on_chain_evidence(key_index);
        self.backend.save_atomic(&staged)?;
        self.state = staged;
        Ok(())
    }

    /// Records confirmed on-chain evidence for a batch of `(role, key_index)`
    /// entries with one atomic write.
    pub fn record_on_chain_evidence_batch(&mut self, items: &[(Role, u32)]) -> CommonResult<()> {
        let mut staged = self.state.clone();
        let mut changed = false;
        for &(role, idx) in items {
            let (alloc, pending, _) = staged.role_parts_mut(role);
            if !alloc.evidenced().contains(&idx) {
                pending.remove(&idx);
                alloc.record_on_chain_evidence(idx);
                changed = true;
            }
        }
        if changed {
            self.backend.save_atomic(&staged)?;
            self.state = staged;
        }
        Ok(())
    }
}

pub(crate) fn atomic_write_file(path: &Path, bytes: &[u8]) -> CommonResult<()> {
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
    /// View accounts (personas) that have been scanned over the full history `records[0..]` (`Carbon S2 H-01`).
    pub scanned_view_accounts: BTreeSet<u32>,
    /// Tracks which `view_account` each pool `key_index` has been issued or observed under (`Carbon S2 H-01`).
    pub pool_key_view_accounts: BTreeMap<u32, u32>,
    #[cfg(feature = "prover")]
    pub prover: Option<Prover>,
    #[cfg(feature = "witnesscalc")]
    pub witness_calc: Option<CircomWitnessCalc>,
    /// Host witness generator (`wasm32`: circom `transact.wasm` in the Worker).
    #[cfg(feature = "prover")]
    pub host_witness: Option<std::sync::Arc<dyn crate::callbacks::HostWitnessCallback>>,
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
            scanned_view_accounts: BTreeSet::new(),
            pool_key_view_accounts: BTreeMap::new(),
            #[cfg(feature = "prover")]
            prover: None,
            #[cfg(feature = "witnesscalc")]
            witness_calc: None,
            #[cfg(feature = "prover")]
            host_witness: None,
        })
    }

    /// Applies ONLY the quorum-authenticated records (`P32-C-P1-1`), staging
    /// all mutations into clones and committing atomically on success
    /// (`P32-F-I-10`) so a mid-batch error never leaves partially-applied state:
    /// - On `Verified::Head`: applies all `recs` and advances `self.head = new_head`.
    /// - On `Verified::Prefix(p)`: slices `&recs[..p]` (0 records when `p == 0`),
    ///   recomputes `auth_head` from `start_head`, and never applies unverified
    ///   suffix records `recs[p..]`.
    ///
    /// Caches derived pool owner keys across the batch and updates
    /// `last_synced_signature` from the last applied authenticated record.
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
        let req_accounts: BTreeSet<u32> = if view_accounts.is_empty() {
            [0u32].into_iter().collect()
        } else {
            view_accounts.iter().copied().collect()
        };
        let has_new_view_account = req_accounts.iter().any(|a| !self.scanned_view_accounts.contains(a));

        if auth_recs.is_empty() && !has_new_view_account {
            return Ok((0, 0, 0));
        }

        // P32-F-I-10 / Carbon S2 H-01: stage all mutations into clones and commit
        // only if the entire authenticated batch (and any full-history / fixed-point
        // gap-extension rescan) succeeds.
        let mut staged_tree = self.tree.clone();
        let mut staged_spent_nfs = self.spent_nfs.clone();
        let mut staged_notes = self.notes.clone();
        let mut staged_records = self.records.clone();
        let mut staged_highest_key = self.highest_used_key;
        let mut staged_scanned_accounts = self.scanned_view_accounts.clone();
        let mut staged_key_accounts = self.pool_key_view_accounts.clone();
        let old_records_len = staged_records.len();
        let old_tree_len = staged_tree.len();

        for r in auth_recs {
            staged_spent_nfs.insert(r.nf_0);
            staged_spent_nfs.insert(r.nf_1);
            if r.inserted {
                let _ = staged_tree.insert_pair(r.cm_0, r.cm_1).map_err(CommonError::from)?;
            }
            staged_records.push(r.clone());
        }

        let mut all_accounts: BTreeSet<u32> = staged_scanned_accounts.union(&req_accounts).copied().collect();
        if all_accounts.is_empty() {
            all_accounts.insert(0);
        }
        let account_secrets: Vec<(u32, _)> = all_accounts.iter().map(|&a| (a, root.note_view_secret_for(a))).collect();

        let mut known_notes: BTreeSet<(u64, [u8; 32])> =
            staged_notes.iter().map(|tn| (tn.note.leaf_index, tn.note.cm)).collect();
        let mut owner_keys: Vec<(u32, [u8; 32])> = Vec::new();
        let ensure_owner_keys = |limit: u32, cache: &mut Vec<(u32, [u8; 32])>| -> CommonResult<()> {
            let start_j = cache.len() as u32;
            for j in start_j..=limit {
                let sk = root.pool_sk(j).map_err(CommonError::from)?;
                let pk = owner_pk(&sk).map_err(CommonError::from)?;
                cache.push((j, pk));
            }
            Ok(())
        };

        let mut new_notes = 0u64;
        let mut burned_found = 0u64;

        let scan_slice = |records: &[SyncRecord],
                          start_leaf: u64,
                          staged_highest_key: &mut u32,
                          owner_keys: &mut Vec<(u32, [u8; 32])>,
                          known_notes: &mut BTreeSet<(u64, [u8; 32])>,
                          staged_notes: &mut Vec<TrackedNote>,
                          staged_key_accounts: &mut BTreeMap<u32, u32>,
                          new_notes: &mut u64,
                          burned_found: &mut u64|
         -> CommonResult<()> {
            let mut next_leaf = start_leaf;
            for r in records {
                if !r.inserted {
                    continue;
                }
                let leaf_idx = next_leaf;
                next_leaf += 2;
                let scan_limit = staged_highest_key.saturating_add(DEFAULT_GAP_LIMIT);
                ensure_owner_keys(scan_limit, owner_keys)?;
                for (slot_off, (cm, ct)) in [(0u64, (&r.cm_0, &r.ct_0)), (1u64, (&r.cm_1, &r.ct_1))] {
                    let li = leaf_idx + slot_off;
                    if known_notes.contains(&(li, *cm)) {
                        continue;
                    }
                    for (acct_id, sec) in &account_secrets {
                        if let Some(scanned) = scan_output_checked(sec, owner_keys, cm, ct, li, &self.burned) {
                            if scanned.note.key_index >= *staged_highest_key {
                                *staged_highest_key = scanned.note.key_index.saturating_add(1);
                                let next_limit = staged_highest_key.saturating_add(DEFAULT_GAP_LIMIT);
                                ensure_owner_keys(next_limit, owner_keys)?;
                            }
                            let sk = root.pool_sk(scanned.note.key_index).map_err(CommonError::from)?;
                            let nf = real_nullifier(&sk, &scanned.note.cm, scanned.note.leaf_index)
                                .map_err(CommonError::from)?;
                            match scanned.safety {
                                NoteSafety::Credited => *new_notes += 1,
                                _ => *burned_found += 1,
                            }
                            known_notes.insert((li, *cm));
                            staged_key_accounts.entry(scanned.note.key_index).or_insert(*acct_id);
                            staged_notes.push(TrackedNote {
                                note: scanned.note,
                                safety: scanned.safety,
                                nullifier: nf,
                            });
                            break;
                        }
                    }
                }
            }
            Ok(())
        };

        // Pass 1: if any requested view account is newly added, rescan full history
        // `records[0..]`; otherwise scan only the newly authenticated tail records.
        let before_pass1 = staged_highest_key;
        if has_new_view_account {
            scan_slice(
                &staged_records,
                0,
                &mut staged_highest_key,
                &mut owner_keys,
                &mut known_notes,
                &mut staged_notes,
                &mut staged_key_accounts,
                &mut new_notes,
                &mut burned_found,
            )?;
        } else {
            scan_slice(
                &staged_records[old_records_len..],
                old_tree_len,
                &mut staged_highest_key,
                &mut owner_keys,
                &mut known_notes,
                &mut staged_notes,
                &mut staged_key_accounts,
                &mut new_notes,
                &mut burned_found,
            )?;
        }

        // Fixed-point gap-extension rescan (`Carbon S2 H-01`): whenever
        // `staged_highest_key` advances, earlier out-of-order records may now
        // fall inside `0..=staged_highest_key + DEFAULT_GAP_LIMIT`.
        let max_iters = staged_records.len().saturating_mul(2).saturating_add(1);
        let mut prev_highest = before_pass1;
        let mut iters = 0usize;
        while staged_highest_key > prev_highest && iters < max_iters {
            prev_highest = staged_highest_key;
            iters += 1;
            scan_slice(
                &staged_records,
                0,
                &mut staged_highest_key,
                &mut owner_keys,
                &mut known_notes,
                &mut staged_notes,
                &mut staged_key_accounts,
                &mut new_notes,
                &mut burned_found,
            )?;
        }
        staged_scanned_accounts = all_accounts;

        // Commit staged state atomically.
        self.tree = staged_tree;
        self.spent_nfs = staged_spent_nfs;
        self.notes = staged_notes;
        self.records = staged_records;
        self.highest_used_key = staged_highest_key;
        self.scanned_view_accounts = staged_scanned_accounts;
        self.pool_key_view_accounts = staged_key_accounts;
        if let Some(last) = auth_recs.last() {
            self.last_synced_signature = Some(last.signature);
        }
        self.head = auth_head;
        Ok((auth_recs.len() as u64, new_notes, burned_found))
    }

    /// Forces a full-history rescan over `self.records[0..]` covering all known
    /// `scanned_view_accounts`, `extra_view_accounts`, and every explicit
    /// `required_key_indices` (even if above `highest_used_key + DEFAULT_GAP_LIMIT`),
    /// run to a fixed point before burning any `sk_j` in an Origin Receipt
    /// (`Carbon S2 H-01`).
    pub fn rescan_for_origin_receipt(
        &mut self,
        root: &WalletRoot,
        extra_view_accounts: &[u32],
        required_key_indices: &[u32],
    ) -> CommonResult<()> {
        let mut all_accounts = self.scanned_view_accounts.clone();
        all_accounts.insert(0);
        for &a in extra_view_accounts {
            all_accounts.insert(a);
        }
        let account_secrets: Vec<(u32, _)> = all_accounts.iter().map(|&a| (a, root.note_view_secret_for(a))).collect();
        let mut known_notes: BTreeSet<(u64, [u8; 32])> =
            self.notes.iter().map(|tn| (tn.note.leaf_index, tn.note.cm)).collect();
        let mut staged_notes = self.notes.clone();
        let mut staged_highest_key = self.highest_used_key;
        let mut staged_key_accounts = self.pool_key_view_accounts.clone();

        // O-F11c: derive `0..=staged_highest_key + DEFAULT_GAP_LIMIT` contiguously
        // and append only the discrete, deduplicated `required_key_indices` above
        // that bound. Never extend the contiguous range up to `max(required)`, so a
        // huge requested index (e.g. `u32::MAX`) costs one derivation, not billions.
        let required: BTreeSet<u32> = required_key_indices.iter().copied().collect();
        let mut owner_keys: Vec<(u32, [u8; 32])> = Vec::new();
        let mut derived: BTreeSet<u32> = BTreeSet::new();
        // Next contiguous index to derive (`u64` so `u32::MAX` can be covered).
        let mut contiguous_next: u64 = 0;
        let ensure_owner_keys = |limit: u32,
                                 cache: &mut Vec<(u32, [u8; 32])>,
                                 derived: &mut BTreeSet<u32>,
                                 contiguous_next: &mut u64|
         -> CommonResult<()> {
            let mut push = |j: u32, cache: &mut Vec<(u32, [u8; 32])>| -> CommonResult<()> {
                if derived.insert(j) {
                    let sk = root.pool_sk(j).map_err(CommonError::from)?;
                    let pk = owner_pk(&sk).map_err(CommonError::from)?;
                    cache.push((j, pk));
                }
                Ok(())
            };
            while *contiguous_next <= u64::from(limit) {
                push(*contiguous_next as u32, cache)?;
                *contiguous_next += 1;
            }
            for &j in required.range(limit.saturating_add(1)..) {
                if limit == u32::MAX {
                    break;
                }
                push(j, cache)?;
            }
            Ok(())
        };

        let max_iters = self.records.len().saturating_mul(2).saturating_add(2);
        for _ in 0..max_iters {
            let prev_highest = staged_highest_key;
            let limit = staged_highest_key.saturating_add(DEFAULT_GAP_LIMIT);
            ensure_owner_keys(limit, &mut owner_keys, &mut derived, &mut contiguous_next)?;
            let mut next_leaf = 0u64;
            for r in &self.records {
                if !r.inserted {
                    continue;
                }
                let leaf_idx = next_leaf;
                next_leaf += 2;
                for (slot_off, (cm, ct)) in [(0u64, (&r.cm_0, &r.ct_0)), (1u64, (&r.cm_1, &r.ct_1))] {
                    let li = leaf_idx + slot_off;
                    if known_notes.contains(&(li, *cm)) {
                        continue;
                    }
                    for (acct_id, sec) in &account_secrets {
                        if let Some(scanned) = scan_output_checked(sec, &owner_keys, cm, ct, li, &self.burned) {
                            if scanned.note.key_index >= staged_highest_key {
                                staged_highest_key = scanned.note.key_index.saturating_add(1);
                                let next_limit = staged_highest_key.saturating_add(DEFAULT_GAP_LIMIT);
                                ensure_owner_keys(next_limit, &mut owner_keys, &mut derived, &mut contiguous_next)?;
                            }
                            let sk = root.pool_sk(scanned.note.key_index).map_err(CommonError::from)?;
                            let nf = real_nullifier(&sk, &scanned.note.cm, scanned.note.leaf_index)
                                .map_err(CommonError::from)?;
                            known_notes.insert((li, *cm));
                            staged_key_accounts.entry(scanned.note.key_index).or_insert(*acct_id);
                            staged_notes.push(TrackedNote {
                                note: scanned.note,
                                safety: scanned.safety,
                                nullifier: nf,
                            });
                            break;
                        }
                    }
                }
            }
            if staged_highest_key == prev_highest {
                break;
            }
        }
        self.notes = staged_notes;
        self.highest_used_key = staged_highest_key;
        self.scanned_view_accounts = all_accounts;
        self.pool_key_view_accounts = staged_key_accounts;
        Ok(())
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

    /// Generates the full `transact.circom` witness: the native
    /// `circom-witnesscalc` graph when loaded, otherwise the host witness
    /// callback (whose `.wtns` output is parsed and length-checked by the
    /// prover against the proving key).
    #[cfg(feature = "prover")]
    pub fn generate_wires(
        &self,
        witness: &parnote_sdk_core::prover::TransactWitness,
    ) -> CommonResult<Vec<ark_bn254::Fr>> {
        #[cfg(feature = "witnesscalc")]
        if let Some(calc) = self.witness_calc.as_ref() {
            use parnote_sdk_core::prover::WitnessGenerator;
            let input_json = witness.to_circom_json();
            return calc.generate(&input_json).map_err(CommonError::from);
        }
        let cb = self.host_witness.as_ref().ok_or_else(|| CommonError::Prover {
            message: "no witness generator: load the native witness graph or set a host witness generator".into(),
        })?;
        // The witness input (`to_circom_json` is already `Zeroizing`) and the
        // `.wtns` bytes carry spending secrets (note openings, nullifier
        // keys): both are wiped when dropped. The callback takes its input by
        // value; that copy is the host's to wipe.
        let input_json = witness.to_circom_json();
        let wtns = zeroize::Zeroizing::new(cb.generate_wtns(input_json.as_str().to_owned())?);
        parnote_sdk_core::prover::witness::parse_wtns(&wtns).map_err(CommonError::from)
    }
}
