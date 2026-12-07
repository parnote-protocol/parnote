// SPDX-License-Identifier: AGPL-3.0-or-later
//! Curated adapter registry (`oracle-adapters.json`) and continuous on-chain
//! ELF SHA-256 + `upgrade_authority` + `ProgramData.slot` verifier with
//! disk-persisted retroactive quarantine (`OR-03`, `O-04`, `O-05`).
//!
//! Hard rules:
//! - Transient `< 2` RPC failure or RPC disagreement yields `UNVERIFIED`
//!   (weight `0` for current cycle ONLY, non-sticky, no retroactive cutoff).
//! - Real pin mismatch yields `QUARANTINED`, persisted atomically (`0600`,
//!   `O_NOFOLLOW`, `fsync` + parent dir `fsync`) keyed by `(program_id, registry_sha256)`,
//!   cleared ONLY when the adapter pin / `registry_sha256` updates.
//! - Intra-cycle flip-flop cutoff is strictly
//!   `min(observed_program_data_slot, last_verified_clean_slot + 1)`.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub use parnote_oracle_verify::{
    engine::{
        AdapterHealth, AdapterRuntimeStatus, AdapterTier, CuratedAdapter, CuratedAdaptersFile,
        ProgramDataLeg, compute_elf_sha256, evaluate_adapter_leg_outcomes, evaluate_adapter_legs,
    },
    solana_tx::ObservedProgramData,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedQuarantineEntry {
    registry_sha256: String,
    pinned_deploy_slot: u64,
    quarantine_since_slot: u64,
    reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedMonitorState {
    /// Keyed by `program_id`.
    quarantined: BTreeMap<String, PersistedQuarantineEntry>,
    /// Keyed by `program_id`: last finalized slot verified clean.
    last_verified_clean_slot: BTreeMap<String, u64>,
    /// Keyed by `program_id`: `(registry_sha256, pinned_deploy_slot)` under which
    /// `last_verified_clean_slot` was recorded so pin/registry updates never carry
    /// over a stale clean slot from an older pin.
    #[serde(default)]
    last_verified_clean_pin: BTreeMap<String, (String, u64)>,
}

/// Continuous adapter verifier maintaining disk-persisted quarantine across
/// cycles/restarts until `oracle-adapters.json` updates its pin (`OR-03`, `O-04`, `O-05`).
#[derive(Clone, Debug, Default)]
pub struct AdapterMonitor {
    state: PersistedMonitorState,
    state_path: Option<PathBuf>,
}

impl AdapterMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens or creates a disk-persisted `AdapterMonitor` state file (`O-05`).
    pub fn open_persistent(state_path: PathBuf) -> Result<Self, String> {
        let state = if state_path.exists() {
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&state_path)
                .map_err(|e| format!("open monitor state {}: {e}", state_path.display()))?;
            let meta = f
                .metadata()
                .map_err(|e| format!("fstat monitor state {}: {e}", state_path.display()))?;
            if !meta.file_type().is_file() {
                return Err(format!(
                    "monitor state {} is not a regular file",
                    state_path.display()
                ));
            }
            let mut raw = String::new();
            std::io::Read::read_to_string(&mut f, &mut raw)
                .map_err(|e| format!("read monitor state {}: {e}", state_path.display()))?;
            serde_json::from_str::<PersistedMonitorState>(&raw)
                .map_err(|e| format!("parse monitor state {}: {e}", state_path.display()))?
        } else {
            PersistedMonitorState::default()
        };
        Ok(Self {
            state,
            state_path: Some(state_path),
        })
    }

    pub fn last_verified_clean_slot(&self, program_id: &str) -> Option<u64> {
        self.state.last_verified_clean_slot.get(program_id).copied()
    }

    pub fn last_verified_clean_slots(&self) -> &BTreeMap<String, u64> {
        &self.state.last_verified_clean_slot
    }

    /// Evaluates one curated adapter at `current_finalized_slot` under `registry_sha256`
    /// using full [`ProgramDataLeg`] outcomes so closed/missing/corrupted `ProgramData`
    /// agreed upon by `>= 2` RPCs is quarantined deterministically (`OR-03`, `O-04`, `O-05`).
    pub fn evaluate_observations_at(
        &mut self,
        adapter: &CuratedAdapter,
        registry_sha256: &str,
        observed_legs: &[ProgramDataLeg],
        current_finalized_slot: u64,
    ) -> AdapterHealth {
        let cur_pin = (registry_sha256.to_string(), adapter.pinned_deploy_slot);
        let mut dirty = false;

        // Invalidate any clean slot carried over from a different registry/pin.
        if let Some(prev_pin) = self.state.last_verified_clean_pin.get(&adapter.program_id)
            && *prev_pin != cur_pin
        {
            self.state
                .last_verified_clean_slot
                .remove(&adapter.program_id);
            self.state
                .last_verified_clean_pin
                .remove(&adapter.program_id);
            dirty = true;
        }

        let first_present = observed_legs.iter().find_map(|l| match l {
            ProgramDataLeg::Present(o) => Some(o),
            ProgramDataLeg::Invalid(_) => None,
        });

        // Check if previously quarantined under the SAME (program_id, registry_sha256, pinned_deploy_slot).
        if let Some(prev) = self.state.quarantined.get(&adapter.program_id).cloned() {
            if prev.registry_sha256 == registry_sha256
                && prev.pinned_deploy_slot == adapter.pinned_deploy_slot
            {
                if dirty {
                    let _ = self.persist();
                }
                let obs_slot = first_present.map(|o| o.deploy_slot).unwrap_or(0);
                let obs_auth = first_present.and_then(|o| o.upgrade_authority.clone());
                let obs_sha = first_present
                    .map(|o| compute_elf_sha256(o, adapter.elf_len))
                    .unwrap_or_else(|| "00".repeat(32));
                return AdapterHealth {
                    status: AdapterRuntimeStatus::Quarantined,
                    observed_deploy_slot: obs_slot,
                    observed_elf_sha256: obs_sha,
                    observed_upgrade_authority: obs_auth,
                    quarantine_reason: Some(prev.reason),
                    quarantine_since_slot: Some(prev.quarantine_since_slot),
                    pinned_deploy_slot_at_quarantine: Some(prev.pinned_deploy_slot),
                    // Already quarantined in a previous cycle -> NOT a new transition!
                    newly_quarantined: false,
                    last_verified_clean_slot: self.last_verified_clean_slot(&adapter.program_id),
                };
            } else {
                // Pin / registry_sha256 explicitly updated -> clear sticky quarantine & stale clean slot!
                self.state.quarantined.remove(&adapter.program_id);
                self.state
                    .last_verified_clean_slot
                    .remove(&adapter.program_id);
                self.state
                    .last_verified_clean_pin
                    .remove(&adapter.program_id);
                dirty = true;
            }
        }

        let prev_clean = self.last_verified_clean_slot(&adapter.program_id);
        let health = evaluate_adapter_leg_outcomes(
            adapter,
            observed_legs,
            prev_clean,
            current_finalized_slot,
        );

        match health.status {
            AdapterRuntimeStatus::Unverified => {
                // O-05: Transient RPC failure -> DO NOT persist quarantine, DO NOT advance clean slot!
                if dirty {
                    let _ = self.persist();
                }
            }
            AdapterRuntimeStatus::Quarantined => {
                let cutoff = health
                    .quarantine_since_slot
                    .unwrap_or(health.observed_deploy_slot);
                let reason = health
                    .quarantine_reason
                    .clone()
                    .unwrap_or_else(|| "adapter pin mismatch".into());
                self.state.quarantined.insert(
                    adapter.program_id.clone(),
                    PersistedQuarantineEntry {
                        registry_sha256: registry_sha256.to_string(),
                        pinned_deploy_slot: adapter.pinned_deploy_slot,
                        quarantine_since_slot: cutoff,
                        reason,
                    },
                );
                let _ = self.persist();
            }
            AdapterRuntimeStatus::Active
            | AdapterRuntimeStatus::Probation
            | AdapterRuntimeStatus::Informational => {
                if let Some(clean) = health.last_verified_clean_slot {
                    self.state
                        .last_verified_clean_slot
                        .insert(adapter.program_id.clone(), clean);
                    self.state
                        .last_verified_clean_pin
                        .insert(adapter.program_id.clone(), cur_pin);
                    let _ = self.persist();
                } else if dirty {
                    let _ = self.persist();
                }
            }
        }
        health
    }

    /// Evaluates one curated adapter at `current_finalized_slot` under `registry_sha256`
    /// (`OR-03`, `O-04`, `O-05`).
    pub fn evaluate_at(
        &mut self,
        adapter: &CuratedAdapter,
        registry_sha256: &str,
        observed_legs: &[ObservedProgramData],
        current_finalized_slot: u64,
    ) -> AdapterHealth {
        let legs: Vec<ProgramDataLeg> = observed_legs
            .iter()
            .cloned()
            .map(ProgramDataLeg::Present)
            .collect();
        self.evaluate_observations_at(adapter, registry_sha256, &legs, current_finalized_slot)
    }

    /// Convenience wrapper when caller does not supply an explicit `registry_sha256`
    /// or `current_finalized_slot`.
    pub fn evaluate(
        &mut self,
        adapter: &CuratedAdapter,
        observed_legs: &[ObservedProgramData],
    ) -> AdapterHealth {
        let synthetic_reg = format!("pin-{}-{}", adapter.program_id, adapter.pinned_deploy_slot);
        let slot = observed_legs
            .first()
            .map(|o| o.deploy_slot)
            .unwrap_or(adapter.pinned_deploy_slot);
        self.evaluate_at(adapter, &synthetic_reg, observed_legs, slot)
    }

    fn persist(&self) -> Result<(), String> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let bytes = serde_json::to_vec_pretty(&self.state)
            .map_err(|e| format!("serialize monitor state: {e}"))?;
        atomic_write_0600_fsync(path, &bytes)
    }
}

/// Atomically writes a `0600` regular file (`O_NOFOLLOW`), `fsync`ing both file
/// and parent directory.
pub fn atomic_write_0600_fsync(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("open temp {}: {e}", tmp.display()))?;
    f.write_all(data)
        .map_err(|e| format!("write temp {}: {e}", tmp.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync temp {}: {e}", tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod temp {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))?;
    if let Some(parent) = path.parent()
        && let Ok(dir_f) = File::open(parent)
    {
        let _ = dir_f.sync_all();
    }
    Ok(())
}
