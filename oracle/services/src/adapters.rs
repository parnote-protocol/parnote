// SPDX-License-Identifier: AGPL-3.0-or-later
//! Curated adapter registry (`oracle-adapters.json`) and continuous on-chain
//! ELF SHA-256 + `upgrade_authority` + `ProgramData.slot` verifier with
//! retroactive quarantine (`OR-03`, `ORACLE_AND_MEMO.md` Section 8).

use std::collections::BTreeMap;

use parnote_oracle_verify::jcs::canonical_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdapterTier {
    Established,
    Probation,
    Informational,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratedAdapter {
    pub adapter_id: String,
    pub program_id: String,
    pub deployer_fee_bps: u16,
    pub upgrade_authority: Option<String>,
    pub elf_sha256: String,
    pub elf_len: usize,
    pub pinned_deploy_slot: u64,
    pub tier: AdapterTier,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratedAdaptersFile {
    pub version: u64,
    pub adapters: Vec<CuratedAdapter>,
}

impl CuratedAdaptersFile {
    /// Canonical `registry_sha256 = SHA256(JCS(oracle-adapters.json))`.
    pub fn registry_sha256(&self) -> Result<String, String> {
        let v: Value =
            serde_json::to_value(self).map_err(|e| format!("serialize adapters: {e}"))?;
        let jcs = canonical_json(&v)?;
        Ok(hex::encode(Sha256::digest(jcs.as_bytes())))
    }
}

/// Finalized on-chain `ProgramData` snapshot read from `>= 2` independent RPCs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedProgramData {
    /// `ProgramData.slot` (last deploy/upgrade slot).
    pub deploy_slot: u64,
    /// `None` if immutable (`--final`), else base58 upgrade authority pubkey.
    pub upgrade_authority: Option<String>,
    /// Raw ELF bytes + trailing slack (`ProgramData[45..]`).
    pub elf_with_slack: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdapterRuntimeStatus {
    Active,
    Probation,
    Informational,
    Quarantined,
}

/// Verified per-adapter runtime status persisted across snapshot cycles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterHealth {
    pub status: AdapterRuntimeStatus,
    pub observed_deploy_slot: u64,
    pub observed_elf_sha256: String,
    pub observed_upgrade_authority: Option<String>,
    pub quarantine_reason: Option<String>,
    pub quarantine_since_slot: Option<u64>,
    pub pinned_deploy_slot_at_quarantine: Option<u64>,
}

/// Continuous adapter verifier maintaining persistent quarantine across cycles
/// until `oracle-adapters.json` explicitly updates its pin (`OR-03`).
#[derive(Clone, Debug, Default)]
pub struct AdapterMonitor {
    /// Keyed by `program_id`.
    quarantined: BTreeMap<String, (u64, String, u64)>, // (quarantine_since_slot, reason, pinned_deploy_slot_when_quarantined)
}

impl AdapterMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates one curated adapter against its finalized on-chain `ProgramData`
    /// observed across `>= 2` independent RPCs.
    ///
    /// Detects:
    /// 1. `upgrade_authority` mismatch
    /// 2. `elf_sha256` mismatch or truncated ELF or non-zero trailing slack bytes
    /// 3. `ProgramData.slot != pinned_deploy_slot` (catches flip-flop upgrade+restore within one cycle!)
    ///
    /// Quarantine persists across subsequent cycles until `adapter.pinned_deploy_slot`
    /// is explicitly updated in `oracle-adapters.json` to match the newly audited deploy slot.
    pub fn evaluate(
        &mut self,
        adapter: &CuratedAdapter,
        observed_legs: &[ObservedProgramData],
    ) -> AdapterHealth {
        // Check if previously quarantined under the same pin.
        if let Some((since_slot, reason, old_pin)) = self.quarantined.get(&adapter.program_id) {
            if *old_pin == adapter.pinned_deploy_slot {
                let obs_slot = observed_legs
                    .first()
                    .map(|o| o.deploy_slot)
                    .unwrap_or(*since_slot);
                let obs_auth = observed_legs
                    .first()
                    .and_then(|o| o.upgrade_authority.clone());
                let obs_sha = observed_legs
                    .first()
                    .map(|o| compute_elf_sha256(o, adapter.elf_len))
                    .unwrap_or_else(|| "00".repeat(32));
                return AdapterHealth {
                    status: AdapterRuntimeStatus::Quarantined,
                    observed_deploy_slot: obs_slot,
                    observed_elf_sha256: obs_sha,
                    observed_upgrade_authority: obs_auth,
                    quarantine_reason: Some(reason.clone()),
                    quarantine_since_slot: Some(*since_slot),
                    pinned_deploy_slot_at_quarantine: Some(*old_pin),
                };
            } else {
                // `oracle-adapters.json` pin was explicitly updated; re-evaluate fresh!
                self.quarantined.remove(&adapter.program_id);
            }
        }

        if observed_legs.len() < 2 {
            return self.mark_quarantined(
                adapter,
                0,
                "00".repeat(32),
                None,
                "insufficient finalized RPC legs (< 2) for ProgramData verification".into(),
            );
        }

        // All legs must agree byte-for-byte on ProgramData!
        let first = &observed_legs[0];
        if observed_legs.iter().skip(1).any(|l| l != first) {
            return self.mark_quarantined(
                adapter,
                first.deploy_slot,
                compute_elf_sha256(first, adapter.elf_len),
                first.upgrade_authority.clone(),
                "RPC disagreement on finalized ProgramData".into(),
            );
        }

        let obs_sha = compute_elf_sha256(first, adapter.elf_len);

        // 1. Check upgrade_authority
        if first.upgrade_authority != adapter.upgrade_authority {
            return self.mark_quarantined(
                adapter,
                first.deploy_slot,
                obs_sha,
                first.upgrade_authority.clone(),
                format!(
                    "upgrade_authority mismatch: observed {:?} != pinned {:?}",
                    first.upgrade_authority, adapter.upgrade_authority
                ),
            );
        }

        // 2. Check ELF length, SHA-256, and trailing zero slack
        if first.elf_with_slack.len() < adapter.elf_len {
            return self.mark_quarantined(
                adapter,
                first.deploy_slot,
                obs_sha,
                first.upgrade_authority.clone(),
                format!(
                    "ProgramData ELF truncated: {} < {}",
                    first.elf_with_slack.len(),
                    adapter.elf_len
                ),
            );
        }
        let slack_dirty = first.elf_with_slack[adapter.elf_len..]
            .iter()
            .any(|&b| b != 0);
        if slack_dirty {
            return self.mark_quarantined(
                adapter,
                first.deploy_slot,
                obs_sha,
                first.upgrade_authority.clone(),
                "ProgramData trailing slack contains non-zero bytes".into(),
            );
        }
        if obs_sha != adapter.elf_sha256 {
            return self.mark_quarantined(
                adapter,
                first.deploy_slot,
                obs_sha,
                first.upgrade_authority.clone(),
                format!(
                    "ELF SHA-256 mismatch: observed != pinned {}",
                    adapter.elf_sha256
                ),
            );
        }

        // 3. Check ProgramData.slot == pinned_deploy_slot (catches flip-flop upgrade+restore!)
        if first.deploy_slot != adapter.pinned_deploy_slot {
            return self.mark_quarantined(
                adapter,
                first.deploy_slot,
                obs_sha,
                first.upgrade_authority.clone(),
                format!(
                    "ProgramData.slot changed from pinned {} to {} (possible flip-flop upgrade)",
                    adapter.pinned_deploy_slot, first.deploy_slot
                ),
            );
        }

        let status = if adapter.deployer_fee_bps < 10 || adapter.tier == AdapterTier::Informational
        {
            AdapterRuntimeStatus::Informational
        } else if adapter.tier == AdapterTier::Probation {
            AdapterRuntimeStatus::Probation
        } else {
            AdapterRuntimeStatus::Active
        };

        AdapterHealth {
            status,
            observed_deploy_slot: first.deploy_slot,
            observed_elf_sha256: obs_sha,
            observed_upgrade_authority: first.upgrade_authority.clone(),
            quarantine_reason: None,
            quarantine_since_slot: None,
            pinned_deploy_slot_at_quarantine: None,
        }
    }

    fn mark_quarantined(
        &mut self,
        adapter: &CuratedAdapter,
        observed_deploy_slot: u64,
        observed_elf_sha256: String,
        observed_upgrade_authority: Option<String>,
        reason: String,
    ) -> AdapterHealth {
        self.quarantined.insert(
            adapter.program_id.clone(),
            (
                observed_deploy_slot,
                reason.clone(),
                adapter.pinned_deploy_slot,
            ),
        );
        AdapterHealth {
            status: AdapterRuntimeStatus::Quarantined,
            observed_deploy_slot,
            observed_elf_sha256,
            observed_upgrade_authority,
            quarantine_reason: Some(reason),
            quarantine_since_slot: Some(observed_deploy_slot),
            pinned_deploy_slot_at_quarantine: Some(adapter.pinned_deploy_slot),
        }
    }
}

fn compute_elf_sha256(obs: &ObservedProgramData, elf_len: usize) -> String {
    let slice = if obs.elf_with_slack.len() >= elf_len {
        &obs.elf_with_slack[..elf_len]
    } else {
        &obs.elf_with_slack[..]
    };
    hex::encode(Sha256::digest(slice))
}
