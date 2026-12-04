// SPDX-License-Identifier: AGPL-3.0-or-later
//! Persistent 30-day retention close schedule stored OUTSIDE the prunable
//! per-swap WAL directory (`ESCROW_ED25519.md` Section 6.4 item 12).

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use parnote_sdk_core::consts::RETENTION;
use serde::{Deserialize, Serialize};

use crate::error::{MakerError, Result};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionEntry {
    pub swap_id_hex: String,
    pub state_pda: String,
    pub maker_is_alice: bool,
    #[serde(default)]
    pub key_index: u32,
    #[serde(default)]
    pub alice_refund_auth: String,
    #[serde(default)]
    pub bob_claim_auth: String,
    pub settled_at_utc: i64,
    pub close_eligible_at_utc: i64,
    pub closed: bool,
}

/// Durable schedule persisted atomically (write temp + `fsync` + rename +
/// parent-dir `fsync`) in `<dir>/retention_schedule.json`.
#[derive(Debug)]
pub struct RetentionSchedule {
    path: PathBuf,
    entries: BTreeMap<String, RetentionEntry>,
    corrupt_recovery_notice: Option<(String, String)>,
}

impl RetentionSchedule {
    pub fn open(dir: &Path) -> Result<Self> {
        let mut db = fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(dir)
            .map_err(|e| MakerError::Io(format!("create retention dir {}: {e}", dir.display())))?;
        let path = dir.join("retention_schedule.json");
        let mut corrupt_recovery_notice = None;
        let entries = if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| MakerError::Io(format!("read {}: {e}", path.display())))?;
            match serde_json::from_str(&raw) {
                Ok(parsed) => parsed,
                Err(e) => {
                    // R2-M2-P2-06: Corrupt housekeeping file MUST NEVER block boot
                    // or active swap recovery; quarantine corrupt file aside and alert CRITICAL!
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let backup = path.with_extension(format!("json.corrupt.{ts}"));
                    let _ = fs::rename(&path, &backup);
                    eprintln!(
                        "CRITICAL: corrupt retention schedule {} moved to {}: {e}",
                        path.display(),
                        backup.display()
                    );
                    corrupt_recovery_notice = Some((backup.display().to_string(), e.to_string()));
                    BTreeMap::new()
                }
            }
        } else {
            BTreeMap::new()
        };
        Ok(RetentionSchedule {
            path,
            entries,
            corrupt_recovery_notice,
        })
    }

    pub fn take_corrupt_recovery_notice(&mut self) -> Option<(String, String)> {
        self.corrupt_recovery_notice.take()
    }

    fn persist_atomic(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.entries)
            .map_err(|e| MakerError::Io(format!("serialize retention schedule: {e}")))?;
        let tmp = self.path.with_extension("json.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|e| MakerError::Io(format!("open temp retention file: {e}")))?;
            f.write_all(&bytes)
                .map_err(|e| MakerError::Io(format!("write retention file: {e}")))?;
            f.sync_all()
                .map_err(|e| MakerError::Io(format!("fsync retention file: {e}")))?;
        }
        fs::rename(&tmp, &self.path)
            .map_err(|e| MakerError::Io(format!("rename retention file: {e}")))?;
        if let Some(parent) = self.path.parent() {
            let dir_f = File::open(parent)
                .map_err(|e| MakerError::Io(format!("open retention parent dir: {e}")))?;
            dir_f
                .sync_all()
                .map_err(|e| MakerError::Io(format!("fsync retention parent dir: {e}")))?;
        }
        Ok(())
    }

    /// Schedules a settled swap for post-retention `close_settled_state`
    /// (`settled_at + 2_592_000 s` = 30 days) with full close coordinates.
    /// Refuses overwriting an already recorded entry (`M2-P2-10`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_settled_full(
        &mut self,
        swap_id_hex: String,
        state_pda: String,
        maker_is_alice: bool,
        key_index: u32,
        alice_refund_auth: String,
        bob_claim_auth: String,
        settled_at_utc: i64,
    ) -> Result<bool> {
        if self.entries.contains_key(&swap_id_hex) {
            return Ok(false);
        }
        let entry = RetentionEntry {
            swap_id_hex: swap_id_hex.clone(),
            state_pda,
            maker_is_alice,
            key_index,
            alice_refund_auth,
            bob_claim_auth,
            settled_at_utc,
            close_eligible_at_utc: settled_at_utc.saturating_add(RETENTION),
            closed: false,
        };
        self.entries.insert(swap_id_hex, entry);
        self.persist_atomic()?;
        Ok(true)
    }

    /// Schedules a settled swap for post-retention `close_settled_state`
    /// (`settled_at + 2_592_000 s` = 30 days). Refuses overwriting existing entries.
    pub fn record_settled(
        &mut self,
        swap_id_hex: String,
        state_pda: String,
        maker_is_alice: bool,
        settled_at_utc: i64,
    ) -> Result<()> {
        let _ = self.record_settled_full(
            swap_id_hex,
            state_pda,
            maker_is_alice,
            0,
            String::new(),
            String::new(),
            settled_at_utc,
        )?;
        Ok(())
    }

    /// Returns all unclosed swaps where Alice can auto-close unilaterally at
    /// `now_utc >= close_eligible_at_utc`.
    pub fn due_for_alice_autoclose(&self, now_utc: i64) -> Vec<RetentionEntry> {
        self.entries
            .values()
            .filter(|e| !e.closed && e.maker_is_alice && now_utc >= e.close_eligible_at_utc)
            .cloned()
            .collect()
    }

    pub fn mark_closed(&mut self, swap_id_hex: &str) -> Result<()> {
        if let Some(e) = self.entries.get_mut(swap_id_hex) {
            e.closed = true;
            self.persist_atomic()?;
        }
        Ok(())
    }

    pub fn get(&self, swap_id_hex: &str) -> Option<&RetentionEntry> {
        self.entries.get(swap_id_hex)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}
