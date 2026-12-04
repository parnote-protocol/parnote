// SPDX-License-Identifier: AGPL-3.0-or-later
//! Persistent 30-day retention close schedule stored OUTSIDE the prunable
//! per-swap WAL directory (`ESCROW_ED25519.md` Section 6.4 item 12).

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use parnote_sdk_core::consts::RETENTION;
use serde::{Deserialize, Serialize};

use crate::error::{MakerError, Result};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionEntry {
    pub swap_id_hex: String,
    pub state_pda: String,
    pub maker_is_alice: bool,
    pub settled_at_utc: i64,
    pub close_eligible_at_utc: i64,
    pub closed: bool,
}

/// Durable schedule persisted atomically (write temp + `fsync` + rename) in
/// `<dir>/retention_schedule.json`.
#[derive(Debug)]
pub struct RetentionSchedule {
    path: PathBuf,
    entries: BTreeMap<String, RetentionEntry>,
}

impl RetentionSchedule {
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)
            .map_err(|e| MakerError::Io(format!("create retention dir {}: {e}", dir.display())))?;
        let path = dir.join("retention_schedule.json");
        let entries = if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| MakerError::Io(format!("read {}: {e}", path.display())))?;
            serde_json::from_str(&raw)
                .map_err(|e| MakerError::Io(format!("parse retention schedule: {e}")))?
        } else {
            BTreeMap::new()
        };
        Ok(RetentionSchedule { path, entries })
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
                .open(&tmp)
                .map_err(|e| MakerError::Io(format!("open temp retention file: {e}")))?;
            f.write_all(&bytes)
                .map_err(|e| MakerError::Io(format!("write retention file: {e}")))?;
            f.sync_all()
                .map_err(|e| MakerError::Io(format!("fsync retention file: {e}")))?;
        }
        fs::rename(&tmp, &self.path)
            .map_err(|e| MakerError::Io(format!("rename retention file: {e}")))?;
        Ok(())
    }

    /// Schedules a settled swap for post-retention `close_settled_state`
    /// (`settled_at + 2_592_000 s` = 30 days).
    pub fn record_settled(
        &mut self,
        swap_id_hex: String,
        state_pda: String,
        maker_is_alice: bool,
        settled_at_utc: i64,
    ) -> Result<()> {
        let entry = RetentionEntry {
            swap_id_hex: swap_id_hex.clone(),
            state_pda,
            maker_is_alice,
            settled_at_utc,
            close_eligible_at_utc: settled_at_utc.saturating_add(RETENTION),
            closed: false,
        };
        self.entries.insert(swap_id_hex, entry);
        self.persist_atomic()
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

    pub fn path(&self) -> &Path {
        &self.path
    }
}
