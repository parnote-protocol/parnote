// SPDX-License-Identifier: AGPL-3.0-or-later
//! The swap engine's durable write-ahead log, on walletd's own disk.
//!
//! `parnote-ffi-common` without its `native` stack keeps no files of its
//! own: the host stores each swap's WAL ([`HostWalStorage`]) and its MAC-ed
//! anti-rollback head ([`HostWalHeadStore`]). walletd keeps both under
//! `walletd/swaps/` (`0700`):
//!
//! - `<swap_id>.wal`: append-only; `sync` flushes, `fsync`s and reads the
//!   appended bytes back before returning, so the engine acts only on what
//!   is on disk (a secret-carrying `claim` or `refund` is broadcast only
//!   after its intent record is durable);
//! - `<swap_id>.head`: replaced atomically (write a temporary file, `fsync`,
//!   rename, `fsync` the directory).
//!
//! Files are created `0600`; a swap id must be 64 lowercase hex characters,
//! so no name can escape the directory.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use parnote_ffi_common::callbacks::{HostWalHeadStore, HostWalStorage};
use parnote_ffi_common::error::{CommonError, CommonResult};

/// File-backed WAL and head store.
#[derive(Debug)]
pub struct FileWalStore {
    dir: PathBuf,
    /// Appended but not yet synced bytes, per swap.
    pending: Mutex<BTreeMap<String, Vec<u8>>>,
}

fn wal_err(e: impl core::fmt::Display) -> CommonError {
    CommonError::Wal { message: e.to_string() }
}

fn check_id(id: &str) -> CommonResult<()> {
    if id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Ok(())
    } else {
        Err(wal_err("swap id must be 64 lowercase hex characters"))
    }
}

#[cfg(unix)]
fn open_private(p: &Path, append: bool) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true).mode(0o600);
    if append {
        o.append(true);
    }
    o.open(p)
}

#[cfg(not(unix))]
fn open_private(p: &Path, append: bool) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true);
    if append {
        o.append(true);
    }
    o.open(p)
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

impl FileWalStore {
    /// `dir` must already exist with mode `0700` (see [`crate::paths`]).
    pub fn new(dir: PathBuf) -> Self {
        FileWalStore { dir, pending: Mutex::new(BTreeMap::new()) }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn log_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.wal"))
    }

    fn head_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.head"))
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        self.pending.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Every swap id with a log on disk.
    pub fn swap_ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                if let Some(n) = e.file_name().to_str()
                    && let Some(id) = n.strip_suffix(".wal")
                    && check_id(id).is_ok()
                {
                    out.push(id.to_owned());
                }
            }
        }
        out.sort();
        out
    }
}

impl HostWalStorage for FileWalStore {
    fn append(&self, swap_id_hex: String, bytes: Vec<u8>) -> CommonResult<()> {
        check_id(&swap_id_hex)?;
        self.pending().entry(swap_id_hex).or_default().extend_from_slice(&bytes);
        Ok(())
    }

    fn sync(&self, swap_id_hex: String) -> CommonResult<()> {
        check_id(&swap_id_hex)?;
        let buf = self.pending().remove(&swap_id_hex).unwrap_or_default();
        let p = self.log_path(&swap_id_hex);
        let mut f = open_private(&p, true).map_err(wal_err)?;
        let before = f.metadata().map_err(wal_err)?.len();
        f.write_all(&buf).map_err(wal_err)?;
        f.sync_all().map_err(wal_err)?;
        if before == 0 {
            sync_dir(&self.dir).map_err(wal_err)?;
        }
        // Read back exactly what was appended.
        let mut r = File::open(&p).map_err(wal_err)?;
        r.seek(SeekFrom::Start(before)).map_err(wal_err)?;
        let mut back = vec![0u8; buf.len()];
        r.read_exact(&mut back).map_err(wal_err)?;
        if back != buf {
            return Err(wal_err("WAL read-back mismatch"));
        }
        Ok(())
    }

    fn read_all(&self, swap_id_hex: String) -> CommonResult<Vec<u8>> {
        check_id(&swap_id_hex)?;
        match fs::read(self.log_path(&swap_id_hex)) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(wal_err(e)),
        }
    }

    fn truncate(&self, swap_id_hex: String, len: u64) -> CommonResult<()> {
        check_id(&swap_id_hex)?;
        self.pending().remove(&swap_id_hex);
        let f = open_private(&self.log_path(&swap_id_hex), false).map_err(wal_err)?;
        f.set_len(len).map_err(wal_err)?;
        f.sync_all().map_err(wal_err)
    }
}

impl HostWalHeadStore for FileWalStore {
    fn read_head(&self, swap_id_hex: String) -> CommonResult<Option<Vec<u8>>> {
        check_id(&swap_id_hex)?;
        match fs::read(self.head_path(&swap_id_hex)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(wal_err(e)),
        }
    }

    fn write_head(&self, swap_id_hex: String, head: Vec<u8>) -> CommonResult<()> {
        check_id(&swap_id_hex)?;
        let tmp = self.dir.join(format!("{swap_id_hex}.head.tmp"));
        {
            let mut f = open_private(&tmp, false).map_err(wal_err)?;
            f.set_len(0).map_err(wal_err)?;
            f.write_all(&head).map_err(wal_err)?;
            f.sync_all().map_err(wal_err)?;
        }
        fs::rename(&tmp, self.head_path(&swap_id_hex)).map_err(wal_err)?;
        sync_dir(&self.dir).map_err(wal_err)
    }

    fn delete_head(&self, swap_id_hex: String) -> CommonResult<()> {
        check_id(&swap_id_hex)?;
        match fs::remove_file(self.head_path(&swap_id_hex)) {
            Ok(()) => sync_dir(&self.dir).map_err(wal_err),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(wal_err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_sync_read_truncate_and_head() {
        let t = tempfile::tempdir().unwrap();
        let s = FileWalStore::new(t.path().to_path_buf());
        let id = "ab".repeat(32);
        s.append(id.clone(), b"one".to_vec()).unwrap();
        // Not durable before sync.
        assert!(s.read_all(id.clone()).unwrap().is_empty());
        s.sync(id.clone()).unwrap();
        s.append(id.clone(), b"two".to_vec()).unwrap();
        s.sync(id.clone()).unwrap();
        assert_eq!(s.read_all(id.clone()).unwrap(), b"onetwo");
        s.truncate(id.clone(), 3).unwrap();
        assert_eq!(s.read_all(id.clone()).unwrap(), b"one");
        assert_eq!(s.read_head(id.clone()).unwrap(), None);
        s.write_head(id.clone(), vec![1, 2, 3]).unwrap();
        s.write_head(id.clone(), vec![4]).unwrap();
        assert_eq!(s.read_head(id.clone()).unwrap(), Some(vec![4]));
        s.delete_head(id.clone()).unwrap();
        assert_eq!(s.read_head(id.clone()).unwrap(), None);
        assert_eq!(s.swap_ids(), vec![id.clone()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(t.path().join(format!("{id}.wal"))).unwrap().permissions().mode();
            assert_eq!(m & 0o077, 0);
        }
    }

    #[test]
    fn ids_cannot_escape_the_directory() {
        let t = tempfile::tempdir().unwrap();
        let s = FileWalStore::new(t.path().to_path_buf());
        for bad in ["../x", &"AB".repeat(32), "ab", &format!("{}/..", "ab".repeat(31))] {
            assert!(s.append(bad.to_string(), vec![1]).is_err(), "{bad}");
            assert!(s.read_head(bad.to_string()).is_err());
        }
    }
}
