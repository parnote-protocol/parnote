// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exclusive single-writer lease (`flock` + Linux boot ID) preventing split-brain
//! active-active maker execution on the same WAL directory (`MK-03`).

use std::{
    fs::{self, File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};

use crate::error::{MakerError, Result};

/// Reads the Linux host boot ID (`/proc/sys/kernel/random/boot_id`), falling
/// back to a deterministic marker on non-Linux hosts.
pub fn host_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown-boot-id".into())
}

/// Normalizes a path by canonicalizing the deepest existing ancestor and
/// lexically normalizing any non-existent trailing components, so equal or
/// nested directory comparisons work even before directories exist.
pub fn normalize_dir_path(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| MakerError::Io(format!("current_dir: {e}")))?
            .join(path)
    };
    let mut existing = abs.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            suffix.push(name.to_os_string());
        } else {
            break;
        }
        if !existing.pop() {
            break;
        }
    }
    let mut base = if existing.exists() {
        fs::canonicalize(&existing)
            .map_err(|e| MakerError::Io(format!("canonicalize {}: {e}", existing.display())))?
    } else {
        existing
    };
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    // Lexically eliminate any `.` / `..` components.
    let mut clean = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            other => clean.push(other.as_os_str()),
        }
    }
    Ok(clean)
}

/// Returns `true` iff two directories are identical or one is nested inside the other.
pub fn dirs_equal_or_nested(a: &Path, b: &Path) -> Result<bool> {
    let na = normalize_dir_path(a)?;
    let nb = normalize_dir_path(b)?;
    Ok(na == nb || na.starts_with(&nb) || nb.starts_with(&na))
}

/// Exclusive single-writer lease held for the lifetime of a `parnote-maker`
/// process. Dropping releases `flock`.
#[derive(Debug)]
pub struct SingleWriterLease {
    _file: File,
    pub lease_path: PathBuf,
    pub boot_id: String,
    pub pid: u32,
}

impl SingleWriterLease {
    /// Acquires an exclusive non-blocking `flock` on `<dir>/.maker.lease` with
    /// `O_NOFOLLOW`, `0600` permissions, post-`flock` `fstat`/`lstat` inode
    /// verification, and `fsync` of both file and parent directory.
    pub fn acquire(dir: &Path) -> Result<Self> {
        let mut db = fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(dir)
            .map_err(|e| MakerError::Io(format!("create lease dir {}: {e}", dir.display())))?;
        let canon_dir = fs::canonicalize(dir).map_err(|e| {
            MakerError::Io(format!("canonicalize lease dir {}: {e}", dir.display()))
        })?;
        let lease_path = canon_dir.join(".maker.lease");
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lease_path)
            .map_err(|e| {
                MakerError::Io(format!("open lease file {}: {e}", lease_path.display()))
            })?;

        // SAFETY: `file.as_raw_fd()` is an open, valid file descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let os_err = std::io::Error::last_os_error();
            return Err(MakerError::LeaseHeld(format!(
                "WAL directory {} is already locked by another maker instance ({os_err})",
                canon_dir.display()
            )));
        }

        // Verify post-flock that the locked fd still refers to the exact same
        // path inode (defeating unlink/replace races).
        let fd_meta = file
            .metadata()
            .map_err(|e| MakerError::Io(format!("fstat lease file: {e}")))?;
        let path_meta = fs::symlink_metadata(&lease_path)
            .map_err(|e| MakerError::Io(format!("lstat lease file: {e}")))?;
        if !path_meta.file_type().is_file()
            || fd_meta.dev() != path_meta.dev()
            || fd_meta.ino() != path_meta.ino()
        {
            return Err(MakerError::LeaseHeld(format!(
                "lease file inode mismatch on {} (concurrent unlink/replace detected)",
                lease_path.display()
            )));
        }

        let boot_id = host_boot_id();
        let pid = std::process::id();
        file.set_len(0)
            .map_err(|e| MakerError::Io(format!("truncate lease file: {e}")))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| MakerError::Io(format!("seek lease file: {e}")))?;
        writeln!(file, "boot_id={boot_id}\npid={pid}")
            .map_err(|e| MakerError::Io(format!("write lease metadata: {e}")))?;
        file.sync_all()
            .map_err(|e| MakerError::Io(format!("fsync lease file: {e}")))?;
        if let Ok(dir_f) = File::open(&canon_dir) {
            let _ = dir_f.sync_all();
        }

        Ok(SingleWriterLease {
            _file: file,
            lease_path,
            boot_id,
            pid,
        })
    }

    /// Acquires exclusive single-writer leases on BOTH `data_dir` and `head_dir`
    /// after verifying they are canonicalized and non-nested (`M2-P1-01`).
    pub fn acquire_pair(data_dir: &Path, head_dir: &Path) -> Result<(Self, Self)> {
        if dirs_equal_or_nested(data_dir, head_dir)? {
            return Err(MakerError::Config(
                "data_dir and head_dir must be distinct and non-nested".into(),
            ));
        }
        let data_lease = Self::acquire(data_dir)?;
        let head_lease = Self::acquire(head_dir)?;
        Ok((data_lease, head_lease))
    }
}
