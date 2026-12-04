// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exclusive single-writer lease (`flock` + Linux boot ID) preventing split-brain
//! active-active maker execution on the same WAL directory (`MK-03`).

use std::{
    fs::{File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

use crate::error::{MakerError, Result};

/// Reads the Linux host boot ID (`/proc/sys/kernel/random/boot_id`), falling
/// back to a deterministic marker on non-Linux hosts.
pub fn host_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown-boot-id".into())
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
    /// Acquires an exclusive non-blocking `flock` on `<dir>/.maker.lease` and
    /// writes the current `(boot_id, pid)` with `fsync`. Fails immediately with
    /// `MakerError::LeaseHeld` (`lease_held`) if another instance holds it.
    pub fn acquire(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .map_err(|e| MakerError::Io(format!("create lease dir {}: {e}", dir.display())))?;
        let lease_path = dir.join(".maker.lease");
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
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
                dir.display()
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

        Ok(SingleWriterLease {
            _file: file,
            lease_path,
            boot_id,
            pid,
        })
    }
}
