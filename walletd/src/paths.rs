// SPDX-License-Identifier: AGPL-3.0-or-later
//! Filesystem layout under the Tier-3 deny root `~/.local/share/parnote/`
//! (the agent in Parnote Studio can never read or write there).
//!
//! | Path | Mode | Holds |
//! | :--- | :--- | :--- |
//! | `run/` | `0700` | `walletd.sock` (`0600`) |
//! | `walletd/` | `0700` | `keystore.json` (`0600`), `walletd.json` (`0600`), `arti/` state and cache |
//! | `walletd/swaps/` | `0700` | WALs, heads, `*.job.json`, `burned_keys.bin`, `key_allocator.json` |
//! | `walletd/receipts/` | `0700` | signed `OriginReceipt` files (`0600`) |

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

pub const SOCKET_NAME: &str = "walletd.sock";

/// Resolved locations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub root: PathBuf,
}

impl Layout {
    /// `~/.local/share/parnote`, from `HOME`.
    pub fn default_root() -> io::Result<PathBuf> {
        match std::env::var_os("HOME") {
            Some(h) if !h.is_empty() => Ok(PathBuf::from(h).join(".local/share/parnote")),
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "HOME is not set")),
        }
    }

    pub fn new(root: PathBuf) -> Self {
        Layout { root }
    }

    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }

    pub fn socket(&self) -> PathBuf {
        self.run_dir().join(SOCKET_NAME)
    }

    pub fn walletd_dir(&self) -> PathBuf {
        self.root.join("walletd")
    }

    pub fn keystore(&self) -> PathBuf {
        self.walletd_dir().join("keystore.json")
    }

    pub fn arti_state(&self) -> PathBuf {
        self.walletd_dir().join("arti").join("state")
    }

    pub fn arti_cache(&self) -> PathBuf {
        self.walletd_dir().join("arti").join("cache")
    }

    /// Swap WALs, heads, resume sidecars, key allocator and burned keys.
    pub fn swaps(&self) -> PathBuf {
        self.walletd_dir().join("swaps")
    }

    /// Signed receipts (`0600` files).
    pub fn receipts(&self) -> PathBuf {
        self.walletd_dir().join("receipts")
    }
}

/// Largest private file read with [`read_private_file`] by default
/// (`walletd.json`, `--passphrase-file`).
pub const MAX_PRIVATE_FILE: u64 = 65_536;

/// Reads a secret or policy file once, safely: opened with `O_NOFOLLOW`
/// (a symlink is refused, never followed), then checked on the open file
/// descriptor itself (no time-of-check gap): a regular file, owned by the
/// effective user, no group or other permission bits, at most `max` bytes.
/// The bytes come back in a buffer that is wiped on drop.
#[cfg(unix)]
pub fn read_private_file(p: &Path, max: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits() | nix::fcntl::OFlag::O_CLOEXEC.bits())
        .open(p)
        .map_err(|e| {
            if e.raw_os_error() == Some(nix::errno::Errno::ELOOP as i32) {
                io::Error::new(io::ErrorKind::InvalidInput, format!("{} is a symlink", p.display()))
            } else {
                e
            }
        })?;
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a regular file", p.display())));
    }
    if md.uid() != nix::unistd::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not owned by this user", p.display()),
        ));
    }
    if md.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} must not be readable by group or others (chmod 600)", p.display()),
        ));
    }
    if md.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} is larger than {max} bytes", p.display())));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(md.len() as usize));
    f.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} is larger than {max} bytes", p.display())));
    }
    Ok(buf)
}

#[cfg(not(unix))]
pub fn read_private_file(p: &Path, max: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    let f = fs::File::open(p)?;
    let mut buf = Zeroizing::new(Vec::new());
    f.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(buf)
}

/// Writes `bytes` to `p` atomically with mode `0600`: a temporary file in
/// the same directory (never following a symlink), `fsync`, rename, then
/// `fsync` of the directory.
#[cfg(unix)]
pub fn write_private_atomic(p: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = p.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, p)?;
    if let Some(d) = p.parent() {
        fs::File::open(d)?.sync_all()?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn write_private_atomic(p: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = p.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, p)
}

/// Creates `dir` with mode `0700` if missing (parents with the default
/// mode), then insists that it is a real directory (not a symlink) owned by
/// the effective user with no group or other permission bits. An existing
/// directory with looser permissions is refused, never silently changed.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut b = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(dir)?;
        }
        Err(e) => return Err(e),
    }
    check_private_dir(dir)
}

#[cfg(unix)]
pub fn check_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let md = fs::symlink_metadata(dir)?;
    if !md.file_type().is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", dir.display())));
    }
    if md.uid() != nix::unistd::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not owned by this user", dir.display()),
        ));
    }
    if md.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} must be mode 0700 (found {:o})", dir.display(), md.mode() & 0o777),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_private_dir(dir: &Path) -> io::Result<()> {
    // Windows: the directory inherits the user profile's ACL; the pipe's own
    // DACL is the access boundary (see `transport::windows`).
    if fs::symlink_metadata(dir)?.file_type().is_dir() {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "not a directory"))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn creates_0700_and_refuses_loose_or_symlinked_dirs() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("a/b/run");
        ensure_private_dir(&d).unwrap();
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        ensure_private_dir(&d).unwrap();

        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(ensure_private_dir(&d).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        // Never silently repaired.
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o755);

        let real = t.path().join("real");
        ensure_private_dir(&real).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(ensure_private_dir(&link).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn private_files_refuse_symlinks_loose_modes_and_size() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("walletd.json");
        fs::write(&f, b"{}").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(&**read_private_file(&f, MAX_PRIVATE_FILE).unwrap(), b"{}");
        // Group- or world-readable: refused.
        for m in [0o640, 0o604, 0o660] {
            fs::set_permissions(&f, fs::Permissions::from_mode(m)).unwrap();
            assert_eq!(read_private_file(&f, MAX_PRIVATE_FILE).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        // A symlink, even to a good file: refused, never followed.
        let link = t.path().join("link.json");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert_eq!(read_private_file(&link, MAX_PRIVATE_FILE).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        // A directory: refused.
        let d = t.path().join("dir");
        ensure_private_dir(&d).unwrap();
        assert!(read_private_file(&d, MAX_PRIVATE_FILE).is_err());
        // Over the size bound: refused.
        fs::write(&f, vec![b' '; 70_000]).unwrap();
        assert_eq!(read_private_file(&f, MAX_PRIVATE_FILE).unwrap_err().kind(), io::ErrorKind::InvalidData);
        // Atomic private writes are 0600 and replace the target.
        let w = t.path().join("out.json");
        write_private_atomic(&w, b"1").unwrap();
        write_private_atomic(&w, b"2").unwrap();
        assert_eq!(fs::read(&w).unwrap(), b"2");
        assert_eq!(fs::metadata(&w).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn layout_paths() {
        let l = Layout::new(PathBuf::from("/r"));
        assert_eq!(l.socket(), PathBuf::from("/r/run/walletd.sock"));
        assert_eq!(l.keystore(), PathBuf::from("/r/walletd/keystore.json"));
    }
}
