// SPDX-License-Identifier: AGPL-3.0-or-later
//! Filesystem layout under the Tier-3 deny root `~/.local/share/parnote/`
//! (the agent in Parnote Studio can never read or write there).
//!
//! | Path | Mode | Holds |
//! | :--- | :--- | :--- |
//! | `run/` | `0700` | `walletd.sock` (`0600`) |
//! | `walletd/` | `0700` | `keystore.json` (`0600`), `arti/` state and cache |

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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
    fn layout_paths() {
        let l = Layout::new(PathBuf::from("/r"));
        assert_eq!(l.socket(), PathBuf::from("/r/run/walletd.sock"));
        assert_eq!(l.keystore(), PathBuf::from("/r/walletd/keystore.json"));
    }
}
