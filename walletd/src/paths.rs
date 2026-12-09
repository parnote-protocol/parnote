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
//! | `walletd/zephyr/` | `0700` | the embedded Zephyr wallet: `wallet.json`, `locks.json` (`0600`), `split/` |
//!
//! On Windows the root is `%LOCALAPPDATA%\parnote` and the endpoint is the
//! user's named pipe instead of `run/walletd.sock`. Every private directory
//! gets an owner-only DACL ([`icacls_args`]: inheritance removed, the user
//! SID granted full control inherited by everything inside, broad groups
//! removed), so the keystore, `walletd.json`, receipts and the Zephyr
//! wallet written there are the user's alone.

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
    /// `~/.local/share/parnote`, from `HOME` (Linux, macOS);
    /// `%LOCALAPPDATA%\parnote` on Windows.
    pub fn default_root() -> io::Result<PathBuf> {
        #[cfg(windows)]
        let (var, sub) = ("LOCALAPPDATA", "parnote");
        #[cfg(not(windows))]
        let (var, sub) = ("HOME", ".local/share/parnote");
        match std::env::var_os(var) {
            Some(h) if !h.is_empty() => Ok(PathBuf::from(h).join(sub)),
            _ => Err(io::Error::new(io::ErrorKind::NotFound, format!("{var} is not set"))),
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

/// Temporary files of [`write_private_atomic`] made by this process.
static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A fresh temporary sibling of `p`, `.<name>.<pid>.<seq>.tmp`: unique per
/// process and per call, so concurrent writers (two threads, or two
/// processes over the same directory) never share or delete each other's
/// temporary file.
fn temp_sibling(p: &Path) -> io::Result<PathBuf> {
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "atomic write target has no UTF-8 file name"))?;
    let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(p.with_file_name(format!(".{name}.{}.{seq}.tmp", std::process::id())))
}

/// Writes `bytes` to `p` atomically with mode `0600`: a fresh temporary
/// file in the same directory ([`temp_sibling`], created exclusively,
/// never following a symlink), `fsync`, rename, then `fsync` of the
/// directory. A failure removes the temporary file and leaves `p` as it
/// was.
#[cfg(unix)]
pub fn write_private_atomic(p: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = temp_sibling(p)?;
    let staged = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, p)
    })();
    if let Err(e) = staged {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Some(d) = p.parent() {
        fs::File::open(d)?.sync_all()?;
    }
    Ok(())
}

/// Windows: the same fresh temporary file, created exclusively, written
/// and flushed to disk (`sync_all`, `FlushFileBuffers`) before the rename,
/// inside a private directory whose owner-only DACL the file inherits.
#[cfg(not(unix))]
pub fn write_private_atomic(p: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = temp_sibling(p)?;
    let staged = (|| {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, p)
    })();
    if let Err(e) = staged {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Creates `dir` with mode `0700` if missing (parents with the default
/// mode), then insists that it is a real directory (not a symlink) owned by
/// the effective user with no group or other permission bits. An existing
/// directory with looser permissions is refused, never silently changed.
/// On Windows the owner-only DACL is (re)applied instead, which only ever
/// tightens access.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(dir)?;
            }
            #[cfg(not(unix))]
            fs::DirBuilder::new().create(dir)?;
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

/// The fixed system binary that sets a Windows directory's DACL (never from
/// `PATH`).
pub const ICACLS: &str = r"C:\Windows\System32\icacls.exe";

/// Well-known SIDs removed from a private directory's DACL: Everyone,
/// Authenticated Users, Users, Administrators, SYSTEM, Creator Owner.
pub const BROAD_SIDS: [&str; 6] = ["S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-544", "S-1-5-18", "S-1-3-0"];

/// `icacls` arguments that leave `dir` with one access entry: full control
/// for `sid`, inherited by every file and directory inside (`(OI)(CI)F`),
/// and no inherited entry from the parent. `None` for a malformed SID.
pub fn icacls_args(dir: &Path, sid: &str) -> Option<Vec<std::ffi::OsString>> {
    crate::transport::pipe_name_for_sid(sid)?;
    let mut a: Vec<std::ffi::OsString> = vec![dir.as_os_str().to_owned(), "/inheritance:r".into()];
    a.push("/grant:r".into());
    a.push(format!("*{sid}:(OI)(CI)F").into());
    a.push("/remove:g".into());
    a.extend(BROAD_SIDS.iter().map(|w| format!("*{w}").into()));
    a.push("/q".into());
    Some(a)
}

#[cfg(windows)]
pub fn check_private_dir(dir: &Path) -> io::Result<()> {
    use crate::transport::{PeerUser, windows::expected_user};
    if !fs::symlink_metadata(dir)?.file_type().is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", dir.display())));
    }
    let deny = |w: &str| io::Error::new(io::ErrorKind::PermissionDenied, format!("{}: {w}", dir.display()));
    let Ok(PeerUser::Sid(sid)) = expected_user() else {
        return Err(deny("no user SID for the owner-only DACL"));
    };
    let args = icacls_args(dir, &sid).ok_or_else(|| deny("malformed user SID"))?;
    let ok = std::process::Command::new(ICACLS)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if ok { Ok(()) } else { Err(deny("cannot set the owner-only DACL")) }
}

#[cfg(not(any(unix, windows)))]
pub fn check_private_dir(dir: &Path) -> io::Result<()> {
    let _ = dir;
    Err(io::Error::new(io::ErrorKind::Unsupported, "no private directory check on this platform"))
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
    fn atomic_writes_use_a_fresh_temporary_file_each_time() {
        let t = tempfile::tempdir().unwrap();
        let w = t.path().join("locks.json");
        let (a, b) = (temp_sibling(&w).unwrap(), temp_sibling(&w).unwrap());
        assert_ne!(a, b, "two writes never share a temporary file");
        assert_eq!(a.parent(), Some(t.path()));
        let n = a.file_name().unwrap().to_str().unwrap();
        assert!(n.starts_with(".locks.json.") && n.ends_with(".tmp"), "{n}");
        assert!(n.contains(&format!(".{}.", std::process::id())), "{n}");
        // A stale file at the old fixed name is neither used nor removed.
        fs::write(t.path().join("locks.tmp"), b"stale").unwrap();
        // Many concurrent writers: every write lands whole, no temporary
        // file is left behind.
        let threads: Vec<_> = (0..8u8)
            .map(|i| {
                let w = w.clone();
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        write_private_atomic(&w, &[b'a' + i; 64]).unwrap();
                    }
                })
            })
            .collect();
        for th in threads {
            th.join().unwrap();
        }
        let got = fs::read(&w).unwrap();
        assert_eq!(got.len(), 64);
        assert!(got.iter().all(|c| *c == got[0]), "a write landed whole");
        let mut names: Vec<String> =
            fs::read_dir(t.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["locks.json", "locks.tmp"]);
        assert_eq!(fs::read(t.path().join("locks.tmp")).unwrap(), b"stale");
        // A failed write (the target is a directory) cleans up after itself.
        let d = t.path().join("dir.json");
        fs::create_dir(&d).unwrap();
        assert!(write_private_atomic(&d, b"x").is_err());
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 3);
    }

    #[test]
    fn layout_paths() {
        let l = Layout::new(PathBuf::from("/r"));
        assert_eq!(l.socket(), PathBuf::from("/r/run/walletd.sock"));
        assert_eq!(l.keystore(), PathBuf::from("/r/walletd/keystore.json"));
    }
}

#[cfg(test)]
mod acl_tests {
    use super::*;

    #[test]
    fn windows_private_dir_acl_is_owner_only() {
        let sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let a: Vec<String> = icacls_args(Path::new(r"C:\Users\u\AppData\Local\parnote"), sid)
            .unwrap()
            .into_iter()
            .map(|x| x.into_string().unwrap())
            .collect();
        assert_eq!(a[0], r"C:\Users\u\AppData\Local\parnote");
        assert_eq!(&a[1..4], ["/inheritance:r", "/grant:r", &format!("*{sid}:(OI)(CI)F")]);
        assert_eq!(a[4], "/remove:g");
        for w in BROAD_SIDS {
            assert!(a.contains(&format!("*{w}")), "{w}");
        }
        assert_eq!(a.last().map(String::as_str), Some("/q"));
        // A malformed SID never reaches icacls (no argument injection).
        assert!(icacls_args(Path::new("x"), "S-1-5-21 /grant *S-1-1-0:F").is_none());
        assert!(icacls_args(Path::new("x"), "").is_none());
        assert!(Path::new(ICACLS).is_absolute() || cfg!(not(windows)));
        assert!(ICACLS.starts_with(r"C:\Windows\System32\"));
    }
}
