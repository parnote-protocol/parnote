// SPDX-License-Identifier: AGPL-3.0-or-later
//! Secret and process hygiene (`CLI-01`):
//! - Process hardening on startup (`RLIMIT_CORE = 0`, Linux `PR_SET_DUMPABLE = 0`)
//! - Strict rejection of secret CLI flags and secret environment variables
//! - Approved secret input channels only: interactive TTY no-echo prompt,
//!   `--secret-file` (`0600`, owned by `geteuid()`, regular file, no symlink),
//!   `--secret-fd N`, or `--secret-stdin`
//! - Atomic exclusive secret file creation (`O_CREAT | O_EXCL | O_NOFOLLOW` `0600` + `fsync`)
//! - Advisory wallet directory `flock(LOCK_EX | LOCK_NB)` preventing concurrent WAL writers

use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        io::{AsRawFd, FromRawFd},
    },
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

use crate::output::{CliError, CliResult};

/// CLI flag prefixes strictly forbidden because command lines leak via `ps` and
/// `/proc/<pid>/cmdline`.
pub const FORBIDDEN_SECRET_CLI_FLAGS: &[&str] = &[
    "--seed",
    "--mnemonic",
    "--spend-key",
    "--private-key",
    "--secret",
    "--root-bytes",
    "--passphrase",
];

/// Environment variable names strictly forbidden because `/proc/<pid>/environ`
/// and shell exports leak secrets across child processes.
pub const FORBIDDEN_SECRET_ENV_VARS: &[&str] = &[
    "PARNOTE_SEED",
    "PARNOTE_MNEMONIC",
    "PARNOTE_SPEND_KEY",
    "PARNOTE_PRIVATE_KEY",
    "PARNOTE_SECRET",
    "PARNOTE_ROOT_BYTES",
    "PARNOTE_PASSPHRASE",
];

/// Hard cap on secret material read into pre-allocated zeroizing buffers so
/// `Vec`/`String` growth can never leave unwiped heap copies (`C-05`).
pub const MAX_SECRET_BYTES: usize = 4096;

fn read_capped_secret_zeroizing(
    mut reader: impl Read,
    label: &str,
) -> CliResult<Zeroizing<String>> {
    let mut raw = Zeroizing::new(Vec::with_capacity(MAX_SECRET_BYTES));
    let mut chunk = Zeroizing::new([0u8; 256]);
    loop {
        let n = reader.read(&mut chunk[..]).map_err(|e| {
            CliError::usage(
                "SECRET_READ_FAILED",
                format!("failed to read secret from {label}: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_SECRET_BYTES {
            return Err(CliError::usage(
                "SECRET_TOO_LARGE",
                format!("secret from {label} exceeds {MAX_SECRET_BYTES}-byte safety cap"),
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let text = std::str::from_utf8(raw.as_slice()).map_err(|_| {
        CliError::usage(
            "SECRET_INVALID_UTF8",
            format!("secret from {label} is not valid UTF-8"),
        )
    })?;
    let trimmed_slice = text.trim();
    if trimmed_slice.is_empty() {
        return Err(CliError::usage(
            "EMPTY_SECRET",
            format!("secret from {label} must not be empty"),
        ));
    }
    let mut out = Zeroizing::new(String::with_capacity(trimmed_slice.len()));
    out.push_str(trimmed_slice);
    Ok(out)
}
/// Verified outcome of [`harden_process`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessHardeningReport {
    pub rlimit_core_cur: u64,
    pub rlimit_core_max: u64,
    pub dumpable: i32,
}

/// Disables core dumps (`RLIMIT_CORE = 0`) and Linux `PR_SET_DUMPABLE = 0`
/// immediately at startup before touching any wallet secret.
pub fn harden_process() -> CliResult<ProcessHardeningReport> {
    let lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid stack-allocated `libc::rlimit` struct.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) };
    if rc != 0 {
        return Err(CliError::safety_veto(
            "HARDEN_RLIMIT_CORE_FAILED",
            format!(
                "setrlimit(RLIMIT_CORE, 0) failed: {}",
                io::Error::last_os_error()
            ),
        ));
    }

    let mut cur_lim = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: `cur_lim` is a valid mutable stack-allocated `libc::rlimit`.
    let grc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut cur_lim) };
    if grc != 0 || cur_lim.rlim_cur != 0 || cur_lim.rlim_max != 0 {
        return Err(CliError::safety_veto(
            "HARDEN_RLIMIT_CORE_VERIFY_FAILED",
            "RLIMIT_CORE could not be verified as 0",
        ));
    }

    #[cfg(target_os = "linux")]
    let dumpable = {
        // SAFETY: `PR_SET_DUMPABLE` with value `0` takes no pointer arguments.
        let prc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if prc != 0 {
            return Err(CliError::safety_veto(
                "HARDEN_DUMPABLE_FAILED",
                format!(
                    "prctl(PR_SET_DUMPABLE, 0) failed: {}",
                    io::Error::last_os_error()
                ),
            ));
        }
        // SAFETY: `PR_GET_DUMPABLE` takes no pointer arguments.
        let got = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        if got != 0 {
            return Err(CliError::safety_veto(
                "HARDEN_DUMPABLE_VERIFY_FAILED",
                format!("PR_GET_DUMPABLE returned {got}, expected 0"),
            ));
        }
        got
    };

    #[cfg(not(target_os = "linux"))]
    let dumpable = 0;

    Ok(ProcessHardeningReport {
        rlimit_core_cur: cur_lim.rlim_cur,
        rlimit_core_max: cur_lim.rlim_max,
        dumpable,
    })
}

/// Rejects any forbidden secret CLI flag (such as `--seed`, `--mnemonic`,
/// `--spend-key`, `--private-key`, `--secret`, `--root-bytes`, `--passphrase`)
/// before argument parsing. Allows approved channels (`--secret-file`,
/// `--secret-fd`, `--secret-stdin`, `--reveal-secret`, `--out-secret-file`).
pub fn reject_forbidden_cli_args<I, S>(args: I) -> CliResult<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    for raw in args {
        let s = raw.as_ref().to_string_lossy();
        let flag = s.split('=').next().unwrap_or("");
        if FORBIDDEN_SECRET_CLI_FLAGS.contains(&flag) {
            return Err(CliError::usage(
                "FORBIDDEN_SECRET_CLI_FLAG",
                format!(
                    "passing secrets via CLI flag '{flag}' is forbidden; use --secret-file PATH, --secret-fd N, --secret-stdin, or an interactive TTY prompt"
                ),
            ));
        }
    }
    Ok(())
}

/// Rejects any forbidden secret environment variable from the provided env map.
pub fn reject_forbidden_env_vars<I, K, V>(vars: I) -> CliResult<()>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    for (k, _v) in vars {
        let name = k.as_ref().to_string_lossy();
        if FORBIDDEN_SECRET_ENV_VARS.contains(&name.as_ref()) {
            return Err(CliError::usage(
                "FORBIDDEN_SECRET_ENV_VAR",
                format!(
                    "passing secrets via environment variable '{name}' is forbidden; unset it and use --secret-file PATH, --secret-fd N, --secret-stdin, or an interactive TTY prompt"
                ),
            ));
        }
    }
    Ok(())
}

/// Approved secret input channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretSource {
    File(PathBuf),
    Fd(i32),
    Stdin,
    InteractiveTty,
}

impl SecretSource {
    /// Selects exactly one approved secret input channel from CLI flags.
    pub fn from_flags(
        secret_file: Option<PathBuf>,
        secret_fd: Option<i32>,
        secret_stdin: bool,
    ) -> CliResult<Self> {
        let count = usize::from(secret_file.is_some())
            + usize::from(secret_fd.is_some())
            + usize::from(secret_stdin);
        if count > 1 {
            return Err(CliError::usage(
                "AMBIGUOUS_SECRET_SOURCE",
                "specify at most one of --secret-file, --secret-fd, or --secret-stdin",
            ));
        }
        if let Some(p) = secret_file {
            return Ok(SecretSource::File(p));
        }
        if let Some(fd) = secret_fd {
            if fd < 0 {
                return Err(CliError::usage(
                    "INVALID_SECRET_FD",
                    "--secret-fd must be a non-negative file descriptor",
                ));
            }
            return Ok(SecretSource::Fd(fd));
        }
        if secret_stdin {
            return Ok(SecretSource::Stdin);
        }
        Ok(SecretSource::InteractiveTty)
    }

    /// Loads and trims the secret into a [`Zeroizing<String>`].
    pub fn read_secret(&self, prompt: &str) -> CliResult<Zeroizing<String>> {
        match self {
            SecretSource::File(path) => read_secret_file_strict(path),
            SecretSource::Fd(fd) => read_secret_from_fd(*fd),
            SecretSource::Stdin => read_secret_from_stdin(),
            SecretSource::InteractiveTty => read_secret_from_tty_no_echo(prompt),
        }
    }
}

/// Strictly validates and reads `--secret-file PATH`:
/// - `O_NOFOLLOW` rejects symlinks without TOCTOU races
/// - Must be a regular file (`S_ISREG`)
/// - Owner UID must match current effective UID (`geteuid()`)
/// - Mode bits must be strictly `0600` (`mode & 0o777 == 0o600`)
pub fn read_secret_file_strict(path: &Path) -> CliResult<Zeroizing<String>> {
    // Reject symlinks upfront with lstat as well as O_NOFOLLOW on open.
    let lmeta = std::fs::symlink_metadata(path).map_err(|e| {
        CliError::usage(
            "SECRET_FILE_UNREADABLE",
            format!("cannot stat secret file {}: {e}", path.display()),
        )
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(CliError::safety_veto(
            "SECRET_FILE_SYMLINK_REJECTED",
            format!("secret file {} must not be a symlink", path.display()),
        ));
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            CliError::safety_veto(
                "SECRET_FILE_OPEN_FAILED",
                format!("failed to open secret file {}: {e}", path.display()),
            )
        })?;

    let meta = file.metadata().map_err(|e| {
        CliError::safety_veto(
            "SECRET_FILE_FSTAT_FAILED",
            format!("failed to fstat secret file {}: {e}", path.display()),
        )
    })?;

    if !meta.file_type().is_file() {
        return Err(CliError::safety_veto(
            "SECRET_FILE_NOT_REGULAR",
            format!("secret file {} must be a regular file", path.display()),
        ));
    }

    // SAFETY: `geteuid()` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(CliError::safety_veto(
            "SECRET_FILE_BAD_OWNER",
            format!(
                "secret file {} owner uid {} does not match current euid {}",
                path.display(),
                meta.uid(),
                euid
            ),
        ));
    }

    let perms = meta.mode() & 0o777;
    if perms != 0o600 {
        return Err(CliError::safety_veto(
            "SECRET_FILE_BAD_PERMS",
            format!(
                "secret file {} has mode {:04o}, strictly required 0600",
                path.display(),
                perms
            ),
        ));
    }

    read_capped_secret_zeroizing(file, &path.display().to_string())
}

/// Reads a secret from an inherited file descriptor (`--secret-fd N`), dup-ing
/// the descriptor so the caller's fd ownership stays clean.
pub fn read_secret_from_fd(fd: i32) -> CliResult<Zeroizing<String>> {
    // SAFETY: `dup` checks fd validity and returns a new owned fd or -1.
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        return Err(CliError::usage(
            "INVALID_SECRET_FD",
            format!(
                "failed to dup --secret-fd {fd}: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: `dup_fd` is a freshly duplicated valid file descriptor owned by us.
    let file = unsafe { File::from_raw_fd(dup_fd) };
    read_capped_secret_zeroizing(file, &format!("--secret-fd {fd}"))
}

/// Reads a secret from stdin (`--secret-stdin`).
pub fn read_secret_from_stdin() -> CliResult<Zeroizing<String>> {
    read_capped_secret_zeroizing(io::stdin(), "stdin")
}

/// RAII guard restoring terminal flags when no-echo prompt exits or errors.
struct TermiosGuard {
    fd: i32,
    orig: libc::termios,
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        // SAFETY: `orig` was populated by `tcgetattr(fd)`.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

/// Prompts for a secret on an interactive TTY with terminal echo disabled.
pub fn read_secret_from_tty_no_echo(prompt: &str) -> CliResult<Zeroizing<String>> {
    let stdin_fd = io::stdin().as_raw_fd();
    // SAFETY: `isatty` is safe on any integer fd.
    if unsafe { libc::isatty(stdin_fd) } == 0 {
        return Err(CliError::usage(
            "TTY_REQUIRED_FOR_PROMPT",
            "no secret source given and stdin is not a TTY; pass --secret-file, --secret-fd, or --secret-stdin",
        ));
    }
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `orig` is properly aligned and allocated on stack.
    if unsafe { libc::tcgetattr(stdin_fd, &mut orig) } != 0 {
        return Err(CliError::safety_veto(
            "TTY_TCGETATTR_FAILED",
            format!("tcgetattr failed: {}", io::Error::last_os_error()),
        ));
    }
    let _guard = TermiosGuard { fd: stdin_fd, orig };
    let mut no_echo = orig;
    no_echo.c_lflag &= !libc::ECHO;
    // SAFETY: `no_echo` is derived from valid `orig`.
    if unsafe { libc::tcsetattr(stdin_fd, libc::TCSANOW, &no_echo) } != 0 {
        return Err(CliError::safety_veto(
            "TTY_NO_ECHO_FAILED",
            format!("tcsetattr(~ECHO) failed: {}", io::Error::last_os_error()),
        ));
    }

    let mut stderr = io::stderr();
    let _ = write!(stderr, "{prompt}");
    let _ = stderr.flush();
    // Pre-allocated capped Zeroizing buffer prevents unwiped heap reallocations (`C-05`).
    let mut raw = Zeroizing::new(Vec::with_capacity(MAX_SECRET_BYTES));
    let mut byte = [0u8; 1];
    let mut stdin = io::stdin();
    loop {
        let n = stdin.read(&mut byte).map_err(|e| {
            CliError::usage(
                "TTY_READ_FAILED",
                format!("failed reading secret from TTY: {e}"),
            )
        })?;
        if n == 0 || byte[0] == b'\n' {
            break;
        }
        if raw.len() >= MAX_SECRET_BYTES {
            return Err(CliError::usage(
                "SECRET_TOO_LARGE",
                "TTY secret exceeds 4096-byte safety cap",
            ));
        }
        raw.push(byte[0]);
    }
    let _ = writeln!(stderr);
    let text = std::str::from_utf8(raw.as_slice())
        .map_err(|_| CliError::usage("SECRET_INVALID_UTF8", "TTY secret is not valid UTF-8"))?;
    let trimmed_slice = text.trim();
    if trimmed_slice.is_empty() {
        return Err(CliError::usage("EMPTY_SECRET", "empty secret entered"));
    }
    let mut trimmed = Zeroizing::new(String::with_capacity(trimmed_slice.len()));
    trimmed.push_str(trimmed_slice);
    Ok(trimmed)
}

/// Atomically creates a brand-new secret file using
/// `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600`, writes the
/// secret, and `fsync`s both file and parent directory. Refuses to overwrite
/// existing files or follow symlinks.
pub fn write_secret_file_exclusive(path: &Path, secret: &[u8]) -> CliResult<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            CliError::safety_veto(
                "SECRET_FILE_CREATE_FAILED",
                format!(
                    "refused to create secret file {} exclusively (0600): {e}",
                    path.display()
                ),
            )
        })?;
    file.write_all(secret).map_err(|e| {
        CliError::safety_veto(
            "SECRET_FILE_WRITE_FAILED",
            format!("failed writing secret file {}: {e}", path.display()),
        )
    })?;
    file.sync_all().map_err(|e| {
        CliError::safety_veto(
            "SECRET_FILE_FSYNC_FAILED",
            format!("failed fsyncing secret file {}: {e}", path.display()),
        )
    })?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Advisory OS `flock` guard preventing concurrent CLI/recovery writers on the
/// same wallet directory.
#[derive(Debug)]
pub struct WalletDirLock {
    _file: File,
    lock_path: PathBuf,
}

impl WalletDirLock {
    pub fn acquire(wallet_dir: &Path) -> CliResult<Self> {
        // C-04: create wallet directory strictly with mode 0700 and verify owner + permissions!
        let mut db = std::fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(wallet_dir).map_err(|e| {
            CliError::safety_veto(
                "WALLET_DIR_CREATE_FAILED",
                format!("cannot create wallet dir {}: {e}", wallet_dir.display()),
            )
        })?;
        let dir_meta = std::fs::symlink_metadata(wallet_dir).map_err(|e| {
            CliError::safety_veto(
                "WALLET_DIR_STAT_FAILED",
                format!("cannot stat wallet dir {}: {e}", wallet_dir.display()),
            )
        })?;
        if !dir_meta.file_type().is_dir() {
            return Err(CliError::safety_veto(
                "WALLET_DIR_NOT_DIR",
                format!(
                    "wallet dir {} must be a real directory (not a symlink)",
                    wallet_dir.display()
                ),
            ));
        }
        // SAFETY: `geteuid()` has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if dir_meta.uid() != euid {
            return Err(CliError::safety_veto(
                "WALLET_DIR_BAD_OWNER",
                format!(
                    "wallet dir {} owner uid {} does not match current euid {}",
                    wallet_dir.display(),
                    dir_meta.uid(),
                    euid
                ),
            ));
        }
        let dir_perms = dir_meta.mode() & 0o777;
        if dir_perms & 0o077 != 0 {
            return Err(CliError::safety_veto(
                "WALLET_DIR_BAD_PERMS",
                format!(
                    "wallet dir {} has insecure mode {:04o}; expected 0700 (no group/other access)",
                    wallet_dir.display(),
                    dir_perms
                ),
            ));
        }
        let lock_path = wallet_dir.join(".parnote-wallet.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|e| {
                CliError::safety_veto(
                    "WALLET_LOCK_OPEN_FAILED",
                    format!("cannot open wallet lock {}: {e}", lock_path.display()),
                )
            })?;
        // SAFETY: `file.as_raw_fd()` is a live open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(CliError::safety_veto(
                "WALLET_DIR_LOCKED",
                format!(
                    "wallet directory {} is already locked by another parnote process",
                    wallet_dir.display()
                ),
            ));
        }
        Ok(Self {
            _file: file,
            lock_path,
        })
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for WalletDirLock {
    fn drop(&mut self) {
        // Explicitly release the flock on the underlying open file description
        // before closing so any concurrent fork()-before-exec() cannot keep the
        // advisory lock held past WalletDirLock drop.
        // SAFETY: `self._file.as_raw_fd()` is a live open file descriptor.
        let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Returns true iff stdout is currently attached to an interactive TTY.
pub fn stdout_is_tty() -> bool {
    // SAFETY: `STDOUT_FILENO` is a standard POSIX file descriptor.
    unsafe { libc::isatty(libc::STDOUT_FILENO) != 0 }
}

/// Returns true iff stdin is currently attached to an interactive TTY.
pub fn stdin_is_tty() -> bool {
    // SAFETY: `STDIN_FILENO` is a standard POSIX file descriptor.
    unsafe { libc::isatty(libc::STDIN_FILENO) != 0 }
}

/// Helper to check whether a path string contains embedded NUL bytes (defensive).
pub fn is_valid_path_os(p: &Path) -> bool {
    !p.as_os_str().as_bytes().contains(&0)
}
