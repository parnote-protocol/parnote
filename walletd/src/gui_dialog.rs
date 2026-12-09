// SPDX-License-Identifier: AGPL-3.0-or-later
//! The Linux desktop dialog of `parnote-walletd confirm` (the hook dialog
//! program), with a clean fall back to the terminal prompt.
//!
//! When `$DISPLAY` or `$WAYLAND_DISPLAY` is set, the dialog program is taken
//! only from a fixed absolute system path ([`SYSTEM_DIALOGS`]:
//! `/usr/bin/zenity`, then `/usr/bin/kdialog`), never from `$PATH`, and only
//! if it is a regular file owned by root (`uid 0`) that neither its group
//! nor others can write (`mode & 0o022 == 0`), in a directory with the same
//! properties ([`trusted_system_binary`]). A same-user attacker who drops a
//! fake `~/.local/bin/zenity` is therefore never run. The dialog runs with
//! `PATH=/usr/bin:/bin`, in a process group of its own, bounded by the
//! intent's remaining lifetime ([`crate::child`]):
//!
//! - `zenity`: a `--text-info` window shows the exact summary and fee lines
//!   as plain text (read from stdin, so no markup is ever interpreted; never
//!   the `summary_digest`, from which the code derives); then an `--entry` window asks for the code (its fixed
//!   label is Pango-escaped).
//! - `kdialog`: one `--inputbox` with the same text and the code entry.
//!
//! The `confirm_code` is never shown in the dialog, and the hook process
//! never has it (`Razzer R2 P4`): the user must type the code Parnote Studio
//! displays, which binds the approval to what Studio shows. One run collects
//! one [`Entry`]; walletd compares it with the code in constant time and runs
//! the hook again with the next `attempt` after a mismatch (up to three
//! tries). Cancel denies. A dialog that cannot be started
//! or exits abnormally falls back to the terminal. The remaining intent
//! lifetime is enforced: a dialog still open at the deadline, or when the
//! hook is told to give up (its stdin closes on `swap.cancel`), is killed
//! with its process group.
//!
//! macOS and Windows have one native dialog each, again from a fixed system
//! path only ([`MACOS_DIALOG`], [`WINDOWS_DIALOG`]), and need no display
//! variable (a desktop session is assumed; without one the dialog fails and
//! the terminal is asked):
//!
//! - macOS: `/usr/bin/osascript` (root-owned, checked like the Linux dialogs)
//!   runs a fixed AppleScript `display dialog` with a text entry. The summary
//!   and title are passed as `argv` data, never as script text, so nothing
//!   in them is ever interpreted. Deny (the cancel button) exits `1`.
//! - Windows: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
//!   (`-NoProfile -NonInteractive`) runs a fixed Windows Forms dialog
//!   ([`WINDOWS_SCRIPT`], passed with `-EncodedCommand`); the summary and
//!   title reach it through the environment (`PARNOTE_CONFIRM_TEXT`,
//!   `PARNOTE_CONFIRM_TITLE`), never through the script. Deny exits `1`.
//!
//! Both show the summary and ask for the code in one dialog (like
//! `kdialog`), never show the `confirm_code`, and are killed with their
//! process tree at the deadline or on `swap.cancel`.
//!
//! This module only produces an [`Entry`] inside the hook child process.
//! It cannot create an `OobGesture`: only [`crate::confirmer`] can.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use crate::child::{self, ChildEnd, Input};
use crate::confirmer::{Entry, HookPrompt, summary_text};

/// Window title of every dialog.
pub const TITLE: &str = "parnote-walletd: confirm a spend";

/// The only dialog programs walletd runs, in order of preference.
pub const SYSTEM_DIALOGS: [(DialogKind, &str); 2] =
    [(DialogKind::Zenity, "/usr/bin/zenity"), (DialogKind::Kdialog, "/usr/bin/kdialog")];

/// The macOS dialog program.
pub const MACOS_DIALOG: &str = "/usr/bin/osascript";

/// The Windows dialog program.
pub const WINDOWS_DIALOG: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

/// `PATH` of a dialog's environment.
#[cfg(not(windows))]
const DIALOG_PATH: &str = "/usr/bin:/bin";
#[cfg(windows)]
const DIALOG_PATH: &str = r"C:\Windows\System32";

/// The only variables of walletd's environment a Windows PowerShell dialog
/// inherits (matched case-insensitively, as Windows does): what PowerShell
/// and Windows Forms need to start. Everything else is cleared, so
/// `PSModulePath`, `COR_ENABLE_PROFILING` / `COR_PROFILER*`,
/// `DOTNET_STARTUP_HOOKS` and the like cannot load code into the dialog
/// that asks for the spend confirmation.
pub const POWERSHELL_ENV_ALLOW: [&str; 7] =
    ["SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA"];

/// The allowlisted part of `vars` ([`POWERSHELL_ENV_ALLOW`]).
pub fn powershell_env(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    vars.into_iter()
        .filter(|(k, _)| k.to_str().is_some_and(|k| POWERSHELL_ENV_ALLOW.iter().any(|a| a.eq_ignore_ascii_case(k))))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogKind {
    Zenity,
    Kdialog,
    /// macOS `osascript` (`display dialog` with a text entry).
    Osascript,
    /// Windows PowerShell with a Windows Forms dialog.
    PowerShell,
}

/// The dialog programs of this platform, in order of preference.
pub fn platform_dialogs() -> &'static [(DialogKind, &'static str)] {
    if cfg!(target_os = "macos") {
        &[(DialogKind::Osascript, MACOS_DIALOG)]
    } else if cfg!(windows) {
        &[(DialogKind::PowerShell, WINDOWS_DIALOG)]
    } else {
        &SYSTEM_DIALOGS
    }
}

/// A dialog program to run: `program prefix... args...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogProgram {
    pub kind: DialogKind,
    pub program: PathBuf,
    /// Arguments before the dialog's own (tests run scripts through `/bin/sh`).
    pub prefix: Vec<String>,
}

/// What the desktop dialog collected for one attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiResult {
    Entry(Entry),
    /// The dialog could not be used; ask on the terminal instead.
    Fallback(&'static str),
}

fn set(v: Option<&OsStr>) -> bool {
    v.is_some_and(|s| !s.is_empty())
}

/// Owned by root and writable by nobody else.
#[cfg(unix)]
fn root_only(md: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    md.uid() == 0 && md.mode() & 0o022 == 0
}

/// Whether `p` may be run as a confirmer dialog: an absolute path whose
/// canonical target is a regular, executable file owned by root and not
/// group- or world-writable, in a directory with the same ownership and
/// mode. Any doubt (missing, unreadable, a relative path) is `false`.
#[cfg(unix)]
pub fn trusted_system_binary(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if !p.is_absolute() {
        return false;
    }
    let Ok(real) = std::fs::canonicalize(p) else {
        return false;
    };
    let Ok(md) = std::fs::metadata(&real) else {
        return false;
    };
    if !md.is_file() || md.permissions().mode() & 0o111 == 0 || !root_only(&md) {
        return false;
    }
    match real.parent().map(std::fs::metadata) {
        Some(Ok(d)) => d.is_dir() && root_only(&d),
        _ => false,
    }
}

/// Windows: an absolute path inside `C:\Windows\System32` (compared without
/// case) to an existing regular file. The system directory is writable only
/// by `TrustedInstaller` and administrators.
#[cfg(windows)]
pub fn trusted_system_binary(p: &Path) -> bool {
    let Ok(real) = std::fs::canonicalize(p) else {
        return false;
    };
    let s = real.to_string_lossy().to_ascii_lowercase();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    s.starts_with(r"c:\windows\system32\") && std::fs::metadata(&real).is_ok_and(|m| m.is_file())
}

#[cfg(not(any(unix, windows)))]
pub fn trusted_system_binary(_p: &Path) -> bool {
    false
}

/// Picks the dialog: none without a display; else the first of
/// `candidates` that passes `trusted`. `$PATH` plays no part.
pub fn pick_dialog_from(
    display: Option<&OsStr>,
    wayland: Option<&OsStr>,
    candidates: &[(DialogKind, &str)],
    trusted: impl Fn(&Path) -> bool,
) -> Option<DialogProgram> {
    if !set(display) && !set(wayland) {
        return None;
    }
    candidates.iter().find(|(_, p)| trusted(Path::new(p))).map(|(kind, p)| DialogProgram {
        kind: *kind,
        program: PathBuf::from(p),
        prefix: vec![],
    })
}

/// [`pick_dialog_from`] over [`SYSTEM_DIALOGS`] and this process's display
/// variables.
pub fn pick_from_env() -> Option<DialogProgram> {
    #[cfg(debug_assertions)]
    if let Some(d) = test_dialog() {
        return Some(d);
    }
    if cfg!(any(target_os = "macos", windows)) {
        // A desktop session has no display variable to look at.
        return pick_dialog_from(Some(OsStr::new("desktop")), None, platform_dialogs(), trusted_system_binary);
    }
    pick_dialog_from(
        std::env::var_os("DISPLAY").as_deref(),
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        platform_dialogs(),
        trusted_system_binary,
    )
}

/// Debug builds only (compiled out of release builds): a fake `zenity`
/// script, run through `/bin/sh`, named by `PARNOTE_WALLETD_TEST_DIALOG`,
/// so integration tests can drive `hook_main` end to end.
#[cfg(debug_assertions)]
fn test_dialog() -> Option<DialogProgram> {
    let s = std::env::var_os("PARNOTE_WALLETD_TEST_DIALOG")?;
    Some(DialogProgram {
        kind: DialogKind::Zenity,
        program: PathBuf::from("/bin/sh"),
        prefix: vec![s.to_string_lossy().into_owned()],
    })
}

/// Escapes text for a Pango markup label.
pub fn pango_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c => o.push(c),
        }
    }
    o
}

/// Keeps Qt from treating a label as rich text (it looks for tags).
fn qt_plain(s: &str) -> String {
    s.replace('<', "(").replace('>', ")")
}

/// The code entry's label. It never contains the code itself.
pub const ASK: &str = "Type the 6-digit confirm code shown in Parnote Studio to approve. Cancel denies.";

fn note(attempt: u32) -> &'static str {
    if attempt == 0 { "" } else { "The code does not match. " }
}

/// `zenity --text-info` (summary on stdin, plain text).
pub fn zenity_summary_args() -> Vec<String> {
    ["--text-info", "--title", TITLE, "--width", "760", "--height", "600"].map(String::from).to_vec()
}

/// `zenity --entry` for the code.
pub fn zenity_entry_args(attempt: u32) -> Vec<String> {
    let text = pango_escape(&format!("{}{ASK}", note(attempt)));
    ["--entry", "--title", TITLE, "--text"].iter().map(|s| (*s).to_owned()).chain([text]).collect()
}

/// `kdialog --inputbox` with the summary and the code entry.
pub fn kdialog_args(summary: &str, attempt: u32) -> Vec<String> {
    let text = qt_plain(&format!("{summary}\n{}{ASK}", note(attempt)));
    vec!["--title".into(), TITLE.into(), "--inputbox".into(), text]
}

/// `osascript` arguments: a fixed script, the text and title as `argv`.
pub fn osascript_args(summary: &str, attempt: u32) -> Vec<String> {
    let text = format!("{summary}\n{}{ASK}", note(attempt));
    [
        "-e",
        "on run argv",
        "-e",
        "display dialog (item 1 of argv) with title (item 2 of argv) default answer \"\" \
         buttons {\"Deny\", \"Approve\"} default button \"Approve\" cancel button \"Deny\" with icon caution",
        "-e",
        "return text returned of result",
        "-e",
        "end run",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .chain([text, TITLE.to_owned()])
    .collect()
}

/// The Windows dialog: the summary (read only), the code entry, Approve and
/// Deny. The text and title come from the environment, never from here.
pub const WINDOWS_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$f = New-Object System.Windows.Forms.Form
$f.Text = $env:PARNOTE_CONFIRM_TITLE
$f.ClientSize = New-Object System.Drawing.Size(760, 560)
$f.StartPosition = 'CenterScreen'
$f.TopMost = $true
$f.FormBorderStyle = 'FixedDialog'
$f.MaximizeBox = $false
$f.MinimizeBox = $false
$t = New-Object System.Windows.Forms.TextBox
$t.Multiline = $true
$t.ReadOnly = $true
$t.ScrollBars = 'Vertical'
$t.Font = New-Object System.Drawing.Font('Consolas', 10)
$t.SetBounds(10, 10, 740, 450)
$t.Text = ($env:PARNOTE_CONFIRM_TEXT -replace "`r?`n", "`r`n")
$c = New-Object System.Windows.Forms.TextBox
$c.SetBounds(10, 475, 200, 24)
$c.MaxLength = 6
$ok = New-Object System.Windows.Forms.Button
$ok.Text = 'Approve'
$ok.SetBounds(560, 515, 90, 30)
$ok.DialogResult = [System.Windows.Forms.DialogResult]::OK
$no = New-Object System.Windows.Forms.Button
$no.Text = 'Deny'
$no.SetBounds(660, 515, 90, 30)
$no.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$f.Controls.AddRange(@($t, $c, $ok, $no))
$f.AcceptButton = $ok
$f.CancelButton = $no
$f.Add_Shown({ $c.Focus() })
if ($f.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { exit 1 }
[Console]::Out.WriteLine($c.Text.Trim())
exit 0
"#;

/// Standard base64 (RFC 4648, padded).
fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n =
            (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        o.push(A[(n >> 18) as usize & 63] as char);
        o.push(A[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 { A[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if c.len() > 2 { A[n as usize & 63] as char } else { '=' });
    }
    o
}

/// `powershell.exe` arguments: the fixed script as `-EncodedCommand`
/// (base64 of its UTF-16LE text).
pub fn powershell_args() -> Vec<String> {
    let utf16: Vec<u8> = WINDOWS_SCRIPT.encode_utf16().flat_map(u16::to_le_bytes).collect();
    ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"]
        .iter()
        .map(|s| (*s).to_owned())
        .chain([base64(&utf16)])
        .collect()
}

/// The text the Windows dialog shows for `attempt`.
pub fn powershell_text(summary: &str, attempt: u32) -> String {
    format!("{summary}\n{}{ASK}", note(attempt))
}

fn run(d: &DialogProgram, args: &[String], stdin: Option<&str>, deadline: Instant, abort: &AtomicBool) -> ChildEnd {
    run_env(d, args, &[], stdin, deadline, abort)
}

fn run_env(
    d: &DialogProgram,
    args: &[String],
    env: &[(&str, &str)],
    stdin: Option<&str>,
    deadline: Instant,
    abort: &AtomicBool,
) -> ChildEnd {
    let mut cmd = Command::new(&d.program);
    cmd.args(&d.prefix).args(args);
    if d.kind == DialogKind::PowerShell {
        // A minimal environment (see `POWERSHELL_ENV_ALLOW`).
        cmd.env_clear().envs(powershell_env(std::env::vars_os()));
    }
    cmd.env("PATH", DIALOG_PATH);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let input = match stdin {
        Some(t) => Input::Bytes(t.as_bytes()),
        None => Input::Null,
    };
    child::run(cmd, input, deadline, abort)
}

/// Shows attempt `p.attempt` of the prompt and returns what the user
/// entered, or asks for the terminal fall back. The summary window of
/// `zenity` is shown on attempt `0` only. `abort` ends the dialog at once
/// (the entry is `timeout`). The code is never compared here.
pub fn run_dialog(d: &DialogProgram, p: &HookPrompt, within: Duration, abort: &AtomicBool) -> GuiResult {
    let deadline = Instant::now() + within;
    let summary = summary_text(p);
    if d.kind == DialogKind::Zenity && p.attempt == 0 {
        match run(d, &zenity_summary_args(), Some(&summary), deadline, abort) {
            ChildEnd::Exited { code: Some(0), .. } => {}
            ChildEnd::Exited { code: Some(1), .. } => return GuiResult::Entry(Entry::Deny),
            ChildEnd::TimedOut | ChildEnd::Aborted => return GuiResult::Entry(Entry::Timeout),
            ChildEnd::Exited { .. } => return GuiResult::Fallback("dialog_exit_status"),
            ChildEnd::SpawnFailed => return GuiResult::Fallback("dialog_spawn_failed"),
        }
    }
    let attempt = p.attempt;
    let text = powershell_text(&summary, attempt);
    let (args, env) = match d.kind {
        DialogKind::Zenity => (zenity_entry_args(attempt), vec![]),
        DialogKind::Kdialog => (kdialog_args(&summary, attempt), vec![]),
        DialogKind::Osascript => (osascript_args(&summary, attempt), vec![]),
        DialogKind::PowerShell => {
            (powershell_args(), vec![("PARNOTE_CONFIRM_TEXT", text.as_str()), ("PARNOTE_CONFIRM_TITLE", TITLE)])
        }
    };
    match run_env(d, &args, &env, None, deadline, abort) {
        ChildEnd::Exited { code: Some(0), line } => GuiResult::Entry(Entry::typed(&line)),
        ChildEnd::Exited { code: Some(1), .. } => GuiResult::Entry(Entry::Deny),
        ChildEnd::TimedOut | ChildEnd::Aborted => GuiResult::Entry(Entry::Timeout),
        ChildEnd::Exited { .. } => GuiResult::Fallback("dialog_exit_status"),
        ChildEnd::SpawnFailed => GuiResult::Fallback("dialog_spawn_failed"),
    }
}

#[cfg(test)]
mod native_tests {
    use super::*;

    fn unbase64(s: &str) -> Vec<u8> {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut bits = 0u32;
        let mut n = 0;
        let mut out = Vec::new();
        for c in s.bytes().filter(|c| *c != b'=') {
            bits = (bits << 6) | A.iter().position(|a| *a == c).unwrap() as u32;
            n += 6;
            if n >= 8 {
                n -= 8;
                out.push((bits >> n) as u8);
            }
        }
        out
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (i, o) in
            [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("foobar", "Zm9vYmFy")]
        {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn native_dialogs_are_fixed_system_paths_and_never_carry_the_code() {
        assert_eq!(MACOS_DIALOG, "/usr/bin/osascript");
        assert!(WINDOWS_DIALOG.starts_with(r"C:\Windows\System32\"));
        if !cfg!(any(target_os = "macos", windows)) {
            assert_eq!(platform_dialogs(), &SYSTEM_DIALOGS);
        }
        let summary = "You lock 1010000000 lamports\nsummary_digest cdcd";
        // osascript: the script is fixed; the text and title are the last two
        // arguments, data for `argv`, never script text.
        let a = osascript_args(summary, 1);
        assert_eq!(&a[..2], &["-e", "on run argv"]);
        assert!(a[3].starts_with("display dialog (item 1 of argv) with title (item 2 of argv)"));
        assert!(a[3].contains("cancel button \"Deny\""));
        let n = a.len();
        assert_eq!(a[n - 1], TITLE);
        assert!(a[n - 2].starts_with(summary) && a[n - 2].contains("The code does not match. Type the 6-digit"));
        assert!(a[..n - 2].iter().all(|x| !x.contains("1010000000")), "summary data never enters the script");
        assert!(!a.concat().contains("042917"));
        // PowerShell: the encoded command is exactly the fixed script.
        let p = powershell_args();
        assert_eq!(
            &p[..6],
            &["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"]
        );
        let bytes = unbase64(&p[6]);
        let utf16: Vec<u16> = bytes.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(String::from_utf16(&utf16).unwrap(), WINDOWS_SCRIPT);
        assert!(WINDOWS_SCRIPT.contains("$env:PARNOTE_CONFIRM_TEXT") && WINDOWS_SCRIPT.contains("exit 1"));
        let t = powershell_text(summary, 0);
        assert!(t.starts_with(summary) && t.ends_with(ASK) && !t.contains("042917"));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;

    /// The hook-side prompt: it has no `confirm_code`. The fake dialogs below
    /// play a user who types `042917` and fail if it ever appears in their
    /// arguments, stdin or environment.
    fn prompt() -> HookPrompt {
        HookPrompt {
            intent_id: "ab".repeat(16),
            summary: json!({
                "pair": "zephyr:ZPH",
                "amount_in": "1000000000",
                "taker_role": "alice",
                "payout_lamports": "1000000000",
                "deployer_fee_bps": 50,
                "deployer_fee_lamports": "5000000",
                "claim_stipend_lamports": "5000000",
                "vault_required_lamports": "1010000000",
                "taker_sol_debit_lamports": "1010000000",
                "taker_sol_credit_lamports": "0",
            }),
            attempt: 0,
            expires_at_ms: 1,
        }
    }

    fn retry_prompt() -> HookPrompt {
        HookPrompt { attempt: 1, ..prompt() }
    }

    fn code(c: &str) -> GuiResult {
        GuiResult::Entry(Entry::Code(c.into()))
    }

    fn exe(dir: &Path, name: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn root() -> bool {
        nix::unistd::geteuid().as_raw() == 0
    }

    #[test]
    fn dialog_selection_never_uses_path() {
        let d = Some(OsStr::new(":0"));
        let all = |_: &Path| true;
        // No display: no dialog.
        assert_eq!(pick_dialog_from(None, None, &SYSTEM_DIALOGS, all), None);
        assert_eq!(pick_dialog_from(Some(OsStr::new("")), None, &SYSTEM_DIALOGS, all), None);
        // zenity first, then kdialog, by fixed absolute path only.
        let z = pick_dialog_from(d, None, &SYSTEM_DIALOGS, all).unwrap();
        assert_eq!((z.kind, z.program.as_path()), (DialogKind::Zenity, Path::new("/usr/bin/zenity")));
        let k = pick_dialog_from(None, Some(OsStr::new("wayland-0")), &SYSTEM_DIALOGS, |p: &Path| {
            p == Path::new("/usr/bin/kdialog")
        })
        .unwrap();
        assert_eq!(k.kind, DialogKind::Kdialog);
        assert_eq!(pick_dialog_from(d, None, &SYSTEM_DIALOGS, |_: &Path| false), None);
        assert!(SYSTEM_DIALOGS.iter().all(|(_, p)| Path::new(p).is_absolute()));
    }

    #[test]
    fn untrusted_path_binaries_are_ignored() {
        // A same-user fake zenity in a user directory (what a hijacked $PATH
        // would find first) is never picked: pick_from_env ignores PATH, and
        // the file fails the ownership and mode checks.
        let t = tempfile::tempdir().unwrap();
        let fake = exe(t.path(), "zenity", 0o755);
        let writable = exe(t.path(), "kdialog", 0o775);
        assert!(!trusted_system_binary(&writable), "group-writable is never trusted");
        assert!(!trusted_system_binary(Path::new("zenity")), "relative paths are never trusted");
        assert!(!trusted_system_binary(&t.path().join("missing")));
        let fake_s = fake.display().to_string();
        let candidates = [(DialogKind::Zenity, fake_s.as_str())];
        if !root() {
            assert!(!trusted_system_binary(&fake), "a file not owned by root is never trusted");
            assert_eq!(pick_dialog_from(Some(OsStr::new(":0")), None, &candidates, trusted_system_binary), None);
        }
        // pick_from_env takes no PATH at all: whatever it returns names one
        // of the fixed system paths, and passed the ownership checks.
        if let Some(d) = pick_from_env() {
            assert!(platform_dialogs().iter().any(|(_, p)| Path::new(p) == d.program));
            assert!(trusted_system_binary(&d.program));
        }
        // A root-owned system binary passes (when the system has one).
        if Path::new("/bin/sh").exists() {
            assert!(trusted_system_binary(Path::new("/bin/sh")));
        }
    }

    #[test]
    fn argument_building_never_shows_the_code() {
        assert_eq!(pango_escape("a<b>&\"c'"), "a&lt;b&gt;&amp;&quot;c&apos;");
        let z = zenity_entry_args(1);
        assert_eq!(&z[..4], &["--entry", "--title", TITLE, "--text"]);
        assert!(z[4].starts_with("The code does not match. Type the 6-digit"));
        assert!(!z[4].contains("042917"));
        assert_eq!(zenity_summary_args()[0], "--text-info");
        let s = summary_text(&prompt());
        assert!(!s.contains("042917"), "the summary text never carries the confirm code");
        let k = kdialog_args(&s, 0);
        assert_eq!(&k[..3], &["--title", TITLE, "--inputbox"]);
        assert!(k[3].contains("zephyr:ZPH") && k[3].contains("You lock 1010000000"));
        assert!(!k[3].contains("summary_digest"));
        assert!(!k[3].contains("042917"));
        assert!(kdialog_args("<b>x</b>", 0)[3].starts_with("(b)x(/b)"));
    }

    /// Runs `body` through `/bin/sh` (never executing a freshly written file).
    fn fake(dir: &Path, name: &str, kind: DialogKind, body: &str) -> DialogProgram {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        DialogProgram { kind, program: PathBuf::from("/bin/sh"), prefix: vec![p.display().to_string()] }
    }

    #[test]
    fn powershell_inherits_only_the_allowlisted_variables() {
        use std::ffi::OsString;
        let vars = [
            ("SystemRoot", r"C:\Windows"),
            ("windir", r"C:\Windows"),
            ("TEMP", r"C:\t"),
            ("USERPROFILE", r"C:\Users\u"),
            ("PSModulePath", r"C:\evil"),
            ("COR_ENABLE_PROFILING", "1"),
            ("COR_PROFILER", "{00000000-0000-0000-0000-000000000000}"),
            ("COR_PROFILER_PATH", r"C:\evil.dll"),
            ("DOTNET_STARTUP_HOOKS", r"C:\evil.dll"),
            ("PATH", r"C:\evil"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let kept: Vec<String> = powershell_env(vars).into_iter().map(|(k, _)| k.into_string().unwrap()).collect();
        assert_eq!(kept, ["SystemRoot", "windir", "TEMP", "USERPROFILE"]);
    }

    #[test]
    fn verdict_mapping_with_fake_dialogs() {
        let t = tempfile::tempdir().unwrap();
        let dump = t.path().join("summary.txt");
        let w = Duration::from_secs(10);
        let no = AtomicBool::new(false);
        let z = DialogKind::Zenity;
        let ok = fake(
            t.path(),
            "zok",
            z,
            &format!(
                "case \"$1\" in --text-info) cat > '{}'; exit 0;; --entry) echo 042917; exit 0;; esac; exit 9",
                dump.display()
            ),
        );
        assert_eq!(run_dialog(&ok, &prompt(), w, &no), code("042917"));
        let shown = std::fs::read_to_string(&dump).unwrap();
        assert!(shown.contains("zephyr:ZPH") && shown.contains("deployer fee 5000000 (50 bps)"));
        assert!(!shown.contains("summary_digest"), "the dialog text never carries the digest");
        assert!(!shown.contains("042917"), "the dialog text never carries the confirm code");

        let cancel = fake(t.path(), "zcancel", z, "cat >/dev/null; exit 1");
        assert_eq!(run_dialog(&cancel, &prompt(), w, &no), GuiResult::Entry(Entry::Deny));
        let deny_entry =
            fake(t.path(), "zdeny", z, "case \"$1\" in --text-info) cat >/dev/null; exit 0;; esac; exit 1");
        assert_eq!(run_dialog(&deny_entry, &prompt(), w, &no), GuiResult::Entry(Entry::Deny));
        // A wrong code is handed back as typed: walletd, not the dialog, decides.
        let wrong = fake(
            t.path(),
            "zwrong",
            z,
            "case \"$1\" in --text-info) cat >/dev/null; exit 0;; esac; echo 111111; exit 0",
        );
        assert_eq!(run_dialog(&wrong, &prompt(), w, &no), code("111111"));
        // A retry (attempt 1) skips the summary window and says the code did not match.
        let zretry = fake(
            t.path(),
            "zretry",
            z,
            "case \"$1\" in --text-info) exit 9;; esac; case \"$5\" in 'The code does not match.'*) echo 042917;; esac; exit 0",
        );
        assert_eq!(run_dialog(&zretry, &retry_prompt(), w, &no), code("042917"));
        let empty =
            fake(t.path(), "zempty", z, "case \"$1\" in --text-info) cat >/dev/null; exit 0;; esac; echo; exit 0");
        assert_eq!(run_dialog(&empty, &prompt(), w, &no), GuiResult::Entry(Entry::Deny));
        let broken = fake(t.path(), "zbroken", z, "exit 255");
        assert_eq!(run_dialog(&broken, &prompt(), w, &no), GuiResult::Fallback("dialog_exit_status"));
        let missing = DialogProgram { kind: z, program: t.path().join("missing"), prefix: vec![] };
        assert_eq!(run_dialog(&missing, &prompt(), w, &no), GuiResult::Fallback("dialog_spawn_failed"));
        let slow = fake(t.path(), "zslow", z, "sleep 5");
        assert_eq!(run_dialog(&slow, &prompt(), Duration::from_millis(300), &no), GuiResult::Entry(Entry::Timeout));
        // An abort (swap.cancel reaching the hook) ends an open dialog.
        let yes = AtomicBool::new(true);
        assert_eq!(run_dialog(&slow, &prompt(), w, &yes), GuiResult::Entry(Entry::Timeout));

        let kd = DialogKind::Kdialog;
        let kok = fake(
            t.path(),
            "kok",
            kd,
            "[ \"$1\" = --title ] && [ \"$3\" = --inputbox ] && case \"$4\" in *042917*) exit 8;; esac; echo 042917; exit 0",
        );
        assert_eq!(run_dialog(&kok, &prompt(), w, &no), code("042917"));
        let kretry = fake(
            t.path(),
            "kretry",
            kd,
            "case \"$4\" in *'does not match'*) echo 042917;; *) echo 000000;; esac; exit 0",
        );
        assert_eq!(run_dialog(&kretry, &prompt(), w, &no), code("000000"));
        assert_eq!(run_dialog(&kretry, &retry_prompt(), w, &no), code("042917"));
        let kcancel = fake(t.path(), "kcancel", kd, "exit 1");
        assert_eq!(run_dialog(&kcancel, &prompt(), w, &no), GuiResult::Entry(Entry::Deny));

        // macOS osascript: the code is typed; the text is argv data.
        let os = DialogKind::Osascript;
        let ook = fake(
            t.path(),
            "ook",
            os,
            "[ \"$1\" = -e ] && [ \"$2\" = 'on run argv' ] || exit 7; \
             for a; do case \"$a\" in *042917*) exit 8;; esac; last2=\"$prev\"; prev=\"$a\"; done; \
             case \"$last2\" in *'You lock 1010000000'*) echo 042917; exit 0;; esac; exit 9",
        );
        assert_eq!(run_dialog(&ook, &prompt(), w, &no), code("042917"));
        let odeny = fake(t.path(), "odeny", os, "exit 1");
        assert_eq!(run_dialog(&odeny, &prompt(), w, &no), GuiResult::Entry(Entry::Deny));
        let owrong = fake(t.path(), "owrong", os, "echo 999999; exit 0");
        assert_eq!(run_dialog(&owrong, &prompt(), w, &no), code("999999"));

        // Windows PowerShell: the text and title come from the environment,
        // which holds nothing else of walletd's (no HOME, no USER, ...).
        let ps = DialogKind::PowerShell;
        let pok = fake(
            t.path(),
            "pok",
            ps,
            "[ \"$6\" = -EncodedCommand ] || exit 7; \
             [ -z \"$HOME$USER$CARGO$CARGO_MANIFEST_DIR$PSModulePath\" ] || exit 11; \
             case \"$PARNOTE_CONFIRM_TEXT\" in *042917*) exit 8;; *'deployer fee 5000000'*) ;; *) exit 9;; esac; \
             [ \"$PARNOTE_CONFIRM_TITLE\" = 'parnote-walletd: confirm a spend' ] || exit 10; echo 042917; exit 0",
        );
        assert_eq!(run_dialog(&pok, &prompt(), w, &no), code("042917"));
        let pdeny = fake(t.path(), "pdeny", ps, "exit 1");
        assert_eq!(run_dialog(&pdeny, &prompt(), w, &no), GuiResult::Entry(Entry::Deny));
        let pslow = fake(t.path(), "pslow", ps, "sleep 5");
        assert_eq!(run_dialog(&pslow, &prompt(), w, &yes), GuiResult::Entry(Entry::Timeout));
    }
}
