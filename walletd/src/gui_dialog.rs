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
//! - `zenity`: a `--text-info` window shows the exact summary lines and the
//!   `summary_digest` as plain text (read from stdin, so no markup is ever
//!   interpreted); then an `--entry` window asks for the code (its fixed
//!   label is Pango-escaped).
//! - `kdialog`: one `--inputbox` with the same text and the code entry.
//!
//! The `confirm_code` is never shown in the dialog: the user must type the
//! code Parnote Studio displays, which binds the approval to what Studio
//! shows. The typed code is compared locally (up to three tries); only an
//! exact match returns [`Verdict::Approve`], and three mismatches return
//! [`Verdict::Mismatch`] (the intent store, the authority, checks the code
//! again in constant time). Cancel denies. A dialog that cannot be started
//! or exits abnormally falls back to the terminal. The remaining intent
//! lifetime is enforced: a dialog still open at the deadline, or when the
//! hook is told to give up (its stdin closes on `swap.cancel`), is killed
//! with its process group.
//!
//! This module only produces a [`Verdict`] inside the hook child process.
//! It cannot create an `OobGesture`: only [`crate::confirmer`] can.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use crate::child::{self, ChildEnd, Input};
use crate::confirmer::{ConfirmPrompt, Verdict, summary_text};

/// Window title of every dialog.
pub const TITLE: &str = "parnote-walletd: confirm a spend";

/// The only dialog programs walletd runs, in order of preference.
pub const SYSTEM_DIALOGS: [(DialogKind, &str); 2] =
    [(DialogKind::Zenity, "/usr/bin/zenity"), (DialogKind::Kdialog, "/usr/bin/kdialog")];

/// `PATH` of a dialog's environment.
const DIALOG_PATH: &str = "/usr/bin:/bin";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogKind {
    Zenity,
    Kdialog,
}

/// A dialog program to run: `program prefix... args...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogProgram {
    pub kind: DialogKind,
    pub program: PathBuf,
    /// Arguments before the dialog's own (tests run scripts through `/bin/sh`).
    pub prefix: Vec<String>,
}

/// What the desktop dialog decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiResult {
    Verdict(Verdict),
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

#[cfg(not(unix))]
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
    pick_dialog_from(
        std::env::var_os("DISPLAY").as_deref(),
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        &SYSTEM_DIALOGS,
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

fn run(d: &DialogProgram, args: &[String], stdin: Option<&str>, deadline: Instant, abort: &AtomicBool) -> ChildEnd {
    let mut cmd = Command::new(&d.program);
    cmd.args(&d.prefix).args(args).env("PATH", DIALOG_PATH);
    let input = match stdin {
        Some(t) => Input::Bytes(t.as_bytes()),
        None => Input::Null,
    };
    child::run(cmd, input, deadline, abort)
}

/// Shows the prompt and returns the verdict, or asks for the terminal
/// fall back. `abort` ends the dialog at once (the verdict is `timeout`).
pub fn run_dialog(d: &DialogProgram, p: &ConfirmPrompt, within: Duration, abort: &AtomicBool) -> GuiResult {
    let deadline = Instant::now() + within;
    let summary = summary_text(p);
    if d.kind == DialogKind::Zenity {
        match run(d, &zenity_summary_args(), Some(&summary), deadline, abort) {
            ChildEnd::Exited { code: Some(0), .. } => {}
            ChildEnd::Exited { code: Some(1), .. } => return GuiResult::Verdict(Verdict::Deny),
            ChildEnd::TimedOut | ChildEnd::Aborted => return GuiResult::Verdict(Verdict::Timeout),
            ChildEnd::Exited { .. } => return GuiResult::Fallback("dialog_exit_status"),
            ChildEnd::SpawnFailed => return GuiResult::Fallback("dialog_spawn_failed"),
        }
    }
    for attempt in 0..3 {
        let args = match d.kind {
            DialogKind::Zenity => zenity_entry_args(attempt),
            DialogKind::Kdialog => kdialog_args(&summary, attempt),
        };
        let typed = match run(d, &args, None, deadline, abort) {
            ChildEnd::Exited { code: Some(0), line } => line.trim().to_owned(),
            ChildEnd::Exited { code: Some(1), .. } => return GuiResult::Verdict(Verdict::Deny),
            ChildEnd::TimedOut | ChildEnd::Aborted => return GuiResult::Verdict(Verdict::Timeout),
            ChildEnd::Exited { .. } => return GuiResult::Fallback("dialog_exit_status"),
            ChildEnd::SpawnFailed => return GuiResult::Fallback("dialog_spawn_failed"),
        };
        if typed.is_empty() || matches!(typed.as_str(), "n" | "no" | "deny") {
            return GuiResult::Verdict(Verdict::Deny);
        }
        if typed == p.confirm_code {
            return GuiResult::Verdict(Verdict::Approve { code: typed });
        }
    }
    GuiResult::Verdict(Verdict::Mismatch)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;

    fn prompt() -> ConfirmPrompt {
        ConfirmPrompt {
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
            summary_digest: "cd".repeat(32),
            confirm_code: "042917".into(),
            expires_at_ms: 1,
        }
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
            assert!(SYSTEM_DIALOGS.iter().any(|(_, p)| Path::new(p) == d.program));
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
        assert!(k[3].contains(&"cd".repeat(32)) && k[3].contains("You lock 1010000000"));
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
        assert_eq!(run_dialog(&ok, &prompt(), w, &no), GuiResult::Verdict(Verdict::Approve { code: "042917".into() }));
        let shown = std::fs::read_to_string(&dump).unwrap();
        assert!(shown.contains(&"cd".repeat(32)) && shown.contains("deployer fee 5000000 (50 bps)"));
        assert!(!shown.contains("042917"), "the dialog text never carries the confirm code");

        let cancel = fake(t.path(), "zcancel", z, "cat >/dev/null; exit 1");
        assert_eq!(run_dialog(&cancel, &prompt(), w, &no), GuiResult::Verdict(Verdict::Deny));
        let deny_entry =
            fake(t.path(), "zdeny", z, "case \"$1\" in --text-info) cat >/dev/null; exit 0;; esac; exit 1");
        assert_eq!(run_dialog(&deny_entry, &prompt(), w, &no), GuiResult::Verdict(Verdict::Deny));
        // A wrong code three times is a mismatch, never an approval.
        let wrong = fake(
            t.path(),
            "zwrong",
            z,
            "case \"$1\" in --text-info) cat >/dev/null; exit 0;; esac; echo 111111; exit 0",
        );
        assert_eq!(run_dialog(&wrong, &prompt(), w, &no), GuiResult::Verdict(Verdict::Mismatch));
        let empty =
            fake(t.path(), "zempty", z, "case \"$1\" in --text-info) cat >/dev/null; exit 0;; esac; echo; exit 0");
        assert_eq!(run_dialog(&empty, &prompt(), w, &no), GuiResult::Verdict(Verdict::Deny));
        let broken = fake(t.path(), "zbroken", z, "exit 255");
        assert_eq!(run_dialog(&broken, &prompt(), w, &no), GuiResult::Fallback("dialog_exit_status"));
        let missing = DialogProgram { kind: z, program: t.path().join("missing"), prefix: vec![] };
        assert_eq!(run_dialog(&missing, &prompt(), w, &no), GuiResult::Fallback("dialog_spawn_failed"));
        let slow = fake(t.path(), "zslow", z, "sleep 5");
        assert_eq!(run_dialog(&slow, &prompt(), Duration::from_millis(300), &no), GuiResult::Verdict(Verdict::Timeout));
        // An abort (swap.cancel reaching the hook) ends an open dialog.
        let yes = AtomicBool::new(true);
        assert_eq!(run_dialog(&slow, &prompt(), w, &yes), GuiResult::Verdict(Verdict::Timeout));

        let kd = DialogKind::Kdialog;
        let kok = fake(
            t.path(),
            "kok",
            kd,
            "[ \"$1\" = --title ] && [ \"$3\" = --inputbox ] && case \"$4\" in *042917*) exit 8;; esac; echo 042917; exit 0",
        );
        assert_eq!(run_dialog(&kok, &prompt(), w, &no), GuiResult::Verdict(Verdict::Approve { code: "042917".into() }));
        let kretry = fake(
            t.path(),
            "kretry",
            kd,
            "case \"$4\" in *'does not match'*) echo 042917;; *) echo 000000;; esac; exit 0",
        );
        assert_eq!(
            run_dialog(&kretry, &prompt(), w, &no),
            GuiResult::Verdict(Verdict::Approve { code: "042917".into() })
        );
        let kcancel = fake(t.path(), "kcancel", kd, "exit 1");
        assert_eq!(run_dialog(&kcancel, &prompt(), w, &no), GuiResult::Verdict(Verdict::Deny));
    }
}
