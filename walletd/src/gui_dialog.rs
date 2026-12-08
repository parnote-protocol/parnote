// SPDX-License-Identifier: AGPL-3.0-or-later
//! The Linux desktop dialog of `parnote-walletd confirm` (the hook dialog
//! program), with a clean fall back to the terminal prompt.
//!
//! When `$DISPLAY` or `$WAYLAND_DISPLAY` is set and `zenity` or `kdialog` is
//! found on `$PATH` (searched here, never through a shell), the prompt is
//! shown in a native window owned by walletd's own child process:
//!
//! - `zenity`: a `--text-info` window shows the exact summary lines, the
//!   `summary_digest` and the 6-digit `confirm_code` as plain text (read from
//!   stdin, so no markup is ever interpreted); then an `--entry` window asks
//!   for the code (its fixed label is Pango-escaped).
//! - `kdialog`: one `--inputbox` with the same text and the code entry.
//!
//! The typed code is compared locally (up to three tries, like the terminal
//! dialog; after the third mismatch the last code is submitted so the intent
//! store, the authority, rejects it). Cancel denies. A dialog that cannot be
//! started or exits abnormally falls back to the terminal. The remaining
//! intent lifetime is enforced: a dialog still open at the deadline is
//! killed and the verdict is `timeout`.
//!
//! This module only produces a [`Verdict`] inside the hook child process.
//! It cannot create an `OobGesture`: only [`crate::confirmer`] can.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::confirmer::{ConfirmPrompt, Verdict, summary_text};

/// Window title of every dialog.
pub const TITLE: &str = "parnote-walletd: confirm a spend";
/// Largest dialog output read.
const MAX_OUTPUT: u64 = 4096;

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

fn executable(p: &Path) -> bool {
    let Ok(md) = std::fs::metadata(p) else {
        return false;
    };
    if !md.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// The first executable `name` in the `PATH`-style list `path`.
pub fn find_on_path(path: &OsStr, name: &str) -> Option<PathBuf> {
    std::env::split_paths(path).filter(|d| d.is_absolute()).map(|d| d.join(name)).find(|p| executable(p))
}

/// Picks the dialog: none without a display; else `zenity`, then `kdialog`.
pub fn pick_dialog(display: Option<&OsStr>, wayland: Option<&OsStr>, path: Option<&OsStr>) -> Option<DialogProgram> {
    if !set(display) && !set(wayland) {
        return None;
    }
    let path = path?;
    for (kind, name) in [(DialogKind::Zenity, "zenity"), (DialogKind::Kdialog, "kdialog")] {
        if let Some(program) = find_on_path(path, name) {
            return Some(DialogProgram { kind, program, prefix: vec![] });
        }
    }
    None
}

/// [`pick_dialog`] from this process's environment.
pub fn pick_from_env() -> Option<DialogProgram> {
    pick_dialog(
        std::env::var_os("DISPLAY").as_deref(),
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        std::env::var_os("PATH").as_deref(),
    )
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

const ASK: &str = "Type the 6-digit confirm code shown above and in Parnote Studio to approve. Cancel denies.";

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

enum Child {
    Exited(Option<i32>, String),
    SpawnFailed,
    TimedOut,
}

fn run(d: &DialogProgram, args: &[String], stdin: Option<&str>, deadline: Instant) -> Child {
    let mut child = match Command::new(&d.program)
        .args(&d.prefix)
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Child::SpawnFailed,
    };
    if let (Some(text), Some(mut w)) = (stdin, child.stdin.take()) {
        let text = text.to_owned();
        std::thread::spawn(move || {
            let _ = w.write_all(text.as_bytes());
        });
    }
    let Some(out) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Child::SpawnFailed;
    };
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.take(MAX_OUTPUT).read_to_string(&mut s);
        let _ = tx.send(s);
    });
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(s) => match child.wait() {
            Ok(st) => Child::Exited(st.code(), s),
            Err(_) => Child::SpawnFailed,
        },
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Child::TimedOut
        }
    }
}

/// Shows the prompt and returns the verdict, or asks for the terminal
/// fall back.
pub fn run_dialog(d: &DialogProgram, p: &ConfirmPrompt, within: Duration) -> GuiResult {
    let deadline = Instant::now() + within;
    let summary = summary_text(p);
    if d.kind == DialogKind::Zenity {
        match run(d, &zenity_summary_args(), Some(&summary), deadline) {
            Child::Exited(Some(0), _) => {}
            Child::Exited(Some(1), _) => return GuiResult::Verdict(Verdict::Deny),
            Child::TimedOut => return GuiResult::Verdict(Verdict::Timeout),
            Child::Exited(..) => return GuiResult::Fallback("dialog_exit_status"),
            Child::SpawnFailed => return GuiResult::Fallback("dialog_spawn_failed"),
        }
    }
    let mut last = String::new();
    for attempt in 0..3 {
        let args = match d.kind {
            DialogKind::Zenity => zenity_entry_args(attempt),
            DialogKind::Kdialog => kdialog_args(&summary, attempt),
        };
        let typed = match run(d, &args, None, deadline) {
            Child::Exited(Some(0), out) => out.lines().next().unwrap_or("").trim().to_owned(),
            Child::Exited(Some(1), _) => return GuiResult::Verdict(Verdict::Deny),
            Child::TimedOut => return GuiResult::Verdict(Verdict::Timeout),
            Child::Exited(..) => return GuiResult::Fallback("dialog_exit_status"),
            Child::SpawnFailed => return GuiResult::Fallback("dialog_spawn_failed"),
        };
        if typed.is_empty() || matches!(typed.as_str(), "n" | "no" | "deny") {
            return GuiResult::Verdict(Verdict::Deny);
        }
        if typed == p.confirm_code {
            return GuiResult::Verdict(Verdict::Approve { code: typed });
        }
        last = typed;
    }
    GuiResult::Verdict(Verdict::Approve { code: last })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::ffi::OsString;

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

    fn exe(dir: &Path, name: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn dialog_selection() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        exe(a.path(), "kdialog", 0o755);
        exe(a.path(), "zenity", 0o644); // not executable: skipped
        exe(b.path(), "zenity", 0o755);
        let only_a = OsString::from(a.path());
        let both = std::env::join_paths([a.path(), b.path()]).unwrap();
        let d = Some(OsStr::new(":0"));
        assert_eq!(pick_dialog(None, None, Some(&both)), None);
        assert_eq!(pick_dialog(Some(OsStr::new("")), None, Some(&both)), None);
        assert_eq!(pick_dialog(d, None, Some(&only_a)).unwrap().kind, DialogKind::Kdialog);
        assert_eq!(pick_dialog(None, Some(OsStr::new("wayland-0")), Some(&only_a)).unwrap().kind, DialogKind::Kdialog);
        // zenity is preferred wherever it is on PATH.
        let z = pick_dialog(d, None, Some(&both)).unwrap();
        assert_eq!((z.kind, z.program), (DialogKind::Zenity, b.path().join("zenity")));
        assert_eq!(pick_dialog(d, None, None), None);
        // Relative PATH entries are ignored.
        assert_eq!(pick_dialog(d, None, Some(OsStr::new("relative/dir"))), None);
    }

    #[test]
    fn argument_building() {
        assert_eq!(pango_escape("a<b>&\"c'"), "a&lt;b&gt;&amp;&quot;c&apos;");
        let z = zenity_entry_args(1);
        assert_eq!(&z[..4], &["--entry", "--title", TITLE, "--text"]);
        assert!(z[4].starts_with("The code does not match. Type the 6-digit"));
        assert_eq!(zenity_summary_args()[0], "--text-info");
        let s = summary_text(&prompt());
        let k = kdialog_args(&s, 0);
        assert_eq!(&k[..3], &["--title", TITLE, "--inputbox"]);
        assert!(k[3].contains("042917") && k[3].contains(&"cd".repeat(32)) && k[3].contains("You lock 1010000000"));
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
        assert_eq!(run_dialog(&ok, &prompt(), w), GuiResult::Verdict(Verdict::Approve { code: "042917".into() }));
        let shown = std::fs::read_to_string(&dump).unwrap();
        assert!(shown.contains("confirm_code") && shown.contains("042917") && shown.contains(&"cd".repeat(32)));
        assert!(shown.contains("deployer fee 5000000 (50 bps)"));

        let cancel = fake(t.path(), "zcancel", z, "cat >/dev/null; exit 1");
        assert_eq!(run_dialog(&cancel, &prompt(), w), GuiResult::Verdict(Verdict::Deny));
        let deny_entry =
            fake(t.path(), "zdeny", z, "case \"$1\" in --text-info) cat >/dev/null; exit 0;; esac; exit 1");
        assert_eq!(run_dialog(&deny_entry, &prompt(), w), GuiResult::Verdict(Verdict::Deny));
        let wrong = fake(
            t.path(),
            "zwrong",
            z,
            "case \"$1\" in --text-info) cat >/dev/null; exit 0;; esac; echo 111111; exit 0",
        );
        assert_eq!(run_dialog(&wrong, &prompt(), w), GuiResult::Verdict(Verdict::Approve { code: "111111".into() }));
        let empty =
            fake(t.path(), "zempty", z, "case \"$1\" in --text-info) cat >/dev/null; exit 0;; esac; echo; exit 0");
        assert_eq!(run_dialog(&empty, &prompt(), w), GuiResult::Verdict(Verdict::Deny));
        let broken = fake(t.path(), "zbroken", z, "exit 255");
        assert_eq!(run_dialog(&broken, &prompt(), w), GuiResult::Fallback("dialog_exit_status"));
        let missing = DialogProgram { kind: z, program: t.path().join("missing"), prefix: vec![] };
        assert_eq!(run_dialog(&missing, &prompt(), w), GuiResult::Fallback("dialog_spawn_failed"));
        let slow = fake(t.path(), "zslow", z, "sleep 5");
        assert_eq!(run_dialog(&slow, &prompt(), Duration::from_millis(300)), GuiResult::Verdict(Verdict::Timeout));

        let kd = DialogKind::Kdialog;
        let kok = fake(
            t.path(),
            "kok",
            kd,
            "[ \"$1\" = --title ] && [ \"$3\" = --inputbox ] && case \"$4\" in *042917*) echo 042917; exit 0;; esac; exit 7",
        );
        assert_eq!(run_dialog(&kok, &prompt(), w), GuiResult::Verdict(Verdict::Approve { code: "042917".into() }));
        let kretry = fake(
            t.path(),
            "kretry",
            kd,
            "case \"$4\" in *'does not match'*) echo 042917;; *) echo 000000;; esac; exit 0",
        );
        assert_eq!(run_dialog(&kretry, &prompt(), w), GuiResult::Verdict(Verdict::Approve { code: "042917".into() }));
        let kcancel = fake(t.path(), "kcancel", kd, "exit 1");
        assert_eq!(run_dialog(&kcancel, &prompt(), w), GuiResult::Verdict(Verdict::Deny));
    }
}
