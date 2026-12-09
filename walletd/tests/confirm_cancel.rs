// SPDX-License-Identifier: AGPL-3.0-or-later
//! `swap.cancel` reaches the desktop dialog itself, end to end:
//! `HookConfirmer` runs the real `parnote-walletd confirm` (`hook_main`) in
//! one process group, which runs a fake `zenity` (a debug-build-only test
//! seam, `PARNOTE_WALLETD_TEST_DIALOG`) in another. After
//! `ConfirmQueue::cancel`, the fake dialog must be dead promptly: the hook
//! kills its dialog with no grace when walletd closes its stdin, well before
//! walletd's own grace ends and it kills the hook's group. Before the fix
//! both waited the same grace, and the dialog was left orphaned on screen.

#![cfg(unix)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parnote_walletd::confirmer::{ConfirmPrompt, ConfirmQueue, Confirmer, HookConfirmer, Verdict};
use serde_json::json;

fn alive(pid: i32) -> bool {
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    if kill(Pid::from_raw(pid), None).is_err() {
        return false;
    }
    // A zombie waiting for its reaper is dead too.
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(st) => !st.rsplit(')').next().unwrap_or("").trim_start().starts_with('Z'),
        Err(_) => false,
    }
}

#[test]
fn cancel_kills_the_hooks_desktop_dialog_promptly() {
    let t = tempfile::tempdir().unwrap();
    let pidfile = t.path().join("dialog.pid");
    let script = t.path().join("fake-zenity.sh");
    // The fake dialog records its pid, then never answers.
    std::fs::write(&script, format!("echo $$ > '{}'\nexec sleep 60\n", pidfile.display())).unwrap();

    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    let prompt = ConfirmPrompt {
        intent_id: "ab".repeat(16),
        summary: json!({"pair": "zephyr:ZPH", "amount_in": "1000000000"}),
        summary_digest: "cd".repeat(32),
        confirm_code: "042917".into(),
        expires_at_ms: now_ms + 60_000,
    };
    let q = Arc::new(ConfirmQueue::default());
    q.push(prompt);
    let (p, flag) = q.pop().unwrap();

    // Through env(1): the hook's environment names the fake dialog and a
    // display; env execs the hook, so its pid and group stay the hook's.
    let hook = HookConfirmer {
        program: "/usr/bin/env".into(),
        args: vec![
            format!("PARNOTE_WALLETD_TEST_DIALOG={}", script.display()),
            "DISPLAY=:0".into(),
            env!("CARGO_BIN_EXE_parnote-walletd").into(),
            "confirm".into(),
        ],
    };
    assert!(Path::new("/usr/bin/env").exists());

    let q2 = q.clone();
    let id = p.intent_id.clone();
    let pf = pidfile.clone();
    let canceller = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(10);
        while !pf.exists() || std::fs::read_to_string(&pf).unwrap_or_default().trim().is_empty() {
            assert!(Instant::now() < until, "the fake dialog never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        let pid: i32 = std::fs::read_to_string(&pf).unwrap().trim().parse().unwrap();
        assert!(alive(pid), "the dialog runs before the cancel");
        assert!(q2.cancel(&id), "the active prompt was told to stop");
        (pid, Instant::now())
    });
    let v = hook.confirm(&p, Duration::from_secs(30), &flag);
    let (pid, cancelled_at) = canceller.join().unwrap();
    assert!(flag.load(Ordering::SeqCst));
    assert_eq!(v, Verdict::Unavailable("cancelled".into()));

    // The dialog is gone promptly, not orphaned behind the killed hook.
    let until = cancelled_at + Duration::from_secs(2);
    while alive(pid) {
        assert!(Instant::now() < until, "the desktop dialog (pid {pid}) outlived the cancel");
        std::thread::sleep(Duration::from_millis(10));
    }
    q.done();
}

/// `Razzer R2 P4`, end to end: the real `parnote-walletd confirm` hook gets
/// no confirm code (its fake dialog would refuse if any argument or stdin
/// carried it), returns only what the user typed, and walletd checks it:
/// the right code approves, three wrong codes are a mismatch after exactly
/// three hook runs.
#[test]
fn real_hook_never_receives_the_code_and_walletd_checks_it() {
    let t = tempfile::tempdir().unwrap();
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    let prompt = ConfirmPrompt {
        intent_id: "ab".repeat(16),
        summary: json!({"pair": "zephyr:ZPH", "amount_in": "1000000000"}),
        summary_digest: "cd".repeat(32),
        confirm_code: "042917".into(),
        expires_at_ms: now_ms + 60_000,
    };
    let run = |typed: &str| {
        let log = t.path().join(format!("{typed}.log"));
        let script = t.path().join(format!("{typed}.sh"));
        // `--text-info` gets the summary on stdin; `--entry` plays the user.
        std::fs::write(
            &script,
            format!(
                "for a; do case \"$a\" in *042917*) exit 8;; esac; done\n\
                 case \"$1\" in --text-info) cat >> '{log}'; exit 0;; --entry) echo entry >> '{log}'; echo {typed}; exit 0;; esac\n\
                 exit 9\n",
                log = log.display()
            ),
        )
        .unwrap();
        let hook = HookConfirmer {
            program: "/usr/bin/env".into(),
            args: vec![
                format!("PARNOTE_WALLETD_TEST_DIALOG={}", script.display()),
                "DISPLAY=:0".into(),
                env!("CARGO_BIN_EXE_parnote-walletd").into(),
                "confirm".into(),
            ],
        };
        let flag = std::sync::atomic::AtomicBool::new(false);
        let v = hook.confirm(&prompt, Duration::from_secs(30), &flag);
        (v, std::fs::read_to_string(&log).unwrap_or_default())
    };
    let (v, shown) = run("042917");
    assert_eq!(v, Verdict::Approve { code: "042917".into() });
    assert!(shown.contains("zephyr:ZPH") && !shown.contains("042917"), "{shown}");
    assert!(!shown.contains(&"cd".repeat(32)) && !shown.contains("summary_digest"), "{shown}");
    let (v, shown) = run("111111");
    assert_eq!(v, Verdict::Mismatch);
    assert_eq!(shown.matches("entry").count(), 3, "three hook runs, one entry each: {shown}");
    assert_eq!(shown.matches("zephyr:ZPH").count(), 1, "the summary window on attempt 0 only");
}
