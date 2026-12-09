// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounded child processes for the out-of-band confirmers: the hook dialog
//! program ([`crate::confirmer::HookConfirmer`]) and the desktop dialogs it
//! runs ([`crate::gui_dialog`]).
//!
//! Every child is started in a process group of its own (`process_group(0)`
//! on Unix, `CREATE_NEW_PROCESS_GROUP` on Windows), so the whole tree it
//! spawns can be killed at once (`SIGKILL` to the group on Unix, `taskkill
//! /T /F` from `System32` on Windows). Waiting is
//! bounded by a wall-clock deadline and never blocks on end of file:
//!
//! - the child's exit is polled with `try_wait`, never a blocking `wait`;
//! - its answer is one newline-terminated line, read with
//!   `BufReader::read_line` over `take(MAX_LINE)` on a reader thread, so a
//!   grandchild that inherited stdout (a D-Bus or accessibility daemon a
//!   desktop dialog starts) cannot hold the verdict back by keeping the
//!   pipe open;
//! - at the deadline, or when the caller's abort flag is raised
//!   (`swap.cancel`), a child with a held stdin ([`Input::BytesHeld`], the
//!   hook dialog program) gets its stdin closed first and a short grace to
//!   tidy up its own dialogs; every other child (a desktop dialog itself)
//!   is killed at once, with no grace. Then the process group is killed
//!   with `SIGKILL` and the child reaped. The inner kill is therefore
//!   always done well inside the outer grace: a hook killed by walletd
//!   never leaves its dialog on screen.
//!
//! After a normal exit the group is killed as well, so nothing the child
//! left running survives it.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Longest answer line read from a child.
pub const MAX_LINE: u64 = 4096;
/// How often the child is polled.
const POLL: Duration = Duration::from_millis(10);
/// After the child exited without a line yet, how long its line may still
/// arrive (it may have been written just before the exit).
const EXIT_GRACE: Duration = Duration::from_millis(250);
/// After its held stdin closed, how long a child gets to exit by itself
/// before its group is killed (children without a held stdin get none).
pub const CLOSE_GRACE: Duration = Duration::from_millis(500);

/// How a bounded child ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildEnd {
    /// The child exited; its exit code (`None`: killed by a signal) and its
    /// first output line (empty if none arrived), without the newline.
    Exited { code: Option<i32>, line: String },
    /// The program could not be started.
    SpawnFailed,
    /// The deadline passed; the group was killed.
    TimedOut,
    /// The abort flag was raised; the group was killed.
    Aborted,
}

/// What to feed a child on stdin.
#[derive(Debug, Clone, Copy)]
pub enum Input<'a> {
    /// `/dev/null`.
    Null,
    /// These bytes, then end of file.
    Bytes(&'a [u8]),
    /// These bytes, and stdin held open until the child ends (closing it
    /// tells the child to give up).
    BytesHeld(&'a [u8]),
}

#[cfg(unix)]
fn own_group(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

/// Windows: a process group of its own, and no console window (a desktop
/// dialog still shows its own window).
#[cfg(windows)]
fn own_group(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
}

#[cfg(not(any(unix, windows)))]
fn own_group(_cmd: &mut Command) {}

/// Kills the process group `pgid` (the child's own) with `SIGKILL`.
#[cfg(unix)]
pub fn kill_group(pgid: u32) {
    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;
    if let Ok(p) = i32::try_from(pgid)
        && p > 1
    {
        let _ = killpg(Pid::from_raw(p), Signal::SIGKILL);
    }
}

/// The fixed system binary that ends a Windows process tree (never from
/// `PATH`).
#[cfg(windows)]
pub const TASKKILL: &str = r"C:\Windows\System32\taskkill.exe";

/// Kills the process `pid` and every process it started (`taskkill /T /F`).
#[cfg(windows)]
pub fn kill_group(pid: u32) {
    if pid == 0 {
        return;
    }
    let _ = Command::new(TASKKILL)
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(any(unix, windows)))]
pub fn kill_group(_pgid: u32) {}

fn reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Runs `cmd` bounded by `deadline` and `abort` (see the module docs).
/// `cmd`'s stdio is set here.
pub fn run(mut cmd: Command, input: Input<'_>, deadline: Instant, abort: &AtomicBool) -> ChildEnd {
    cmd.stdin(if matches!(input, Input::Null) { Stdio::null() } else { Stdio::piped() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    own_group(&mut cmd);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return ChildEnd::SpawnFailed,
    };
    let pgid = child.id();

    // stdin on a thread: a child that never reads cannot block the caller.
    // A held stdin closes when `close_tx` is dropped.
    let (close_tx, close_rx) = mpsc::channel::<()>();
    if let (Input::Bytes(b) | Input::BytesHeld(b), Some(mut w)) = (input, child.stdin.take()) {
        let bytes = b.to_vec();
        let hold = matches!(input, Input::BytesHeld(_));
        std::thread::spawn(move || {
            if w.write_all(&bytes).is_ok() && w.flush().is_ok() && hold {
                // Returns when the sender is dropped (or sends).
                let _ = close_rx.recv();
            }
            drop(w);
        });
    }

    let Some(out) = child.stdout.take() else {
        kill_group(pgid);
        reap(&mut child);
        return ChildEnd::SpawnFailed;
    };
    let (line_tx, line_rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = BufReader::new(out.take(MAX_LINE)).read_line(&mut s);
        let _ = line_tx.send(s);
    });

    let mut line: Option<String> = None;
    let grace = if matches!(input, Input::BytesHeld(_)) { CLOSE_GRACE } else { Duration::ZERO };
    let stop = |child: &mut Child, close_tx: mpsc::Sender<()>| {
        // A held stdin is closed first, so a dialog program closes its own
        // dialogs within the grace; anything else is killed at once.
        drop(close_tx);
        let until = Instant::now() + grace;
        while Instant::now() < until {
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            std::thread::sleep(POLL);
        }
        kill_group(pgid);
        reap(child);
    };
    loop {
        if abort.load(Ordering::SeqCst) {
            stop(&mut child, close_tx);
            return ChildEnd::Aborted;
        }
        if line.is_none()
            && let Ok(l) = line_rx.try_recv()
        {
            line = Some(l);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if line.is_none() {
                    let wait = EXIT_GRACE.min(deadline.saturating_duration_since(Instant::now()));
                    line = line_rx.recv_timeout(wait).ok();
                }
                drop(close_tx);
                // Whatever the child left in its group goes with it (Unix: a
                // process group id stays reserved while any member lives; a
                // Windows pid may already be reused, so nothing is killed).
                #[cfg(unix)]
                kill_group(pgid);
                let l = line.unwrap_or_default();
                return ChildEnd::Exited { code: status.code(), line: l.trim_end_matches(['\n', '\r']).to_owned() };
            }
            Ok(None) => {}
            Err(_) => {
                stop(&mut child, close_tx);
                return ChildEnd::SpawnFailed;
            }
        }
        if Instant::now() >= deadline {
            stop(&mut child, close_tx);
            return ChildEnd::TimedOut;
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(script);
        c
    }

    fn within(s: u64) -> Instant {
        Instant::now() + Duration::from_secs(s)
    }

    #[test]
    fn line_and_exit_code() {
        let no = AtomicBool::new(false);
        assert_eq!(
            run(sh("read l; echo \"got $l\"; exit 3"), Input::Bytes(b"x\n"), within(5), &no),
            ChildEnd::Exited { code: Some(3), line: "got x".into() }
        );
        assert_eq!(run(sh("exit 0"), Input::Null, within(5), &no), ChildEnd::Exited { code: Some(0), line: "".into() });
        assert_eq!(run(Command::new("/nonexistent/parnote-child"), Input::Null, within(5), &no), ChildEnd::SpawnFailed);
    }

    #[test]
    fn deadline_kills_the_child() {
        let no = AtomicBool::new(false);
        let t = Instant::now();
        let r = run(sh("sleep 30"), Input::Null, Instant::now() + Duration::from_millis(200), &no);
        assert_eq!(r, ChildEnd::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }

    #[test]
    fn an_inherited_stdout_does_not_hang_the_wait() {
        // A background grandchild keeps stdout open for 30 s; the verdict
        // line and the exit are enough, and the grandchild is killed with
        // the group.
        let no = AtomicBool::new(false);
        let t = Instant::now();
        let r = run(sh("sleep 30 & echo verdict; exit 0"), Input::Null, within(20), &no);
        assert_eq!(r, ChildEnd::Exited { code: Some(0), line: "verdict".into() });
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        // Without a newline the exit still ends the wait, within the grace.
        let t = Instant::now();
        let r = run(sh("sleep 30 & printf partial; exit 0"), Input::Null, within(20), &no);
        assert!(matches!(r, ChildEnd::Exited { code: Some(0), .. }), "{r:?}");
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }

    #[test]
    fn abort_kills_promptly_and_held_stdin_closes_first() {
        let flag = std::sync::Arc::new(AtomicBool::new(false));
        let f2 = flag.clone();
        let raiser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            f2.store(true, Ordering::SeqCst);
        });
        let t = Instant::now();
        // The child waits for EOF on its held stdin after the first line.
        let r = run(sh("read l; cat >/dev/null; sleep 30"), Input::BytesHeld(b"p\n"), within(20), &flag);
        raiser.join().unwrap();
        assert_eq!(r, ChildEnd::Aborted);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }

    #[test]
    fn children_without_a_held_stdin_are_killed_with_no_grace() {
        // A desktop dialog ignores the end of its input: it must die at
        // once, well inside the outer hook's CLOSE_GRACE.
        let yes = AtomicBool::new(true);
        for input in [Input::Null, Input::Bytes(b"summary\n")] {
            let t = Instant::now();
            let r = run(sh("trap '' TERM; sleep 30"), input, within(20), &yes);
            assert_eq!(r, ChildEnd::Aborted);
            assert!(t.elapsed() < CLOSE_GRACE / 2, "{:?}", t.elapsed());
        }
        let no = AtomicBool::new(false);
        let t = Instant::now();
        let r = run(sh("sleep 30"), Input::Bytes(b"x"), Instant::now() + Duration::from_millis(50), &no);
        assert_eq!(r, ChildEnd::TimedOut);
        assert!(t.elapsed() < Duration::from_millis(50) + CLOSE_GRACE / 2, "{:?}", t.elapsed());
    }

    #[test]
    fn long_lines_are_bounded() {
        let no = AtomicBool::new(false);
        let r = run(sh("head -c 10000 /dev/zero | tr '\\0' a; echo"), Input::Null, within(10), &no);
        match r {
            ChildEnd::Exited { line, .. } => assert!(line.len() as u64 <= MAX_LINE),
            other => panic!("{other:?}"),
        }
    }
}
