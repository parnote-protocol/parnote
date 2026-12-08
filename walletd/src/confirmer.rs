// SPDX-License-Identifier: AGPL-3.0-or-later
//! The out-of-band confirmer (WP2): the only path to `confirmed`.
//!
//! `swap.prepare` queues a [`ConfirmPrompt`]. A worker owned by walletd hands
//! it to the configured [`Confirmer`], which asks the user outside Parnote
//! Studio:
//!
//! - [`TtyConfirmer`]: the controlling terminal (`/dev/tty`, never stdin), for
//!   headless and CLI use. The user types the 6-digit code.
//! - [`HookConfirmer`]: runs a dialog program, by default
//!   `parnote-walletd confirm`, writing the prompt as one JSON line to its
//!   stdin and reading one JSON verdict line from its stdout. A native dialog
//!   (Linux window, macOS `NSAlert`, Windows `TaskDialogIndirect`) plugs in
//!   here.
//! - [`NoConfirmer`]: nothing can be approved; every intent is cancelled
//!   (`confirmer_unavailable`).
//!
//! Only this module can create an [`OobGesture`], the token that
//! [`crate::intent::IntentStore::confirm`] demands. The IPC dispatcher can
//! queue a prompt but cannot produce a verdict, so no IPC message can move an
//! intent to `confirmed`.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::daemon::Daemon;
use crate::error::WireError;
use crate::intent::Intent;

/// Proof that a human gesture arrived through an out-of-band confirmer.
/// Its field is private and its constructor is private to this module.
#[derive(Debug)]
pub struct OobGesture {
    _sealed: (),
}

impl OobGesture {
    fn new() -> Self {
        OobGesture { _sealed: () }
    }
}

/// What the confirmer shows: the same summary, digest and code the GUI got.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmPrompt {
    pub intent_id: String,
    pub summary: Value,
    pub summary_digest: String,
    pub confirm_code: String,
    pub expires_at_ms: u64,
}

impl ConfirmPrompt {
    pub fn from_intent(it: &Intent) -> Self {
        ConfirmPrompt {
            intent_id: it.id.clone(),
            summary: it.summary.json().clone(),
            summary_digest: parnote_sdk_core::hex::encode(&it.digest),
            confirm_code: it.code.clone(),
            expires_at_ms: it.expires_at_ms,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "kind": "parnote-walletd-confirm-prompt",
            "v": 1,
            "intent_id": self.intent_id,
            "summary": self.summary,
            "summary_digest": self.summary_digest,
            "confirm_code": self.confirm_code,
            "expires_at_ms": self.expires_at_ms,
        })
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        if v.get("kind")?.as_str()? != "parnote-walletd-confirm-prompt" || v.get("v")?.as_u64()? != 1 {
            return None;
        }
        Some(ConfirmPrompt {
            intent_id: v.get("intent_id")?.as_str()?.to_owned(),
            summary: v.get("summary")?.clone(),
            summary_digest: v.get("summary_digest")?.as_str()?.to_owned(),
            confirm_code: v.get("confirm_code")?.as_str()?.to_owned(),
            expires_at_ms: v.get("expires_at_ms")?.as_u64()?,
        })
    }
}

/// A confirmer's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The user approved by typing this code.
    Approve {
        code: String,
    },
    Deny,
    Timeout,
    Unavailable(String),
}

impl Verdict {
    pub fn to_json(&self) -> Value {
        match self {
            Verdict::Approve { code } => json!({"verdict": "approve", "code": code}),
            Verdict::Deny => json!({"verdict": "deny"}),
            Verdict::Timeout => json!({"verdict": "timeout"}),
            Verdict::Unavailable(r) => json!({"verdict": "unavailable", "reason": r}),
        }
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        match v.get("verdict")?.as_str()? {
            "approve" => {
                let code = v.get("code")?.as_str()?;
                Some(Verdict::Approve { code: code.to_owned() })
            }
            "deny" => Some(Verdict::Deny),
            "timeout" => Some(Verdict::Timeout),
            "unavailable" => Some(Verdict::Unavailable(v.get("reason").and_then(Value::as_str).unwrap_or("").into())),
            _ => None,
        }
    }
}

/// A source of human verdicts outside the IPC socket.
pub trait Confirmer: Send + Sync + core::fmt::Debug {
    fn confirm(&self, prompt: &ConfirmPrompt, within: Duration) -> Verdict;
    fn name(&self) -> &'static str;
}

/// Never approves.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoConfirmer;

impl Confirmer for NoConfirmer {
    fn confirm(&self, _p: &ConfirmPrompt, _within: Duration) -> Verdict {
        Verdict::Unavailable("no_confirmer".into())
    }

    fn name(&self) -> &'static str {
        "none"
    }
}

fn field<'a>(m: &'a serde_json::Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(Value::as_str)
}

/// The plain-language fee lines for a summary that carries the fee keys
/// (`ESCROW_ED25519.md` Sections 2 and 7.2): who locks what, who gets what.
pub fn fee_lines(summary: &Value) -> Vec<String> {
    let Value::Object(m) = summary else {
        return vec![];
    };
    let (Some(role), Some(payout), Some(fee), Some(stipend), Some(vault), Some(credit), Some(bps)) = (
        field(m, "taker_role"),
        field(m, "payout_lamports"),
        field(m, "deployer_fee_lamports"),
        field(m, "claim_stipend_lamports"),
        field(m, "vault_required_lamports"),
        field(m, "taker_sol_credit_lamports"),
        m.get("deployer_fee_bps").and_then(Value::as_u64),
    ) else {
        return vec![];
    };
    let parts = format!("payout {payout} + deployer fee {fee} ({bps} bps) + claim stipend {stipend}");
    match role {
        "alice" => vec![
            "Fees (you are Alice: you lock SOL and receive the asset)".into(),
            format!("  You lock {vault} lamports: {parts}."),
            "  The deployer fee is paid only if the swap is claimed; a refund or cancel returns it to you.".into(),
            "  The claim stipend goes to the maker's claim key at set_ready, for its claim fees.".into(),
        ],
        "bob" => vec![
            "Fees (you are Bob: you send the asset and receive SOL)".into(),
            format!("  The maker locks {vault} lamports: {parts}."),
            format!(
                "  You receive {credit} lamports: payout {payout} on claim + claim stipend {stipend} at set_ready."
            ),
            "  The claim stipend pays your claim fees; the maker pays the deployer fee, only on claim.".into(),
        ],
        _ => vec![],
    }
}

/// The text every confirmer shows: each summary key and value, sorted, then
/// the fee lines, the `summary_digest` and the `confirm_code`.
pub fn summary_text(p: &ConfirmPrompt) -> String {
    use core::fmt::Write as _;
    let mut out = String::from("parnote-walletd: confirm a spend prepared by Parnote Studio\n");
    if let Value::Object(m) = &p.summary {
        let mut keys: Vec<&String> = m.keys().collect();
        keys.sort();
        for k in keys {
            let v = match &m[k] {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            let _ = writeln!(out, "  {k:<26} {v}");
        }
    }
    for l in fee_lines(&p.summary) {
        let _ = writeln!(out, "{l}");
    }
    let _ = writeln!(out, "  {:<26} {}", "summary_digest", p.summary_digest);
    let _ = writeln!(out, "  {:<26} {}", "confirm_code", p.confirm_code);
    out
}

/// Renders the prompt and reads up to three typed lines. An empty line,
/// `n`, `no` or `deny` denies; the exact code approves. After three
/// mismatches the last typed code is submitted, so the intent store (the
/// authority) rejects it with `E_CONFIRM_MISMATCH`.
pub fn dialog(p: &ConfirmPrompt, lines: &Receiver<String>, out: &mut dyn Write, within: Duration) -> Verdict {
    let deadline = Instant::now() + within;
    // Lines typed before this prompt belong to nobody.
    while lines.try_recv().is_ok() {}
    let _ = write!(out, "\n{}", summary_text(p));
    let mut last = String::new();
    for attempt in 0..3 {
        let _ = write!(out, "Type the confirm code shown in Parnote Studio to approve (Enter denies): ");
        let _ = out.flush();
        let left = deadline.saturating_duration_since(Instant::now());
        let line = match lines.recv_timeout(left) {
            Ok(l) => l,
            Err(RecvTimeoutError::Timeout) => {
                let _ = writeln!(out, "\ntimed out");
                return Verdict::Timeout;
            }
            Err(RecvTimeoutError::Disconnected) => return Verdict::Unavailable("tty_closed".into()),
        };
        let t = line.trim();
        if t.is_empty() || matches!(t, "n" | "no" | "deny") {
            let _ = writeln!(out, "denied");
            return Verdict::Deny;
        }
        if t == p.confirm_code {
            let _ = writeln!(out, "approved");
            return Verdict::Approve { code: t.to_owned() };
        }
        last = t.to_owned();
        if attempt < 2 {
            let _ = writeln!(out, "code does not match");
        }
    }
    Verdict::Approve { code: last }
}

/// Confirms on the controlling terminal. One reader thread owns the
/// terminal for the daemon's lifetime, so a timed-out prompt never steals
/// the next prompt's input.
pub struct TtyConfirmer {
    lines: Mutex<Receiver<String>>,
    out: Mutex<File>,
}

impl core::fmt::Debug for TtyConfirmer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TtyConfirmer")
    }
}

impl TtyConfirmer {
    pub fn open() -> io::Result<Self> {
        let rd = File::open("/dev/tty")?;
        let out = OpenOptions::new().write(true).open("/dev/tty")?;
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new().name("walletd-tty".into()).spawn(move || {
            for line in BufReader::new(rd).lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        })?;
        Ok(TtyConfirmer { lines: Mutex::new(rx), out: Mutex::new(out) })
    }
}

impl Confirmer for TtyConfirmer {
    fn confirm(&self, p: &ConfirmPrompt, within: Duration) -> Verdict {
        let lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = self.out.lock().unwrap_or_else(|e| e.into_inner());
        dialog(p, &lines, &mut *out, within)
    }

    fn name(&self) -> &'static str {
        "tty"
    }
}

/// Runs an external dialog program per prompt.
#[derive(Debug, Clone)]
pub struct HookConfirmer {
    pub program: PathBuf,
    pub args: Vec<String>,
}

/// Largest verdict a hook may print.
const HOOK_MAX_OUTPUT: u64 = 4096;

impl HookConfirmer {
    /// `parnote-walletd confirm`, from the running executable.
    pub fn self_dialog() -> io::Result<Self> {
        Ok(HookConfirmer { program: std::env::current_exe()?, args: vec!["confirm".into()] })
    }
}

impl Confirmer for HookConfirmer {
    fn confirm(&self, p: &ConfirmPrompt, within: Duration) -> Verdict {
        let mut child = match Command::new(&self.program)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return Verdict::Unavailable("hook_spawn_failed".into()),
        };
        if let Some(mut stdin) = child.stdin.take() {
            let line = format!("{}\n", p.to_json());
            if stdin.write_all(line.as_bytes()).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Verdict::Unavailable("hook_stdin_failed".into());
            }
        }
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Verdict::Unavailable("hook_stdout_missing".into());
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = stdout.take(HOOK_MAX_OUTPUT).read_to_string(&mut buf);
            let _ = tx.send(buf);
        });
        let out = match rx.recv_timeout(within) {
            Ok(o) => o,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Verdict::Timeout;
            }
        };
        let status = child.wait();
        let verdict =
            out.lines().next().and_then(|l| crate::frame::parse_strict(l).ok()).and_then(|v| Verdict::from_json(&v));
        match (status, verdict) {
            (Ok(s), Some(v)) if s.success() => v,
            (Ok(s), _) if !s.success() => Verdict::Unavailable("hook_exit_status".into()),
            _ => Verdict::Unavailable("hook_bad_output".into()),
        }
    }

    fn name(&self) -> &'static str {
        "hook"
    }
}

/// The `parnote-walletd confirm` dialog program: one prompt line on stdin,
/// the user's answer in a desktop dialog (Linux `zenity` or `kdialog`, see
/// [`crate::gui_dialog`]) or else on the controlling terminal, one verdict
/// line on stdout.
pub fn hook_main(now_ms: u64) -> i32 {
    let mut line = String::new();
    let mut stdin = io::stdin().lock().take(crate::frame::MAX_FRAME as u64 * 2);
    if stdin.read_line(&mut line).is_err() {
        return 2;
    }
    let Some(prompt) = crate::frame::parse_strict(line.trim_end()).ok().and_then(|v| ConfirmPrompt::from_json(&v))
    else {
        return 2;
    };
    let deadline = Instant::now() + Duration::from_millis(prompt.expires_at_ms.saturating_sub(now_ms));
    let gui = crate::gui_dialog::pick_from_env().and_then(|d| {
        match crate::gui_dialog::run_dialog(&d, &prompt, deadline.saturating_duration_since(Instant::now())) {
            crate::gui_dialog::GuiResult::Verdict(v) => Some(v),
            crate::gui_dialog::GuiResult::Fallback(_) => None,
        }
    });
    let verdict = match gui {
        Some(v) => v,
        None => match TtyConfirmer::open() {
            Ok(t) => t.confirm(&prompt, deadline.saturating_duration_since(Instant::now())),
            Err(_) => Verdict::Unavailable("no_tty".into()),
        },
    };
    println!("{}", verdict.to_json());
    0
}

/// Prompts waiting for the confirmer, oldest first.
#[derive(Debug, Default)]
pub struct ConfirmQueue {
    q: Mutex<VecDeque<ConfirmPrompt>>,
    cv: Condvar,
    stop: AtomicBool,
}

impl ConfirmQueue {
    pub fn push(&self, p: ConfirmPrompt) {
        self.q.lock().unwrap_or_else(|e| e.into_inner()).push_back(p);
        self.cv.notify_one();
    }

    pub fn len(&self) -> usize {
        self.q.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn pop(&self) -> Option<ConfirmPrompt> {
        self.q.lock().unwrap_or_else(|e| e.into_inner()).pop_front()
    }

    fn wait_pop(&self) -> Option<ConfirmPrompt> {
        let mut g = self.q.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return None;
            }
            if let Some(p) = g.pop_front() {
                return Some(p);
            }
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.cv.notify_all();
    }
}

/// What happened to one prompt.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Confirmed(Intent),
    Rejected(WireError),
    /// The intent was no longer `prepared` when its turn came.
    Skipped,
}

/// Asks `confirmer` about one prompt and applies the verdict.
fn handle(daemon: &Daemon, confirmer: &dyn Confirmer, p: ConfirmPrompt) -> Outcome {
    let Some(within) = daemon.time_left(&p.intent_id) else {
        return Outcome::Skipped;
    };
    match confirmer.confirm(&p, within) {
        Verdict::Approve { code } => {
            let gesture = OobGesture::new();
            match daemon.confirm_with_gesture(&gesture, &p.intent_id, &code) {
                Ok(it) => Outcome::Confirmed(it),
                Err(e) => Outcome::Rejected(e),
            }
        }
        Verdict::Deny => Outcome::Rejected(daemon.cancel_from_confirmer(&p.intent_id, "confirm_denied")),
        Verdict::Timeout => Outcome::Rejected(daemon.cancel_from_confirmer(&p.intent_id, "confirmer_timeout")),
        Verdict::Unavailable(_) => {
            Outcome::Rejected(daemon.cancel_from_confirmer(&p.intent_id, "confirmer_unavailable"))
        }
    }
}

/// Processes every queued prompt synchronously (the deterministic driver).
pub fn drain(daemon: &Daemon, confirmer: &dyn Confirmer) -> Vec<Outcome> {
    let mut out = Vec::new();
    while let Some(p) = daemon.confirm_queue().pop() {
        out.push(handle(daemon, confirmer, p));
    }
    out
}

/// The production worker: one prompt at a time until shutdown.
pub fn spawn_worker(daemon: Arc<Daemon>, confirmer: Arc<dyn Confirmer>) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name("walletd-confirmer".into()).spawn(move || {
        while let Some(p) = daemon.confirm_queue().wait_pop() {
            let _ = handle(&daemon, confirmer.as_ref(), p);
        }
    })
}

/// Scripted verdicts for tests: the deterministic test driver.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct ScriptedConfirmer {
    pub verdicts: Mutex<VecDeque<Verdict>>,
    pub seen: Mutex<Vec<ConfirmPrompt>>,
}

#[cfg(test)]
impl ScriptedConfirmer {
    pub fn with(vs: impl IntoIterator<Item = Verdict>) -> Self {
        ScriptedConfirmer { verdicts: Mutex::new(vs.into_iter().collect()), seen: Mutex::new(vec![]) }
    }
}

#[cfg(test)]
impl Confirmer for ScriptedConfirmer {
    fn confirm(&self, p: &ConfirmPrompt, _within: Duration) -> Verdict {
        self.seen.lock().unwrap().push(p.clone());
        self.verdicts.lock().unwrap().pop_front().unwrap_or(Verdict::Timeout)
    }

    fn name(&self) -> &'static str {
        "scripted"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt() -> ConfirmPrompt {
        ConfirmPrompt {
            intent_id: "ab".repeat(16),
            summary: json!({"pair": "zephyr:ZPH", "amount_in": "1000000000"}),
            summary_digest: "cd".repeat(32),
            confirm_code: "042917".into(),
            expires_at_ms: 1,
        }
    }

    /// Feeds `inputs` shortly after the prompt is drawn (lines typed before
    /// the prompt are dropped by design) and keeps the channel open past the
    /// dialog's 300 ms deadline.
    fn run(inputs: &[&str]) -> (Verdict, String) {
        let (tx, rx) = mpsc::channel();
        let feed: Vec<String> = inputs.iter().map(|s| (*s).to_owned()).collect();
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            for l in feed {
                let _ = tx.send(l);
            }
            std::thread::sleep(Duration::from_millis(400));
        });
        let mut out = Vec::new();
        let v = dialog(&prompt(), &rx, &mut out, Duration::from_millis(300));
        h.join().unwrap();
        (v, String::from_utf8(out).unwrap())
    }

    #[test]
    fn tty_dialog_shows_summary_digest_and_code() {
        let (v, out) = run(&["042917"]);
        assert_eq!(v, Verdict::Approve { code: "042917".into() });
        assert!(out.contains("zephyr:ZPH") && out.contains(&"cd".repeat(32)) && out.contains("042917"));
    }

    #[test]
    fn fee_lines_for_both_roles() {
        let mut s = json!({
            "taker_role": "alice", "payout_lamports": "1000000000", "deployer_fee_bps": 50,
            "deployer_fee_lamports": "5000000", "claim_stipend_lamports": "5000000",
            "vault_required_lamports": "1010000000", "taker_sol_credit_lamports": "0",
        });
        let a = fee_lines(&s).join("\n");
        assert!(a.contains(
            "You lock 1010000000 lamports: payout 1000000000 + deployer fee 5000000 (50 bps) + claim stipend 5000000."
        ));
        s["taker_role"] = json!("bob");
        s["taker_sol_credit_lamports"] = json!("1005000000");
        let b = fee_lines(&s).join("\n");
        assert!(b.contains(
            "You receive 1005000000 lamports: payout 1000000000 on claim + claim stipend 5000000 at set_ready."
        ));
        assert!(fee_lines(&json!({"pair": "zephyr:ZPH"})).is_empty());
        let mut p = prompt();
        p.summary = s;
        assert!(summary_text(&p).contains("The maker locks 1010000000 lamports"));
    }

    #[test]
    fn tty_dialog_deny_retry_and_timeout() {
        assert_eq!(run(&[""]).0, Verdict::Deny);
        assert_eq!(run(&["no"]).0, Verdict::Deny);
        assert_eq!(run(&["1", "042917"]).0, Verdict::Approve { code: "042917".into() });
        assert_eq!(run(&["1", "2", "3"]).0, Verdict::Approve { code: "3".into() });
        assert_eq!(run(&[]).0, Verdict::Timeout);
    }

    #[test]
    fn tty_dialog_ignores_lines_typed_before_the_prompt() {
        let (tx, rx) = mpsc::channel();
        tx.send("042917".to_owned()).unwrap();
        let mut out = Vec::new();
        let v = dialog(&prompt(), &rx, &mut out, Duration::from_millis(50));
        assert_eq!(v, Verdict::Timeout);
    }

    #[test]
    fn prompt_and_verdict_json_roundtrip() {
        let p = prompt();
        assert_eq!(ConfirmPrompt::from_json(&p.to_json()), Some(p));
        for v in [
            Verdict::Approve { code: "000001".into() },
            Verdict::Deny,
            Verdict::Timeout,
            Verdict::Unavailable("x".into()),
        ] {
            assert_eq!(Verdict::from_json(&v.to_json()), Some(v));
        }
        assert_eq!(Verdict::from_json(&json!({"verdict": "approve"})), None);
        assert_eq!(Verdict::from_json(&json!({"verdict": "yes"})), None);
    }

    #[cfg(unix)]
    #[test]
    fn hook_confirmer_runs_a_program_and_parses_its_verdict() {
        let t = tempfile::tempdir().unwrap();
        let script = |name: &str, body: &str| {
            use std::os::unix::fs::PermissionsExt;
            let p = t.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            p
        };
        let ok = script(
            "ok",
            r#"read line; case "$line" in *042917*) echo '{"verdict":"approve","code":"042917"}';; *) echo '{"verdict":"deny"}';; esac"#,
        );
        let deny = script("deny", r#"read line; echo '{"verdict":"deny"}'"#);
        let bad = script("bad", r#"read line; echo 'approve'"#);
        let fail = script("fail", r#"read line; echo '{"verdict":"approve","code":"042917"}'; exit 3"#);
        let slow = script("slow", "read line; sleep 5; echo '{\"verdict\":\"deny\"}'");
        let h = |p: PathBuf| HookConfirmer { program: p, args: vec![] };
        let w = Duration::from_secs(5);
        assert_eq!(h(ok).confirm(&prompt(), w), Verdict::Approve { code: "042917".into() });
        assert_eq!(h(deny).confirm(&prompt(), w), Verdict::Deny);
        assert_eq!(h(bad).confirm(&prompt(), w), Verdict::Unavailable("hook_bad_output".into()));
        assert_eq!(h(fail).confirm(&prompt(), w), Verdict::Unavailable("hook_exit_status".into()));
        assert_eq!(h(slow).confirm(&prompt(), Duration::from_millis(200)), Verdict::Timeout);
        assert_eq!(h(t.path().join("missing")).confirm(&prompt(), w), Verdict::Unavailable("hook_spawn_failed".into()));
    }
}
