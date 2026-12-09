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
//!   `parnote-walletd confirm`, in a process group of its own, writing a
//!   [`HookPrompt`] as one JSON line to its stdin (held open: its end of file
//!   tells the program to give up) and reading one [`Entry`] line from its
//!   stdout, bounded by the intent's lifetime ([`crate::child`]). A native
//!   dialog (Linux window, macOS `NSAlert`, Windows `TaskDialogIndirect`)
//!   plugs in here.
//! - [`NoConfirmer`]: nothing can be approved; every intent is cancelled
//!   (`confirmer_unavailable`).
//!
//! No confirmer ever displays the `confirm_code`, and no hook program ever
//! receives it (`Razzer R2 P4`): a [`HookPrompt`] has no code field and no
//! `summary_digest` either (the code is a public function of the digest,
//! [`crate::intent::confirm_code`], so the digest would hand it over), the hook
//! only returns what the user typed, and walletd itself compares each entry
//! with the expected code in constant time ([`check_entries`]), at most
//! [`CONFIRM_ATTEMPTS`] times within the intent's lifetime. A malicious or
//! compromised hook therefore cannot approve without the code the user reads
//! in Parnote Studio; it can only guess, and three wrong guesses cancel the
//! intent.
//! `swap.cancel` removes a queued prompt and aborts the one being asked
//! ([`ConfirmQueue::cancel`]), killing a hook's process group.
//!
//! Only this module can create an [`OobGesture`], the token that
//! [`crate::intent::IntentStore::confirm`] demands. The IPC dispatcher can
//! queue a prompt but cannot produce a verdict, so no IPC message can move an
//! intent to `confirmed`.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::Command;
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

/// What the confirmer gets inside walletd: the same summary, digest and code
/// the GUI got. The code is for walletd's own comparison only: it is never
/// displayed and never serialized (a hook gets a [`HookPrompt`]).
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

    /// The hook-facing view of attempt `attempt`: the human-readable summary,
    /// never the code nor the digest it derives from.
    pub fn hook_prompt(&self, attempt: u32) -> HookPrompt {
        HookPrompt {
            intent_id: self.intent_id.clone(),
            summary: self.summary.clone(),
            attempt,
            expires_at_ms: self.expires_at_ms,
        }
    }
}

/// Kind tag of the hook prompt line.
pub const HOOK_PROMPT_KIND: &str = "parnote-walletd-confirm-prompt";
/// Hook protocol version. `2` dropped `confirm_code` and `summary_digest`
/// from the prompt and `approve` / `mismatch` from the reply (`Razzer R2 P4`).
pub const HOOK_PROTOCOL_V: u64 = 2;
/// Entries walletd accepts for one intent before it cancels it with
/// `confirm_mismatch`.
pub const CONFIRM_ATTEMPTS: u32 = 3;

/// The prompt line written to a hook program: the summary, the attempt
/// number (`0`, then `1` and `2` after a mismatch) and the deadline. It has
/// no `confirm_code` and no `summary_digest` field, by construction: the code
/// is `u64_be(digest[0..8]) mod 10^6`, so either would let a hook approve.
#[derive(Debug, Clone, PartialEq)]
pub struct HookPrompt {
    pub intent_id: String,
    pub summary: Value,
    pub attempt: u32,
    pub expires_at_ms: u64,
}

impl HookPrompt {
    pub fn to_json(&self) -> Value {
        json!({
            "kind": HOOK_PROMPT_KIND,
            "v": HOOK_PROTOCOL_V,
            "intent_id": self.intent_id,
            "summary": self.summary,
            "attempt": self.attempt,
            "expires_at_ms": self.expires_at_ms,
        })
    }

    /// Strict: the kind, version `2`, every field, an attempt below
    /// [`CONFIRM_ATTEMPTS`], and no `confirm_code` or `summary_digest` key (a
    /// prompt carrying either is refused rather than silently ignored).
    pub fn from_json(v: &Value) -> Option<Self> {
        if v.get("kind")?.as_str()? != HOOK_PROMPT_KIND
            || v.get("v")?.as_u64()? != HOOK_PROTOCOL_V
            || v.get("confirm_code").is_some()
            || v.get("summary_digest").is_some()
        {
            return None;
        }
        let attempt = u32::try_from(v.get("attempt")?.as_u64()?).ok().filter(|a| *a < CONFIRM_ATTEMPTS)?;
        Some(HookPrompt {
            intent_id: v.get("intent_id")?.as_str()?.to_owned(),
            summary: v.get("summary")?.clone(),
            attempt,
            expires_at_ms: v.get("expires_at_ms")?.as_u64()?,
        })
    }
}

/// What a dialog collected for one attempt: never a decision on the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// The user typed this (trimmed, not a deny word); walletd compares it.
    Code(String),
    Deny,
    Timeout,
    Unavailable(String),
}

impl Entry {
    /// One typed line: empty, `n`, `no` or `deny` denies; anything else is a
    /// code for walletd to check.
    pub fn typed(line: &str) -> Self {
        let t = line.trim();
        if t.is_empty() || matches!(t, "n" | "no" | "deny") { Entry::Deny } else { Entry::Code(t.to_owned()) }
    }

    /// The hook reply line.
    pub fn to_json(&self) -> Value {
        match self {
            Entry::Code(code) => json!({"verdict": "entered", "code": code}),
            Entry::Deny => json!({"verdict": "deny"}),
            Entry::Timeout => json!({"verdict": "timeout"}),
            Entry::Unavailable(r) => json!({"verdict": "unavailable", "reason": r}),
        }
    }

    /// Parses a hook reply. A hook cannot approve: the protocol `1` verdicts
    /// `approve` and `mismatch` are refused like any unknown verdict.
    pub fn from_json(v: &Value) -> Option<Self> {
        match v.get("verdict")?.as_str()? {
            "entered" => Some(Entry::typed(v.get("code")?.as_str()?)),
            "deny" => Some(Entry::Deny),
            "timeout" => Some(Entry::Timeout),
            "unavailable" => Some(Entry::Unavailable(v.get("reason").and_then(Value::as_str).unwrap_or("").into())),
            _ => None,
        }
    }
}

/// Constant-time code comparison (the length is not secret: always 6).
fn code_matches(typed: &str, want: &str) -> bool {
    use subtle::ConstantTimeEq;
    let (t, w) = (typed.as_bytes(), want.as_bytes());
    t.len() == w.len() && bool::from(t.ct_eq(w))
}

/// walletd's side of every confirmer: asks `ask` for up to
/// [`CONFIRM_ATTEMPTS`] entries, each bounded by what is left of `within`,
/// and compares each entered code with `p.confirm_code` in constant time.
/// Only a match is [`Verdict::Approve`]; the third mismatch is
/// [`Verdict::Mismatch`]. `ask` never sees the code. A raised `cancel` stops
/// before the next attempt.
pub fn check_entries(
    p: &ConfirmPrompt,
    within: Duration,
    cancel: &AtomicBool,
    mut ask: impl FnMut(&HookPrompt, Duration) -> Entry,
) -> Verdict {
    let deadline = Instant::now() + within;
    for attempt in 0..CONFIRM_ATTEMPTS {
        if cancel.load(Ordering::SeqCst) {
            return Verdict::Unavailable("cancelled".into());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Verdict::Timeout;
        }
        match ask(&p.hook_prompt(attempt), left) {
            Entry::Code(c) => match Entry::typed(&c) {
                Entry::Code(t) if code_matches(&t, &p.confirm_code) => return Verdict::Approve { code: t },
                Entry::Code(_) => {}
                _ => return Verdict::Deny,
            },
            Entry::Deny => return Verdict::Deny,
            Entry::Timeout => return Verdict::Timeout,
            Entry::Unavailable(r) => return Verdict::Unavailable(r),
        }
    }
    Verdict::Mismatch
}

/// A confirmer's answer, inside walletd (never parsed from a hook).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The user approved by typing this code.
    Approve {
        code: String,
    },
    Deny,
    /// The user typed a code that does not match, three times.
    Mismatch,
    Timeout,
    Unavailable(String),
}

/// A source of human verdicts outside the IPC socket. `cancel` is raised
/// when the intent is cancelled meanwhile (`swap.cancel`): the confirmer
/// stops asking at once (its verdict is then ignored).
pub trait Confirmer: Send + Sync + core::fmt::Debug {
    fn confirm(&self, prompt: &ConfirmPrompt, within: Duration, cancel: &AtomicBool) -> Verdict;
    fn name(&self) -> &'static str;
}

/// Never approves.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoConfirmer;

impl Confirmer for NoConfirmer {
    fn confirm(&self, _p: &ConfirmPrompt, _within: Duration, _cancel: &AtomicBool) -> Verdict {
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
/// the fee lines. Never the `confirm_code` nor the `summary_digest` it is
/// derived from (a [`HookPrompt`] has neither): the user must read the code
/// in Parnote Studio and type it here.
pub fn summary_text(p: &HookPrompt) -> String {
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
    out
}

/// How often a waiting terminal dialog looks at its cancel flag.
const CANCEL_POLL: Duration = Duration::from_millis(100);

/// One terminal attempt: attempt `0` renders the summary (lines typed
/// before it belong to nobody and are dropped); a later attempt says the
/// previous code did not match. Reads one line ([`Entry::typed`]); the code
/// is checked by walletd ([`check_entries`]), never here. A raised `cancel`
/// ends the dialog at once.
pub fn tty_entry(
    p: &HookPrompt,
    lines: &Receiver<String>,
    out: &mut dyn Write,
    within: Duration,
    cancel: &AtomicBool,
) -> Entry {
    let deadline = Instant::now() + within;
    if p.attempt == 0 {
        while lines.try_recv().is_ok() {}
        let _ = write!(out, "\n{}", summary_text(p));
    } else {
        let _ = writeln!(out, "code does not match");
    }
    let _ = write!(out, "Type the confirm code shown in Parnote Studio to approve (Enter denies): ");
    let _ = out.flush();
    let line = loop {
        if cancel.load(Ordering::SeqCst) {
            let _ = writeln!(out, "\ncancelled");
            return Entry::Unavailable("cancelled".into());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let _ = writeln!(out, "\ntimed out");
            return Entry::Timeout;
        }
        match lines.recv_timeout(left.min(CANCEL_POLL)) {
            Ok(l) => break l,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Entry::Unavailable("tty_closed".into()),
        }
    };
    Entry::typed(&line)
}

/// The in-process terminal dialog: [`tty_entry`] per attempt, checked by
/// [`check_entries`]. Up to three typed lines; an empty line, `n`, `no` or
/// `deny` denies; only the exact code approves; three mismatches are
/// [`Verdict::Mismatch`] (the intent is cancelled with `E_CONFIRM_MISMATCH`).
pub fn dialog(
    p: &ConfirmPrompt,
    lines: &Receiver<String>,
    out: &mut dyn Write,
    within: Duration,
    cancel: &AtomicBool,
) -> Verdict {
    let v = check_entries(p, within, cancel, |hp, left| tty_entry(hp, lines, out, left, cancel));
    let _ = match &v {
        Verdict::Approve { .. } => writeln!(out, "approved"),
        Verdict::Deny => writeln!(out, "denied"),
        Verdict::Mismatch => writeln!(out, "code does not match"),
        Verdict::Timeout | Verdict::Unavailable(_) => Ok(()),
    };
    v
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

impl TtyConfirmer {
    /// One terminal attempt for the hook dialog program ([`tty_entry`]).
    pub fn entry(&self, p: &HookPrompt, within: Duration, cancel: &AtomicBool) -> Entry {
        let lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = self.out.lock().unwrap_or_else(|e| e.into_inner());
        tty_entry(p, &lines, &mut *out, within, cancel)
    }
}

impl Confirmer for TtyConfirmer {
    fn confirm(&self, p: &ConfirmPrompt, within: Duration, cancel: &AtomicBool) -> Verdict {
        let lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = self.out.lock().unwrap_or_else(|e| e.into_inner());
        dialog(p, &lines, &mut *out, within, cancel)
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

impl HookConfirmer {
    /// `parnote-walletd confirm`, from the running executable.
    pub fn self_dialog() -> io::Result<Self> {
        Ok(HookConfirmer { program: std::env::current_exe()?, args: vec!["confirm".into()] })
    }
}

impl HookConfirmer {
    /// One hook run for one attempt: writes the [`HookPrompt`] (no code) and
    /// reads one [`Entry`]. A hook reply of `approve` or `mismatch`
    /// (protocol `1`) is `hook_bad_output`: a hook supplies input only.
    fn ask(&self, hp: &HookPrompt, within: Duration, cancel: &AtomicBool) -> Entry {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        let line = format!("{}\n", hp.to_json());
        let deadline = Instant::now() + within;
        match crate::child::run(cmd, crate::child::Input::BytesHeld(line.as_bytes()), deadline, cancel) {
            crate::child::ChildEnd::SpawnFailed => Entry::Unavailable("hook_spawn_failed".into()),
            crate::child::ChildEnd::TimedOut => Entry::Timeout,
            crate::child::ChildEnd::Aborted => Entry::Unavailable("cancelled".into()),
            crate::child::ChildEnd::Exited { code: Some(0), line } => {
                match crate::frame::parse_strict(&line).ok().and_then(|v| Entry::from_json(&v)) {
                    Some(e) => e,
                    None => Entry::Unavailable("hook_bad_output".into()),
                }
            }
            crate::child::ChildEnd::Exited { .. } => Entry::Unavailable("hook_exit_status".into()),
        }
    }
}

impl Confirmer for HookConfirmer {
    /// Runs the hook once per attempt (`attempt` `0`, `1`, `2`), all within
    /// the intent's remaining lifetime, and checks every entered code itself
    /// ([`check_entries`]).
    fn confirm(&self, p: &ConfirmPrompt, within: Duration, cancel: &AtomicBool) -> Verdict {
        check_entries(p, within, cancel, |hp, left| self.ask(hp, left, cancel))
    }

    fn name(&self) -> &'static str {
        "hook"
    }
}

/// Raised in the hook dialog program once walletd closes its stdin
/// (`swap.cancel`, a timeout, or walletd gone): open dialogs are killed.
static HOOK_ABORT: AtomicBool = AtomicBool::new(false);

/// The `parnote-walletd confirm` dialog program: one [`HookPrompt`] line on
/// stdin (never the code), one entry in a desktop dialog (Linux `zenity` or
/// `kdialog` at their fixed system paths, see [`crate::gui_dialog`]) or else
/// on the controlling terminal, one [`Entry`] line on stdout. walletd checks
/// the code and runs the program again for the next attempt. The end of
/// stdin (walletd gave up) aborts the dialog.
pub fn hook_main(now_ms: u64) -> i32 {
    let mut line = String::new();
    {
        let mut stdin = io::stdin().lock().take(crate::frame::MAX_FRAME as u64 * 2);
        if stdin.read_line(&mut line).is_err() {
            return 2;
        }
    }
    let Some(prompt) = crate::frame::parse_strict(line.trim_end()).ok().and_then(|v| HookPrompt::from_json(&v)) else {
        return 2;
    };
    // Watch for walletd closing stdin: nothing else is ever written there.
    let _ = std::thread::Builder::new().name("confirm-stdin".into()).spawn(|| {
        let mut sink = [0u8; 64];
        loop {
            match io::stdin().lock().read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        HOOK_ABORT.store(true, Ordering::SeqCst);
    });
    let deadline = Instant::now() + Duration::from_millis(prompt.expires_at_ms.saturating_sub(now_ms));
    let gui = crate::gui_dialog::pick_from_env().and_then(|d| {
        match crate::gui_dialog::run_dialog(
            &d,
            &prompt,
            deadline.saturating_duration_since(Instant::now()),
            &HOOK_ABORT,
        ) {
            crate::gui_dialog::GuiResult::Entry(e) => Some(e),
            crate::gui_dialog::GuiResult::Fallback(_) => None,
        }
    });
    let entry = match gui {
        Some(e) => e,
        None if HOOK_ABORT.load(Ordering::SeqCst) => Entry::Timeout,
        None => match TtyConfirmer::open() {
            Ok(t) => t.entry(&prompt, deadline.saturating_duration_since(Instant::now()), &HOOK_ABORT),
            Err(_) => Entry::Unavailable("no_tty".into()),
        },
    };
    println!("{}", entry.to_json());
    0
}

/// The queue and the prompt being asked, under one lock so a cancel can
/// never fall between the two.
#[derive(Debug, Default)]
struct QueueState {
    q: VecDeque<ConfirmPrompt>,
    /// The prompt the confirmer is asking about, and its cancel flag.
    active: Option<(String, Arc<AtomicBool>)>,
}

/// Prompts waiting for the confirmer, oldest first.
#[derive(Debug, Default)]
pub struct ConfirmQueue {
    st: Mutex<QueueState>,
    cv: Condvar,
    stop: AtomicBool,
}

impl ConfirmQueue {
    fn state(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn push(&self, p: ConfirmPrompt) {
        self.state().q.push_back(p);
        self.cv.notify_one();
    }

    pub fn len(&self) -> usize {
        self.state().q.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `swap.cancel`: drops the intent's queued prompts and raises the cancel
    /// flag of the one being asked, if it is this intent's. Returns whether
    /// an active confirmer was told to stop.
    pub fn cancel(&self, intent_id: &str) -> bool {
        let mut g = self.state();
        g.q.retain(|p| p.intent_id != intent_id);
        match &g.active {
            Some((id, flag)) if id == intent_id => {
                flag.store(true, Ordering::SeqCst);
                true
            }
            _ => false,
        }
    }

    /// The intent being asked about (tests and audits).
    pub fn active(&self) -> Option<String> {
        self.state().active.as_ref().map(|(id, _)| id.clone())
    }

    fn take(g: &mut QueueState) -> Option<(ConfirmPrompt, Arc<AtomicBool>)> {
        let p = g.q.pop_front()?;
        let flag = Arc::new(AtomicBool::new(false));
        g.active = Some((p.intent_id.clone(), flag.clone()));
        Some((p, flag))
    }

    /// Takes the next prompt and marks it the one being asked, with its
    /// cancel flag (the deterministic driver and tests; no IPC path).
    pub fn pop(&self) -> Option<(ConfirmPrompt, Arc<AtomicBool>)> {
        Self::take(&mut self.state())
    }

    fn wait_pop(&self) -> Option<(ConfirmPrompt, Arc<AtomicBool>)> {
        let mut g = self.state();
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return None;
            }
            if let Some(x) = Self::take(&mut g) {
                return Some(x);
            }
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// The prompt being asked about was answered.
    pub fn done(&self) {
        self.state().active = None;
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

/// Asks `confirmer` about one prompt and applies the verdict. A prompt
/// cancelled meanwhile is skipped whatever the confirmer answered.
fn handle(daemon: &Daemon, confirmer: &dyn Confirmer, p: ConfirmPrompt, cancel: &AtomicBool) -> Outcome {
    let Some(within) = daemon.time_left(&p.intent_id) else {
        return Outcome::Skipped;
    };
    let verdict = confirmer.confirm(&p, within, cancel);
    if cancel.load(Ordering::SeqCst) {
        return Outcome::Skipped;
    }
    match verdict {
        Verdict::Approve { code } => {
            let gesture = OobGesture::new();
            match daemon.confirm_with_gesture(&gesture, &p.intent_id, &code) {
                Ok(it) => Outcome::Confirmed(it),
                Err(e) => Outcome::Rejected(e),
            }
        }
        Verdict::Deny => Outcome::Rejected(daemon.cancel_from_confirmer(&p.intent_id, "confirm_denied")),
        Verdict::Mismatch => Outcome::Rejected(daemon.cancel_from_confirmer(&p.intent_id, "confirm_mismatch")),
        Verdict::Timeout => Outcome::Rejected(daemon.cancel_from_confirmer(&p.intent_id, "confirmer_timeout")),
        Verdict::Unavailable(_) => {
            Outcome::Rejected(daemon.cancel_from_confirmer(&p.intent_id, "confirmer_unavailable"))
        }
    }
}

/// Processes every queued prompt synchronously (the deterministic driver).
pub fn drain(daemon: &Daemon, confirmer: &dyn Confirmer) -> Vec<Outcome> {
    let mut out = Vec::new();
    while let Some((p, flag)) = daemon.confirm_queue().pop() {
        out.push(handle(daemon, confirmer, p, &flag));
        daemon.confirm_queue().done();
    }
    out
}

/// The production worker: one prompt at a time until shutdown.
pub fn spawn_worker(daemon: Arc<Daemon>, confirmer: Arc<dyn Confirmer>) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name("walletd-confirmer".into()).spawn(move || {
        while let Some((p, flag)) = daemon.confirm_queue().wait_pop() {
            let _ = handle(&daemon, confirmer.as_ref(), p, &flag);
            daemon.confirm_queue().done();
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
    fn confirm(&self, p: &ConfirmPrompt, _within: Duration, _cancel: &AtomicBool) -> Verdict {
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
        let v = dialog(&prompt(), &rx, &mut out, Duration::from_millis(300), &AtomicBool::new(false));
        h.join().unwrap();
        (v, String::from_utf8(out).unwrap())
    }

    #[test]
    fn tty_dialog_shows_summary_but_never_the_code_or_digest() {
        let (v, out) = run(&["042917"]);
        assert_eq!(v, Verdict::Approve { code: "042917".into() });
        assert!(out.contains("zephyr:ZPH"));
        assert!(!out.contains(&"cd".repeat(32)) && !out.contains("summary_digest"), "{out}");
        assert!(!out.contains("042917"), "the prompt never displays the confirm code: {out}");
        assert!(!summary_text(&prompt().hook_prompt(0)).contains("042917"));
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
        assert!(summary_text(&p.hook_prompt(0)).contains("The maker locks 1010000000 lamports"));
    }

    #[test]
    fn tty_dialog_deny_retry_and_timeout() {
        assert_eq!(run(&[""]).0, Verdict::Deny);
        assert_eq!(run(&["no"]).0, Verdict::Deny);
        assert_eq!(run(&["1", "042917"]).0, Verdict::Approve { code: "042917".into() });
        // Three wrong codes are a mismatch, never an approval.
        assert_eq!(run(&["1", "2", "3"]).0, Verdict::Mismatch);
        assert_eq!(run(&[]).0, Verdict::Timeout);
    }

    #[test]
    fn tty_dialog_ignores_lines_typed_before_the_prompt() {
        let (tx, rx) = mpsc::channel();
        tx.send("042917".to_owned()).unwrap();
        let mut out = Vec::new();
        let v = dialog(&prompt(), &rx, &mut out, Duration::from_millis(50), &AtomicBool::new(false));
        assert_eq!(v, Verdict::Timeout);
    }

    #[test]
    fn tty_dialog_stops_when_cancelled() {
        let (_tx, rx) = mpsc::channel::<String>();
        let mut out = Vec::new();
        let flag = AtomicBool::new(true);
        let t = Instant::now();
        let v = dialog(&prompt(), &rx, &mut out, Duration::from_secs(30), &flag);
        assert_eq!(v, Verdict::Unavailable("cancelled".into()));
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    /// `Razzer R2 P4`: the hook prompt never carries the confirm code, and a
    /// prompt that does (or a protocol `1` prompt) is refused by the hook.
    #[test]
    fn hook_prompt_never_serializes_the_confirm_code() {
        let p = prompt();
        for a in 0..CONFIRM_ATTEMPTS {
            let hp = p.hook_prompt(a);
            let wire = hp.to_json().to_string();
            assert!(!wire.contains("042917"), "the hook prompt never carries the code: {wire}");
            assert!(!wire.contains("confirm_code"), "{wire}");
            assert_eq!(HookPrompt::from_json(&hp.to_json()), Some(hp));
        }
        let mut leaky = p.hook_prompt(0).to_json();
        leaky["confirm_code"] = json!("042917");
        assert_eq!(HookPrompt::from_json(&leaky), None, "a prompt with a code is refused");
        let mut digest = p.hook_prompt(0).to_json();
        digest["summary_digest"] = json!(p.summary_digest);
        assert_eq!(HookPrompt::from_json(&digest), None, "a prompt with the digest is refused");
        let mut v1 = p.hook_prompt(0).to_json();
        v1["v"] = json!(1);
        assert_eq!(HookPrompt::from_json(&v1), None);
        let mut a3 = p.hook_prompt(0).to_json();
        a3["attempt"] = json!(CONFIRM_ATTEMPTS);
        assert_eq!(HookPrompt::from_json(&a3), None);
    }

    /// `Razzer R2 P4`, closed completely: the code is a public function of
    /// the digest, so neither the real `confirm_code` (derived with
    /// [`crate::intent::confirm_code`] from a real summary digest) nor the
    /// digest itself, in hex, appears in anything a hook receives or shows.
    #[test]
    fn hook_prompt_carries_neither_the_real_code_nor_its_digest() {
        let summary = json!({
            "pair": "zephyr:ZPH", "direction": "sol_to_zph", "amount_in": "1000000000",
            "taker_role": "alice", "payout_lamports": "1000000000", "deployer_fee_bps": 50,
            "deployer_fee_lamports": "5000000", "claim_stipend_lamports": "5000000",
            "vault_required_lamports": "1010000000", "taker_sol_credit_lamports": "0",
        });
        let d = crate::intent::Summary::new(summary.clone()).digest().unwrap();
        let code = crate::intent::confirm_code(&d);
        let hex = parnote_sdk_core::hex::encode(&d);
        let p = ConfirmPrompt {
            intent_id: "ab".repeat(16),
            summary,
            summary_digest: hex.clone(),
            confirm_code: code.clone(),
            expires_at_ms: 1,
        };
        for a in 0..CONFIRM_ATTEMPTS {
            let hp = p.hook_prompt(a);
            let wire = hp.to_json().to_string();
            for leak in [code.as_str(), hex.as_str(), &hex[..16], "confirm_code", "summary_digest"] {
                assert!(!wire.contains(leak), "the hook prompt leaks {leak}: {wire}");
            }
            let text = summary_text(&hp);
            assert!(!text.contains(&hex[..16]) && !text.contains("summary_digest"), "{text}");
            assert!(text.contains("zephyr:ZPH") && text.contains("You lock 1010000000 lamports"), "{text}");
        }
        // The code still approves through walletd's own comparison.
        let v = check_entries(&p, Duration::from_secs(5), &AtomicBool::new(false), |_, _| Entry::Code(code.clone()));
        assert_eq!(v, Verdict::Approve { code });
    }

    #[test]
    fn hook_entry_json_roundtrip_and_no_hook_side_approval() {
        for e in [Entry::Code("000001".into()), Entry::Deny, Entry::Timeout, Entry::Unavailable("x".into())] {
            assert_eq!(Entry::from_json(&e.to_json()), Some(e));
        }
        assert_eq!(Entry::from_json(&json!({"verdict": "entered", "code": " no "})), Some(Entry::Deny));
        assert_eq!(Entry::from_json(&json!({"verdict": "entered"})), None);
        // Protocol 1 decisions are not accepted from a hook.
        assert_eq!(Entry::from_json(&json!({"verdict": "approve", "code": "042917"})), None);
        assert_eq!(Entry::from_json(&json!({"verdict": "mismatch"})), None);
        assert_eq!(Entry::from_json(&json!({"verdict": "yes"})), None);
    }

    /// walletd itself checks every entry, three attempts at most, and the
    /// asking side only ever sees code-free prompts.
    #[test]
    fn check_entries_compares_in_walletd_with_three_attempts() {
        let p = prompt();
        let no = AtomicBool::new(false);
        let w = Duration::from_secs(5);
        let mut seen = vec![];
        let v = check_entries(&p, w, &no, |hp, _| {
            seen.push(hp.attempt);
            assert!(!hp.to_json().to_string().contains("042917"));
            Entry::Code("111111".into())
        });
        assert_eq!(v, Verdict::Mismatch);
        assert_eq!(seen, [0, 1, 2], "exactly three attempts");
        let v = check_entries(&p, w, &no, |hp, _| Entry::Code(if hp.attempt == 2 { "042917" } else { "0" }.into()));
        assert_eq!(v, Verdict::Approve { code: "042917".into() });
        // Same length, one digit off; a longer string with the code as prefix.
        assert_eq!(check_entries(&p, w, &no, |_, _| Entry::Code("042918".into())), Verdict::Mismatch);
        assert_eq!(check_entries(&p, w, &no, |_, _| Entry::Code("0429170".into())), Verdict::Mismatch);
        assert_eq!(check_entries(&p, w, &no, |_, _| Entry::Code("deny".into())), Verdict::Deny);
        assert_eq!(check_entries(&p, w, &no, |_, _| Entry::Timeout), Verdict::Timeout);
        assert_eq!(check_entries(&p, Duration::ZERO, &no, |_, _| unreachable!()), Verdict::Timeout);
        let yes = AtomicBool::new(true);
        assert_eq!(check_entries(&p, w, &yes, |_, _| unreachable!()), Verdict::Unavailable("cancelled".into()));
    }

    #[cfg(unix)]
    #[test]
    fn hook_confirmer_runs_a_program_and_checks_its_entry() {
        let t = tempfile::tempdir().unwrap();
        let log = t.path().join("stdin.log");
        let script = |name: &str, body: &str| {
            use std::os::unix::fs::PermissionsExt;
            let p = t.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            p
        };
        // Records every prompt line it is given; would deny if it ever saw the code.
        let ok = script(
            "ok",
            &format!(
                r#"read line; printf '%s\n' "$line" >> '{}'; case "$line" in *042917*) echo '{{"verdict":"deny"}}';; *) echo '{{"verdict":"entered","code":"042917"}}';; esac"#,
                log.display()
            ),
        );
        let wrong = script(
            "wrong",
            &format!(
                r#"read line; printf '%s\n' "$line" >> '{}'; echo '{{"verdict":"entered","code":"111111"}}'"#,
                log.display()
            ),
        );
        let third = script(
            "third",
            r#"read line; case "$line" in *'"attempt":2'*) echo '{"verdict":"entered","code":"042917"}';; *) echo '{"verdict":"entered","code":"000000"}';; esac"#,
        );
        let legacy = script("legacy", r#"read line; echo '{"verdict":"approve","code":"042917"}'"#);
        let deny = script("deny", r#"read line; echo '{"verdict":"deny"}'"#);
        let bad = script("bad", r#"read line; echo 'approve'"#);
        let fail = script("fail", r#"read line; echo '{"verdict":"entered","code":"042917"}'; exit 3"#);
        let slow = script("slow", "read line; sleep 5; echo '{\"verdict\":\"deny\"}'");
        let h = |p: PathBuf| HookConfirmer { program: p, args: vec![] };
        let w = Duration::from_secs(5);
        let no = AtomicBool::new(false);
        assert_eq!(h(ok).confirm(&prompt(), w, &no), Verdict::Approve { code: "042917".into() });
        assert_eq!(h(wrong).confirm(&prompt(), w, &no), Verdict::Mismatch);
        let lines = std::fs::read_to_string(&log).unwrap();
        // Regression (Razzer R2 P4): no prompt handed to a hook carries the code.
        assert!(!lines.contains("042917") && !lines.contains("confirm_code"), "{lines}");
        assert!(!lines.contains(&"cd".repeat(32)) && !lines.contains("summary_digest"), "{lines}");
        assert_eq!(lines.lines().count(), 4, "one run for `ok`, three for `wrong`: {lines}");
        for a in 0..3 {
            assert!(lines.contains(&format!("\"attempt\":{a}")), "{lines}");
        }
        assert_eq!(h(third).confirm(&prompt(), w, &no), Verdict::Approve { code: "042917".into() });
        assert_eq!(h(legacy).confirm(&prompt(), w, &no), Verdict::Unavailable("hook_bad_output".into()));
        assert_eq!(h(deny).confirm(&prompt(), w, &no), Verdict::Deny);
        assert_eq!(h(bad).confirm(&prompt(), w, &no), Verdict::Unavailable("hook_bad_output".into()));
        assert_eq!(h(fail).confirm(&prompt(), w, &no), Verdict::Unavailable("hook_exit_status".into()));
        assert_eq!(h(slow).confirm(&prompt(), Duration::from_millis(200), &no), Verdict::Timeout);
        assert_eq!(
            h(t.path().join("missing")).confirm(&prompt(), w, &no),
            Verdict::Unavailable("hook_spawn_failed".into())
        );
        // A hook whose dialog leaves a background child holding stdout
        // (a D-Bus or accessibility daemon) answers without a hang.
        let inherit = script("inherit", r#"read line; sleep 30 & echo '{"verdict":"deny"}'; exit 0"#);
        let t0 = Instant::now();
        assert_eq!(h(inherit).confirm(&prompt(), Duration::from_secs(20), &no), Verdict::Deny);
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    }

    #[cfg(unix)]
    #[test]
    fn cancel_terminates_an_in_flight_hook_promptly() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("hang");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&p, "#!/bin/sh\nread line; sleep 60\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let q = Arc::new(ConfirmQueue::default());
        q.push(prompt());
        let (pr, flag) = q.pop().unwrap();
        assert_eq!(q.active().as_deref(), Some(pr.intent_id.as_str()));
        let q2 = q.clone();
        let id = pr.intent_id.clone();
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            assert!(q2.cancel(&id), "the active prompt was told to stop");
        });
        let t0 = Instant::now();
        let v = HookConfirmer { program: p, args: vec![] }.confirm(&pr, Duration::from_secs(30), &flag);
        canceller.join().unwrap();
        assert_eq!(v, Verdict::Unavailable("cancelled".into()));
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        q.done();
        assert_eq!(q.active(), None);
        // A queued (not yet asked) prompt is dropped by the cancel.
        q.push(prompt());
        assert!(!q.cancel(&prompt().intent_id));
        assert!(q.is_empty());
    }
}
