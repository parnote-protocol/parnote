// SPDX-License-Identifier: AGPL-3.0-or-later
//! The swap executor: what happens after the out-of-band confirmer moved an
//! intent to `confirmed`.
//!
//! The executor owns no protocol logic. It hands the confirmed job to a
//! [`SwapEngine`] (the real one is [`crate::engine::FfiSwapEngine`] over
//! `parnote-ffi-common`'s `CommonSwapSession`), turns every engine event into
//! the flat escrow object of `swap.status` and the `swap.state` push, and
//! signs the `OriginReceipt` once the swap reaches a terminal outcome.
//!
//! Escrow states shown to Studio (`Open`, `Ready`, `Claimed`, `Refunded`,
//! `Punished`, `Cancelled`, `Settled`) are derived from walletd's own signed
//! escrow instructions, the engine's decisions (a sweep after the maker's
//! `claim`, a lock after the maker's `open`) and the final outcome. They are
//! display only: the engine decides from its quorum observation of the chain.
//!
//! Only [`crate::daemon::Daemon`] submits jobs, and only from
//! `confirm_with_gesture`, which requires the confirmer's `OobGesture`: no IPC
//! path reaches the executor.

use std::time::Duration;

use serde_json::{Value, json};

use crate::error::ErrorCode;
use crate::nodes::NodeObs;

/// Where the swap is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    #[default]
    Negotiating,
    Opening,
    Locking,
    Waiting,
    Claiming,
    Sweeping,
    Refunding,
    Settling,
    Done,
    Failed,
}

impl Phase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Phase::Negotiating => "negotiating",
            Phase::Opening => "opening",
            Phase::Locking => "locking",
            Phase::Waiting => "waiting",
            Phase::Claiming => "claiming",
            Phase::Sweeping => "sweeping",
            Phase::Refunding => "refunding",
            Phase::Settling => "settling",
            Phase::Done => "done",
            Phase::Failed => "failed",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Phase::Done | Phase::Failed)
    }
}

/// The escrow progression of the plan (`PARNOTE_STUDIO_M2_PLAN.md` Section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscrowState {
    Open,
    Ready,
    Claimed,
    Refunded,
    Punished,
    Cancelled,
    Settled,
}

impl EscrowState {
    pub const fn as_str(self) -> &'static str {
        match self {
            EscrowState::Open => "Open",
            EscrowState::Ready => "Ready",
            EscrowState::Claimed => "Claimed",
            EscrowState::Refunded => "Refunded",
            EscrowState::Punished => "Punished",
            EscrowState::Cancelled => "Cancelled",
            EscrowState::Settled => "Settled",
        }
    }
}

/// The escrow instructions walletd may sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IxKind {
    OpenSwapPublic,
    SetReady,
    Claim,
    Refund,
    Punish,
    CancelMutual,
    CloseUnfunded,
    SettlePublic,
    CloseSettledState,
    Other,
}

impl IxKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            IxKind::OpenSwapPublic => "open_swap_public",
            IxKind::SetReady => "set_ready",
            IxKind::Claim => "claim",
            IxKind::Refund => "refund",
            IxKind::Punish => "punish",
            IxKind::CancelMutual => "cancel_mutual",
            IxKind::CloseUnfunded => "close_unfunded",
            IxKind::SettlePublic => "settle_public",
            IxKind::CloseSettledState => "close_settled_state",
            IxKind::Other => "other",
        }
    }
}

/// How a swap ended, from the taker's side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The taker received the counter asset (Alice got ZPH, Bob got SOL).
    Completed,
    /// The taker's own funds came back (refund or sweep back).
    Refunded,
    /// Nothing was ever locked on chain.
    NeverOpened,
    /// Alice was punished (Bob claimed the vault after `T_2`).
    Punished,
}

impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Outcome::Completed => "completed",
            Outcome::Refunded => "refunded",
            Outcome::NeverOpened => "never_opened",
            Outcome::Punished => "punished",
        }
    }
}

/// Everything the engine reports while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    Phase(Phase, String),
    /// Terms agreed and the session's WAL exists.
    Negotiated {
        swap_id: String,
        escrow_pda: String,
        t_ready_deadline: i64,
        t2: i64,
        claim_window: u32,
        announcement_hash: String,
        announcement_sig: String,
    },
    EscrowTx(IxKind, String),
    /// The maker's transition the engine inferred from its own decision.
    Inferred(EscrowState),
    ZephyrLock(String),
    ZephyrSweep(String),
    Confirmations(u64),
    Finished(Outcome),
}

/// A confirmed intent, as the engine gets it.
#[derive(Debug, Clone)]
pub struct SwapJob {
    pub intent_id: String,
    /// The confirmed summary (its digest is what the user approved).
    pub summary: Value,
    pub summary_digest: String,
    /// The raw firm quote fetched at `swap.prepare` (strict JSON).
    pub quote: Value,
    /// A resumed job carries its swap id (WAL on disk).
    pub resume_swap_id: Option<String>,
}

impl SwapJob {
    pub fn str(&self, k: &str) -> &str {
        self.summary.get(k).and_then(Value::as_str).unwrap_or("")
    }

    /// Node A and Node B as recorded in the summary at decision time.
    pub fn nodes(&self) -> (Option<NodeObs>, Option<NodeObs>) {
        let one = |k: &str| -> Option<NodeObs> {
            let n = self.summary.get(k)?;
            let height = n.get("height").and_then(Value::as_u64)?;
            let top: [u8; 32] = parnote_sdk_core::hex::decode_n(n.get("top_hash").and_then(Value::as_str)?).ok()?;
            Some(NodeObs { height, top_hash: top })
        };
        (one("node_a"), one("node_b"))
    }
}

/// Why a job stopped without a terminal outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecFailure {
    pub code: ErrorCode,
    pub reason: String,
}

impl ExecFailure {
    pub fn new(code: ErrorCode, reason: impl Into<String>) -> Self {
        ExecFailure { code, reason: reason.into() }
    }
}

/// What the executor offers the engine while a job runs.
pub trait EngineCtx {
    fn event(&mut self, e: EngineEvent);
    /// Sleeps up to `d`; `false` when walletd is shutting down.
    fn sleep(&mut self, d: Duration) -> bool;
    fn now_ms(&self) -> u64;
}

/// The engine contract.
pub trait SwapEngine: Send + Sync + core::fmt::Debug {
    fn name(&self) -> &'static str;
    /// Runs one job to a terminal outcome (also announced as
    /// [`EngineEvent::Finished`]) or a failure.
    fn execute(&self, job: &SwapJob, seed: &[u8; 64], ctx: &mut dyn EngineCtx) -> Result<Outcome, ExecFailure>;
    /// The wallet's public Solana address and lamports.
    fn sol_balance(&self, seed: &[u8; 64]) -> Result<(String, u64), String>;
    /// Jobs whose WAL exists and whose swap has not finished (resumed at
    /// start).
    fn pending_jobs(&self) -> Vec<SwapJob> {
        Vec::new()
    }
}

/// The flat escrow object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EscrowView {
    pub phase: Phase,
    pub state: Option<EscrowState>,
    pub reason: String,
    pub at_ms: u64,
    pub swap_id: Option<String>,
    pub escrow_pda: Option<String>,
    pub sig_open: Option<String>,
    pub sig_set_ready: Option<String>,
    pub sig_claim: Option<String>,
    pub sig_refund: Option<String>,
    pub settle_ix: Option<String>,
    pub sig_settle: Option<String>,
    pub zephyr_lock_txid: Option<String>,
    pub zephyr_sweep_txid: Option<String>,
    pub zephyr_confirmations: u64,
    pub t_ready_deadline: Option<i64>,
    pub t_claim_deadline: Option<i64>,
    pub t2: Option<i64>,
    pub claim_window: Option<u32>,
    pub receipt: bool,
    pub error_code: Option<&'static str>,
    pub error_reason: Option<String>,
    pub outcome: Option<Outcome>,
    pub announcement_hash: String,
    pub announcement_sig: String,
}

impl EscrowView {
    pub fn to_json(&self) -> Value {
        json!({
            "phase": self.phase.as_str(),
            "state": self.state.map(EscrowState::as_str),
            "reason": self.reason,
            "at_ms": self.at_ms,
            "swap_id": self.swap_id,
            "escrow_pda": self.escrow_pda,
            "sig_open": self.sig_open,
            "sig_set_ready": self.sig_set_ready,
            "sig_claim": self.sig_claim,
            "sig_refund": self.sig_refund,
            "settle_ix": self.settle_ix,
            "sig_settle": self.sig_settle,
            "zephyr_lock_txid": self.zephyr_lock_txid,
            "zephyr_sweep_txid": self.zephyr_sweep_txid,
            "zephyr_confirmations": self.zephyr_confirmations,
            "t_ready_deadline": self.t_ready_deadline,
            "t_claim_deadline": self.t_claim_deadline,
            "t2": self.t2,
            "receipt": self.receipt,
            "error_code": self.error_code,
            "error_reason": self.error_reason,
        })
    }

    fn set_state(&mut self, s: EscrowState) {
        // Terminal states are absorbing; Settled follows only Claimed or
        // Refunded (the dust sweep of a finished escrow).
        let terminal = |x: EscrowState| {
            matches!(x, EscrowState::Claimed | EscrowState::Refunded | EscrowState::Punished | EscrowState::Cancelled)
        };
        match (self.state, s) {
            (Some(EscrowState::Settled), _) => {}
            (Some(cur), EscrowState::Settled) if terminal(cur) => self.state = Some(s),
            (Some(cur), _) if terminal(cur) => {}
            (Some(EscrowState::Ready), EscrowState::Open) => {}
            _ => self.state = Some(s),
        }
    }

    /// Applies one engine event. Returns whether anything changed.
    pub fn apply(&mut self, e: &EngineEvent, now_ms: u64) -> bool {
        let before = self.clone();
        match e {
            EngineEvent::Phase(p, r) => {
                self.phase = *p;
                self.reason = r.clone();
            }
            EngineEvent::Negotiated {
                swap_id,
                escrow_pda,
                t_ready_deadline,
                t2,
                claim_window,
                announcement_hash,
                announcement_sig,
            } => {
                self.swap_id = Some(swap_id.clone());
                self.escrow_pda = Some(escrow_pda.clone());
                self.t_ready_deadline = Some(*t_ready_deadline);
                self.t2 = Some(*t2);
                self.claim_window = Some(*claim_window);
                self.announcement_hash = announcement_hash.clone();
                self.announcement_sig = announcement_sig.clone();
            }
            EngineEvent::EscrowTx(k, sig) => {
                let s = Some(sig.clone());
                match k {
                    IxKind::OpenSwapPublic => {
                        self.sig_open = s;
                        self.set_state(EscrowState::Open);
                    }
                    IxKind::SetReady => {
                        self.sig_set_ready = s;
                        self.set_state(EscrowState::Ready);
                        // Fixed on chain at set_ready as now + claim_window
                        // (walletd's clock at the broadcast).
                        if let Some(cw) = self.claim_window {
                            self.t_claim_deadline = Some((now_ms / 1000) as i64 + i64::from(cw));
                        }
                    }
                    IxKind::Claim => {
                        self.sig_claim = s;
                        self.set_state(EscrowState::Claimed);
                    }
                    IxKind::Refund => {
                        self.sig_refund = s;
                        self.set_state(EscrowState::Refunded);
                    }
                    IxKind::Punish => self.set_state(EscrowState::Punished),
                    IxKind::CancelMutual | IxKind::CloseUnfunded => self.set_state(EscrowState::Cancelled),
                    IxKind::SettlePublic | IxKind::CloseSettledState => {
                        self.settle_ix = Some(k.as_str().to_owned());
                        self.sig_settle = s;
                        self.set_state(EscrowState::Settled);
                    }
                    IxKind::Other => {}
                }
            }
            EngineEvent::Inferred(s) => self.set_state(*s),
            EngineEvent::ZephyrLock(t) => self.zephyr_lock_txid = Some(t.clone()),
            EngineEvent::ZephyrSweep(t) => self.zephyr_sweep_txid = Some(t.clone()),
            EngineEvent::Confirmations(c) => self.zephyr_confirmations = *c,
            EngineEvent::Finished(o) => {
                self.outcome = Some(*o);
                self.phase = Phase::Done;
                self.reason = o.as_str().to_owned();
                match o {
                    Outcome::Completed => self.set_state(EscrowState::Claimed),
                    Outcome::Refunded => self.set_state(EscrowState::Refunded),
                    Outcome::Punished => self.set_state(EscrowState::Punished),
                    Outcome::NeverOpened => {
                        if self.state.is_some() {
                            self.set_state(EscrowState::Cancelled);
                        }
                    }
                }
            }
        }
        let changed = *self != before;
        if changed {
            self.at_ms = now_ms;
        }
        changed
    }

    pub fn fail(&mut self, f: &ExecFailure, now_ms: u64) {
        self.phase = Phase::Failed;
        self.reason = f.reason.clone();
        self.error_code = Some(f.code.as_str());
        self.error_reason = Some(f.reason.clone());
        self.at_ms = now_ms;
    }
}

/// A scripted engine for tests: replays events, then returns a result.
#[cfg(test)]
pub mod mock {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    pub struct ScriptedEngine {
        pub script: Mutex<Vec<EngineEvent>>,
        pub result: Mutex<Result<Outcome, ExecFailure>>,
        pub runs: AtomicUsize,
        pub seeds: Mutex<Vec<[u8; 64]>>,
        pub sol: Mutex<Result<(String, u64), String>>,
        pub pending: Mutex<Vec<SwapJob>>,
        /// Like the real engine: `E_TOR_DOWN` while this monitor is not
        /// `READY` (counted in `tor_refusals`).
        pub net: Mutex<Option<std::sync::Arc<crate::tor::NetMonitor>>>,
        /// The next this many executions fail with `E_TOR_DOWN`.
        pub tor_failures: AtomicUsize,
        pub tor_refusals: AtomicUsize,
        /// Executions of this intent stall until `release` is raised.
        pub stall: Mutex<Option<String>>,
        pub release: (Mutex<bool>, std::sync::Condvar),
        /// Intent ids, in the order executions finished.
        pub finished: Mutex<Vec<String>>,
        /// The next this many executions fail with `E_TOR_DOWN` right
        /// after reporting `Negotiated` (the WAL exists, funds may be locked).
        pub tor_failures_after_negotiate: AtomicUsize,
        /// Each execution's `resume_swap_id`, in order.
        pub resume_ids: Mutex<Vec<Option<String>>>,
    }

    impl ScriptedEngine {
        pub fn completing() -> Self {
            use EngineEvent as E;
            ScriptedEngine {
                script: Mutex::new(vec![
                    E::Phase(Phase::Negotiating, "maker_init".into()),
                    E::Negotiated {
                        swap_id: "ab".repeat(32),
                        escrow_pda: "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin".into(),
                        t_ready_deadline: 1_796_353_600,
                        t2: 1_796_364_400,
                        claim_window: 1800,
                        announcement_hash: "11".repeat(32),
                        announcement_sig: "22".repeat(64),
                    },
                    E::Phase(Phase::Opening, "open_swap_public".into()),
                    E::EscrowTx(IxKind::OpenSwapPublic, "sigOpen".into()),
                    E::Phase(Phase::Waiting, "waiting_for_maker_lock".into()),
                    E::Confirmations(10),
                    E::EscrowTx(IxKind::SetReady, "sigReady".into()),
                    E::Inferred(EscrowState::Claimed),
                    E::Phase(Phase::Sweeping, "sweep_joint_output".into()),
                    E::ZephyrSweep("cd".repeat(32)),
                    E::EscrowTx(IxKind::SettlePublic, "sigSettle".into()),
                    E::Finished(Outcome::Completed),
                ]),
                result: Mutex::new(Ok(Outcome::Completed)),
                runs: AtomicUsize::new(0),
                seeds: Mutex::new(vec![]),
                sol: Mutex::new(Ok(("4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4".into(), 2_500_000_000))),
                pending: Mutex::new(vec![]),
                net: Mutex::new(None),
                tor_failures: AtomicUsize::new(0),
                tor_refusals: AtomicUsize::new(0),
                stall: Mutex::new(None),
                release: (Mutex::new(false), std::sync::Condvar::new()),
                finished: Mutex::new(vec![]),
                tor_failures_after_negotiate: AtomicUsize::new(0),
                resume_ids: Mutex::new(vec![]),
            }
        }

        /// Takes one from `n` if it is above zero.
        fn take_one(n: &AtomicUsize) -> bool {
            let mut v = n.load(Ordering::SeqCst);
            while v > 0 {
                match n.compare_exchange(v, v - 1, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(_) => return true,
                    Err(x) => v = x,
                }
            }
            false
        }

        pub fn release_stall(&self) {
            *self.release.0.lock().unwrap() = true;
            self.release.1.notify_all();
        }

        pub fn failing(code: ErrorCode, reason: &str) -> Self {
            let e = Self::completing();
            *e.script.lock().unwrap() = vec![EngineEvent::Phase(Phase::Negotiating, "maker_init".into())];
            *e.result.lock().unwrap() = Err(ExecFailure::new(code, reason));
            e
        }

        pub fn run_count(&self) -> usize {
            self.runs.load(Ordering::SeqCst)
        }
    }

    impl SwapEngine for ScriptedEngine {
        fn name(&self) -> &'static str {
            "scripted"
        }

        fn execute(&self, job: &SwapJob, seed: &[u8; 64], ctx: &mut dyn EngineCtx) -> Result<Outcome, ExecFailure> {
            let tor_down =
                self.net.lock().unwrap().as_ref().is_some_and(|n| !n.is_ready()) || Self::take_one(&self.tor_failures);
            if tor_down {
                self.tor_refusals.fetch_add(1, Ordering::SeqCst);
                return Err(ExecFailure::new(ErrorCode::TorDown, "tor_not_ready"));
            }
            self.runs.fetch_add(1, Ordering::SeqCst);
            self.seeds.lock().unwrap().push(*seed);
            self.resume_ids.lock().unwrap().push(job.resume_swap_id.clone());
            if self.stall.lock().unwrap().as_deref() == Some(job.intent_id.as_str()) {
                let mut g = self.release.0.lock().unwrap();
                while !*g {
                    g = self.release.1.wait(g).unwrap();
                }
            }
            let script = self.script.lock().unwrap().clone();
            for e in script {
                let negotiated = matches!(e, EngineEvent::Negotiated { .. });
                ctx.event(e);
                if negotiated && Self::take_one(&self.tor_failures_after_negotiate) {
                    return Err(ExecFailure::new(ErrorCode::TorDown, "tor_not_ready"));
                }
            }
            self.finished.lock().unwrap().push(job.intent_id.clone());
            self.result.lock().unwrap().clone()
        }

        fn sol_balance(&self, _seed: &[u8; 64]) -> Result<(String, u64), String> {
            self.sol.lock().unwrap().clone()
        }

        fn pending_jobs(&self) -> Vec<SwapJob> {
            std::mem::take(&mut *self.pending.lock().unwrap())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_progression_and_absorbing_terminals() {
        let mut v = EscrowView::default();
        assert!(v.apply(&EngineEvent::EscrowTx(IxKind::OpenSwapPublic, "s1".into()), 10));
        assert_eq!(v.state, Some(EscrowState::Open));
        v.claim_window = Some(1800);
        v.apply(&EngineEvent::EscrowTx(IxKind::SetReady, "s2".into()), 1_000_000);
        assert_eq!((v.state, v.t_claim_deadline), (Some(EscrowState::Ready), Some(1_000 + 1_800)));
        // A late Open inference never moves Ready back.
        v.apply(&EngineEvent::Inferred(EscrowState::Open), 11);
        assert_eq!(v.state, Some(EscrowState::Ready));
        v.apply(&EngineEvent::EscrowTx(IxKind::Refund, "s3".into()), 12);
        assert_eq!(v.state, Some(EscrowState::Refunded));
        // Terminal states absorb everything but Settled.
        v.apply(&EngineEvent::Inferred(EscrowState::Claimed), 13);
        assert_eq!(v.state, Some(EscrowState::Refunded));
        v.apply(&EngineEvent::EscrowTx(IxKind::SettlePublic, "s4".into()), 14);
        assert_eq!((v.state, v.settle_ix.as_deref()), (Some(EscrowState::Settled), Some("settle_public")));
        v.apply(&EngineEvent::Finished(Outcome::Refunded), 15);
        assert_eq!((v.state, v.phase), (Some(EscrowState::Settled), Phase::Done));
        // Unchanged events do not bump at_ms.
        let at = v.at_ms;
        assert!(!v.apply(&EngineEvent::Finished(Outcome::Refunded), 99));
        assert_eq!(v.at_ms, at);
    }

    #[test]
    fn json_is_flat_and_has_every_contract_key() {
        let v = EscrowView::default().to_json();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        for k in [
            "phase",
            "state",
            "reason",
            "at_ms",
            "swap_id",
            "escrow_pda",
            "sig_open",
            "sig_set_ready",
            "sig_claim",
            "sig_refund",
            "settle_ix",
            "sig_settle",
            "zephyr_lock_txid",
            "zephyr_sweep_txid",
            "zephyr_confirmations",
            "t_ready_deadline",
            "t_claim_deadline",
            "t2",
            "receipt",
            "error_code",
            "error_reason",
        ] {
            assert!(keys.contains(&k), "{k}");
        }
        assert!(v.as_object().unwrap().values().all(|x| !x.is_object() && !x.is_array()));
    }

    #[test]
    fn never_opened_without_escrow_stays_stateless() {
        let mut v = EscrowView::default();
        v.apply(&EngineEvent::Finished(Outcome::NeverOpened), 5);
        assert_eq!((v.state, v.phase), (None, Phase::Done));
    }
}
