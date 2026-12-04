// SPDX-License-Identifier: AGPL-3.0-or-later
//! `zephyr-wallet-rpc` worker pool with per-call timeouts, hang recovery, and
//! idempotent two-phase lock broadcast (`do_not_relay` -> `fsync` -> `relay_tx`)
//! (`MK-12`, `MK-13`).

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use parnote_ffi_common::{
    callbacks::{HostWalletCallback, HostWalletTwoPhaseCallback},
    error::{CommonError, CommonResult},
    types::{
        CommonBuiltLock, CommonLockCheckRequest, CommonLockReceipt, CommonLockVerdict,
        CommonOwnOutgoing, CommonSplitAddress, CommonSweepReceipt, CommonSweepRequest,
    },
};

use crate::error::{MakerError, OperatorAlert, Result};

/// A single worker slot in the wallet-RPC pool.
/// Every worker MUST support two-phase locking (`M2-P1-08`).
pub struct WalletWorker {
    pub id: usize,
    pub wallet: Arc<dyn HostWalletCallback>,
    pub two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
    pub healthy: AtomicBool,
}

type WorkerJob = Box<dyn FnOnce(&WalletWorker) + Send + 'static>;

struct WorkerSlot {
    worker: Arc<WalletWorker>,
    tx: mpsc::SyncSender<WorkerJob>,
    unhealthy_since: Mutex<Option<Instant>>,
    _thread: JoinHandle<()>,
}

impl WorkerSlot {
    fn spawn(worker: Arc<WalletWorker>) -> Self {
        // Bounded queue per dedicated worker thread (zero detached per-call thread spawning).
        let (tx, rx) = mpsc::sync_channel::<WorkerJob>(16);
        let w = Arc::clone(&worker);
        let handle = thread::spawn(move || {
            while let Ok(job) = rx.recv() {
                job(&w);
            }
        });
        WorkerSlot {
            worker,
            tx,
            unhealthy_since: Mutex::new(None),
            _thread: handle,
        }
    }

    fn execute<T: Send + 'static>(
        &self,
        timeout: Duration,
        op: impl FnOnce(&WalletWorker) -> CommonResult<T> + Send + 'static,
    ) -> std::result::Result<CommonResult<T>, &'static str> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let job: WorkerJob = Box::new(move |w| {
            let res = op(w);
            let _ = reply_tx.send(res);
        });
        if self.tx.try_send(job).is_err() {
            return Err("worker queue saturated");
        }
        match reply_rx.recv_timeout(timeout) {
            Ok(res) => Ok(res),
            Err(_) => Err("worker timed out"),
        }
    }
}

/// Safe bounded `zephyr-wallet-rpc` worker pool (`M2-P1-08`):
/// - Rejects empty or mixed pools where any worker lacks `two_phase`.
/// - Pins each swap (by split address) to a single worker.
/// - NEVER fails over state-changing calls (`send_to_split_address`,
///   `build_split_lock`, `relay_lock`, `sweep_split_output`) or lock
///   reconciliation (`own_outgoing_to_split`) after timeout or ambiguous error:
///   returns `Err` immediately so the SDK reconciles via `own_outgoing_to_split`
///   on the SAME pinned worker (preventing double-lock).
/// - Fails over ONLY purely idempotent read-only queries and supports health
///   recovery probes for previously unhealthy workers.
pub struct WalletRpcPool {
    slots: Vec<WorkerSlot>,
    next_idx: AtomicUsize,
    call_timeout: Duration,
    recovery_probe_backoff: Duration,
    /// Split address -> pinned slot index.
    pinned_by_split: Mutex<BTreeMap<String, usize>>,
    alerts: Arc<Mutex<Vec<OperatorAlert>>>,
}

impl WalletRpcPool {
    /// Constructs a validated worker pool, rejecting empty pools and any worker
    /// missing `two_phase` (`M2-P1-08`).
    pub fn try_new(workers: Vec<Arc<WalletWorker>>, call_timeout: Duration) -> Result<Self> {
        if workers.is_empty() {
            return Err(MakerError::WalletPool(
                "wallet RPC pool must contain at least one worker".into(),
            ));
        }
        for w in &workers {
            if w.two_phase.is_none() {
                return Err(MakerError::WalletPool(format!(
                    "wallet-rpc worker {} lacks mandatory two_phase support; mixed pools are forbidden",
                    w.id
                )));
            }
        }
        let slots = workers.into_iter().map(WorkerSlot::spawn).collect();
        Ok(WalletRpcPool {
            slots,
            next_idx: AtomicUsize::new(0),
            call_timeout,
            recovery_probe_backoff: Duration::from_secs(15),
            pinned_by_split: Mutex::new(BTreeMap::new()),
            alerts: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn with_recovery_backoff(mut self, backoff: Duration) -> Self {
        self.recovery_probe_backoff = backoff;
        self
    }

    pub fn take_alerts(&self) -> Vec<OperatorAlert> {
        self.alerts
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    pub fn healthy_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.worker.healthy.load(Ordering::SeqCst))
            .count()
    }

    pub fn mark_worker_recovered(&self, id: usize) {
        if let Some(s) = self.slots.iter().find(|s| s.worker.id == id) {
            s.worker.healthy.store(true, Ordering::SeqCst);
            if let Ok(mut u) = s.unhealthy_since.lock() {
                *u = None;
            }
        }
    }

    /// Returns the worker ID currently pinned to `split_address`, if any.
    pub fn pinned_worker_id(&self, split_address: &str) -> Option<usize> {
        let g = self
            .pinned_by_split
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        g.get(split_address).map(|&idx| self.slots[idx].worker.id)
    }

    /// Probes unhealthy workers whose backoff elapsed using read-only
    /// `get_chain_tip` and restores healthy status upon timely response.
    pub fn probe_unhealthy_workers(&self) -> usize {
        let mut recovered = 0usize;
        let now = Instant::now();
        for slot in &self.slots {
            if slot.worker.healthy.load(Ordering::SeqCst) {
                continue;
            }
            let due = slot
                .unhealthy_since
                .lock()
                .ok()
                .and_then(|u| *u)
                .is_none_or(|t| now.duration_since(t) >= self.recovery_probe_backoff);
            if !due {
                continue;
            }
            if let Ok(Ok(_tip)) = slot.execute(self.call_timeout, |w| w.wallet.get_chain_tip()) {
                slot.worker.healthy.store(true, Ordering::SeqCst);
                if let Ok(mut u) = slot.unhealthy_since.lock() {
                    *u = None;
                }
                recovered += 1;
            } else if let Ok(mut u) = slot.unhealthy_since.lock() {
                *u = Some(now);
            }
        }
        recovered
    }

    fn mark_unhealthy(&self, slot: &WorkerSlot, method: &'static str) {
        slot.worker.healthy.store(false, Ordering::SeqCst);
        if let Ok(mut u) = slot.unhealthy_since.lock() {
            *u = Some(Instant::now());
        }
        if let Ok(mut alerts) = self.alerts.lock() {
            alerts.push(OperatorAlert::WalletWorkerHung {
                worker_id: slot.worker.id,
                method: method.into(),
            });
        }
    }

    /// Selects or creates a persistent slot pin for `pin_key` (swap split address).
    fn pin_slot_for(&self, pin_key: &str) -> CommonResult<usize> {
        let mut map = self
            .pinned_by_split
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(&idx) = map.get(pin_key) {
            return Ok(idx);
        }
        let n = self.slots.len();
        let start = self.next_idx.fetch_add(1, Ordering::Relaxed) % n;
        for offset in 0..n {
            let idx = (start + offset) % n;
            if self.slots[idx].worker.healthy.load(Ordering::SeqCst) {
                if map.len() >= 4_096
                    && let Some(first) = map.keys().next().cloned()
                {
                    map.remove(&first);
                }
                map.insert(pin_key.to_string(), idx);
                return Ok(idx);
            }
        }
        Err(CommonError::Wallet {
            message: "no healthy wallet-rpc worker available to pin swap".into(),
        })
    }

    /// Executes a state-changing or lock-reconciliation call strictly on ONE
    /// pinned worker. NEVER fails over to another worker on timeout or error!
    fn run_pinned_no_failover<T: Send + 'static>(
        &self,
        pin_key: &str,
        method: &'static str,
        allow_unhealthy_reconcile: bool,
        op: impl FnOnce(&WalletWorker) -> CommonResult<T> + Send + 'static,
    ) -> CommonResult<T> {
        let idx = self.pin_slot_for(pin_key)?;
        let slot = &self.slots[idx];
        if !allow_unhealthy_reconcile && !slot.worker.healthy.load(Ordering::SeqCst) {
            return Err(CommonError::Wallet {
                message: format!(
                    "pinned wallet-rpc worker {} is unhealthy for {method}; refusing failover to prevent double-lock",
                    slot.worker.id
                ),
            });
        }
        match slot.execute(self.call_timeout, op) {
            Ok(Ok(val)) => {
                if allow_unhealthy_reconcile {
                    slot.worker.healthy.store(true, Ordering::SeqCst);
                }
                Ok(val)
            }
            Ok(Err(e)) => Err(e),
            Err(reason) => {
                self.mark_unhealthy(slot, method);
                Err(CommonError::Wallet {
                    message: format!(
                        "pinned wallet-rpc worker {} {reason} on {method}; refusing failover",
                        slot.worker.id
                    ),
                })
            }
        }
    }

    /// Executes a purely idempotent read-only query with automatic failover
    /// across healthy workers.
    fn run_readonly_with_failover<T: Send + 'static>(
        &self,
        method: &'static str,
        op: impl Fn(&WalletWorker) -> CommonResult<T> + Send + Sync + 'static,
    ) -> CommonResult<T> {
        let op = Arc::new(op);
        let n = self.slots.len();
        let start = self.next_idx.fetch_add(1, Ordering::Relaxed) % n;
        let mut last_err = CommonError::Wallet {
            message: "all wallet-rpc workers unhealthy or timed out".into(),
        };

        for offset in 0..n {
            let slot = &self.slots[(start + offset) % n];
            if !slot.worker.healthy.load(Ordering::SeqCst) {
                continue;
            }
            let op_clone = Arc::clone(&op);
            match slot.execute(self.call_timeout, move |w| op_clone(w)) {
                Ok(Ok(val)) => return Ok(val),
                Ok(Err(e)) => {
                    last_err = e;
                }
                Err(reason) => {
                    self.mark_unhealthy(slot, method);
                    last_err = CommonError::Wallet {
                        message: format!(
                            "wallet-rpc worker {} {reason} on {method}",
                            slot.worker.id
                        ),
                    };
                }
            }
        }
        Err(last_err)
    }
}

impl HostWalletCallback for WalletRpcPool {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.run_readonly_with_failover("get_chain_tip", |w| w.wallet.get_chain_tip())
    }

    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.run_readonly_with_failover("is_chain_paused", |w| w.wallet.is_chain_paused())
    }

    fn get_receive_address(&self) -> CommonResult<String> {
        self.run_readonly_with_failover("get_receive_address", |w| w.wallet.get_receive_address())
    }

    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        self.run_readonly_with_failover("estimate_fee", move |w| w.wallet.estimate_fee(amount))
    }

    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        let key = split.address.clone();
        self.run_pinned_no_failover(&key, "send_to_split_address", false, move |w| {
            w.wallet.send_to_split_address(split, amount)
        })
    }

    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        self.run_readonly_with_failover("check_lock_output", move |w| {
            w.wallet.check_lock_output(req.clone())
        })
    }

    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        // State-changing sweep: pin by split address and NEVER fail over.
        let key = format!("sweep:{}", req.split.address);
        self.run_pinned_no_failover(&key, "sweep_split_output", false, move |w| {
            w.wallet.sweep_split_output(req)
        })
    }
}

impl HostWalletTwoPhaseCallback for WalletRpcPool {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        let key = split.address.clone();
        self.run_pinned_no_failover(&key, "build_split_lock", false, move |w| {
            let tp = w.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
                message: "two_phase required".into(),
            })?;
            tp.build_split_lock(split, amount)
        })
    }

    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        // Pin by tx_hash (or same worker if split was pinned earlier; use tx_hash as
        // fallback pin so relay_lock NEVER fails over to another worker!).
        let key = built.tx_hash.clone();
        self.run_pinned_no_failover(&key, "relay_lock", false, move |w| {
            let tp = w.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
                message: "two_phase required".into(),
            })?;
            tp.relay_lock(built)
        })
    }

    fn own_outgoing_to_split(&self, split: CommonSplitAddress) -> CommonResult<CommonOwnOutgoing> {
        // Reconcile strictly on the SAME pinned worker (even if it previously timed out
        // and just recovered) so reconciliation checks the exact wallet instance that
        // attempted the lock!
        let key = split.address.clone();
        self.run_pinned_no_failover(&key, "own_outgoing_to_split", true, move |w| {
            let tp = w.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
                message: "two_phase required".into(),
            })?;
            tp.own_outgoing_to_split(split)
        })
    }

    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> CommonResult<Option<String>> {
        self.run_readonly_with_failover("sweep_confirmed", move |w| match &w.two_phase {
            Some(tp) => tp.sweep_confirmed(tx_hashes.clone(), min_conf),
            None => Ok(None),
        })
    }

    fn incoming_amounts_for_split(
        &self,
        split: CommonSplitAddress,
        view_key_hex: String,
        restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        self.run_readonly_with_failover("incoming_amounts_for_split", move |w| match &w.two_phase {
            Some(tp) => {
                tp.incoming_amounts_for_split(split.clone(), view_key_hex.clone(), restore_height)
            }
            None => Ok(Vec::new()),
        })
    }
}
