// SPDX-License-Identifier: AGPL-3.0-or-later
//! `zephyr-wallet-rpc` worker pool with per-call timeouts, hang recovery, and
//! idempotent two-phase lock broadcast (`do_not_relay` -> `fsync` -> `relay_tx`)
//! (`MK-12`, `MK-13`).

use std::{
    collections::{BTreeMap, BTreeSet},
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

/// Pool methods served by the ephemeral `zephyr-wallet-rpc` (a fresh
/// view or sweep wallet restored and refreshed per call), which get
/// `WalletRpcPool::with_ephemeral_call_timeout` (`G3-F19`).
pub const EPHEMERAL_METHODS: [&str; 3] = [
    "check_lock_output",
    "sweep_split_output",
    "incoming_amounts_for_split",
];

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
    /// Dedicated hot-wallet queue (never blocked by slow ephemeral scans, `Carbon S3 H-2`).
    hot_tx: mpsc::SyncSender<WorkerJob>,
    /// Strictly isolated ephemeral-wallet queue (`EPHEMERAL_METHODS` only, `Carbon S3 H-2`).
    ephemeral_tx: mpsc::SyncSender<WorkerJob>,
    unhealthy_since: Mutex<Option<Instant>>,
    _hot_thread: JoinHandle<()>,
    _ephemeral_thread: JoinHandle<()>,
}

impl WorkerSlot {
    fn spawn(worker: Arc<WalletWorker>) -> Self {
        // Two disjoint bounded queues per worker so slow ephemeral scans/sweeps
        // NEVER stall or evict hot-wallet ticks (`Carbon S3 H-2`).
        let (hot_tx, hot_rx) = mpsc::sync_channel::<WorkerJob>(16);
        let w_hot = Arc::clone(&worker);
        let hot_handle = thread::spawn(move || {
            while let Ok(job) = hot_rx.recv() {
                job(&w_hot);
            }
        });
        let (ephemeral_tx, ephemeral_rx) = mpsc::sync_channel::<WorkerJob>(16);
        let w_eph = Arc::clone(&worker);
        let eph_handle = thread::spawn(move || {
            while let Ok(job) = ephemeral_rx.recv() {
                job(&w_eph);
            }
        });
        WorkerSlot {
            worker,
            hot_tx,
            ephemeral_tx,
            unhealthy_since: Mutex::new(None),
            _hot_thread: hot_handle,
            _ephemeral_thread: eph_handle,
        }
    }

    fn execute<T: Send + 'static>(
        &self,
        ephemeral: bool,
        timeout: Duration,
        op: impl FnOnce(&WalletWorker) -> CommonResult<T> + Send + 'static,
    ) -> std::result::Result<CommonResult<T>, &'static str> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let job: WorkerJob = Box::new(move |w| {
            let res = op(w);
            let _ = reply_tx.send(res);
        });
        let tx = if ephemeral {
            &self.ephemeral_tx
        } else {
            &self.hot_tx
        };
        if tx.try_send(job).is_err() {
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
    /// Timeout of the calls served by the ephemeral `zephyr-wallet-rpc`
    /// (`EPHEMERAL_METHODS`): a fresh view-wallet restore plus `refresh` took
    /// 7.7 s to 24.6 s live, so the 15 s hot-wallet timeout flagged healthy
    /// workers as hung and left Bob without a target view (`G3-F19`).
    ephemeral_call_timeout: Duration,
    recovery_probe_backoff: Duration,
    /// Split address -> pinned slot index.
    pinned_by_split: Mutex<BTreeMap<String, usize>>,
    /// Built lock `tx_hash` -> exact worker slot index that built it (`R2-M2-P1-01`).
    pinned_by_tx_hash: Mutex<BTreeMap<String, usize>>,
    /// Split address -> tx_hashes associated with that split for clean `unpin_split`.
    tx_hashes_by_split: Mutex<BTreeMap<String, Vec<String>>>,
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
            ephemeral_call_timeout: call_timeout,
            recovery_probe_backoff: Duration::from_secs(15),
            pinned_by_split: Mutex::new(BTreeMap::new()),
            pinned_by_tx_hash: Mutex::new(BTreeMap::new()),
            tx_hashes_by_split: Mutex::new(BTreeMap::new()),
            alerts: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Sets the timeout of the ephemeral-wallet calls (`EPHEMERAL_METHODS`,
    /// `G3-F19`); never below the general call timeout.
    pub fn with_ephemeral_call_timeout(mut self, timeout: Duration) -> Self {
        self.ephemeral_call_timeout = timeout.max(self.call_timeout);
        self
    }

    /// The timeout that applies to `method`.
    pub fn timeout_for(&self, method: &str) -> Duration {
        if EPHEMERAL_METHODS.contains(&method) {
            self.ephemeral_call_timeout
        } else {
            self.call_timeout
        }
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

    /// Returns the worker ID pinned to a built lock `tx_hash`, if any (`R2-M2-P1-01`).
    pub fn pinned_worker_id_for_tx(&self, tx_hash: &str) -> Option<usize> {
        let g = self
            .pinned_by_tx_hash
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        g.get(tx_hash).map(|&idx| self.slots[idx].worker.id)
    }

    /// Pre-pins `split_address` to `preferred_worker_id` (restored from a persisted
    /// `SwapSidecar`) or selects a healthy worker and returns its worker ID so the
    /// caller can fsync `wallet_worker_id` BEFORE invoking `build_split_lock` or
    /// `send_to_split_address` (`Fable S3 M7`).
    pub fn pre_pin_split(
        &self,
        split_address: &str,
        preferred_worker_id: Option<usize>,
    ) -> CommonResult<usize> {
        let mut map = self
            .pinned_by_split
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(&idx) = map.get(split_address) {
            return Ok(self.slots[idx].worker.id);
        }
        if let Some(pref_id) = preferred_worker_id
            && let Some(idx) = self.slots.iter().position(|s| s.worker.id == pref_id)
        {
            map.insert(split_address.to_string(), idx);
            return Ok(pref_id);
        }
        let n = self.slots.len();
        let start = self.next_idx.fetch_add(1, Ordering::Relaxed) % n;
        for offset in 0..n {
            let idx = (start + offset) % n;
            if self.slots[idx].worker.healthy.load(Ordering::SeqCst) {
                map.insert(split_address.to_string(), idx);
                return Ok(self.slots[idx].worker.id);
            }
        }
        Err(CommonError::Wallet {
            message: "no healthy wallet-rpc worker available to pin swap".into(),
        })
    }

    /// Explicitly removes split and associated tx_hash pins when a swap leaves `active`
    /// (`R2-M2-P1-01`).
    pub fn unpin_split(&self, split_address: &str) {
        {
            let mut g = self
                .pinned_by_split
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            g.remove(split_address);
            g.remove(&format!("sweep:{split_address}"));
        }
        let hashes = {
            let mut m = self
                .tx_hashes_by_split
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            m.remove(split_address).unwrap_or_default()
        };
        if !hashes.is_empty() {
            let mut txm = self
                .pinned_by_tx_hash
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for h in hashes {
                txm.remove(&h);
            }
        }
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
            if let Ok(Ok(_tip)) =
                slot.execute(false, self.call_timeout, |w| w.wallet.get_chain_tip())
            {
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

    fn push_hung_alert(&self, slot: &WorkerSlot, method: &'static str) {
        if let Ok(mut alerts) = self.alerts.lock() {
            alerts.push(OperatorAlert::WalletWorkerHung {
                worker_id: slot.worker.id,
                method: method.into(),
            });
        }
    }

    fn mark_unhealthy(&self, slot: &WorkerSlot, method: &'static str) {
        slot.worker.healthy.store(false, Ordering::SeqCst);
        if let Ok(mut u) = slot.unhealthy_since.lock() {
            *u = Some(Instant::now());
        }
        self.push_hung_alert(slot, method);
    }

    /// Selects or creates a persistent slot pin for `pin_key` (swap split address).
    /// Active pins are NEVER silently evicted by map caps (`Carbon S3 M-3`);
    /// they are removed only via explicit `unpin_split` when a swap finishes.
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
                map.insert(pin_key.to_string(), idx);
                return Ok(idx);
            }
        }
        Err(CommonError::Wallet {
            message: "no healthy wallet-rpc worker available to pin swap".into(),
        })
    }

    /// Executes an operation strictly on a specific `slot_idx` without failover.
    fn run_on_slot_no_failover<T: Send + 'static>(
        &self,
        slot_idx: usize,
        method: &'static str,
        allow_unhealthy_reconcile: bool,
        op: impl FnOnce(&WalletWorker) -> CommonResult<T> + Send + 'static,
    ) -> CommonResult<T> {
        let ephemeral = EPHEMERAL_METHODS.contains(&method);
        let slot = &self.slots[slot_idx];
        if !ephemeral
            && !allow_unhealthy_reconcile
            && !slot.worker.healthy.load(Ordering::SeqCst)
        {
            return Err(CommonError::Wallet {
                message: format!(
                    "pinned wallet-rpc worker {} is unhealthy for {method}; refusing failover to prevent double-lock",
                    slot.worker.id
                ),
            });
        }
        match slot.execute(ephemeral, self.timeout_for(method), op) {
            Ok(Ok(val)) => {
                if !ephemeral && allow_unhealthy_reconcile {
                    slot.worker.healthy.store(true, Ordering::SeqCst);
                }
                Ok(val)
            }
            Ok(Err(e)) => Err(e),
            Err(reason) => {
                if ephemeral {
                    self.push_hung_alert(slot, method);
                } else {
                    self.mark_unhealthy(slot, method);
                }
                Err(CommonError::Wallet {
                    message: format!(
                        "pinned wallet-rpc worker {} {reason} on {method}; refusing failover",
                        slot.worker.id
                    ),
                })
            }
        }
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
        self.run_on_slot_no_failover(idx, method, allow_unhealthy_reconcile, op)
    }

    /// Executes a purely idempotent read-only query with automatic failover
    /// across healthy workers.
    fn run_readonly_with_failover<T: Send + 'static>(
        &self,
        method: &'static str,
        op: impl Fn(&WalletWorker) -> CommonResult<T> + Send + Sync + 'static,
    ) -> CommonResult<T> {
        let ephemeral = EPHEMERAL_METHODS.contains(&method);
        let op = Arc::new(op);
        let n = self.slots.len();
        let start = self.next_idx.fetch_add(1, Ordering::Relaxed) % n;
        let mut last_err = CommonError::Wallet {
            message: "all wallet-rpc workers unhealthy or timed out".into(),
        };

        for offset in 0..n {
            let slot = &self.slots[(start + offset) % n];
            if !ephemeral && !slot.worker.healthy.load(Ordering::SeqCst) {
                continue;
            }
            let op_clone = Arc::clone(&op);
            match slot.execute(ephemeral, self.timeout_for(method), move |w| op_clone(w)) {
                Ok(Ok(val)) => return Ok(val),
                Ok(Err(e)) => {
                    last_err = e;
                }
                Err(reason) => {
                    if ephemeral {
                        self.push_hung_alert(slot, method);
                    } else {
                        self.mark_unhealthy(slot, method);
                    }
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
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        let key = split.address.clone();
        self.run_pinned_no_failover(&key, "send_to_split_address", false, move |w| {
            w.wallet.send_to_split_address(split, asset_type, amount)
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
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        let split_addr = split.address.clone();
        let slot_idx = self.pin_slot_for(&split_addr)?;
        let res = self.run_on_slot_no_failover(slot_idx, "build_split_lock", false, move |w| {
            let tp = w.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
                message: "two_phase required".into(),
            })?;
            tp.build_split_lock(split, asset_type, amount)
        })?;
        // R2-M2-P1-01 & Carbon S3 M-3: Pin `built.tx_hash -> slot_idx` so `relay_lock(&built)` ALWAYS
        // executes on the exact worker slot that constructed the transaction, and NEVER evict
        // tx_hashes still referenced by an active split!
        if let Some(ref built) = res {
            let active_hashes: BTreeSet<String> = {
                let mut by_split = self
                    .tx_hashes_by_split
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                by_split
                    .entry(split_addr)
                    .or_default()
                    .push(built.tx_hash.clone());
                by_split
                    .values()
                    .flat_map(|v| v.iter().cloned())
                    .collect()
            };
            let mut txm = self
                .pinned_by_tx_hash
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if txm.len() >= 4_096 {
                txm.retain(|h, _| active_hashes.contains(h));
            }
            txm.insert(built.tx_hash.clone(), slot_idx);
        }
        Ok(res)
    }

    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        // R2-M2-P1-01: Execute strictly on the exact worker slot pinned during
        // `build_split_lock`; never fail over to another worker!
        let existing_slot = {
            let txm = self
                .pinned_by_tx_hash
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            txm.get(&built.tx_hash).copied()
        };
        let slot_idx = match existing_slot {
            Some(idx) => idx,
            None => self.pin_slot_for(&built.tx_hash)?,
        };
        self.run_on_slot_no_failover(slot_idx, "relay_lock", false, move |w| {
            let tp = w.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
                message: "two_phase required".into(),
            })?;
            tp.relay_lock(built)
        })
    }

    fn own_outgoing_to_split(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
        // Reconcile strictly on the SAME pinned worker (even if it previously timed out
        // and just recovered) so reconciliation checks the exact wallet instance that
        // attempted the lock!
        let key = split.address.clone();
        self.run_pinned_no_failover(&key, "own_outgoing_to_split", true, move |w| {
            let tp = w.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
                message: "two_phase required".into(),
            })?;
            tp.own_outgoing_to_split(split, asset_type)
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
