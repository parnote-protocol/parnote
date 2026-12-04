// SPDX-License-Identifier: AGPL-3.0-or-later
//! `zephyr-wallet-rpc` worker pool with per-call timeouts, hang recovery, and
//! idempotent two-phase lock broadcast (`do_not_relay` -> `fsync` -> `relay_tx`)
//! (`MK-12`, `MK-13`).

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use parnote_ffi_common::{
    callbacks::{HostWalletCallback, HostWalletTwoPhaseCallback},
    error::{CommonError, CommonResult},
    types::{
        CommonBuiltLock, CommonLockCheckRequest, CommonLockReceipt, CommonLockVerdict,
        CommonOwnOutgoing, CommonSplitAddress, CommonSweepReceipt, CommonSweepRequest,
    },
};

use crate::error::OperatorAlert;

/// A single worker slot in the wallet-RPC pool.
pub struct WalletWorker {
    pub id: usize,
    pub wallet: Arc<dyn HostWalletCallback>,
    pub two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
    pub healthy: AtomicBool,
}

/// Worker pool wrapping `HostWalletCallback` + `HostWalletTwoPhaseCallback`
/// with bounded per-call timeout and automatic failover / hang recovery so a
/// wedged `zephyr-wallet-rpc` process never stalls the maker's swap loop.
pub struct WalletRpcPool {
    workers: Vec<Arc<WalletWorker>>,
    next_idx: AtomicUsize,
    call_timeout: Duration,
    alerts: Arc<Mutex<Vec<OperatorAlert>>>,
}

impl WalletRpcPool {
    pub fn new(workers: Vec<Arc<WalletWorker>>, call_timeout: Duration) -> Self {
        WalletRpcPool {
            workers,
            next_idx: AtomicUsize::new(0),
            call_timeout,
            alerts: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn take_alerts(&self) -> Vec<OperatorAlert> {
        self.alerts
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    pub fn healthy_count(&self) -> usize {
        self.workers
            .iter()
            .filter(|w| w.healthy.load(Ordering::SeqCst))
            .count()
    }

    pub fn mark_worker_recovered(&self, id: usize) {
        if let Some(w) = self.workers.iter().find(|w| w.id == id) {
            w.healthy.store(true, Ordering::SeqCst);
        }
    }

    fn run_with_timeout<T: Send + 'static>(
        &self,
        method: &'static str,
        op: impl Fn(Arc<WalletWorker>) -> CommonResult<T> + Send + Sync + 'static,
    ) -> CommonResult<T> {
        let op = Arc::new(op);
        let n = self.workers.len();
        if n == 0 {
            return Err(CommonError::Wallet {
                message: "wallet RPC pool is empty".into(),
            });
        }
        let start = self.next_idx.fetch_add(1, Ordering::Relaxed) % n;
        let mut last_err = CommonError::Wallet {
            message: "all wallet-rpc workers unhealthy or timed out".into(),
        };

        for offset in 0..n {
            let worker = Arc::clone(&self.workers[(start + offset) % n]);
            if !worker.healthy.load(Ordering::SeqCst) {
                continue;
            }
            let op_clone = Arc::clone(&op);
            let w_clone = Arc::clone(&worker);
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                let res = op_clone(w_clone);
                let _ = tx.send(res);
            });
            match rx.recv_timeout(self.call_timeout) {
                Ok(Ok(val)) => return Ok(val),
                Ok(Err(e)) => {
                    last_err = e;
                }
                Err(_) => {
                    // Mark hung worker unhealthy so subsequent calls route around it immediately.
                    worker.healthy.store(false, Ordering::SeqCst);
                    if let Ok(mut alerts) = self.alerts.lock() {
                        alerts.push(OperatorAlert::WalletWorkerHung {
                            worker_id: worker.id,
                            method: method.into(),
                        });
                    }
                    last_err = CommonError::Wallet {
                        message: format!("wallet-rpc worker {} timed out on {method}", worker.id),
                    };
                }
            }
        }
        Err(last_err)
    }
}

impl HostWalletCallback for WalletRpcPool {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.run_with_timeout("get_chain_tip", |w| w.wallet.get_chain_tip())
    }

    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.run_with_timeout("is_chain_paused", |w| w.wallet.is_chain_paused())
    }

    fn get_receive_address(&self) -> CommonResult<String> {
        self.run_with_timeout("get_receive_address", |w| w.wallet.get_receive_address())
    }

    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        self.run_with_timeout("estimate_fee", move |w| w.wallet.estimate_fee(amount))
    }

    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        self.run_with_timeout("send_to_split_address", move |w| {
            w.wallet.send_to_split_address(split.clone(), amount)
        })
    }

    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        self.run_with_timeout("check_lock_output", move |w| {
            w.wallet.check_lock_output(req.clone())
        })
    }

    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.run_with_timeout("sweep_split_output", move |w| {
            w.wallet.sweep_split_output(req.clone())
        })
    }
}

impl HostWalletTwoPhaseCallback for WalletRpcPool {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        self.run_with_timeout("build_split_lock", move |w| match &w.two_phase {
            Some(tp) => tp.build_split_lock(split.clone(), amount),
            None => Ok(None),
        })
    }

    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        self.run_with_timeout("relay_lock", move |w| match &w.two_phase {
            Some(tp) => tp.relay_lock(built.clone()),
            None => Err(CommonError::Wallet {
                message: "two-phase relay_lock unsupported on worker".into(),
            }),
        })
    }

    fn own_outgoing_to_split(&self, split: CommonSplitAddress) -> CommonResult<CommonOwnOutgoing> {
        self.run_with_timeout("own_outgoing_to_split", move |w| match &w.two_phase {
            Some(tp) => tp.own_outgoing_to_split(split.clone()),
            None => Ok(CommonOwnOutgoing::Unknown),
        })
    }

    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> CommonResult<Option<String>> {
        self.run_with_timeout("sweep_confirmed", move |w| match &w.two_phase {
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
        self.run_with_timeout("incoming_amounts_for_split", move |w| match &w.two_phase {
            Some(tp) => {
                tp.incoming_amounts_for_split(split.clone(), view_key_hex.clone(), restore_height)
            }
            None => Ok(Vec::new()),
        })
    }
}
