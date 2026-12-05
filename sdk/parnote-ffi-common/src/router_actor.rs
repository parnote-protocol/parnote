// SPDX-License-Identifier: MIT OR Apache-2.0
//! Priority-scheduled worker actor owning `parnote-sdk-core`'s `!Send` `Router`.
//!
//! Uses ONE persistent `Arc<SharedFfiClock>` (`P32-C-P0-1`), prioritizes
//! deadline-bound swap-session jobs (`RouterPriority::High`) strictly ahead of
//! wallet sync / recovery scans (`RouterPriority::Background`, `P32-F-P2-05`),
//! and detects re-entrant calls from foreign callbacks running on the worker
//! thread (`P32-C-P2-3`), failing fast with `CommonError::Refused` instead of
//! deadlocking.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    thread::{self, ThreadId},
    time::Duration,
};
#[cfg(feature = "native")]
use std::{
    collections::VecDeque,
    sync::{Condvar, mpsc},
    thread::JoinHandle,
};

use parnote_sdk_core::rpc::{Endpoint, Router, RouterConfig};
use zeroize::Zeroizing;

use crate::{
    callbacks::HostHttpTransportCallback,
    clock::{SharedClockHandle, SharedFfiClock},
    error::{CommonError, CommonResult},
    transport::{FfiHttpTransport, FfiWsConnector},
    types::CommonClientConfig,
};

pub type CoreRouter = Router<FfiHttpTransport, SharedClockHandle>;

/// Scheduling priority for jobs submitted to [`RouterActor`] (`P32-F-P2-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterPriority {
    /// Deadline-bound swap-session operations (`step`, cosign, funding gate,
    /// broadcast, `check_agreed_terms`). Always drained before any queued
    /// `Background` job.
    High,
    /// Non-deadline operations (`sync_wallet`, `scan_seed_only_recovery`,
    /// registry fetch, diagnostics).
    Background,
}

pub struct WorkerCtx {
    pub router: CoreRouter,
    pub ws: FfiWsConnector,
    pub reg_http: FfiHttpTransport,
    endpoints: Vec<Endpoint>,
    router_cfg: RouterConfig,
    timeout: Duration,
    allow_private: bool,
    bearer_by_url: BTreeMap<String, Zeroizing<String>>,
    clock: Arc<SharedFfiClock>,
    http_cb: Option<Arc<dyn HostHttpTransportCallback>>,
}

impl WorkerCtx {
    /// Merges verified community registry endpoints into the live router while
    /// reusing the same persistent `Arc<SharedFfiClock>`.
    pub fn merge_registry_endpoints(&mut self, extra: Vec<Endpoint>) -> CommonResult<u32> {
        let mut combined = self.endpoints.clone();
        let mut added = 0u32;
        for ep in extra {
            if !combined.iter().any(|e| e.url == ep.url) {
                combined.push(ep);
                added += 1;
            }
        }
        if added > 0 {
            let transport = FfiHttpTransport::new(
                self.timeout,
                self.allow_private,
                self.bearer_by_url.clone(),
                self.http_cb.clone(),
            );
            self.router = Router::new(
                transport,
                SharedClockHandle(Arc::clone(&self.clock)),
                combined.clone(),
                self.router_cfg.clone(),
            )
            .map_err(CommonError::from)?;
            self.endpoints = combined;
        }
        Ok(added)
    }
}

/// Router inputs derived once from [`CommonClientConfig`].
struct RouterInputs {
    endpoints: Vec<Endpoint>,
    bearer_by_url: BTreeMap<String, Zeroizing<String>>,
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    bearer_by_wss: BTreeMap<String, Zeroizing<String>>,
    router_cfg: RouterConfig,
    timeout: Duration,
    allow_private: bool,
}

impl RouterInputs {
    fn from_config(cfg: &CommonClientConfig) -> CommonResult<Self> {
        let mut endpoints: Vec<Endpoint> = Vec::with_capacity(cfg.endpoints.len());
        let mut bearer_by_url: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        let mut bearer_by_wss: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        for ep in &cfg.endpoints {
            endpoints.push(ep.to_core_endpoint()?);
            if let Some(tok) = &ep.bearer_token {
                bearer_by_url.insert(ep.url.clone(), Zeroizing::new(tok.clone()));
                if let Some(wss) = &ep.wss_url {
                    bearer_by_wss.insert(wss.clone(), Zeroizing::new(tok.clone()));
                }
            }
        }
        let timeout_ms = if cfg.http_timeout_ms == 0 { 15_000 } else { cfg.http_timeout_ms };
        Ok(RouterInputs {
            endpoints,
            bearer_by_url,
            bearer_by_wss,
            router_cfg: cfg.to_router_config(),
            timeout: Duration::from_millis(timeout_ms),
            allow_private: cfg.allow_private_urls,
        })
    }

    #[cfg(feature = "native")]
    fn ws(&self) -> FfiWsConnector {
        FfiWsConnector::new(self.allow_private, self.timeout, self.bearer_by_wss.clone())
    }

    #[cfg(not(feature = "native"))]
    fn ws(&self) -> FfiWsConnector {
        crate::transport::PollingOnlyWsConnector
    }

    /// Builds the worker context (router, registry transport, WebSocket
    /// connector) on the thread that will own it.
    fn into_ctx(
        self,
        clock: Arc<SharedFfiClock>,
        http_cb: Option<Arc<dyn HostHttpTransportCallback>>,
    ) -> CommonResult<WorkerCtx> {
        let transport =
            FfiHttpTransport::new(self.timeout, self.allow_private, self.bearer_by_url.clone(), http_cb.clone());
        let reg_http =
            FfiHttpTransport::new(self.timeout, self.allow_private, self.bearer_by_url.clone(), http_cb.clone());
        let ws = self.ws();
        let router = Router::new(
            transport,
            SharedClockHandle(Arc::clone(&clock)),
            self.endpoints.clone(),
            self.router_cfg.clone(),
        )
        .map_err(CommonError::from)?;
        Ok(WorkerCtx {
            router,
            ws,
            reg_http,
            endpoints: self.endpoints,
            router_cfg: self.router_cfg,
            timeout: self.timeout,
            allow_private: self.allow_private,
            bearer_by_url: self.bearer_by_url,
            clock,
            http_cb,
        })
    }
}

#[cfg(feature = "native")]
type Job = Box<dyn FnOnce(&mut WorkerCtx) + Send + 'static>;

#[cfg(feature = "native")]
struct PriorityJobQueue {
    high: VecDeque<Job>,
    background: VecDeque<Job>,
    closed: bool,
}

/// `Send + Sync` handle to a dedicated worker thread running `CoreRouter` with
/// strict two-tier priority scheduling (`High` before `Background`).
#[cfg(feature = "native")]
pub struct RouterActor {
    worker_thread_id: ThreadId,
    queue: Arc<(Mutex<PriorityJobQueue>, Condvar)>,
    join: Mutex<Option<JoinHandle<()>>>,
}

#[cfg(feature = "native")]
impl Drop for RouterActor {
    fn drop(&mut self) {
        if let Ok(mut q) = self.queue.0.lock() {
            q.closed = true;
            self.queue.1.notify_all();
        }
        if thread::current().id() != self.worker_thread_id
            && let Ok(mut j) = self.join.lock()
            && let Some(h) = j.take()
        {
            let _ = h.join();
        }
    }
}

#[cfg(feature = "native")]
impl RouterActor {
    pub fn spawn(
        cfg: &CommonClientConfig,
        clock: Arc<SharedFfiClock>,
        http_cb: Option<Arc<dyn HostHttpTransportCallback>>,
    ) -> CommonResult<Self> {
        let inputs = RouterInputs::from_config(cfg)?;
        let queue = Arc::new((
            Mutex::new(PriorityJobQueue { high: VecDeque::new(), background: VecDeque::new(), closed: false }),
            Condvar::new(),
        ));
        let worker_queue = Arc::clone(&queue);
        let (init_tx, init_rx) = mpsc::sync_channel::<CommonResult<ThreadId>>(1);
        let handle = thread::Builder::new()
            .name("parnote-ffi-router".into())
            .spawn(move || {
                let tid = thread::current().id();
                let mut ctx = match inputs.into_ctx(clock, http_cb) {
                    Ok(ctx) => {
                        let _ = init_tx.send(Ok(tid));
                        ctx
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                loop {
                    let next_job = {
                        let mut q = worker_queue.0.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if let Some(j) = q.high.pop_front() {
                                break Some(j);
                            }
                            if let Some(j) = q.background.pop_front() {
                                break Some(j);
                            }
                            if q.closed {
                                break None;
                            }
                            q = worker_queue.1.wait(q).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    match next_job {
                        Some(job) => job(&mut ctx),
                        None => break,
                    }
                }
            })
            .map_err(|e| CommonError::Other { message: format!("spawn router worker: {e}") })?;
        match init_rx.recv() {
            Ok(Ok(worker_thread_id)) => Ok(RouterActor { worker_thread_id, queue, join: Mutex::new(Some(handle)) }),
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = handle.join();
                Err(CommonError::Other { message: "router worker exited during initialization".into() })
            }
        }
    }

    pub fn worker_thread_id(&self) -> ThreadId {
        self.worker_thread_id
    }

    /// Returns `(high_queued, background_queued)` counts currently waiting in
    /// the priority queue.
    pub fn pending_counts(&self) -> (usize, usize) {
        let q = self.queue.0.lock().unwrap_or_else(|e| e.into_inner());
        (q.high.len(), q.background.len())
    }

    pub fn exec<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut CoreRouter, &FfiWsConnector, &FfiHttpTransport) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        self.exec_with_priority(RouterPriority::Background, f)
    }

    pub fn exec_high<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut CoreRouter, &FfiWsConnector, &FfiHttpTransport) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        self.exec_with_priority(RouterPriority::High, f)
    }

    pub fn exec_with_priority<R: Send + 'static>(
        &self,
        priority: RouterPriority,
        f: impl FnOnce(&mut CoreRouter, &FfiWsConnector, &FfiHttpTransport) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        self.exec_ctx_with_priority(priority, move |ctx| f(&mut ctx.router, &ctx.ws, &ctx.reg_http))
    }

    pub fn exec_ctx<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut WorkerCtx) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        self.exec_ctx_with_priority(RouterPriority::Background, f)
    }

    pub fn exec_ctx_with_priority<R: Send + 'static>(
        &self,
        priority: RouterPriority,
        f: impl FnOnce(&mut WorkerCtx) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        // P32-C-P2-3: fail fast instead of deadlocking if a host callback invoked
        // on the worker thread calls back into `ParnoteClient` / `RouterActor`.
        if thread::current().id() == self.worker_thread_id {
            return Err(CommonError::Refused {
                message: "re-entrant router call from host callback is forbidden".into(),
            });
        }
        let (res_tx, res_rx) = mpsc::sync_channel::<CommonResult<R>>(1);
        let job: Job = Box::new(move |ctx| {
            let out = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(ctx))) {
                Ok(r) => r,
                Err(_) => Err(CommonError::Other { message: "router worker panic caught".into() }),
            };
            let _ = res_tx.send(out);
        });
        {
            let mut q = self
                .queue
                .0
                .lock()
                .map_err(|_| CommonError::Other { message: "router queue mutex poisoned".into() })?;
            if q.closed {
                return Err(CommonError::Other { message: "router stopped".into() });
            }
            match priority {
                RouterPriority::High => q.high.push_back(job),
                RouterPriority::Background => q.background.push_back(job),
            }
            self.queue.1.notify_one();
        }
        res_rx.recv().map_err(|_| CommonError::Other { message: "router worker dropped response".into() })?
    }
}

/// Inline router for builds without `native` (`wasm32-unknown-unknown`).
///
/// A browser has no threads to spare for the router: the whole client already
/// runs inside one dedicated Worker, whose host loop schedules swap steps
/// strictly ahead of cooperative wallet-sync slices (`RouterPriority` is
/// enforced there). Jobs therefore run on the caller's thread. A job that
/// re-enters the router from a host callback fails fast with
/// [`CommonError::Refused`] (the same contract as the threaded actor) instead
/// of deadlocking.
#[cfg(not(feature = "native"))]
pub struct RouterActor {
    worker_thread_id: ThreadId,
    ctx: Mutex<WorkerCtx>,
}

#[cfg(not(feature = "native"))]
impl RouterActor {
    pub fn spawn(
        cfg: &CommonClientConfig,
        clock: Arc<SharedFfiClock>,
        http_cb: Option<Arc<dyn HostHttpTransportCallback>>,
    ) -> CommonResult<Self> {
        let ctx = RouterInputs::from_config(cfg)?.into_ctx(clock, http_cb)?;
        Ok(RouterActor { worker_thread_id: thread::current().id(), ctx: Mutex::new(ctx) })
    }

    /// The thread that runs router jobs: the caller's own thread.
    pub fn worker_thread_id(&self) -> ThreadId {
        self.worker_thread_id
    }

    /// Jobs never queue inline.
    pub fn pending_counts(&self) -> (usize, usize) {
        (0, 0)
    }

    pub fn exec<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut CoreRouter, &FfiWsConnector, &FfiHttpTransport) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        self.exec_with_priority(RouterPriority::Background, f)
    }

    pub fn exec_high<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut CoreRouter, &FfiWsConnector, &FfiHttpTransport) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        self.exec_with_priority(RouterPriority::High, f)
    }

    pub fn exec_with_priority<R: Send + 'static>(
        &self,
        priority: RouterPriority,
        f: impl FnOnce(&mut CoreRouter, &FfiWsConnector, &FfiHttpTransport) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        self.exec_ctx_with_priority(priority, move |ctx| f(&mut ctx.router, &ctx.ws, &ctx.reg_http))
    }

    pub fn exec_ctx<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut WorkerCtx) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        self.exec_ctx_with_priority(RouterPriority::Background, f)
    }

    pub fn exec_ctx_with_priority<R: Send + 'static>(
        &self,
        _priority: RouterPriority,
        f: impl FnOnce(&mut WorkerCtx) -> CommonResult<R> + Send + 'static,
    ) -> CommonResult<R> {
        let mut ctx = match self.ctx.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err(CommonError::Refused {
                    message: "re-entrant router call from host callback is forbidden".into(),
                });
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(CommonError::Other { message: "router mutex poisoned".into() });
            }
        };
        f(&mut ctx)
    }
}
