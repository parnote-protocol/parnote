// SPDX-License-Identifier: MIT OR Apache-2.0
//! Single-threaded worker actor owning `parnote-sdk-core`'s `!Send` `Router`
//! so `ParnoteClient` and `ParnoteSwapSession` are 100% `Send + Sync` and safe
//! to call concurrently from Android/Kotlin coroutines and iOS/Swift tasks.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::Duration,
};

use parnote_sdk_core::rpc::{Endpoint, Router, RouterConfig};
use zeroize::Zeroizing;

use crate::{
    callbacks::{FfiClock, HttpTransportCallback, MonotonicClockCallback},
    error::{FfiResult, ParnoteError},
    transport::{FfiHttpTransport, NativeWsConnector},
    types::FfiClientConfig,
};

pub(crate) type CoreRouter = Router<FfiHttpTransport, FfiClock>;

pub(crate) struct WorkerCtx {
    pub(crate) router: CoreRouter,
    pub(crate) ws: NativeWsConnector,
    pub(crate) reg_http: FfiHttpTransport,
    endpoints: Vec<Endpoint>,
    router_cfg: RouterConfig,
    timeout: Duration,
    bearer_by_url: BTreeMap<String, Zeroizing<String>>,
    clock_cb: Option<Arc<dyn MonotonicClockCallback>>,
    http_cb: Option<Arc<dyn HttpTransportCallback>>,
}

impl WorkerCtx {
    /// Merges verified community registry endpoints into the live router by
    /// rebuilding the router with the combined endpoint list (never duplicates
    /// existing URLs).
    pub(crate) fn merge_registry_endpoints(&mut self, extra: Vec<Endpoint>) -> FfiResult<u32> {
        let mut combined = self.endpoints.clone();
        let mut added = 0u32;
        for ep in extra {
            if !combined.iter().any(|e| e.url == ep.url) {
                combined.push(ep);
                added += 1;
            }
        }
        if added > 0 {
            let transport = FfiHttpTransport::new(self.timeout, self.bearer_by_url.clone(), self.http_cb.clone());
            let clock = FfiClock::new(self.clock_cb.clone());
            self.router =
                Router::new(transport, clock, combined.clone(), self.router_cfg.clone()).map_err(ParnoteError::from)?;
            self.endpoints = combined;
        }
        Ok(added)
    }
}

type Job = Box<dyn FnOnce(&mut WorkerCtx) + Send + 'static>;

/// `Send + Sync` handle to a dedicated worker thread running `CoreRouter`.
pub(crate) struct RouterActor {
    tx: Mutex<Option<mpsc::Sender<Job>>>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for RouterActor {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tx.lock() {
            let _ = guard.take();
        }
        if let Ok(mut j) = self.join.lock()
            && let Some(h) = j.take()
        {
            let _ = h.join();
        }
    }
}

impl RouterActor {
    pub(crate) fn spawn(
        cfg: &FfiClientConfig,
        clock_cb: Option<Arc<dyn MonotonicClockCallback>>,
        http_cb: Option<Arc<dyn HttpTransportCallback>>,
    ) -> FfiResult<Self> {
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
        let router_cfg: RouterConfig = cfg.to_router_config();
        let timeout_ms = if cfg.http_timeout_ms == 0 { 15_000 } else { cfg.http_timeout_ms };
        let timeout = Duration::from_millis(timeout_ms);
        let allow_private = cfg.allow_private_urls;

        let (tx, rx) = mpsc::channel::<Job>();
        let (init_tx, init_rx) = mpsc::sync_channel::<FfiResult<()>>(1);

        let handle = thread::Builder::new()
            .name("parnote-ffi-router".into())
            .spawn(move || {
                let transport = FfiHttpTransport::new(timeout, bearer_by_url.clone(), http_cb.clone());
                let reg_http = FfiHttpTransport::new(timeout, bearer_by_url.clone(), http_cb.clone());
                let ws = NativeWsConnector::new(allow_private, timeout, bearer_by_wss);
                let clock = FfiClock::new(clock_cb.clone());
                let router = match Router::new(transport, clock, endpoints.clone(), router_cfg.clone()) {
                    Ok(r) => {
                        let _ = init_tx.send(Ok(()));
                        r
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(ParnoteError::from(e)));
                        return;
                    }
                };
                let mut ctx = WorkerCtx {
                    router,
                    ws,
                    reg_http,
                    endpoints,
                    router_cfg,
                    timeout,
                    bearer_by_url,
                    clock_cb,
                    http_cb,
                };
                while let Ok(job) = rx.recv() {
                    job(&mut ctx);
                }
            })
            .map_err(|e| ParnoteError::Other { message: format!("spawn router worker: {e}") })?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(RouterActor { tx: Mutex::new(Some(tx)), join: Mutex::new(Some(handle)) }),
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = handle.join();
                Err(ParnoteError::Other { message: "router worker exited during initialization".into() })
            }
        }
    }

    pub(crate) fn exec<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut CoreRouter, &NativeWsConnector, &FfiHttpTransport) -> FfiResult<R> + Send + 'static,
    ) -> FfiResult<R> {
        self.exec_ctx(move |ctx| f(&mut ctx.router, &ctx.ws, &ctx.reg_http))
    }

    pub(crate) fn exec_ctx<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut WorkerCtx) -> FfiResult<R> + Send + 'static,
    ) -> FfiResult<R> {
        let (res_tx, res_rx) = mpsc::sync_channel::<FfiResult<R>>(1);
        let job: Job = Box::new(move |ctx| {
            let out = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(ctx))) {
                Ok(r) => r,
                Err(_) => Err(ParnoteError::Other { message: "router worker panic caught".into() }),
            };
            let _ = res_tx.send(out);
        });
        {
            let guard = self.tx.lock().map_err(|_| ParnoteError::Other { message: "router mutex poisoned".into() })?;
            let sender = guard.as_ref().ok_or_else(|| ParnoteError::Other { message: "router stopped".into() })?;
            sender.send(job).map_err(|_| ParnoteError::Other { message: "router worker channel closed".into() })?;
        }
        res_rx.recv().map_err(|_| ParnoteError::Other { message: "router worker dropped response".into() })?
    }
}
