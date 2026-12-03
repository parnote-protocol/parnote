// SPDX-License-Identifier: MIT OR Apache-2.0
//! Capability-aware multi-operator Solana RPC router
//! (`MIRROR_AND_REGISTRY.md` Section 5).
//!
//! - **Least-capable-first:** generic and bulk reads go to the endpoints with
//!   the fewest scarce capabilities (`gpa`, `wss`, `quorum`), so those
//!   providers stay available for `getProgramAccounts`, WebSockets and quorum
//!   reads. `getProgramAccounts` goes only to `gpa` endpoints.
//! - **Local limits:** a token bucket at 80 % of each `rps_cap`, daily and
//!   monthly budgets, and a circuit breaker (`429` opens at once, timeouts and
//!   5xx after three in a row) with automatic failover to the next eligible
//!   endpoint.
//! - **Consensus-safe caching:** only immutable answers are cached
//!   (`"finalized"` `getTransaction`, the rent-exempt minimum per epoch,
//!   verified ELF hashes). [`Router::quorum_accounts`] never reads or writes
//!   the cache: every safety-critical `EscrowState` + `Clock` view is fresh
//!   from `>= 2` distinct operators.

pub mod api;
pub mod limits;
pub mod maker;
pub mod quorum;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    vec::Vec,
};
use core::cell::RefCell;

use serde_json::{Value, json};

use crate::{
    error::{Error, Result, err},
    platform::{Clock, HttpTransport, TransportError, WsConnector},
    rpc::limits::{Budget, CircuitBreaker, TokenBucket},
};

/// Endpoint capability tags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    /// May be used for `>= 2`-operator `"finalized"` quorum reads.
    pub quorum: bool,
    /// Tolerates bulk history reads (`getSignaturesForAddress`, `getTransaction`).
    pub bulk: bool,
    /// Serves `getProgramAccounts` with filters.
    pub gpa: bool,
    /// Serves WebSocket subscriptions.
    pub wss: bool,
    /// Private submission path (no public mempool gossip), used first for
    /// `open_swap_public` (Gate 2 audit `A-P2-1`). Not a scarce read capability.
    pub private: bool,
}

impl Caps {
    /// Number of scarce capabilities (`gpa`, `wss`, `quorum`).
    pub fn scarcity(&self) -> u8 {
        self.gpa as u8 + self.wss as u8 + self.quorum as u8
    }

    pub fn parse(tags: &[&str]) -> Result<Self> {
        let mut c = Caps::default();
        for t in tags {
            match *t {
                "quorum" => c.quorum = true,
                "bulk" => c.bulk = true,
                "gpa" => c.gpa = true,
                "wss" => c.wss = true,
                "private" => c.private = true,
                other => return Err(err!(Config, "unknown capability {other:?}")),
            }
        }
        Ok(c)
    }
}

/// One configured RPC endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub url: String,
    pub wss_url: Option<String>,
    /// The organisation running it. Quorum reads need distinct operators.
    pub operator_id: String,
    pub caps: Caps,
    pub rps_cap: u32,
    pub daily_budget: Option<u64>,
    pub monthly_budget: Option<u64>,
}

/// The request classes the router distinguishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// `getLatestBlockhash`, `getBlockHeight`, `getAccountInfo`, `sendTransaction`, ...
    Generic,
    /// `getSignaturesForAddress`, `getTransaction` (history scans).
    Bulk,
    /// `getProgramAccounts` (only `gpa` endpoints).
    Gpa,
    /// One leg of a quorum read (only `quorum` endpoints).
    Quorum,
}

#[derive(Debug)]
struct EndpointState {
    ep: Endpoint,
    bucket: TokenBucket,
    budget: Budget,
    breaker: CircuitBreaker,
    calls: u64,
}

#[derive(Clone, Debug)]
struct CacheEntry {
    value: Value,
    expires_ms: Option<u64>,
}

/// Router configuration.
#[derive(Clone, Debug)]
pub struct RouterConfig {
    /// Time-to-live of the cached rent-exempt minimum (SIMD-0437 changes it per epoch).
    pub rent_ttl_ms: u64,
    pub max_cache_entries: usize,
}

impl Default for RouterConfig {
    fn default() -> Self {
        RouterConfig { rent_ttl_ms: 600_000, max_cache_entries: 4096 }
    }
}

/// Counters exposed for tests and diagnostics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouterStats {
    pub cache_hits: u64,
    pub cache_inserts: u64,
    pub failovers: u64,
    pub rate_limited: u64,
}

/// The router. Single-threaded (interior mutability with `RefCell`).
#[derive(Debug)]
pub struct Router<T, C> {
    transport: T,
    clock: C,
    eps: RefCell<Vec<EndpointState>>,
    cache: RefCell<BTreeMap<String, CacheEntry>>,
    stats: RefCell<RouterStats>,
    rr: RefCell<u64>,
    next_id: RefCell<u64>,
    cfg: RouterConfig,
}

/// Result of one quorum leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumLeg {
    pub operator_id: String,
    pub url: String,
    pub result: Value,
}

/// How a subscription is served.
#[derive(Debug)]
pub enum Subscription<S> {
    Ws {
        url: String,
        sub: S,
    },
    /// Every WSS endpoint failed or none is configured: poll over HTTP.
    Polling {
        interval_ms: u64,
    },
}

fn is_cacheable(method: &str, params: &Value) -> bool {
    match method {
        "getTransaction" => {
            params.get(1).and_then(|o| o.get("commitment")).and_then(Value::as_str) == Some("finalized")
        }
        "getMinimumBalanceForRentExemption" | "getGenesisHash" => true,
        _ => false,
    }
}

impl<T: HttpTransport, C: Clock> Router<T, C> {
    pub fn new(transport: T, clock: C, endpoints: Vec<Endpoint>, cfg: RouterConfig) -> Result<Self> {
        if endpoints.is_empty() {
            return Err(err!(Config, "no RPC endpoint configured"));
        }
        let now = clock.monotonic_ms();
        let eps = endpoints
            .into_iter()
            .map(|ep| {
                if ep.rps_cap == 0 {
                    return Err(err!(Config, "endpoint {} has rps_cap 0", ep.url));
                }
                Ok(EndpointState {
                    bucket: TokenBucket::for_rps_cap(ep.rps_cap, now),
                    budget: Budget::new(ep.daily_budget, ep.monthly_budget),
                    breaker: CircuitBreaker::default(),
                    calls: 0,
                    ep,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Router {
            transport,
            clock,
            eps: RefCell::new(eps),
            cache: RefCell::new(BTreeMap::new()),
            stats: RefCell::new(RouterStats::default()),
            rr: RefCell::new(0),
            next_id: RefCell::new(1),
            cfg,
        })
    }

    pub fn clock(&self) -> &C {
        &self.clock
    }

    pub fn stats(&self) -> RouterStats {
        self.stats.borrow().clone()
    }

    /// Calls made per endpoint URL (diagnostics and tests).
    pub fn calls_per_endpoint(&self) -> Vec<(String, u64)> {
        self.eps.borrow().iter().map(|e| (e.ep.url.clone(), e.calls)).collect()
    }

    pub fn endpoints(&self) -> Vec<Endpoint> {
        self.eps.borrow().iter().map(|e| e.ep.clone()).collect()
    }

    /// Candidate endpoints for a route, in preference order.
    pub fn candidates(&self, route: Route) -> Vec<usize> {
        let now = self.clock.monotonic_ms();
        let utc = self.clock.device_utc();
        let mut eps = self.eps.borrow_mut();
        let mut v: Vec<usize> = (0..eps.len())
            .filter(|&i| {
                let e = &mut eps[i];
                let cap_ok = match route {
                    Route::Generic | Route::Bulk => true,
                    Route::Gpa => e.ep.caps.gpa,
                    Route::Quorum => e.ep.caps.quorum,
                };
                cap_ok && !e.breaker.is_open(now) && e.budget.has_room(utc)
            })
            .collect();
        let rot = *self.rr.borrow();
        let n = eps.len().max(1) as u64;
        v.sort_by_key(|&i| {
            let e = &eps[i];
            let bulk_penalty = matches!(route, Route::Bulk) && !e.ep.caps.bulk;
            (e.ep.caps.scarcity(), bulk_penalty, (i as u64 + n - rot % n) % n)
        });
        v
    }

    fn body(&self, method: &str, params: &Value) -> Vec<u8> {
        let id = {
            let mut n = self.next_id.borrow_mut();
            *n += 1;
            *n
        };
        serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})).expect("json")
    }

    /// One attempt on endpoint `i`; `Ok(None)` means "try the next endpoint".
    async fn attempt(&self, i: usize, method: &str, params: &Value) -> Result<Option<Value>> {
        let now = self.clock.monotonic_ms();
        let utc = self.clock.device_utc();
        let url = {
            let mut eps = self.eps.borrow_mut();
            let e = &mut eps[i];
            if !e.breaker.allow(now) || !e.budget.has_room(utc) {
                return Ok(None);
            }
            if !e.bucket.try_take(now) {
                self.stats.borrow_mut().rate_limited += 1;
                return Ok(None);
            }
            e.budget.consume(utc);
            e.calls += 1;
            e.ep.url.clone()
        };
        let resp = self.transport.post(&url, &self.body(method, params)).await;
        let now = self.clock.monotonic_ms();
        let mut eps = self.eps.borrow_mut();
        let br = &mut eps[i].breaker;
        match resp {
            Err(TransportError::Timeout) | Err(TransportError::Connect(_)) | Err(TransportError::Other(_)) => {
                br.on_failure(now);
                Ok(None)
            }
            Ok(r) if r.status == 429 => {
                br.on_rate_limited(now, r.retry_after_s);
                Ok(None)
            }
            Ok(r) if r.status >= 500 || r.status == 408 => {
                br.on_failure(now);
                Ok(None)
            }
            Ok(r) if r.status != 200 => {
                br.on_failure(now);
                Ok(None)
            }
            Ok(r) => {
                let v: Value = match serde_json::from_slice(&r.body) {
                    Ok(v) => v,
                    Err(_) => {
                        br.on_failure(now);
                        return Ok(None);
                    }
                };
                if let Some(e) = v.get("error") {
                    let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
                    // -32005 node unhealthy / behind, -32004 block not available,
                    // -32007 slot skipped / ledger jump, -32014 status not available,
                    // -32603 internal error: provider-side, fail over.
                    if matches!(code, -32005 | -32004 | -32007 | -32014 | -32603 | -32429) {
                        br.on_failure(now);
                        return Ok(None);
                    }
                    br.on_success();
                    return Err(err!(Rpc, "{method}: {e}"));
                }
                br.on_success();
                Ok(Some(v.get("result").cloned().unwrap_or(Value::Null)))
            }
        }
    }

    /// A routed, cached-where-safe JSON-RPC call with failover.
    pub async fn call(&self, route: Route, method: &str, params: Value) -> Result<Value> {
        if route == Route::Quorum {
            return Err(err!(Config, "quorum reads go through quorum_accounts"));
        }
        if matches!(route, Route::Generic | Route::Bulk) && method == "getProgramAccounts" {
            return Err(err!(Config, "getProgramAccounts must use Route::Gpa"));
        }
        let cacheable = is_cacheable(method, &params);
        let key = alloc::format!("{method}:{params}");
        if cacheable {
            let now = self.clock.monotonic_ms();
            if let Some(c) = self.cache.borrow().get(&key)
                && c.expires_ms.is_none_or(|t| now < t)
            {
                self.stats.borrow_mut().cache_hits += 1;
                return Ok(c.value.clone());
            }
        }
        let cands = self.candidates(route);
        if cands.is_empty() {
            return Err(err!(NoEndpoint, "no eligible endpoint for {method} ({route:?})"));
        }
        *self.rr.borrow_mut() += 1;
        for (n, i) in cands.into_iter().enumerate() {
            if n > 0 {
                self.stats.borrow_mut().failovers += 1;
            }
            if let Some(v) = self.attempt(i, method, &params).await? {
                if cacheable && !v.is_null() {
                    let expires_ms = (method == "getMinimumBalanceForRentExemption")
                        .then(|| self.clock.monotonic_ms() + self.cfg.rent_ttl_ms);
                    let mut c = self.cache.borrow_mut();
                    if c.len() >= self.cfg.max_cache_entries {
                        c.clear();
                    }
                    c.insert(key, CacheEntry { value: v.clone(), expires_ms });
                    self.stats.borrow_mut().cache_inserts += 1;
                }
                return Ok(v);
            }
        }
        Err(err!(NoEndpoint, "every eligible endpoint failed for {method}"))
    }

    /// Sends the same request to `>= min_operators` distinct operators of
    /// `quorum` endpoints, at most one leg per operator. Never cached.
    pub async fn quorum_call(&self, method: &str, params: Value, min_operators: usize) -> Result<Vec<QuorumLeg>> {
        let cands = self.candidates(Route::Quorum);
        let mut by_op: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        {
            let eps = self.eps.borrow();
            for i in cands {
                let op = eps[i].ep.operator_id.clone();
                if !by_op.contains_key(&op) {
                    order.push(op.clone());
                }
                by_op.entry(op).or_default().push(i);
            }
        }
        if order.len() < min_operators {
            return Err(err!(Quorum, "only {} distinct quorum operators are eligible", order.len()));
        }
        let mut legs = Vec::new();
        let mut seen = BTreeSet::new();
        for op in order {
            for &i in &by_op[&op] {
                match self.attempt(i, method, &params).await {
                    Ok(Some(v)) => {
                        let url = self.eps.borrow()[i].ep.url.clone();
                        legs.push(QuorumLeg { operator_id: op.clone(), url, result: v });
                        seen.insert(op.clone());
                        break;
                    }
                    Ok(None) => continue,
                    Err(Error::Rpc(_)) => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        if seen.len() < min_operators {
            return Err(err!(Quorum, "only {} of {min_operators} required operators answered", seen.len()));
        }
        Ok(legs)
    }

    /// Subscribes over WSS with failover across `wss` endpoints; falls back to
    /// HTTP polling when none works.
    pub async fn subscribe_or_poll<W: WsConnector>(
        &self,
        ws: &W,
        request: &[u8],
        poll_interval_ms: u64,
    ) -> Subscription<W::Sub> {
        let urls: Vec<String> = {
            let now = self.clock.monotonic_ms();
            let eps = self.eps.borrow();
            let mut v: Vec<&EndpointState> =
                eps.iter().filter(|e| e.ep.caps.wss && e.ep.wss_url.is_some() && !e.breaker.is_open(now)).collect();
            v.sort_by_key(|e| e.ep.caps.scarcity());
            v.into_iter().filter_map(|e| e.ep.wss_url.clone()).collect()
        };
        for url in urls {
            if let Ok(sub) = ws.subscribe(&url, request).await {
                return Subscription::Ws { url, sub };
            }
            let now = self.clock.monotonic_ms();
            if let Some(e) = self.eps.borrow_mut().iter_mut().find(|e| e.ep.wss_url.as_deref() == Some(url.as_str())) {
                e.breaker.on_failure(now);
            }
        }
        Subscription::Polling { interval_ms: poll_interval_ms }
    }

    /// One uncached call to a specific endpoint (private submission paths).
    pub async fn call_url(&self, url: &str, method: &str, params: Value) -> Result<Value> {
        let i = self
            .eps
            .borrow()
            .iter()
            .position(|e| e.ep.url == url)
            .ok_or_else(|| err!(Config, "unknown endpoint {url}"))?;
        self.attempt(i, method, &params).await?.ok_or_else(|| err!(NoEndpoint, "{url} unavailable"))
    }

    /// Cache entry count (tests).
    pub fn cache_len(&self) -> usize {
        self.cache.borrow().len()
    }
}

/// Distinct registrable host of a URL (`a.b.example.com` -> `example.com`),
/// used as a second anti-Sybil key next to `operator_id`.
pub fn host_key(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let host = rest.split(['/', ':', '?']).next().unwrap_or("");
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 { host.to_string() } else { labels[labels.len() - 2..].join(".") }
}
