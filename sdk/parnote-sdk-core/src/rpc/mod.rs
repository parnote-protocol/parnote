// SPDX-License-Identifier: MIT OR Apache-2.0
//! Capability-aware multi-operator Solana RPC router
//! (`MIRROR_AND_REGISTRY.md` Section 5).
//!
//! - **Least-capable-first:** generic and bulk reads go to the endpoints with
//!   the fewest scarce capabilities (`gpa`, `wss`, `quorum`), so those
//!   providers stay available for `getProgramAccounts`, WebSockets and quorum
//!   reads. `getProgramAccounts` goes only to `gpa` endpoints.
//! - **Safety route:** `sendTransaction`, `getLatestBlockhash`,
//!   `getBlockHeight` and `getSignatureStatuses` prefer `quorum` endpoints and
//!   never use self-declared registry nodes unless the user opted in
//!   ([`RouterConfig::safety_allow_registry`]). Every JSON-RPC error fails
//!   over to the next endpoint on this route.
//! - **Anti-Sybil:** every quorum read takes at most one leg per operator and
//!   per [`host_key`].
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
    string::String,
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

    /// Parses capability tags. Unknown tags (a future capability) are
    /// ignored, so one new tag never disables an older SDK's endpoints.
    pub fn parse(tags: &[&str]) -> Result<Self> {
        let mut c = Caps::default();
        for t in tags {
            match *t {
                "quorum" => c.quorum = true,
                "bulk" => c.bulk = true,
                "gpa" => c.gpa = true,
                "wss" => c.wss = true,
                "private" => c.private = true,
                _ => {}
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
    /// A self-declared community node from the registry (never user
    /// configured): excluded from the safety route unless opted in, and never
    /// granted `quorum`, `gpa` or `private`.
    pub registry: bool,
}

impl Endpoint {
    /// A user-configured endpoint with no budgets.
    pub fn new(url: &str, operator_id: &str, caps: Caps, rps_cap: u32) -> Self {
        Endpoint {
            url: url.into(),
            wss_url: None,
            operator_id: operator_id.into(),
            caps,
            rps_cap,
            daily_budget: None,
            monthly_budget: None,
            registry: false,
        }
    }
}

/// The request classes the router distinguishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Route {
    /// `getAccountInfo`, `simulateTransaction`, fee samples, ... (never a safety decision).
    Generic,
    /// `sendTransaction`, `getLatestBlockhash`, `getBlockHeight`,
    /// `getSignatureStatuses`: `quorum` endpoints first, then the other
    /// user-configured endpoints; registry nodes only with the opt-in.
    Safety,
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
    /// Let the safety route fall back to registry community nodes.
    pub safety_allow_registry: bool,
    /// Accept loopback, private-network and plain-HTTP endpoint URLs
    /// (development and devnet only).
    pub allow_private_urls: bool,
}

impl Default for RouterConfig {
    fn default() -> Self {
        RouterConfig {
            rent_ttl_ms: 600_000,
            max_cache_entries: 4096,
            safety_allow_registry: false,
            allow_private_urls: false,
        }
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
    /// Verified `--final` program pins (`program_id || elf_len || elf_sha256`).
    verified_pins: RefCell<BTreeSet<Vec<u8>>>,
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
#[non_exhaustive]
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

/// Answers the generic path may cache. `getTransaction` is cached only by
/// [`Router::finalized_transaction`] after its signatures verified.
fn is_cacheable(method: &str, _params: &Value) -> bool {
    matches!(method, "getMinimumBalanceForRentExemption" | "getGenesisHash")
}

/// Methods that must use [`Route::Safety`].
fn is_safety_method(method: &str) -> bool {
    matches!(method, "sendTransaction" | "getLatestBlockhash" | "getBlockHeight" | "getSignatureStatuses")
}

/// One endpoint attempt.
pub(crate) enum Attempt {
    Ok(Value),
    /// Transport, HTTP or provider failure: try the next endpoint.
    Next,
    /// A deterministic JSON-RPC error with its error code.
    RpcError {
        code: i64,
        err: Error,
    },
}

impl<T: HttpTransport, C: Clock> Router<T, C> {
    pub fn new(transport: T, clock: C, endpoints: Vec<Endpoint>, cfg: RouterConfig) -> Result<Self> {
        if endpoints.is_empty() {
            return Err(err!(Config, "no RPC endpoint configured"));
        }
        let now = clock.monotonic_ms();
        let eps = endpoints
            .into_iter()
            .map(|mut ep| {
                if ep.rps_cap == 0 {
                    return Err(err!(Config, "endpoint {} has rps_cap 0", crate::error::redact_url(&ep.url)));
                }
                ep.rps_cap = ep.rps_cap.min(10_000);
                host_key(&ep.url)?;
                validate_endpoint_url(&ep.url, cfg.allow_private_urls)?;
                if let Some(wss) = &ep.wss_url {
                    validate_wss_url(wss, cfg.allow_private_urls)?;
                }
                if ep.registry {
                    // Self-declared tags of community nodes are never trusted.
                    ep.caps.quorum = false;
                    ep.caps.gpa = false;
                    ep.caps.private = false;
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
            verified_pins: RefCell::new(BTreeSet::new()),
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

    /// Trips the circuit breaker of endpoint `ep_idx` immediately after
    /// semantic dishonesty (invalid transaction signature, tampered `meta`,
    /// or accumulator mismatch).
    pub fn penalize_endpoint(&self, ep_idx: usize) {
        let now = self.clock.monotonic_ms();
        let mut eps = self.eps.borrow_mut();
        if let Some(e) = eps.get_mut(ep_idx) {
            e.breaker.on_dishonest(now);
        }
    }

    /// True if endpoint `ep_idx` is a self-declared community registry node.
    pub(crate) fn is_registry_endpoint(&self, ep_idx: usize) -> bool {
        self.eps.borrow().get(ep_idx).is_some_and(|e| e.ep.registry)
    }

    /// Trips the circuit breaker of the endpoint matching `url`.
    pub fn penalize_url(&self, url: &str) {
        let now = self.clock.monotonic_ms();
        let mut eps = self.eps.borrow_mut();
        if let Some(e) = eps.iter_mut().find(|e| e.ep.url == url) {
            e.breaker.on_dishonest(now);
        }
    }

    /// Candidate endpoints for a route, in preference order.
    pub fn candidates(&self, route: Route) -> Vec<usize> {
        self.candidates_filtered(route, false)
    }

    /// Candidate endpoints for a route, optionally excluding self-declared
    /// community registry nodes (used on retry passes after dishonesty and on
    /// user-only recovery probes).
    pub(crate) fn candidates_filtered(&self, route: Route, skip_registry: bool) -> Vec<usize> {
        let now = self.clock.monotonic_ms();
        let utc = self.clock.device_utc();
        let mut eps = self.eps.borrow_mut();
        let allow_registry = self.cfg.safety_allow_registry && !skip_registry;
        let mut v: Vec<usize> = (0..eps.len())
            .filter(|&i| {
                let e = &mut eps[i];
                if skip_registry && e.ep.registry {
                    return false;
                }
                let cap_ok = match route {
                    Route::Generic | Route::Bulk => true,
                    Route::Safety => !e.ep.registry || allow_registry,
                    Route::Gpa => e.ep.caps.gpa && !e.ep.registry,
                    Route::Quorum => e.ep.caps.quorum && !e.ep.registry,
                };
                cap_ok && !e.breaker.is_open(now) && e.budget.has_room(utc)
            })
            .collect();
        let rot = *self.rr.borrow();
        let n = eps.len().max(1) as u64;
        v.sort_by_key(|&i| {
            let e = &eps[i];
            let r = (i as u64 + n - rot % n) % n;
            match route {
                // Trusted first: quorum endpoints, then user endpoints, then (opt-in) registry nodes.
                Route::Safety => (u8::from(!e.ep.caps.quorum) + 2 * u8::from(e.ep.registry), false, r),
                _ => {
                    let bulk_penalty = matches!(route, Route::Bulk) && !e.ep.caps.bulk;
                    (e.ep.caps.scarcity(), bulk_penalty, r)
                }
            }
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
        match self.attempt_raw(i, method, params).await {
            Attempt::Ok(v) => Ok(Some(v)),
            Attempt::Next => Ok(None),
            Attempt::RpcError { err, .. } => Err(err),
        }
    }

    pub(crate) async fn attempt_raw(&self, i: usize, method: &str, params: &Value) -> Attempt {
        let now = self.clock.monotonic_ms();
        let utc = self.clock.device_utc();
        let url = {
            let mut eps = self.eps.borrow_mut();
            let e = &mut eps[i];
            if !e.breaker.allow(now) || !e.budget.has_room(utc) {
                return Attempt::Next;
            }
            if !e.bucket.try_take(now) {
                self.stats.borrow_mut().rate_limited += 1;
                return Attempt::Next;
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
            Err(TransportError::Timeout)
            | Err(TransportError::Connect(_))
            | Err(TransportError::ResponseTooLarge)
            | Err(TransportError::Other(_)) => {
                br.on_failure(now);
                Attempt::Next
            }
            Ok(r) if r.status == 429 => {
                br.on_rate_limited(now, r.retry_after_s);
                Attempt::Next
            }
            Ok(r) if r.status >= 500 || r.status == 408 => {
                br.on_failure(now);
                Attempt::Next
            }
            Ok(r) if r.status != 200 => {
                br.on_failure(now);
                Attempt::Next
            }
            Ok(r) => {
                let v: Value = match serde_json::from_slice(&r.body) {
                    Ok(v) => v,
                    Err(_) => {
                        br.on_failure(now);
                        return Attempt::Next;
                    }
                };
                if let Some(e) = v.get("error") {
                    let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
                    // -32005 node unhealthy / behind, -32004 block not available,
                    // -32007 slot skipped / ledger jump, -32014 status not available,
                    // -32603 internal error: provider-side, fail over.
                    if matches!(code, -32005 | -32004 | -32007 | -32014 | -32603 | -32429) {
                        br.on_failure(now);
                        return Attempt::Next;
                    }
                    br.on_success();
                    return Attempt::RpcError { code, err: err!(Rpc, "{method}: {e}") };
                }
                br.on_success();
                Attempt::Ok(v.get("result").cloned().unwrap_or(Value::Null))
            }
        }
    }

    /// A routed, uncached JSON-RPC call returning `(result, serving_ep_idx)`.
    pub(crate) async fn call_tracked(
        &self,
        route: Route,
        method: &str,
        params: Value,
        skip_registry: bool,
    ) -> Result<(Value, usize)> {
        if route == Route::Quorum {
            return Err(err!(Config, "quorum reads go through quorum_accounts"));
        }
        if route != Route::Gpa && method == "getProgramAccounts" {
            return Err(err!(Config, "getProgramAccounts must use Route::Gpa"));
        }
        if route != Route::Safety && is_safety_method(method) {
            return Err(err!(Config, "{method} must use Route::Safety"));
        }
        let cands = self.candidates_filtered(route, skip_registry);
        if cands.is_empty() {
            return Err(err!(NoEndpoint, "no eligible endpoint for {method} ({route:?})"));
        }
        *self.rr.borrow_mut() += 1;
        let mut last_rpc_error = None;
        for (n, i) in cands.into_iter().enumerate() {
            if n > 0 {
                self.stats.borrow_mut().failovers += 1;
            }
            match self.attempt_raw(i, method, &params).await {
                Attempt::Ok(v) => return Ok((v, i)),
                Attempt::Next => continue,
                // The safety route fails over on every JSON-RPC error: one
                // endpoint must never be able to veto a send or a height read.
                Attempt::RpcError { err: e, .. } if route == Route::Safety => {
                    last_rpc_error = Some(e);
                    continue;
                }
                Attempt::RpcError { err: e, .. } => return Err(e),
            }
        }
        Err(last_rpc_error.unwrap_or_else(|| err!(NoEndpoint, "every eligible endpoint failed for {method}")))
    }

    /// A routed, cached-where-safe JSON-RPC call with failover.
    pub async fn call(&self, route: Route, method: &str, params: Value) -> Result<Value> {
        if route == Route::Quorum {
            return Err(err!(Config, "quorum reads go through quorum_accounts"));
        }
        if route != Route::Gpa && method == "getProgramAccounts" {
            return Err(err!(Config, "getProgramAccounts must use Route::Gpa"));
        }
        if route != Route::Safety && is_safety_method(method) {
            return Err(err!(Config, "{method} must use Route::Safety"));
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
        let (v, _) = self.call_tracked(route, method, params, false).await?;
        if cacheable && !v.is_null() {
            let expires_ms = (method == "getMinimumBalanceForRentExemption")
                .then(|| self.clock.monotonic_ms().saturating_add(self.cfg.rent_ttl_ms));
            let mut c = self.cache.borrow_mut();
            if c.len() >= self.cfg.max_cache_entries {
                c.clear();
            }
            c.insert(key, CacheEntry { value: v.clone(), expires_ms });
            self.stats.borrow_mut().cache_inserts += 1;
        }
        Ok(v)
    }

    /// Sends one request to every eligible endpoint of `route` (in preference
    /// order) and returns each answer. Used to fan out secret-carrying
    /// transactions: a single endpoint that drops them cannot stop the swap.
    pub async fn call_all(&self, route: Route, method: &str, params: Value) -> Vec<(String, Result<Value>)> {
        let mut out = Vec::new();
        for i in self.candidates(route) {
            let url = self.eps.borrow()[i].ep.url.clone();
            let r = match self.attempt_raw(i, method, &params).await {
                Attempt::Ok(v) => Ok(v),
                Attempt::Next => Err(err!(NoEndpoint, "{} unavailable", crate::error::redact_url(&url))),
                Attempt::RpcError { err: e, .. } => Err(e),
            };
            out.push((url, r));
        }
        out
    }

    /// Inserts a verified immutable answer into the cache.
    pub(crate) fn cache_put(&self, key: String, value: Value) {
        let mut c = self.cache.borrow_mut();
        if c.len() >= self.cfg.max_cache_entries {
            c.clear();
        }
        c.insert(key, CacheEntry { value, expires_ms: None });
        self.stats.borrow_mut().cache_inserts += 1;
    }

    pub(crate) fn cache_get(&self, key: &str) -> Option<Value> {
        let now = self.clock.monotonic_ms();
        let v = self.cache.borrow().get(key).filter(|c| c.expires_ms.is_none_or(|t| now < t)).map(|c| c.value.clone());
        if v.is_some() {
            self.stats.borrow_mut().cache_hits += 1;
        }
        v
    }

    /// Drops a cache entry (a poisoned answer found by an accumulator mismatch).
    pub fn cache_evict(&self, key: &str) -> bool {
        self.cache.borrow_mut().remove(key).is_some()
    }

    /// Sends the same request to every eligible distinct operator of `quorum`
    /// endpoints, at most one leg per operator **and** per [`host_key`], and
    /// requires at least `min_operators` answers. Never cached. The caller
    /// builds its view from the largest agreeing subset of the legs.
    pub async fn quorum_call(&self, method: &str, params: Value, min_operators: usize) -> Result<Vec<QuorumLeg>> {
        self.quorum_call_route(Route::Quorum, method, params, min_operators).await
    }

    /// [`Router::quorum_call`] over another route's endpoints (for example
    /// `getTransaction` from bulk endpoints of distinct operators and hosts).
    pub async fn quorum_call_route(
        &self,
        route: Route,
        method: &str,
        params: Value,
        min_operators: usize,
    ) -> Result<Vec<QuorumLeg>> {
        let cands = self.candidates(route);
        let mut by_op: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        {
            let eps = self.eps.borrow();
            for i in cands {
                if route != Route::Quorum && eps[i].ep.registry {
                    continue;
                }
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
        let mut seen_ops = BTreeSet::new();
        let mut seen_hosts = BTreeSet::new();
        for op in order {
            for &i in &by_op[&op] {
                let url = self.eps.borrow()[i].ep.url.clone();
                let hk = host_key(&url)?;
                if seen_hosts.contains(&hk) {
                    continue;
                }
                match self.attempt(i, method, &params).await {
                    Ok(Some(v)) => {
                        legs.push(QuorumLeg { operator_id: op.clone(), url, result: v });
                        seen_ops.insert(op.clone());
                        seen_hosts.insert(hk);
                        break;
                    }
                    Ok(None) => continue,
                    Err(Error::Rpc(_)) => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        if seen_ops.len() < min_operators {
            return Err(err!(Quorum, "only {} of {min_operators} required operators answered", seen_ops.len()));
        }
        Ok(legs)
    }

    /// Quorum call over `caps.quorum` (non-registry) endpoints, preferring
    /// `caps.quorum && caps.bulk` before `caps.quorum`-only endpoints, with
    /// automatic fallback to `fallback_params` on JSON-RPC `-32602` (`Invalid params`).
    pub(crate) async fn quorum_call_prefer_bulk(
        &self,
        method: &str,
        params: Value,
        fallback_params: Option<Value>,
        min_operators: usize,
    ) -> Result<Vec<QuorumLeg>> {
        let mut cands = self.candidates_filtered(Route::Quorum, true);
        {
            let eps = self.eps.borrow();
            cands.sort_by_key(|&i| (!eps[i].ep.caps.bulk, eps[i].ep.caps.scarcity(), i));
        }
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
        let mut seen_ops = BTreeSet::new();
        let mut seen_hosts = BTreeSet::new();
        for op in order {
            for &i in &by_op[&op] {
                let url = self.eps.borrow()[i].ep.url.clone();
                let hk = host_key(&url)?;
                if seen_hosts.contains(&hk) {
                    continue;
                }
                let res = match self.attempt_raw(i, method, &params).await {
                    Attempt::Ok(v) => Some(v),
                    Attempt::RpcError { code: -32602, .. } => match &fallback_params {
                        Some(fb) => match self.attempt_raw(i, method, fb).await {
                            Attempt::Ok(v) => Some(v),
                            _ => None,
                        },
                        None => None,
                    },
                    Attempt::Next | Attempt::RpcError { .. } => None,
                };
                if let Some(v) = res {
                    legs.push(QuorumLeg { operator_id: op.clone(), url, result: v });
                    seen_ops.insert(op.clone());
                    seen_hosts.insert(hk);
                    break;
                }
            }
        }
        if seen_ops.len() < min_operators {
            return Err(err!(Quorum, "only {} of {min_operators} required operators answered", seen_ops.len()));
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
            .ok_or_else(|| err!(Config, "unknown endpoint {}", crate::error::redact_url(url)))?;
        self.attempt(i, method, &params)
            .await?
            .ok_or_else(|| err!(NoEndpoint, "{} unavailable", crate::error::redact_url(url)))
    }

    pub(crate) fn pin_verified(&self, key: &[u8]) -> bool {
        self.verified_pins.borrow().contains(key)
    }

    pub(crate) fn mark_pin_verified(&self, key: Vec<u8>) {
        self.verified_pins.borrow_mut().insert(key);
    }

    /// Cache entry count (tests).
    pub fn cache_len(&self) -> usize {
        self.cache.borrow().len()
    }
}

/// Multi-label public suffixes and shared hosting domains under which every
/// subdomain belongs to a different owner. The registrable domain is one
/// label more than the suffix (`a.example.co.uk` -> `example.co.uk`,
/// `x.workers.dev` -> `x.workers.dev`).
const SHARED_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "ltd.uk",
    "plc.uk",
    "me.uk",
    "net.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "co.nz",
    "org.nz",
    "net.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "co.kr",
    "or.kr",
    "com.br",
    "net.br",
    "com.cn",
    "net.cn",
    "org.cn",
    "com.hk",
    "com.sg",
    "com.tw",
    "co.in",
    "net.in",
    "org.in",
    "co.za",
    "com.mx",
    "com.ar",
    "com.tr",
    "co.il",
    "com.ua",
    "co.id",
    "com.my",
    "com.ph",
    "com.vn",
    "com.pl",
    "com.ru",
    "eu.org",
    "workers.dev",
    "pages.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "github.io",
    "gitlab.io",
    "onrender.com",
    "fly.dev",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "r2.dev",
    "deno.dev",
    "replit.app",
    "railway.app",
    "glitch.me",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "duckdns.org",
    "no-ip.org",
    "dynu.net",
];

/// The anti-Sybil host key of an endpoint URL (`MIRROR_AND_REGISTRY.md`
/// Section 5.4), used as a second diversity key next to `operator_id`.
///
/// - The URL is parsed strictly; userinfo (`user:pass@`) and fragments are
///   rejected, and only `http`, `https`, `ws` and `wss` are accepted.
/// - DNS names are lower-cased (IDNA), a trailing dot is removed, and the
///   registrable domain is kept: the last two labels, or one label more under
///   a multi-label public suffix or a shared hosting domain.
/// - A `.onion` host collapses to `<id>.onion` (the last two labels) so
///   subdomains of one Tor hidden service share one host key.
/// - IPv4 literals group by `/24`, IPv6 literals by `/48`.
pub fn host_key(url: &str) -> Result<String> {
    let u = url::Url::parse(url)
        .map_err(|e| err!(Config, "endpoint URL {} does not parse: {e}", crate::error::redact_url(url)))?;
    if !matches!(u.scheme(), "http" | "https" | "ws" | "wss") {
        return Err(err!(Config, "endpoint URL scheme {} is not allowed", u.scheme()));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(err!(Config, "endpoint URL must not carry userinfo"));
    }
    if u.fragment().is_some() {
        return Err(err!(Config, "endpoint URL must not carry a fragment"));
    }
    match u.host() {
        Some(url::Host::Ipv4(a)) => {
            let o = a.octets();
            Ok(alloc::format!("ip4:{}.{}.{}.0/24", o[0], o[1], o[2]))
        }
        Some(url::Host::Ipv6(a)) => {
            let s = a.segments();
            Ok(alloc::format!("ip6:{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if !d.is_ascii() || d.is_empty() {
                return Err(err!(Config, "endpoint host {d:?} is not an ASCII DNS name"));
            }
            let labels: Vec<&str> = d.split('.').collect();
            if labels.iter().any(|l| l.is_empty()) {
                return Err(err!(Config, "endpoint host {d:?} has an empty label"));
            }
            if d == "onion" {
                return Err(err!(Config, "bare .onion host is invalid"));
            }
            if d.ends_with(".onion") {
                if labels.len() < 2 {
                    return Err(err!(Config, "bare .onion host is invalid"));
                }
                return Ok(alloc::format!("{}.onion", labels[labels.len() - 2]));
            }
            if labels.len() <= 2 {
                return Ok(d);
            }
            let last2 = labels[labels.len() - 2..].join(".");
            let keep = if SHARED_SUFFIXES.contains(&last2.as_str()) { 3 } else { 2 };
            Ok(labels[labels.len().saturating_sub(keep)..].join("."))
        }
        None => Err(err!(Config, "endpoint URL {} has no host", crate::error::redact_url(url))),
    }
}

/// The largest number of quorum legs that can be drawn from `legs`
/// (`(operator_id, url)` pairs) with pairwise-distinct `operator_id` **and**
/// pairwise-distinct host keys (Section 5.4): a maximum bipartite matching
/// between operators and host keys. A `"finalized"` safety read needs at
/// least two; a client shows the swap and shielded-spend controls as blocked
/// (fail closed) below that, with the same rule the router enforces.
pub fn max_diverse_legs(legs: &[(String, String)]) -> Result<usize> {
    let mut ops: Vec<&str> = Vec::new();
    let mut hosts: Vec<String> = Vec::new();
    let mut edges: Vec<Vec<usize>> = Vec::new();
    for (op, url) in legs {
        let hk = host_key(url)?;
        let oi = match ops.iter().position(|o| *o == op.as_str()) {
            Some(i) => i,
            None => {
                ops.push(op.as_str());
                edges.push(Vec::new());
                ops.len() - 1
            }
        };
        let hi = match hosts.iter().position(|h| *h == hk) {
            Some(i) => i,
            None => {
                hosts.push(hk);
                hosts.len() - 1
            }
        };
        if !edges[oi].contains(&hi) {
            edges[oi].push(hi);
        }
    }
    fn augment(o: usize, edges: &[Vec<usize>], seen: &mut [bool], host_of: &mut [Option<usize>]) -> bool {
        for &h in &edges[o] {
            if seen[h] {
                continue;
            }
            seen[h] = true;
            if host_of[h].is_none_or(|other| augment(other, edges, seen, host_of)) {
                host_of[h] = Some(o);
                return true;
            }
        }
        false
    }
    let mut host_of: Vec<Option<usize>> = alloc::vec![None; hosts.len()];
    let mut matched = 0;
    for o in 0..ops.len() {
        let mut seen = alloc::vec![false; hosts.len()];
        if augment(o, &edges, &mut seen, &mut host_of) {
            matched += 1;
        }
    }
    Ok(matched)
}

/// `true` for loopback, private (RFC 1918 / RFC 4193), link-local, CGNAT,
/// unspecified and documentation addresses and for `localhost`.
fn is_non_public_host(h: &url::Host<&str>) -> bool {
    match h {
        url::Host::Ipv4(a) => {
            let o = a.octets();
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_documentation()
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || o[0] == 0
        }
        url::Host::Ipv6(a) => {
            let s = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || a.to_ipv4_mapped().is_some_and(|v4| is_non_public_host(&url::Host::Ipv4(v4)))
        }
        url::Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local") || d.ends_with(".internal")
        }
    }
}

/// Endpoint URL policy for registry mirrors, maker endpoints and router
/// endpoints: `https://` (or `wss://`) to a public host, or any `.onion`
/// host over `http(s)`. Loopback, private-network, link-local and plain-HTTP
/// URLs are refused unless `allow_private` (development, devnet).
pub fn validate_endpoint_url(url: &str, allow_private: bool) -> Result<()> {
    host_key(url)?;
    let redacted = crate::error::redact_url(url);
    let u = url::Url::parse(url).map_err(|e| err!(Config, "URL {redacted}: {e}"))?;
    let host = u.host().ok_or_else(|| err!(Config, "URL {redacted} has no host"))?;
    let onion =
        matches!(&host, url::Host::Domain(d) if d.trim_end_matches('.').to_ascii_lowercase().ends_with(".onion"));
    if allow_private || onion {
        return Ok(());
    }
    if !matches!(u.scheme(), "https" | "wss") {
        return Err(err!(Config, "URL {redacted} must use https"));
    }
    if is_non_public_host(&host) {
        return Err(err!(Config, "URL {redacted} points to a loopback, private or link-local host"));
    }
    Ok(())
}

/// WebSocket URL policy for [`Endpoint::wss_url`]: `wss://` to a public host
/// (or `ws(s)://` to an `.onion` host, or any private host when `allow_private`).
pub fn validate_wss_url(url: &str, allow_private: bool) -> Result<()> {
    host_key(url)?;
    let redacted = crate::error::redact_url(url);
    let u = url::Url::parse(url).map_err(|e| err!(Config, "WSS URL {redacted}: {e}"))?;
    if !matches!(u.scheme(), "ws" | "wss") {
        return Err(err!(Config, "WSS URL {redacted} must use ws or wss scheme"));
    }
    let host = u.host().ok_or_else(|| err!(Config, "WSS URL {redacted} has no host"))?;
    let onion =
        matches!(&host, url::Host::Domain(d) if d.trim_end_matches('.').to_ascii_lowercase().ends_with(".onion"));
    if allow_private || onion {
        return Ok(());
    }
    if u.scheme() != "wss" {
        return Err(err!(Config, "WSS URL {redacted} must use wss"));
    }
    if is_non_public_host(&host) {
        return Err(err!(Config, "WSS URL {redacted} points to a loopback, private or link-local host"));
    }
    Ok(())
}
