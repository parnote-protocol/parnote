// SPDX-License-Identifier: MIT OR Apache-2.0
//! Capability-aware multi-operator RPC router: least-capable-first routing,
//! `gpa`-only routing, `>= 2` distinct-operator `"finalized"` quorum, 429 and
//! timeout circuit breakers with failover, local rate limits and budgets,
//! consensus-safe caching (quorum reads never cached), WSS fallback, the
//! maker circuit breaker and the signed registry with weighted selection.

mod common;

use std::{cell::RefCell, collections::BTreeMap};

use common::TestRng;
use parnote_sdk_core::{
    Error,
    mirror::registry::{self, RegistryNode, canonical_json},
    platform::{HttpResponse, HttpTransport, ManualClock, TransportError, WsConnector, WsSubscription, block_on},
    rpc::{
        Caps, Endpoint, Route, Router, RouterConfig, Subscription, host_key,
        maker::{MakerBook, MakerOutcome},
        quorum::base64_encode,
    },
    solana::pubkey::{Pubkey, well_known},
};
use serde_json::{Value, json};

type Handler = Box<dyn Fn(&str, &Value) -> Result<HttpResponse, TransportError>>;

/// Scripted transport: per-URL handlers, a call log.
struct Mock {
    handlers: RefCell<BTreeMap<String, Handler>>,
    log: RefCell<Vec<(String, String)>>,
}

impl Mock {
    fn new() -> Self {
        Mock { handlers: RefCell::new(BTreeMap::new()), log: RefCell::new(Vec::new()) }
    }
    fn on(&self, url: &str, h: impl Fn(&str, &Value) -> Result<HttpResponse, TransportError> + 'static) {
        self.handlers.borrow_mut().insert(url.into(), Box::new(h));
    }
    fn calls(&self, url: &str) -> usize {
        self.log.borrow().iter().filter(|(u, _)| u == url).count()
    }
    fn methods(&self) -> Vec<(String, String)> {
        self.log.borrow().clone()
    }
}

impl HttpTransport for &Mock {
    async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        let v: Value = serde_json::from_slice(body).unwrap();
        let method = v["method"].as_str().unwrap().to_string();
        self.log.borrow_mut().push((url.into(), method.clone()));
        let h = self.handlers.borrow();
        let f = h.get(url).unwrap_or_else(|| panic!("no handler for {url}"));
        f(&method, &v["params"])
    }
}

fn ok(result: Value) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status: 200,
        retry_after_s: None,
        body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": result})).unwrap(),
    })
}

fn status(code: u16, retry: Option<u64>) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse { status: code, retry_after_s: retry, body: b"{}".to_vec() })
}

fn ep(url: &str, op: &str, tags: &[&str], rps: u32) -> Endpoint {
    Endpoint {
        url: url.into(),
        wss_url: None,
        operator_id: op.into(),
        caps: Caps::parse(tags).unwrap(),
        rps_cap: rps,
        daily_budget: None,
        monthly_budget: None,
    }
}

fn router(m: &Mock, clock: ManualClock, eps: Vec<Endpoint>) -> Router<&Mock, ManualClock> {
    Router::new(m, clock, eps, RouterConfig::default()).unwrap()
}

#[test]
fn least_capable_first_and_failover_on_429() {
    let m = Mock::new();
    m.on("https://bulk.alpha.example", |_, _| ok(json!(1)));
    m.on("https://gpa.beta.example", |_, _| ok(json!(2)));
    m.on("https://full.gamma.example", |_, _| ok(json!(3)));
    let r = router(
        &m,
        ManualClock::new(1_900_000_000),
        vec![
            ep("https://full.gamma.example", "gamma", &["quorum", "gpa", "wss", "bulk"], 50),
            ep("https://gpa.beta.example", "beta", &["gpa"], 50),
            ep("https://bulk.alpha.example", "alpha", &["bulk"], 50),
        ],
    );
    // Generic and bulk reads go to the endpoint with no scarce capability.
    for _ in 0..3 {
        assert_eq!(block_on(r.call(Route::Generic, "getBlockHeight", json!([]))).unwrap(), json!(1));
        assert_eq!(block_on(r.call(Route::Bulk, "getSignaturesForAddress", json!(["x"]))).unwrap(), json!(1));
    }
    assert_eq!(m.calls("https://full.gamma.example"), 0, "the scarce endpoint is saved");
    assert_eq!(m.calls("https://gpa.beta.example"), 0);
    // A 429 opens alpha's breaker at once and the call fails over to beta.
    m.on("https://bulk.alpha.example", |_, _| status(429, Some(30)));
    assert_eq!(block_on(r.call(Route::Generic, "getBlockHeight", json!([]))).unwrap(), json!(2));
    let before = m.calls("https://bulk.alpha.example");
    assert_eq!(block_on(r.call(Route::Generic, "getBlockHeight", json!([]))).unwrap(), json!(2));
    assert_eq!(m.calls("https://bulk.alpha.example"), before, "open breaker: alpha not called");
    assert!(r.stats().failovers >= 1);
    // After Retry-After (30 s, above the 15 s base cool-down) alpha is probed again.
    m.on("https://bulk.alpha.example", |_, _| ok(json!(1)));
    r.clock().advance(31);
    assert_eq!(block_on(r.call(Route::Generic, "getBlockHeight", json!([]))).unwrap(), json!(1));
}

#[test]
fn timeouts_trip_the_breaker_after_three() {
    let m = Mock::new();
    m.on("https://slow.alpha.example", |_, _| Err(TransportError::Timeout));
    m.on("https://ok.beta.example", |_, _| ok(json!("b")));
    let r = router(
        &m,
        ManualClock::new(0),
        vec![ep("https://slow.alpha.example", "a", &[], 100), ep("https://ok.beta.example", "b", &["gpa"], 100)],
    );
    for _ in 0..3 {
        assert_eq!(block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap(), json!("b"));
    }
    assert_eq!(m.calls("https://slow.alpha.example"), 3);
    block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap();
    assert_eq!(m.calls("https://slow.alpha.example"), 3, "breaker open after three consecutive timeouts");
    // Provider-side JSON-RPC errors (-32005 node behind) also fail over.
    m.on("https://ok.beta.example", |_, _| {
        Ok(HttpResponse {
            status: 200,
            retry_after_s: None,
            body: br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"behind"}}"#.to_vec(),
        })
    });
    assert!(matches!(block_on(r.call(Route::Generic, "getSlot", json!([]))), Err(Error::NoEndpoint(_))));
    // A deterministic JSON-RPC error (invalid params) is returned, not retried elsewhere.
    m.on("https://ok.beta.example", |_, _| {
        Ok(HttpResponse {
            status: 200,
            retry_after_s: None,
            body: br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad"}}"#.to_vec(),
        })
    });
    r.clock().advance(600);
    assert!(matches!(block_on(r.call(Route::Generic, "getSlot", json!([]))), Err(Error::Rpc(_))));
}

#[test]
fn gpa_goes_only_to_gpa_endpoints() {
    let m = Mock::new();
    m.on("https://plain.example", |_, _| ok(json!([])));
    m.on("https://gpa.example2", |_, _| ok(json!([])));
    let r = router(
        &m,
        ManualClock::new(0),
        vec![ep("https://plain.example", "a", &["bulk"], 100), ep("https://gpa.example2", "b", &["gpa"], 100)],
    );
    for _ in 0..4 {
        block_on(r.program_accounts(&Pubkey([1; 32]), 400, Some((40, &[2u8; 32])))).unwrap();
    }
    assert_eq!(m.calls("https://plain.example"), 0);
    assert_eq!(m.calls("https://gpa.example2"), 4);
    assert!(
        block_on(r.call(Route::Generic, "getProgramAccounts", json!([]))).is_err(),
        "gPA cannot be routed as generic"
    );
    let only_plain = router(&m, ManualClock::new(0), vec![ep("https://plain.example", "a", &["bulk"], 100)]);
    assert!(matches!(block_on(only_plain.program_accounts(&Pubkey([1; 32]), 400, None)), Err(Error::NoEndpoint(_))));
}

fn acct(data: &[u8], owner: &Pubkey) -> Value {
    json!({"data": [base64_encode(data), "base64"], "owner": owner.to_base58(), "lamports": 1_000_000, "executable": false})
}

fn clock_data(ts: i64) -> Vec<u8> {
    let mut d = vec![0u8; 40];
    d[32..40].copy_from_slice(&ts.to_le_bytes());
    d
}

fn quorum_handler(
    state: Vec<u8>,
    owner: Pubkey,
    ts: i64,
) -> impl Fn(&str, &Value) -> Result<HttpResponse, TransportError> {
    move |_, _| {
        ok(
            json!({"context": {"slot": 1000}, "value": [acct(&state, &owner), acct(&clock_data(ts), &well_known::sysvar_clock())]}),
        )
    }
}

#[test]
fn finalized_quorum_needs_two_distinct_operators_and_is_never_cached() {
    let owner = Pubkey([7; 32]);
    let state = vec![1u8; 400];
    let m = Mock::new();
    m.on("https://q1.op-a.example", quorum_handler(state.clone(), owner, 1_900_000_000));
    m.on("https://q2.op-a.example", quorum_handler(state.clone(), owner, 1_900_000_005));
    m.on("https://q.op-b.example", quorum_handler(state.clone(), owner, 1_900_000_010));
    let eps = vec![
        ep("https://q1.op-a.example", "op-a", &["quorum"], 100),
        ep("https://q2.op-a.example", "op-a", &["quorum"], 100),
        ep("https://q.op-b.example", "op-b", &["quorum"], 100),
    ];
    let r = router(&m, ManualClock::new(1_900_000_000), eps.clone());
    let v = block_on(r.finalized_view(&Pubkey([9; 32]), &owner)).unwrap();
    assert_eq!(v.operators, vec!["op-a".to_string(), "op-b".to_string()]);
    assert_eq!((v.now_lo, v.now_hi), (1_900_000_000, 1_900_000_010));
    assert_eq!(v.data.as_deref(), Some(&state[..]));
    // Exactly one leg per operator.
    assert_eq!(m.calls("https://q1.op-a.example") + m.calls("https://q2.op-a.example"), 1);
    // Never cached: a second view calls the operators again.
    let before = m.methods().len();
    block_on(r.finalized_view(&Pubkey([9; 32]), &owner)).unwrap();
    assert_eq!(m.methods().len(), before + 2);
    assert_eq!(r.cache_len(), 0);
    assert_eq!(r.stats().cache_hits, 0);
    // A single operator (even with two endpoints) is not a quorum.
    let single = router(&m, ManualClock::new(0), eps[..2].to_vec());
    assert!(matches!(block_on(single.finalized_view(&Pubkey([9; 32]), &owner)), Err(Error::Quorum(_))));
    // Disagreeing bytes fail closed.
    m.on("https://q.op-b.example", quorum_handler(vec![2u8; 400], owner, 1_900_000_010));
    assert!(matches!(block_on(r.finalized_view(&Pubkey([9; 32]), &owner)), Err(Error::Quorum(_))));
    // Clock spread above 30 s fails closed.
    m.on("https://q.op-b.example", quorum_handler(state.clone(), owner, 1_900_000_031));
    assert!(matches!(block_on(r.finalized_view(&Pubkey([9; 32]), &owner)), Err(Error::Quorum(_))));
    // Two operator IDs on the same registrable host are one host (anti-Sybil).
    m.on("https://other.op-a.example", quorum_handler(state.clone(), owner, 1_900_000_001));
    let sybil = router(
        &m,
        ManualClock::new(0),
        vec![eps[0].clone(), ep("https://other.op-a.example", "op-z", &["quorum"], 100)],
    );
    assert!(matches!(block_on(sybil.finalized_view(&Pubkey([9; 32]), &owner)), Err(Error::Quorum(_))));
    // An account owned by another program is treated as absent.
    m.on("https://q.op-b.example", quorum_handler(state, Pubkey([8; 32]), 1_900_000_001));
    assert!(block_on(r.finalized_view(&Pubkey([9; 32]), &owner)).is_err(), "owners disagree -> bytes disagree");
}

#[test]
fn immutable_answers_are_cached_with_rent_ttl() {
    let m = Mock::new();
    m.on("https://a.example", |method, _| match method {
        "getTransaction" => ok(json!({"slot": 5})),
        "getMinimumBalanceForRentExemption" => ok(json!(650_240)),
        "getEpochInfo" => ok(json!({"epoch": 900})),
        _ => ok(json!(null)),
    });
    let r = router(&m, ManualClock::new(0), vec![ep("https://a.example", "a", &["bulk"], 1000)]);
    for _ in 0..3 {
        block_on(r.finalized_transaction("sig")).unwrap();
    }
    assert_eq!(m.methods().iter().filter(|x| x.1 == "getTransaction").count(), 1, "finalized getTransaction cached");
    // A "confirmed" getTransaction is not cached.
    for _ in 0..2 {
        block_on(r.call(Route::Bulk, "getTransaction", json!(["sig", {"commitment": "confirmed"}]))).unwrap();
    }
    assert_eq!(m.methods().iter().filter(|x| x.1 == "getTransaction").count(), 3);
    // Rent: never a constant, cached for the TTL, refreshed after it.
    let rf = block_on(r.rent_floor()).unwrap();
    assert_eq!((rf.lamports(), rf.epoch), (650_240, 900));
    block_on(r.rent_floor()).unwrap();
    assert_eq!(m.methods().iter().filter(|x| x.1 == "getMinimumBalanceForRentExemption").count(), 1);
    r.clock().advance(601);
    block_on(r.rent_floor()).unwrap();
    assert_eq!(m.methods().iter().filter(|x| x.1 == "getMinimumBalanceForRentExemption").count(), 2);
}

#[test]
fn token_bucket_and_budget_spill_to_the_next_endpoint() {
    let m = Mock::new();
    m.on("https://tiny.example", |_, _| ok(json!("tiny")));
    m.on("https://big.example2", |_, _| ok(json!("big")));
    let mut tiny = ep("https://tiny.example", "a", &[], 1);
    tiny.daily_budget = Some(3);
    let r = router(&m, ManualClock::new(0), vec![tiny, ep("https://big.example2", "b", &["gpa"], 100)]);
    // rps_cap 1 -> 0.8 rps bucket with one token: the second immediate call spills.
    assert_eq!(block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap(), json!("tiny"));
    assert_eq!(block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap(), json!("big"));
    assert!(r.stats().rate_limited >= 1);
    // Daily budget of 3 on the tiny endpoint.
    for _ in 0..6 {
        r.clock().advance(2);
        block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap();
    }
    assert_eq!(m.calls("https://tiny.example"), 3, "budget exhausted after 3 calls");
    r.clock().advance(86_400);
    assert_eq!(block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap(), json!("tiny"), "budget resets per day");
}

struct Ws {
    ok_url: Option<String>,
}

#[derive(Debug)]
struct Sub;

impl WsSubscription for Sub {
    async fn next(&mut self) -> Option<Vec<u8>> {
        None
    }
}

impl WsConnector for Ws {
    type Sub = Sub;
    async fn subscribe(&self, url: &str, _req: &[u8]) -> Result<Sub, TransportError> {
        if self.ok_url.as_deref() == Some(url) {
            Ok(Sub)
        } else {
            Err(TransportError::Other("subscriptions unsupported".into()))
        }
    }
}

#[test]
fn wss_fails_over_and_falls_back_to_polling() {
    let m = Mock::new();
    let mut a = ep("https://a.example", "a", &["wss"], 10);
    a.wss_url = Some("wss://a.example".into());
    let mut b = ep("https://b.example2", "b", &["wss", "gpa"], 10);
    b.wss_url = Some("wss://b.example2".into());
    let r = router(&m, ManualClock::new(0), vec![a, b]);
    match block_on(r.subscribe_or_poll(&Ws { ok_url: Some("wss://b.example2".into()) }, b"{}", 2_000)) {
        Subscription::Ws { url, .. } => assert_eq!(url, "wss://b.example2", "failover to the second WSS endpoint"),
        Subscription::Polling { .. } => panic!("expected WSS"),
    }
    match block_on(r.subscribe_or_poll(&Ws { ok_url: None }, b"{}", 2_000)) {
        Subscription::Polling { interval_ms } => assert_eq!(interval_ms, 2_000),
        Subscription::Ws { .. } => panic!("expected the polling fallback"),
    }
}

#[test]
fn maker_circuit_breaker() {
    let mut book = MakerBook::default();
    let (bad, good) = ([1u8; 32], [2u8; 32]);
    let t = 1_900_000_000;
    book.record(&bad, MakerOutcome::Timeout, t);
    book.record(&bad, MakerOutcome::Abandoned, t + 10);
    assert!(!book.is_deprioritized(&bad, t + 20));
    book.record(&bad, MakerOutcome::Failed, t + 20);
    assert!(book.is_deprioritized(&bad, t + 21) && book.should_warn(&bad, t + 21));
    book.record(&good, MakerOutcome::Completed, t);
    let mut order = [bad, good];
    book.order(&mut order, t + 30);
    assert_eq!(order, [good, bad], "penalized maker sorted last");
    assert!(!book.is_deprioritized(&bad, t + 20 + 3_601), "penalty expires");
    assert!(book.should_warn(&bad, t + 20 + 3_601), "but the user is still warned");
    // A second trip doubles the penalty.
    for k in 0..3 {
        book.record(&bad, MakerOutcome::Timeout, t + 10_000 + k);
    }
    assert!(book.is_deprioritized(&bad, t + 10_002 + 7_199));
    assert!(!book.is_deprioritized(&bad, t + 10_002 + 7_201));
}

#[test]
fn host_key_groups_registrable_domains() {
    assert_eq!(host_key("https://a.b.example.com:443/x"), "example.com");
    assert_eq!(host_key("https://example.com"), "example.com");
    assert_ne!(host_key("https://rpc.one.example"), host_key("https://rpc.two-example.org"));
}

#[allow(clippy::too_many_arguments)]
fn node(id: &str, op: &str, url: &str, rps_avg: u32, cap: u32, budget: u8, lat: u32, checked: i64) -> RegistryNode {
    RegistryNode {
        id: id.into(),
        operator_id: op.into(),
        kind: "rpc".into(),
        url: url.into(),
        capabilities: vec!["bulk".into(), "quorum".into()],
        rps_avg_60s: rps_avg,
        rps_cap: cap,
        budget_remaining_pct: budget,
        latency_ms: lat,
        checked_at: checked,
    }
}

#[test]
fn registry_signature_rollback_expiry_and_weighted_diverse_selection() {
    let now = 1_900_000_000;
    let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    let signer = Pubkey(key.verifying_key().to_bytes());
    let mut body = json!({
        "version": 1, "sequence": 7, "expires_at": now + 86_400,
        "pinned": {"parnote_pool": {"program_id": Pubkey([3; 32]).to_base58(), "elf_sha256": "00".repeat(32)}},
        "makers": [],
        "external_adapters_enabled": false,
        "mirrors": [
            {"id": "n1", "operator_id": "op1", "kind": "rpc", "url": "https://n1.op1.example", "capabilities": ["bulk", "quorum"], "rps_avg_60s": 5, "rps_cap": 50, "budget_remaining_pct": 90, "latency_ms": 80, "checked_at": now - 60},
            {"id": "n2", "operator_id": "op2", "kind": "chunks", "url": "https://cdn.op2.example", "capabilities": [], "rps_avg_60s": 0, "rps_cap": 100, "budget_remaining_pct": 100, "latency_ms": 40, "checked_at": now - 60}
        ]
    });
    use ed25519_dalek::Signer;
    let mut msg = registry::REGISTRY_TAG.to_vec();
    msg.extend_from_slice(canonical_json(&body).unwrap().as_bytes());
    body["signature"] = json!(parnote_sdk_core::hex::encode(&key.sign(&msg).to_bytes()));
    let reg = registry::verify_registry(&body, &signer, 7, now).unwrap();
    assert_eq!(reg.nodes.len(), 2);
    assert!(registry::verify_registry(&body, &signer, 8, now).is_err(), "rollback");
    assert!(registry::verify_registry(&body, &signer, 0, now + 86_400).is_err(), "expired");
    let mut forged = body.clone();
    forged["external_adapters_enabled"] = json!(true);
    assert!(registry::verify_registry(&forged, &signer, 0, now).is_err(), "any edit breaks the signature");
    let mut float = body.clone();
    float["sequence"] = json!(7.5);
    assert!(canonical_json(&float).is_err(), "floats rejected in signed documents");
    // Registry nodes never get the quorum tag unless allowed.
    let eps = registry::endpoints_from_nodes(&reg.nodes, false).unwrap();
    assert_eq!(eps.len(), 1);
    assert!(!eps[0].caps.quorum && eps[0].caps.bulk);

    // Weighted selection: stale nodes get zero weight, an inflated node is
    // capped at 4x the median, one node per operator and per host.
    let nodes = vec![
        node("a", "opA", "https://a.alpha.example", 10, 100, 100, 50, now - 30),
        node("b", "opB", "https://b.beta.example", 10, 100, 100, 50, now - 30),
        node("c", "opC", "https://c.gamma.example", 10, 100, 100, 50, now - 30),
        node("liar", "opD", "https://liar.delta.example", 0, 1_000_000, 100, 0, now - 30),
        node("stale", "opE", "https://stale.eps.example", 0, 100, 100, 10, now - 7_200),
        node("sybil", "opA", "https://sybil.alpha.example", 0, 100, 100, 10, now - 30),
    ];
    assert_eq!(registry::node_weight(&nodes[4], now), 0, "stale");
    let mut rng = TestRng::new("registry");
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for _ in 0..2_000 {
        let pick = registry::select_weighted(&nodes, 3, now, &mut rng);
        let ops: std::collections::BTreeSet<_> = pick.iter().map(|n| n.operator_id.clone()).collect();
        assert_eq!(ops.len(), pick.len(), "distinct operators");
        assert!(!pick.iter().any(|n| n.id == "stale"));
        for n in pick {
            *counts.entry(n.id).or_default() += 1;
        }
    }
    assert_eq!(counts.values().sum::<u32>(), 6_000, "three diverse picks every time");
    // Single picks: a node advertising 1,000,000 rps and 0 ms latency is
    // clamped (rps_cap <= 500, latency floor) and capped at 4x the median, so
    // it wins about as often as an honest node, never most of the traffic.
    let mut single: BTreeMap<String, u32> = BTreeMap::new();
    for _ in 0..4_000 {
        let p = registry::select_weighted(&nodes, 1, now, &mut rng);
        *single.entry(p[0].id.clone()).or_default() += 1;
    }
    let share = |id: &str| single.get(id).copied().unwrap_or(0) as f64 / 4_000.0;
    assert!(share("liar") < 0.30, "inflated self-report share {:.3}: {single:?}", share("liar"));
    for id in ["a", "b", "c"] {
        assert!(share(id) > 0.12, "honest node {id} share {:.3}", share(id));
    }
}
