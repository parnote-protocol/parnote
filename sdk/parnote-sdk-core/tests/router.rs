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
    Endpoint::new(url, op, Caps::parse(tags).unwrap(), rps)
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
        assert_eq!(block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap(), json!(1));
        assert_eq!(block_on(r.call(Route::Bulk, "getSignaturesForAddress", json!(["x"]))).unwrap(), json!(1));
    }
    assert_eq!(m.calls("https://full.gamma.example"), 0, "the scarce endpoint is saved");
    assert_eq!(m.calls("https://gpa.beta.example"), 0);
    // A 429 opens alpha's breaker at once and the call fails over to beta.
    m.on("https://bulk.alpha.example", |_, _| status(429, Some(30)));
    assert_eq!(block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap(), json!(2));
    let before = m.calls("https://bulk.alpha.example");
    assert_eq!(block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap(), json!(2));
    assert_eq!(m.calls("https://bulk.alpha.example"), before, "open breaker: alpha not called");
    assert!(r.stats().failovers >= 1);
    // After Retry-After (30 s, above the 15 s base cool-down) alpha is probed again.
    m.on("https://bulk.alpha.example", |_, _| ok(json!(1)));
    r.clock().advance(31);
    assert_eq!(block_on(r.call(Route::Generic, "getSlot", json!([]))).unwrap(), json!(1));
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

/// A real signed transaction (wire bytes and base58 signature).
fn signed_tx(seed: u8) -> (Vec<u8>, String) {
    let k = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let payer = Pubkey(k.verifying_key().to_bytes());
    let msg = parnote_sdk_core::solana::Message::compile_legacy(&payer, &[], [seed; 32]).unwrap();
    let mut tx = parnote_sdk_core::solana::Transaction::unsigned(msg);
    tx.sign(&[&k]).unwrap();
    (tx.serialize(), bs58::encode(tx.signature()).into_string())
}

fn tx_result(wire: &[u8]) -> Value {
    json!({"slot": 5, "transaction": [base64_encode(wire), "base64"], "meta": {"err": null}})
}

#[test]
fn immutable_answers_are_cached_with_rent_ttl() {
    let (wire, sig) = signed_tx(1);
    let (other_wire, _) = signed_tx(2);
    let m = Mock::new();
    let w2 = wire.clone();
    m.on("https://a.example", move |method, _| match method {
        "getTransaction" => ok(tx_result(&w2)),
        "getMinimumBalanceForRentExemption" => ok(json!(650_240)),
        "getEpochInfo" => ok(json!({"epoch": 900})),
        _ => ok(json!(null)),
    });
    let r = router(&m, ManualClock::new(0), vec![ep("https://a.example", "a", &["bulk"], 1000)]);
    for _ in 0..3 {
        block_on(r.finalized_transaction(&sig)).unwrap();
    }
    assert_eq!(m.methods().iter().filter(|x| x.1 == "getTransaction").count(), 1, "verified getTransaction cached");
    // F-P2-05: eviction after an accumulator mismatch forces a fresh fetch.
    assert!(r.evict_transaction(&sig));
    block_on(r.finalized_transaction(&sig)).unwrap();
    assert_eq!(m.methods().iter().filter(|x| x.1 == "getTransaction").count(), 2);
    // A lying endpoint that answers with another transaction is refused and never cached.
    m.on("https://a.example", move |method, _| match method {
        "getTransaction" => ok(tx_result(&other_wire)),
        _ => ok(json!(null)),
    });
    let (_, sig3) = signed_tx(3);
    assert!(block_on(r.finalized_transaction(&sig3)).is_err());
    assert!(block_on(r.finalized_transaction(&sig3)).is_err());
    assert_eq!(
        m.methods().iter().filter(|x| x.1 == "getTransaction").count(),
        4,
        "nothing cached for a refused answer"
    );
    m.on("https://a.example", |method, _| match method {
        "getMinimumBalanceForRentExemption" => ok(json!(650_240)),
        "getEpochInfo" => ok(json!({"epoch": 900})),
        _ => ok(json!(null)),
    });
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
        _ => panic!("expected WSS"),
    }
    match block_on(r.subscribe_or_poll(&Ws { ok_url: None }, b"{}", 2_000)) {
        Subscription::Polling { interval_ms } => assert_eq!(interval_ms, 2_000),
        _ => panic!("expected the polling fallback"),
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
    let k = |u: &str| host_key(u).unwrap();
    assert_eq!(k("https://a.b.example.com:443/x"), "example.com");
    assert_eq!(k("https://example.com"), "example.com");
    assert_ne!(k("https://rpc.one.example"), k("https://rpc.two-example.org"));
}

/// C-P1-4 / F-P2-02: the host-key bypass matrix.
#[test]
fn host_key_bypass_matrix() {
    let k = |u: &str| host_key(u).unwrap();
    // Case and a trailing dot never make two keys.
    assert_eq!(k("https://rpc1.Evil.com"), k("https://rpc2.evil.com"));
    assert_eq!(k("https://rpc.evil.com."), k("https://rpc.evil.com"));
    // Userinfo and fragments are refused outright.
    assert!(host_key("https://leg1:x@evil.com").is_err());
    assert!(host_key("https://user@evil.com").is_err());
    assert!(host_key("https://evil.com/#frag").is_err());
    assert!(host_key("ftp://evil.com").is_err());
    // IPv4 groups by /24: neighbours collide, unrelated nets differ.
    assert_eq!(k("https://192.0.2.1"), k("https://192.0.2.200:8899"));
    assert_ne!(k("https://192.0.2.1"), k("https://10.0.2.1"));
    // IPv6 groups by /48 and never collapses to one key.
    assert_eq!(k("https://[2001:db8:1::1]:8899"), k("https://[2001:db8:1:ffff::2]"));
    assert_ne!(k("https://[2001:db8:1::1]"), k("https://[2001:db8:2::1]"));
    // Multi-label public suffixes and shared hosting keep one more label.
    assert_ne!(k("https://x.co.uk"), k("https://y.co.uk"));
    assert_eq!(k("https://a.shop.co.uk"), k("https://b.shop.co.uk"));
    assert_ne!(k("https://a.workers.dev"), k("https://b.workers.dev"));
    // Onion services keep their full name.
    let onion = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion";
    assert_eq!(k(&format!("http://rpc.{onion}")), format!("rpc.{onion}"));
    // The URL policy: https to public hosts only, unless devnet.
    use parnote_sdk_core::rpc::validate_endpoint_url as v;
    assert!(v("https://rpc.example.com", false).is_ok());
    for bad in [
        "http://rpc.example.com",
        "https://127.0.0.1:8899",
        "https://10.1.2.3",
        "https://169.254.1.1",
        "https://[::1]",
        "https://localhost",
        "https://[fd00::1]",
    ] {
        assert!(v(bad, false).is_err(), "{bad} refused");
    }
    assert!(v(&format!("http://{onion}"), false).is_ok(), "onion over http allowed");
    assert!(v("http://127.0.0.1:18082", true).is_ok(), "devnet opt-in");
}

/// F-P0-01: the safety route prefers quorum endpoints, never uses registry
/// nodes by default, fails over on any JSON-RPC error or a wrong signature,
/// and `broadcast_all` reaches every endpoint.
#[test]
fn safety_route_fans_out_and_never_trusts_one_endpoint() {
    let (wire, sig) = signed_tx(9);
    let m = Mock::new();
    // The cheapest endpoint lies about the signature, the next one errors.
    m.on("https://cheap.liar.example", |_, _| ok(json!(bs58::encode([1u8; 64]).into_string())));
    m.on("https://err.other.example", |_, _| {
        Ok(HttpResponse {
            status: 200,
            retry_after_s: None,
            body: br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"blockhash not found"}}"#.to_vec(),
        })
    });
    let s2 = sig.clone();
    m.on("https://q.honest.example", move |_, _| ok(json!(s2.clone())));
    let s3 = sig.clone();
    m.on("https://registry.node.example", move |_, _| ok(json!(s3.clone())));
    let mut reg = ep("https://registry.node.example", "community", &["bulk", "quorum", "private"], 100);
    reg.registry = true;
    let r = router(
        &m,
        ManualClock::new(0),
        vec![
            ep("https://cheap.liar.example", "liar", &["bulk"], 100),
            ep("https://err.other.example", "other", &[], 100),
            ep("https://q.honest.example", "honest", &["quorum"], 100),
            reg,
        ],
    );
    // Quorum endpoints come first on the safety route; registry nodes are excluded.
    let order: Vec<String> = r.candidates(Route::Safety).into_iter().map(|i| r.endpoints()[i].url.clone()).collect();
    assert_eq!(order[0], "https://q.honest.example");
    assert!(!order.iter().any(|u| u.contains("registry")), "registry nodes never on the safety route by default");
    assert!(!r.endpoints().iter().find(|e| e.registry).unwrap().caps.quorum, "self-declared quorum stripped");
    // Safety methods cannot be routed as generic.
    assert!(block_on(r.call(Route::Generic, "sendTransaction", json!([]))).is_err());
    let tx = parnote_sdk_core::solana::Transaction::decode(&wire).unwrap();
    assert_eq!(block_on(r.send(&tx)).unwrap(), sig);
    let b = block_on(r.broadcast_all(&wire)).unwrap();
    assert_eq!(b.acks, vec!["https://q.honest.example".to_string()]);
    assert_eq!(b.mismatched, vec!["https://cheap.liar.example".to_string()]);
    assert_eq!(b.failed, vec!["https://err.other.example".to_string()]);
    assert_eq!(m.calls("https://registry.node.example"), 0);
    // With only the liar and the erroring endpoint, send fails (never a false success).
    let bad = router(
        &m,
        ManualClock::new(0),
        vec![
            ep("https://cheap.liar.example", "liar", &["bulk"], 100),
            ep("https://err.other.example", "other", &[], 100),
        ],
    );
    assert!(block_on(bad.send(&tx)).is_err());
}

fn epoch_info(h: u64, slot: u64) -> impl Fn(&str, &Value) -> Result<HttpResponse, TransportError> {
    move |_, _| ok(json!({"blockHeight": h, "absoluteSlot": slot, "epoch": 900}))
}

/// F-P2-01 / C-P0-2: the largest agreeing subset of distinct operators and
/// hosts wins (one lagging or hostile leg is a dissenter, not a veto); two
/// equal disagreeing quorums fail closed; heights come from >= 2 legs.
#[test]
fn quorum_takes_the_largest_agreeing_subset() {
    let owner = Pubkey([7; 32]);
    let state = vec![1u8; 400];
    let m = Mock::new();
    m.on("https://q.op-a.example", quorum_handler(state.clone(), owner, 1_900_000_000));
    m.on("https://q.op-b.example2", quorum_handler(state.clone(), owner, 1_900_000_002));
    m.on("https://q.op-c.example3", quorum_handler(vec![9u8; 400], owner, 1_900_000_001));
    let eps = vec![
        ep("https://q.op-a.example", "op-a", &["quorum"], 100),
        ep("https://q.op-b.example2", "op-b", &["quorum"], 100),
        ep("https://q.op-c.example3", "op-c", &["quorum"], 100),
    ];
    let r = router(&m, ManualClock::new(1_900_000_000), eps.clone());
    let v = block_on(r.finalized_view(&Pubkey([9; 32]), &owner)).unwrap();
    assert_eq!(v.data.as_deref(), Some(&state[..]));
    assert_eq!(v.dissenters, vec!["op-c".to_string()]);
    // A leg with an absurd clock (i64::MIN) never panics and is outvoted.
    m.on("https://q.op-c.example3", quorum_handler(state.clone(), owner, i64::MIN));
    assert!(block_on(r.finalized_view(&Pubkey([9; 32]), &owner)).is_ok());
    // 2 vs 2 disagreement fails closed.
    m.on("https://q.op-d.example4", quorum_handler(vec![9u8; 400], owner, 1_900_000_001));
    m.on("https://q.op-c.example3", quorum_handler(vec![9u8; 400], owner, 1_900_000_001));
    let mut eps4 = eps.clone();
    eps4.push(ep("https://q.op-d.example4", "op-d", &["quorum"], 100));
    let r4 = router(&m, ManualClock::new(0), eps4);
    assert!(matches!(block_on(r4.finalized_view(&Pubkey([9; 32]), &owner)), Err(Error::Quorum(_))));
    // Heights: a lagging leg beyond the spread is ignored; min/max/slot reported.
    m.on("https://h.op-a.example", epoch_info(1_000, 1_100));
    m.on("https://h.op-b.example2", epoch_info(1_010, 1_112));
    m.on("https://h.op-c.example3", epoch_info(10, 20));
    let rh = router(
        &m,
        ManualClock::new(0),
        vec![
            ep("https://h.op-a.example", "op-a", &["quorum"], 100),
            ep("https://h.op-b.example2", "op-b", &["quorum"], 100),
            ep("https://h.op-c.example3", "op-c", &["quorum"], 100),
        ],
    );
    let h = block_on(rh.quorum_height()).unwrap();
    assert_eq!((h.min_block_height, h.max_block_height, h.max_slot), (1_000, 1_010, 1_112));
    // A single operator is never a height quorum.
    let single = router(&m, ManualClock::new(0), vec![ep("https://h.op-a.example", "op-a", &["quorum"], 100)]);
    assert!(block_on(single.quorum_height()).is_err());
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
    let pool_pin =
        parnote_sdk_core::pins::ProgramPin { program_id: Pubkey([3; 32]), elf_len: 1_000, elf_sha256: [0; 32] };
    let pins = vec![("parnote_pool".to_string(), pool_pin)];
    let pol = registry::RegistryPolicy::default();
    let mut body = json!({
        "version": 1, "sequence": 7, "expires_at": now + 86_400,
        "pinned": {"parnote_pool": {"program_id": Pubkey([3; 32]).to_base58(), "elf_len": 1_000, "elf_sha256": "00".repeat(32)}},
        "makers": [],
        "external_adapters_enabled": false,
        "mirrors": [
            {"id": "n1", "operator_id": "op1", "kind": "rpc", "url": "https://n1.op1.example", "capabilities": ["bulk", "quorum"], "rps_avg_60s": 5, "rps_cap": 50, "budget_remaining_pct": 90, "latency_ms": 80, "checked_at": now - 60},
            {"id": "n2", "operator_id": "op2", "kind": "chunks", "url": "https://cdn.op2.example", "capabilities": [], "rps_avg_60s": 0, "rps_cap": 100, "budget_remaining_pct": 100, "latency_ms": 40, "checked_at": now - 60},
            {"id": "n3", "operator_id": "op3", "kind": "rpc", "url": "http://127.0.0.1:18082", "capabilities": ["bulk"], "rps_avg_60s": 0, "rps_cap": 100, "budget_remaining_pct": 100, "latency_ms": 1, "checked_at": now - 60},
            {"id": "n4", "operator_id": "op4", "kind": "rpc", "url": "https://n4.op4.example", "capabilities": ["bulk", "gpa", "private", "future-tag"], "rps_avg_60s": 0, "rps_cap": 100, "budget_remaining_pct": 100, "latency_ms": 1, "checked_at": now - 60},
            {"id": "n5", "operator_id": "op5", "kind": "rpc", "url": "https://n5.op5.example", "capabilities": [], "rps_avg_60s": 0, "rps_cap": 5_000_000_000u64, "budget_remaining_pct": 100, "latency_ms": 1, "checked_at": now - 60}
        ]
    });
    use ed25519_dalek::Signer;
    let mut msg = registry::REGISTRY_TAG.to_vec();
    msg.extend_from_slice(canonical_json(&body).unwrap().as_bytes());
    body["signature"] = json!(parnote_sdk_core::hex::encode(&key.sign(&msg).to_bytes()));
    let reg = registry::verify_registry(&body, &signer, 7, now, &pins, &pol).unwrap();
    // The loopback HTTP node and the out-of-range rps_cap node are dropped.
    assert_eq!(reg.nodes.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), vec!["n1", "n2", "n4"]);
    assert_eq!(reg.confirmed_pins, vec!["parnote_pool".to_string()]);
    assert!(registry::verify_registry(&body, &signer, 8, now, &pins, &pol).is_err(), "rollback");
    assert!(registry::verify_registry(&body, &signer, 0, now + 86_400, &pins, &pol).is_err(), "expired");
    let mut forged = body.clone();
    forged["external_adapters_enabled"] = json!(true);
    assert!(registry::verify_registry(&forged, &signer, 0, now, &pins, &pol).is_err(), "any edit breaks the signature");
    // C-P2-5: a registry for another deployment (pin mismatch) is refused.
    let other = vec![("parnote_pool".to_string(), parnote_sdk_core::pins::ProgramPin { elf_len: 999, ..pool_pin })];
    assert!(registry::verify_registry(&body, &signer, 7, now, &other, &pol).is_err(), "pinned block must match");
    let mut float = body.clone();
    float["sequence"] = json!(7.5);
    assert!(canonical_json(&float).is_err(), "floats rejected in signed documents");
    // Registry nodes never get quorum, gpa or private; unknown tags are ignored.
    let eps = registry::endpoints_from_nodes(&reg.nodes).unwrap();
    assert_eq!(eps.len(), 2);
    assert!(eps.iter().all(|e| e.registry && !e.caps.quorum && !e.caps.gpa && !e.caps.private));
    assert!(eps.iter().all(|e| e.caps.bulk));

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

/// C-P2-5: a host collision never burns an operator's other nodes.
#[test]
fn select_weighted_checks_both_keys_before_inserting() {
    let now = 1_900_000_000;
    // op1's first node collides with op0's host; op1's second node is on its own host.
    let nodes = vec![
        node("a", "op0", "https://a.shared.example", 10, 100, 100, 50, now - 30),
        node("b", "op1", "https://b.shared.example", 10, 100, 100, 50, now - 30),
        node("c", "op1", "https://c.own.example", 10, 100, 100, 50, now - 30),
    ];
    let mut rng = TestRng::new("collision");
    let mut a_first = 0;
    for _ in 0..400 {
        let p = registry::select_weighted(&nodes, 2, now, &mut rng);
        let ids: Vec<&str> = p.iter().map(|n| n.id.as_str()).collect();
        if ids.first() == Some(&"a") {
            a_first += 1;
            // b collides on host with a; op1 must stay selectable through c.
            assert_eq!(ids, vec!["a", "c"], "a host collision never burns the operator");
        }
    }
    assert!(a_first > 50);
}

/// C-P2-5 / F-P2-14: announcement invariants and per-maker anti-rollback.
#[test]
fn maker_announcement_invariants_and_rollback() {
    use parnote_sdk_core::mirror::registry::{AnnouncementBook, MakerAnnouncement};
    let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let program = Pubkey([0x78; 32]);
    let base = MakerAnnouncement {
        maker_key: Pubkey(key.verifying_key().to_bytes()),
        endpoints: vec!["https://maker.example".into()],
        assets: vec![[0u8; 16]],
        escrow_program_id: program,
        deployer_fee_bps: 0,
        min_payout: 1,
        max_payout: 10,
        exposure_cap: 100,
        timelock_profiles: vec![(1, 3_600, 1_800, 7_200)],
        conf_tiers: vec![(10, 10)],
        pow_bits: 8,
        sequence: 5,
        expires_at: 2_000_000_000,
    };
    let signed = base.sign(&key).unwrap();
    let a = MakerAnnouncement::verify(&signed, &program, 0, 1_900_000_000).unwrap();
    let mut book = AnnouncementBook::new();
    book.accept(&a).unwrap();
    book.accept(&a).unwrap();
    let older = MakerAnnouncement { sequence: 4, ..base.clone() };
    let older = MakerAnnouncement::verify(&older.sign(&key).unwrap(), &program, 0, 1_900_000_000).unwrap();
    assert!(book.accept(&older).is_err(), "rollback refused");
    for bad in [
        MakerAnnouncement { min_payout: 0, ..base.clone() },
        MakerAnnouncement { min_payout: 11, ..base.clone() },
        MakerAnnouncement { timelock_profiles: vec![(2, 1, 1, 1)], ..base.clone() },
        MakerAnnouncement { pow_bits: 33, ..base.clone() },
        MakerAnnouncement { endpoints: vec!["http://127.0.0.1:18082".into()], ..base.clone() },
    ] {
        assert!(
            bad.sign(&key).is_err()
                || MakerAnnouncement::verify(&bad.sign(&key).unwrap(), &program, 0, 1_900_000_000).is_err()
        );
    }
    let long = MakerAnnouncement { endpoints: vec!["https://e.example".into(); 256], ..base };
    assert!(long.body().is_err(), "a list longer than its u8 count is refused, never truncated");
}
