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
    // A lying endpoint that answers with another transaction is refused, penalized, and never cached.
    m.on("https://a.example", move |method, _| match method {
        "getTransaction" => ok(tx_result(&other_wire)),
        _ => ok(json!(null)),
    });
    let (_, sig3) = signed_tx(3);
    assert!(block_on(r.finalized_transaction(&sig3)).is_err());
    // Breaker tripped immediately on dishonesty: advance past cooldown to prove nothing was cached.
    assert!(matches!(block_on(r.finalized_transaction(&sig3)), Err(Error::NoEndpoint(_))));
    r.clock().advance(20);
    assert!(block_on(r.finalized_transaction(&sig3)).is_err());
    assert_eq!(
        m.methods().iter().filter(|x| x.1 == "getTransaction").count(),
        4,
        "nothing cached for a refused answer"
    );
    r.clock().advance(40);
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
    // R2-N-P2-07: Onion subdomains collapse to `<id>.onion` so one hidden service cannot Sybil host diversity.
    let onion = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion";
    let onion2 = "zyxwvutsrqponmlkjihgfedcbazyxwvutsrqponmlkjihgfedcba234567.onion";
    assert_eq!(k(&format!("http://rpc.{onion}")), onion);
    assert_eq!(k(&format!("http://a.{onion}")), k(&format!("http://b.{onion}")));
    assert_ne!(k(&format!("http://{onion}")), k(&format!("http://{onion2}")));
    assert!(host_key("http://onion").is_err(), "bare .onion rejected");
    // R2-N-P2-07 / R2-C-I-2: `Router::new` validates `Endpoint.wss_url`.
    let m_wss = Mock::new();
    for bad_wss in [
        "ws://rpc.example.com",
        "https://rpc.example.com",
        "wss://127.0.0.1:8900",
        "wss://10.0.0.1:8900",
        "wss://user:pass@rpc.example.com",
    ] {
        let mut e = ep("https://rpc.example.com", "op", &["wss"], 10);
        e.wss_url = Some(bad_wss.into());
        assert!(Router::new(&m_wss, ManualClock::new(0), vec![e], RouterConfig::default()).is_err(), "{bad_wss}");
    }
    let mut good_wss = ep("https://rpc.example.com", "op", &["wss"], 10);
    good_wss.wss_url = Some("wss://rpc.example.com".into());
    assert!(Router::new(&m_wss, ManualClock::new(0), vec![good_wss], RouterConfig::default()).is_ok());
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

/// R2-C-P1-3 / R2-N-P2-01: universal `largest_agreeing` and slot-veto fixes:
/// - 1-of-3 hostile index-0 leg never vetoes `verify_program_pin` or `quorum_transaction`
/// - `slot = 0` or missing `context.slot` never vetoes `view_from_legs_at`
/// - `absoluteSlot = u64::MAX` never poisons `height_from_legs`
/// - 2-vs-2 metric ties (on `blockHeight` or `Clock`) fail closed
/// - `quorum_transaction` routes over `caps.quorum` only (never community `Route::Bulk`)
#[test]
fn quorum_slot_veto_index0_hostile_and_metric_ties() {
    use parnote_sdk_core::{
        pins::ProgramPin,
        rpc::{
            QuorumLeg,
            quorum::{height_from_legs, view_from_legs_at},
        },
    };
    use sha2::{Digest, Sha256};

    let owner = Pubkey([7; 32]);
    let state = vec![1u8; 400];
    let mk_view_leg = |op: &str, url: &str, slot: Option<u64>, ts: i64| QuorumLeg {
        operator_id: op.into(),
        url: url.into(),
        result: json!({
            "context": match slot { Some(s) => json!({"slot": s}), None => json!({}) },
            "value": [acct(&state, &owner), acct(&clock_data(ts), &well_known::sysvar_clock())]
        }),
    };
    // 1. Hostile leg returning slot=0 (or missing slot) is filtered out BEFORE largest_agreeing.
    let legs_slot0 = vec![
        mk_view_leg("evil", "https://evil.example0", Some(0), 1_900_000_000),
        mk_view_leg("op-a", "https://a.op-a.example", Some(1_100), 1_900_000_000),
        mk_view_leg("op-b", "https://b.op-b.example2", Some(1_105), 1_900_000_002),
    ];
    let v = view_from_legs_at(&legs_slot0, &owner, Some(1_050)).unwrap();
    assert_eq!(v.min_slot, 1_100);
    assert_eq!(v.dissenters, vec!["evil".to_string()]);
    let legs_noslot = vec![
        mk_view_leg("evil", "https://evil.example0", None, 1_900_000_000),
        mk_view_leg("op-a", "https://a.op-a.example", Some(1_100), 1_900_000_000),
        mk_view_leg("op-b", "https://b.op-b.example2", Some(1_105), 1_900_000_002),
    ];
    let v2 = view_from_legs_at(&legs_noslot, &owner, Some(1_050)).unwrap();
    assert_eq!(v2.min_slot, 1_100);

    // 2. 2-vs-2 Clock split with identical account bytes fails closed!
    let legs_clock_tie = vec![
        mk_view_leg("op-a", "https://a.one.example", Some(1_100), 1_900_000_000),
        mk_view_leg("op-b", "https://b.two.example", Some(1_100), 1_900_000_005),
        mk_view_leg("op-c", "https://c.three.example", Some(1_100), 1_900_005_000),
        mk_view_leg("op-d", "https://d.four.example", Some(1_100), 1_900_005_005),
    ];
    assert!(view_from_legs_at(&legs_clock_tie, &owner, None).is_err(), "2-vs-2 clock tie fails closed");

    // 3. `height_from_legs`: hostile leg with agreeing blockHeight and absoluteSlot = u64::MAX does NOT poison max_slot!
    let mk_h = |op: &str, url: &str, h: u64, s: u64| QuorumLeg {
        operator_id: op.into(),
        url: url.into(),
        result: json!({"blockHeight": h, "absoluteSlot": s}),
    };
    let h_poison = vec![
        mk_h("evil", "https://e.zero.example", 1_005, u64::MAX),
        mk_h("op-a", "https://a.one.example", 1_000, 1_100),
        mk_h("op-b", "https://b.two.example", 1_010, 1_112),
    ];
    let hv = height_from_legs(&h_poison).unwrap();
    assert_eq!((hv.min_block_height, hv.max_block_height, hv.max_slot), (1_000, 1_010, 1_112));

    // 4. `height_from_legs`: 2-vs-2 blockHeight split fails closed!
    let h_tie = vec![
        mk_h("op-a", "https://a.one.example", 1_000, 1_100),
        mk_h("op-b", "https://b.two.example", 1_005, 1_105),
        mk_h("op-c", "https://c.three.example", 5_000, 5_100),
        mk_h("op-d", "https://d.four.example", 5_005, 5_105),
    ];
    assert!(height_from_legs(&h_tie).is_err(), "2-vs-2 height tie fails closed");

    // 5. `verify_program_pin`: hostile index-0 leg returning bogus ProgramData / wrong ELF never vetoes 2 honest legs;
    //    2-vs-2 tie fails closed.
    let prog_id = Pubkey([0x51; 32]);
    let real_pd = Pubkey([0x52; 32]);
    let fake_pd = Pubkey([0x53; 32]);
    let elf = b"\x7fELF valid program\0\0".to_vec();
    let pin = ProgramPin { program_id: prog_id, elf_len: elf.len() as u32, elf_sha256: Sha256::digest(&elf).into() };
    let loader = well_known::bpf_loader_upgradeable();
    let prog_bytes = |pd: &Pubkey| {
        let mut d = 2u32.to_le_bytes().to_vec();
        d.extend_from_slice(&pd.0);
        d
    };
    let pd_bytes = move |auth: u8| {
        let mut d = 3u32.to_le_bytes().to_vec();
        d.extend_from_slice(&50u64.to_le_bytes());
        d.push(auth);
        d.extend_from_slice(&[0u8; 32]);
        d.extend_from_slice(&elf);
        d.extend_from_slice(&[0u8; 16]);
        d
    };
    let m = Mock::new();
    let pd_ok = pd_bytes(0);
    let pd_bad = pd_bytes(1);
    let prog_ok = prog_bytes(&real_pd);
    let prog_bad = prog_bytes(&fake_pd);
    let honest_pin = move |_method: &str, params: &Value| {
        let k = Pubkey::from_base58(params[0][0].as_str().unwrap()).unwrap();
        let d = if k == prog_id { &prog_ok } else { &pd_ok };
        ok(json!({"context": {"slot": 50}, "value": [acct(d, &loader)]}))
    };
    let hostile_pin = move |_method: &str, params: &Value| {
        let k = Pubkey::from_base58(params[0][0].as_str().unwrap()).unwrap();
        let d = if k == prog_id { &prog_bad } else { &pd_bad };
        ok(json!({"context": {"slot": 50}, "value": [acct(d, &loader)]}))
    };
    m.on("https://evil.zero.example", hostile_pin.clone());
    m.on("https://a.one.example", honest_pin.clone());
    m.on("https://b.two.example", honest_pin.clone());
    m.on("https://evil2.three.example", hostile_pin);
    let r3 = router(
        &m,
        ManualClock::new(0),
        vec![
            ep("https://evil.zero.example", "evil", &["quorum"], 100),
            ep("https://a.one.example", "op-a", &["quorum"], 100),
            ep("https://b.two.example", "op-b", &["quorum"], 100),
        ],
    );
    assert!(block_on(r3.verify_program_pin(&pin)).is_ok(), "hostile index-0 leg ignored when 2 honest agree");
    let r4 = router(
        &m,
        ManualClock::new(0),
        vec![
            ep("https://evil.zero.example", "evil", &["quorum"], 100),
            ep("https://evil2.three.example", "evil2", &["quorum"], 100),
            ep("https://a.one.example", "op-a", &["quorum"], 100),
            ep("https://b.two.example", "op-b", &["quorum"], 100),
        ],
    );
    assert!(block_on(r4.verify_program_pin(&pin)).is_err(), "2-vs-2 pin tie fails closed");

    // 6. `quorum_transaction`: hostile index-0 leg returning null/forged meta ignored;
    //    never queries untrusted community bulk node; -32602 falls back from tx version 1 to 0.
    let (wire, sig) = signed_tx(11);
    let mq = Mock::new();
    let w_ok1 = wire.clone();
    let w_ok2 = wire.clone();
    mq.on("https://comm.reg.example", |_, _| panic!("quorum_transaction must never query registry bulk nodes"));
    mq.on("https://evil.zero.example", |_, _| ok(Value::Null));
    // op-a is a pre-SIMD-0385 node rejecting maxSupportedTransactionVersion: 1 with -32602, accepting 0!
    mq.on("https://a.one.example", move |_, params| {
        if params[1]["maxSupportedTransactionVersion"] == json!(1) {
            return Ok(HttpResponse {
                status: 200,
                retry_after_s: None,
                body: br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid version"}}"#.to_vec(),
            });
        }
        assert_eq!(params[1]["maxSupportedTransactionVersion"], json!(0));
        ok(tx_result(&w_ok1))
    });
    mq.on("https://b.two.example", move |_, _| ok(tx_result(&w_ok2)));
    let mut reg_ep = ep("https://comm.reg.example", "comm", &["bulk"], 100);
    reg_ep.registry = true;
    let rq = router(
        &mq,
        ManualClock::new(0),
        vec![
            reg_ep,
            ep("https://evil.zero.example", "evil", &["quorum", "bulk"], 100),
            ep("https://a.one.example", "op-a", &["quorum", "bulk"], 100),
            ep("https://b.two.example", "op-b", &["quorum"], 100),
        ],
    );
    let qtx = block_on(rq.quorum_transaction(&sig)).unwrap();
    assert_eq!(qtx["slot"], json!(5));
    // Also check finalized_transaction -32602 fallback on op-a.
    let rf = router(&mq, ManualClock::new(0), vec![ep("https://a.one.example", "op-a", &["bulk"], 100)]);
    assert_eq!(block_on(rf.finalized_transaction(&sig)).unwrap()["slot"], json!(5));
}

/// R2-C-P1-2 / R2-N-P2-05: a lying low-scarcity community bulk node returning
/// valid signed transaction bytes with tampered `meta.loadedAddresses` or
/// stripped `meta.innerInstructions` has its circuit breaker tripped, never
/// permanently poisons the cache, and `sync_tail` fails over to the honest user
/// bulk node and completes cleanly.
#[test]
fn sync_tail_evicts_and_penalizes_lying_community_bulk_node() {
    use parnote_sdk_core::{
        mirror::ReplayHead,
        pool::{PoolAccounts, TransactArgs, TransactKeys, sync_step, transact_ix},
        solana::Message,
    };

    let pool_prog = Pubkey([0x70; 32]);
    let pool = PoolAccounts::new(pool_prog, Pubkey([0x71; 32]));
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
    let payer = Pubkey(signer.verifying_key().to_bytes());
    let mut cm0 = [0u8; 32];
    cm0[31] = 1;
    let mut cm1 = [0u8; 32];
    cm1[31] = 2;
    let mut nf0 = [0u8; 32];
    nf0[31] = 3;
    let mut nf1 = [0u8; 32];
    nf1[31] = 4;
    let t_args = TransactArgs {
        proof: [0; 128],
        root: cm0,
        nf_0: nf0,
        nf_1: nf1,
        cm_0: cm0,
        cm_1: cm1,
        public_in: 1_000_000,
        public_out: 0,
        fee: 0,
        root_index: 0,
        flags: 0,
        ct_0: [0x11; 89],
        ct_1: [0x22; 89],
        adapter_data_hash: None,
    };
    let keys = TransactKeys { depositor: payer, depositor_signs: true, ..TransactKeys::payer_only(payer) };
    let ix = transact_ix(&pool, &t_args, &keys).unwrap();
    let msg = Message::compile_legacy(&payer, &[ix], [0xaa; 32]).unwrap();
    let mut tx = parnote_sdk_core::solana::Transaction::unsigned(msg);
    tx.sign(&[&signer]).unwrap();
    let wire = tx.serialize();
    let sig = bs58::encode(tx.signature()).into_string();
    let expected_acc = sync_step(&[0u8; 32], true, &t_args);

    let mut ps = vec![0u8; 1_144];
    ps[0] = 1;
    ps[1] = 3;
    ps[16..24].copy_from_slice(&2u64.to_le_bytes());
    ps[1112..1144].copy_from_slice(&expected_acc);

    for mode in ["tampered_loaded_addresses", "forged_meta_err"] {
        let m = Mock::new();
        let w_bad = wire.clone();
        let s_bad = sig.clone();
        m.on("https://liar.community.example", move |method, _| match method {
            "getSignaturesForAddress" => ok(json!([{"signature": s_bad, "slot": 100, "err": null}])),
            "getTransaction" => {
                if mode == "tampered_loaded_addresses" {
                    // Valid signed legacy bytes, but bogus loadedAddresses triggers Error::Rpc in parse_transacts!
                    ok(json!({
                        "slot": 100,
                        "transaction": [base64_encode(&w_bad), "base64"],
                        "meta": {"err": null, "loadedAddresses": {"writable": [Pubkey([9; 32]).to_base58()], "readonly": []}}
                    }))
                } else {
                    // Valid signed bytes, but forged meta.err hides the transact -> Error::Mirror in verify_head!
                    ok(json!({
                        "slot": 100,
                        "transaction": [base64_encode(&w_bad), "base64"],
                        "meta": {"err": {"InstructionError": [0, "Custom"]}}
                    }))
                }
            }
            other => panic!("unexpected {other}"),
        });
        let w_ok = wire.clone();
        let s_ok = sig.clone();
        let ps1 = ps.clone();
        let ps2 = ps.clone();
        m.on("https://honest.op1.example", move |method, _| match method {
            "getSignaturesForAddress" => ok(json!([{"signature": s_ok, "slot": 100, "err": null}])),
            "getTransaction" => ok(json!({
                "slot": 100,
                "transaction": [base64_encode(&w_ok), "base64"],
                "meta": {"err": null}
            })),
            "getMultipleAccounts" => ok(json!({"context": {"slot": 100}, "value": [acct(&ps1, &pool_prog)]})),
            other => panic!("unexpected {other}"),
        });
        m.on("https://honest.op2.example2", move |method, _| match method {
            "getMultipleAccounts" => ok(json!({"context": {"slot": 100}, "value": [acct(&ps2, &pool_prog)]})),
            other => panic!("unexpected {other}"),
        });
        let mut liar = ep("https://liar.community.example", "comm-liar", &["bulk"], 100);
        liar.registry = true;
        let r = router(
            &m,
            ManualClock::new(0),
            vec![
                liar,
                ep("https://honest.op1.example", "op1", &["quorum", "bulk"], 100),
                ep("https://honest.op2.example2", "op2", &["quorum"], 100),
            ],
        );
        let (head, recs, verified) =
            block_on(r.sync_tail(&pool_prog, &pool.pool_state, &ReplayHead::genesis(), None)).unwrap();
        assert_eq!(verified, parnote_sdk_core::mirror::tail::Verified::Head, "mode {mode}");
        assert_eq!(recs.len(), 1, "mode {mode}");
        assert_eq!(head.acc, expected_acc, "mode {mode}");
        // Liar's circuit breaker is now open: it is excluded from Bulk candidates!
        let remaining_cands: Vec<String> =
            r.candidates(Route::Bulk).into_iter().map(|i| r.endpoints()[i].url.clone()).collect();
        assert!(!remaining_cands.iter().any(|u| u.contains("liar")), "liar breaker tripped in {mode}");
    }
}

/// R2-C-P2-1 / R2-N-P2-02: `bounded_unit_price_urgent` queries `Route::Safety`
/// (taking the max across responders) and applies a non-zero floor via
/// `policy.cap_price(cu_limit)` on escalated retries against zero/empty samples.
#[test]
fn bounded_unit_price_urgent_uses_safety_route_and_escalation_floor() {
    use parnote_sdk_core::solana::compute_budget::{DEADLINE_IX_CU_LIMIT, PriorityFeePolicy};
    let m = Mock::new();
    m.on("https://zero.op1.example", |_, _| ok(json!([{"prioritizationFee": 0}])));
    m.on("https://busy.op2.example2", |_, _| ok(json!([{"prioritizationFee": 250_000}])));
    m.on("https://comm.generic.example3", |_, _| panic!("safety route must not query registry node"));
    let mut comm = ep("https://comm.generic.example3", "comm", &["bulk"], 100);
    comm.registry = true;
    let r = router(
        &m,
        ManualClock::new(0),
        vec![
            comm,
            ep("https://zero.op1.example", "op1", &["quorum"], 100),
            ep("https://busy.op2.example2", "op2", &["quorum"], 100),
        ],
    );
    let pol = PriorityFeePolicy::deadline_aware(1_000_000_000, Some(600), 0);
    let price = block_on(r.bounded_unit_price_urgent(&[Pubkey([1; 32])], DEADLINE_IX_CU_LIMIT, &pol, false)).unwrap();
    assert_eq!(price, 250_000, "max across safety responders beats zero-reporting node");
    // When all safety nodes report zero samples on an escalated retry, floor via cap_price applies!
    m.on("https://busy.op2.example2", |_, _| ok(json!([])));
    let esc_pol = PriorityFeePolicy::deadline_aware(1_000_000_000, Some(60), 2);
    let floor_price =
        block_on(r.bounded_unit_price_urgent(&[Pubkey([1; 32])], DEADLINE_IX_CU_LIMIT, &esc_pol, true)).unwrap();
    assert_eq!(floor_price, esc_pol.cap_price(DEADLINE_IX_CU_LIMIT));
    assert!(floor_price > 0, "escalated retry never drops to 0 fee");
}

/// Helper building a signed legacy `transact` tx plus its signature and
/// accumulator transition for `sync_tail` tests.
fn signed_transact_fixture(
    pool: &parnote_sdk_core::pool::PoolAccounts,
    seed: [u8; 32],
    nonce: u8,
    prev_acc: &[u8; 32],
) -> (Vec<u8>, String, [u8; 32]) {
    use parnote_sdk_core::pool::{TransactArgs, TransactKeys, sync_step, transact_ix};
    use parnote_sdk_core::solana::Message;
    let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
    let payer = Pubkey(signer.verifying_key().to_bytes());
    let mut cm0 = [0u8; 32];
    cm0[31] = nonce.wrapping_mul(4).wrapping_add(1);
    let mut cm1 = [0u8; 32];
    cm1[31] = nonce.wrapping_mul(4).wrapping_add(2);
    let mut nf0 = [0u8; 32];
    nf0[31] = nonce.wrapping_mul(4).wrapping_add(3);
    let mut nf1 = [0u8; 32];
    nf1[31] = nonce.wrapping_mul(4).wrapping_add(4);
    let t_args = TransactArgs {
        proof: [0; 128],
        root: cm0,
        nf_0: nf0,
        nf_1: nf1,
        cm_0: cm0,
        cm_1: cm1,
        public_in: 1_000_000,
        public_out: 0,
        fee: 0,
        root_index: 0,
        flags: 0,
        ct_0: [nonce.wrapping_add(6); 89],
        ct_1: [nonce.wrapping_add(7); 89],
        adapter_data_hash: None,
    };
    let keys = TransactKeys { depositor: payer, depositor_signs: true, ..TransactKeys::payer_only(payer) };
    let ix = transact_ix(pool, &t_args, &keys).unwrap();
    let msg = Message::compile_legacy(&payer, &[ix], [nonce; 32]).unwrap();
    let mut tx = parnote_sdk_core::solana::Transaction::unsigned(msg);
    tx.sign(&[&signer]).unwrap();
    let wire = tx.serialize();
    let sig = bs58::encode(tx.signature()).into_string();
    let acc_after = sync_step(prev_acc, true, &t_args);
    (wire, sig, acc_after)
}

/// R3-C-P2-2: when a `scarcity = 0` community registry `bulk` node omits tip
/// signatures (`[]` or omitting only the newest tip signature) while `>= 2`
/// quorum operators report `PoolState` at a higher slot and a user bulk node
/// serves the full tail, `sync_tail` retries with `skip_registry = true`,
/// reaches `Verified::Head`, and penalizes the omitting registry node so a
/// second `sync_tail` call skips it immediately.
#[test]
fn sync_tail_retries_and_penalizes_registry_bulk_omitting_tip_signatures() {
    use parnote_sdk_core::mirror::{ReplayHead, tail::Verified};
    use parnote_sdk_core::pool::PoolAccounts;
    let pool_prog = Pubkey([7; 32]);
    let pool = PoolAccounts::new(pool_prog, Pubkey([8; 32]));
    let (wire1, sig1, acc1) = signed_transact_fixture(&pool, [0x41; 32], 1, &[0u8; 32]);
    let (wire2, sig2, acc2) = signed_transact_fixture(&pool, [0x42; 32], 2, &acc1);

    let mut ps = vec![0u8; 1_144];
    ps[0] = 1;
    ps[1] = 3;
    ps[16..24].copy_from_slice(&4u64.to_le_bytes());
    ps[1112..1144].copy_from_slice(&acc2);

    for mode in ["empty_list", "omit_newest_tip"] {
        let m = Mock::new();
        let w1_bad = wire1.clone();
        let s1_bad = sig1.clone();
        m.on("https://omitter.community.example", move |method, _| match method {
            "getSignaturesForAddress" => {
                if mode == "empty_list" {
                    ok(json!([]))
                } else {
                    ok(json!([{"signature": s1_bad, "slot": 100, "err": null}]))
                }
            }
            "getTransaction" => ok(json!({
                "slot": 100,
                "transaction": [base64_encode(&w1_bad), "base64"],
                "meta": {"err": null}
            })),
            other => panic!("unexpected {other}"),
        });
        let w1_ok = wire1.clone();
        let w2_ok = wire2.clone();
        let s1_ok = sig1.clone();
        let s2_ok = sig2.clone();
        let ps1 = ps.clone();
        let ps2 = ps.clone();
        m.on("https://honest.op1.example", move |method, params| match method {
            "getSignaturesForAddress" => ok(json!([
                {"signature": s2_ok, "slot": 101, "err": null},
                {"signature": s1_ok, "slot": 100, "err": null},
            ])),
            "getTransaction" => {
                let req_sig = params[0].as_str().unwrap();
                if req_sig == s1_ok {
                    ok(json!({"slot": 100, "transaction": [base64_encode(&w1_ok), "base64"], "meta": {"err": null}}))
                } else {
                    ok(json!({"slot": 101, "transaction": [base64_encode(&w2_ok), "base64"], "meta": {"err": null}}))
                }
            }
            "getMultipleAccounts" => ok(json!({"context": {"slot": 101}, "value": [acct(&ps1, &pool_prog)]})),
            other => panic!("unexpected {other}"),
        });
        m.on("https://honest.op2.example2", move |method, _| match method {
            "getMultipleAccounts" => ok(json!({"context": {"slot": 101}, "value": [acct(&ps2, &pool_prog)]})),
            other => panic!("unexpected {other}"),
        });

        let mut omitter = ep("https://omitter.community.example", "comm-omit", &["bulk"], 100);
        omitter.registry = true;
        let r = router(
            &m,
            ManualClock::new(0),
            vec![
                omitter,
                ep("https://honest.op1.example", "op1", &["quorum", "bulk"], 100),
                ep("https://honest.op2.example2", "op2", &["quorum"], 100),
            ],
        );

        let (head, recs, verified) =
            block_on(r.sync_tail(&pool_prog, &pool.pool_state, &ReplayHead::genesis(), None)).unwrap();
        assert_eq!(verified, Verified::Head, "mode {mode}");
        assert_eq!(recs.len(), 2, "mode {mode}");
        assert_eq!(head.acc, acc2, "mode {mode}");

        // The omitting registry node is penalized and excluded from Bulk candidates.
        let cands: Vec<String> = r.candidates(Route::Bulk).into_iter().map(|i| r.endpoints()[i].url.clone()).collect();
        assert!(!cands.iter().any(|u| u.contains("omitter")), "registry omitter breaker tripped in {mode}");

        // A second sync_tail call skips the penalized registry node immediately.
        let calls_before =
            r.calls_per_endpoint().into_iter().find(|(u, _)| u.contains("omitter")).map(|(_, c)| c).unwrap();
        let (head2, recs2, verified2) =
            block_on(r.sync_tail(&pool_prog, &pool.pool_state, &ReplayHead::genesis(), None)).unwrap();
        let calls_after =
            r.calls_per_endpoint().into_iter().find(|(u, _)| u.contains("omitter")).map(|(_, c)| c).unwrap();
        assert_eq!(verified2, Verified::Head, "second call in {mode}");
        assert_eq!(recs2.len(), 2, "second call in {mode}");
        assert_eq!(head2.acc, acc2, "second call in {mode}");
        assert_eq!(calls_after, calls_before, "second sync_tail must skip penalized registry node in {mode}");
    }
}

/// R3-C-P2-2: genuine RPC lag (all bulk nodes, including user non-registry
/// nodes, return the same lagging prefix behind `PoolState`) returns
/// `Ok((_, _, Verified::Prefix(_)))` cleanly without penalizing any endpoint,
/// and transient errors on the non-registry retry fall back to the saved
/// verified prefix.
#[test]
fn sync_tail_genuine_rpc_lag_returns_prefix_without_penalizing() {
    use parnote_sdk_core::mirror::{ReplayHead, tail::Verified};
    use parnote_sdk_core::pool::PoolAccounts;
    let pool_prog = Pubkey([7; 32]);
    let pool = PoolAccounts::new(pool_prog, Pubkey([8; 32]));
    let (wire1, sig1, acc1) = signed_transact_fixture(&pool, [0x43; 32], 3, &[0u8; 32]);
    let (_wire2, _sig2, acc2) = signed_transact_fixture(&pool, [0x44; 32], 4, &acc1);

    let mut ps = vec![0u8; 1_144];
    ps[0] = 1;
    ps[1] = 3;
    ps[16..24].copy_from_slice(&4u64.to_le_bytes());
    ps[1112..1144].copy_from_slice(&acc2);

    // Case 1: both community and user bulk nodes genuinely lag at slot 100 behind PoolState slot 101.
    let m = Mock::new();
    let w1_a = wire1.clone();
    let s1_a = sig1.clone();
    m.on("https://lag.community.example", move |method, _| match method {
        "getSignaturesForAddress" => ok(json!([{"signature": s1_a, "slot": 100, "err": null}])),
        "getTransaction" => {
            ok(json!({"slot": 100, "transaction": [base64_encode(&w1_a), "base64"], "meta": {"err": null}}))
        }
        other => panic!("unexpected {other}"),
    });
    let w1_b = wire1.clone();
    let s1_b = sig1.clone();
    let ps1 = ps.clone();
    let ps2 = ps.clone();
    m.on("https://lag.op1.example", move |method, _| match method {
        "getSignaturesForAddress" => ok(json!([{"signature": s1_b, "slot": 100, "err": null}])),
        "getTransaction" => {
            ok(json!({"slot": 100, "transaction": [base64_encode(&w1_b), "base64"], "meta": {"err": null}}))
        }
        "getMultipleAccounts" => ok(json!({"context": {"slot": 101}, "value": [acct(&ps1, &pool_prog)]})),
        other => panic!("unexpected {other}"),
    });
    m.on("https://lag.op2.example2", move |method, _| match method {
        "getMultipleAccounts" => ok(json!({"context": {"slot": 101}, "value": [acct(&ps2, &pool_prog)]})),
        other => panic!("unexpected {other}"),
    });
    let mut comm = ep("https://lag.community.example", "comm-lag", &["bulk"], 100);
    comm.registry = true;
    let r = router(
        &m,
        ManualClock::new(0),
        vec![
            comm,
            ep("https://lag.op1.example", "op1", &["quorum", "bulk"], 100),
            ep("https://lag.op2.example2", "op2", &["quorum"], 100),
        ],
    );
    let (_head, recs, verified) =
        block_on(r.sync_tail(&pool_prog, &pool.pool_state, &ReplayHead::genesis(), None)).unwrap();
    assert!(matches!(verified, Verified::Prefix(_)));
    assert_eq!(recs.len(), 1);
    let cands: Vec<String> = r.candidates(Route::Bulk).into_iter().map(|i| r.endpoints()[i].url.clone()).collect();
    assert!(cands.iter().any(|u| u.contains("lag.community")), "genuine lag must not penalize registry bulk");
    assert!(cands.iter().any(|u| u.contains("lag.op1")), "genuine lag must not penalize user bulk");

    // Case 2: pass 0 returns a valid lagging prefix, and pass 1 non-registry retry
    // hits transient RPC failures; sync_tail falls back to the saved verified prefix.
    let m2 = Mock::new();
    let w1_c = wire1.clone();
    let s1_c = sig1.clone();
    m2.on("https://lag.community.example", move |method, _| match method {
        "getSignaturesForAddress" => ok(json!([{"signature": s1_c, "slot": 100, "err": null}])),
        "getTransaction" => {
            ok(json!({"slot": 100, "transaction": [base64_encode(&w1_c), "base64"], "meta": {"err": null}}))
        }
        other => panic!("unexpected {other}"),
    });
    let ps1_b = ps.clone();
    let ps2_b = ps.clone();
    m2.on("https://flaky.op1.example", move |method, _| match method {
        "getSignaturesForAddress" => Ok(HttpResponse { status: 500, body: vec![], retry_after_s: None }),
        "getMultipleAccounts" => ok(json!({"context": {"slot": 101}, "value": [acct(&ps1_b, &pool_prog)]})),
        other => panic!("unexpected {other}"),
    });
    m2.on("https://honest.op2.example2", move |method, _| match method {
        "getSignaturesForAddress" => Ok(HttpResponse { status: 500, body: vec![], retry_after_s: None }),
        "getMultipleAccounts" => ok(json!({"context": {"slot": 101}, "value": [acct(&ps2_b, &pool_prog)]})),
        other => panic!("unexpected {other}"),
    });
    let mut comm2 = ep("https://lag.community.example", "comm-lag", &["bulk"], 100);
    comm2.registry = true;
    let r2 = router(
        &m2,
        ManualClock::new(0),
        vec![
            comm2,
            ep("https://flaky.op1.example", "op1", &["quorum", "bulk"], 100),
            ep("https://honest.op2.example2", "op2", &["quorum"], 100),
        ],
    );
    let (_head_fb, recs_fb, verified_fb) =
        block_on(r2.sync_tail(&pool_prog, &pool.pool_state, &ReplayHead::genesis(), None)).unwrap();
    assert!(matches!(verified_fb, Verified::Prefix(_)));
    assert_eq!(recs_fb.len(), 1);
}

/// R3-F-I-04:
/// 1. A registry bulk endpoint is NOT penalized when a non-registry retry only
///    discovers a newer transaction at `slot > first_pass_min_ahead_slot`.
/// 2. A quorum `observations_from_legs` error does NOT penalize bulk endpoints.
/// 3. On `Verified::Prefix(p)`, only transactions within `recs[..p]` are cached.
#[test]
fn sync_tail_precise_penalties_and_prefix_only_caching() {
    use parnote_sdk_core::mirror::{ReplayHead, tail::Verified};
    use parnote_sdk_core::pool::PoolAccounts;
    let pool_prog = Pubkey([7; 32]);
    let pool = PoolAccounts::new(pool_prog, Pubkey([8; 32]));
    let (wire1, sig1, acc1) = signed_transact_fixture(&pool, [0x51; 32], 1, &[0u8; 32]);
    let (wire2, sig2, acc2) = signed_transact_fixture(&pool, [0x52; 32], 2, &acc1);

    let make_ps = |acc: [u8; 32], leaves: u64| {
        let mut ps = vec![0u8; 1_144];
        ps[0] = 1;
        ps[1] = 3;
        ps[16..24].copy_from_slice(&leaves.to_le_bytes());
        ps[1112..1144].copy_from_slice(&acc);
        ps
    };
    let ps1 = make_ps(acc1, 2);
    let ps2 = make_ps(acc2, 4);

    // Case 1: pass 0 sees PoolState ahead at slot 101, while non-registry pass 1
    // only sees a new tx at slot 105 (> 101). Registry endpoint is NOT penalized!
    let m = Mock::new();
    let (w1_a, s1_a) = (wire1.clone(), sig1.clone());
    m.on("https://busy.community.example", move |method, _| match method {
        "getSignaturesForAddress" => ok(json!([{"signature": s1_a, "slot": 100, "err": null}])),
        "getTransaction" => {
            ok(json!({"slot": 100, "transaction": [base64_encode(&w1_a), "base64"], "meta": {"err": null}}))
        }
        other => panic!("unexpected {other}"),
    });
    let (w1_b, w2_b, s1_b, s2_b) = (wire1.clone(), wire2.clone(), sig1.clone(), sig2.clone());
    let ps2_op1 = ps2.clone();
    let ps2_op2 = ps2.clone();
    let gma_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let gma_calls_1 = gma_calls.clone();
    m.on("https://busy.op1.example", move |method, params| match method {
        "getSignaturesForAddress" => {
            ok(json!([{"signature": s2_b, "slot": 105, "err": null}, {"signature": s1_b, "slot": 100, "err": null}]))
        }
        "getTransaction" => {
            let s = params[0].as_str().unwrap();
            if s == s1_b {
                ok(json!({"slot": 100, "transaction": [base64_encode(&w1_b), "base64"], "meta": {"err": null}}))
            } else {
                ok(json!({"slot": 105, "transaction": [base64_encode(&w2_b), "base64"], "meta": {"err": null}}))
            }
        }
        "getMultipleAccounts" => {
            let n = gma_calls_1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let slot = if n == 0 { 101 } else { 105 };
            ok(json!({"context": {"slot": slot}, "value": [acct(&ps2_op1, &pool_prog)]}))
        }
        other => panic!("unexpected {other}"),
    });
    m.on("https://busy.op2.example2", move |method, _| match method {
        "getMultipleAccounts" => ok(json!({"context": {"slot": 105}, "value": [acct(&ps2_op2, &pool_prog)]})),
        other => panic!("unexpected {other}"),
    });
    let mut reg_ep = ep("https://busy.community.example", "comm-busy", &["bulk"], 100);
    reg_ep.registry = true;
    let r = router(
        &m,
        ManualClock::new(0),
        vec![
            reg_ep,
            ep("https://busy.op1.example", "op1", &["quorum", "bulk"], 100),
            ep("https://busy.op2.example2", "op2", &["quorum"], 100),
        ],
    );
    let (_head, recs, verified) =
        block_on(r.sync_tail(&pool_prog, &pool.pool_state, &ReplayHead::genesis(), None)).unwrap();
    assert_eq!(verified, Verified::Head);
    assert_eq!(recs.len(), 2);
    let cands: Vec<String> = r.candidates(Route::Bulk).into_iter().map(|i| r.endpoints()[i].url.clone()).collect();
    assert!(
        cands.iter().any(|u| u.contains("busy.community")),
        "new slot > first_pass_min_ahead_slot must not penalize"
    );

    // Case 2: quorum returns malformed PoolState (`observations_from_legs` Err(Rpc)) -> bulk NOT penalized!
    let mq = Mock::new();
    let (w1_q, s1_q) = (wire1.clone(), sig1.clone());
    mq.on("https://good.bulk.example", move |method, _| match method {
        "getSignaturesForAddress" => ok(json!([{"signature": s1_q, "slot": 100, "err": null}])),
        "getTransaction" => {
            ok(json!({"slot": 100, "transaction": [base64_encode(&w1_q), "base64"], "meta": {"err": null}}))
        }
        other => panic!("unexpected {other}"),
    });
    mq.on("https://bad.q1.example", move |method, _| match method {
        "getMultipleAccounts" => ok(json!({"context": {"slot": 100}, "value": [Value::Null]})),
        other => panic!("unexpected {other}"),
    });
    mq.on("https://bad.q2.example2", move |method, _| match method {
        "getMultipleAccounts" => ok(json!({"context": {"slot": 100}, "value": [Value::Null]})),
        other => panic!("unexpected {other}"),
    });
    let rq = router(
        &mq,
        ManualClock::new(0),
        vec![
            ep("https://good.bulk.example", "bulk1", &["bulk"], 100),
            ep("https://bad.q1.example", "q1", &["quorum"], 100),
            ep("https://bad.q2.example2", "q2", &["quorum"], 100),
        ],
    );
    assert!(block_on(rq.sync_tail(&pool_prog, &pool.pool_state, &ReplayHead::genesis(), None)).is_err());
    assert!(
        !rq.candidates(Route::Bulk).is_empty(),
        "quorum observations_from_legs error must not penalize honest bulk endpoint"
    );

    // Case 3: Verified::Prefix(1) caches only sig1 (not unauthenticated sig2).
    let mp = Mock::new();
    let (w1_p, w2_p, s1_p, s2_p) = (wire1.clone(), wire2.clone(), sig1.clone(), sig2.clone());
    let ps1_a = ps1.clone();
    let ps1_b = ps1.clone();
    mp.on("https://pref.op1.example", move |method, params| match method {
        "getSignaturesForAddress" => {
            ok(json!([{"signature": s2_p, "slot": 102, "err": null}, {"signature": s1_p, "slot": 100, "err": null}]))
        }
        "getTransaction" => {
            let s = params[0].as_str().unwrap();
            if s == s1_p {
                ok(json!({"slot": 100, "transaction": [base64_encode(&w1_p), "base64"], "meta": {"err": null}}))
            } else {
                ok(json!({"slot": 102, "transaction": [base64_encode(&w2_p), "base64"], "meta": {"err": null}}))
            }
        }
        "getMultipleAccounts" => ok(json!({"context": {"slot": 100}, "value": [acct(&ps1_a, &pool_prog)]})),
        other => panic!("unexpected {other}"),
    });
    mp.on("https://pref.op2.example2", move |method, _| match method {
        "getMultipleAccounts" => ok(json!({"context": {"slot": 100}, "value": [acct(&ps1_b, &pool_prog)]})),
        other => panic!("unexpected {other}"),
    });
    let rp = router(
        &mp,
        ManualClock::new(0),
        vec![
            ep("https://pref.op1.example", "op1", &["quorum", "bulk"], 100),
            ep("https://pref.op2.example2", "op2", &["quorum"], 100),
        ],
    );
    let (_h, recs_p, ver_p) =
        block_on(rp.sync_tail(&pool_prog, &pool.pool_state, &ReplayHead::genesis(), None)).unwrap();
    assert_eq!(ver_p, Verified::Prefix(1));
    assert_eq!(recs_p.len(), 2);
    assert!(rp.evict_transaction(&sig1), "verified prefix tx sig1 must be cached");
    assert!(!rp.evict_transaction(&sig2), "unverified suffix tx sig2 must NOT be cached");
}

/// P32-R3-F-P2-01 / R3-P32-C-P2-1: cooperative sliced tail sync replays a
/// backlog strictly larger than `max_txs_per_slice` (7 transactions, including
/// 2 sharing the same final slot) with `slice_size = 2`, yielding `InProgress`
/// between slices and finishing with `Verified::Head`, all 7 records, and zero
/// false bulk endpoint penalties.
#[test]
fn cooperative_sliced_tail_sync_completes_backlog_larger_than_slice_with_same_final_slot() {
    use parnote_sdk_core::{
        mirror::{
            ReplayHead,
            tail::{TailSyncStep, Verified},
        },
        pool::{PoolAccounts, TransactArgs, TransactKeys, sync_step, transact_ix},
        solana::Message,
    };

    let pool_prog = Pubkey([0x76; 32]);
    let pool = PoolAccounts::new(pool_prog, Pubkey([0x77; 32]));
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x39; 32]);
    let payer = Pubkey(signer.verifying_key().to_bytes());

    let slots: [u64; 7] = [100, 101, 102, 103, 104, 105, 105];
    let mut acc = [0u8; 32];
    let mut txs: Vec<(String, u64, Vec<u8>)> = Vec::new();
    for (idx, &slot) in slots.iter().enumerate() {
        let b = (idx + 1) as u8;
        let mut cm0 = [0u8; 32];
        cm0[31] = b * 4;
        let mut cm1 = [0u8; 32];
        cm1[31] = b * 4 + 1;
        let mut nf0 = [0u8; 32];
        nf0[31] = b * 4 + 2;
        let mut nf1 = [0u8; 32];
        nf1[31] = b * 4 + 3;
        let t_args = TransactArgs {
            proof: [0; 128],
            root: cm0,
            nf_0: nf0,
            nf_1: nf1,
            cm_0: cm0,
            cm_1: cm1,
            public_in: 1_000_000,
            public_out: 0,
            fee: 0,
            root_index: 0,
            flags: 0,
            ct_0: [b; 89],
            ct_1: [b.wrapping_add(10); 89],
            adapter_data_hash: None,
        };
        let keys = TransactKeys { depositor: payer, depositor_signs: true, ..TransactKeys::payer_only(payer) };
        let ix = transact_ix(&pool, &t_args, &keys).unwrap();
        let msg = Message::compile_legacy(&payer, &[ix], [b; 32]).unwrap();
        let mut tx = parnote_sdk_core::solana::Transaction::unsigned(msg);
        tx.sign(&[&signer]).unwrap();
        let wire = tx.serialize();
        let sig = bs58::encode(tx.signature()).into_string();
        acc = sync_step(&acc, true, &t_args);
        txs.push((sig, slot, wire));
    }

    let mut ps_tip = vec![0u8; 1_144];
    ps_tip[0] = 1;
    ps_tip[1] = 3;
    ps_tip[16..24].copy_from_slice(&14u64.to_le_bytes());
    ps_tip[1112..1144].copy_from_slice(&acc);

    // RPC getSignaturesForAddress returns newest-first order.
    let sig_list: Vec<Value> =
        txs.iter().rev().map(|(sig, slot, _)| json!({"signature": sig, "slot": slot, "err": null})).collect();
    let tx_map: std::collections::BTreeMap<String, (u64, Vec<u8>)> =
        txs.iter().map(|(sig, slot, wire)| (sig.clone(), (*slot, wire.clone()))).collect();

    let m = Mock::new();
    let ps_a = ps_tip.clone();
    let ps_b = ps_tip.clone();
    m.on("https://slice.op1.example", move |method, params| match method {
        "getSignaturesForAddress" => ok(Value::Array(sig_list.clone())),
        "getTransaction" => {
            let s = params[0].as_str().unwrap();
            let (slot, wire) = tx_map.get(s).expect("known tx");
            ok(json!({
                "slot": slot,
                "transaction": [base64_encode(wire), "base64"],
                "meta": {"err": null}
            }))
        }
        "getMultipleAccounts" => ok(json!({"context": {"slot": 105}, "value": [acct(&ps_a, &pool_prog)]})),
        other => panic!("unexpected {other}"),
    });
    m.on("https://slice.op2.example2", move |method, _| match method {
        "getMultipleAccounts" => ok(json!({"context": {"slot": 105}, "value": [acct(&ps_b, &pool_prog)]})),
        other => panic!("unexpected {other}"),
    });

    let r = router(
        &m,
        ManualClock::new(0),
        vec![
            ep("https://slice.op1.example", "op1", &["quorum", "bulk"], 100),
            ep("https://slice.op2.example2", "op2", &["quorum"], 100),
        ],
    );

    let mut state = r.begin_tail_sync(pool_prog, pool.pool_state, ReplayHead::genesis(), None);
    // Reject max_txs_per_slice == 0 cleanly.
    assert!(matches!(block_on(r.step_tail_sync(&mut state, 0)), Err(parnote_sdk_core::Error::Refused(_))));

    let mut in_progress_steps = Vec::new();
    let (head, recs, verified) = loop {
        match block_on(r.step_tail_sync(&mut state, 2)).unwrap() {
            TailSyncStep::InProgress { replayed, total } => {
                in_progress_steps.push((replayed, total));
            }
            TailSyncStep::Done(head, recs, verified) => break (head, recs, verified),
            other => panic!("unexpected step {other:?}"),
        }
    };
    assert_eq!(in_progress_steps, vec![(2, 7), (4, 7), (6, 7)]);
    assert_eq!(verified, Verified::Head);
    assert_eq!(recs.len(), 7);
    assert_eq!(head.acc, acc);
    assert_eq!(head.last_slot, 105);
    assert_eq!(r.candidates(Route::Bulk).len(), 2, "no false bulk endpoint penalty");
    assert!(r.candidates(Route::Bulk).contains(&0), "primary bulk endpoint remains healthy");
    // Calling step_tail_sync after Done must return Refused.
    assert!(matches!(block_on(r.step_tail_sync(&mut state, 2)), Err(parnote_sdk_core::Error::Refused(_))));
}

/// v2.3 clock-halt hardening: `broadcast_claim` MUST set `maxRetries: 0` and
/// `skipPreflight: false` so RPC nodes never silently retry a `claim` tx across
/// a Solana halt and leak `s_b`/`u_b` after `t_claim_deadline`.
#[test]
fn broadcast_claim_uses_max_retries_zero_and_preflight_enabled() {
    let m = Mock::new();
    let captured = std::rc::Rc::new(RefCell::new(Vec::<Value>::new()));
    let payer = Pubkey([7u8; 32]);
    let msg = parnote_sdk_core::solana::Message::compile_legacy(
        &payer,
        &[parnote_sdk_core::solana::compute_budget::set_compute_unit_limit(5_000)],
        [1u8; 32],
    )
    .unwrap();
    let tx = parnote_sdk_core::solana::Transaction::unsigned(msg);
    let wire = tx.serialize();
    let expected_sig = "1".repeat(64);
    for url in ["https://a.example", "https://b.example"] {
        let cap = captured.clone();
        let sig_str = expected_sig.clone();
        m.on(url, move |method, params| {
            assert_eq!(method, "sendTransaction");
            cap.borrow_mut().push(params.clone());
            ok(json!(sig_str))
        });
    }
    let r = router(
        &m,
        ManualClock::new(1_900_000_000),
        vec![
            ep("https://a.example", "op_a", &["quorum", "bulk"], 50),
            ep("https://b.example", "op_b", &["quorum", "bulk"], 50),
        ],
    );
    let b = block_on(r.broadcast_claim(&wire)).unwrap();
    assert_eq!(b.acks.len(), 2);
    let seen = captured.borrow();
    assert_eq!(seen.len(), 2, "claim must fan out to all endpoints");
    for p in seen.iter() {
        let cfg = &p[1];
        assert_eq!(cfg["encoding"], json!("base64"));
        assert_eq!(cfg["skipPreflight"], json!(false));
        assert_eq!(cfg["maxRetries"], json!(0));
    }
}

fn lrs_entry(slot: u64) -> Value {
    acct(&slot.to_le_bytes(), &Pubkey(parnote_sdk_core::escrow::ix::SYSVAR_OWNER))
}

/// P1-2: `finalized_view_at` reads `LastRestartSlot` in the SAME
/// `getMultipleAccounts` call as the state and the `Clock` (one request per
/// leg, zero extra round trips), validates owner `== SYSVAR_OWNER` and an
/// exact `8`-byte length, and agrees on it across the quorum legs.
#[test]
fn finalized_view_reads_last_restart_slot_atomically_and_validates_it() {
    use parnote_sdk_core::rpc::{
        QuorumLeg,
        quorum::{last_restart_slot_entry, view_from_legs_at},
    };
    let owner = Pubkey([7; 32]);
    let state = vec![1u8; 400];
    let lrs_key = well_known::sysvar_last_restart_slot().to_base58();
    let handler = move |lrs: Value, ts: i64| {
        let state = state.clone();
        let lrs_key = lrs_key.clone();
        move |_: &str, params: &Value| {
            let keys = params[0].as_array().unwrap();
            assert_eq!(keys.len(), 3, "state, Clock and LastRestartSlot in one call");
            assert_eq!(keys[2].as_str().unwrap(), lrs_key);
            ok(json!({"context": {"slot": 1000}, "value": [
                acct(&state, &owner), acct(&clock_data(ts), &well_known::sysvar_clock()), lrs.clone()
            ]}))
        }
    };
    let m = Mock::new();
    m.on("https://q.op-a.example", handler(lrs_entry(777), 1_900_000_000));
    m.on("https://q.op-b.example2", handler(lrs_entry(777), 1_900_000_003));
    let eps = vec![
        ep("https://q.op-a.example", "op-a", &["quorum"], 100),
        ep("https://q.op-b.example2", "op-b", &["quorum"], 100),
    ];
    let r = router(&m, ManualClock::new(1_900_000_000), eps);
    let before = m.methods().len();
    let v = block_on(r.finalized_view_at(&Pubkey([9; 32]), &owner, None)).unwrap();
    assert_eq!(v.last_restart_slot, Some(777));
    assert_eq!(m.methods().len(), before + 2, "exactly one getMultipleAccounts per leg");
    assert!(m.methods()[before..].iter().all(|(_, meth)| meth == "getMultipleAccounts"));
    // Legs disagreeing on LastRestartSlot are not a quorum.
    m.on("https://q.op-b.example2", handler(lrs_entry(778), 1_900_000_003));
    assert!(block_on(r.finalized_view_at(&Pubkey([9; 32]), &owner, None)).is_err());
    // A missing sysvar account reads as None on every leg (the engine then fails closed).
    m.on("https://q.op-a.example", handler(Value::Null, 1_900_000_000));
    m.on("https://q.op-b.example2", handler(Value::Null, 1_900_000_003));
    assert_eq!(block_on(r.finalized_view_at(&Pubkey([9; 32]), &owner, None)).unwrap().last_restart_slot, None);

    // Entry validation: exact 8 bytes, sysvar owner.
    assert_eq!(last_restart_slot_entry(&lrs_entry(5)).unwrap(), Some(5));
    assert_eq!(last_restart_slot_entry(&Value::Null).unwrap(), None);
    let sysvar_owner = Pubkey(parnote_sdk_core::escrow::ix::SYSVAR_OWNER);
    assert!(last_restart_slot_entry(&acct(&[0u8; 9], &sysvar_owner)).is_err(), "9 bytes");
    assert!(last_restart_slot_entry(&acct(&[0u8; 7], &sysvar_owner)).is_err(), "7 bytes");
    assert!(last_restart_slot_entry(&acct(&5u64.to_le_bytes(), &Pubkey([3; 32]))).is_err(), "foreign owner");

    // A hostile leg with a malformed or foreign-owned entry is excluded, never a veto.
    let leg = |op: &str, url: &str, lrs: Value| QuorumLeg {
        operator_id: op.into(),
        url: url.into(),
        result: json!({"context": {"slot": 1_000}, "value": [
            acct(&[1u8; 400], &owner), acct(&clock_data(1_900_000_000), &well_known::sysvar_clock()), lrs
        ]}),
    };
    let legs = vec![
        leg("evil", "https://evil.example0", acct(&0u64.to_le_bytes(), &Pubkey([3; 32]))),
        leg("op-a", "https://a.op-a.example", lrs_entry(42)),
        leg("op-b", "https://b.op-b.example2", lrs_entry(42)),
    ];
    let v = view_from_legs_at(&legs, &owner, None).unwrap();
    assert_eq!(v.last_restart_slot, Some(42));
    assert_eq!(v.dissenters, vec!["evil".to_string()]);
    // A hostile leg claiming a different restart slot is a dissenter.
    let legs = vec![
        leg("evil", "https://evil.example0", lrs_entry(0)),
        leg("op-a", "https://a.op-a.example", lrs_entry(42)),
        leg("op-b", "https://b.op-b.example2", lrs_entry(42)),
    ];
    let v = view_from_legs_at(&legs, &owner, None).unwrap();
    assert_eq!(v.last_restart_slot, Some(42));
    assert_eq!(v.dissenters, vec!["evil".to_string()]);
}

/// P1-2 (stall detector input): `safety_max_slot` takes the highest
/// `getSlot` over every reachable safety-route endpoint; one live endpoint is
/// enough, and no answer at all is `None`.
#[test]
fn safety_max_slot_needs_only_one_reachable_endpoint() {
    let m = Mock::new();
    m.on("https://s.op-a.example", |_, _| ok(json!(1_000)));
    m.on("https://s.op-b.example2", |_, _| status(503, None));
    let eps = vec![
        ep("https://s.op-a.example", "op-a", &["quorum"], 100),
        ep("https://s.op-b.example2", "op-b", &["quorum"], 100),
    ];
    let r = router(&m, ManualClock::new(0), eps.clone());
    assert_eq!(block_on(r.safety_max_slot()), Some(1_000));
    m.on("https://s.op-b.example2", |_, _| ok(json!(1_007)));
    assert_eq!(block_on(r.safety_max_slot()), Some(1_007));
    m.on("https://s.op-a.example", |_, _| status(503, None));
    m.on("https://s.op-b.example2", |_, _| status(503, None));
    let r = router(&m, ManualClock::new(10_000), eps);
    assert_eq!(block_on(r.safety_max_slot()), None);
}
