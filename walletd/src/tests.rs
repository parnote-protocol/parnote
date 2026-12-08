// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cross-module tests: the IPC contract end to end, the no-IPC-confirm
//! invariant, deterministic error codes, fail-closed Tor and the real Unix
//! socket server.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, sync_channel};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::clock::ManualClock;
use crate::config::{MakerEndpoint, Policy};
use crate::confirmer::{self, Outcome, ScriptedConfirmer, Verdict};
use crate::daemon::{ConnCtx, Daemon, Deps, OutFrame};
use crate::error::ErrorCode;
use crate::frame;
use crate::intent::IntentState;
use crate::keystore::UnlockedKeys;
use crate::nodes::NodeObs;
use crate::nodes::mock::FixedNodes;
use crate::proto::METHODS;
use crate::quote::mock::GatedQuotes;
use crate::quote::sample_quote;
use crate::tor::mock::MockTor;
use crate::tor::{NetMonitor, RawStatus};

const T0: u64 = 1_796_350_000_000;
const MAKER: &str = "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4";
const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

struct H {
    daemon: Arc<Daemon>,
    clock: Arc<ManualClock>,
    tor: Arc<MockTor>,
    quotes: Arc<GatedQuotes>,
    nodes: Arc<FixedNodes>,
    ctx: ConnCtx,
    rx: Receiver<OutFrame>,
    closed: Arc<AtomicBool>,
    next_id: AtomicUsize,
}

fn policy() -> Policy {
    let mut p = Policy::default();
    p.makers.insert(MAKER.into(), MakerEndpoint { host: ONION.into(), port: 80 });
    p
}

fn harness() -> H {
    let clock = Arc::new(ManualClock::new(T0));
    let tor = Arc::new(MockTor::default());
    let net = NetMonitor::new(Some(tor.clone()), clock.clone());
    let quotes = Arc::new(GatedQuotes::new(net.clone(), sample_quote(T0)));
    let nodes = Arc::new(FixedNodes::agreeing(1_000));
    let keys = UnlockedKeys::from_parts([3u8; 32], [4u8; 64]);
    let daemon = Daemon::new(Deps {
        policy: policy(),
        clock: clock.clone(),
        net: net.clone(),
        quotes: quotes.clone(),
        nodes: nodes.clone(),
        device_pubkey: Some(keys.device_pubkey()),
        confirmer: "scripted",
    });
    daemon.unlock(keys);
    net.start();
    tor.report(RawStatus::Ready);
    let (tx, rx) = sync_channel(64);
    let closed = Arc::new(AtomicBool::new(false));
    let c2 = closed.clone();
    let ctx = ConnCtx { id: 1, outbox: tx, close: Arc::new(move || c2.store(true, Ordering::SeqCst)) };
    H { daemon, clock, tor, quotes, nodes, ctx, rx, closed, next_id: AtomicUsize::new(1) }
}

fn idem(n: u32) -> String {
    format!("{n:032x}")
}

fn prepare_params() -> Value {
    json!({
        "pair": "zephyr:ZPH",
        "direction": "sol_to_zph",
        "amount_in": "1000000000",
        "min_out": "49000000000000",
        "max_slippage_bps": 100,
        "maker_id": MAKER,
        "quote_id": "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1",
    })
}

impl H {
    fn raw(&self, req: Value) -> Value {
        let bytes = serde_json::to_vec(&req).unwrap();
        self.daemon.handle_payload(&self.ctx, &bytes).unwrap()
    }

    fn call(&self, method: &str, idem: Option<&str>, params: Value) -> Value {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) as u64;
        let mut req = json!({"v": 1, "id": id, "method": method, "params": params});
        if let Some(i) = idem {
            req["idem"] = json!(i);
        }
        let r = self.raw(req);
        assert_eq!(r["id"], json!(id));
        assert_eq!(r["v"], json!(1));
        r
    }

    fn ok(&self, method: &str, idem: Option<&str>, params: Value) -> Value {
        let r = self.call(method, idem, params);
        assert!(r.get("err").is_none(), "{method}: {r}");
        r["ok"].clone()
    }

    fn err(&self, method: &str, idem: Option<&str>, params: Value) -> Value {
        let r = self.call(method, idem, params);
        assert!(r.get("ok").is_none(), "{method} unexpectedly ok: {r}");
        r["err"].clone()
    }

    fn code(&self, method: &str, idem: Option<&str>, params: Value) -> String {
        self.err(method, idem, params)["code"].as_str().unwrap().to_owned()
    }

    fn prepare(&self, n: u32) -> Value {
        self.ok("swap.prepare", Some(&idem(n)), prepare_params())
    }

    fn events(&self) -> Vec<Value> {
        let mut out = Vec::new();
        while let Ok(f) = self.rx.try_recv() {
            let payload = frame::read_frame(&mut std::io::Cursor::new(f.to_vec())).unwrap().unwrap();
            out.push(serde_json::from_slice(&payload).unwrap());
        }
        out
    }

    fn state_of(&self, id: &str) -> IntentState {
        self.daemon.intent_states().into_iter().find(|(i, _)| i == id).map(|(_, s)| s).unwrap()
    }

    fn approve(&self, code: &str) -> Vec<Outcome> {
        confirmer::drain(&self.daemon, &ScriptedConfirmer::with([Verdict::Approve { code: code.into() }]))
    }
}

// ---------------------------------------------------------------- WP1

#[test]
fn hello_and_status_shape() {
    let h = harness();
    let v = h.ok("hello", None, json!({"client": "parnote-studio", "client_version": "0.24.0", "proto": [1]}));
    assert_eq!(v["proto"], 1);
    assert_eq!(v["network"], "devnet");
    assert_eq!(v["tor"]["tor"], "READY");
    assert_eq!(v["max_frame"], 65_536);
    assert_eq!(v["intent_ttl_ms"], 120_000);
    assert_eq!(v["locked"], false);
    assert_eq!(v["methods"].as_array().unwrap().len(), METHODS.len());
    assert_eq!(v["net_policy"], "onion_only");
    assert_eq!(h.code("hello", None, json!({"proto": [2]})), "E_VERSION");
    assert_eq!(h.code("hello", None, json!({"bogus": 1})), "E_PARAMS");

    let s = h.ok("status", None, json!({}));
    assert_eq!(s["locked"], false);
    assert_eq!(s["balances"], Value::Null);
    assert_eq!(s["active_swaps"], json!([]));
    h.daemon.lock_wallet();
    assert_eq!(h.ok("status", None, json!({}))["locked"], true);
    assert_eq!(h.ok("hello", None, json!({}))["locked"], true);
}

#[test]
fn malformed_payloads_close_with_e_frame_id_zero() {
    let h = harness();
    for bad in
        [&b"not json"[..], b"[1,2]", b"{\"v\":1,\"id\":1,\"id\":2,\"method\":\"hello\"}", b"{\"v\":1}", &[0xff, 0x00]]
    {
        let e = h.daemon.handle_payload(&h.ctx, bad).unwrap_err();
        assert_eq!(e["id"], 0, "{}", String::from_utf8_lossy(bad));
        assert_eq!(e["err"]["code"], "E_FRAME");
    }
    // Schema errors with a usable id are answered, and the connection lives.
    let r = h.daemon.handle_payload(&h.ctx, br#"{"v":1,"id":9,"method":"nope"}"#).unwrap();
    assert_eq!((r["id"].as_u64(), r["err"]["code"].as_str()), (Some(9), Some("E_METHOD")));
}

#[test]
fn maker_inventory_and_receipts() {
    let h = harness();
    let inv = h.ok("maker.inventory", None, json!({}));
    assert_eq!(inv["enabled"], false);
    assert_eq!(h.code("receipt.get", None, json!({"swap_id": "s1"})), "E_NOT_FOUND");

    let signed = h.daemon.record_receipt(crate::receipt::sample("s1", &"ab".repeat(32))).unwrap();
    let got = h.ok("receipt.get", None, json!({"swap_id": "s1"}));
    assert_eq!(got, signed.to_json());
    // The exported file verifies offline against the key `hello` reported.
    let pk_hex = h.ok("hello", None, json!({}))["device_pubkey"].as_str().unwrap().to_owned();
    let pk = ed25519_dalek::VerifyingKey::from_bytes(&parnote_sdk_core::hex::decode_n::<32>(&pk_hex).unwrap()).unwrap();
    assert!(crate::receipt::verify(&got.to_string(), Some(&pk)).is_ok());

    h.daemon.lock_wallet();
    let e = h.daemon.record_receipt(crate::receipt::sample("s2", &"ab".repeat(32))).unwrap_err();
    assert_eq!(e.code, ErrorCode::Locked);
}

// ---------------------------------------------------------------- WP2

#[test]
fn prepare_then_out_of_band_confirm() {
    let h = harness();
    h.ok("subscribe", None, json!({}));
    let p = h.prepare(1);
    assert_eq!(p["state"], "prepared");
    let id = p["intent_id"].as_str().unwrap().to_owned();
    let code = p["confirm_code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 6);
    assert_eq!(p["expires_at_ms"], T0 + 120_000);
    assert_eq!(p["summary"]["quoted_out"], "49786400422025");
    // Fee semantics: Alice locks payout + deployer fee + claim stipend.
    let sm = &p["summary"];
    assert_eq!(sm["deployer_fee_bps"], 50);
    assert_eq!(sm["deployer_fee_lamports"], "5000000");
    assert_eq!(sm["claim_stipend_lamports"], "5000000");
    assert_eq!(sm["payout_lamports"], "1000000000");
    assert_eq!(sm["target_amount"], "49786400422025");
    assert_eq!(sm["vault_required_lamports"], "1010000000");
    assert_eq!(sm["taker_role"], "alice");
    assert_eq!(sm["taker_sol_debit_lamports"], "1010000000");
    assert_eq!(sm["taker_sol_credit_lamports"], "0");
    // The digest the GUI shows is recomputable from the summary.
    let d = crate::intent::Summary::new(p["summary"].clone()).digest().unwrap();
    assert_eq!(p["summary_digest"], parnote_sdk_core::hex::encode(&d));
    assert_eq!(crate::intent::confirm_code(&d), code);

    let sc = ScriptedConfirmer::with([Verdict::Approve { code: code.clone() }]);
    let out = confirmer::drain(&h.daemon, &sc);
    assert!(matches!(&out[..], [Outcome::Confirmed(_)]), "{out:?}");
    // The confirmer saw the same summary, digest and code as the GUI.
    let seen = sc.seen.lock().unwrap()[0].clone();
    assert_eq!(
        (seen.summary, seen.summary_digest, seen.confirm_code),
        (p["summary"].clone(), p["summary_digest"].as_str().unwrap().to_owned(), code)
    );
    assert_eq!(h.state_of(&id), IntentState::Confirmed);
    assert_eq!(h.ok("swap.status", None, json!({"intent_id": id}))["state"], "confirmed");

    let ev: Vec<(String, String)> = h
        .events()
        .into_iter()
        .filter(|e| e["event"] == "swap.state")
        .map(|e| {
            (e["params"]["state"].as_str().unwrap().to_owned(), e["params"]["reason"].as_str().unwrap().to_owned())
        })
        .collect();
    assert_eq!(ev, vec![("prepared".into(), "prepared".into()), ("confirmed".into(), "confirmed_out_of_band".into())]);
}

/// Invariant 1: no IPC message can move an intent to `confirmed`.
#[test]
fn no_ipc_message_can_confirm_an_intent() {
    let h = harness();
    let p = h.prepare(1);
    let id = p["intent_id"].as_str().unwrap().to_owned();
    let code = p["confirm_code"].as_str().unwrap().to_owned();
    let sneaky = json!({"intent_id": id, "confirm_code": code, "code": code, "confirm": true, "approve": true});

    // Every real method, with every confirm-looking parameter.
    let mut n = 100;
    for m in METHODS {
        n += 1;
        let _ = h.call(m, Some(&idem(n)), sneaky.clone());
        let _ = h.call(m, Some(&idem(n + 1000)), json!({"intent_id": id}));
    }
    // Every confirm-looking method name.
    for m in [
        "swap.confirm",
        "confirm",
        "swap.approve",
        "swap.sign",
        "swap.execute",
        "intent.confirm",
        "confirmer.verdict",
        "swap.confirm ",
        "SWAP.CONFIRM",
        "swap.Confirm",
        "swap.prepare.confirm",
        "unlock",
        "sign",
    ] {
        n += 1;
        let r = h.call(m, Some(&idem(n)), sneaky.clone());
        assert_eq!(r["err"]["code"], "E_METHOD", "{m}");
    }
    // Deterministic random method names and parameter soups.
    let mut s: u64 = 0xdead_beef_cafe_f00d;
    let mut rnd = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let pool = ["swap.", "confirm", "prepare", "status", "cancel", "hello", ".", "receipt", "get", "x"];
    for _ in 0..2_000 {
        let name: String = (0..(1 + rnd() % 4)).map(|_| pool[(rnd() % pool.len() as u64) as usize]).collect();
        let mut params = serde_json::Map::new();
        for k in ["intent_id", "confirm_code", "code", "verdict", "pair", "state"] {
            if rnd() % 2 == 0 {
                params.insert(k.into(), if rnd() % 2 == 0 { json!(id) } else { json!(code) });
            }
        }
        n += 1;
        let _ = h.call(&name, Some(&idem(n)), Value::Object(params));
    }
    assert!(
        h.daemon.intent_states().iter().all(|(_, s)| *s != IntentState::Confirmed),
        "an IPC message confirmed an intent: {:?}",
        h.daemon.intent_states()
    );
}

/// Invariant 2a: a wrong code is rejected and the intent is cancelled.
#[test]
fn wrong_confirm_code_is_rejected() {
    let h = harness();
    let p = h.prepare(1);
    let id = p["intent_id"].as_str().unwrap().to_owned();
    let code = p["confirm_code"].as_str().unwrap();
    let wrong = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
    let out = h.approve(&wrong);
    match &out[..] {
        [Outcome::Rejected(e)] => assert_eq!(e.code, ErrorCode::ConfirmMismatch),
        other => panic!("{other:?}"),
    }
    let st = h.ok("swap.status", None, json!({"intent_id": id}));
    assert_eq!((st["state"].as_str(), st["reason"].as_str()), (Some("cancelled"), Some("confirm_mismatch")));
    // One attempt only: the right code afterwards changes nothing.
    h.daemon.confirm_queue().push(crate::confirmer::ConfirmPrompt {
        intent_id: id.clone(),
        summary: p["summary"].clone(),
        summary_digest: String::new(),
        confirm_code: code.to_owned(),
        expires_at_ms: T0 + 120_000,
    });
    assert!(matches!(&h.approve(code)[..], [Outcome::Skipped]));
    assert_eq!(h.state_of(&id), IntentState::Cancelled);
}

/// Invariant 2b: an intent older than `120 s` cannot be confirmed.
#[test]
fn expired_intent_is_rejected_at_the_120_s_boundary() {
    let h = harness();
    // Exactly 120 s: still valid.
    let mut q = sample_quote(T0);
    q.expires_at = (T0 + 600_000) / 1000;
    h.quotes.set(Ok(q));
    let p = h.prepare(1);
    h.clock.advance(120_000);
    assert!(matches!(&h.approve(p["confirm_code"].as_str().unwrap())[..], [Outcome::Confirmed(_)]));

    // 120.001 s: expired. Confirm through the gesture path directly, as a
    // confirmer that answered late would.
    let h = harness();
    let mut q = sample_quote(T0);
    q.expires_at = (T0 + 600_000) / 1000;
    h.quotes.set(Ok(q));
    let p = h.prepare(1);
    let id = p["intent_id"].as_str().unwrap().to_owned();
    h.clock.advance(120_001);
    assert_eq!(h.code("swap.cancel", Some(&idem(2)), json!({"intent_id": id})), "E_INTENT_EXPIRED");
    assert_eq!(h.ok("swap.status", None, json!({"intent_id": id}))["state"], "expired");
    // The queued prompt is skipped: the confirmer is never even asked.
    let sc = ScriptedConfirmer::with([Verdict::Approve { code: p["confirm_code"].as_str().unwrap().into() }]);
    assert!(matches!(&confirmer::drain(&h.daemon, &sc)[..], [Outcome::Skipped]));
    assert!(sc.seen.lock().unwrap().is_empty());
    assert_eq!(h.state_of(&id), IntentState::Expired);
}

#[test]
fn sweeper_expires_and_pushes() {
    let h = harness();
    h.ok("subscribe", None, json!({}));
    let p = h.prepare(1);
    let _ = h.events();
    h.clock.advance(120_001);
    h.daemon.sweep();
    let ev = h.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["params"]["state"], "expired");
    assert_eq!(ev[0]["params"]["intent_id"], p["intent_id"]);
    assert_eq!(ev[0]["params"]["reason"], "ttl_elapsed");
}

/// Invariant 3: a replayed `idem` returns `E_IDEMPOTENT_REPLAY`.
#[test]
fn replayed_idem_is_rejected() {
    let h = harness();
    let p = h.prepare(7);
    let e = h.err("swap.prepare", Some(&idem(7)), prepare_params());
    assert_eq!(e["code"], "E_IDEMPOTENT_REPLAY");
    assert_eq!(e["detail"]["intent_id"], p["intent_id"]);
    // Even with different params, and on another method.
    let mut other = prepare_params();
    other["amount_in"] = json!("2000000000");
    assert_eq!(h.code("swap.prepare", Some(&idem(7)), other), "E_IDEMPOTENT_REPLAY");
    assert_eq!(h.code("swap.cancel", Some(&idem(7)), json!({"intent_id": p["intent_id"]})), "E_IDEMPOTENT_REPLAY");
    // A missing idem is a params error, never a silent fresh key.
    assert_eq!(h.code("swap.prepare", None, prepare_params()), "E_PARAMS");
}

#[test]
fn cancel_lifecycle() {
    let h = harness();
    let p = h.prepare(1);
    let id = p["intent_id"].as_str().unwrap().to_owned();
    assert_eq!(h.ok("swap.cancel", Some(&idem(2)), json!({"intent_id": id}))["state"], "cancelled");
    assert_eq!(h.code("swap.cancel", Some(&idem(3)), json!({"intent_id": id})), "E_STATE");
    assert_eq!(h.code("swap.cancel", Some(&idem(4)), json!({"intent_id": "00".repeat(16)})), "E_NOT_FOUND");
    assert_eq!(h.code("swap.cancel", Some(&idem(5)), json!({"intent_id": "zz"})), "E_PARAMS");
    // The queued prompt for a cancelled intent is skipped.
    assert!(matches!(&h.approve(p["confirm_code"].as_str().unwrap())[..], [Outcome::Skipped]));
}

#[test]
fn deny_timeout_and_unavailable_cancel_the_intent() {
    for (v, reason) in [
        (Verdict::Deny, "confirm_denied"),
        (Verdict::Timeout, "confirmer_timeout"),
        (Verdict::Unavailable("x".into()), "confirmer_unavailable"),
    ] {
        let h = harness();
        let p = h.prepare(1);
        let out = confirmer::drain(&h.daemon, &ScriptedConfirmer::with([v]));
        match &out[..] {
            [Outcome::Rejected(e)] => assert_eq!(e.code, ErrorCode::ConfirmDenied),
            other => panic!("{other:?}"),
        }
        let st = h.ok("swap.status", None, json!({"intent_id": p["intent_id"]}));
        assert_eq!((st["state"].as_str(), st["reason"].as_str()), (Some("cancelled"), Some(reason)));
    }
}

#[test]
fn capacity_is_bounded() {
    let h = harness();
    for n in 0..8 {
        h.prepare(n);
    }
    let e = h.err("swap.prepare", Some(&idem(99)), prepare_params());
    assert_eq!((e["code"].as_str(), e["detail"]["table"].as_str()), (Some("E_CAPACITY"), Some("prepared_intents")));
}

/// Invariant 4: every specified code is produced deterministically: the same
/// request in the same state gives the same code and detail, twice.
#[test]
fn every_specified_error_code_is_deterministic() {
    type Setup = fn(&H) -> Value;
    let cases: Vec<(&str, Setup)> = vec![
        ("E_LOCKED", |h| {
            h.daemon.lock_wallet();
            prepare_params()
        }),
        ("E_BOUNDS", |_| {
            let mut p = prepare_params();
            p["amount_in"] = json!("100000000001");
            p
        }),
        ("E_QUOTE_STALE", |h| {
            h.quotes.edit(|q| q.expires_at = T0 / 1000 + 10);
            prepare_params()
        }),
        ("E_NODES_DIVERGED", |h| {
            h.nodes.set(NodeObs { height: 5, top_hash: [1; 32] }, NodeObs { height: 5, top_hash: [2; 32] });
            prepare_params()
        }),
        ("E_TOR_DOWN", |h| {
            h.tor.report(RawStatus::Blocked);
            prepare_params()
        }),
        ("E_DEADLINE", |h| {
            h.quotes.edit(|q| q.t2_offset_s = q.t0_offset_s);
            prepare_params()
        }),
        ("E_QUOTE_STALE", |h| {
            h.quotes.edit(|q| q.deployer_fee_lamports = 1);
            prepare_params()
        }),
        ("E_NODE_UNREACHABLE", |h| {
            *h.nodes.0.lock().unwrap() = Err(crate::error::WireError::new(ErrorCode::NodeUnreachable)
                .with("node", "b")
                .with("reason", "ConnectionRefused"));
            prepare_params()
        }),
    ];
    for (want, setup) in cases {
        let h = harness();
        let params = setup(&h);
        let a = h.err("swap.prepare", Some(&idem(1)), params.clone());
        let b = h.err("swap.prepare", Some(&idem(1)), params);
        assert_eq!(a["code"], want, "{a}");
        assert_eq!(a, b, "{want} is not deterministic");
        // A failure never consumes the idem: fixing the cause succeeds.
    }

    // E_IDEMPOTENT_REPLAY
    let h = harness();
    let p = h.prepare(1);
    let a = h.err("swap.prepare", Some(&idem(1)), prepare_params());
    let b = h.err("swap.prepare", Some(&idem(1)), prepare_params());
    assert_eq!((a["code"].as_str(), &a), (Some("E_IDEMPOTENT_REPLAY"), &b));
    assert_eq!(a["detail"]["intent_id"], p["intent_id"]);

    // E_INTENT_EXPIRED
    let h = harness();
    let p = h.prepare(1);
    h.clock.advance(120_001);
    let a = h.err("swap.cancel", Some(&idem(2)), json!({"intent_id": p["intent_id"]}));
    let b = h.err("swap.cancel", Some(&idem(2)), json!({"intent_id": p["intent_id"]}));
    assert_eq!((a["code"].as_str(), &a), (Some("E_INTENT_EXPIRED"), &b));
}

#[test]
fn bob_side_summary_credits_payout_and_stipend() {
    let h = harness();
    h.quotes.edit(|q| q.direction = crate::quote::Direction::ZphToSol);
    let mut params = prepare_params();
    params["direction"] = json!("zph_to_sol");
    params["amount_in"] = json!("49786400422025");
    params["min_out"] = json!("1");
    let p = h.ok("swap.prepare", Some(&idem(1)), params);
    let sm = &p["summary"];
    assert_eq!(
        (sm["taker_role"].as_str(), sm["taker_sol_debit_lamports"].as_str(), sm["taker_sol_credit_lamports"].as_str()),
        (Some("bob"), Some("0"), Some("1005000000"))
    );
    assert_eq!(sm["quoted_out"], "1000000000");
}

#[test]
fn check_order_is_fixed() {
    // Locked and Tor down at once: E_LOCKED (step 3) before E_TOR_DOWN (step 5).
    let h = harness();
    h.daemon.lock_wallet();
    h.tor.report(RawStatus::Blocked);
    assert_eq!(h.code("swap.prepare", Some(&idem(1)), prepare_params()), "E_LOCKED");
    // Bad bounds and Tor down: E_BOUNDS (step 4) first.
    let h = harness();
    h.tor.report(RawStatus::Blocked);
    let mut p = prepare_params();
    p["pair"] = json!("monero:XMR");
    assert_eq!(h.code("swap.prepare", Some(&idem(1)), p), "E_BOUNDS");
    // Params errors precede everything.
    let h = harness();
    h.daemon.lock_wallet();
    let mut p = prepare_params();
    p["amount_in"] = json!(1_000_000_000u64);
    assert_eq!(h.code("swap.prepare", Some(&idem(1)), p), "E_PARAMS");
    let mut p = prepare_params();
    p["extra"] = json!(1);
    assert_eq!(h.code("swap.prepare", Some(&idem(1)), p), "E_PARAMS");
}

#[test]
fn failed_prepare_does_not_consume_idem() {
    let h = harness();
    h.tor.report(RawStatus::Blocked);
    assert_eq!(h.code("swap.prepare", Some(&idem(1)), prepare_params()), "E_TOR_DOWN");
    h.tor.report(RawStatus::Ready);
    assert_eq!(h.prepare(1)["state"], "prepared");
}

// ---------------------------------------------------------------- WP3

#[test]
fn tor_down_fails_closed_with_zero_network_attempts() {
    let h = harness();
    // Start from a fresh, never-ready monitor.
    h.tor.report(RawStatus::Blocked);
    let before = h.quotes.fetches.load(Ordering::SeqCst);
    for n in 0..10 {
        let e = h.err("swap.prepare", Some(&idem(n)), prepare_params());
        assert_eq!(e["code"], "E_TOR_DOWN");
        assert_eq!(e["detail"]["tor"], "BLOCKED");
    }
    assert_eq!(h.quotes.fetches.load(Ordering::SeqCst), before, "no quote fetch while Tor is down");
    assert_eq!(h.tor.connect_count(), 0, "no transport connection at all");
}

#[test]
fn killing_tor_mid_lifecycle_blocks_pushes_and_refuses() {
    let h = harness();
    h.ok("subscribe", None, json!({}));
    let p = h.prepare(1);
    let id = p["intent_id"].as_str().unwrap().to_owned();
    let _ = h.events();
    let fetches = h.quotes.fetches.load(Ordering::SeqCst);

    // Tor dies.
    h.tor.report(RawStatus::Blocked);
    let ev = h.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["event"], "net.state");
    assert_eq!(ev[0]["params"]["tor"], "BLOCKED");
    assert_eq!(ev[0]["params"]["reason"], "transport_lost");
    assert_eq!(h.ok("hello", None, json!({}))["tor"]["tor"], "BLOCKED");
    assert_eq!(h.ok("status", None, json!({}))["tor"], "BLOCKED");

    // New prepares refused, with no network attempt.
    assert_eq!(h.code("swap.prepare", Some(&idem(2)), prepare_params()), "E_TOR_DOWN");
    assert_eq!(h.quotes.fetches.load(Ordering::SeqCst), fetches);

    // The pending intent cannot be confirmed while Tor is down (fail closed).
    let out = h.approve(p["confirm_code"].as_str().unwrap());
    match &out[..] {
        [Outcome::Rejected(e)] => assert_eq!(e.code, ErrorCode::TorDown),
        other => panic!("{other:?}"),
    }
    let st = h.ok("swap.status", None, json!({"intent_id": id}));
    assert_eq!((st["state"].as_str(), st["reason"].as_str()), (Some("cancelled"), Some("tor_down")));

    // Recovery passes through BOOTSTRAPPING, then prepares work again.
    h.tor.report(RawStatus::Ready);
    let states: Vec<String> = h
        .events()
        .into_iter()
        .filter(|e| e["event"] == "net.state")
        .map(|e| e["params"]["tor"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(states, vec!["BOOTSTRAPPING", "READY"]);
    assert_eq!(h.prepare(3)["state"], "prepared");
}

#[test]
fn tor_dropping_during_the_quote_round_trip_is_caught() {
    // The quote source drops Tor while "fetching": step 9 re-checks.
    #[derive(Debug)]
    struct DropsTor(Arc<MockTor>, Arc<GatedQuotes>);
    impl crate::quote::QuoteSource for DropsTor {
        fn firm_quote(
            &self,
            r: &crate::quote::QuoteRequest,
        ) -> Result<crate::quote::FirmQuote, crate::error::WireError> {
            let q = self.1.firm_quote(r);
            self.0.report(RawStatus::Blocked);
            q
        }
    }
    let clock = Arc::new(ManualClock::new(T0));
    let tor = Arc::new(MockTor::default());
    let net = NetMonitor::new(Some(tor.clone()), clock.clone());
    let inner = Arc::new(GatedQuotes::new(net.clone(), sample_quote(T0)));
    let keys = UnlockedKeys::generate();
    let d = Daemon::new(Deps {
        policy: policy(),
        clock,
        net: net.clone(),
        quotes: Arc::new(DropsTor(tor.clone(), inner)),
        nodes: Arc::new(FixedNodes::agreeing(1)),
        device_pubkey: Some(keys.device_pubkey()),
        confirmer: "scripted",
    });
    d.unlock(keys);
    net.start();
    tor.report(RawStatus::Ready);
    let (tx, _rx) = sync_channel(8);
    let ctx = ConnCtx { id: 1, outbox: tx, close: Arc::new(|| {}) };
    let req = json!({"v":1,"id":1,"method":"swap.prepare","idem":idem(1),"params":prepare_params()});
    let r = d.handle_payload(&ctx, &serde_json::to_vec(&req).unwrap()).unwrap();
    assert_eq!(r["err"]["code"], "E_TOR_DOWN");
    assert!(d.intent_states().is_empty());
}

#[test]
fn walletd_without_a_transport_is_blocked_forever() {
    let clock = Arc::new(ManualClock::new(T0));
    let net = NetMonitor::new(None, clock.clone());
    let keys = UnlockedKeys::generate();
    let d = Daemon::new(Deps {
        policy: policy(),
        clock: clock.clone(),
        net: net.clone(),
        quotes: Arc::new(crate::quote::MakerHttpQuoteSource::new(
            net.clone(),
            policy().maker_endpoints(crate::tor::NetPolicy::OnionOnly).unwrap(),
        )),
        nodes: Arc::new(crate::nodes::UnconfiguredNodes),
        device_pubkey: Some(keys.device_pubkey()),
        confirmer: "none",
    });
    d.unlock(keys);
    net.start();
    let (tx, _rx) = sync_channel(8);
    let ctx = ConnCtx { id: 1, outbox: tx, close: Arc::new(|| {}) };
    let req = json!({"v":1,"id":1,"method":"swap.prepare","idem":idem(1),"params":prepare_params()});
    let r = d.handle_payload(&ctx, &serde_json::to_vec(&req).unwrap()).unwrap();
    assert_eq!(
        (r["err"]["code"].as_str(), r["err"]["detail"]["reason"].as_str()),
        (Some("E_TOR_DOWN"), Some("no_transport"))
    );
}

/// No clear-net socket API appears anywhere in the crate's source: the only
/// outbound path is the Tor transport behind the gate.
#[test]
fn source_contains_no_clear_net_socket_code() {
    let sources: [(&str, &str); 25] = [
        ("lib.rs", include_str!("lib.rs")),
        ("main.rs", include_str!("main.rs")),
        ("clock.rs", include_str!("clock.rs")),
        ("config.rs", include_str!("config.rs")),
        ("confirmer.rs", include_str!("confirmer.rs")),
        ("daemon.rs", include_str!("daemon.rs")),
        ("error.rs", include_str!("error.rs")),
        ("frame.rs", include_str!("frame.rs")),
        ("intent.rs", include_str!("intent.rs")),
        ("jcs.rs", include_str!("jcs.rs")),
        ("keystore.rs", include_str!("keystore.rs")),
        ("nodes.rs", include_str!("nodes.rs")),
        ("paths.rs", include_str!("paths.rs")),
        ("endpoint.rs", include_str!("endpoint.rs")),
        ("gui_dialog.rs", include_str!("gui_dialog.rs")),
        ("proto.rs", include_str!("proto.rs")),
        ("quote.rs", include_str!("quote.rs")),
        ("receipt.rs", include_str!("receipt.rs")),
        ("server.rs", include_str!("server.rs")),
        ("tor.rs", include_str!("tor.rs")),
        ("tests.rs", include_str!("tests.rs")),
        ("transport/mod.rs", include_str!("transport/mod.rs")),
        ("transport/unix.rs", include_str!("transport/unix.rs")),
        ("transport/windows.rs", include_str!("transport/windows.rs")),
        ("Cargo.toml", include_str!("../Cargo.toml")),
    ];
    let forbidden = [
        concat!("Tcp", "Stream"),
        concat!("Tcp", "Listener"),
        concat!("Udp", "Socket"),
        concat!("ToSocket", "Addrs"),
        concat!("std::", "net::Ip"),
        concat!("ure", "q"),
        concat!("req", "west"),
        concat!("hyp", "er"),
        concat!("tungs", "tenite"),
        concat!("isa", "hc"),
        concat!("cur", "l::"),
    ];
    for (name, src) in sources {
        for f in forbidden {
            assert!(!src.contains(f), "{name} mentions {f}");
        }
    }
}

// ---------------------------------------------------------------- push hub

#[test]
fn slow_subscriber_is_disconnected_not_silently_skipped() {
    let h = harness();
    h.ok("subscribe", None, json!({}));
    assert_eq!(h.daemon.hub().count(), 1);
    // Fill the 64-deep outbox without draining it.
    for _ in 0..80 {
        h.tor.report(RawStatus::Blocked);
        h.tor.report(RawStatus::Ready);
    }
    assert!(h.closed.load(Ordering::SeqCst));
    assert_eq!(h.daemon.hub().count(), 0);
}

#[test]
fn unsubscribed_connections_get_no_pushes() {
    let h = harness();
    h.tor.report(RawStatus::Blocked);
    h.tor.report(RawStatus::Ready);
    let _ = h.prepare(1);
    assert_eq!(h.approve("000000").len(), 1);
    assert!(h.events().is_empty());
}

// ---------------------------------------------------------------- real socket

#[cfg(unix)]
mod socket {
    use super::*;
    use crate::server::Server;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    struct S {
        h: H,
        path: std::path::PathBuf,
        stop: crate::server::StopHandle,
        _dir: tempfile::TempDir,
        log: Arc<Mutex<Vec<Value>>>,
    }

    fn serve(max_conns: usize) -> S {
        let h = harness();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run").join("walletd.sock");
        let l = crate::transport::unix::bind(&path).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let l2 = log.clone();
        let srv = Server::new(
            l,
            path.clone(),
            h.daemon.clone(),
            crate::transport::unix::expected_user(),
            Arc::new(move |v| l2.lock().unwrap().push(v)),
        )
        .with_max_conns(max_conns);
        let stop = srv.stop_handle();
        std::thread::spawn(move || srv.serve());
        S { h, path, stop, _dir: dir, log }
    }

    fn client(p: &std::path::Path) -> UnixStream {
        let s = UnixStream::connect(p).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    }

    fn send(s: &mut UnixStream, v: &Value) {
        s.write_all(&frame::encode_json(v).unwrap()).unwrap();
    }

    fn recv(s: &mut UnixStream) -> Option<Value> {
        frame::read_frame(s).unwrap().map(|p| serde_json::from_slice(&p).unwrap())
    }

    #[test]
    fn hello_subscribe_and_net_state_push_over_the_socket() {
        let srv = serve(16);
        let mut c = client(&srv.path);
        send(&mut c, &json!({"v":1,"id":1,"method":"hello"}));
        let r = recv(&mut c).unwrap();
        assert_eq!((r["id"].as_u64(), r["ok"]["proto"].as_u64()), (Some(1), Some(1)));
        send(&mut c, &json!({"v":1,"id":2,"method":"subscribe"}));
        let r = recv(&mut c).unwrap();
        assert_eq!(r["ok"]["net"]["tor"], "READY");
        srv.h.tor.report(RawStatus::Blocked);
        let ev = recv(&mut c).unwrap();
        assert_eq!((ev["event"].as_str(), ev["params"]["tor"].as_str()), (Some("net.state"), Some("BLOCKED")));
        // Unknown method: typed error, connection stays open.
        send(&mut c, &json!({"v":1,"id":3,"method":"swap.confirm","params":{}}));
        assert_eq!(recv(&mut c).unwrap()["err"]["code"], "E_METHOD");
        send(&mut c, &json!({"v":1,"id":4,"method":"status"}));
        assert_eq!(recv(&mut c).unwrap()["ok"]["tor"], "BLOCKED");
        // The peer check ran and was logged with our pid.
        let accepted =
            srv.log.lock().unwrap().iter().any(|e| {
                e["event"] == "peer_accepted" && e["peer"]["pid"].as_i64() == Some(i64::from(std::process::id()))
            });
        #[cfg(target_os = "linux")]
        assert!(accepted);
        let _ = accepted;
        srv.stop.stop();
    }

    #[test]
    fn oversized_frame_gets_e_frame_then_close() {
        let srv = serve(16);
        let mut c = client(&srv.path);
        c.write_all(&(frame::MAX_FRAME as u32 + 1).to_be_bytes()).unwrap();
        let r = recv(&mut c).unwrap();
        assert_eq!((r["id"].as_u64(), r["err"]["code"].as_str()), (Some(0), Some("E_FRAME")));
        assert_eq!(r["err"]["detail"]["reason"], "oversized");
        assert_eq!(r["err"]["detail"]["max"], 65_536);
        let mut rest = Vec::new();
        assert_eq!(c.read_to_end(&mut rest).unwrap(), 0, "connection closed after E_FRAME");
        srv.stop.stop();
    }

    #[test]
    fn zero_length_and_garbage_frames_get_e_frame_then_close() {
        let srv = serve(16);
        for (bytes, reason) in [
            (0u32.to_be_bytes().to_vec(), "empty"),
            (frame::encode(b"{nope").unwrap(), "not_json"),
            (frame::encode(b"[]").unwrap(), "not_object"),
            (frame::encode(br#"{"v":1,"id":1,"v":1,"method":"hello"}"#).unwrap(), "duplicate_key"),
            (frame::encode(br#"{"v":1,"method":"hello"}"#).unwrap(), "bad_id"),
        ] {
            let mut c = client(&srv.path);
            c.write_all(&bytes).unwrap();
            let r = recv(&mut c).unwrap();
            assert_eq!(r["err"]["code"], "E_FRAME", "{reason}");
            assert_eq!(r["err"]["detail"]["reason"], reason);
            assert_eq!(recv(&mut c), None);
        }
        srv.stop.stop();
    }

    #[test]
    fn maximum_frame_is_accepted() {
        let srv = serve(16);
        let mut c = client(&srv.path);
        // A 65536-byte request: valid JSON padded with spaces.
        let base = br#"{"v":1,"id":5,"method":"status"}"#;
        let mut payload = base.to_vec();
        payload.resize(frame::MAX_FRAME, b' ');
        c.write_all(&frame::encode(&payload).unwrap()).unwrap();
        let r = recv(&mut c).unwrap();
        assert_eq!(r["id"], 5);
        assert!(r.get("ok").is_some());
        srv.stop.stop();
    }

    #[test]
    fn connection_limit_answers_e_capacity() {
        let srv = serve(1);
        let mut a = client(&srv.path);
        send(&mut a, &json!({"v":1,"id":1,"method":"hello"}));
        assert!(recv(&mut a).is_some());
        let mut b = client(&srv.path);
        let r = recv(&mut b).unwrap();
        assert_eq!((r["id"].as_u64(), r["err"]["code"].as_str()), (Some(0), Some("E_CAPACITY")));
        srv.stop.stop();
    }

    #[test]
    fn prepare_and_confirm_over_the_socket_only_via_the_confirmer() {
        let srv = serve(16);
        let mut c = client(&srv.path);
        send(&mut c, &json!({"v":1,"id":1,"method":"swap.prepare","idem":idem(1),"params":prepare_params()}));
        let r = recv(&mut c).unwrap();
        let id = r["ok"]["intent_id"].as_str().unwrap().to_owned();
        let code = r["ok"]["confirm_code"].as_str().unwrap().to_owned();
        send(
            &mut c,
            &json!({"v":1,"id":2,"method":"swap.confirm","idem":idem(2),"params":{"intent_id":id,"confirm_code":code}}),
        );
        assert_eq!(recv(&mut c).unwrap()["err"]["code"], "E_METHOD");
        send(&mut c, &json!({"v":1,"id":3,"method":"swap.status","params":{"intent_id":id}}));
        assert_eq!(recv(&mut c).unwrap()["ok"]["state"], "prepared");
        assert!(matches!(&srv.h.approve(&code)[..], [Outcome::Confirmed(_)]));
        send(&mut c, &json!({"v":1,"id":4,"method":"swap.status","params":{"intent_id":id}}));
        assert_eq!(recv(&mut c).unwrap()["ok"]["state"], "confirmed");
        srv.stop.stop();
    }
}
