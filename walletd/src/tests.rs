// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cross-module tests: the IPC contract end to end, the no-IPC-confirm
//! invariant, deterministic error codes, fail-closed Tor and the real Unix
//! socket server.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, sync_channel};

use serde_json::{Value, json};

use crate::clock::ManualClock;
use crate::config::{MakerEndpoint, Policy};
use crate::confirmer::{self, Outcome, ScriptedConfirmer, Verdict};
use crate::daemon::{ConnCtx, Daemon, Deps, OutFrame};
use crate::error::ErrorCode;
use crate::executor::mock::ScriptedEngine;
use crate::executor::{EscrowState, Phase};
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
use crate::zephyr::MockZephyr;

const T0: u64 = 1_796_350_000_000;
const MAKER: &str = "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4";
const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

struct H {
    daemon: Arc<Daemon>,
    clock: Arc<ManualClock>,
    tor: Arc<MockTor>,
    quotes: Arc<GatedQuotes>,
    nodes: Arc<FixedNodes>,
    engine: Arc<ScriptedEngine>,
    zephyr: Arc<MockZephyr>,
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
    harness_with(ScriptedEngine::completing())
}

fn harness_with(engine: ScriptedEngine) -> H {
    let engine = Arc::new(engine);
    let zephyr = Arc::new(MockZephyr::funded(1_000, 7_000));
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
        telemetry: None,
        engine: Some(engine.clone()),
        zephyr: Some(zephyr.clone()),
        receipts_dir: None,
    });
    daemon.unlock(keys);
    net.start();
    tor.report(RawStatus::Ready);
    let (tx, rx) = sync_channel(64);
    let closed = Arc::new(AtomicBool::new(false));
    let c2 = closed.clone();
    let ctx = ConnCtx { id: 1, peer_pid: None, outbox: tx, close: Arc::new(move || c2.store(true, Ordering::SeqCst)) };
    H { daemon, clock, tor, quotes, nodes, engine, zephyr, ctx, rx, closed, next_id: AtomicUsize::new(1) }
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

    let signed = h.daemon.record_receipt(crate::receipt::sample("s1", &"ab".repeat(32)), None).unwrap();
    let got = h.ok("receipt.get", None, json!({"swap_id": "s1"}));
    assert_eq!(got, signed.to_json());
    // The exported file verifies offline against the key `hello` reported.
    let pk_hex = h.ok("hello", None, json!({}))["device_pubkey"].as_str().unwrap().to_owned();
    let pk = ed25519_dalek::VerifyingKey::from_bytes(&parnote_sdk_core::hex::decode_n::<32>(&pk_hex).unwrap()).unwrap();
    assert!(crate::receipt::verify(&got.to_string(), Some(&pk)).is_ok());

    h.daemon.lock_wallet();
    let e = h.daemon.record_receipt(crate::receipt::sample("s2", &"ab".repeat(32)), None).unwrap_err();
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

    let all: Vec<Value> = h.events().into_iter().filter(|e| e["event"] == "swap.state").collect();
    let ev: Vec<(String, String)> = all
        .iter()
        .filter(|e| e["params"].get("escrow").is_none())
        .map(|e| {
            (e["params"]["state"].as_str().unwrap().to_owned(), e["params"]["reason"].as_str().unwrap().to_owned())
        })
        .collect();
    assert_eq!(ev, vec![("prepared".into(), "prepared".into()), ("confirmed".into(), "confirmed_out_of_band".into())]);
    // Then the executor announces the queued job, escrow object attached.
    let last = all.last().unwrap();
    assert_eq!(
        (last["params"]["state"].as_str(), last["params"]["escrow"]["reason"].as_str()),
        (Some("confirmed"), Some("queued"))
    );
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
    // The cancel dropped the intent's queued prompt: nothing is asked.
    assert!(h.approve(p["confirm_code"].as_str().unwrap()).is_empty());
}

#[test]
fn only_the_preparing_client_can_cancel_over_ipc() {
    let h = harness();
    let p = h.prepare(1);
    let id = p["intent_id"].as_str().unwrap().to_owned();
    // Another same-user client (another connection, another process).
    let (tx, _rx) = sync_channel(64);
    let stranger = ConnCtx { id: 99, peer_pid: Some(4242), outbox: tx, close: Arc::new(|| {}) };
    let req = json!({"v":1,"id":7,"method":"swap.cancel","idem":idem(2),"params":{"intent_id": id}});
    let r = h.daemon.handle_payload(&stranger, &serde_json::to_vec(&req).unwrap()).unwrap();
    assert_eq!(
        (r["err"]["code"].as_str(), r["err"]["detail"]["reason"].as_str()),
        (Some("E_STATE"), Some("not_intent_owner"))
    );
    assert_eq!(h.state_of(&id), IntentState::Prepared);
    // The prompt is still queued, and the owner's own cancel works (the
    // stranger's idem was not consumed).
    assert_eq!(h.daemon.confirm_queue().len(), 1);
    assert_eq!(h.ok("swap.cancel", Some(&idem(2)), json!({"intent_id": id}))["state"], "cancelled");
    assert_eq!(h.daemon.confirm_queue().len(), 0);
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
        telemetry: None,
        engine: None,
        zephyr: None,
        receipts_dir: None,
    });
    d.unlock(keys);
    net.start();
    tor.report(RawStatus::Ready);
    let (tx, _rx) = sync_channel(8);
    let ctx = ConnCtx { id: 1, peer_pid: None, outbox: tx, close: Arc::new(|| {}) };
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
        telemetry: None,
        engine: None,
        zephyr: None,
        receipts_dir: None,
    });
    d.unlock(keys);
    net.start();
    let (tx, _rx) = sync_channel(8);
    let ctx = ConnCtx { id: 1, peer_pid: None, outbox: tx, close: Arc::new(|| {}) };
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
    let sources: [(&str, &str); 37] = [
        ("lib.rs", include_str!("lib.rs")),
        ("main.rs", include_str!("main.rs")),
        ("clock.rs", include_str!("clock.rs")),
        ("config.rs", include_str!("config.rs")),
        ("confirmer.rs", include_str!("confirmer.rs")),
        ("daemon.rs", include_str!("daemon.rs")),
        ("engine.rs", include_str!("engine.rs")),
        ("error.rs", include_str!("error.rs")),
        ("executor.rs", include_str!("executor.rs")),
        ("frame.rs", include_str!("frame.rs")),
        ("http.rs", include_str!("http.rs")),
        ("intent.rs", include_str!("intent.rs")),
        ("jcs.rs", include_str!("jcs.rs")),
        ("keystore.rs", include_str!("keystore.rs")),
        ("loopback.rs", include_str!("loopback.rs")),
        ("negotiate.rs", include_str!("negotiate.rs")),
        ("nodes.rs", include_str!("nodes.rs")),
        ("paths.rs", include_str!("paths.rs")),
        ("profile.rs", include_str!("profile.rs")),
        ("endpoint.rs", include_str!("endpoint.rs")),
        ("gui_dialog.rs", include_str!("gui_dialog.rs")),
        ("proto.rs", include_str!("proto.rs")),
        ("quote.rs", include_str!("quote.rs")),
        ("receipt.rs", include_str!("receipt.rs")),
        ("server.rs", include_str!("server.rs")),
        ("telemetry.rs", include_str!("telemetry.rs")),
        ("tor.rs", include_str!("tor.rs")),
        ("wal.rs", include_str!("wal.rs")),
        ("zephyr.rs", include_str!("zephyr.rs")),
        ("tests.rs", include_str!("tests.rs")),
        ("transport/mod.rs", include_str!("transport/mod.rs")),
        ("transport/unix.rs", include_str!("transport/unix.rs")),
        ("transport/windows.rs", include_str!("transport/windows.rs")),
        ("Cargo.toml", include_str!("../Cargo.toml")),
        ("tests/live_tor.rs", include_str!("../tests/live_tor.rs")),
        ("deny.toml", include_str!("../deny.toml")),
        ("README.md", include_str!("../README.md")),
    ];
    let tcp_stream = concat!("Tcp", "Stream");
    let forbidden = [
        tcp_stream,
        concat!("Tcp", "Listener"),
        concat!("Udp", "Socket"),
        concat!("ToSocket", "Addrs"),
        concat!("std::", "net::Ip"),
        concat!("ure", "q::"),
        concat!("req", "west"),
        concat!("hyp", "er::"),
        concat!("tungs", "tenite::"),
        concat!("isa", "hc"),
        concat!("cur", "l::"),
    ];
    for (name, src) in sources {
        for f in forbidden {
            // The loopback module is the one non-Tor socket: its address is a
            // constant 127.0.0.1 or ::1 (checked below). deny.toml and the
            // README name the banned crates on purpose.
            if (name == "loopback.rs" && f == tcp_stream) || name == "deny.toml" || name == "README.md" {
                continue;
            }
            assert!(!src.contains(f), "{name} mentions {f}");
        }
    }
    // The loopback module connects only to the constant loopback addresses.
    let lb = include_str!("loopback.rs");
    let code: String = lb.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    assert_eq!(code.matches("connect_timeout(").count(), 1);
    assert!(code.contains("Ipv4Addr::LOCALHOST") && code.contains("Ipv6Addr::LOCALHOST"));
    assert!(!code.contains("from_str") && !code.contains("parse::<"), "no address parsing in loopback.rs");
    // The SDK's native network stacks are not in the build.
    let cargo = include_str!("../Cargo.toml");
    assert!(cargo.contains("parnote-ffi-common = { path = \"../sdk/parnote-ffi-common\", default-features = false }"));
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
    use std::sync::Mutex;
    use std::time::Duration;

    struct S {
        h: H,
        path: std::path::PathBuf,
        stop: crate::server::StopHandle,
        _dir: tempfile::TempDir,
        log: Arc<Mutex<Vec<Value>>>,
    }

    fn serve(max_conns: usize) -> S {
        serve_with(max_conns, crate::server::PAYLOAD_TIMEOUT)
    }

    fn serve_with(max_conns: usize, frame_deadline: Duration) -> S {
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
        .with_max_conns(max_conns)
        .with_frame_deadline(frame_deadline);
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
    fn idle_connection_is_evicted_at_capacity_but_a_subscriber_is_not() {
        let srv = serve(1);
        // An idle, unsubscribed connection holds the only slot.
        let mut a = client(&srv.path);
        send(&mut a, &json!({"v":1,"id":1,"method":"hello"}));
        assert!(recv(&mut a).is_some());
        // A new client (Studio) gets in: the idle one is closed for it.
        let mut b = client(&srv.path);
        send(&mut b, &json!({"v":1,"id":1,"method":"hello"}));
        assert_eq!(recv(&mut b).unwrap()["id"], 1);
        assert_eq!(recv(&mut a), None, "the idle connection was closed");
        assert!(srv.log.lock().unwrap().iter().any(|e| e["event"] == "conn_evicted"));
        // A subscriber is never evicted: the next client gets E_CAPACITY.
        send(&mut b, &json!({"v":1,"id":2,"method":"subscribe"}));
        assert_eq!(recv(&mut b).unwrap()["ok"]["subscribed"], true);
        let mut c = client(&srv.path);
        let r = recv(&mut c).unwrap();
        assert_eq!((r["id"].as_u64(), r["err"]["code"].as_str()), (Some(0), Some("E_CAPACITY")));
        send(&mut b, &json!({"v":1,"id":3,"method":"status"}));
        assert_eq!(recv(&mut b).unwrap()["id"], 3, "the subscriber still works");
        srv.stop.stop();
    }

    #[test]
    fn slowloris_frame_is_cut_at_the_wall_clock_deadline() {
        let srv = serve_with(16, Duration::from_millis(300));
        let mut c = client(&srv.path);
        // A 100-byte frame whose payload drips one byte every 100 ms: every
        // single read is fast, the frame as a whole is not.
        c.write_all(&100u32.to_be_bytes()).unwrap();
        let mut w = c.try_clone().unwrap();
        let dripper = std::thread::spawn(move || {
            for _ in 0..40 {
                if w.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let t = std::time::Instant::now();
        let mut rest = Vec::new();
        let _ = c.read_to_end(&mut rest);
        let took = t.elapsed();
        assert!(took < Duration::from_secs(2), "closed after {took:?}");
        dripper.join().unwrap();
        assert!(srv.log.lock().unwrap().iter().any(|e| e["reason"] == "frame_deadline"));
        // A slow header (first byte, then nothing) is cut the same way.
        let mut c = client(&srv.path);
        c.write_all(&[0u8]).unwrap();
        let t = std::time::Instant::now();
        let _ = c.read_to_end(&mut rest);
        assert!(t.elapsed() < Duration::from_secs(2));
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

// ---------------------------------------------------------------- M2.5 executor

fn confirm_one(h: &H) -> String {
    let p = h.prepare(1);
    let id = p["intent_id"].as_str().unwrap().to_owned();
    let out = h.approve(p["confirm_code"].as_str().unwrap());
    assert_eq!(out.len(), 1);
    assert_eq!(h.state_of(&id), IntentState::Confirmed);
    id
}

#[test]
fn confirmed_intent_runs_the_executor_and_signs_a_verifiable_receipt() {
    let h = harness();
    h.ok("subscribe", None, json!({}));
    let id = confirm_one(&h);
    // The confirmer queued exactly one job; nothing ran yet.
    assert_eq!((h.daemon.queued_jobs(), h.engine.run_count()), (1, 0));
    assert_eq!(h.daemon.escrow_view(&id).unwrap().reason, "queued");
    assert_eq!(h.daemon.run_queued_jobs(), 1);
    assert_eq!(h.engine.run_count(), 1);
    // The engine got the keystore's wallet seed.
    assert_eq!(h.engine.seeds.lock().unwrap()[0], [4u8; 64]);

    let v = h.daemon.escrow_view(&id).unwrap();
    assert_eq!((v.phase, v.state, v.receipt), (Phase::Done, Some(EscrowState::Settled), true));
    assert_eq!(v.sig_open.as_deref(), Some("sigOpen"));
    assert_eq!(v.t_claim_deadline, Some((T0 / 1000) as i64 + 1800));

    let st = h.ok("swap.status", None, json!({"intent_id": id}));
    assert_eq!((st["state"].as_str(), st["escrow"]["state"].as_str()), (Some("confirmed"), Some("Settled")));
    assert_eq!(st["escrow"]["phase"], "done");
    assert_eq!(st["escrow"]["zephyr_sweep_txid"], "cd".repeat(32));

    // Escrow progression arrives as swap.state pushes with gap-free seq.
    let evs: Vec<Value> = h.events().into_iter().filter(|e| e["event"] == "swap.state").collect();
    let escrow_states: Vec<String> =
        evs.iter().filter_map(|e| e["params"]["escrow"]["state"].as_str().map(String::from)).collect();
    for want in ["Open", "Ready", "Claimed", "Settled"] {
        assert!(escrow_states.iter().any(|s| s == want), "{want} in {escrow_states:?}");
    }
    let seqs: Vec<u64> = evs.iter().map(|e| e["params"]["seq"].as_u64().unwrap()).collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "{seqs:?}");
    assert!(evs.iter().all(|e| e["params"]["escrow"].is_null() || e["params"]["state"] == "confirmed"));

    // The receipt is found by intent id and by swap id, and verifies.
    let r = h.ok("receipt.get", None, json!({"swap_id": id}));
    assert_eq!(r, h.ok("receipt.get", None, json!({"swap_id": "ab".repeat(32)})));
    assert_eq!(r["receipt"]["solana"]["set_ready"], "sigReady");
    assert_eq!(r["receipt"]["terms_hash"], "ab".repeat(32));
    assert_eq!(r["receipt"]["maker_announcement_hash"], "11".repeat(32));
    assert_eq!(r["receipt"]["node_a"]["height"], 1_000);
    assert_eq!(r["receipt"]["summary_digest"], st["summary_digest"]);
    let pk = h.ok("hello", None, json!({}))["device_pubkey"].as_str().unwrap().to_owned();
    let ver = h.ok("receipt.verify", None, json!({"receipt": r, "pubkey": pk}));
    assert_eq!((ver["valid"].as_bool(), ver["device_key_match"].as_bool()), (Some(true), Some(true)));
    assert_eq!(ver["swap_id"], "ab".repeat(32));
}

#[test]
fn no_ipc_path_reaches_the_executor() {
    let h = harness();
    // Prepared, cancelled, denied and expired intents never run.
    let p = h.prepare(1);
    let id1 = p["intent_id"].as_str().unwrap().to_owned();
    h.ok("swap.cancel", Some(&idem(2)), json!({"intent_id": id1}));
    h.prepare(3);
    confirmer::drain(&h.daemon, &ScriptedConfirmer::with([Verdict::Deny]));
    h.prepare(4);
    h.clock.advance(120_001);
    h.daemon.sweep();
    for m in ["swap.confirm", "swap.execute", "swap.run", "executor.start"] {
        assert_eq!(h.code(m, Some(&idem(9)), json!({"intent_id": id1})), "E_METHOD", "{m}");
    }
    assert_eq!((h.daemon.queued_jobs(), h.daemon.run_queued_jobs(), h.engine.run_count()), (0, 0, 0));
}

#[test]
fn executor_failure_is_reported_without_a_receipt() {
    let h = harness_with(ScriptedEngine::failing(ErrorCode::MakerUnreachable, "swap_init_http_500"));
    let id = confirm_one(&h);
    h.daemon.run_queued_jobs();
    let st = h.ok("swap.status", None, json!({"intent_id": id}));
    let e = &st["escrow"];
    assert_eq!((e["phase"].as_str(), e["error_code"].as_str()), (Some("failed"), Some("E_MAKER_UNREACHABLE")));
    assert_eq!((e["error_reason"].as_str(), e["receipt"].as_bool()), (Some("swap_init_http_500"), Some(false)));
    assert_eq!(h.code("receipt.get", None, json!({"swap_id": id})), "E_NOT_FOUND");
}

#[test]
fn a_locked_wallet_never_hands_keys_to_the_engine() {
    let h = harness();
    let id = confirm_one(&h);
    h.daemon.lock_wallet();
    h.daemon.run_queued_jobs();
    assert_eq!(h.engine.run_count(), 0);
    let v = h.daemon.escrow_view(&id).unwrap();
    assert_eq!(
        (v.phase, v.error_code, v.error_reason.as_deref()),
        (Phase::Failed, Some("E_LOCKED"), Some("wallet_locked"))
    );
}

#[test]
fn without_an_engine_confirmed_intents_fail_closed() {
    let clock = Arc::new(ManualClock::new(T0));
    let tor = Arc::new(MockTor::default());
    let net = NetMonitor::new(Some(tor.clone()), clock.clone());
    let keys = UnlockedKeys::from_parts([3u8; 32], [4u8; 64]);
    let d = Daemon::new(Deps {
        policy: policy(),
        clock: clock.clone(),
        net: net.clone(),
        quotes: Arc::new(GatedQuotes::new(net.clone(), sample_quote(T0))),
        nodes: Arc::new(FixedNodes::agreeing(1_000)),
        device_pubkey: Some(keys.device_pubkey()),
        confirmer: "scripted",
        telemetry: None,
        engine: None,
        zephyr: None,
        receipts_dir: None,
    });
    d.unlock(keys);
    net.start();
    tor.report(RawStatus::Ready);
    let (tx, _rx) = sync_channel(64);
    let ctx = ConnCtx { id: 1, peer_pid: None, outbox: tx, close: Arc::new(|| {}) };
    let req = json!({"v":1,"id":1,"method":"swap.prepare","idem":idem(1),"params":prepare_params()});
    let p = d.handle_payload(&ctx, &serde_json::to_vec(&req).unwrap()).unwrap()["ok"].clone();
    confirmer::drain(
        &d,
        &ScriptedConfirmer::with([Verdict::Approve { code: p["confirm_code"].as_str().unwrap().into() }]),
    );
    let v = d.escrow_view(p["intent_id"].as_str().unwrap()).unwrap();
    assert_eq!((v.phase, v.error_reason.as_deref(), d.queued_jobs()), (Phase::Failed, Some("engine_unconfigured"), 0));
}

#[test]
fn receipt_verify_reports_valid_invalid_and_pin_mismatch() {
    let h = harness();
    let signed = h.daemon.record_receipt(crate::receipt::sample("s9", &"ab".repeat(32)), None).unwrap();
    let pk = h.ok("hello", None, json!({}))["device_pubkey"].as_str().unwrap().to_owned();
    let ok = h.ok("receipt.verify", None, json!({"receipt": signed.to_json()}));
    assert_eq!(
        (ok["valid"].as_bool(), ok["pinned"].as_bool(), ok["device_key_match"].as_bool()),
        (Some(true), Some(false), Some(true))
    );
    let mut t = signed.to_json();
    t["receipt"]["summary_digest"] = json!("00".repeat(32));
    let bad = h.ok("receipt.verify", None, json!({"receipt": t, "pubkey": pk}));
    assert_eq!((bad["valid"].as_bool(), bad["error"].as_str()), (Some(false), Some("Signature")));
    // Signed by another device: self-consistent but not this walletd's key.
    let other = crate::receipt::sign(
        crate::receipt::sample("s9", &"ab".repeat(32)),
        &ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap();
    let f = h.ok("receipt.verify", None, json!({"receipt": other.to_json(), "pubkey": pk}));
    assert_eq!(
        (f["valid"].as_bool(), f["error"].as_str(), f["device_key_match"].as_bool()),
        (Some(false), Some("UnexpectedSigner"), Some(false))
    );
    // Without a pin, a self-consistent receipt by another key is not valid:
    // its own envelope key proves nothing.
    let f = h.ok("receipt.verify", None, json!({"receipt": other.to_json()}));
    assert_eq!(
        (f["valid"].as_bool(), f["signature_valid"].as_bool(), f["trusted_key_verified"].as_bool()),
        (Some(false), Some(true), Some(false))
    );
    assert_eq!((f["device_key_match"].as_bool(), f["error"].as_str()), (Some(false), Some("UntrustedSigner")));
    // Params are strict.
    assert_eq!(h.code("receipt.verify", None, json!({})), "E_PARAMS");
    assert_eq!(h.code("receipt.verify", None, json!({"receipt": "x"})), "E_PARAMS");
    assert_eq!(h.code("receipt.verify", None, json!({"receipt": {}, "pubkey": "AB".repeat(32)})), "E_PARAMS");
    assert_eq!(h.code("receipt.verify", None, json!({"receipt": {}, "extra": 1})), "E_PARAMS");
    assert_eq!(h.ok("receipt.verify", None, json!({"receipt": {}}))["error"], "Parse");
}

#[test]
fn status_balances_come_from_the_engine_and_the_zephyr_backend() {
    let h = harness();
    // Unknown is null, never zero.
    assert_eq!(h.ok("status", None, json!({}))["balances"], Value::Null);
    // That status started a background refresh: let it finish first, so it
    // cannot interleave with the explicit refreshes below.
    wait_until("the background refresh", || !h.daemon.balances_refreshing());
    h.daemon.refresh_balances(Some(zeroize::Zeroizing::new([4u8; 64])));
    let b = h.ok("status", None, json!({}))["balances"].clone();
    assert_eq!(b["sol"]["lamports"], "2500000000");
    assert_eq!(b["sol"]["address"], "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4");
    assert_eq!((b["zephyr"]["ZPH"].as_str(), b["zephyr"]["ZYS"].as_str()), (Some("7000"), Some("0")));
    assert_eq!((b["zephyr"]["backend"].as_str(), b["stale"].as_bool()), (Some("mock"), Some(false)));
    assert_eq!(b["errors"], json!({"sol": null, "zephyr": null}));
    // Both sources failing keep the last snapshot, which turns stale.
    *h.engine.sol.lock().unwrap() = Err("solana_rpc_needs_two_operators".into());
    h.zephyr.state.lock().unwrap().fail = Some("wallet_rpc_http_500".into());
    h.daemon.refresh_balances(Some(zeroize::Zeroizing::new([4u8; 64])));
    wait_until("the background refresh", || !h.daemon.balances_refreshing());
    h.clock.advance(crate::daemon::BALANCE_STALE_MS);
    let b = h.ok("status", None, json!({}))["balances"].clone();
    assert_eq!((b["sol"]["lamports"].as_str(), b["stale"].as_bool()), (Some("2500000000"), Some(true)));
    assert_eq!(b["errors"]["zephyr"], "wallet_rpc_http_500");
}

#[test]
fn telemetry_and_market_fail_closed_without_configuration() {
    let h = harness();
    let e = h.err("telemetry.nodes", None, json!({}));
    assert_eq!((e["code"].as_str(), e["detail"]["reason"].as_str()), (Some("E_NODES_DIVERGED"), Some("unconfigured")));
    assert_eq!(h.err("maker.market", None, json!({}))["detail"]["reason"], "no_default_maker");
    assert_eq!(h.code("maker.market", None, json!({"maker_id": "nope"})), "E_PARAMS");
    assert_eq!(h.code("maker.market", None, json!({"asset": ""})), "E_PARAMS");
    assert_eq!(h.code("telemetry.nodes", None, json!({"x": 1})), "E_PARAMS");
    h.tor.report(RawStatus::Blocked);
    assert_eq!(h.code("telemetry.nodes", None, json!({})), "E_TOR_DOWN");
    let m = h.ok("hello", None, json!({}))["methods"].clone();
    for want in ["telemetry.nodes", "maker.market", "receipt.verify"] {
        assert!(m.as_array().unwrap().iter().any(|x| x == want), "{want}");
    }
    assert_eq!(h.ok("hello", None, json!({}))["profile"]["frozen_alt"], crate::profile::FROZEN_ALT);
}

#[test]
fn unfinished_swaps_are_resumed_from_disk_at_start() {
    let h = harness();
    let summary =
        json!({"pair": "zephyr:ZPH", "created_at_ms": T0, "firm_quote_id": "a0".repeat(16), "maker_id": MAKER});
    h.engine.pending.lock().unwrap().push(crate::executor::SwapJob {
        intent_id: "ee".repeat(16),
        summary,
        summary_digest: "dd".repeat(32),
        quote: Value::Null,
        resume_swap_id: Some("ab".repeat(32)),
    });
    assert_eq!(h.daemon.queue_resumed_jobs(), 1);
    let st = h.ok("swap.status", None, json!({"intent_id": "ee".repeat(16)}));
    assert_eq!((st["reason"].as_str(), st["escrow"]["reason"].as_str()), (Some("resumed_from_wal"), Some("resuming")));
    h.daemon.run_queued_jobs();
    let st = h.ok("swap.status", None, json!({"intent_id": "ee".repeat(16)}));
    assert_eq!(st["escrow"]["state"], "Settled");
    assert!(h.ok("receipt.get", None, json!({"swap_id": "ee".repeat(16)}))["receipt"].is_object());
}

// ---------------------------------------------------------------- WP8

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !f() {
        assert!(std::time::Instant::now() < until, "timed out waiting for {what}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn resumed_job(intent: &str, swap: &str) -> crate::executor::SwapJob {
    crate::executor::SwapJob {
        intent_id: intent.into(),
        summary: json!({"intent_id": intent, "pair": "zephyr:ZPH", "created_at_ms": T0,
                        "expires_at_ms": T0 + 120_000, "firm_quote_id": "a0".repeat(16), "maker_id": MAKER}),
        summary_digest: "dd".repeat(32),
        quote: Value::Null,
        resume_swap_id: Some(swap.into()),
    }
}

#[test]
fn restart_with_a_wal_swap_waits_for_tor_and_stays_visible() {
    // A restart: Tor is still bootstrapping (as arti is for seconds) when
    // the executor finds an unfinished swap on disk.
    let h = harness();
    h.tor.report(RawStatus::Bootstrapping);
    *h.engine.net.lock().unwrap() = Some(h.daemon.net().clone());
    h.daemon.set_resume_backoff(std::time::Duration::from_millis(20), std::time::Duration::from_millis(80));
    let intent = "ee".repeat(16);
    h.engine.pending.lock().unwrap().push(resumed_job(&intent, &"ab".repeat(32)));
    let workers = h.daemon.spawn_executor().unwrap();
    assert_eq!(workers.len(), crate::daemon::EXECUTOR_WORKERS);

    // It waits for Tor: not aborted with E_TOR_DOWN, never started.
    wait_until("waiting_for_tor", || h.daemon.escrow_view(&intent).is_some_and(|v| v.reason == "waiting_for_tor"));
    std::thread::sleep(std::time::Duration::from_millis(100));
    let v = h.daemon.escrow_view(&intent).unwrap();
    assert_eq!((v.phase, v.error_code), (Phase::Waiting, None), "a live WAL swap is never failed for Tor");
    assert_eq!((h.engine.run_count(), h.engine.tor_refusals.load(Ordering::SeqCst)), (0, 0));

    // Visible meanwhile, in swap.status (with the code recomputed from its
    // confirmed digest) and in status.active_swaps.
    let st = h.ok("swap.status", None, json!({"intent_id": intent}));
    assert_eq!((st["state"].as_str(), st["reason"].as_str()), (Some("confirmed"), Some("resumed_from_wal")));
    let want_code = crate::intent::confirm_code(&[0xdd; 32]);
    assert_eq!(st["confirm_code"].as_str(), Some(want_code.as_str()));
    assert_eq!(st["escrow"]["reason"], "waiting_for_tor");
    let active = h.ok("status", None, json!({}))["active_swaps"].clone();
    assert!(active.as_array().unwrap().iter().any(|s| s["intent_id"] == intent.as_str() && s["state"] == "confirmed"));

    // Tor becomes READY: the swap resumes and finishes cleanly.
    h.tor.report(RawStatus::Ready);
    wait_until("the resumed swap to finish", || h.daemon.escrow_view(&intent).is_some_and(|v| v.phase == Phase::Done));
    let v = h.daemon.escrow_view(&intent).unwrap();
    assert_eq!((v.state, v.receipt, v.error_code), (Some(EscrowState::Settled), true, None));
    assert_eq!(h.engine.run_count(), 1);
    let st = h.ok("swap.status", None, json!({"intent_id": intent}));
    assert_eq!(st["escrow"]["state"], "Settled");
    h.daemon.shutdown();
}

#[test]
fn tor_dropping_while_a_wal_swap_resumes_is_retried_not_failed() {
    let h = harness();
    h.daemon.set_resume_backoff(std::time::Duration::from_millis(5), std::time::Duration::from_millis(20));
    let intent = "e1".repeat(16);
    h.engine.pending.lock().unwrap().push(resumed_job(&intent, &"ab".repeat(32)));
    // Tor is READY at the gate, but the first three attempts meet E_TOR_DOWN.
    h.engine.tor_failures.store(3, Ordering::SeqCst);
    assert_eq!(h.daemon.queue_resumed_jobs(), 1);
    assert_eq!(h.daemon.run_queued_jobs(), 1);
    assert_eq!(h.engine.tor_refusals.load(Ordering::SeqCst), 3);
    let v = h.daemon.escrow_view(&intent).unwrap();
    assert_eq!((v.phase, v.state, v.error_code), (Phase::Done, Some(EscrowState::Settled), None));
    // A new (never negotiated) swap that meets E_TOR_DOWN fails at once: it
    // has no WAL and nothing on chain.
    let h2 = harness();
    let id = confirm_one(&h2);
    h2.engine.tor_failures.store(1, Ordering::SeqCst);
    h2.daemon.run_queued_jobs();
    assert_eq!(h2.daemon.escrow_view(&id).unwrap().error_code, Some("E_TOR_DOWN"));
}

#[test]
fn a_stalled_swap_does_not_starve_the_others() {
    let h = harness();
    let stalled = "51".repeat(16);
    let other = "52".repeat(16);
    *h.engine.stall.lock().unwrap() = Some(stalled.clone());
    h.engine
        .pending
        .lock()
        .unwrap()
        .extend([resumed_job(&stalled, &"ab".repeat(32)), resumed_job(&other, &"cd".repeat(32))]);
    let _w = h.daemon.spawn_executor().unwrap();
    // The second swap finishes while the first one is stuck.
    wait_until("the second swap", || h.daemon.escrow_view(&other).is_some_and(|v| v.phase == Phase::Done));
    assert_eq!(h.engine.finished.lock().unwrap().clone(), vec![other.clone()]);
    assert!(h.daemon.escrow_view(&stalled).is_some_and(|v| v.phase != Phase::Done));
    assert_eq!(h.daemon.running_jobs(), 1);
    // The same swap is never run twice at once: a duplicate job waits.
    h.engine.pending.lock().unwrap().push(resumed_job(&stalled, &"ab".repeat(32)));
    h.daemon.queue_resumed_jobs();
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!((h.daemon.running_jobs(), h.daemon.queued_jobs()), (1, 1));
    h.engine.release_stall();
    wait_until("the stalled swap", || h.engine.finished.lock().unwrap().len() == 3);
    h.daemon.shutdown();
}

#[test]
fn prepare_refuses_nodes_one_block_apart_on_different_forks() {
    let h = harness();
    h.nodes.set(NodeObs { height: 1_000, top_hash: [0x11; 32] }, NodeObs { height: 1_001, top_hash: [0x33; 32] });
    h.nodes.set_hash(crate::nodes::NodeId::A, 999, [0x11; 32]);
    h.nodes.set_hash(crate::nodes::NodeId::B, 999, [0x22; 32]);
    let e = h.err("swap.prepare", Some(&idem(1)), prepare_params());
    assert_eq!(
        (e["code"].as_str(), e["detail"]["reason"].as_str()),
        (Some("E_NODES_DIVERGED"), Some("common_hash_mismatch"))
    );
    // Same chain one block apart: accepted.
    h.nodes.set_hash(crate::nodes::NodeId::B, 999, [0x11; 32]);
    h.prepare(2);
}

#[test]
fn a_mismatched_code_cancels_with_e_confirm_mismatch() {
    let h = harness();
    let p = h.prepare(1);
    let id = p["intent_id"].as_str().unwrap().to_owned();
    let out = confirmer::drain(&h.daemon, &ScriptedConfirmer::with([Verdict::Mismatch]));
    match &out[..] {
        [Outcome::Rejected(e)] => assert_eq!(e.code, ErrorCode::ConfirmMismatch),
        other => panic!("{other:?}"),
    }
    assert_eq!(h.state_of(&id), IntentState::Cancelled);
    assert_eq!(h.ok("swap.status", None, json!({"intent_id": id}))["reason"], "confirm_mismatch");
    assert_eq!(h.daemon.queued_jobs(), 0);
}

#[cfg(unix)]
#[test]
fn receipts_survive_a_restart_with_their_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let receipts = dir.path().join("receipts");
    crate::paths::ensure_private_dir(&receipts).unwrap();
    let mk = |engine: ScriptedEngine| {
        let clock = Arc::new(ManualClock::new(T0));
        let tor = Arc::new(MockTor::default());
        let net = NetMonitor::new(Some(tor.clone()), clock.clone());
        let keys = UnlockedKeys::from_parts([3u8; 32], [4u8; 64]);
        let d = Daemon::new(Deps {
            policy: policy(),
            clock: clock.clone(),
            net: net.clone(),
            quotes: Arc::new(GatedQuotes::new(net.clone(), sample_quote(T0))),
            nodes: Arc::new(FixedNodes::agreeing(1_000)),
            device_pubkey: Some(keys.device_pubkey()),
            confirmer: "scripted",
            telemetry: None,
            engine: Some(Arc::new(engine)),
            zephyr: None,
            receipts_dir: Some(receipts.clone()),
        });
        d.unlock(keys);
        net.start();
        tor.report(RawStatus::Ready);
        d
    };
    let d = mk(ScriptedEngine::completing());
    let (tx, _rx) = sync_channel(64);
    let ctx = ConnCtx { id: 1, peer_pid: None, outbox: tx, close: Arc::new(|| {}) };
    let call = |d: &Daemon, req: Value| d.handle_payload(&ctx, &serde_json::to_vec(&req).unwrap()).unwrap();
    let p =
        call(&d, json!({"v":1,"id":1,"method":"swap.prepare","idem":idem(1),"params":prepare_params()}))["ok"].clone();
    let id = p["intent_id"].as_str().unwrap().to_owned();
    confirmer::drain(
        &d,
        &ScriptedConfirmer::with([Verdict::Approve { code: p["confirm_code"].as_str().unwrap().into() }]),
    );
    d.run_queued_jobs();
    let before = call(&d, json!({"v":1,"id":2,"method":"receipt.get","params":{"swap_id": id}}))["ok"].clone();
    assert_eq!(before["receipt"]["outcome"], "completed");
    {
        use std::os::unix::fs::PermissionsExt;
        let f = receipts.join(format!("{}.json", "ab".repeat(32)));
        assert_eq!(std::fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600);
    }
    drop(d);
    // A restarted walletd serves the same receipts, by swap id and intent id.
    let d2 = mk(ScriptedEngine::completing());
    let by_intent = call(&d2, json!({"v":1,"id":3,"method":"receipt.get","params":{"swap_id": id}}))["ok"].clone();
    let by_swap =
        call(&d2, json!({"v":1,"id":4,"method":"receipt.get","params":{"swap_id": "ab".repeat(32)}}))["ok"].clone();
    assert_eq!((&by_intent, &by_swap), (&before, &before));
    let pk = call(&d2, json!({"v":1,"id":5,"method":"hello"}))["ok"]["device_pubkey"].clone();
    let v =
        call(&d2, json!({"v":1,"id":6,"method":"receipt.verify","params":{"receipt": by_swap, "pubkey": pk}}))["ok"]
            .clone();
    assert_eq!((v["valid"].as_bool(), v["outcome"].as_str()), (Some(true), Some("completed")));
}

// ---------------------------------------------------------------- WP8 re-audit

#[test]
fn an_in_session_swap_meeting_tor_down_after_its_wal_resumes_not_fails() {
    let h = harness();
    h.daemon.set_resume_backoff(std::time::Duration::from_millis(10), std::time::Duration::from_millis(40));
    let id = confirm_one(&h);
    // Tor drops right after negotiation: the WAL and sidecar exist.
    h.engine.tor_failures_after_negotiate.store(1, Ordering::SeqCst);
    h.tor.report(RawStatus::Blocked);
    let tor = h.tor.clone();
    let recover = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(150));
        tor.report(RawStatus::Bootstrapping);
        tor.report(RawStatus::Ready);
    });
    assert_eq!(h.daemon.run_queued_jobs(), 1);
    recover.join().unwrap();
    let v = h.daemon.escrow_view(&id).unwrap();
    assert_eq!((v.phase, v.state, v.error_code), (Phase::Done, Some(EscrowState::Settled), None));
    // The retry resumed the negotiated swap from its WAL, never renegotiated.
    assert_eq!(h.engine.resume_ids.lock().unwrap().clone(), vec![None, Some("ab".repeat(32))]);
    assert!(h.ok("receipt.get", None, json!({"swap_id": id}))["receipt"].is_object());
}

#[test]
fn many_workers_take_every_job_and_shut_down_cleanly() {
    let h = harness();
    let workers = h.daemon.spawn_workers(crate::daemon::EXECUTOR_WORKERS).unwrap();
    // Jobs arrive in bursts and one at a time, while workers wake and sleep.
    let ids: Vec<String> = (0..24u32).map(|i| format!("{i:032x}")).collect();
    for (n, chunk) in ids.chunks(5).enumerate() {
        h.engine.pending.lock().unwrap().extend(chunk.iter().map(|i| resumed_job(i, &"ab".repeat(32))));
        h.daemon.queue_resumed_jobs();
        if n % 2 == 0 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    wait_until("every job", || h.engine.finished.lock().unwrap().len() == ids.len());
    let mut done = h.engine.finished.lock().unwrap().clone();
    done.sort();
    assert_eq!(done, ids);
    // A worker leaves the running set only after the engine call returned,
    // so the last finishes may still be on their way out here.
    wait_until("workers idle", || (h.daemon.queued_jobs(), h.daemon.running_jobs()) == (0, 0));
    assert_eq!((h.daemon.queued_jobs(), h.daemon.running_jobs()), (0, 0));
    // Shutdown reaches every idle worker: all of them exit.
    h.daemon.shutdown();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for w in workers {
            let _ = w.join();
        }
        let _ = tx.send(());
    });
    assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(), "a worker did not exit at shutdown");
}
