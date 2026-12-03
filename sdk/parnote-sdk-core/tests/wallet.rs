// SPDX-License-Identifier: MIT OR Apache-2.0
//! `CryptoNoteChainWallet` and the reorg-safe lock predicate
//! (`ESCROW_ED25519.md` Section 10.2, KS2 Finding 8): fail-closed daemon
//! facts, exact asset tag, `unlock_time == 0`, `subaddr_index == (0, 0)`,
//! `outputs_to_split_in_tx == 1`, unique `vout` match, non-panicking
//! `tx_extra`, canonical varints, the adversarial `0x04[i]`-only key case,
//! and the `wallet2`-backed implementation over a scripted daemon.

mod common;

use std::cell::RefCell;

use common::TestRng;
use curve25519_dalek::scalar::Scalar;
use parnote_sdk_core::{
    crypto::ed25519::mul_base,
    platform::{HttpResponse, HttpTransport, TransportError, block_on},
    wallet::{
        CryptoNoteChainWallet, LockCheckRequest, LockVerdict, SplitAddress, SweepRequest,
        cryptonote::{StdAddress, ZEPHYR_STD_PREFIX, parse_tx_extra, read_varint, write_varint},
        lock::{OutputFacts, collect_facts, failures, verdict},
        wallet2::{Wallet2, Wallet2Config},
    },
};
use rand_core::RngCore;
use serde_json::{Value, json};

fn qualifying() -> OutputFacts {
    OutputFacts {
        tx_hash: "aa".into(),
        output_key: "kk".into(),
        amount: Some(5_000),
        wallet_asset_type: Some("ZPH".into()),
        wallet_subaddr_index: Some((0, 0)),
        wallet_frozen: Some(false),
        wallet_unlocked: Some(true),
        daemon_in_pool: Some(false),
        daemon_double_spend_seen: Some(false),
        daemon_block_height: Some(482_032),
        daemon_confirmations: Some(15),
        unlock_time: Some(0),
        wire_key_matches: 1,
        wire_asset_type: Some("ZPH".into()),
        outputs_to_split_in_tx: 1,
        extra_ok: true,
    }
}

#[test]
fn predicate_rejects_each_condition_and_fails_closed() {
    assert!(failures(&qualifying(), "ZPH", 5_000, 15).is_empty());
    type Mutate = fn(&mut OutputFacts);
    let cases: Vec<(&str, Mutate)> = vec![
        ("in_pool missing", |f| f.daemon_in_pool = None),
        ("in mempool", |f| f.daemon_in_pool = Some(true)),
        ("double_spend_seen missing", |f| f.daemon_double_spend_seen = None),
        ("double spend", |f| f.daemon_double_spend_seen = Some(true)),
        ("block_height missing", |f| f.daemon_block_height = None),
        ("block_height 0", |f| f.daemon_block_height = Some(0)),
        ("confirmations missing", |f| f.daemon_confirmations = None),
        ("confirmations short", |f| f.daemon_confirmations = Some(14)),
        ("unlock_time missing", |f| f.unlock_time = None),
        ("unlock_time set", |f| f.unlock_time = Some(1)),
        ("no vout match", |f| f.wire_key_matches = 0),
        ("two vout matches", |f| f.wire_key_matches = 2),
        ("wire asset lowercase", |f| f.wire_asset_type = Some("zph".into())),
        ("wire asset ZSD", |f| f.wire_asset_type = Some("ZSD".into())),
        ("wire asset padded", |f| f.wire_asset_type = Some("ZPH ".into())),
        ("wallet asset missing", |f| f.wallet_asset_type = None),
        ("amount short", |f| f.amount = Some(4_999)),
        ("amount missing", |f| f.amount = None),
        ("subaddress (0, 1)", |f| f.wallet_subaddr_index = Some((0, 1))),
        ("subaddress missing", |f| f.wallet_subaddr_index = None),
        ("frozen", |f| f.wallet_frozen = Some(true)),
        ("frozen unknown", |f| f.wallet_frozen = None),
        ("wallet locked", |f| f.wallet_unlocked = Some(false)),
        ("split outputs 2", |f| f.outputs_to_split_in_tx = 2),
        ("bad tx_extra", |f| f.extra_ok = false),
    ];
    for (label, m) in cases {
        let mut f = qualifying();
        m(&mut f);
        assert!(!failures(&f, "ZPH", 5_000, 15).is_empty(), "{label} must reject");
        assert!(!matches!(verdict(&[f], "ZPH", 5_000, 15, None), LockVerdict::Confirmed { .. }), "{label}");
    }
}

/// KS2 Neg-7: after `pop_blocks(10)` the reused view wallet still reports the
/// output confirmed and unlocked, while the daemon reports `in_pool: true`
/// with no `block_height`. The verdict follows the daemon.
#[test]
fn reorg_follows_the_daemon_not_the_stale_wallet() {
    let key = "11".repeat(32);
    let incoming = vec![
        json!({"tx_hash": "t1", "pubkey": key, "amount": 5_000u64, "asset_type": "ZPH", "subaddr_index": {"major": 0, "minor": 0}, "frozen": false, "unlocked": true, "block_height": 482_022, "spent": false}),
    ];
    let as_json = json!({"unlock_time": 0, "vout": [{"target": {"tagged_key": {"key": key, "asset_type": "ZPH", "view_tag": "00"}}}], "extra": [1, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]}).to_string();
    let reorged = vec![json!({"tx_hash": "t1", "as_json": as_json, "in_pool": true, "double_spend_seen": false})];
    let facts = collect_facts(&incoming, &reorged).unwrap();
    assert!(matches!(verdict(&facts, "ZPH", 5_000, 10, None), LockVerdict::Pending { .. }), "mempool after the reorg");
    let mined = vec![
        json!({"tx_hash": "t1", "as_json": as_json, "in_pool": false, "double_spend_seen": false, "block_height": 482_032, "confirmations": 10}),
    ];
    let facts = collect_facts(&incoming, &mined).unwrap();
    assert!(matches!(verdict(&facts, "ZPH", 5_000, 10, None), LockVerdict::Confirmed { .. }));
    // A missing daemon entry fails closed.
    let facts = collect_facts(&incoming, &[]).unwrap();
    assert!(matches!(verdict(&facts, "ZPH", 5_000, 10, None), LockVerdict::Rejected { .. }));
    // A bound (tx_hash, key) of a previous swap does not match a new output.
    let bound = ("other".to_string(), key.clone());
    assert_eq!(
        verdict(&collect_facts(&incoming, &mined).unwrap(), "ZPH", 5_000, 10, Some(&bound)),
        LockVerdict::NotFound
    );
}

#[test]
fn varints_are_canonical_and_never_panic() {
    for v in [0u64, 1, 127, 128, 300, 1 << 35, u64::MAX] {
        let mut b = Vec::new();
        write_varint(&mut b, v);
        assert_eq!(read_varint(&b), Some((v, b.len())));
    }
    assert_eq!(read_varint(&[0x80, 0x00]), None, "overlong zero");
    assert_eq!(read_varint(&[0xff, 0x00]), None, "overlong final zero");
    assert_eq!(read_varint(&[0xff; 9].iter().copied().chain([0x02]).collect::<Vec<u8>>()), None, "10th byte overflow");
    assert_eq!(read_varint(&[0x80; 12]), None, "unterminated");
    assert_eq!(read_varint(&[]), None);
}

#[test]
fn tx_extra_is_bounds_checked_and_reports_hidden_keys() {
    let k1 = [1u8; 32];
    let (k2, k3) = ([2u8; 32], [3u8; 32]);
    // Adversarial case: the split output's real ephemeral key appears only as
    // 0x04[1], next to a dummy 0x01 key.
    let mut extra = vec![0x01];
    extra.extend_from_slice(&k1);
    extra.extend_from_slice(&[0x04, 0x02]);
    extra.extend_from_slice(&k2);
    extra.extend_from_slice(&k3);
    let p = parse_tx_extra(&extra).unwrap();
    assert_eq!(p.tx_pubkeys, vec![k1]);
    assert_eq!(p.additional_pubkeys, vec![k2, k3], "the 0x04[i]-only key is surfaced");
    // Padding followed by a hidden tag is flagged.
    let mut pad = vec![0x00, 0x00, 0x00, 0x01];
    pad.extend_from_slice(&k1);
    assert!(parse_tx_extra(&pad).unwrap().padding_followed_by_data);
    // Malformed inputs are errors, never panics.
    for bad in [
        vec![0x01, 1, 2],
        vec![0x04, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        vec![0x04, 0x02, 0x00],
        vec![0x02, 0x80, 0x00],
        vec![0x02, 0xff, 0x03],
        vec![0x09],
    ] {
        assert!(parse_tx_extra(&bad).is_err(), "{bad:?}");
    }
    let mut rng = TestRng::new("tx_extra-fuzz");
    for n in 0..20_000 {
        let mut b = vec![0u8; n % 97];
        rng.fill_bytes(&mut b);
        if !b.is_empty() {
            b[0] = [0x00, 0x01, 0x02, 0x04, b[0]][n % 5];
        }
        let _ = parse_tx_extra(&b);
    }
}

fn split() -> (Scalar, Scalar, SplitAddress) {
    let s = Scalar::from_bytes_mod_order([0x21; 32]);
    let v = Scalar::from_bytes_mod_order([0x42; 32]);
    let a = SplitAddress::new(mul_base(&s), &v).unwrap();
    (s, v, a)
}

#[test]
fn split_address_checks_before_generate_from_keys() {
    let (s, v, a) = split();
    let d = StdAddress::decode(&a.address).unwrap();
    assert_eq!(d.prefix, ZEPHYR_STD_PREFIX);
    assert!(a.address.starts_with("ZEPHYR"));
    a.check(&v, Some(&s)).unwrap();
    assert!(a.check(&(v + Scalar::ONE), None).is_err(), "v * G != V");
    assert!(a.check(&v, Some(&(s + Scalar::ONE))).is_err(), "s * G != S");
    let mut other = a.clone();
    other.address = StdAddress { prefix: ZEPHYR_STD_PREFIX + 1, spend: a.spend, view: a.view }.encode();
    assert!(other.check(&v, None).is_err(), "prefix");
    let mut chars: Vec<char> = a.address.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '1' { '2' } else { '1' };
    assert!(StdAddress::decode(&chars.into_iter().collect::<String>()).is_err(), "checksum");
}

/// Scripted daemon + wallet-rpc.
#[derive(Default)]
struct Daemon {
    log: RefCell<Vec<String>>,
    in_pool: bool,
    /// What `get_address` of the open ephemeral wallet answers (`None`: the split address).
    open_address: RefCell<Option<String>>,
    split_address: String,
    /// `get_transactions` status / untrusted flags.
    status: Option<&'static str>,
    untrusted: bool,
    /// Extra incoming transfers (distinct transactions paying the split address).
    extra_incoming: Vec<Value>,
    /// Mempool entries of the view wallet and their daemon copies.
    pool: Vec<Value>,
    pool_txs: Vec<Value>,
    /// Ephemeral wallet filenames and passwords seen.
    names: RefCell<Vec<(String, String)>>,
    /// Yield once per call (to interleave concurrent futures).
    yield_once: bool,
}

struct YieldOnce(bool);

impl std::future::Future for YieldOnce {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if self.0 {
            std::task::Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    }
}

impl HttpTransport for &Daemon {
    async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        if self.yield_once {
            YieldOnce(false).await;
        }
        let v: Value = serde_json::from_slice(body).unwrap();
        let method = v["method"].as_str().unwrap_or(url.rsplit('/').next().unwrap()).to_string();
        self.log.borrow_mut().push(method.clone());
        let key = "33".repeat(32);
        let result = match method.as_str() {
            "generate_from_keys" => {
                self.names.borrow_mut().push((
                    v["params"]["filename"].as_str().unwrap().into(),
                    v["params"]["password"].as_str().unwrap().into(),
                ));
                json!({})
            }
            "refresh" | "close_wallet" => json!({}),
            "get_address" => {
                json!({"address": self.open_address.borrow().clone().unwrap_or(self.split_address.clone())})
            }
            "incoming_transfers" => {
                let mut t = vec![
                    json!({"tx_hash": "lock", "pubkey": key, "amount": 7_000u64, "asset_type": "ZPH", "subaddr_index": {"major": 0, "minor": 0}, "frozen": false, "unlocked": true}),
                ];
                t.extend(self.extra_incoming.iter().cloned());
                json!({"transfers": t})
            }
            "get_transfers" => json!({"pool": self.pool}),
            "get_transactions" => {
                let as_json = json!({"unlock_time": 0, "vout": [{"target": {"tagged_key": {"key": key, "asset_type": "ZPH"}}}], "extra": [0]}).to_string();
                let mut e =
                    json!({"tx_hash": "lock", "as_json": as_json, "in_pool": self.in_pool, "double_spend_seen": false});
                if !self.in_pool {
                    e["block_height"] = json!(600_100);
                    e["confirmations"] = json!(30);
                }
                let mut txs = vec![e];
                for x in &self.extra_incoming {
                    let mut c = txs[0].clone();
                    c["tx_hash"] = x["tx_hash"].clone();
                    txs.push(c);
                }
                txs.extend(self.pool_txs.iter().cloned());
                return Ok(HttpResponse {
                    status: 200,
                    retry_after_s: None,
                    body: serde_json::to_vec(
                        &json!({"txs": txs, "status": self.status.unwrap_or("OK"), "untrusted": self.untrusted}),
                    )
                    .unwrap(),
                });
            }
            "get_info" => {
                json!({"height": 600_120, "synchronized": true, "busy_syncing": false, "offline": false, "status": "OK"})
            }
            other => panic!("unexpected {other}"),
        };
        Ok(HttpResponse {
            status: 200,
            retry_after_s: None,
            body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": result})).unwrap(),
        })
    }
}

fn cfg() -> Wallet2Config {
    Wallet2Config {
        daemon_url: "http://d".into(),
        second_daemon_url: None,
        wallet_rpc_url: "http://w".into(),
        ephemeral_wallet_rpc_url: "http://e".into(),
        asset_type: "ZPH".into(),
    }
}

fn daemon(in_pool: bool, a: &SplitAddress) -> Daemon {
    Daemon { in_pool, split_address: a.address.clone(), ..Default::default() }
}

fn req_for(a: &SplitAddress, v: Scalar) -> LockCheckRequest {
    LockCheckRequest {
        split: a.clone(),
        view_key: v,
        asset_type: "ZPH".into(),
        target_amount: 7_000,
        target_min_conf: 30,
        zeph_height_hint: 600_090,
        bound: None,
    }
}

#[test]
fn wallet2_check_lock_output_uses_daemon_facts_and_closes_the_wallet() {
    let (_, v, a) = split();
    for (in_pool, confirmed) in [(false, true), (true, false)] {
        let d = daemon(in_pool, &a);
        let w = Wallet2::new(&d, cfg(), &mut TestRng::new("w2"));
        let verdict = block_on(w.check_lock_output(&req_for(&a, v))).unwrap();
        assert_eq!(matches!(verdict, LockVerdict::Confirmed { .. }), confirmed, "{verdict:?}");
        let log = d.log.borrow().clone();
        assert_eq!(log.first().map(String::as_str), Some("generate_from_keys"));
        assert!(log.contains(&"get_transactions".to_string()), "daemon facts queried");
        assert_eq!(log.iter().filter(|m| *m == "get_address").count(), 2, "identity checked before and after");
        assert_eq!(log.last().map(String::as_str), Some("close_wallet"), "ephemeral wallet always closed");
        assert_eq!(block_on(w.get_chain_tip()).unwrap(), 600_120);
        assert!(!block_on(w.is_chain_paused()).unwrap());
    }
    // A view key that does not match the address is refused before any RPC.
    let d = daemon(false, &a);
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("w2"));
    let mut bad = req_for(&a, v + Scalar::ONE);
    bad.target_amount = 1;
    assert!(block_on(w.check_lock_output(&bad)).is_err());
    let req = SweepRequest {
        split: a,
        spend_key: Scalar::from_bytes_mod_order([0x22; 32]),
        view_key: v,
        asset_type: "ZPH".into(),
        restore_height: 1,
        destination: "x".into(),
    };
    assert!(block_on(w.sweep_split_output(&req)).is_err(), "s * G != S refused");
    assert!(d.log.borrow().is_empty(), "no generate_from_keys before the key checks");
}

/// C-P1-6 / F-P1-04: another wallet answering (concurrent use of the shared
/// wallet-rpc) is detected; untrusted or non-OK daemon answers fail closed;
/// ephemeral wallets get random names and passwords that never repeat
/// across restarts.
#[test]
fn wallet2_identity_trust_and_unique_names() {
    let (_, v, a) = split();
    let d = daemon(false, &a);
    *d.open_address.borrow_mut() = Some("ZEPHYRsomeoneelse".into());
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("id"));
    assert!(block_on(w.check_lock_output(&req_for(&a, v))).is_err(), "wrong open wallet detected");
    assert_eq!(d.log.borrow().last().map(String::as_str), Some("close_wallet"));
    for (status, untrusted) in [(Some("BUSY"), false), (None, true)] {
        let d = Daemon { status, untrusted, ..daemon(false, &a) };
        let w = Wallet2::new(&d, cfg(), &mut TestRng::new("trust"));
        assert!(block_on(w.check_lock_output(&req_for(&a, v))).is_err(), "status {status:?} untrusted {untrusted}");
    }
    // Two "processes" (fresh Wallet2 values, as after a restart) never reuse a name.
    let d = daemon(false, &a);
    for seed in ["boot-1", "boot-2"] {
        let w = Wallet2::new(&d, cfg(), &mut TestRng::new(seed));
        block_on(w.check_lock_output(&req_for(&a, v))).unwrap();
        block_on(w.check_lock_output(&req_for(&a, v))).unwrap();
    }
    let names = d.names.borrow().clone();
    let set: std::collections::BTreeSet<_> = names.iter().map(|n| n.0.clone()).collect();
    assert_eq!(set.len(), names.len(), "unique ephemeral wallet names: {names:?}");
    assert!(names.iter().all(|(n, p)| n.len() >= 32 + 13 && p.len() == 32), "128-bit names, random passwords");
}

/// F-P1-04: concurrent checks on one Wallet2 are serialized open-to-close.
#[test]
fn wallet2_serializes_concurrent_ephemeral_sessions() {
    let (_, v, a) = split();
    let d = Daemon { yield_once: true, ..daemon(false, &a) };
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("mutex"));
    let (r1, r2) = (req_for(&a, v), req_for(&a, v));
    let mut f1 = std::pin::pin!(w.check_lock_output(&r1));
    let mut f2 = std::pin::pin!(w.check_lock_output(&r2));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let (mut d1, mut d2) = (None, None);
    for _ in 0..10_000 {
        if d1.is_none()
            && let std::task::Poll::Ready(r) = f1.as_mut().poll(&mut cx)
        {
            d1 = Some(r);
        }
        if d2.is_none()
            && let std::task::Poll::Ready(r) = f2.as_mut().poll(&mut cx)
        {
            d2 = Some(r);
        }
        if d1.is_some() && d2.is_some() {
            break;
        }
    }
    assert!(d1.unwrap().is_ok() && d2.unwrap().is_ok());
    // generate_from_keys / close_wallet strictly alternate: no interleaved sessions.
    let opens: Vec<String> =
        d.log.borrow().iter().filter(|m| *m == "generate_from_keys" || *m == "close_wallet").cloned().collect();
    assert_eq!(opens, vec!["generate_from_keys", "close_wallet", "generate_from_keys", "close_wallet"]);
}

/// C-P1-6 / F-P2-16: a mempool entry with `unlock_time != 0` (or a padded
/// extra) is never a visible lock; a pending real lock stays visible even
/// when a mined dust output makes the verdict `Rejected`.
#[test]
fn wallet2_mempool_entries_are_validated_by_the_daemon() {
    let (_, v, a) = split();
    let pool_entry = |txid: &str| json!({"txid": txid, "amount": 7_000u64, "asset_type": "ZPH", "subaddr_index": {"major": 0, "minor": 0}, "double_spend_seen": false});
    let pool_tx = |txid: &str, unlock: u64, extra: Vec<u8>| {
        json!({"tx_hash": txid, "in_pool": true, "double_spend_seen": false,
               "as_json": json!({"unlock_time": unlock, "vout": [{"target": {"tagged_key": {"key": "44".repeat(32), "asset_type": "ZPH"}}}], "extra": extra}).to_string()})
    };
    // No mined output: only the mempool lock exists.
    let mk = |unlock: u64, extra: Vec<u8>| Daemon {
        pool: vec![pool_entry("mp")],
        pool_txs: vec![pool_tx("mp", unlock, extra)],
        ..daemon(false, &a)
    };
    // Reuse the scripted daemon but hide the mined lock by binding to another output.
    let mut req = req_for(&a, v);
    req.bound = Some(("nothing".into(), "none".into()));
    let ok = mk(0, vec![0]);
    let w = Wallet2::new(&ok, cfg(), &mut TestRng::new("mp"));
    assert!(matches!(block_on(w.check_lock_output(&req)).unwrap(), LockVerdict::Pending { .. }));
    for (unlock, extra) in [(u64::MAX, vec![0u8]), (0, vec![0u8, 0, 1])] {
        let d = mk(unlock, extra.clone());
        let w = Wallet2::new(&d, cfg(), &mut TestRng::new("mp-bad"));
        assert_eq!(
            block_on(w.check_lock_output(&req)).unwrap(),
            LockVerdict::NotFound,
            "unlock {unlock} extra {extra:?}"
        );
    }
    // A mined dust output (Rejected) plus a pending real lock in the mempool: still visible.
    let mut dust = req_for(&a, v);
    dust.target_amount = 1_000_000;
    let d = Daemon {
        pool: vec![
            json!({"txid": "mp2", "amount": 2_000_000u64, "asset_type": "ZPH", "subaddr_index": {"major": 0, "minor": 0}, "double_spend_seen": false}),
        ],
        pool_txs: vec![pool_tx("mp2", 0, vec![0])],
        ..daemon(false, &a)
    };
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("dust"));
    assert!(matches!(block_on(w.check_lock_output(&dust)).unwrap(), LockVerdict::Pending { .. }), "item 9 input kept");
}

/// F-P1-03 / C-P0-4: two distinct transactions paying the split address are
/// never confirmed (the double-lock signature).
#[test]
fn wallet2_rejects_several_paying_transactions() {
    let (_, v, a) = split();
    let d = Daemon {
        extra_incoming: vec![
            json!({"tx_hash": "lock2", "pubkey": "55".repeat(32), "amount": 7_000u64, "asset_type": "ZPH", "subaddr_index": {"major": 0, "minor": 0}, "frozen": false, "unlocked": true}),
        ],
        ..daemon(false, &a)
    };
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("double"));
    assert!(matches!(block_on(w.check_lock_output(&req_for(&a, v))).unwrap(), LockVerdict::Rejected { .. }));
}

/// Scripted user wallet for the two-phase lock and own-history reconciliation.
struct UserWallet {
    split: String,
    sent: RefCell<bool>,
    log: RefCell<Vec<Value>>,
}

impl HttpTransport for &UserWallet {
    async fn post(&self, _url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        let v: Value = serde_json::from_slice(body).unwrap();
        self.log.borrow_mut().push(v.clone());
        let result = match v["method"].as_str().unwrap() {
            "transfer" => {
                assert_eq!(v["params"]["do_not_relay"], json!(true), "phase 1 never relays");
                assert_eq!(v["params"]["unlock_time"], json!(0));
                json!({"tx_hash": "lockhash", "tx_blob": "beef", "fee": 30})
            }
            "relay_tx" => {
                assert_eq!(v["params"]["hex"], json!("beef"), "the persisted blob is relayed as is");
                *self.sent.borrow_mut() = true;
                json!({"tx_hash": "lockhash"})
            }
            "get_transfers" => {
                if *self.sent.borrow() {
                    json!({"pending": [{"txid": "lockhash", "destinations": [{"address": self.split, "amount": 7_000}]}]})
                } else {
                    json!({"failed": [{"txid": "old", "destinations": [{"address": self.split, "amount": 7_000}]}]})
                }
            }
            m => panic!("unexpected {m}"),
        };
        Ok(HttpResponse {
            status: 200,
            retry_after_s: None,
            body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": result})).unwrap(),
        })
    }
}

/// F-P1-03 / C-P0-4: build without relaying, persist, relay the same blob;
/// the sending wallet's own history reports the transfer (failed ones do not count).
#[test]
fn wallet2_two_phase_lock_and_own_history() {
    use parnote_sdk_core::wallet::OwnOutgoing;
    let (_, _, a) = split();
    let u = UserWallet { split: a.address.clone(), sent: RefCell::new(false), log: RefCell::new(vec![]) };
    let w = Wallet2::new(&u, cfg(), &mut TestRng::new("two-phase"));
    assert_eq!(
        block_on(w.own_outgoing_to_split(&a)).unwrap(),
        OwnOutgoing::NotFound,
        "a failed transfer is not a lock"
    );
    let built = block_on(w.build_split_lock(&a, 7_000)).unwrap().unwrap();
    assert_eq!((built.tx_hash.as_str(), built.blob.as_slice()), ("lockhash", &[0xbe, 0xef][..]));
    assert_eq!(block_on(w.own_outgoing_to_split(&a)).unwrap(), OwnOutgoing::NotFound);
    let r = block_on(w.relay_lock(&built)).unwrap();
    assert_eq!(r.tx_hash, "lockhash");
    assert_eq!(block_on(w.own_outgoing_to_split(&a)).unwrap(), OwnOutgoing::Found { tx_hash: "lockhash".into() });
}

/// Multi-adapter preparation: one wallet per asset tag, selected at run time.
#[test]
fn wallet_selector_routes_by_asset_tag() {
    use parnote_sdk_core::wallet::{AnyWallet, WalletSelector};
    let (_, v, a) = split();
    let d = daemon(false, &a);
    let mut sel = WalletSelector::new();
    sel.insert("zephyr:ZPH", AnyWallet::Wallet2(Wallet2::new(&d, cfg(), &mut TestRng::new("sel")))).unwrap();
    assert!(sel.insert("bitcoin:BTC", AnyWallet::Wallet2(Wallet2::new(&d, cfg(), &mut TestRng::new("x")))).is_err());
    assert!(sel.get("monero:XMR").is_err(), "a disabled asset never gets a wallet");
    let w = sel.get("zephyr:ZPH").unwrap();
    assert!(matches!(block_on(w.check_lock_output(&req_for(&a, v))).unwrap(), LockVerdict::Confirmed { .. }));
}
