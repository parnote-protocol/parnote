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
        wire_amount_ok: None,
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
        ("wire RingCT amount mismatch", |f| f.wire_amount_ok = Some(false)),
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

/// Builds a valid RingCT v2 stealth output key, `tx_extra` (`0x01 || R`), and
/// `ecdhInfo[0].amount` hex for `(split_spend, view_key, amount, vout_index)` so
/// scripted mock daemons satisfy the fail-closed RingCT v2 wire consistency check.
fn make_mock_rct_v2(split: &SplitAddress, v: Scalar, amount: u64, vout_index: usize) -> (String, Vec<u8>, String) {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, edwards::CompressedEdwardsY};
    use parnote_sdk_core::{
        crypto::ed25519::{h_s, keccak256},
        hex,
    };
    let s_pt = CompressedEdwardsY(split.spend).decompress().unwrap();
    let tx_sec = Scalar::from(777u64 + vout_index as u64);
    let tx_pub = mul_base(&tx_sec);
    let r_pt = CompressedEdwardsY(tx_pub).decompress().unwrap();
    let deriv = (r_pt * v).mul_by_cofactor().compress().to_bytes();
    let mut idx_bytes = Vec::new();
    write_varint(&mut idx_bytes, vout_index as u64);
    let hs = h_s(&[&deriv, &idx_bytes]);
    let out_pub = (ED25519_BASEPOINT_TABLE * &hs + s_pt).compress().to_bytes();
    let mask = keccak256(&[b"amount", hs.as_bytes()]);
    let amt_le = amount.to_le_bytes();
    let mut enc = [0u8; 8];
    for i in 0..8 {
        enc[i] = amt_le[i] ^ mask[i];
    }
    let mut extra = vec![0x01u8];
    extra.extend_from_slice(&tx_pub);
    (hex::encode(&out_pub), extra, hex::encode(&enc))
}

/// Scripted daemon + wallet-rpc.
#[derive(Default)]
struct Daemon {
    log: RefCell<Vec<String>>,
    in_pool: bool,
    /// What `get_address` of the open ephemeral wallet answers (`None`: the split address).
    open_address: RefCell<Option<String>>,
    split_address: String,
    /// Precomputed RingCT v2 output key, `tx_extra`, and encrypted `ecdhInfo` amount for 7_000.
    output_key: String,
    tx_extra: Vec<u8>,
    enc_amount_hex: String,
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
    /// `asset_type` of the lock output on the wire and in the view wallet
    /// (`None`: `"ZPH"`); `wire_asset` overrides the wire side only.
    lock_asset: Option<&'static str>,
    wire_asset: Option<&'static str>,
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
        let key = self.output_key.clone();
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
                    json!({"tx_hash": "lock", "pubkey": key, "amount": 7_000u64, "asset_type": self.lock_asset.unwrap_or("ZPH"), "subaddr_index": {"major": 0, "minor": 0}, "frozen": false, "unlocked": true}),
                ];
                t.extend(self.extra_incoming.iter().cloned());
                json!({"transfers": t})
            }
            "get_transfers" => json!({"pool": self.pool}),
            "get_transactions" => {
                let as_json = json!({
                    "unlock_time": 0,
                    "vout": [{"target": {"tagged_key": {"key": key, "asset_type": self.wire_asset.or(self.lock_asset).unwrap_or("ZPH")}}}],
                    "extra": self.tx_extra,
                    "rct_signatures": { "type": 6, "ecdhInfo": [{"amount": self.enc_amount_hex}] }
                })
                .to_string();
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
        ephemeral_wallet_rpc_url: "http://127.0.0.1:18083".into(),
        allow_non_loopback_ephemeral_rpc: false,
        asset_type: "ZPH".into(),
    }
}

fn daemon(in_pool: bool, a: &SplitAddress) -> Daemon {
    let (_, v, _) = split();
    let (output_key, tx_extra, enc_amount_hex) = make_mock_rct_v2(a, v, 7_000, 0);
    Daemon { in_pool, split_address: a.address.clone(), output_key, tx_extra, enc_amount_hex, ..Default::default() }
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
        let w = Wallet2::new(&d, cfg(), &mut TestRng::new("w2")).unwrap();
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
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("w2")).unwrap();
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
/// ephemeral wallets are in-memory (empty filename, `G3-F19`) and get random
/// passwords that never repeat across restarts.
#[test]
fn wallet2_identity_trust_and_unique_names() {
    let (_, v, a) = split();
    let d = daemon(false, &a);
    *d.open_address.borrow_mut() = Some("ZEPHYRsomeoneelse".into());
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("id")).unwrap();
    assert!(block_on(w.check_lock_output(&req_for(&a, v))).is_err(), "wrong open wallet detected");
    assert_eq!(d.log.borrow().last().map(String::as_str), Some("close_wallet"));
    for (status, untrusted) in [(Some("BUSY"), false), (None, true)] {
        let d = Daemon { status, untrusted, ..daemon(false, &a) };
        let w = Wallet2::new(&d, cfg(), &mut TestRng::new("trust")).unwrap();
        assert!(block_on(w.check_lock_output(&req_for(&a, v))).is_err(), "status {status:?} untrusted {untrusted}");
    }
    // Two "processes" (fresh Wallet2 values, as after a restart) never reuse a name.
    let d = daemon(false, &a);
    for seed in ["boot-1", "boot-2"] {
        let w = Wallet2::new(&d, cfg(), &mut TestRng::new(seed)).unwrap();
        block_on(w.check_lock_output(&req_for(&a, v))).unwrap();
        block_on(w.check_lock_output(&req_for(&a, v))).unwrap();
    }
    let names = d.names.borrow().clone();
    assert_eq!(names.len(), 4);
    assert!(names.iter().all(|(n, _)| n.is_empty()), "in-memory ephemeral wallets only: {names:?}");
    let set: std::collections::BTreeSet<_> = names.iter().map(|n| n.1.clone()).collect();
    assert_eq!(set.len(), names.len(), "unique ephemeral wallet passwords");
    assert!(names.iter().all(|(_, p)| p.len() == 32), "random 128-bit passwords");
}

/// `G3-F19`: `zephyr-wallet-rpc` has no delete call, so every named
/// ephemeral wallet stays in `--wallet-dir`. On the live maker a 64 MiB
/// tmpfs filled after about 160 lock checks; every later `generate_from_keys`
/// failed with `file_save_error`, the target view became unavailable and Bob
/// never locked. The mock models a wallet directory that holds 8 wallets
/// (the 0-byte `.keys.new` a failed save leaves also counts) and fails like
/// the live RPC once it is full; 200 lock checks and 50 sweeps must all
/// succeed and must leave the directory empty.
#[test]
fn g3_f19_ephemeral_wallets_never_fill_the_wallet_dir() {
    struct FullDir<'a> {
        inner: &'a Daemon,
        files: RefCell<usize>,
        capacity: usize,
    }
    impl HttpTransport for &FullDir<'_> {
        async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
            let v: Value = serde_json::from_slice(body).unwrap();
            if v["method"] == "generate_from_keys" && !v["params"]["filename"].as_str().unwrap().is_empty() {
                let mut f = self.files.borrow_mut();
                *f += 1;
                if *f > self.capacity {
                    return Ok(HttpResponse {
                        status: 200,
                        retry_after_s: None,
                        body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": v["id"], "error": {"code": -1, "message": "Failed to generate wallet: std::exception"}}))
                            .unwrap(),
                    });
                }
            }
            if v["method"] == "sweep_all" {
                return Ok(HttpResponse {
                    status: 200,
                    retry_after_s: None,
                    body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": v["id"], "result": {"tx_hash_list": ["sw"], "amount_list": [6_900u64], "fee_list": [100u64]}})).unwrap(),
                });
            }
            if v["method"] == "get_balance" {
                return Ok(HttpResponse {
                    status: 200,
                    retry_after_s: None,
                    body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": v["id"], "result": {"balances": [{"asset_type": "ZPH", "balance": 0u64, "unlocked_balance": 0u64}]}})).unwrap(),
                });
            }
            self.inner.post(url, body).await
        }
    }
    let (s, v, a) = split();
    let d = daemon(false, &a);
    let dir = FullDir { inner: &d, files: RefCell::new(0), capacity: 8 };
    let w = Wallet2::new(&dir, cfg(), &mut TestRng::new("g3-f19")).unwrap();
    for i in 0..200 {
        let verdict = block_on(w.check_lock_output(&req_for(&a, v))).unwrap_or_else(|e| panic!("lock check {i}: {e}"));
        assert!(matches!(verdict, LockVerdict::Confirmed { .. }), "lock check {i}: {verdict:?}");
    }
    for i in 0..50 {
        let r = SweepRequest {
            split: a.clone(),
            spend_key: s,
            view_key: v,
            restore_height: 600_000,
            destination: "ZEPHYRdest".into(),
            asset_type: "ZPH".into(),
        };
        block_on(w.sweep_split_output(&r)).unwrap_or_else(|e| panic!("sweep {i}: {e}"));
    }
    assert_eq!(*dir.files.borrow(), 0, "no ephemeral wallet file was ever created");
}

/// F-P1-04: concurrent checks on one Wallet2 are serialized open-to-close.
#[test]
fn wallet2_serializes_concurrent_ephemeral_sessions() {
    let (_, v, a) = split();
    let d = Daemon { yield_once: true, ..daemon(false, &a) };
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("mutex")).unwrap();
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
    let (key_7k, extra_7k, enc_7k) = make_mock_rct_v2(&a, v, 7_000, 0);
    let (key_2m, extra_2m, enc_2m) = make_mock_rct_v2(&a, v, 2_000_000, 0);
    let pool_entry = |txid: &str| json!({"txid": txid, "amount": 7_000u64, "asset_type": "ZPH", "subaddr_index": {"major": 0, "minor": 0}, "double_spend_seen": false});
    let pool_tx = |txid: &str, unlock: u64, key: &str, extra: Vec<u8>, enc: &str| {
        json!({"tx_hash": txid, "in_pool": true, "double_spend_seen": false,
               "as_json": json!({
                   "unlock_time": unlock,
                   "vout": [{"target": {"tagged_key": {"key": key, "asset_type": "ZPH"}}}],
                   "extra": extra,
                   "rct_signatures": { "type": 6, "ecdhInfo": [{"amount": enc}] }
               }).to_string()})
    };
    // No mined output: only the mempool lock exists.
    let mk = |unlock: u64, extra: Vec<u8>| Daemon {
        pool: vec![pool_entry("mp")],
        pool_txs: vec![pool_tx("mp", unlock, &key_7k, extra, &enc_7k)],
        ..daemon(false, &a)
    };
    // Reuse the scripted daemon but hide the mined lock by binding to another output.
    let mut req = req_for(&a, v);
    req.bound = Some(("nothing".into(), "none".into()));
    let ok = mk(0, extra_7k.clone());
    let w = Wallet2::new(&ok, cfg(), &mut TestRng::new("mp")).unwrap();
    assert!(matches!(block_on(w.check_lock_output(&req)).unwrap(), LockVerdict::Pending { .. }));
    let mut padded_extra = vec![0u8, 0];
    padded_extra.extend_from_slice(&extra_7k);
    for (unlock, extra) in [(u64::MAX, extra_7k.clone()), (0, padded_extra)] {
        let d = mk(unlock, extra.clone());
        let w = Wallet2::new(&d, cfg(), &mut TestRng::new("mp-bad")).unwrap();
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
        pool_txs: vec![pool_tx("mp2", 0, &key_2m, extra_2m, &enc_2m)],
        ..daemon(false, &a)
    };
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("dust")).unwrap();
    assert!(matches!(block_on(w.check_lock_output(&dust)).unwrap(), LockVerdict::Pending { .. }), "item 9 input kept");
}

/// F-P1-03 / C-P0-4: two distinct qualifying transactions paying the split
/// address are never confirmed (the double-lock signature).
#[test]
fn wallet2_rejects_several_paying_transactions() {
    let (_, v, a) = split();
    let base_d = daemon(false, &a);
    let d = Daemon {
        extra_incoming: vec![
            json!({"tx_hash": "lock2", "pubkey": base_d.output_key.clone(), "amount": 7_000u64, "asset_type": "ZPH", "subaddr_index": {"major": 0, "minor": 0}, "frozen": false, "unlocked": true}),
        ],
        ..base_d
    };
    let w = Wallet2::new(&d, cfg(), &mut TestRng::new("double")).unwrap();
    assert!(matches!(block_on(w.check_lock_output(&req_for(&a, v))).unwrap(), LockVerdict::Rejected { .. }));
}

/// R2-C-P1-1: 1-piconero dust mined alongside Bob's valid lock MUST be ignored
/// (never flipping a valid `Pending` or `Confirmed` lock to `Rejected`),
/// while two distinct qualifying locks (`>= target_amount`) still reject.
#[test]
fn lock_verdict_ignores_one_unit_dust_griefing() {
    let mut dust = qualifying();
    dust.tx_hash = "00dust".into();
    dust.output_key = "dd".into();
    dust.amount = Some(1);

    let mut real_pending = qualifying();
    real_pending.tx_hash = "bb_real".into();
    real_pending.daemon_confirmations = Some(1);
    real_pending.wallet_unlocked = Some(false);

    // 1-piconero dust + 1-conf real lock -> Pending (never Rejected!).
    assert_eq!(
        verdict(&[dust.clone(), real_pending.clone()], "ZPH", 5_000, 15, None),
        LockVerdict::Pending { tx_hash: "bb_real".into(), confirmations: 1 }
    );
    // 1-piconero dust + 15-conf real lock -> Confirmed!
    let mut real_conf = qualifying();
    real_conf.tx_hash = "bb_real".into();
    assert_eq!(
        verdict(&[dust.clone(), real_conf.clone()], "ZPH", 5_000, 15, None),
        LockVerdict::Confirmed { tx_hash: "bb_real".into(), output_key: "kk".into(), amount: 5_000 }
    );
    // Wrong-asset / bad-extra junk + valid lock -> Confirmed!
    let mut junk_asset = qualifying();
    junk_asset.tx_hash = "00zsd".into();
    junk_asset.wire_asset_type = Some("ZSD".into());
    junk_asset.wallet_asset_type = Some("ZSD".into());
    assert!(matches!(verdict(&[junk_asset, real_conf.clone()], "ZPH", 5_000, 15, None), LockVerdict::Confirmed { .. }));
    // Only dust (zero qualifying locks) -> Rejected.
    assert!(matches!(verdict(&[dust], "ZPH", 5_000, 15, None), LockVerdict::Rejected { .. }));
    // Two distinct qualifying locks -> Rejected (double-lock protection).
    let mut second_real = qualifying();
    second_real.tx_hash = "cc_second".into();
    assert!(matches!(verdict(&[real_conf, second_real], "ZPH", 5_000, 15, None), LockVerdict::Rejected { .. }));
}

/// Scripted user wallet for the two-phase lock and own-history reconciliation.
struct UserWallet {
    split: String,
    sent: RefCell<bool>,
    cacheless_out: bool,
    stored: RefCell<usize>,
    log: RefCell<Vec<Value>>,
}

impl HttpTransport for &UserWallet {
    async fn post(&self, _url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        let v: Value = serde_json::from_slice(body).unwrap();
        self.log.borrow_mut().push(v.clone());
        let result = match v["method"].as_str().unwrap() {
            "transfer" => {
                assert_eq!(v["params"]["do_not_relay"], json!(true), "phase 1 never relays");
                assert_eq!(v["params"]["get_tx_metadata"], json!(true), "R2-F-P1-03: requests tx_metadata");
                assert_eq!(v["params"]["unlock_time"], json!(0));
                assert_eq!(v["params"]["source_asset"], v["params"]["destination_asset"], "a lock never converts");
                json!({"tx_hash": "lockhash", "tx_metadata": "cafebabe", "fee": 30})
            }
            "store" => {
                *self.stored.borrow_mut() += 1;
                json!({})
            }
            "relay_tx" => {
                assert_eq!(v["params"]["hex"], json!("cafebabe"), "R2-F-P1-03: relay_tx receives tx_metadata");
                *self.sent.borrow_mut() = true;
                json!({"tx_hash": "lockhash"})
            }
            "get_transfers" => {
                if self.cacheless_out {
                    json!({"out": [{"txid": "other_tx"}]})
                } else if *self.sent.borrow() {
                    json!({"pending": [{"txid": "lockhash", "asset_type": "ZPH", "destinations": [{"address": self.split, "amount": 7_000}]}]})
                } else {
                    json!({"failed": [{"txid": "old", "asset_type": "ZPH", "destinations": [{"address": self.split, "amount": 7_000}]}]})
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

/// F-P1-03 / R2-F-P1-03 / R2-C-P2-4: build without relaying using `get_tx_metadata`,
/// flush via `store`, relay `tx_metadata`; cacheless wallet returns `OwnOutgoing::Unknown`.
#[test]
fn wallet2_two_phase_lock_and_own_history() {
    use parnote_sdk_core::wallet::OwnOutgoing;
    let (_, _, a) = split();
    let u = UserWallet {
        split: a.address.clone(),
        sent: RefCell::new(false),
        cacheless_out: false,
        stored: RefCell::new(0),
        log: RefCell::new(vec![]),
    };
    let w = Wallet2::new(&u, cfg(), &mut TestRng::new("two-phase")).unwrap();
    assert_eq!(
        block_on(w.own_outgoing_to_split(&a)).unwrap(),
        OwnOutgoing::NotFound,
        "a failed transfer is not a lock"
    );
    let built = block_on(w.build_split_lock(&a, 7_000)).unwrap().unwrap();
    assert_eq!((built.tx_hash.as_str(), built.tx_metadata.as_slice()), ("lockhash", &[0xca, 0xfe, 0xba, 0xbe][..]));
    assert!(!format!("{built:?}").contains("cafebabe"), "Debug redacts tx_metadata");
    assert_eq!(*u.stored.borrow(), 1, "best-effort store after transfer");
    assert_eq!(block_on(w.own_outgoing_to_split(&a)).unwrap(), OwnOutgoing::NotFound);
    let r = block_on(w.relay_lock(&built)).unwrap();
    assert_eq!(r.tx_hash, "lockhash");
    assert_eq!(block_on(w.own_outgoing_to_split(&a)).unwrap(), OwnOutgoing::Found { tx_hash: "lockhash".into() });
    // R2-C-P2-4: cacheless outgoing transfer (missing destinations) returns Unknown, not NotFound.
    let u_cacheless = UserWallet {
        split: a.address.clone(),
        sent: RefCell::new(false),
        cacheless_out: true,
        stored: RefCell::new(0),
        log: RefCell::new(vec![]),
    };
    let w_cl = Wallet2::new(&u_cacheless, cfg(), &mut TestRng::new("cacheless")).unwrap();
    assert_eq!(block_on(w_cl.own_outgoing_to_split(&a)).unwrap(), OwnOutgoing::Unknown);
}

/// R2-F-P1-04: loopback-only default on `ephemeral_wallet_rpc_url`, dual-daemon
/// confirmation clamping / skew rejection, fork `block_hash` detection,
/// `get_chain_tip` trust & skew checks, and fail-closed `is_chain_paused`.
#[test]
fn wallet2_dual_daemon_verification_and_loopback_guard() {
    let (_, v, a) = split();
    // Loopback-only enforcement by default.
    let mut remote_cfg = cfg();
    remote_cfg.ephemeral_wallet_rpc_url = "https://remote.example:18083".into();
    let d_dummy = daemon(false, &a);
    assert!(Wallet2::new(&d_dummy, remote_cfg.clone(), &mut TestRng::new("rem")).is_err());
    remote_cfg.allow_non_loopback_ephemeral_rpc = true;
    assert!(Wallet2::new(&d_dummy, remote_cfg, &mut TestRng::new("rem-ok")).is_ok());

    struct DualDaemon {
        split_address: String,
        output_key: String,
        tx_extra: Vec<u8>,
        enc_amount_hex: String,
        conf_a: u64,
        conf_b: u64,
        depth_a: u64,
        depth_b: u64,
        hash_a: &'static str,
        hash_b: &'static str,
        tip_a: u64,
        tip_b: u64,
        untrusted_a: bool,
        paused_b: bool,
    }
    impl HttpTransport for &DualDaemon {
        async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
            let v: Value = serde_json::from_slice(body).unwrap();
            let method = v["method"].as_str().unwrap_or(url.rsplit('/').next().unwrap());
            let is_b = url.starts_with("http://d2");
            let key = self.output_key.clone();
            let result = match method {
                "generate_from_keys" | "refresh" | "close_wallet" => json!({}),
                "get_address" => json!({"address": self.split_address}),
                "incoming_transfers" => json!({"transfers": [{
                    "tx_hash": "lock", "pubkey": key, "amount": 7_000u64, "asset_type": "ZPH",
                    "subaddr_index": {"major": 0, "minor": 0}, "frozen": false, "unlocked": true
                }]}),
                "get_transfers" => json!({"pool": []}),
                "get_transactions" => {
                    let as_json = json!({
                        "unlock_time": 0,
                        "vout": [{"target": {"tagged_key": {"key": key, "asset_type": "ZPH"}}}],
                        "extra": self.tx_extra,
                        "rct_signatures": { "type": 6, "ecdhInfo": [{"amount": self.enc_amount_hex}] }
                    })
                    .to_string();
                    let conf = if is_b { self.conf_b } else { self.conf_a };
                    let entry = json!({
                        "tx_hash": "lock", "as_hex": "deadbeef", "as_json": as_json,
                        "in_pool": false, "double_spend_seen": false,
                        "block_height": 600_100, "confirmations": conf
                    });
                    return Ok(HttpResponse {
                        status: 200,
                        retry_after_s: None,
                        body: serde_json::to_vec(&json!({"txs": [entry], "status": "OK", "untrusted": false})).unwrap(),
                    });
                }
                "get_block_header_by_height" => {
                    let (hash, depth) = if is_b { (self.hash_b, self.depth_b) } else { (self.hash_a, self.depth_a) };
                    json!({
                        "status": "OK", "untrusted": false,
                        "block_header": {"hash": hash, "depth": depth, "orphan_status": false}
                    })
                }
                "get_info" => {
                    let tip = if is_b { self.tip_b } else { self.tip_a };
                    let untrusted = !is_b && self.untrusted_a;
                    let synced = !(is_b && self.paused_b);
                    json!({
                        "height": tip, "synchronized": synced, "busy_syncing": false,
                        "offline": false, "untrusted": untrusted, "status": "OK"
                    })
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
    let (dd_key, dd_extra, dd_enc) = make_mock_rct_v2(&a, v, 7_000, 0);
    let dual_cfg =
        || Wallet2Config { daemon_url: "http://d1".into(), second_daemon_url: Some("http://d2".into()), ..cfg() };
    let base = || DualDaemon {
        split_address: a.address.clone(),
        output_key: dd_key.clone(),
        tx_extra: dd_extra.clone(),
        enc_amount_hex: dd_enc.clone(),
        conf_a: 30,
        conf_b: 30,
        depth_a: 29,
        depth_b: 29,
        hash_a: "blockhash-main",
        hash_b: "blockhash-main",
        tip_a: 600_120,
        tip_b: 600_120,
        untrusted_a: false,
        paused_b: false,
    };
    // 1. Both daemons agree -> Confirmed & sweep_confirmed passes.
    let dd = base();
    let w = Wallet2::new(&dd, dual_cfg(), &mut TestRng::new("dd-ok")).unwrap();
    assert!(matches!(block_on(w.check_lock_output(&req_for(&a, v))).unwrap(), LockVerdict::Confirmed { .. }));
    assert_eq!(block_on(w.sweep_confirmed(&["lock".into()], 10)).unwrap(), Some("lock".into()));

    // 2. Primary inflates confirmations beyond skew (90 vs 1) -> fails closed!
    let dd_inflate = DualDaemon { conf_a: 90, conf_b: 1, depth_a: 89, depth_b: 0, ..base() };
    let w_inf = Wallet2::new(&dd_inflate, dual_cfg(), &mut TestRng::new("dd-inf")).unwrap();
    assert!(block_on(w_inf.check_lock_output(&req_for(&a, v))).is_err());
    assert!(block_on(w_inf.sweep_confirmed(&["lock".into()], 10)).is_err());

    // 3. Primary reports 31 confs while secondary reports 28 (within skew=5, below min_conf=30) -> clamped to min(31,28)=28 -> Pending!
    let dd_clamp = DualDaemon { conf_a: 31, conf_b: 28, depth_a: 30, depth_b: 27, ..base() };
    let w_cl = Wallet2::new(&dd_clamp, dual_cfg(), &mut TestRng::new("dd-clamp")).unwrap();
    assert_eq!(
        block_on(w_cl.check_lock_output(&req_for(&a, v))).unwrap(),
        LockVerdict::Pending { tx_hash: "lock".into(), confirmations: 28 }
    );
    assert_eq!(block_on(w_cl.sweep_confirmed(&["lock".into()], 30)).unwrap(), None, "sweep_confirmed uses min(conf)");

    // 4. Fork at block_height (hash_a != hash_b) -> fails closed!
    let dd_fork = DualDaemon { hash_b: "blockhash-fork", ..base() };
    let w_fk = Wallet2::new(&dd_fork, dual_cfg(), &mut TestRng::new("dd-fork")).unwrap();
    assert!(block_on(w_fk.check_lock_output(&req_for(&a, v))).is_err());

    // 5. Untrusted primary get_chain_tip fails; tip skew fails; conservative min returned; paused secondary -> paused!
    let dd_untrusted = DualDaemon { untrusted_a: true, ..base() };
    let w_u = Wallet2::new(&dd_untrusted, dual_cfg(), &mut TestRng::new("dd-un")).unwrap();
    assert!(block_on(w_u.get_chain_tip()).is_err());
    let dd_skew = DualDaemon { tip_a: 600_120, tip_b: 600_100, ..base() };
    let w_sk = Wallet2::new(&dd_skew, dual_cfg(), &mut TestRng::new("dd-sk")).unwrap();
    assert!(block_on(w_sk.get_chain_tip()).is_err());
    let dd_tip = DualDaemon { tip_a: 600_122, tip_b: 600_120, paused_b: true, ..base() };
    let w_tp = Wallet2::new(&dd_tip, dual_cfg(), &mut TestRng::new("dd-tp")).unwrap();
    assert_eq!(block_on(w_tp.get_chain_tip()).unwrap(), 600_120, "returns conservative min tip");
    assert!(block_on(w_tp.is_chain_paused()).unwrap(), "paused_a || paused_b fails closed");
}

/// R2-N-P2-09: `sweep_split_output` preserves and returns already-broadcast
/// `tx_hashes` even if post-broadcast `refresh` or `get_balance` fails.
#[test]
fn sweep_split_output_preserves_tx_hashes_when_post_refresh_fails() {
    let (s, v, a) = split();
    struct SweepMock {
        split: String,
        refresh_calls: RefCell<usize>,
    }
    impl HttpTransport for &SweepMock {
        async fn post(&self, _url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
            let v: Value = serde_json::from_slice(body).unwrap();
            let result = match v["method"].as_str().unwrap() {
                "generate_from_keys" | "close_wallet" => json!({}),
                "get_address" => json!({"address": self.split}),
                "refresh" => {
                    let mut c = self.refresh_calls.borrow_mut();
                    *c += 1;
                    if *c >= 2 {
                        return Err(TransportError::Timeout);
                    }
                    json!({})
                }
                "sweep_all" => json!({"tx_hash_list": ["sweep-tx-1"], "amount_list": [6_970], "fee_list": [30]}),
                m => panic!("unexpected {m}"),
            };
            Ok(HttpResponse {
                status: 200,
                retry_after_s: None,
                body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": result})).unwrap(),
            })
        }
    }
    let m = SweepMock { split: a.address.clone(), refresh_calls: RefCell::new(0) };
    let w = Wallet2::new(&m, cfg(), &mut TestRng::new("sweep")).unwrap();
    let req = SweepRequest {
        split: a,
        spend_key: s,
        view_key: v,
        asset_type: "ZPH".into(),
        restore_height: 600_000,
        destination: "dest".into(),
    };
    let rcpt = block_on(w.sweep_split_output(&req)).unwrap();
    assert_eq!(rcpt.tx_hashes, vec!["sweep-tx-1".to_string()]);
    assert_eq!(rcpt.amount, 6_970);
    assert_eq!(rcpt.remaining_balance, None, "post-broadcast refresh failure does not discard tx_hashes");
}

/// Multi-adapter preparation: one wallet per asset tag, selected at run time.
#[test]
fn wallet_selector_routes_by_asset_tag() {
    use parnote_sdk_core::wallet::{AnyWallet, WalletSelector};
    let (_, v, a) = split();
    let d = daemon(false, &a);
    let mut sel = WalletSelector::new();
    sel.insert("zephyr:ZPH", AnyWallet::Wallet2(Wallet2::new(&d, cfg(), &mut TestRng::new("sel")).unwrap())).unwrap();
    assert!(
        sel.insert("bitcoin:BTC", AnyWallet::Wallet2(Wallet2::new(&d, cfg(), &mut TestRng::new("x")).unwrap()))
            .is_err()
    );
    assert!(sel.get("monero:XMR").is_err(), "a disabled asset never gets a wallet");
    let w = sel.get("zephyr:ZPH").unwrap();
    assert!(matches!(block_on(w.check_lock_output(&req_for(&a, v))).unwrap(), LockVerdict::Confirmed { .. }));
}

/// R3-F-P2-03 (C4): RingCT v2 encrypted output amount verification against the
/// dual-daemon-agreed `as_json` (`rct_signatures.ecdhInfo[vout].amount`):
/// accepts a matching wire amount (for both `0x01` and `0x04[vout]` pubkeys)
/// and fails closed when a colluding view-wallet RPC lies about `amount`.
#[test]
fn ringct_v2_wire_amount_decryption_and_tampered_amount_rejection() {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, edwards::CompressedEdwardsY};
    use parnote_sdk_core::{
        crypto::ed25519::{h_s, keccak256},
        hex,
        wallet::lock::{collect_facts_verified, decrypt_rct_v2_amount},
    };

    let (_s, v, split_addr) = split();
    let s_pt = CompressedEdwardsY(split_addr.spend).decompress().unwrap();
    let tx_sec = Scalar::from(777u64);
    let tx_pub = mul_base(&tx_sec);

    let make_output = |vout_idx: usize, real_amount: u64| -> (String, String) {
        let r_pt = CompressedEdwardsY(tx_pub).decompress().unwrap();
        let deriv = (r_pt * v).mul_by_cofactor().compress().to_bytes();
        let mut idx_bytes = Vec::new();
        write_varint(&mut idx_bytes, vout_idx as u64);
        let hs = h_s(&[&deriv, &idx_bytes]);
        let out_pub = (ED25519_BASEPOINT_TABLE * &hs + s_pt).compress().to_bytes();
        let mask = keccak256(&[b"amount", hs.as_bytes()]);
        let amt_le = real_amount.to_le_bytes();
        let mut enc = [0u8; 8];
        for i in 0..8 {
            enc[i] = amt_le[i] ^ mask[i];
        }
        (hex::encode(&out_pub), hex::encode(&enc))
    };

    let (out_key_hex, enc_5000_hex) = make_output(0, 5_000);
    assert_eq!(decrypt_rct_v2_amount(&v, &tx_pub, 0, &enc_5000_hex), Some(5_000));

    let mut extra_01 = vec![0x01u8];
    extra_01.extend_from_slice(&tx_pub);
    let as_json_5000 = json!({
        "unlock_time": 0,
        "vout": [{"target": {"tagged_key": {"key": out_key_hex, "asset_type": "ZPH", "view_tag": "00"}}}],
        "extra": extra_01,
        "rct_signatures": { "type": 6, "ecdhInfo": [{"amount": enc_5000_hex}] }
    })
    .to_string();
    let incoming = vec![json!({
        "tx_hash": "rct-tx-1",
        "pubkey": out_key_hex,
        "amount": 5_000u64,
        "asset_type": "ZPH",
        "subaddr_index": {"major": 0, "minor": 0},
        "frozen": false,
        "unlocked": true
    })];
    let daemon_ok = vec![json!({
        "tx_hash": "rct-tx-1",
        "as_json": as_json_5000,
        "in_pool": false,
        "double_spend_seen": false,
        "block_height": 600_005,
        "confirmations": 30
    })];
    let facts_ok = collect_facts_verified(&incoming, &daemon_ok, Some((&v, &split_addr.spend))).unwrap();
    assert_eq!(facts_ok[0].wire_amount_ok, Some(true));
    assert!(matches!(verdict(&facts_ok, "ZPH", 5_000, 30, None), LockVerdict::Confirmed { amount: 5_000, .. }));

    // Tampered case: view wallet claims 5_000, while daemon-agreed wire tx actually encrypts 1 atomic unit!
    let (_same_key, enc_1_hex) = make_output(0, 1);
    let as_json_1 = json!({
        "unlock_time": 0,
        "vout": [{"target": {"tagged_key": {"key": out_key_hex, "asset_type": "ZPH", "view_tag": "00"}}}],
        "extra": extra_01,
        "rct_signatures": { "type": 6, "ecdhInfo": [{"amount": enc_1_hex}] }
    })
    .to_string();
    let daemon_tampered = vec![json!({
        "tx_hash": "rct-tx-1",
        "as_json": as_json_1,
        "in_pool": false,
        "double_spend_seen": false,
        "block_height": 600_005,
        "confirmations": 30
    })];
    let facts_bad = collect_facts_verified(&incoming, &daemon_tampered, Some((&v, &split_addr.spend))).unwrap();
    assert_eq!(facts_bad[0].wire_amount_ok, Some(false));
    assert!(
        matches!(verdict(&facts_bad, "ZPH", 5_000, 30, None), LockVerdict::Rejected { .. }),
        "tampered wallet amount against daemon ecdhInfo must be rejected (never Confirmed or Pending)"
    );

    // Additional pubkey (`0x04[vout]`) case at vout index 1.
    let (out_key_1, enc_7000_hex) = make_output(1, 7_000);
    let dummy_pub = mul_base(&Scalar::from(999u64));
    let mut extra_04 = vec![0x04u8, 0x02];
    extra_04.extend_from_slice(&dummy_pub);
    extra_04.extend_from_slice(&tx_pub);
    let as_json_04 = json!({
        "unlock_time": 0,
        "vout": [
            {"target": {"tagged_key": {"key": "00".repeat(32), "asset_type": "ZPH", "view_tag": "00"}}},
            {"target": {"tagged_key": {"key": out_key_1, "asset_type": "ZPH", "view_tag": "00"}}}
        ],
        "extra": extra_04,
        "rct_signatures": { "type": 6, "ecdhInfo": [{"amount": "0000000000000000"}, {"amount": enc_7000_hex}] }
    })
    .to_string();
    let incoming_04 = vec![json!({
        "tx_hash": "rct-tx-2",
        "pubkey": out_key_1,
        "amount": 7_000u64,
        "asset_type": "ZPH",
        "subaddr_index": {"major": 0, "minor": 0},
        "frozen": false,
        "unlocked": true
    })];
    let daemon_04 = vec![json!({
        "tx_hash": "rct-tx-2",
        "as_json": as_json_04,
        "in_pool": false,
        "double_spend_seen": false,
        "block_height": 600_005,
        "confirmations": 30
    })];
    let facts_04 = collect_facts_verified(&incoming_04, &daemon_04, Some((&v, &split_addr.spend))).unwrap();
    assert_eq!(facts_04[0].wire_amount_ok, Some(true));
    assert!(matches!(verdict(&facts_04, "ZPH", 7_000, 30, None), LockVerdict::Confirmed { amount: 7_000, .. }));
}

/// P32-F-P1-01 & P32-F-P2-01: pure dual-daemon response cross-check
/// (`cross_check_dual_daemon_responses`) enforces agreement, conservative
/// confirmation clamping, skew/fork/orphan rejection, and absent-`ecdhInfo`
/// fail-closed rejection on non-coinbase (`unlock_time == 0`) transactions.
#[test]
fn dual_daemon_pure_cross_check_and_absent_ecdh_rejection() {
    use parnote_sdk_core::wallet::lock::{collect_facts_verified, cross_check_dual_daemon_responses};

    let (_, v, split_addr) = split();
    let (out_key, extra, enc_amt) = make_mock_rct_v2(&split_addr, v, 5_000, 0);
    let as_json_ok = json!({
        "unlock_time": 0,
        "vout": [{"target": {"tagged_key": {"key": out_key, "asset_type": "ZPH"}}}],
        "extra": extra,
        "rct_signatures": { "type": 6, "ecdhInfo": [{"amount": enc_amt}] }
    })
    .to_string();
    let incoming = vec![json!({
        "tx_hash": "tx-dual-1",
        "pubkey": out_key,
        "amount": 5_000u64,
        "asset_type": "ZPH",
        "subaddr_index": {"major": 0, "minor": 0},
        "frozen": false,
        "unlocked": true
    })];
    let mk_txs_resp = |conf: u64, as_json: &str, untrusted: bool| {
        json!({
            "status": "OK",
            "untrusted": untrusted,
            "txs": [{
                "tx_hash": "tx-dual-1",
                "as_hex": "deadbeef",
                "as_json": as_json,
                "in_pool": false,
                "double_spend_seen": false,
                "block_height": 700_000,
                "confirmations": conf
            }]
        })
    };
    let mk_hdr = |hash: &str, depth: u64, orphan: bool| {
        json!({
            "status": "OK",
            "untrusted": false,
            "block_header": { "height": 700_000, "hash": hash, "depth": depth, "orphan_status": orphan }
        })
    };

    // 1. Agreement with conservative clamping min(32, 30, min(29, 28) + 1) = 29 -> Pending (< 30).
    let agreed = cross_check_dual_daemon_responses(
        &mk_txs_resp(32, &as_json_ok, false),
        &mk_txs_resp(30, &as_json_ok, false),
        &[mk_hdr("h-main", 29, false)],
        &[mk_hdr("h-main", 28, false)],
        Some(&["tx-dual-1".to_string()]),
    )
    .unwrap();
    let facts = collect_facts_verified(&incoming, &agreed, Some((&v, &split_addr.spend))).unwrap();
    assert_eq!(facts[0].daemon_confirmations, Some(29));
    assert_eq!(
        verdict(&facts, "ZPH", 5_000, 30, None),
        LockVerdict::Pending { tx_hash: "tx-dual-1".into(), confirmations: 29 }
    );
    assert!(matches!(verdict(&facts, "ZPH", 5_000, 29, None), LockVerdict::Confirmed { amount: 5_000, .. }));

    // 2. Confirmation skew > 5 rejected.
    assert!(
        cross_check_dual_daemon_responses(
            &mk_txs_resp(40, &as_json_ok, false),
            &mk_txs_resp(30, &as_json_ok, false),
            &[mk_hdr("h-main", 39, false)],
            &[mk_hdr("h-main", 29, false)],
            Some(&["tx-dual-1".to_string()]),
        )
        .is_err()
    );

    // 3. Fork (block hash mismatch) and orphan_status == true rejected.
    assert!(
        cross_check_dual_daemon_responses(
            &mk_txs_resp(30, &as_json_ok, false),
            &mk_txs_resp(30, &as_json_ok, false),
            &[mk_hdr("h-main", 29, false)],
            &[mk_hdr("h-fork", 29, false)],
            Some(&["tx-dual-1".to_string()]),
        )
        .is_err()
    );
    assert!(
        cross_check_dual_daemon_responses(
            &mk_txs_resp(30, &as_json_ok, false),
            &mk_txs_resp(30, &as_json_ok, false),
            &[mk_hdr("h-main", 29, false)],
            &[mk_hdr("h-main", 29, true)],
            Some(&["tx-dual-1".to_string()]),
        )
        .is_err()
    );

    // 4. P32-F-P2-01: absent rct_signatures.ecdhInfo on unlock_time == 0 fails closed.
    let as_json_no_ecdh = json!({
        "unlock_time": 0,
        "vout": [{"target": {"tagged_key": {"key": out_key, "asset_type": "ZPH"}}}],
        "extra": extra
    })
    .to_string();
    let agreed_no_ecdh = cross_check_dual_daemon_responses(
        &mk_txs_resp(30, &as_json_no_ecdh, false),
        &mk_txs_resp(30, &as_json_no_ecdh, false),
        &[mk_hdr("h-main", 29, false)],
        &[mk_hdr("h-main", 29, false)],
        Some(&["tx-dual-1".to_string()]),
    )
    .unwrap();
    let facts_no_ecdh = collect_facts_verified(&incoming, &agreed_no_ecdh, Some((&v, &split_addr.spend))).unwrap();
    assert_eq!(facts_no_ecdh[0].wire_amount_ok, Some(false), "absent ecdhInfo on unlock_time == 0 must fail closed");
    assert!(matches!(verdict(&facts_no_ecdh, "ZPH", 5_000, 30, None), LockVerdict::Rejected { .. }));
}

#[test]
fn m1_p2_04_wallet2_get_balance_parser_strict_empty_object_only() {
    use parnote_sdk_core::wallet::wallet2::parse_get_balance_result;

    // Strictly empty object `{}` -> Some(0) (live C5 stock Zephyr v2.3 post-sweep quirk).
    assert_eq!(parse_get_balance_result(&json!({}), "ZPH"), Some(0));

    // Well-formed `balances` array -> sums matching asset_type.
    assert_eq!(
        parse_get_balance_result(
            &json!({"balances": [{"asset_type": "ZPH", "balance": 42}, {"asset_type": "ZSD", "balance": 99}]}),
            "ZPH"
        ),
        Some(42)
    );
    assert_eq!(parse_get_balance_result(&json!({"balances": [{"asset_type": "ZSD", "balance": 99}]}), "ZPH"), Some(0));
    assert_eq!(parse_get_balance_result(&json!({"balances": []}), "ZPH"), Some(0));

    // Well-formed `balance` scalar.
    assert_eq!(parse_get_balance_result(&json!({"balance": 12345}), "ZPH"), Some(12345));
    // Phase 3.5b audit R1 Carbon `P2-05`: the top-level legacy `balance` is
    // the `ZPH` total only and never answers for another asset.
    for other in ["ZSD", "ZRS", "ZYS"] {
        assert_eq!(parse_get_balance_result(&json!({"balance": 12345}), other), None, "{other}");
    }

    // Present-but-unparseable `balances`, `balance`, `per_subaddress`, or non-empty metadata -> None!
    assert_eq!(parse_get_balance_result(&json!({"balances": "corrupt"}), "ZPH"), None);
    assert_eq!(parse_get_balance_result(&json!({"balances": [123]}), "ZPH"), None);
    assert_eq!(
        parse_get_balance_result(&json!({"balances": [{"asset_type": "ZPH", "balance": "not-u64"}]}), "ZPH"),
        None
    );
    assert_eq!(parse_get_balance_result(&json!({"balances": [{"asset_type": "ZPH"}]}), "ZPH"), None);
    assert_eq!(parse_get_balance_result(&json!({"balance": "not-u64"}), "ZPH"), None);
    assert_eq!(parse_get_balance_result(&json!({"balance": null}), "ZPH"), None);
    assert_eq!(parse_get_balance_result(&json!({"per_subaddress": []}), "ZPH"), None);
    assert_eq!(parse_get_balance_result(&json!({"multisig_import_needed": false}), "ZPH"), None);
    assert_eq!(parse_get_balance_result(&json!({"blocks_to_unlock": 0}), "ZPH"), None);
    assert_eq!(parse_get_balance_result(&json!(null), "ZPH"), None);
}

// ------------------------------------------------------------------------
// Phase 3.5b: per-asset `Neg-2` isolation for all four Zephyr assets.
// ------------------------------------------------------------------------

const ZEPHYR_WIRE_ASSETS: [&str; 4] = ["ZPH", "ZSD", "ZRS", "ZYS"];

fn facts_with(wallet: &str, wire: &str) -> OutputFacts {
    OutputFacts { wallet_asset_type: Some(wallet.into()), wire_asset_type: Some(wire.into()), ..qualifying() }
}

/// The asset table enables exactly the four Zephyr assets, each with its own
/// exact wire tag, and keeps `monero:XMR` disabled.
#[test]
fn neg2_asset_table_enables_four_zephyr_assets() {
    use parnote_sdk_core::adapters::escrow_ed25519::{enabled_asset, enabled_wire_asset, enabled_zephyr_assets};
    let tags: Vec<&str> = enabled_zephyr_assets().map(|a| a.chain_tag).collect();
    assert_eq!(tags, ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]);
    for w in ZEPHYR_WIRE_ASSETS {
        let a = enabled_asset(&format!("zephyr:{w}")).unwrap();
        assert_eq!(a.wire_asset, w);
        assert_eq!(a.address_prefix, ZEPHYR_STD_PREFIX, "one Zephyr chain, one prefix");
        assert_eq!(enabled_wire_asset(w).unwrap().chain_tag, a.chain_tag);
    }
    assert!(enabled_asset("monero:XMR").is_err());
    for bad in ["zephyr:zsd", "zephyr:ZSD ", "ZSD", "zephyr:ZEPH", ""] {
        assert!(enabled_asset(bad).is_err(), "{bad:?}");
    }
    for bad in ["XMR", "zsd", "ZSD ", " ZPH", "ZEPH", "zephyr:ZPH", ""] {
        assert!(enabled_wire_asset(bad).is_none(), "{bad:?}");
    }
}

/// The 4 x 4 predicate matrix: an output qualifies only when its wire and
/// wallet asset both equal the expected asset (4 valid locks); the 12
/// cross-asset pairs are rejected, and so is every wallet/wire disagreement.
#[test]
fn neg2_predicate_matrix_four_valid_twelve_rejected() {
    let (mut valid, mut rejected) = (0, 0);
    for expected in ZEPHYR_WIRE_ASSETS {
        for actual in ZEPHYR_WIRE_ASSETS {
            let f = facts_with(actual, actual);
            let fl = failures(&f, expected, 5_000, 15);
            let v = verdict(std::slice::from_ref(&f), expected, 5_000, 15, None);
            if expected == actual {
                assert!(fl.is_empty(), "{expected} lock must qualify: {fl:?}");
                assert!(matches!(v, LockVerdict::Confirmed { amount: 5_000, .. }), "{expected}: {v:?}");
                valid += 1;
            } else {
                assert!(
                    fl.iter().any(|r| r.contains("wire asset_type is not exactly")),
                    "{expected}<-{actual}: {fl:?}"
                );
                assert!(
                    fl.iter().any(|r| r.contains("wallet asset_type is not exactly")),
                    "{expected}<-{actual}: {fl:?}"
                );
                assert!(matches!(v, LockVerdict::Rejected { .. }), "{expected}<-{actual}: {v:?}");
                rejected += 1;
            }
            // Spoofing one side only (wallet claims the expected asset while the
            // wire output carries another, or the reverse) never qualifies.
            if expected != actual {
                for (wallet, wire) in [(expected, actual), (actual, expected)] {
                    let f = facts_with(wallet, wire);
                    assert!(!failures(&f, expected, 5_000, 15).is_empty(), "{expected}: wallet {wallet} wire {wire}");
                    assert!(
                        matches!(verdict(&[f], expected, 5_000, 15, None), LockVerdict::Rejected { .. }),
                        "{expected}: wallet {wallet} wire {wire}"
                    );
                }
            }
        }
    }
    assert_eq!((valid, rejected), (4, 12));
}

/// A mismatched-asset output paid to the same split address never hides a
/// genuine lock, never counts as a second qualifying lock, and never becomes
/// the item 9 "lock visible" input for another asset.
#[test]
fn neg2_cross_asset_junk_neither_blocks_nor_substitutes() {
    for expected in ZEPHYR_WIRE_ASSETS {
        let mut real = facts_with(expected, expected);
        real.tx_hash = "real".into();
        for other in ZEPHYR_WIRE_ASSETS.iter().copied().filter(|a| *a != expected) {
            let mut junk = facts_with(other, other);
            junk.tx_hash = "junk".into();
            // Junk in another asset next to the real lock: still Confirmed.
            assert!(
                matches!(
                    verdict(&[junk.clone(), real.clone()], expected, 5_000, 15, None),
                    LockVerdict::Confirmed { .. }
                ),
                "{expected} with {other} junk"
            );
            // Only the other asset (even fully confirmed and large): Rejected.
            assert!(matches!(verdict(&[junk.clone()], expected, 5_000, 15, None), LockVerdict::Rejected { .. }));
            // A mempool output in the other asset is not a pending lock.
            let mut pend = junk.clone();
            pend.daemon_in_pool = Some(true);
            pend.daemon_block_height = None;
            pend.daemon_confirmations = Some(0);
            assert!(!parnote_sdk_core::wallet::lock::is_pending_lock(&pend, expected, 5_000), "{expected}<-{other}");
            assert!(matches!(verdict(&[pend], expected, 5_000, 15, None), LockVerdict::Rejected { .. }));
        }
    }
}

/// The expected asset itself must be an enabled wire asset: an empty,
/// lowercase, padded, chain-tag-shaped or disabled value fails closed even when
/// the output carries the very same string.
#[test]
fn neg2_unknown_expected_asset_fails_closed() {
    for bad in ["", "zph", "ZPH ", "zephyr:ZPH", "XMR", "ZEPH", "zsd"] {
        let f = facts_with(bad, bad);
        let fl = failures(&f, bad, 5_000, 15);
        assert!(fl.iter().any(|r| r.contains("not an enabled wire asset")), "{bad:?}: {fl:?}");
        assert!(
            matches!(verdict(std::slice::from_ref(&f), bad, 5_000, 15, None), LockVerdict::Rejected { .. }),
            "{bad:?}"
        );
        assert!(matches!(verdict(&[], bad, 5_000, 15, None), LockVerdict::Rejected { .. }), "{bad:?} with no outputs");
        assert!(!parnote_sdk_core::wallet::lock::is_pending_lock(&f, bad, 5_000), "{bad:?}");
    }
}

fn cfg_for(asset: &str) -> Wallet2Config {
    Wallet2Config { asset_type: asset.into(), ..cfg() }
}

/// End to end through `Wallet2::check_lock_output` over the scripted daemon:
/// one wallet per expected asset, a lock output in each asset at the same
/// split address. 4 Confirmed, 12 Rejected for the asset, plus the 24
/// one-sided spoofs (view wallet and wire disagree).
#[test]
fn neg2_wallet2_check_lock_output_matrix() {
    let (_, v, a) = split();
    let (mut valid, mut rejected) = (0, 0);
    for expected in ZEPHYR_WIRE_ASSETS {
        for actual in ZEPHYR_WIRE_ASSETS {
            let d = Daemon { lock_asset: Some(actual), ..daemon(false, &a) };
            let w = Wallet2::new(&d, cfg_for(expected), &mut TestRng::new("neg2")).unwrap();
            let mut req = req_for(&a, v);
            req.asset_type = expected.into();
            let got = block_on(w.check_lock_output(&req)).unwrap();
            if expected == actual {
                assert!(matches!(got, LockVerdict::Confirmed { amount: 7_000, .. }), "{expected}: {got:?}");
                valid += 1;
            } else {
                match &got {
                    LockVerdict::Rejected { reasons } => {
                        assert!(
                            reasons.join(";").contains("asset_type is not exactly"),
                            "{expected}<-{actual}: {reasons:?}"
                        )
                    }
                    other => panic!("{expected}<-{actual}: {other:?}"),
                }
                rejected += 1;
                for (wallet, wire) in [(expected, actual), (actual, expected)] {
                    let d = Daemon { lock_asset: Some(wallet), wire_asset: Some(wire), ..daemon(false, &a) };
                    let w = Wallet2::new(&d, cfg_for(expected), &mut TestRng::new("neg2s")).unwrap();
                    let got = block_on(w.check_lock_output(&req)).unwrap();
                    assert!(
                        matches!(got, LockVerdict::Rejected { .. }),
                        "{expected}: wallet {wallet} wire {wire}: {got:?}"
                    );
                }
            }
            assert_eq!(d.log.borrow().last().map(String::as_str), Some("close_wallet"));
        }
    }
    assert_eq!((valid, rejected), (4, 12));
}

/// `Wallet2` accepts only enabled wire assets, refuses an unknown expected
/// asset before any RPC, and sends every lock with `source_asset ==
/// destination_asset ==` its own asset.
#[test]
fn neg2_wallet2_asset_config_and_transfer_assets() {
    let (s, v, a) = split();
    for bad in ["", "XMR", "zph", "zephyr:ZSD", "ZSD "] {
        let d = daemon(false, &a);
        assert!(Wallet2::new(&d, cfg_for(bad), &mut TestRng::new("bad")).is_err(), "{bad:?}");
        let w = Wallet2::new(&d, cfg(), &mut TestRng::new("bad")).unwrap();
        let mut req = req_for(&a, v);
        req.asset_type = bad.into();
        assert!(block_on(w.check_lock_output(&req)).is_err(), "{bad:?}");
        let sweep = SweepRequest {
            split: a.clone(),
            spend_key: s,
            view_key: v,
            asset_type: bad.into(),
            restore_height: 1,
            destination: "x".into(),
        };
        assert!(block_on(w.sweep_split_output(&sweep)).is_err(), "{bad:?}");
        assert!(d.log.borrow().is_empty(), "{bad:?}: refused before any RPC");
    }
    for asset in ZEPHYR_WIRE_ASSETS {
        let u = UserWallet {
            split: a.address.clone(),
            sent: RefCell::new(false),
            cacheless_out: false,
            stored: RefCell::new(0),
            log: RefCell::new(vec![]),
        };
        let w = Wallet2::new(&u, cfg_for(asset), &mut TestRng::new("send")).unwrap();
        assert_eq!(w.asset_type(), asset);
        block_on(w.build_split_lock(&a, 7_000)).unwrap().unwrap();
        let log = u.log.borrow();
        let t = log.iter().find(|x| x["method"] == "transfer").expect("transfer");
        assert_eq!(t["params"]["source_asset"], json!(asset));
        assert_eq!(t["params"]["destination_asset"], json!(asset));
        assert_eq!(t["params"]["destinations"].as_array().map(Vec::len), Some(1), "exactly one output");
    }
}

/// Phase 3.5b audit R1 `P1-01`: `own_outgoing_to_split` only counts an
/// outgoing transfer in the wallet's own asset. A transfer of another asset
/// (or one without `asset_type`) to the same split address is not our lock.
#[test]
fn own_outgoing_to_split_ignores_other_asset_transfers() {
    use parnote_sdk_core::wallet::OwnOutgoing;
    struct OutWallet {
        split: String,
        asset: Option<&'static str>,
    }
    impl HttpTransport for &OutWallet {
        async fn post(&self, _url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
            let v: Value = serde_json::from_slice(body).unwrap();
            assert_eq!(v["method"], json!("get_transfers"));
            let mut e = json!({"txid": "out_tx", "destinations": [{"address": self.split, "amount": 7_000}]});
            if let Some(a) = self.asset {
                e["asset_type"] = json!(a);
            }
            let result = json!({"out": [e]});
            Ok(HttpResponse {
                status: 200,
                retry_after_s: None,
                body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": result})).unwrap(),
            })
        }
    }
    let (_, _, a) = split();
    for wallet_asset in ZEPHYR_WIRE_ASSETS {
        for out_asset in ZEPHYR_WIRE_ASSETS.iter().map(|x| Some(*x)).chain([None]) {
            let u = OutWallet { split: a.address.clone(), asset: out_asset };
            let w = Wallet2::new(&u, cfg_for(wallet_asset), &mut TestRng::new("own-out")).unwrap();
            let got = block_on(w.own_outgoing_to_split(&a)).unwrap();
            if out_asset == Some(wallet_asset) {
                assert_eq!(got, OwnOutgoing::Found { tx_hash: "out_tx".into() }, "{wallet_asset}");
            } else {
                assert_eq!(got, OwnOutgoing::NotFound, "{wallet_asset} wallet, {out_asset:?} transfer");
            }
        }
    }
}
