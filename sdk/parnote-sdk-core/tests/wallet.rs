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
struct Daemon {
    log: RefCell<Vec<String>>,
    in_pool: bool,
}

impl HttpTransport for &Daemon {
    async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        let v: Value = serde_json::from_slice(body).unwrap();
        let method = v["method"].as_str().unwrap_or(url.rsplit('/').next().unwrap()).to_string();
        self.log.borrow_mut().push(method.clone());
        let key = "33".repeat(32);
        let result = match method.as_str() {
            "generate_from_keys" | "refresh" | "close_wallet" => json!({}),
            "incoming_transfers" => {
                json!({"transfers": [{"tx_hash": "lock", "pubkey": key, "amount": 7_000u64, "asset_type": "ZPH", "subaddr_index": {"major": 0, "minor": 0}, "frozen": false, "unlocked": true}]})
            }
            "get_transfers" => json!({"pool": []}),
            "get_transactions" => {
                let as_json = json!({"unlock_time": 0, "vout": [{"target": {"tagged_key": {"key": key, "asset_type": "ZPH"}}}], "extra": [0]}).to_string();
                let mut e =
                    json!({"tx_hash": "lock", "as_json": as_json, "in_pool": self.in_pool, "double_spend_seen": false});
                if !self.in_pool {
                    e["block_height"] = json!(600_100);
                    e["confirmations"] = json!(30);
                }
                return Ok(HttpResponse {
                    status: 200,
                    retry_after_s: None,
                    body: serde_json::to_vec(&json!({"txs": [e]})).unwrap(),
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
        wallet_rpc_url: "http://w".into(),
        ephemeral_wallet_rpc_url: "http://e".into(),
        asset_type: "ZPH".into(),
    }
}

#[test]
fn wallet2_check_lock_output_uses_daemon_facts_and_closes_the_wallet() {
    let (_, v, a) = split();
    for (in_pool, confirmed) in [(false, true), (true, false)] {
        let d = Daemon { log: RefCell::new(vec![]), in_pool };
        let w = Wallet2::new(&d, cfg());
        let req = LockCheckRequest {
            split: a.clone(),
            view_key: v,
            asset_type: "ZPH".into(),
            target_amount: 7_000,
            target_min_conf: 30,
            zeph_height_hint: 600_090,
            bound: None,
        };
        let verdict = block_on(w.check_lock_output(&req)).unwrap();
        assert_eq!(matches!(verdict, LockVerdict::Confirmed { .. }), confirmed, "{verdict:?}");
        let log = d.log.borrow().clone();
        assert_eq!(log.first().map(String::as_str), Some("generate_from_keys"));
        assert!(log.contains(&"get_transactions".to_string()), "daemon facts queried");
        assert_eq!(log.last().map(String::as_str), Some("close_wallet"), "ephemeral wallet always closed");
        assert_eq!(block_on(w.get_chain_tip()).unwrap(), 600_120);
        assert!(!block_on(w.is_chain_paused()).unwrap());
    }
    // A view key that does not match the address is refused before any RPC.
    let d = Daemon { log: RefCell::new(vec![]), in_pool: false };
    let w = Wallet2::new(&d, cfg());
    let req = LockCheckRequest {
        split: a.clone(),
        view_key: v + Scalar::ONE,
        asset_type: "ZPH".into(),
        target_amount: 1,
        target_min_conf: 1,
        zeph_height_hint: 1,
        bound: None,
    };
    assert!(block_on(w.check_lock_output(&req)).is_err());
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
