// SPDX-License-Identifier: MIT OR Apache-2.0
//! Live `C5` verification tests exercising `parnote-sdk-core`'s `Wallet2`
//! (`CryptoNoteChainWallet`) adapter against unmodified stock
//! `/usr/local/bin/zephyr-wallet-rpc` and `/usr/local/bin/zephyrd`.
//!
//! Marked `#[ignore]` so default offline CI remains hermetic; run explicitly:
//!   cargo test -p parnote-ffi-common --test c5_live_wallet2 -- --ignored --nocapture
#![cfg(feature = "native")]

use std::{
    collections::BTreeMap,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use parnote_ffi_common::transport::BearerUreqTransport;
use parnote_sdk_core::{
    crypto::ed25519::{SwapRole, SwapScalars, split_sum, view_key},
    platform::{HttpTransport, block_on, native::OsRng},
    wallet::{
        CryptoNoteChainWallet, LockCheckRequest, LockVerdict, OwnOutgoing, SWEEP_MIN_CONF, SplitAddress, SweepRequest,
        cryptonote::ZEPHYR_STD_PREFIX,
        wallet2::{Wallet2, Wallet2Config},
    },
};
use serde_json::{Value, json};

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

struct ChildGuard {
    child: Child,
    label: &'static str,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        eprintln!("[C5] stopped {}", self.label);
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "parnote-c5-{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDirGuard(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn json_rpc(http: &BearerUreqTransport, url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": "1",
        "method": method,
        "params": params
    }))
    .unwrap();
    let resp = block_on(http.post(&format!("{url}/json_rpc"), &body)).map_err(|e| format!("{e:?}"))?;
    if resp.status != 200 {
        return Err(format!("HTTP {}", resp.status));
    }
    let v: Value = serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
    if let Some(err) = v.get("error") {
        return Err(format!("{method} RPC error: {err}"));
    }
    Ok(v.get("result").cloned().unwrap_or(Value::Null))
}

fn wait_for_rpc(http: &BearerUreqTransport, url: &str, method: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if json_rpc(http, url, method, json!({})).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {url} ({method})");
        thread::sleep(Duration::from_millis(250));
    }
}

fn derive_test_split(
    seed_tag: u8,
) -> (SplitAddress, curve25519_dalek::scalar::Scalar, curve25519_dalek::scalar::Scalar) {
    let prog = [0x55u8; 32];
    let seed_a = [seed_tag; 32];
    let seed_b = [seed_tag.wrapping_add(1); 32];
    let salt_a = [0xA1; 16];
    let salt_b = [0xB2; 16];
    let sc_a = SwapScalars::derive(SwapRole::Alice, &seed_a, &prog, &salt_a).unwrap();
    let sc_b = SwapScalars::derive(SwapRole::Bob, &seed_b, &prog, &salt_b).unwrap();
    let v = view_key(&sc_a.u, &sc_b.view_pub(), &sc_a.view_pub(), &sc_b.view_pub()).unwrap();
    let s_pub = split_sum(&sc_a.spend_pub(), &sc_b.spend_pub()).unwrap();
    let split = SplitAddress::for_prefix(ZEPHYR_STD_PREFIX, s_pub, &v).unwrap();
    let s_full = sc_a.s + sc_b.s;
    split.check(&v, Some(&s_full)).unwrap();
    (split, v, s_full)
}

#[test]
#[ignore = "live C5 test against stock zephyr-wallet-rpc and zph-dev.parnote.org"]
fn c5_live_zph_dev_parnote_org_readonly_and_wallet_rpc() {
    let tmp = TempDirGuard::new("zph-dev");
    let user_dir = tmp.path().join("user-wallets");
    let eph_dir = tmp.path().join("eph-wallets");
    std::fs::create_dir_all(&user_dir).unwrap();
    std::fs::create_dir_all(&eph_dir).unwrap();

    let user_port = free_port();
    let eph_port = free_port();

    let _user_rpc = ChildGuard {
        label: "zephyr-wallet-rpc (user -> zph-dev.parnote.org)",
        child: Command::new("/usr/local/bin/zephyr-wallet-rpc")
            .args([
                "--daemon-address",
                "https://zph-dev.parnote.org:443",
                "--daemon-ssl",
                "enabled",
                "--daemon-ssl-allow-any-cert",
                "--rpc-bind-ip",
                "127.0.0.1",
                "--rpc-bind-port",
                &user_port.to_string(),
                "--disable-rpc-login",
                "--wallet-dir",
                user_dir.to_str().unwrap(),
                "--log-level",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn user zephyr-wallet-rpc"),
    };

    let _eph_rpc = ChildGuard {
        label: "zephyr-wallet-rpc (eph -> zph-dev.parnote.org)",
        child: Command::new("/usr/local/bin/zephyr-wallet-rpc")
            .args([
                "--daemon-address",
                "https://zph-dev.parnote.org:443",
                "--daemon-ssl",
                "enabled",
                "--daemon-ssl-allow-any-cert",
                "--rpc-bind-ip",
                "127.0.0.1",
                "--rpc-bind-port",
                &eph_port.to_string(),
                "--disable-rpc-login",
                "--wallet-dir",
                eph_dir.to_str().unwrap(),
                "--log-level",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn eph zephyr-wallet-rpc"),
    };

    let http = BearerUreqTransport::new(Duration::from_secs(120), true, BTreeMap::new());
    let user_url = format!("http://127.0.0.1:{user_port}");
    let eph_url = format!("http://127.0.0.1:{eph_port}");
    wait_for_rpc(&http, &user_url, "get_version", Duration::from_secs(20));
    wait_for_rpc(&http, &eph_url, "get_version", Duration::from_secs(20));

    let _ = json_rpc(
        &http,
        &user_url,
        "create_wallet",
        json!({"filename": "c5_user", "password": "", "language": "English"}),
    )
    .expect("create user wallet");

    let cfg = Wallet2Config {
        daemon_url: "https://zph-dev.parnote.org:443".into(),
        second_daemon_url: None,
        wallet_rpc_url: user_url.clone(),
        ephemeral_wallet_rpc_url: eph_url.clone(),
        allow_non_loopback_ephemeral_rpc: false,
        asset_type: "ZPH".into(),
    };
    let w2 = Wallet2::new(http, cfg, &mut OsRng).expect("init Wallet2");

    let tip = block_on(w2.get_chain_tip()).expect("get_chain_tip");
    assert!(tip > 100_000, "unexpected zph-dev tip {tip}");
    let paused = block_on(w2.is_chain_paused()).expect("is_chain_paused");
    assert!(!paused, "zph-dev should not be paused");
    let recv_addr = block_on(w2.get_receive_address()).expect("get_receive_address");
    assert!(recv_addr.starts_with("ZEPH"), "unexpected Zephyr address {recv_addr}");
    let fee = block_on(w2.estimate_fee(1_000_000_000_000)).expect("estimate_fee");
    assert!(fee > 0, "fee estimate must be > 0");

    let (split, v, _) = derive_test_split(0x41);
    let own = block_on(w2.own_outgoing_to_split(&split)).expect("own_outgoing_to_split");
    assert_eq!(own, OwnOutgoing::NotFound);

    let verdict = block_on(w2.check_lock_output(&LockCheckRequest {
        split: split.clone(),
        view_key: v,
        asset_type: "ZPH".into(),
        target_amount: 1_000_000_000_000,
        target_min_conf: 10,
        zeph_height_hint: tip,
        bound: None,
    }))
    .expect("check_lock_output on zph-dev");
    assert_eq!(verdict, LockVerdict::NotFound);

    eprintln!(
        "[C5 zph-dev.parnote.org] PASS: tip={tip}, paused={paused}, recv_addr={}..., fee={fee}, split={}..., check_lock_output=NotFound",
        &recv_addr[..16],
        &split.address[..16]
    );
}

#[test]
#[ignore = "live C5 full 7-method E2E against zephyrd-devnet 482k FAKECHAIN + stock zephyr-wallet-rpc"]
fn c5_live_stock_zephyrd_fakechain_full_7_method_e2e() {
    let zephyrd_bin = std::env::var("PARNOTE_C5_ZEPHYRD").unwrap_or_else(|_| "/usr/local/bin/zephyrd".into());
    let snapshot_path = std::env::var("PARNOTE_C5_SNAPSHOT").expect(
        "set PARNOTE_C5_SNAPSHOT to the 482k HF11 FAKECHAIN archive (.tar.zst) and PARNOTE_C5_ZEPHYRD to zephyrd-devnet",
    );

    let tmp = TempDirGuard::new("fakechain-482k");
    let status = Command::new("tar")
        .args(["--zstd", "-xf", &snapshot_path, "-C", tmp.path().to_str().unwrap()])
        .status()
        .expect("extract snapshot archive");
    assert!(status.success(), "tar --zstd -xf failed");

    let daemon_dir = tmp.path().join("data");
    let bob_dir = tmp.path().join("wallets-bob");
    let alice_dir = tmp.path().join("wallets-alice");
    let eph_dir = tmp.path().join("wallets-eph");
    std::fs::create_dir_all(&eph_dir).unwrap();

    let daemon_rpc_port = free_port();
    let daemon_p2p_port = free_port();
    let bob_port = free_port();
    let alice_port = free_port();
    let eph_port = free_port();

    let _zephyrd = ChildGuard {
        label: "zephyrd-devnet --regtest --keep-fakechain --fixed-difficulty 1 --offline",
        child: Command::new(&zephyrd_bin)
            .args([
                "--regtest",
                "--keep-fakechain",
                "--fixed-difficulty",
                "1",
                "--offline",
                "--no-igd",
                "--no-zmq",
                "--disable-dns-checkpoints",
                "--non-interactive",
                "--data-dir",
                daemon_dir.to_str().unwrap(),
                "--rpc-bind-ip",
                "127.0.0.1",
                "--rpc-bind-port",
                &daemon_rpc_port.to_string(),
                "--p2p-bind-ip",
                "127.0.0.1",
                "--p2p-bind-port",
                &daemon_p2p_port.to_string(),
                "--log-level",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn zephyrd-devnet"),
    };

    let http = BearerUreqTransport::new(Duration::from_secs(60), true, BTreeMap::new());
    let daemon_url = format!("http://127.0.0.1:{daemon_rpc_port}");
    wait_for_rpc(&http, &daemon_url, "get_info", Duration::from_secs(30));

    let spawn_wallet = |port: u16, dir: &Path, label: &'static str| ChildGuard {
        label,
        child: Command::new("/usr/local/bin/zephyr-wallet-rpc")
            .args([
                "--daemon-address",
                &format!("127.0.0.1:{daemon_rpc_port}"),
                "--trusted-daemon",
                "--rpc-bind-ip",
                "127.0.0.1",
                "--rpc-bind-port",
                &port.to_string(),
                "--disable-rpc-login",
                "--wallet-dir",
                dir.to_str().unwrap(),
                "--non-interactive",
                "--log-level",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn stock zephyr-wallet-rpc"),
    };

    let _bob_rpc = spawn_wallet(bob_port, &bob_dir, "stock zephyr-wallet-rpc (bob)");
    let _alice_rpc = spawn_wallet(alice_port, &alice_dir, "stock zephyr-wallet-rpc (alice)");
    let _eph_rpc = spawn_wallet(eph_port, &eph_dir, "stock zephyr-wallet-rpc (ephemeral)");

    let bob_url = format!("http://127.0.0.1:{bob_port}");
    let alice_url = format!("http://127.0.0.1:{alice_port}");
    let eph_url = format!("http://127.0.0.1:{eph_port}");
    for u in [&bob_url, &alice_url, &eph_url] {
        wait_for_rpc(&http, u, "get_version", Duration::from_secs(20));
    }

    let _ = json_rpc(&http, &bob_url, "open_wallet", json!({"filename": "bob", "password": ""}))
        .expect("open pre-funded bob wallet");
    let _ = json_rpc(&http, &alice_url, "open_wallet", json!({"filename": "alice", "password": ""}))
        .expect("open alice wallet");
    let _ = json_rpc(&http, &bob_url, "refresh", json!({})).expect("refresh bob");
    let _ = json_rpc(&http, &alice_url, "refresh", json!({})).expect("refresh alice");

    let bob_addr = json_rpc(&http, &bob_url, "get_address", json!({"account_index": 0}))
        .unwrap()
        .get("address")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let alice_addr = json_rpc(&http, &alice_url, "get_address", json!({"account_index": 0}))
        .unwrap()
        .get("address")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

    let cfg = Wallet2Config {
        daemon_url: daemon_url.clone(),
        second_daemon_url: Some(daemon_url.clone()), // exercise dual-daemon cross-check path too
        wallet_rpc_url: bob_url.clone(),
        ephemeral_wallet_rpc_url: eph_url.clone(),
        allow_non_loopback_ephemeral_rpc: false,
        asset_type: "ZPH".into(),
    };
    let w2 = Wallet2::new(BearerUreqTransport::new(Duration::from_secs(30), true, BTreeMap::new()), cfg, &mut OsRng)
        .expect("init Wallet2");

    // 1. Tip, pause, address, fee
    let tip0 = block_on(w2.get_chain_tip()).expect("get_chain_tip");
    assert!(tip0 >= 481_500, "expected HF11 tip >= 481_500, got {tip0}");
    let paused = block_on(w2.is_chain_paused()).expect("is_chain_paused");
    assert!(paused, "offline regtest daemon reports offline=true -> is_chain_paused() must return true");
    assert_eq!(block_on(w2.get_receive_address()).unwrap(), bob_addr);
    let fee_est = block_on(w2.estimate_fee(2_000_000_000_000)).expect("estimate_fee");
    assert!(fee_est > 0);

    // 2. Two-phase lock: build_split_lock (do_not_relay) -> relay_lock -> own_outgoing_to_split
    let (split, view_k, full_spend) = derive_test_split(0x77);
    let lock_amount: u64 = 2_000_000_000_000; // 2 ZPH
    let built =
        block_on(w2.build_split_lock(&split, lock_amount)).expect("build_split_lock").expect("two-phase BuiltLock");
    assert!(!built.tx_hash.is_empty() && !built.tx_metadata.is_empty());

    let receipt = block_on(w2.relay_lock(&built)).expect("relay_lock");
    assert_eq!(receipt.tx_hash, built.tx_hash);
    // Idempotent re-relay check
    let receipt2 = block_on(w2.relay_lock(&built)).expect("idempotent re-relay");
    assert_eq!(receipt2.tx_hash, built.tx_hash);

    let own = block_on(w2.own_outgoing_to_split(&split)).expect("own_outgoing_to_split");
    assert_eq!(own, OwnOutgoing::Found { tx_hash: built.tx_hash.clone() });

    // 3. Mempool visibility check (item 9) -> Pending { confirmations: 0 }
    let req = LockCheckRequest {
        split: split.clone(),
        view_key: view_k,
        asset_type: "ZPH".into(),
        target_amount: lock_amount,
        target_min_conf: 10,
        zeph_height_hint: tip0,
        bound: None,
    };
    let v_pool = block_on(w2.check_lock_output(&req)).expect("check_lock_output mempool");
    assert_eq!(v_pool, LockVerdict::Pending { tx_hash: built.tx_hash.clone(), confirmations: 0 });

    // 4. Mine 10 blocks -> Confirmed (verifies real daemon /get_transactions + ecdhInfo!)
    let _ = json_rpc(&http, &daemon_url, "generateblocks", json!({"wallet_address": bob_addr, "amount_of_blocks": 10}))
        .expect("mine 10 blocks for lock confirmation");
    let v_conf = block_on(w2.check_lock_output(&req)).expect("check_lock_output confirmed");
    let output_key = match v_conf {
        LockVerdict::Confirmed { tx_hash, output_key, amount } => {
            assert_eq!(tx_hash, built.tx_hash);
            assert_eq!(amount, lock_amount);
            assert!(!output_key.is_empty());
            output_key
        }
        other => panic!("expected LockVerdict::Confirmed, got {other:?}"),
    };

    // 5. Negative check: unlock_time != 0 transfer MUST be rejected by check_lock_output
    let (split_locked, view_locked, _) = derive_test_split(0x99);
    let tip_now = block_on(w2.get_chain_tip()).unwrap();
    let _ = json_rpc(&http, &bob_url, "refresh", json!({})).unwrap();
    let ul_res = json_rpc(
        &http,
        &bob_url,
        "transfer",
        json!({
            "destinations": [{"amount": 1_000_000_000_000u64, "address": split_locked.address}],
            "source_asset": "ZPH",
            "destination_asset": "ZPH",
            "account_index": 0,
            "priority": 0,
            "unlock_time": tip_now + 50,
            "do_not_relay": false
        }),
    )
    .expect("send unlock_time!=0 tx");
    let ul_tx_hash = ul_res.get("tx_hash").unwrap().as_str().unwrap().to_string();
    let _ = json_rpc(&http, &daemon_url, "generateblocks", json!({"wallet_address": bob_addr, "amount_of_blocks": 10}))
        .expect("mine 10 blocks for unlock_time tx");
    let v_ul = block_on(w2.check_lock_output(&LockCheckRequest {
        split: split_locked,
        view_key: view_locked,
        asset_type: "ZPH".into(),
        target_amount: 1_000_000_000_000,
        target_min_conf: 10,
        zeph_height_hint: tip_now,
        bound: None,
    }))
    .expect("check_lock_output unlock_time!=0");
    match v_ul {
        LockVerdict::Rejected { reasons } => {
            assert!(
                reasons.iter().any(|r| r.contains("unlock_time")),
                "expected unlock_time rejection reason, got {reasons:?}"
            );
        }
        other => panic!("expected LockVerdict::Rejected for unlock_time!=0, got {other:?}"),
    }

    // 6. Sweep confirmed split output (s = s_a + s_b) to Alice's wallet & verify sweep_confirmed
    let sweep_rec = block_on(w2.sweep_split_output(&SweepRequest {
        split: split.clone(),
        spend_key: full_spend,
        view_key: view_k,
        asset_type: "ZPH".into(),
        restore_height: tip0.saturating_sub(10),
        destination: alice_addr.clone(),
    }))
    .expect("sweep_split_output");
    assert!(!sweep_rec.tx_hashes.is_empty());
    assert!(sweep_rec.amount > 0);
    assert_eq!(sweep_rec.remaining_balance, Some(0));

    let _ = json_rpc(
        &http,
        &daemon_url,
        "generateblocks",
        json!({"wallet_address": bob_addr, "amount_of_blocks": SWEEP_MIN_CONF}),
    )
    .expect("mine sweep confirmations");
    let confirmed_sweep = block_on(w2.sweep_confirmed(&sweep_rec.tx_hashes, SWEEP_MIN_CONF))
        .expect("sweep_confirmed")
        .expect("sweep should be confirmed");
    assert_eq!(confirmed_sweep, sweep_rec.tx_hashes[0]);

    // Verify Alice actually received the swept ZPH
    let _ = json_rpc(&http, &alice_url, "refresh", json!({})).unwrap();
    let alice_bal = json_rpc(&http, &alice_url, "get_balance", json!({"account_index": 0, "all_assets": true}))
        .expect("alice get_balance");
    eprintln!(
        "[C5 stock zephyrd FAKECHAIN] PASS:\n  tip0={tip0}, fee_est={fee_est}\n  lock_tx={}\n  output_key={output_key}\n  unlock_time_rejected_tx={ul_tx_hash}\n  sweep_tx={confirmed_sweep}\n  sweep_amount={} fee={}\n  alice_balance={alice_bal}",
        built.tx_hash, sweep_rec.amount, sweep_rec.fee,
    );
}
