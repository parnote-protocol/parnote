// SPDX-License-Identifier: MIT OR Apache-2.0
//! Unit & integration tests for `parnote-ffi-common` covering Carbon Phase 3.2
//! audit remediations (`P32-C-P0-1`, `P32-C-P1-1`, `P32-C-P1-2`, `P32-C-P1-3`,
//! `P32-C-P2-1`, `P32-C-P2-2`, `P32-C-P2-4`, `C6`).

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
use ed25519_dalek::{Signer, SigningKey};
#[cfg(feature = "native")]
use parnote_ffi_common::{callbacks::HostClockCallback, router_actor::RouterPriority};
use parnote_ffi_common::{
    callbacks::{HostHttpTransportCallback, HostWalHeadStore},
    check_split_address,
    clock::SharedFfiClock,
    derive_external_signer_root_checked,
    error::{CommonError, CommonResult},
    evaluate_lock_verdict, evaluate_lock_verdict_dual, external_signer_derivation_message,
    router_actor::RouterActor,
    transport::{FfiHttpTransport, is_public_ip, redact_url_for_error, scrub_url_in_err},
    types::{
        CommonBuiltLock, CommonClientConfig, CommonDisclosedDummyInput, CommonDisclosedNoteInput, CommonEndpointConfig,
        CommonHttpHeader, CommonHttpResponse, CommonLockCheckRequest, CommonLockVerdict, CommonNetwork,
        CommonPreparedStep, CommonSplitAddress, CommonSweepRequest, wallet_root_from_mnemonic_or_bytes,
    },
    wal_storage::FfiWalStorage,
    wallet_state::{BurnedKeysBackend, KeyAllocatorManager, WalletState},
};
use parnote_sdk_core::{
    hex,
    keys::WalletRoot,
    mirror::{
        chunk::{ReplayHead, SyncRecord},
        tail::Verified,
    },
    platform::Clock,
    swap::wal::Role,
    wallet::SplitAddress,
};
use serde_json::json;
use sha3::{Digest, Keccak256};

struct DummyHeadStore;
impl HostWalHeadStore for DummyHeadStore {
    fn read_head(&self, _swap_id_hex: String) -> CommonResult<Option<Vec<u8>>> {
        Ok(None)
    }
    fn write_head(&self, _swap_id_hex: String, _head: Vec<u8>) -> CommonResult<()> {
        Ok(())
    }
    fn delete_head(&self, _swap_id_hex: String) -> CommonResult<()> {
        Ok(())
    }
}

#[test]
fn p32_c_p2_1_is_public_ip_and_transport_caps() {
    // Private / special-use IPv4 must be rejected.
    for ip in [
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(100, 64, 0, 1), // CGNAT RFC 6598
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(255, 255, 255, 255),
    ] {
        assert!(!is_public_ip(IpAddr::V4(ip)), "expected {ip} to be non-public");
    }
    assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

    // Private / special-use IPv6 and IPv4-mapped loopback must be rejected.
    assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(!is_public_ip(IpAddr::V6("fe80::1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("fc00::1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("fd12:3456::1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("::ffff:10.0.0.1".parse().unwrap())));
    // P32-F-I-08 / R3-P32-C-I-1(2): well-known NAT64 (64:ff9b::/96, iOS DNS64)
    // delegates to is_public_ipv4 on the embedded IPv4 address (allowing public
    // destinations while still blocking private/loopback/link-local), while
    // local-use NAT64 (64:ff9b:1::/48), 6to4, and IPv4-compatible IPv6 stay blocked.
    assert!(is_public_ip(IpAddr::V6("64:ff9b::1.1.1.1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("64:ff9b::10.0.0.1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("64:ff9b::127.0.0.1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("64:ff9b:1::1.1.1.1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("64:ff9b:1::10.0.0.1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("2002:7f00:0001::1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("::1.2.3.4".parse().unwrap())));
    assert!(is_public_ip(IpAddr::V6("2606:4700:4700::1111".parse().unwrap())));

    // P32-F-I-08 / R3-P32-C-I-1(2): URL redaction and normalized URL scrubbing
    // must strip API keys in path, query, and userinfo even when ureq normalizes
    // the URL (for example adding a trailing slash or default port omission).
    let raw_secret_url = "https://user:pass@rpc.example.com:8443/v1/secret_key?api-key=TOPSECRET#frag";
    let redacted = redact_url_for_error(raw_secret_url);
    assert_eq!(redacted, "https://rpc.example.com:8443/<redacted>");
    assert!(!redacted.contains("TOPSECRET"));
    assert!(!redacted.contains("secret_key"));
    assert!(!redacted.contains("pass"));

    let unnormalized = "https://RPC.EXAMPLE.COM:443?api-key=SECRET_KEY_42";
    let normalized_in_err = format!("http failed for {}", url::Url::parse(unnormalized).unwrap().as_str());
    let scrubbed = scrub_url_in_err(normalized_in_err, unnormalized);
    assert!(!scrubbed.contains("SECRET_KEY_42"), "normalized URL in error must be scrubbed: {scrubbed}");
    assert!(scrubbed.contains("https://rpc.example.com/<redacted>"));

    // Host transport must route fetch_get through `get(...)` and enforce the 32 MiB cap.
    struct MockHostHttp {
        oversized: bool,
        get_calls: AtomicU64,
        post_calls: AtomicU64,
    }
    impl HostHttpTransportCallback for MockHostHttp {
        fn post(
            &self,
            _url: String,
            _headers: Vec<CommonHttpHeader>,
            _body: Vec<u8>,
        ) -> CommonResult<CommonHttpResponse> {
            self.post_calls.fetch_add(1, Ordering::SeqCst);
            Ok(CommonHttpResponse { status: 200, retry_after_s: None, body: vec![0u8; 4] })
        }
        fn get(&self, _url: String, _headers: Vec<CommonHttpHeader>) -> CommonResult<CommonHttpResponse> {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            let len = if self.oversized { 32 * 1024 * 1024 + 1 } else { 16 };
            Ok(CommonHttpResponse { status: 200, retry_after_s: None, body: vec![0x41u8; len] })
        }
    }

    let ok_host =
        Arc::new(MockHostHttp { oversized: false, get_calls: AtomicU64::new(0), post_calls: AtomicU64::new(0) });
    let t_ok = FfiHttpTransport::new(Duration::from_secs(5), false, Default::default(), Some(ok_host.clone()));
    let resp = t_ok.fetch_get("https://registry.example.com/parnote-registry.json").unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(ok_host.get_calls.load(Ordering::SeqCst), 1);
    assert_eq!(ok_host.post_calls.load(Ordering::SeqCst), 0);

    let big_host =
        Arc::new(MockHostHttp { oversized: true, get_calls: AtomicU64::new(0), post_calls: AtomicU64::new(0) });
    let t_big = FfiHttpTransport::new(Duration::from_secs(5), false, Default::default(), Some(big_host));
    assert!(t_big.fetch_get("https://registry.example.com/parnote-registry.json").is_err());
}

#[test]
fn p32_c_p1_3_all_zero_root_and_wal_head_rules() {
    // Reject all-zero 64-byte root_bytes.
    let zero_res = wallet_root_from_mnemonic_or_bytes(None, String::new(), Some(vec![0u8; 64]));
    assert!(matches!(zero_res, Err(CommonError::Refused { .. })));

    // Reject providing both head_path and head_store simultaneously.
    let tmp_dir = std::env::temp_dir();
    let wal_both = tmp_dir.join("unused_parnote_both.wal");
    let head_both = tmp_dir.join("unused_parnote_both.head");
    let wal_no_head = tmp_dir.join("unused_no_head.wal");
    let both =
        FfiWalStorage::open(wal_both.to_str(), head_both.to_str(), "aa".repeat(32), Some(Arc::new(DummyHeadStore)));
    assert!(both.is_err());

    // In production builds (`not(feature = "devnet")`), reject volatile MemWal and
    // missing separated head store, and refuse burning keys without durable store.
    #[cfg(not(feature = "devnet"))]
    {
        assert!(FfiWalStorage::open(None, None, "aa".repeat(32), None).is_err());
        assert!(FfiWalStorage::open(wal_no_head.to_str(), None, "aa".repeat(32), None).is_err());
        let burned = parnote_sdk_core::note::burned::BurnedKeys::new();
        assert!(matches!(BurnedKeysBackend::None.save_atomic(&burned), Err(CommonError::Config { .. })));
    }
    let _ = wal_no_head;
    let _ = BurnedKeysBackend::None;
}

#[test]
fn p32_c_p2_2_redacted_debug_and_checked_external_signer() {
    let secret_spend = "deadbeef".repeat(8);
    let secret_view = "cafebabe".repeat(8);
    let secret_token = "super_secret_bearer_token_98765";
    let secret_blind = "1234abcd".repeat(8);
    let secret_nonce = "99887766".repeat(8);
    let split = CommonSplitAddress {
        prefix: 0x12,
        spend_hex: "11".repeat(32),
        view_hex: "22".repeat(32),
        address: "ZEPH_SPLIT_ADDR".into(),
    };

    let sweep_dbg = format!(
        "{:?}",
        CommonSweepRequest {
            split: split.clone(),
            spend_key_hex: secret_spend.clone(),
            view_key_hex: secret_view.clone(),
            asset_type: "ZEPH".into(),
            restore_height: 100,
            destination: "DEST".into(),
        }
    );
    assert!(!sweep_dbg.contains(&secret_spend));
    assert!(!sweep_dbg.contains(&secret_view));
    assert!(sweep_dbg.contains("<redacted>"));

    let lock_req_dbg = format!(
        "{:?}",
        CommonLockCheckRequest {
            split: split.clone(),
            view_key_hex: secret_view.clone(),
            asset_type: "ZEPH".into(),
            target_amount: 100,
            target_min_conf: 10,
            zeph_height_hint: 50,
            bound_tx_hash: None,
            bound_output_key: None,
        }
    );
    assert!(!lock_req_dbg.contains(&secret_view));

    let built_dbg =
        format!("{:?}", CommonBuiltLock { tx_hash: "h1".into(), tx_metadata: vec![0xDE, 0xAD, 0xBE, 0xEF], fee: 1 });
    assert!(!built_dbg.contains("222")); // 0xDE decimal
    assert!(built_dbg.contains("tx_metadata_len: 4"));

    let prep_dbg = format!("{:?}", CommonPreparedStep::RelayLock { tx_hash: "h2".into(), tx_metadata: vec![0xAB; 12] });
    assert!(!prep_dbg.contains("171"));
    assert!(prep_dbg.contains("tx_metadata_len: 12"));

    let ep_dbg = format!(
        "{:?}",
        CommonEndpointConfig {
            url: "https://rpc.example".into(),
            wss_url: None,
            operator_id: "op1".into(),
            caps: vec!["quorum".into()],
            rps_cap: 10,
            daily_budget: None,
            monthly_budget: None,
            bearer_token: Some(secret_token.into()),
        }
    );
    assert!(!ep_dbg.contains(secret_token));
    assert!(ep_dbg.contains("<redacted>"));

    let hdr_dbg =
        format!("{:?}", CommonHttpHeader { name: "Authorization".into(), value: format!("Bearer {secret_token}") });
    assert!(!hdr_dbg.contains(secret_token));

    let note_dbg = format!(
        "{:?}",
        CommonDisclosedNoteInput {
            created_in_sig_b58: "sig".into(),
            leaf_index: 0,
            amount: 10,
            blind_hex: secret_blind.clone(),
            key_index: 0,
            include_ct_disclosure: false,
            view_account: 0,
        }
    );
    assert!(!note_dbg.contains(&secret_blind));

    let dummy_dbg =
        format!("{:?}", CommonDisclosedDummyInput { spent_in_sig_b58: "sig".into(), nonce_hex: secret_nonce.clone() });
    assert!(!dummy_dbg.contains(&secret_nonce));

    // Checked two-signature external signer derivation.
    let signer = SigningKey::from_bytes(&[0x44u8; 32]);
    let wallet_b58 = bs58::encode(signer.verifying_key().to_bytes()).into_string();
    let pool_b58 = bs58::encode([0x11u8; 32]).into_string();
    let msg = external_signer_derivation_message(wallet_b58.clone(), CommonNetwork::Devnet, pool_b58.clone()).unwrap();
    let sig = signer.sign(&msg).to_bytes().to_vec();
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x01;

    let ok_root = derive_external_signer_root_checked(
        wallet_b58.clone(),
        CommonNetwork::Devnet,
        pool_b58.clone(),
        sig.clone(),
        sig.clone(),
        Some("strong-pass".into()),
        false,
    )
    .unwrap();
    assert_eq!(ok_root.len(), 64);

    assert!(
        derive_external_signer_root_checked(
            wallet_b58,
            CommonNetwork::Devnet,
            pool_b58,
            sig,
            bad_sig,
            Some("strong-pass".into()),
            false,
        )
        .is_err()
    );
}

#[test]
#[cfg(feature = "native")]
fn p32_c_p0_1_shared_clock_advances_and_clamps_backwards() {
    let sys = SharedFfiClock::new(None);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(sys.has_boottime_source(), "Linux/Android SharedFfiClock must track /proc/uptime boottime");
    let t0 = sys.monotonic_ms();
    std::thread::sleep(Duration::from_millis(15));
    let t1 = sys.monotonic_ms();
    assert!(t1 > t0, "persistent SharedFfiClock(None) must advance over real elapsed time ({t0} -> {t1})");

    struct BackwardsClock(AtomicU64);
    impl HostClockCallback for BackwardsClock {
        fn device_utc(&self) -> CommonResult<i64> {
            Ok(1_900_000_000)
        }
        fn monotonic_ms(&self) -> CommonResult<u64> {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 { Ok(50_000) } else { Ok(10_000) }
        }
    }
    let host = SharedFfiClock::new(Some(Arc::new(BackwardsClock(AtomicU64::new(0)))));
    assert_eq!(host.monotonic_ms(), 50_000);
    assert_eq!(host.monotonic_ms(), 50_000, "backwards host clock jump must be clamped monotonically");

    // P32-F-P2-04: failing HostClockCallback must propagate errors via checked_*
    // and never panic or move backwards through infallible Clock trait.
    struct FailingClock(AtomicU64);
    impl HostClockCallback for FailingClock {
        fn device_utc(&self) -> CommonResult<i64> {
            Err(CommonError::Other { message: "clock exception".into() })
        }
        fn monotonic_ms(&self) -> CommonResult<u64> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(42_000)
            } else {
                Err(CommonError::Other { message: "clock exception".into() })
            }
        }
    }
    let failing = SharedFfiClock::new(Some(Arc::new(FailingClock(AtomicU64::new(0)))));
    assert_eq!(failing.checked_monotonic_ms().unwrap(), 42_000);
    assert!(matches!(failing.checked_device_utc(), Err(CommonError::Other { .. })));
    assert!(matches!(failing.checked_monotonic_ms(), Err(CommonError::Other { .. })));
    assert_eq!(failing.device_utc(), 0);
    assert_eq!(failing.monotonic_ms(), 42_000);
}

#[test]
fn p32_c_p2_4_check_split_address_and_evaluate_lock_verdict() {
    let s = Scalar::from_bytes_mod_order([0x17u8; 32]);
    let v = Scalar::from_bytes_mod_order([0x29u8; 32]);
    let s_pub = (ED25519_BASEPOINT_TABLE * &s).compress().to_bytes();
    let split = SplitAddress::for_prefix(0xb8, s_pub, &v).unwrap();
    let common_split = CommonSplitAddress::from_core(&split);
    let vk_hex = hex::encode(&v.to_bytes());
    let sk_hex = hex::encode(&s.to_bytes());

    check_split_address(common_split.clone(), vk_hex.clone(), Some(sk_hex)).unwrap();
    let wrong_vk = hex::encode(&Scalar::from_bytes_mod_order([0x33u8; 32]).to_bytes());
    assert!(check_split_address(common_split.clone(), wrong_vk, None).is_err());

    // Build a valid RingCT v2 tx JSON and verify evaluate_lock_verdict accepts
    // the exact amount and rejects a tampered ecdhInfo.amount.
    let r_scalar = Scalar::from_bytes_mod_order([0x51u8; 32]);
    let r_pub = (ED25519_BASEPOINT_TABLE * &r_scalar).compress().to_bytes();
    let shared_pt = (r_scalar * Scalar::from(8u64) * (ED25519_BASEPOINT_TABLE * &v)).compress().to_bytes();
    let mut h_der = Keccak256::new();
    h_der.update(shared_pt);
    h_der.update([0u8]); // vout = 0 varint
    let hs = Scalar::from_bytes_mod_order(h_der.finalize().into());
    let mut h_mask = Keccak256::new();
    h_mask.update(b"amount");
    h_mask.update(hs.to_bytes());
    let mask_hash: [u8; 32] = h_mask.finalize().into();

    let amount = 500_000_000_000u64;
    let mut enc_amt = amount.to_le_bytes();
    for i in 0..8 {
        enc_amt[i] ^= mask_hash[i];
    }
    let out_key = ((ED25519_BASEPOINT_TABLE * &hs) + (ED25519_BASEPOINT_TABLE * &s)).compress().to_bytes();
    let mut extra = vec![0x01u8];
    extra.extend_from_slice(&r_pub);

    let tx_hash = "ab".repeat(32);
    let incoming = json!([{
        "tx_hash": tx_hash,
        "pubkey": hex::encode(&out_key),
        "amount": amount,
        "asset_type": "ZPH",
        "key_image": "00".repeat(32),
        "global_index": 1,
        "subaddr_index": { "major": 0, "minor": 0 },
        "frozen": false,
        "unlocked": true
    }])
    .to_string();
    let daemon_ok = json!([{
        "tx_hash": tx_hash,
        "in_pool": false,
        "double_spend_seen": false,
        "block_height": 1000,
        "confirmations": 30,
        "as_json": serde_json::to_string(&json!({
            "version": 3,
            "unlock_time": 0,
            "extra": extra,
            "vout": [{
                "amount": 0,
                "target": { "tagged_key": { "key": hex::encode(&out_key), "asset_type": "ZPH" } }
            }],
            "rct_signatures": {
                "type": 6,
                "ecdhInfo": [{ "amount": hex::encode(&enc_amt) }]
            }
        })).unwrap()
    }])
    .to_string();

    let verdict = evaluate_lock_verdict(
        incoming.clone(),
        daemon_ok,
        common_split.clone(),
        vk_hex.clone(),
        "ZPH".into(),
        amount,
        30,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        verdict,
        CommonLockVerdict::Confirmed { tx_hash: tx_hash.clone(), output_key: hex::encode(&out_key), amount }
    );

    // Phase 3.5b: the expected asset must be an enabled wire asset. The pre-V2
    // name "ZEPH" (or any other string) fails closed even when the output
    // carries the same string.
    let zeph_incoming = incoming.replace("\"ZPH\"", "\"ZEPH\"");
    let zeph_daemon = json!([{
        "tx_hash": tx_hash,
        "in_pool": false,
        "double_spend_seen": false,
        "block_height": 1000,
        "confirmations": 30,
        "as_json": serde_json::to_string(&json!({
            "version": 3,
            "unlock_time": 0,
            "extra": extra,
            "vout": [{
                "amount": 0,
                "target": { "tagged_key": { "key": hex::encode(&out_key), "asset_type": "ZEPH" } }
            }],
            "rct_signatures": { "type": 6, "ecdhInfo": [{ "amount": hex::encode(&enc_amt) }] }
        })).unwrap()
    }])
    .to_string();
    let zeph = evaluate_lock_verdict(
        zeph_incoming,
        zeph_daemon,
        common_split.clone(),
        vk_hex.clone(),
        "ZEPH".into(),
        amount,
        30,
        None,
        None,
    )
    .unwrap();
    assert!(matches!(zeph, CommonLockVerdict::Rejected { .. }), "{zeph:?}");

    // Tamper encrypted amount byte -> must fail closed as Rejected!
    let mut bad_enc = enc_amt;
    bad_enc[0] ^= 0x01;
    let daemon_bad = json!([{
        "tx_hash": tx_hash,
        "in_pool": false,
        "double_spend_seen": false,
        "block_height": 1000,
        "confirmations": 30,
        "as_json": serde_json::to_string(&json!({
            "version": 3,
            "unlock_time": 0,
            "extra": extra,
            "vout": [{
                "amount": 0,
                "target": { "tagged_key": { "key": hex::encode(&out_key), "asset_type": "ZPH" } }
            }],
            "rct_signatures": {
                "type": 6,
                "ecdhInfo": [{ "amount": hex::encode(&bad_enc) }]
            }
        })).unwrap()
    }])
    .to_string();
    let bad_verdict = evaluate_lock_verdict(
        incoming.clone(),
        daemon_bad,
        common_split.clone(),
        vk_hex.clone(),
        "ZPH".into(),
        amount,
        30,
        None,
        None,
    )
    .unwrap();
    assert!(matches!(bad_verdict, CommonLockVerdict::Rejected { .. }), "tampered RingCT v2 amount must be Rejected");

    // P32-F-P2-01: absent rct_signatures.ecdhInfo on non-coinbase must fail closed as Rejected!
    let daemon_no_ecdh = json!([{
        "tx_hash": tx_hash,
        "in_pool": false,
        "double_spend_seen": false,
        "block_height": 1000,
        "confirmations": 30,
        "as_json": serde_json::to_string(&json!({
            "version": 3,
            "unlock_time": 0,
            "extra": extra,
            "vout": [{
                "amount": 0,
                "target": { "tagged_key": { "key": hex::encode(&out_key), "asset_type": "ZPH" } }
            }]
        })).unwrap()
    }])
    .to_string();
    let no_ecdh_verdict = evaluate_lock_verdict(
        incoming.clone(),
        daemon_no_ecdh,
        common_split.clone(),
        vk_hex.clone(),
        "ZPH".into(),
        amount,
        30,
        None,
        None,
    )
    .unwrap();
    assert!(
        matches!(no_ecdh_verdict, CommonLockVerdict::Rejected { .. }),
        "absent rct_signatures.ecdhInfo on non-coinbase must be Rejected"
    );

    // P32-F-P1-01: dual-daemon cross-check (agreement, conservative clamping, skew/fork rejection).
    let make_daemon_resp = |confs: u64, blk_hash: &str| {
        let tx_resp = json!({
            "status": "OK",
            "txs": [{
                "tx_hash": tx_hash,
                "in_pool": false,
                "double_spend_seen": false,
                "block_height": 1000,
                "confirmations": confs,
                "as_json": serde_json::to_string(&json!({
                    "version": 3,
                    "unlock_time": 0,
                    "extra": extra,
                    "vout": [{
                        "amount": 0,
                        "target": { "tagged_key": { "key": hex::encode(&out_key), "asset_type": "ZPH" } }
                    }],
                    "rct_signatures": {
                        "type": 6,
                        "ecdhInfo": [{ "amount": hex::encode(&enc_amt) }]
                    }
                })).unwrap()
            }]
        })
        .to_string();
        let hdr_resp = json!([
            {
                "result": {
                    "status": "OK",
                    "block_header": {
                        "height": 1000,
                        "hash": blk_hash,
                        "depth": confs.saturating_sub(1),
                        "orphan_status": false
                    }
                }
            }
        ])
        .to_string();
        (tx_resp, hdr_resp)
    };
    let (p_tx, p_hdr) = make_daemon_resp(32, "11".repeat(32).as_str());
    let (s_tx_ok, s_hdr_ok) = make_daemon_resp(30, "11".repeat(32).as_str());
    let dual_ok = evaluate_lock_verdict_dual(
        incoming.clone(),
        p_tx.clone(),
        s_tx_ok,
        p_hdr.clone(),
        s_hdr_ok,
        common_split.clone(),
        vk_hex.clone(),
        "ZPH".into(),
        amount,
        30,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        dual_ok,
        CommonLockVerdict::Confirmed { tx_hash: tx_hash.clone(), output_key: hex::encode(&out_key), amount }
    );

    // Conservative min(32, 29) = 29 < 30 -> still Pending.
    let (s_tx_low, s_hdr_low) = make_daemon_resp(29, "11".repeat(32).as_str());
    let dual_low = evaluate_lock_verdict_dual(
        incoming.clone(),
        p_tx.clone(),
        s_tx_low,
        p_hdr.clone(),
        s_hdr_low,
        common_split.clone(),
        vk_hex.clone(),
        "ZPH".into(),
        amount,
        30,
        None,
        None,
    )
    .unwrap();
    assert!(matches!(dual_low, CommonLockVerdict::Pending { confirmations: 29, .. }));

    // Skew > 5 (32 vs 40) -> Err!
    let (s_tx_skew, s_hdr_skew) = make_daemon_resp(40, "11".repeat(32).as_str());
    assert!(
        evaluate_lock_verdict_dual(
            incoming.clone(),
            p_tx.clone(),
            s_tx_skew,
            p_hdr.clone(),
            s_hdr_skew,
            common_split.clone(),
            vk_hex.clone(),
            "ZPH".into(),
            amount,
            30,
            None,
            None,
        )
        .is_err()
    );

    // Forked block hash at height 1000 -> Err!
    let (s_tx_fork, s_hdr_fork) = make_daemon_resp(32, "22".repeat(32).as_str());
    assert!(
        evaluate_lock_verdict_dual(
            incoming,
            p_tx,
            s_tx_fork,
            p_hdr,
            s_hdr_fork,
            common_split,
            vk_hex,
            "ZPH".into(),
            amount,
            30,
            None,
            None,
        )
        .is_err()
    );
}

#[test]
fn p32_c_p1_1_wallet_state_prefix_zero_and_partial_prefix_cursor() {
    let root = WalletRoot::from_bytes([0x77u8; 64]);
    let mut ws = WalletState::new(None, None).unwrap();
    let start = ReplayHead::genesis();

    let acc0 = parnote_sdk_core::pool::sync_step_raw(
        &start.acc,
        true,
        &[0x03u8; 32],
        &[0x04u8; 32],
        &[0x01u8; 32],
        &[0x02u8; 32],
        &[0u8; 89],
        &[0u8; 89],
    );
    let rec0 = SyncRecord {
        signature: [0x11u8; 64],
        slot: 100,
        leaf_idx: 0,
        nf_0: [0x01u8; 32],
        nf_1: [0x02u8; 32],
        cm_0: [0x03u8; 32],
        cm_1: [0x04u8; 32],
        inserted: true,
        ct_0: [0u8; 89],
        ct_1: [0u8; 89],
        acc_after: acc0,
    };
    let acc1 = parnote_sdk_core::pool::sync_step_raw(
        &acc0,
        true,
        &[0x07u8; 32],
        &[0x08u8; 32],
        &[0x05u8; 32],
        &[0x06u8; 32],
        &[0u8; 89],
        &[0u8; 89],
    );
    let rec1 = SyncRecord {
        signature: [0x22u8; 64],
        slot: 101,
        leaf_idx: 2,
        nf_0: [0x05u8; 32],
        nf_1: [0x06u8; 32],
        cm_0: [0x07u8; 32],
        cm_1: [0x08u8; 32],
        inserted: true,
        ct_0: [0u8; 89],
        ct_1: [0u8; 89],
        acc_after: acc1,
    };
    let mut full_head = start;
    full_head.apply(&rec0).unwrap();
    full_head.apply(&rec1).unwrap();

    // Verified::Prefix(0) must apply ZERO records and leave head/tree/cursor untouched!
    let (applied0, _, _) = ws
        .apply_authenticated_records(&root, start, full_head, &[rec0.clone(), rec1.clone()], Verified::Prefix(0), &[0])
        .unwrap();
    assert_eq!(applied0, 0);
    assert_eq!(ws.head, start);
    assert_eq!(ws.tree.len(), 0);
    assert!(ws.last_synced_signature.is_none());

    // Verified::Prefix(1) must apply ONLY rec0 and set cursor to rec0.signature.
    let (applied1, _, _) = ws
        .apply_authenticated_records(&root, start, full_head, &[rec0.clone(), rec1], Verified::Prefix(1), &[0])
        .unwrap();
    assert_eq!(applied1, 1);
    assert_eq!(ws.tree.len(), 2);
    assert_eq!(ws.head.last_slot, 100);
    assert_eq!(ws.last_synced_signature, Some(rec0.signature));
    let mut expected_head = start;
    expected_head.apply(&rec0).unwrap();
    assert_eq!(ws.head, expected_head);
}

#[test]
#[cfg(feature = "native")]
fn p32_f_p2_05_router_actor_high_priority_preempts_queued_background_jobs() {
    use std::sync::{Barrier, Mutex};

    let cfg = CommonClientConfig {
        endpoints: vec![
            CommonEndpointConfig {
                url: "https://op1.example.com".into(),
                wss_url: None,
                operator_id: "op1".into(),
                caps: vec!["quorum".into()],
                rps_cap: 100,
                daily_budget: None,
                monthly_budget: None,
                bearer_token: None,
            },
            CommonEndpointConfig {
                url: "https://op2.example.com".into(),
                wss_url: None,
                operator_id: "op2".into(),
                caps: vec!["quorum".into()],
                rps_cap: 100,
                daily_budget: None,
                monthly_budget: None,
                bearer_token: None,
            },
        ],
        registry_url: None,
        registry_signer_pubkey: None,
        safety_allow_registry: false,
        allow_private_urls: false,
        http_timeout_ms: 5_000,
        rent_ttl_ms: 60_000,
        max_cache_entries: 128,
        burned_keys_path: None,
        key_allocator_path: None,
    };
    let actor = Arc::new(RouterActor::spawn(&cfg, SharedFfiClock::new(None), None).unwrap());
    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    // Occupy the worker thread with a blocker job so subsequent submissions queue up.
    let started = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let actor_b0 = Arc::clone(&actor);
    let started_c = Arc::clone(&started);
    let release_c = Arc::clone(&release);
    let order_b0 = Arc::clone(&order);
    let t_b0 = std::thread::spawn(move || {
        actor_b0
            .exec_with_priority(RouterPriority::Background, move |_, _, _| {
                started_c.wait();
                release_c.wait();
                order_b0.lock().unwrap().push("bg0");
                Ok(())
            })
            .unwrap();
    });
    started.wait();

    // Queue a background job first, then a high-priority swap job.
    let actor_b1 = Arc::clone(&actor);
    let order_b1 = Arc::clone(&order);
    let t_b1 = std::thread::spawn(move || {
        actor_b1
            .exec_with_priority(RouterPriority::Background, move |_, _, _| {
                order_b1.lock().unwrap().push("bg1");
                Ok(())
            })
            .unwrap();
    });
    while actor.pending_counts().1 < 1 {
        std::thread::yield_now();
    }

    let actor_hi = Arc::clone(&actor);
    let order_hi = Arc::clone(&order);
    let t_hi = std::thread::spawn(move || {
        actor_hi
            .exec_high(move |_, _, _| {
                order_hi.lock().unwrap().push("high");
                Ok(())
            })
            .unwrap();
    });
    while actor.pending_counts().0 < 1 {
        std::thread::yield_now();
    }

    // Release bg0: worker must run `high` strictly before `bg1`.
    release.wait();
    t_b0.join().unwrap();
    t_hi.join().unwrap();
    t_b1.join().unwrap();

    assert_eq!(*order.lock().unwrap(), vec!["bg0", "high", "bg1"]);
}

#[test]
fn p32_f_p2_02_key_allocator_manager_persists_and_enforces_exclusivity() {
    let dir = std::env::temp_dir().join(format!(
        "parnote_key_alloc_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("key_alloc.json");
    let path_str = path.to_string_lossy().to_string();

    // Production builds refuse missing key_allocator backend.
    #[cfg(not(feature = "devnet"))]
    assert!(matches!(KeyAllocatorManager::new(None, None), Err(CommonError::Config { .. })));

    {
        let mut mgr = KeyAllocatorManager::new(Some(&path_str), None).unwrap();
        assert_eq!(mgr.allocate(Role::Alice).unwrap(), 0);
        assert_eq!(mgr.allocate(Role::Alice).unwrap(), 1);
        assert!(mgr.bind_or_reserve_for_open(Role::Alice, 0, "swap_a").unwrap());
        // P32-R3-F-I-03: idempotent retry for the SAME swap_id returns Ok(false) (not newly reserved).
        assert!(!mgr.bind_or_reserve_for_open(Role::Alice, 0, "swap_a").unwrap());
        // Re-using in-use index 0 for a different swap must fail.
        assert!(matches!(mgr.bind_or_reserve_for_open(Role::Alice, 0, "swap_b"), Err(CommonError::Refused { .. })));
        // Recording on-chain evidence on index 0 permanently prevents reuse even after mark_abandoned.
        mgr.record_on_chain_evidence(Role::Alice, 0).unwrap();
        mgr.mark_abandoned(Role::Alice, 0).unwrap();
        assert!(matches!(mgr.bind_or_reserve_for_open(Role::Alice, 0, "swap_b2"), Err(CommonError::Refused { .. })));
        // Evidenced index 0 can still be resumed by its swap.
        mgr.reserve_for_resume(Role::Alice, 0, "swap_a").unwrap();
        // Unused index 1 can be abandoned and returned for reuse.
        mgr.mark_abandoned(Role::Alice, 1).unwrap();
    }

    // Reload from disk: next allocation must NOT restart at 0 (evidenced), must
    // reuse abandoned index 1, and then advance to 2.
    {
        let mut reloaded = KeyAllocatorManager::new(Some(&path_str), None).unwrap();
        assert!(matches!(
            reloaded.bind_or_reserve_for_open(Role::Alice, 0, "swap_c"),
            Err(CommonError::Refused { .. })
        ));
        assert_eq!(reloaded.allocate(Role::Alice).unwrap(), 1);
        assert_eq!(reloaded.allocate(Role::Alice).unwrap(), 2);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Builds without `native` (the browser Worker): no system clock exists, so a
/// client clock without a host callback fails closed (epoch 0 trips the skew
/// veto), and the inline router refuses a re-entrant call instead of
/// deadlocking the single Worker thread.
#[test]
#[cfg(not(feature = "native"))]
fn inline_runtime_fails_closed_without_host_clock_and_refuses_reentrancy() {
    let missing = SharedFfiClock::new(None);
    assert!(missing.checked_device_utc().is_err());
    assert!(missing.checked_monotonic_ms().is_err());
    assert_eq!(missing.device_utc(), 0);
    assert!(!missing.is_host_supplied());

    let ep = |url: &str, op: &str| CommonEndpointConfig {
        url: url.into(),
        wss_url: None,
        operator_id: op.into(),
        caps: vec!["quorum".into()],
        rps_cap: 100,
        daily_budget: None,
        monthly_budget: None,
        bearer_token: None,
    };
    let cfg = CommonClientConfig {
        endpoints: vec![ep("https://op1.example.com", "op1"), ep("https://op2.example.com", "op2")],
        registry_url: None,
        registry_signer_pubkey: None,
        safety_allow_registry: false,
        allow_private_urls: false,
        http_timeout_ms: 5_000,
        rent_ttl_ms: 60_000,
        max_cache_entries: 128,
        burned_keys_path: None,
        key_allocator_path: None,
    };
    let actor = Arc::new(RouterActor::spawn(&cfg, SharedFfiClock::new(None), None).unwrap());
    assert_eq!(actor.worker_thread_id(), std::thread::current().id());
    assert_eq!(actor.pending_counts(), (0, 0));
    let inner = Arc::clone(&actor);
    let r = actor.exec_high(move |_, _, _| {
        let nested = inner.exec(|_, _, _| Ok(1u8));
        assert!(matches!(nested, Err(CommonError::Refused { .. })), "re-entrant call must be refused");
        Ok(7u8)
    });
    assert_eq!(r.unwrap(), 7);
    // Without a host transport every call fails closed (no built-in HTTP).
    let r = actor.exec(|router, _, _| {
        Ok(parnote_ffi_common::rt::block_on(router.call(
            parnote_sdk_core::rpc::Route::Generic,
            "getHealth",
            serde_json::json!([]),
        ))
        .is_err())
    });
    assert!(r.unwrap());
}

/// Carbon S2 H-01: verifies all multi-persona & gap-extension key-burn vectors:
/// 1. Switching `view_account` (even with 0 new tail records) rescans `records[0..]`
///    and discovers earlier notes belonging to the new persona.
/// 2. Gap-window extension + out-of-order pool records run as a fixed-point loop
///    so a high-index note near the tail extends the scan window over earlier records.
/// 3. `rescan_for_origin_receipt` discovers unspent notes on explicit high key indices
///    and across all known personas before `check_disclosable` can burn `sk_j`.
#[test]
fn carbon_s2_h01_wallet_state_rescan_view_accounts_gap_extension_and_out_of_order() {
    use parnote_sdk_core::{
        keys::WalletRoot,
        mirror::{
            chunk::{ReplayHead, SyncRecord},
            tail::Verified,
        },
        note::{commitment, encryption, owner_pk, receipt::check_disclosable},
        pool::sync_step_raw,
    };

    let root = WalletRoot::from_bytes([0x5Au8; 64]);
    let mut rng = rand_core::OsRng;

    let mut acc = ReplayHead::genesis().acc;
    let mut leaf_cursor = 0u64;
    let mut make_note_rec = |key_index: u32, view_account: u32, amount: u64, slot: u64, sig_byte: u8| -> SyncRecord {
        let sk = root.pool_sk(key_index).unwrap();
        let pk = owner_pk(&sk).unwrap();
        let mut blind = [0u8; 32];
        blind[1] = sig_byte;
        blind[2] = key_index as u8;
        let cm = commitment(amount, &pk, &blind).unwrap();
        let view_sec = root.note_view_secret_for(view_account);
        let view_pub = encryption::view_public(&view_sec);
        let ct = encryption::encrypt(&mut rng, &view_pub, amount, &blind).unwrap();
        let cm_1 = [
            0u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            sig_byte.max(1),
        ];
        let nf_0 = [sig_byte.wrapping_add(100); 32];
        let nf_1 = [sig_byte.wrapping_add(150); 32];
        acc = sync_step_raw(&acc, true, &cm, &cm_1, &nf_0, &nf_1, &ct, &[0u8; 89]);
        let leaf_idx = leaf_cursor;
        leaf_cursor += 2;
        SyncRecord {
            slot,
            signature: [sig_byte; 64],
            inserted: true,
            leaf_idx,
            cm_0: cm,
            cm_1,
            nf_0,
            nf_1,
            ct_0: ct,
            ct_1: [0u8; 89],
            acc_after: acc,
        }
    };

    // Record 0: persona 1 note at key_index = 25 (out-of-order: initially above 0 + DEFAULT_GAP_LIMIT = 20!)
    // Record 1: persona 0 note at key_index = 15 (within 0..=20 -> extends highest_used_key to 16 -> window 0..=36)
    // Record 2: persona 1 note at key_index = 1 (different view_account from [0])
    // Record 3: persona 0 note at key_index = 55 (far above gap window, tested via rescan_for_origin_receipt)
    let r0 = make_note_rec(25, 1, 100_000, 10, 1);
    let r1 = make_note_rec(15, 0, 200_000, 11, 2);
    let r2 = make_note_rec(1, 1, 300_000, 12, 3);
    let r3 = make_note_rec(55, 0, 400_000, 13, 4);
    let recs = vec![r0.clone(), r1.clone(), r2.clone(), r3.clone()];

    let start_head = ReplayHead::genesis();
    let mut new_head = start_head;
    for r in &recs {
        new_head.apply(r).unwrap();
    }

    let mut ws = WalletState::new(None, None).unwrap();

    // Sync ONLY view_account = [0]: should discover r1 (key_index = 15, persona 0),
    // advancing highest_used_key to 16. Persona 1's r0 & r2 are not yet scanned.
    let (applied, found0, _) =
        ws.apply_authenticated_records(&root, start_head, new_head, &recs, Verified::Head, &[0]).unwrap();
    assert_eq!(applied, 4);
    assert_eq!(found0, 1);
    assert_eq!(ws.highest_used_key, 16);

    // Vector 1 + 2 + 3: Now switch to view_account = [1] with ZERO new tail records!
    // Must rescan records[0..], discover r2 (key_index=1) AND out-of-order r0 (key_index=25)
    // via gap-extension fixed-point rescan, advancing highest_used_key to 26!
    let (applied2, found1, _) =
        ws.apply_authenticated_records(&root, new_head, new_head, &[], Verified::Head, &[1]).unwrap();
    assert_eq!(applied2, 0);
    assert_eq!(found1, 2, "must discover both persona-1 notes including out-of-order key_index=25");
    assert_eq!(ws.highest_used_key, 26);

    // Vector 4 / Origin Receipt safety: key_index=55 is far above gap window 26+20=46,
    // so rescan_for_origin_receipt(&root, &[0, 1], &[55]) MUST discover r3 before check_disclosable!
    ws.rescan_for_origin_receipt(&root, &[0, 1], &[55]).unwrap();
    assert!(
        ws.notes.iter().any(|tn| tn.note.key_index == 55 && tn.note.cm == r3.cm_0),
        "rescan_for_origin_receipt must discover out-of-gap note on key_index 55"
    );
    let notes_55: Vec<([u8; 32], bool)> = ws
        .notes
        .iter()
        .filter(|tn| tn.note.key_index == 55)
        .map(|tn| (tn.note.cm, ws.spent_nfs.contains(&tn.nullifier)))
        .collect();
    let mut staged_burned = ws.burned.clone();
    assert!(
        check_disclosable(55, &r3.cm_0, &notes_55, &mut staged_burned).is_err(),
        "unspent note on key_index 55 must block burning sk_55"
    );
}

/// O-F11c: `rescan_for_origin_receipt` must derive only the contiguous gap window
/// plus discrete requested indices, so a huge requested key index (`u32::MAX`)
/// completes quickly instead of deriving billions of keys (OOM / CPU DoS), while
/// still discovering a real out-of-gap note on a discrete requested index.
#[test]
fn o_f11c_rescan_for_origin_receipt_huge_index_is_discrete_not_contiguous() {
    use parnote_sdk_core::{
        keys::WalletRoot,
        mirror::{
            chunk::{ReplayHead, SyncRecord},
            tail::Verified,
        },
        note::{commitment, encryption, owner_pk},
        pool::sync_step_raw,
    };

    let root = WalletRoot::from_bytes([0x6Bu8; 64]);
    let mut rng = rand_core::OsRng;
    let key_index = 77u32;
    let amount = 123_456u64;
    let sk = root.pool_sk(key_index).unwrap();
    let pk = owner_pk(&sk).unwrap();
    let mut blind = [0u8; 32];
    blind[1] = 9;
    let cm = commitment(amount, &pk, &blind).unwrap();
    let view_pub = encryption::view_public(&root.note_view_secret_for(0));
    let ct = encryption::encrypt(&mut rng, &view_pub, amount, &blind).unwrap();
    let mut cm_1 = [0u8; 32];
    cm_1[31] = 1;
    let (nf_0, nf_1) = ([0xA1u8; 32], [0xA2u8; 32]);
    let acc = sync_step_raw(&ReplayHead::genesis().acc, true, &cm, &cm_1, &nf_0, &nf_1, &ct, &[0u8; 89]);
    let rec = SyncRecord {
        slot: 10,
        signature: [9u8; 64],
        inserted: true,
        leaf_idx: 0,
        cm_0: cm,
        cm_1,
        nf_0,
        nf_1,
        ct_0: ct,
        ct_1: [0u8; 89],
        acc_after: acc,
    };
    let start_head = ReplayHead::genesis();
    let mut new_head = start_head;
    new_head.apply(&rec).unwrap();

    let mut ws = WalletState::new(None, None).unwrap();
    let (_, found, _) = ws
        .apply_authenticated_records(&root, start_head, new_head, std::slice::from_ref(&rec), Verified::Head, &[0])
        .unwrap();
    assert_eq!(found, 0, "key 77 is outside the default gap window");
    assert_eq!(ws.highest_used_key, 0);

    let started = std::time::Instant::now();
    ws.rescan_for_origin_receipt(&root, &[0], &[u32::MAX, key_index, u32::MAX, u32::MAX - 1, key_index]).unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(30),
        "huge required index must not trigger contiguous derivation ({elapsed:?})"
    );
    let hits: Vec<_> = ws.notes.iter().filter(|tn| tn.note.key_index == key_index && tn.note.cm == cm).collect();
    assert_eq!(hits.len(), 1, "discrete requested index must still be scanned exactly once");
    assert_eq!(ws.highest_used_key, key_index + 1);
}
