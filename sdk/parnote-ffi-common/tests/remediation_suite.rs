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
use parnote_ffi_common::{
    callbacks::{HostClockCallback, HostHttpTransportCallback, HostWalHeadStore},
    check_split_address,
    clock::SharedFfiClock,
    derive_external_signer_root_checked,
    error::{CommonError, CommonResult},
    evaluate_lock_verdict, external_signer_derivation_message,
    transport::{FfiHttpTransport, is_public_ip},
    types::{
        CommonBuiltLock, CommonDisclosedDummyInput, CommonDisclosedNoteInput, CommonEndpointConfig, CommonHttpHeader,
        CommonHttpResponse, CommonLockCheckRequest, CommonLockVerdict, CommonNetwork, CommonPreparedStep,
        CommonSplitAddress, CommonSweepRequest, wallet_root_from_mnemonic_or_bytes,
    },
    wal_storage::FfiWalStorage,
    wallet_state::{BurnedKeysBackend, WalletState},
};
use parnote_sdk_core::{
    hex,
    keys::WalletRoot,
    mirror::{
        chunk::{ReplayHead, SyncRecord},
        tail::Verified,
    },
    platform::Clock,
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
    assert!(is_public_ip(IpAddr::V6("2606:4700:4700::1111".parse().unwrap())));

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
    let both = FfiWalStorage::open(
        Some("/tmp/unused_parnote_both.wal"),
        Some("/tmp/unused_parnote_both.head"),
        "aa".repeat(32),
        Some(Arc::new(DummyHeadStore)),
    );
    assert!(both.is_err());

    // In production builds (`not(feature = "devnet")`), reject volatile MemWal and
    // missing separated head store, and refuse burning keys without durable store.
    #[cfg(not(feature = "devnet"))]
    {
        assert!(FfiWalStorage::open(None, None, "aa".repeat(32), None).is_err());
        assert!(FfiWalStorage::open(Some("/tmp/unused_no_head.wal"), None, "aa".repeat(32), None).is_err());
        let burned = parnote_sdk_core::note::burned::BurnedKeys::new();
        assert!(matches!(BurnedKeysBackend::None.save_atomic(&burned), Err(CommonError::Config { .. })));
    }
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
fn p32_c_p0_1_shared_clock_advances_and_clamps_backwards() {
    let sys = SharedFfiClock::new(None);
    let t0 = sys.monotonic_ms();
    std::thread::sleep(Duration::from_millis(15));
    let t1 = sys.monotonic_ms();
    assert!(t1 > t0, "persistent SharedFfiClock(None) must advance over real elapsed time ({t0} -> {t1})");

    struct BackwardsClock(AtomicU64);
    impl HostClockCallback for BackwardsClock {
        fn device_utc(&self) -> i64 {
            1_900_000_000
        }
        fn monotonic_ms(&self) -> u64 {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 { 50_000 } else { 10_000 }
        }
    }
    let host = SharedFfiClock::new(Some(Arc::new(BackwardsClock(AtomicU64::new(0)))));
    assert_eq!(host.monotonic_ms(), 50_000);
    assert_eq!(host.monotonic_ms(), 50_000, "backwards host clock jump must be clamped monotonically");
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
        "asset_type": "ZEPH",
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
                "target": { "tagged_key": { "key": hex::encode(&out_key), "asset_type": "ZEPH" } }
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
        "ZEPH".into(),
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
                "target": { "tagged_key": { "key": hex::encode(&out_key), "asset_type": "ZEPH" } }
            }],
            "rct_signatures": {
                "type": 6,
                "ecdhInfo": [{ "amount": hex::encode(&bad_enc) }]
            }
        })).unwrap()
    }])
    .to_string();
    let bad_verdict =
        evaluate_lock_verdict(incoming, daemon_bad, common_split, vk_hex, "ZEPH".into(), amount, 30, None, None)
            .unwrap();
    assert!(matches!(bad_verdict, CommonLockVerdict::Rejected { .. }), "tampered RingCT v2 amount must be Rejected");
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
