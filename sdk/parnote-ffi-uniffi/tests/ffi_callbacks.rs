// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-wallet callback, RPC failover, Bearer auth, separated WAL `.head`,
//! Bob `R3-C-I-1` recovery, and end-to-end `SOL <-> ZPH` swap integration tests
//! across the `parnote-ffi-uniffi` boundary.

use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use parnote_ffi_uniffi::{
    FfiBuiltLock, FfiClientConfig, FfiDevnetPinsConfig, FfiDisclosedDummyInput, FfiDisclosedNoteInput,
    FfiEndpointConfig, FfiHttpHeader, FfiLockCheckRequest, FfiNetwork, FfiPreparedStep, FfiSplitAddress, FfiSwapTerms,
    FfiSweepRequest, ParnoteClient, ParnoteError, SecretBytes, SecretString, build_oracle_memo,
    compute_realized_price_e8, decode_shielded_address, default_include_oracle_memo,
    derive_cryptonote_spend_key_from_mnemonic, derive_external_signer_root, derive_external_signer_root_checked,
    derive_parnote_mnemonic_from_external, derive_target_wallet_seed_from_mnemonic, external_signer_derivation_message,
    generate_mnemonic_24, negotiate_oracle_memo, parse_oracle_memo, sdk_version, validate_wss_endpoint_url,
};

fn dummy_devnet_pins() -> FfiDevnetPinsConfig {
    FfiDevnetPinsConfig {
        pool_program_id: bs58::encode([0x11u8; 32]).into_string(),
        pool_elf_len: 16,
        pool_elf_sha256_hex: "00".repeat(32),
        escrow_program_id: bs58::encode([0x21u8; 32]).into_string(),
        escrow_elf_len: 16,
        escrow_elf_sha256_hex: "00".repeat(32),
        deployer_fee_bps: 50,
        deployer_fee_recipient: bs58::encode([0x33u8; 32]).into_string(),
    }
}

fn minimal_config() -> FfiClientConfig {
    FfiClientConfig {
        endpoints: vec![
            FfiEndpointConfig {
                url: "https://op1.example.com".into(),
                wss_url: None,
                operator_id: "op1".into(),
                caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
                rps_cap: 50,
                daily_budget: None,
                monthly_budget: None,
                bearer_token: None,
            },
            FfiEndpointConfig {
                url: "https://op2.example.org".into(),
                wss_url: None,
                operator_id: "op2".into(),
                caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
                rps_cap: 50,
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
    }
}

#[test]
fn production_constructors_fail_closed_and_never_panic() {
    let root = Some(vec![0x42u8; 64]);
    let res = ParnoteClient::new_mainnet(None, String::new(), root.clone(), minimal_config(), None, None, None, None);
    assert!(
        matches!(res, Err(ParnoteError::Refused { .. }) | Err(ParnoteError::Config { .. })),
        "unpinned mainnet must fail closed"
    );

    #[cfg(not(feature = "devnet"))]
    {
        let dev_res = ParnoteClient::new_devnet(
            None,
            String::new(),
            root,
            minimal_config(),
            dummy_devnet_pins(),
            None,
            None,
            None,
            None,
        );
        assert!(
            matches!(dev_res, Err(ParnoteError::Config { .. })),
            "new_devnet must fail closed when devnet feature is disabled"
        );
    }

    // Invalid root length fails with typed Encoding error (never panics).
    let bad =
        ParnoteClient::new_mainnet(None, String::new(), Some(vec![1u8; 10]), minimal_config(), None, None, None, None);
    assert!(matches!(bad, Err(ParnoteError::Encoding { .. })));

    // All-zero root_bytes fails with typed Refused error (P32-C-P1-3).
    let zero_root =
        ParnoteClient::new_mainnet(None, String::new(), Some(vec![0u8; 64]), minimal_config(), None, None, None, None);
    assert!(matches!(zero_root, Err(ParnoteError::Refused { .. })));

    // Passing both mnemonic and root_bytes fails with typed Config error.
    let both = ParnoteClient::new_mainnet(
        Some(generate_mnemonic_24()),
        String::new(),
        Some(vec![1u8; 64]),
        minimal_config(),
        None,
        None,
        None,
        None,
    );
    assert!(matches!(both, Err(ParnoteError::Config { .. })));
    let _ = dummy_devnet_pins();
}

#[test]
fn keys_external_root_shielded_address_and_wss_url_validation() {
    assert_eq!(sdk_version(), "3.0.0");
    let phrase = generate_mnemonic_24();
    assert_eq!(phrase.split_whitespace().count(), 24);

    let signer = SigningKey::from_bytes(&[0x55u8; 32]);
    let wallet_b58 = bs58::encode(signer.verifying_key().to_bytes()).into_string();
    let pool_b58 = bs58::encode([0x11u8; 32]).into_string();
    let msg = external_signer_derivation_message(wallet_b58.clone(), FfiNetwork::Devnet, pool_b58.clone()).unwrap();
    let sig = signer.sign(&msg).to_bytes().to_vec();

    // Policy refuses signature-only without passphrase when allow_signature_only is false.
    let refused =
        derive_external_signer_root(wallet_b58.clone(), FfiNetwork::Devnet, pool_b58.clone(), sig.clone(), None, false);
    assert!(refused.is_err());

    // Succeeds deterministically with a passphrase.
    let r1 = derive_external_signer_root(
        wallet_b58.clone(),
        FfiNetwork::Devnet,
        pool_b58.clone(),
        sig.clone(),
        Some("mobile-vault-pass".into()),
        false,
    )
    .unwrap();
    let r2 = derive_external_signer_root(
        wallet_b58,
        FfiNetwork::Devnet,
        pool_b58,
        sig,
        Some("mobile-vault-pass".into()),
        false,
    )
    .unwrap();
    assert_eq!(r1.len(), 64);
    assert_eq!(r1, r2);

    // Malformed shielded address returns typed Encoding error.
    assert!(matches!(decode_shielded_address("not-a-valid-address".into()), Err(ParnoteError::Encoding { .. })));

    // WSS URL policy.
    assert!(validate_wss_endpoint_url("wss://rpc.example.com".into(), false).is_ok());
    assert!(validate_wss_endpoint_url("ws://rpc.example.com".into(), false).is_err());
    assert!(validate_wss_endpoint_url("wss://127.0.0.1:8900".into(), false).is_err());
    assert!(validate_wss_endpoint_url("wss://127.0.0.1:8900".into(), true).is_ok());
    let _ = Arc::new(());
}

#[test]
fn adr004_seed_bridging_ffi_parity_and_typed_errors() {
    use parnote_sdk_core::{
        hex,
        keys::{WalletRoot, derive_bip39_mnemonic_from_external},
    };

    // P32-F-I-03: CryptoNote (ZPH / XMR) external secrets must be canonical Ed25519 scalars (< L).
    let mut ext_secret: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
    assert!(matches!(
        derive_parnote_mnemonic_from_external("ZPH".into(), ext_secret.to_vec()),
        Err(ParnoteError::Refused { .. })
    ));
    assert!(matches!(
        derive_parnote_mnemonic_from_external("XMR".into(), ext_secret.to_vec()),
        Err(ParnoteError::Refused { .. })
    ));
    ext_secret[31] = 0x0f;
    let zph_phrase = derive_parnote_mnemonic_from_external("ZPH".into(), ext_secret.to_vec()).unwrap();
    let xmr_phrase = derive_parnote_mnemonic_from_external("XMR".into(), ext_secret.to_vec()).unwrap();

    // Known-answer vectors independently verified via Python ADR-004 (HMAC-SHA512 + BIP-39 + SLIP-10 Ed25519).
    assert_eq!(
        zph_phrase,
        "town happy camera usage actual remind country lyrics supreme knife join canyon can purse airport adult field basket hover cattle earth meadow gate opera"
    );
    assert_eq!(
        xmr_phrase,
        "husband chronic pumpkin join help end era present shine limit mail puzzle text toy occur rude travel hint rare cloud invest hobby satisfy twist"
    );
    assert_eq!(zph_phrase, *derive_bip39_mnemonic_from_external("ZPH", &ext_secret).unwrap());
    assert_eq!(xmr_phrase, *derive_bip39_mnemonic_from_external("XMR", &ext_secret).unwrap());

    let ref_phrase = "abandon ".repeat(23) + "art";
    let ref_root = WalletRoot::from_mnemonic(&ref_phrase, "").unwrap();
    let zph_seed = derive_target_wallet_seed_from_mnemonic(ref_phrase.clone(), String::new(), "ZPH".into()).unwrap();
    let xmr_seed = derive_target_wallet_seed_from_mnemonic(ref_phrase.clone(), String::new(), "XMR".into()).unwrap();
    let zph_spend = derive_cryptonote_spend_key_from_mnemonic(ref_phrase.clone(), String::new(), "ZPH".into()).unwrap();
    let xmr_spend = derive_cryptonote_spend_key_from_mnemonic(ref_phrase.clone(), String::new(), "XMR".into()).unwrap();

    assert_eq!(hex::encode(&zph_seed), "972f39675c54a898bf52b0a745cc0ef438a7f75f5174a924c767c82dc8a43a70");
    assert_eq!(hex::encode(&xmr_seed), "0133379deff872a31422f0ef0660a2a02bc1b38aac3eed85e9ddf1c83ff9a789");
    assert_eq!(hex::encode(&zph_spend), "3dd457c4d00d6bc5987b294b15cb6ed183992f7f024992149241c5df803a620c");
    assert_eq!(hex::encode(&xmr_spend), "724d8010485bc8cdc8539888be916c2d32dbe79a2af0752009fc4ccf7f2f0c05");
    assert_eq!(zph_seed.as_slice(), &*ref_root.derive_target_wallet_seed("ZPH").unwrap());
    assert_eq!(xmr_seed.as_slice(), &*ref_root.derive_target_wallet_seed("XMR").unwrap());
    assert_eq!(zph_spend.as_slice(), &*ref_root.derive_cryptonote_spend_key("ZPH").unwrap());
    assert_eq!(xmr_spend.as_slice(), &*ref_root.derive_cryptonote_spend_key("XMR").unwrap());

    // Typed errors on invalid lengths, all-zero secret, and bad chain tags.
    assert!(matches!(
        derive_parnote_mnemonic_from_external("ZPH".into(), vec![1u8; 31]),
        Err(ParnoteError::Encoding { .. })
    ));
    assert!(matches!(
        derive_parnote_mnemonic_from_external("ZPH".into(), vec![1u8; 33]),
        Err(ParnoteError::Encoding { .. })
    ));
    assert!(matches!(
        derive_parnote_mnemonic_from_external("ZPH".into(), vec![0u8; 32]),
        Err(ParnoteError::Refused { .. })
    ));
    for bad_tag in ["", "zph", "ZPH ", "ZPH\0", "ABCDEFGHIJKLMNOPQ"] {
        assert!(matches!(
            derive_parnote_mnemonic_from_external(bad_tag.into(), ext_secret.to_vec()),
            Err(ParnoteError::Refused { .. })
        ));
        assert!(matches!(
            derive_target_wallet_seed_from_mnemonic(ref_phrase.clone(), String::new(), bad_tag.into()),
            Err(ParnoteError::Refused { .. })
        ));
        assert!(matches!(
            derive_cryptonote_spend_key_from_mnemonic(ref_phrase.clone(), String::new(), bad_tag.into()),
            Err(ParnoteError::Refused { .. })
        ));
    }
    assert!(matches!(
        derive_target_wallet_seed_from_mnemonic("abandon ".repeat(11) + "about", String::new(), "ZPH".into()),
        Err(ParnoteError::Refused { .. })
    ));
}

#[test]
fn p32_c_p2_2_uniffi_redacted_debug_and_checked_external_signer() {
    let secret_spend = "feedface".repeat(8);
    let secret_view = "01234567".repeat(8);
    let secret_tok = "uniffi_secret_bearer_token";
    let split = FfiSplitAddress {
        prefix: 0xb8,
        spend_hex: "11".repeat(32),
        view_hex: "22".repeat(32),
        address: "ZEPH_ADDR".into(),
    };
    let sdbg = format!(
        "{:?}",
        FfiSweepRequest {
            split: split.clone(),
            spend_key_hex: SecretString(secret_spend.clone()),
            view_key_hex: SecretString(secret_view.clone()),
            asset_type: "ZEPH".into(),
            restore_height: 10,
            destination: "DEST".into(),
        }
    );
    assert!(!sdbg.contains(&secret_spend));
    assert!(!sdbg.contains(&secret_view));

    let ldbg = format!(
        "{:?}",
        FfiLockCheckRequest {
            split,
            view_key_hex: SecretString(secret_view.clone()),
            asset_type: "ZEPH".into(),
            target_amount: 100,
            target_min_conf: 30,
            zeph_height_hint: 5,
            bound_tx_hash: None,
            bound_output_key: None,
        }
    );
    assert!(!ldbg.contains(&secret_view));

    let bdbg = format!("{:?}", FfiBuiltLock { tx_hash: "h".into(), tx_metadata: SecretBytes(vec![0xFE; 8]), fee: 1 });
    assert!(!bdbg.contains("254"));
    let pdbg =
        format!("{:?}", FfiPreparedStep::RelayLock { tx_hash: "h".into(), tx_metadata: SecretBytes(vec![0xFD; 8]) });
    assert!(!pdbg.contains("253"));
    let edbg = format!(
        "{:?}",
        FfiEndpointConfig {
            url: "https://a.example".into(),
            wss_url: None,
            operator_id: "op".into(),
            caps: vec!["quorum".into()],
            rps_cap: 10,
            daily_budget: None,
            monthly_budget: None,
            bearer_token: Some(SecretString(secret_tok.into())),
        }
    );
    assert!(!edbg.contains(secret_tok));
    let hdbg = format!(
        "{:?}",
        FfiHttpHeader { name: "Authorization".into(), value: SecretString(format!("Bearer {secret_tok}")) }
    );
    assert!(!hdbg.contains(secret_tok));
    let ndbg = format!(
        "{:?}",
        FfiDisclosedNoteInput {
            created_in_sig_b58: "s".into(),
            leaf_index: 0,
            amount: 1,
            blind_hex: SecretString(secret_spend.clone()),
            key_index: 0,
            include_ct_disclosure: false,
            view_account: 0,
        }
    );
    assert!(!ndbg.contains(&secret_spend));
    let ddbg = format!(
        "{:?}",
        FfiDisclosedDummyInput { spent_in_sig_b58: "s".into(), nonce_hex: SecretString(secret_view.clone()) }
    );
    assert!(!ddbg.contains(&secret_view));

    // Checked two-signature external signer derivation.
    let signer = SigningKey::from_bytes(&[0x55u8; 32]);
    let w = bs58::encode(signer.verifying_key().to_bytes()).into_string();
    let p = bs58::encode([0x11u8; 32]).into_string();
    let msg = external_signer_derivation_message(w.clone(), FfiNetwork::Devnet, p.clone()).unwrap();
    let sig = signer.sign(&msg).to_bytes().to_vec();
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0xff;
    let r = derive_external_signer_root_checked(
        w.clone(),
        FfiNetwork::Devnet,
        p.clone(),
        sig.clone(),
        sig.clone(),
        Some("pw".into()),
        false,
    )
    .unwrap();
    assert_eq!(r.len(), 64);
    assert!(
        derive_external_signer_root_checked(w, FfiNetwork::Devnet, p, sig, bad_sig, Some("pw".into()), false).is_err()
    );
}

#[test]
fn or_01_uniffi_oracle_memo_helpers_default_on() {
    assert!(default_include_oracle_memo());
    let esc = bs58::encode([0x44u8; 32]).into_string();
    let terms = FfiSwapTerms {
        asset_chain_tag: "zephyr:ZPH".into(),
        alice_refund_auth: bs58::encode([0x11u8; 32]).into_string(),
        bob_claim_auth: bs58::encode([0x22u8; 32]).into_string(),
        s_a_hex: "01".repeat(32),
        s_b_hex: "02".repeat(32),
        u_a_hex: "03".repeat(32),
        u_b_hex: "04".repeat(32),
        alice_salt_hex: "aa".repeat(16),
        bob_salt_hex: "bb".repeat(16),
        zeph_height_hint: 100,
        payout_amount: 1_000_000_000,
        claim_stipend: 5_000_000,
        target_amount: 50_000_000_000_000,
        t0: 1_900_003_600,
        t_ready_deadline: 1_900_007_200,
        t2: 1_900_020_000,
        claim_window: 1_800,
        target_min_conf: 10,
        integrator_id: 0,
    };
    let realized =
        compute_realized_price_e8("zephyr:ZPH".into(), terms.target_amount, terms.payout_amount, 50).unwrap();
    let m = build_oracle_memo(terms.clone(), esc.clone(), 50, realized, realized).unwrap();
    assert_eq!(parse_oracle_memo(m.canonical_memo.clone()).unwrap(), m);
    let neg_on =
        negotiate_oracle_memo(None, true, Some(m.canonical_memo.clone()), terms.clone(), esc.clone(), 50).unwrap();
    assert!(neg_on.include_oracle_memo);
    assert!(negotiate_oracle_memo(Some(false), true, Some(m.canonical_memo), terms, esc, 50).is_err());
}

#[cfg(feature = "devnet")]
mod devnet_e2e {
    use std::{
        collections::BTreeMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
        },
    };

    use ed25519_dalek::{Signer, SigningKey};
    use parnote_ffi_uniffi::{
        BurnedKeysStore, CryptoNoteChainWalletCallback, CryptoNoteChainWalletTwoPhaseCallback, FeePayerCallback,
        FfiBuiltLock, FfiCheckedTermsToken, FfiClientConfig, FfiCosignRequest, FfiCreateSwapParams,
        FfiDevnetPinsConfig, FfiEndpointConfig, FfiEscrowIxKind, FfiHttpHeader, FfiHttpResponse, FfiLockCheckRequest,
        FfiLockReceipt, FfiLockVerdict, FfiOpeningKind, FfiOriginReceiptRequest, FfiOwnOutgoing, FfiRecoverSwapParams,
        FfiRecoveryPlan, FfiResumeSwapParams, FfiRole, FfiSplitAddress, FfiSubscriptionMode, FfiSwapAction,
        FfiSwapOutcome, FfiSwapStatus, FfiSwapTerms, FfiSweepReceipt, FfiSweepRequest, FfiT0Profile, FfiTailVerified,
        HttpTransportCallback, KeyAllocatorStore, MonotonicClockCallback, ParnoteClient, ParnoteError, SecretBytes,
        SecretString, WalHeadStore,
    };
    use parnote_sdk_core::{
        escrow::{AssetChainTag, Status, SwapTerms},
        hex,
        mirror::registry::{REGISTRY_TAG, canonical_json},
        rpc::quorum::{base64_decode, base64_encode},
        solana::{Pubkey, message::Transaction, pubkey::well_known},
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    const START_TS: i64 = 1_900_000_000;
    const OP1_URL: &str = "https://sol-dev.parnote.org";
    const OP2_URL: &str = "https://backup.op2.example";
    const REGISTRY_URL: &str = "https://registry.parnote.example/parnote-registry.json";

    #[derive(Clone)]
    struct SimClock {
        utc: Arc<AtomicI64>,
        mono_ms: Arc<AtomicU64>,
    }

    impl SimClock {
        fn new(utc: i64) -> Self {
            SimClock { utc: Arc::new(AtomicI64::new(utc)), mono_ms: Arc::new(AtomicU64::new(10_000)) }
        }
        fn advance(&self, secs: i64) {
            self.utc.fetch_add(secs, Ordering::SeqCst);
            self.mono_ms.fetch_add((secs as u64) * 1_000, Ordering::SeqCst);
        }
        fn now(&self) -> i64 {
            self.utc.load(Ordering::SeqCst)
        }
    }

    impl MonotonicClockCallback for SimClock {
        fn device_utc(&self) -> Result<i64, ParnoteError> {
            Ok(self.utc.load(Ordering::SeqCst))
        }
        fn monotonic_ms(&self) -> Result<u64, ParnoteError> {
            Ok(self.mono_ms.load(Ordering::SeqCst))
        }
    }

    fn make_program_acct(pd: &Pubkey) -> Vec<u8> {
        let mut d = 2u32.to_le_bytes().to_vec();
        d.extend_from_slice(&pd.0);
        d
    }

    fn make_program_data_acct(elf: &[u8], authority: u8) -> Vec<u8> {
        let mut d = 3u32.to_le_bytes().to_vec();
        d.extend_from_slice(&100u64.to_le_bytes());
        d.push(authority);
        d.extend_from_slice(&[0u8; 32]);
        d.extend_from_slice(elf);
        d.extend_from_slice(&[0u8; 32]);
        d
    }

    fn encode_clock_sysvar(unix_ts: i64) -> Vec<u8> {
        let mut d = vec![0u8; 40];
        d[32..40].copy_from_slice(&unix_ts.to_le_bytes());
        d
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_escrow_full(
        terms: &SwapTerms,
        escrow_prog: &Pubkey,
        deployer_fee_bps: u16,
        status: Status,
        flags: u8,
        open_ts: i64,
        t_claim_deadline: i64,
        revealed_scalar: [u8; 32],
    ) -> Vec<u8> {
        let addrs = terms.addresses(escrow_prog);
        let dep_fee = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, deployer_fee_bps).unwrap();
        let mut d = vec![0u8; 400];
        d[0] = 1; // kind = full
        d[1] = 3; // version = 3
        d[2] = status as u8;
        d[3] = flags;
        d[4] = addrs.state_bump;
        d[5] = addrs.vault_bump;
        d[8..40].copy_from_slice(&addrs.terms_hash);
        d[40..72].copy_from_slice(&terms.alice_refund_auth.0);
        d[72..104].copy_from_slice(&terms.bob_claim_auth.0);
        d[104..136].copy_from_slice(&terms.S_a);
        d[136..168].copy_from_slice(&terms.S_b);
        d[168..200].copy_from_slice(&terms.U_a);
        d[200..232].copy_from_slice(&terms.U_b);
        d[232..248].copy_from_slice(&terms.alice_salt);
        d[248..264].copy_from_slice(&terms.bob_salt);
        d[264..272].copy_from_slice(&terms.zeph_height_hint.to_le_bytes());
        d[272..280].copy_from_slice(&terms.payout_amount.to_le_bytes());
        d[280..288].copy_from_slice(&dep_fee.to_le_bytes());
        d[288..296].copy_from_slice(&terms.claim_stipend.to_le_bytes());
        d[296..304].copy_from_slice(&(open_ts as u64).to_le_bytes());
        d[304..312].copy_from_slice(&(terms.t0 as u64).to_le_bytes());
        d[312..320].copy_from_slice(&(terms.t_ready_deadline as u64).to_le_bytes());
        d[320..328].copy_from_slice(&(terms.t2 as u64).to_le_bytes());
        d[328..332].copy_from_slice(&terms.claim_window.to_le_bytes());
        d[332..336].copy_from_slice(&terms.integrator_id.to_le_bytes());
        d[336..344].copy_from_slice(&(t_claim_deadline as u64).to_le_bytes());
        d[344..376].copy_from_slice(&revealed_scalar);
        // settled_at [376..384] == 0
        d[384..400].copy_from_slice(&terms.asset_chain_tag.0);
        d
    }

    fn encode_escrow_settled(
        terms: &SwapTerms,
        escrow_prog: &Pubkey,
        status: Status,
        settled_at: i64,
        revealed_scalar: [u8; 32],
    ) -> Vec<u8> {
        let addrs = terms.addresses(escrow_prog);
        let mut d = vec![0u8; 220];
        d[0] = 2; // kind = settled
        d[1] = 3; // version = 3
        d[2] = status as u8;
        d[3] = 0x02 | 0x01; // FLAG_VAULT_SETTLED | FLAG_STIPEND_DISBURSED
        d[4] = addrs.state_bump;
        d[5] = addrs.vault_bump;
        d[8..16].copy_from_slice(&(settled_at as u64).to_le_bytes());
        d[16..24].copy_from_slice(&terms.zeph_height_hint.to_le_bytes());
        d[24..56].copy_from_slice(&terms.alice_refund_auth.0);
        d[56..88].copy_from_slice(&terms.bob_claim_auth.0);
        d[88..104].copy_from_slice(&terms.alice_salt);
        d[104..136].copy_from_slice(&terms.U_b);
        d[136..168].copy_from_slice(&revealed_scalar);
        d[168..184].copy_from_slice(&terms.asset_chain_tag.0);
        d[184..216].copy_from_slice(&terms.S_b);
        d[216..220].copy_from_slice(&terms.integrator_id.to_le_bytes());
        d
    }

    struct SimChainState {
        slot: u64,
        block_height: u64,
        accounts: BTreeMap<Pubkey, (Pubkey, Vec<u8>)>,
        balances: BTreeMap<Pubkey, u64>,
        landed: BTreeMap<String, u64>,
        escrow_prog: Pubkey,
        deployer_fee_bps: u16,
        active_terms: Option<SwapTerms>,
        active_state_addr: Option<Pubkey>,
        active_status: Option<Status>,
        active_tcd: i64,
        active_revealed: [u8; 32],
        active_settled_at: i64,
        fail_op2_with_429: bool,
        headers_seen: Vec<(String, Vec<(String, String)>)>,
        get_urls_seen: Vec<String>,
        registry_body: Option<Vec<u8>>,
        last_tx_fee_payer: Option<Pubkey>,
        broadcast_tx_count: u64,
        sync_sigs_op1: Vec<Value>,
        sync_sigs_op2: Vec<Value>,
        sync_txs: BTreeMap<String, Value>,
        until_params_seen: Vec<Option<String>>,
        rpc_hook: Option<Arc<dyn Fn() + Send + Sync>>,
        method_hook: Option<MethodHook>,
    }

    type MethodHook = Arc<dyn Fn(&str) + Send + Sync>;

    struct SimSolanaRpc {
        clock: SimClock,
        state: Mutex<SimChainState>,
    }

    impl SimSolanaRpc {
        fn new(
            clock: SimClock,
            pool_id: Pubkey,
            pool_elf: &[u8],
            escrow_id: Pubkey,
            escrow_elf: &[u8],
            deployer_fee_bps: u16,
            escrow_authority: u8,
        ) -> Self {
            let pool_pd = Pubkey([0x12u8; 32]);
            let esc_pd = Pubkey([0x22u8; 32]);
            let loader = well_known::bpf_loader_upgradeable();
            let mut accounts = BTreeMap::new();
            accounts.insert(pool_id, (loader, make_program_acct(&pool_pd)));
            accounts.insert(pool_pd, (loader, make_program_data_acct(pool_elf, 0)));
            accounts.insert(escrow_id, (loader, make_program_acct(&esc_pd)));
            accounts.insert(esc_pd, (loader, make_program_data_acct(escrow_elf, escrow_authority)));
            SimSolanaRpc {
                clock,
                state: Mutex::new(SimChainState {
                    slot: 500,
                    block_height: 400,
                    accounts,
                    balances: BTreeMap::new(),
                    landed: BTreeMap::new(),
                    escrow_prog: escrow_id,
                    deployer_fee_bps,
                    active_terms: None,
                    active_state_addr: None,
                    active_status: None,
                    active_tcd: 0,
                    active_revealed: [0u8; 32],
                    active_settled_at: 0,
                    fail_op2_with_429: false,
                    headers_seen: Vec::new(),
                    get_urls_seen: Vec::new(),
                    registry_body: None,
                    last_tx_fee_payer: None,
                    broadcast_tx_count: 0,
                    sync_sigs_op1: Vec::new(),
                    sync_sigs_op2: Vec::new(),
                    sync_txs: BTreeMap::new(),
                    until_params_seen: Vec::new(),
                    rpc_hook: None,
                    method_hook: None,
                }),
            }
        }

        fn apply_escrow_tx(&self, st: &mut SimChainState, tx: &Transaction) {
            let sig_b58 = bs58::encode(tx.signature()).into_string();
            st.slot += 1;
            st.block_height += 1;
            st.landed.insert(sig_b58, st.slot);
            st.last_tx_fee_payer = tx.message.static_keys.first().copied();
            st.broadcast_tx_count += 1;

            let Some(terms) = st.active_terms.clone() else {
                return;
            };
            let state_addr = terms.addresses(&st.escrow_prog).state;
            st.active_state_addr = Some(state_addr);
            let now = self.clock.now();

            for ix in &tx.message.instructions {
                let prog = tx.message.static_keys[ix.program_id_index as usize];
                if prog != st.escrow_prog || ix.data.is_empty() {
                    continue;
                }
                match ix.data[0] {
                    // OpenSwapPublic (discriminant 0)
                    0 => {
                        st.active_status = Some(Status::Open);
                        let raw = encode_escrow_full(
                            &terms,
                            &st.escrow_prog,
                            st.deployer_fee_bps,
                            Status::Open,
                            0,
                            now,
                            0,
                            [0u8; 32],
                        );
                        st.accounts.insert(state_addr, (st.escrow_prog, raw));
                    }
                    // SetReady (discriminant 0x01)
                    0x01 => {
                        st.active_status = Some(Status::Ready);
                        st.active_tcd = now + i64::from(terms.claim_window);
                        let raw = encode_escrow_full(
                            &terms,
                            &st.escrow_prog,
                            st.deployer_fee_bps,
                            Status::Ready,
                            0,
                            now,
                            st.active_tcd,
                            [0u8; 32],
                        );
                        st.accounts.insert(state_addr, (st.escrow_prog, raw));
                    }
                    // Claim (discriminant 0x02): bytes [1..33] carry revealed scalar s_b
                    0x02 => {
                        let mut scalar = [0u8; 32];
                        scalar.copy_from_slice(&ix.data[1..33]);
                        st.active_status = Some(Status::Claimed);
                        st.active_revealed = scalar;
                        let raw = encode_escrow_full(
                            &terms,
                            &st.escrow_prog,
                            st.deployer_fee_bps,
                            Status::Claimed,
                            0x01,
                            now,
                            st.active_tcd,
                            scalar,
                        );
                        st.accounts.insert(state_addr, (st.escrow_prog, raw));
                    }
                    // Refund (discriminant 0x03)
                    0x03 => {
                        st.active_status = Some(Status::Refunded);
                        let mut scalar = [0u8; 32];
                        if ix.data.len() >= 33 {
                            scalar.copy_from_slice(&ix.data[1..33]);
                        }
                        st.active_revealed = scalar;
                        let raw = encode_escrow_full(
                            &terms,
                            &st.escrow_prog,
                            st.deployer_fee_bps,
                            Status::Refunded,
                            0,
                            now,
                            st.active_tcd,
                            scalar,
                        );
                        st.accounts.insert(state_addr, (st.escrow_prog, raw));
                    }
                    // SettlePublic (discriminant 0x06) or SettleToPool (discriminant 0x07): shrinks EscrowState to 220-byte Settled layout
                    0x06 | 0x07 => {
                        st.active_settled_at = now;
                        let status = st.active_status.unwrap_or(Status::Claimed);
                        let raw = encode_escrow_settled(&terms, &st.escrow_prog, status, now, st.active_revealed);
                        st.accounts.insert(state_addr, (st.escrow_prog, raw));
                    }
                    // CreateSwap (discriminant 0x09): creates Unfunded 400-byte EscrowState
                    0x09 => {
                        st.active_status = Some(Status::Unfunded);
                        let raw = encode_escrow_full(
                            &terms,
                            &st.escrow_prog,
                            st.deployer_fee_bps,
                            Status::Unfunded,
                            0,
                            now,
                            0,
                            [0u8; 32],
                        );
                        st.accounts.insert(state_addr, (st.escrow_prog, raw));
                    }
                    // FundSwapFromPool (discriminant 0x0a): funds Unfunded -> Open
                    0x0a => {
                        st.active_status = Some(Status::Open);
                        let raw = encode_escrow_full(
                            &terms,
                            &st.escrow_prog,
                            st.deployer_fee_bps,
                            Status::Open,
                            0,
                            now,
                            0,
                            [0u8; 32],
                        );
                        st.accounts.insert(state_addr, (st.escrow_prog, raw));
                    }
                    // CloseUnfunded (discriminant 0x0b): closes Unfunded EscrowState
                    0x0b => {
                        st.active_status = None;
                        st.accounts.remove(&state_addr);
                    }
                    _ => {}
                }
            }
        }
    }

    impl HttpTransportCallback for SimSolanaRpc {
        fn get(&self, url: String, headers: Vec<FfiHttpHeader>) -> Result<FfiHttpResponse, ParnoteError> {
            let mut st = self.state.lock().unwrap();
            st.headers_seen.push((url.clone(), headers.into_iter().map(|h| (h.name, h.value.into_inner())).collect()));
            st.get_urls_seen.push(url.clone());
            if url == REGISTRY_URL {
                let reg = st.registry_body.clone().unwrap_or_else(|| b"{}".to_vec());
                return Ok(FfiHttpResponse { status: 200, retry_after_s: None, body: reg });
            }
            Ok(FfiHttpResponse { status: 404, retry_after_s: None, body: Vec::new() })
        }

        fn post(
            &self,
            url: String,
            headers: Vec<FfiHttpHeader>,
            body: Vec<u8>,
        ) -> Result<FfiHttpResponse, ParnoteError> {
            let (hook, mhook) = {
                let st = self.state.lock().unwrap();
                (st.rpc_hook.clone(), st.method_hook.clone())
            };
            if let Some(h) = hook {
                h();
            }
            let req: Value = serde_json::from_slice(&body)
                .map_err(|e| ParnoteError::Encoding { message: format!("mock rpc json: {e}") })?;
            let method = req["method"].as_str().unwrap_or("");
            if let Some(mh) = mhook {
                mh(method);
            }
            let mut st = self.state.lock().unwrap();
            st.headers_seen.push((url.clone(), headers.into_iter().map(|h| (h.name, h.value.into_inner())).collect()));

            if st.fail_op2_with_429 && url == OP2_URL {
                return Ok(FfiHttpResponse { status: 429, retry_after_s: Some(30), body: b"{}".to_vec() });
            }

            let params = &req["params"];

            let result: Value = match method {
                "getMultipleAccounts" => {
                    let keys = params[0].as_array().unwrap();
                    let clock_key = well_known::sysvar_clock();
                    let vals: Vec<Value> = keys
                        .iter()
                        .map(|k| {
                            let pk = Pubkey::from_base58(k.as_str().unwrap()).unwrap();
                            if pk == clock_key {
                                json!({
                                    "data": [base64_encode(&encode_clock_sysvar(self.clock.now())), "base64"],
                                    "owner": well_known::sysvar_clock().to_base58(),
                                    "lamports": 1_000_000
                                })
                            } else if let Some((owner, data)) = st.accounts.get(&pk) {
                                let lamports = st.balances.get(&pk).copied().unwrap_or(2_000_000);
                                json!({
                                    "data": [base64_encode(data), "base64"],
                                    "owner": owner.to_base58(),
                                    "lamports": lamports
                                })
                            } else if let Some(&bal) = st.balances.get(&pk) {
                                if bal > 0 {
                                    json!({
                                        "data": ["", "base64"],
                                        "owner": well_known::SYSTEM_PROGRAM.to_base58(),
                                        "lamports": bal
                                    })
                                } else {
                                    Value::Null
                                }
                            } else {
                                Value::Null
                            }
                        })
                        .collect();
                    json!({"context": {"slot": st.slot}, "value": vals})
                }
                "getBlockHeight" => json!({"context": {"slot": st.slot}, "value": st.block_height}),
                "getEpochInfo" => json!({
                    "absoluteSlot": st.slot,
                    "blockHeight": st.block_height,
                    "epoch": 1,
                    "slotIndex": 1,
                    "slotsInEpoch": 432000
                }),
                "getLatestBlockhash" => {
                    let bh = bs58::encode([0x77u8; 32]).into_string();
                    json!({
                        "context": {"slot": st.slot},
                        "value": {"blockhash": bh, "lastValidBlockHeight": st.block_height + 150}
                    })
                }
                "getMinimumBalanceForRentExemption" => json!(890_880u64),
                "getBalance" => {
                    let pk = Pubkey::from_base58(params[0].as_str().unwrap()).unwrap();
                    let bal = st.balances.get(&pk).copied().unwrap_or(5_000_000_000);
                    json!({"context": {"slot": st.slot}, "value": bal})
                }
                "simulateTransaction" => {
                    json!({"context": {"slot": st.slot}, "value": {"err": null, "unitsConsumed": 45000}})
                }
                "getRecentPrioritizationFees" => json!([{"slot": st.slot, "prioritizationFee": 100}]),
                "sendTransaction" => {
                    let wire = base64_decode(params[0].as_str().unwrap()).unwrap();
                    let tx = Transaction::decode(&wire).unwrap();
                    let sig = bs58::encode(tx.signature()).into_string();
                    self.apply_escrow_tx(&mut st, &tx);
                    json!(sig)
                }
                "getSignatureStatuses" => {
                    let sigs = params[0].as_array().unwrap();
                    let vals: Vec<Value> = sigs
                        .iter()
                        .map(|s| {
                            let key = s.as_str().unwrap();
                            if let Some(&slot) = st.landed.get(key) {
                                json!({"slot": slot, "confirmations": null, "err": null, "confirmationStatus": "finalized"})
                            } else {
                                Value::Null
                            }
                        })
                        .collect();
                    json!({"context": {"slot": st.slot}, "value": vals})
                }
                "getProgramAccounts" => {
                    let prog = Pubkey::from_base58(params[0].as_str().unwrap()).unwrap();
                    let mut matched = Vec::new();
                    let filters = params
                        .get(1)
                        .and_then(|o| o.get("filters"))
                        .and_then(|f| f.as_array())
                        .cloned()
                        .unwrap_or_default();
                    for (pk, (owner, data)) in &st.accounts {
                        if *owner != prog {
                            continue;
                        }
                        let mut ok = true;
                        for f in &filters {
                            if let Some(sz) = f.get("dataSize").and_then(|v| v.as_u64())
                                && data.len() as u64 != sz
                            {
                                ok = false;
                            }
                            if let Some(mc) = f.get("memcmp") {
                                let off = mc["offset"].as_u64().unwrap() as usize;
                                let want = bs58::decode(mc["bytes"].as_str().unwrap()).into_vec().unwrap();
                                if data.len() < off + want.len() || data[off..off + want.len()] != want[..] {
                                    ok = false;
                                }
                            }
                        }
                        if ok {
                            matched.push(json!({
                                "pubkey": pk.to_base58(),
                                "account": {
                                    "data": [base64_encode(data), "base64"],
                                    "owner": owner.to_base58(),
                                    "lamports": 2_000_000
                                }
                            }));
                        }
                    }
                    json!(matched)
                }
                "getSignaturesForAddress" => {
                    let until = params.get(1).and_then(|o| o.get("until")).and_then(|v| v.as_str()).map(str::to_owned);
                    st.until_params_seen.push(until.clone());
                    let all = if url == OP1_URL { &st.sync_sigs_op1 } else { &st.sync_sigs_op2 };
                    let mut filtered = Vec::new();
                    for item in all {
                        if until.as_deref() == item["signature"].as_str() {
                            break;
                        }
                        filtered.push(item.clone());
                    }
                    json!(filtered)
                }
                "getTransaction" => {
                    let sig = params[0].as_str().unwrap_or("");
                    st.sync_txs.get(sig).cloned().unwrap_or(Value::Null)
                }
                other => {
                    return Err(ParnoteError::Rpc { message: format!("unhandled mock RPC method: {other}") });
                }
            };

            Ok(FfiHttpResponse {
                status: 200,
                retry_after_s: None,
                body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": result})).unwrap(),
            })
        }
    }

    struct SimTargetWallet {
        tip: AtomicU64,
        paused: AtomicBool,
        fail_tip: AtomicBool,
        lock_tx_hash: Mutex<Option<String>>,
        lock_amount: Mutex<u64>,
        lock_height: Mutex<Option<u64>>,
        built_count: AtomicU64,
        relayed_count: AtomicU64,
        swept_hashes: Mutex<Vec<String>>,
        sweep_confirmed: AtomicBool,
    }

    impl SimTargetWallet {
        fn new(tip: u64) -> Self {
            SimTargetWallet {
                tip: AtomicU64::new(tip),
                paused: AtomicBool::new(false),
                fail_tip: AtomicBool::new(false),
                lock_tx_hash: Mutex::new(None),
                lock_amount: Mutex::new(0),
                lock_height: Mutex::new(None),
                built_count: AtomicU64::new(0),
                relayed_count: AtomicU64::new(0),
                swept_hashes: Mutex::new(Vec::new()),
                sweep_confirmed: AtomicBool::new(false),
            }
        }
        fn mine(&self, blocks: u64) {
            self.tip.fetch_add(blocks, Ordering::SeqCst);
        }
    }

    impl CryptoNoteChainWalletCallback for SimTargetWallet {
        fn get_chain_tip(&self) -> Result<u64, ParnoteError> {
            if self.fail_tip.load(Ordering::SeqCst) {
                return Err(ParnoteError::Wallet { message: "injected target daemon offline".into() });
            }
            Ok(self.tip.load(Ordering::SeqCst))
        }

        fn is_chain_paused(&self) -> Result<bool, ParnoteError> {
            Ok(self.paused.load(Ordering::SeqCst))
        }

        fn get_receive_address(&self) -> Result<String, ParnoteError> {
            Ok("ZEPHYR_DEST_ADDRESS_TEST".into())
        }

        fn estimate_fee(&self, _amount: u64) -> Result<u64, ParnoteError> {
            Ok(10_000_000)
        }

        fn send_to_split_address(
            &self,
            _split: FfiSplitAddress,
            asset_type: String,
            amount: u64,
        ) -> Result<FfiLockReceipt, ParnoteError> {
            assert_eq!(asset_type, "ZPH", "P1-02: the lock callback carries the swap's wire asset");
            let h = "lock_tx_single_phase".to_string();
            *self.lock_tx_hash.lock().unwrap() = Some(h.clone());
            *self.lock_amount.lock().unwrap() = amount;
            *self.lock_height.lock().unwrap() = Some(self.tip.load(Ordering::SeqCst));
            Ok(FfiLockReceipt { tx_hash: h, fee: 10_000_000 })
        }

        fn check_lock_output(&self, req: FfiLockCheckRequest) -> Result<FfiLockVerdict, ParnoteError> {
            let maybe_hash = self.lock_tx_hash.lock().unwrap().clone();
            let Some(tx_hash) = maybe_hash else {
                return Ok(FfiLockVerdict::NotFound);
            };
            let amount = *self.lock_amount.lock().unwrap();
            let height = self.lock_height.lock().unwrap().unwrap_or(self.tip.load(Ordering::SeqCst));
            let confs = self.tip.load(Ordering::SeqCst).saturating_sub(height) + 1;
            if amount < req.target_amount {
                return Ok(FfiLockVerdict::Rejected { reasons: vec!["underpaid".into()] });
            }
            if confs >= u64::from(req.target_min_conf) {
                Ok(FfiLockVerdict::Confirmed { tx_hash, output_key: "outkey_001".into(), amount })
            } else {
                Ok(FfiLockVerdict::Pending { tx_hash, confirmations: confs })
            }
        }

        fn sweep_split_output(&self, _req: FfiSweepRequest) -> Result<FfiSweepReceipt, ParnoteError> {
            let h = "sweep_tx_001".to_string();
            self.swept_hashes.lock().unwrap().push(h.clone());
            let amount = *self.lock_amount.lock().unwrap();
            Ok(FfiSweepReceipt { tx_hashes: vec![h], amount, fee: 10_000_000, remaining_balance: Some(0) })
        }
    }

    impl CryptoNoteChainWalletTwoPhaseCallback for SimTargetWallet {
        fn build_split_lock(
            &self,
            _split: FfiSplitAddress,
            asset_type: String,
            amount: u64,
        ) -> Result<Option<FfiBuiltLock>, ParnoteError> {
            assert_eq!(asset_type, "ZPH", "P1-02: the lock callback carries the swap's wire asset");
            self.built_count.fetch_add(1, Ordering::SeqCst);
            *self.lock_amount.lock().unwrap() = amount;
            Ok(Some(FfiBuiltLock {
                tx_hash: "lock_tx_two_phase_001".into(),
                tx_metadata: SecretBytes(vec![0xABu8; 256]),
                fee: 10_000_000,
            }))
        }

        fn relay_lock(&self, built: FfiBuiltLock) -> Result<FfiLockReceipt, ParnoteError> {
            self.relayed_count.fetch_add(1, Ordering::SeqCst);
            *self.lock_tx_hash.lock().unwrap() = Some(built.tx_hash.clone());
            *self.lock_height.lock().unwrap() = Some(self.tip.load(Ordering::SeqCst));
            Ok(FfiLockReceipt { tx_hash: built.tx_hash, fee: built.fee })
        }

        fn own_outgoing_to_split(
            &self,
            _split: FfiSplitAddress,
            asset_type: String,
        ) -> Result<FfiOwnOutgoing, ParnoteError> {
            assert_eq!(asset_type, "ZPH", "P1-02: own-history lookup carries the swap's wire asset");
            match self.lock_tx_hash.lock().unwrap().clone() {
                Some(tx_hash) => Ok(FfiOwnOutgoing::Found { tx_hash }),
                None => Ok(FfiOwnOutgoing::NotFound),
            }
        }

        fn sweep_confirmed(&self, tx_hashes: Vec<String>, _min_conf: u32) -> Result<Option<String>, ParnoteError> {
            if self.sweep_confirmed.load(Ordering::SeqCst) { Ok(tx_hashes.first().cloned()) } else { Ok(None) }
        }

        fn incoming_amounts_for_split(
            &self,
            _split: FfiSplitAddress,
            _view_key_hex: String,
            _restore_height: u64,
        ) -> Result<Vec<u64>, ParnoteError> {
            let amt = *self.lock_amount.lock().unwrap();
            Ok(vec![1, amt])
        }
    }

    struct MemHeadStore {
        heads: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl MemHeadStore {
        fn new() -> Self {
            MemHeadStore { heads: Mutex::new(BTreeMap::new()) }
        }
    }

    impl WalHeadStore for MemHeadStore {
        fn read_head(&self, swap_id_hex: String) -> Result<Option<Vec<u8>>, ParnoteError> {
            Ok(self.heads.lock().unwrap().get(&swap_id_hex).cloned())
        }
        fn write_head(&self, swap_id_hex: String, head: Vec<u8>) -> Result<(), ParnoteError> {
            self.heads.lock().unwrap().insert(swap_id_hex, head);
            Ok(())
        }
        fn delete_head(&self, swap_id_hex: String) -> Result<(), ParnoteError> {
            self.heads.lock().unwrap().remove(&swap_id_hex);
            Ok(())
        }
    }

    struct MemKeyAllocatorStore {
        bytes: Mutex<Option<Vec<u8>>>,
    }

    impl MemKeyAllocatorStore {
        fn new() -> Self {
            MemKeyAllocatorStore { bytes: Mutex::new(None) }
        }
    }

    impl KeyAllocatorStore for MemKeyAllocatorStore {
        fn load_key_allocator(&self) -> Result<Option<Vec<u8>>, ParnoteError> {
            Ok(self.bytes.lock().unwrap().clone())
        }
        fn save_key_allocator(&self, bytes: Vec<u8>) -> Result<(), ParnoteError> {
            *self.bytes.lock().unwrap() = Some(bytes);
            Ok(())
        }
    }

    fn fund_pk(rpc: &SimSolanaRpc, addr_b58: &str, lamports: u64) {
        let pk = Pubkey::from_base58(addr_b58).unwrap();
        rpc.state.lock().unwrap().balances.insert(pk, lamports);
    }

    fn checked_token_for(
        client: &ParnoteClient,
        counterparty: &ParnoteClient,
        role: FfiRole,
        terms: &FfiSwapTerms,
        t0_profile: FfiT0Profile,
        tip: u64,
    ) -> FfiCheckedTermsToken {
        let peer_role = match role {
            FfiRole::Alice => FfiRole::Bob,
            FfiRole::Bob => FfiRole::Alice,
        };
        let peer_pok = counterparty.prove_swap_keys(peer_role, terms.clone()).unwrap();
        client.check_agreed_terms(role, terms.clone(), peer_pok, t0_profile, tip).unwrap()
    }

    fn setup_pins(deployer_fee_bps: u16) -> (Pubkey, Vec<u8>, Pubkey, Vec<u8>, FfiDevnetPinsConfig) {
        let pool_id = Pubkey([0x11u8; 32]);
        let esc_id = Pubkey([0x21u8; 32]);
        let pool_elf = b"\x7fELF parnote pool devnet\0\0\0\0".to_vec();
        let esc_elf = b"\x7fELF parnote escrow devnet\0\0".to_vec();
        let fee_rec = if deployer_fee_bps == 0 { Pubkey([0u8; 32]) } else { Pubkey([0x33u8; 32]) };
        let cfg = FfiDevnetPinsConfig {
            pool_program_id: pool_id.to_base58(),
            pool_elf_len: pool_elf.len() as u32,
            pool_elf_sha256_hex: hex::encode(&<[u8; 32]>::from(Sha256::digest(&pool_elf))),
            escrow_program_id: esc_id.to_base58(),
            escrow_elf_len: esc_elf.len() as u32,
            escrow_elf_sha256_hex: hex::encode(&<[u8; 32]>::from(Sha256::digest(&esc_elf))),
            deployer_fee_bps,
            deployer_fee_recipient: fee_rec.to_base58(),
        };
        (pool_id, pool_elf, esc_id, esc_elf, cfg)
    }

    fn make_client_config(
        bearer: Option<String>,
        registry_url: Option<String>,
        registry_signer: Option<String>,
        wss_url: Option<String>,
    ) -> FfiClientConfig {
        FfiClientConfig {
            endpoints: vec![
                FfiEndpointConfig {
                    url: OP1_URL.into(),
                    wss_url,
                    operator_id: "parnote-dev".into(),
                    caps: vec!["quorum".into(), "bulk".into(), "gpa".into(), "wss".into()],
                    rps_cap: 100,
                    daily_budget: None,
                    monthly_budget: None,
                    bearer_token: bearer.map(SecretString),
                },
                FfiEndpointConfig {
                    url: OP2_URL.into(),
                    wss_url: None,
                    operator_id: "backup-op".into(),
                    caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
                    rps_cap: 100,
                    daily_budget: None,
                    monthly_budget: None,
                    bearer_token: None,
                },
            ],
            registry_url,
            registry_signer_pubkey: registry_signer,
            safety_allow_registry: false,
            allow_private_urls: true,
            http_timeout_ms: 2_000,
            rent_ttl_ms: 60_000,
            max_cache_entries: 256,
            burned_keys_path: None,
            key_allocator_path: None,
        }
    }

    #[test]
    fn devnet_pin_verification_and_tampered_elf_rejection() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(50);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 50, 0));

        let client = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xAAu8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(client.deployer_fee_bps().unwrap(), 50);
        let disc = client.deployer_fee_disclosure(2_000_000_000).unwrap();
        assert_eq!(disc.deployer_fee_bps, 50);
        assert_eq!(disc.deployer_fee_lamports, 10_000_000);

        // Tampered ELF hash must fail closed with Pin error.
        let mut bad_pins = pins_cfg.clone();
        bad_pins.escrow_elf_sha256_hex = "ff".repeat(32);
        let err = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xAAu8; 64]),
            make_client_config(None, None, None, None),
            bad_pins,
            Some(Arc::new(clock.clone())),
            Some(rpc),
            None,
            None,
        );
        assert!(matches!(err, Err(ParnoteError::Refused { .. })), "tampered ELF must fail closed");

        // Upgradeable escrow program (authority != 0) must fail closed with Refused error.
        let rpc_up = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 50, 1));
        let err_up = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xAAu8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc_up),
            None,
            None,
        );
        assert!(matches!(err_up, Err(ParnoteError::Refused { .. })), "upgradeable program must fail closed");
    }

    #[test]
    fn rpc_router_failover_bearer_auth_registry_merge_and_wss_fallback() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        // Sign a valid parnote-registry.json confirming both devnet program pins.
        let reg_key = SigningKey::from_bytes(&[0x99u8; 32]);
        let reg_signer_b58 = bs58::encode(reg_key.verifying_key().to_bytes()).into_string();
        let mut reg_doc = json!({
            "version": 1,
            "sequence": 3,
            "expires_at": START_TS + 86_400,
            "pinned": {
                "parnote_pool": {
                    "program_id": pins_cfg.pool_program_id,
                    "elf_len": pins_cfg.pool_elf_len,
                    "elf_sha256": pins_cfg.pool_elf_sha256_hex
                },
                "escrow_ed25519": {
                    "program_id": pins_cfg.escrow_program_id,
                    "elf_len": pins_cfg.escrow_elf_len,
                    "elf_sha256": pins_cfg.escrow_elf_sha256_hex
                }
            },
            "makers": [],
            "external_adapters_enabled": false,
            "mirrors": [
                {
                    "id": "community-1",
                    "operator_id": "community-op",
                    "kind": "rpc",
                    "url": "https://community.op3.example",
                    "capabilities": ["bulk"],
                    "rps_avg_60s": 2,
                    "rps_cap": 50,
                    "budget_remaining_pct": 95,
                    "latency_ms": 40,
                    "checked_at": START_TS - 30
                }
            ]
        });
        let mut msg = REGISTRY_TAG.to_vec();
        msg.extend_from_slice(canonical_json(&reg_doc).unwrap().as_bytes());
        reg_doc["signature"] = json!(hex::encode(&reg_key.sign(&msg).to_bytes()));
        rpc.state.lock().unwrap().registry_body = Some(serde_json::to_vec(&reg_doc).unwrap());

        let cfg = make_client_config(
            Some("soak-bearer-token-xyz".into()),
            Some(REGISTRY_URL.into()),
            Some(reg_signer_b58),
            Some("wss://127.0.0.1:1".into()),
        );
        let client = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xBBu8; 64]),
            cfg,
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();

        // Verify Bearer token was attached ONLY to OP1_URL, never leaked to OP2_URL.
        {
            let st = rpc.state.lock().unwrap();
            let op1_has_bearer = st.headers_seen.iter().any(|(u, hs)| {
                u == OP1_URL && hs.iter().any(|(k, v)| k == "Authorization" && v == "Bearer soak-bearer-token-xyz")
            });
            let op2_has_bearer =
                st.headers_seen.iter().any(|(u, hs)| u == OP2_URL && hs.iter().any(|(k, _)| k == "Authorization"));
            assert!(op1_has_bearer, "OP1_URL must receive Authorization: Bearer header");
            assert!(!op2_has_bearer, "Bearer token must never leak to other endpoints");
        }

        // Inject 429 on least-capable OP2_URL and assert failover to OP1_URL.
        rpc.state.lock().unwrap().fail_op2_with_429 = true;
        let bal = client.public_sol_balance(None).unwrap();
        assert_eq!(bal, 5_000_000_000);
        let stats = client.router_stats().unwrap();
        assert!(stats.failovers >= 1, "expected failover from OP2_URL to OP1_URL");
        let counts = client.calls_per_endpoint().unwrap();
        assert!(counts.iter().any(|c| c.url == OP1_URL && c.calls > 0));
        assert!(counts.iter().any(|c| c.url == OP2_URL && c.calls > 0));

        // Fetch and merge signed registry JSON (must use HTTP GET) + verify rollback refusal.
        let summary = client.fetch_and_merge_registry(0, 2).unwrap();
        assert_eq!(summary.sequence, 3);
        assert_eq!(summary.nodes_merged, 1);
        assert!(summary.confirmed_pins.iter().any(|p| p == "parnote_pool"));
        assert!(rpc.state.lock().unwrap().get_urls_seen.iter().any(|u| u == REGISTRY_URL));
        let rollback = client.fetch_and_merge_registry(4, 2);
        assert!(
            matches!(rollback, Err(ParnoteError::Refused { .. }) | Err(ParnoteError::Mirror { .. })),
            "registry rollback must fail closed, got: {rollback:?}"
        );

        // WSS unreachable port falls back cleanly to HTTP polling.
        let sub = client.probe_wss_subscription(client.wallet_public_solana_address(), "finalized".into()).unwrap();
        assert!(matches!(sub, FfiSubscriptionMode::PollingFallback { .. }));

        // Non-zero challenge on unattested Origin Receipt fails cleanly with Refused.
        let rec_err = client.generate_origin_receipt(FfiOriginReceiptRequest {
            target_sig_b58: bs58::encode([0x44u8; 64]).into_string(),
            target_event: 0,
            challenge_hex: Some("11".repeat(32)),
            notes: vec![],
            dummies: vec![],
            sign_with_depositor_main_key: false,
        });
        assert!(matches!(rec_err, Err(ParnoteError::Refused { .. })));
    }

    #[test]
    fn full_sol_zph_swap_lifecycle_via_host_wallet_callbacks_and_recovery() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xA1u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xB2u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        fund_pk(&rpc, &alice.wallet_public_solana_address(), 5_000_000_000);
        fund_pk(&rpc, &bob.wallet_public_solana_address(), 5_000_000_000);

        // 1. Negotiation: offers, PoKs, and agreed terms validation.
        let offer_a = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let tip0 = 100_000u64;
        let target_amount = 500_000_000_000u64;
        let ffi_terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: bob.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: tip0,
            payout_amount: 2_000_000_000,
            claim_stipend: 3_000_000,
            target_amount,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 3_600 + 7_200,
            t2: START_TS + 3_600 + 7_200 + 1_800 + 7_200 + 1_800,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let pok_a = alice.prove_swap_keys(FfiRole::Alice, ffi_terms.clone()).unwrap();
        let pok_b = bob.prove_swap_keys(FfiRole::Bob, ffi_terms.clone()).unwrap();
        let tok_a =
            alice.check_agreed_terms(FfiRole::Alice, ffi_terms.clone(), pok_b, FfiT0Profile::Standard, tip0).unwrap();
        let tok_b =
            bob.check_agreed_terms(FfiRole::Bob, ffi_terms.clone(), pok_a, FfiT0Profile::Standard, tip0).unwrap();

        // Register terms with mock chain so EscrowState transitions decode cleanly.
        let core_terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: Pubkey::from_base58(&ffi_terms.alice_refund_auth).unwrap(),
            bob_claim_auth: Pubkey::from_base58(&ffi_terms.bob_claim_auth).unwrap(),
            S_a: hex::decode_n(&ffi_terms.s_a_hex).unwrap(),
            S_b: hex::decode_n(&ffi_terms.s_b_hex).unwrap(),
            U_a: hex::decode_n(&ffi_terms.u_a_hex).unwrap(),
            U_b: hex::decode_n(&ffi_terms.u_b_hex).unwrap(),
            alice_salt: hex::decode_n(&ffi_terms.alice_salt_hex).unwrap(),
            bob_salt: hex::decode_n(&ffi_terms.bob_salt_hex).unwrap(),
            zeph_height_hint: ffi_terms.zeph_height_hint,
            payout_amount: ffi_terms.payout_amount,
            claim_stipend: ffi_terms.claim_stipend,
            target_amount: ffi_terms.target_amount,
            t0: ffi_terms.t0,
            t_ready_deadline: ffi_terms.t_ready_deadline,
            t2: ffi_terms.t2,
            claim_window: ffi_terms.claim_window,
            target_min_conf: ffi_terms.target_min_conf,
            integrator_id: 0,
        };
        rpc.state.lock().unwrap().active_terms = Some(core_terms);

        // 2. Open Alice & Bob sessions with external WalHeadStore callback.
        let head_store_a = Arc::new(MemHeadStore::new());
        let head_store_b = Arc::new(MemHeadStore::new());
        let target_wallet = Arc::new(SimTargetWallet::new(tip0));

        let alice_sess = alice
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Alice,
                    terms: ffi_terms.clone(),
                    checked_terms_token: tok_a,
                    key_index: 0,
                    opening: Some(FfiOpeningKind::OpenSwapPublic),
                    target_destination: "ALICE_ZPH_ADDR".into(),
                    settle_destination: alice.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                Some(head_store_a),
                None,
            )
            .unwrap();
        let bob_sess = bob
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms: ffi_terms.clone(),
                    checked_terms_token: tok_b,
                    key_index: 0,
                    opening: None,
                    target_destination: "BOB_ZPH_ADDR".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                Some(head_store_b),
                None,
            )
            .unwrap();

        // 3. Alice opens escrow on Solana (OpenSwapPublic).
        let s1 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(s1.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::OpenSwapPublic });
        assert!(s1.tx_signature_b58.is_some());

        // 4. Bob sees Open escrow -> performs two-phase target-chain lock via callbacks.
        clock.advance(5);
        let b1 = bob_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(b1.action, FfiSwapAction::Lock);
        assert_eq!(b1.lock_tx_hash.as_deref(), Some("lock_tx_two_phase_001"));
        assert_eq!(target_wallet.built_count.load(Ordering::SeqCst), 1);
        assert_eq!(target_wallet.relayed_count.load(Ordering::SeqCst), 1);

        // 4b. Test Bob R3-C-I-1 seed-only recovery while escrow is Open!
        let found = bob.scan_seed_only_recovery("BOB_ZPH_ADDR".into(), Some(3)).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].role, FfiRole::Bob);
        assert_eq!(found[0].status, FfiSwapStatus::Open);
        assert!(bob.recover_bob_swap_terms(found[0].clone(), vec![1, 2, 3], 100).unwrap().is_none());
        let recovered_terms = bob
            .recover_bob_swap_terms(found[0].clone(), vec![1, target_amount], 100)
            .unwrap()
            .expect("must recover exact SwapTerms");
        assert_eq!(recovered_terms.target_amount, target_amount);

        // recover_swap_session queries two_phase.incoming_amounts_for_split when candidate_amounts is empty.
        let bob_rec_full = bob
            .recover_swap_session(
                FfiRecoverSwapParams {
                    found: found[0].clone(),
                    candidate_amounts: vec![],
                    max_conf: 100,
                    target_destination: "BOB_ZPH_ADDR".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                },
                None,
                Some(target_wallet.clone()),
                Some(target_wallet.clone()),
                None,
            )
            .unwrap();
        assert!(bob_rec_full.is_recovered().unwrap());
        assert!(bob_rec_full.has_full_terms().unwrap(), "R3-C-I-1 must yield full dust-immune terms");

        // Fallback when no candidate amount matches.
        let bob_rec_partial = bob
            .recover_swap_session(
                FfiRecoverSwapParams {
                    found: found[0].clone(),
                    candidate_amounts: vec![999],
                    max_conf: 100,
                    target_destination: "BOB_ZPH_ADDR".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                },
                None,
                None,
                None,
                None,
            )
            .unwrap();
        assert!(bob_rec_partial.is_recovered().unwrap());
        assert!(!bob_rec_partial.has_full_terms().unwrap());

        // 5. Mine target-chain confirmations -> Alice waits out privacy jitter then sends SetReady.
        target_wallet.mine(30);
        clock.advance(60);
        let mut a2 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        while matches!(a2.action, FfiSwapAction::Wait { .. }) {
            target_wallet.mine(1);
            clock.advance(60);
            a2 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        }
        assert_eq!(a2.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::SetReady });

        // 6. Bob sees Ready -> sends Claim(s_b).
        clock.advance(5);
        let b2 = bob_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(b2.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::Claim });

        // 7. Bob settles vault (SettlePublic -> 220-byte Settled state) and finishes.
        clock.advance(5);
        let b3 = bob_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(b3.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::SettlePublic });
        clock.advance(5);
        let b4 = bob_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(b4.action, FfiSwapAction::Done { outcome: FfiSwapOutcome::BobGotSol });

        // 8. Alice sees revealed s_b -> waits out sweep jitter -> sweeps split output via host callback -> Done(AliceGotTarget).
        let mut a3 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        while matches!(a3.action, FfiSwapAction::Wait { .. }) {
            clock.advance(60);
            target_wallet.mine(1);
            a3 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        }
        assert_eq!(a3.action, FfiSwapAction::Sweep);
        assert_eq!(a3.sweep_tx_hashes, vec!["sweep_tx_001".to_string()]);
        target_wallet.sweep_confirmed.store(true, Ordering::SeqCst);
        clock.advance(30);
        let a4 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(a4.action, FfiSwapAction::Done { outcome: FfiSwapOutcome::AliceGotTarget });

        // 9. Early co-signed close: Alice builds partial tx, Bob verifies quorum vault_settled and co-signs.
        assert!(!bob_sess.fetch_cosign_blockhash().unwrap().is_empty());
        let close_tx = alice_sess.build_close_settled_state(true).unwrap();
        let decoded = Transaction::decode(&close_tx.wire_bytes).unwrap();
        let cosig = bob_sess
            .authorize_close(FfiCosignRequest {
                message_bytes: decoded.message.serialize(),
                max_fee_lamports: 1_000_000,
                conflicting_self_spend_confirmations: None,
            })
            .unwrap();
        assert_eq!(cosig.signature_bytes.len(), 64);
        assert_eq!(cosig.signer_pubkey, ffi_terms.bob_claim_auth);

        // 10. Callback error injection degrades fail-closed (never panics).
        target_wallet.fail_tip.store(true, Ordering::SeqCst);
        let degraded = alice_sess.step(target_wallet.clone(), Some(target_wallet)).unwrap();
        assert_eq!(degraded.action, FfiSwapAction::Done { outcome: FfiSwapOutcome::AliceGotTarget });
    }

    #[test]
    fn separated_wal_head_path_detects_device_backup_rollback() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xC3u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc),
            None,
            None,
        )
        .unwrap();

        let base = std::env::temp_dir().join(format!("parnote-uniffi-wal-test-{}", std::process::id()));
        let wal_dir = base.join("app_data");
        let head_dir = base.join("no_backup_keystore");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&wal_dir).unwrap();
        std::fs::create_dir_all(&head_dir).unwrap();
        let wal_path = wal_dir.join("swap.wal");
        let head_path = head_dir.join("swap.head");

        let offer_a = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = alice.new_swap_offer(FfiRole::Bob).unwrap();
        let terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: alice.wallet_swap_auth_address(FfiRole::Bob, 1),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 3_600 + 7_200,
            t2: START_TS + 3_600 + 7_200 + 1_800 + 7_200 + 1_800,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let tok_a = checked_token_for(&alice, &alice, FfiRole::Alice, &terms, FfiT0Profile::Standard, 100);

        let swap_id_hex = {
            let sess = alice
                .open_swap_session(
                    FfiCreateSwapParams {
                        role: FfiRole::Alice,
                        terms,
                        checked_terms_token: tok_a,
                        key_index: 0,
                        opening: Some(FfiOpeningKind::OpenSwapPublic),
                        target_destination: "DEST".into(),
                        settle_destination: alice.wallet_public_solana_address(),
                        t0_profile: FfiT0Profile::Standard,
                        wal_path: Some(wal_path.to_string_lossy().into_owned()),
                        head_path: Some(head_path.to_string_lossy().into_owned()),
                        settle_shielded: false,
                        forbid_main_account_linkage: None,
                        include_oracle_memo: false,
                        oracle_memo: None,
                    },
                    None,
                    None,
                )
                .unwrap();
            sess.swap_id_hex().unwrap()
        };

        // Snapshot WAL right after creation.
        let backup_wal = std::fs::read(&wal_path).unwrap();
        assert!(head_path.exists(), "separated .head file must be created in no_backup_keystore");

        // Resume and advance WAL by appending a SweepConfirmed record.
        {
            let sess = alice
                .resume_swap_session(
                    FfiResumeSwapParams {
                        swap_id_hex: swap_id_hex.clone(),
                        target_destination: "DEST".into(),
                        settle_destination: alice.wallet_public_solana_address(),
                        t0_profile: FfiT0Profile::Standard,
                        wal_path: wal_path.to_string_lossy().into_owned(),
                        head_path: Some(head_path.to_string_lossy().into_owned()),
                        settle_shielded: false,
                        forbid_main_account_linkage: None,
                    },
                    None,
                    None,
                )
                .unwrap();
            sess.mark_sweep_confirmed("sweep_tx_hash_advancing_head".into()).unwrap();
        }

        // Simulate device backup restoring only `app_data/swap.wal` while `no_backup_keystore/swap.head` stays ahead.
        std::fs::write(&wal_path, &backup_wal).unwrap();
        let rolled_back = alice.resume_swap_session(
            FfiResumeSwapParams {
                swap_id_hex,
                target_destination: "DEST".into(),
                settle_destination: alice.wallet_public_solana_address(),
                t0_profile: FfiT0Profile::Standard,
                wal_path: wal_path.to_string_lossy().into_owned(),
                head_path: Some(head_path.to_string_lossy().into_owned()),
                settle_shielded: false,
                forbid_main_account_linkage: None,
            },
            None,
            None,
        );
        assert!(
            matches!(rolled_back, Err(ParnoteError::Wal { .. })),
            "restored stale WAL behind separated .head must fail closed"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn shielded_path_create_swap_fund_from_pool_and_settle_to_pool() {
        use parnote_sdk_core::{consts::FLAG_HAS_ADAPTER_DATA_HASH, pool::TransactArgs};

        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xE1u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xF2u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();

        let offer_a = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let tip0 = 300_000u64;
        let ffi_terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: bob.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: tip0,
            payout_amount: 2_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 500_000_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 3_600 + 7_200,
            t2: START_TS + 3_600 + 7_200 + 1_800 + 7_200 + 1_800,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let core_terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: Pubkey::from_base58(&ffi_terms.alice_refund_auth).unwrap(),
            bob_claim_auth: Pubkey::from_base58(&ffi_terms.bob_claim_auth).unwrap(),
            S_a: hex::decode_n(&ffi_terms.s_a_hex).unwrap(),
            S_b: hex::decode_n(&ffi_terms.s_b_hex).unwrap(),
            U_a: hex::decode_n(&ffi_terms.u_a_hex).unwrap(),
            U_b: hex::decode_n(&ffi_terms.u_b_hex).unwrap(),
            alice_salt: hex::decode_n(&ffi_terms.alice_salt_hex).unwrap(),
            bob_salt: hex::decode_n(&ffi_terms.bob_salt_hex).unwrap(),
            zeph_height_hint: ffi_terms.zeph_height_hint,
            payout_amount: ffi_terms.payout_amount,
            claim_stipend: ffi_terms.claim_stipend,
            target_amount: ffi_terms.target_amount,
            t0: ffi_terms.t0,
            t_ready_deadline: ffi_terms.t_ready_deadline,
            t2: ffi_terms.t2,
            claim_window: ffi_terms.claim_window,
            target_min_conf: ffi_terms.target_min_conf,
            integrator_id: 0,
        };
        let addrs = core_terms.addresses(&esc_id);
        rpc.state.lock().unwrap().active_terms = Some(core_terms);

        struct ExternalFeePayer(SigningKey);
        impl FeePayerCallback for ExternalFeePayer {
            fn fee_payer_pubkey(&self) -> Result<String, ParnoteError> {
                Ok(bs58::encode(self.0.verifying_key().to_bytes()).into_string())
            }
            fn sign_fee_payer(&self, message_bytes: Vec<u8>) -> Result<Vec<u8>, ParnoteError> {
                Ok(self.0.sign(&message_bytes).to_bytes().to_vec())
            }
        }
        let relayer = Arc::new(ExternalFeePayer(SigningKey::from_bytes(&[0x7Au8; 32])));
        let relayer_pk = Pubkey(relayer.0.verifying_key().to_bytes());
        rpc.state.lock().unwrap().balances.insert(relayer_pk, 5_000_000_000);

        let tok_a = checked_token_for(&alice, &bob, FfiRole::Alice, &ffi_terms, FfiT0Profile::Standard, tip0);
        let tok_b = checked_token_for(&bob, &alice, FfiRole::Bob, &ffi_terms, FfiT0Profile::Standard, tip0);

        let target_wallet = Arc::new(SimTargetWallet::new(tip0));
        let alice_sess = alice
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Alice,
                    terms: ffi_terms.clone(),
                    checked_terms_token: tok_a,
                    key_index: 0,
                    opening: Some(FfiOpeningKind::CreateSwapShielded),
                    target_destination: "ALICE_ZPH".into(),
                    settle_destination: alice.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: true,
                    forbid_main_account_linkage: None, // defaults true for shielded!
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                Some(relayer.clone()),
            )
            .unwrap();
        let bob_sess = bob
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms: ffi_terms,
                    checked_terms_token: tok_b,
                    key_index: 0,
                    opening: None,
                    target_destination: "BOB_ZPH".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: true,
                    forbid_main_account_linkage: None, // defaults true for settle_shielded!
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                Some(relayer),
            )
            .unwrap();

        // Step 1: CreateSwap -> Unfunded (paid by external relayer, never main account).
        let s1 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(s1.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::CreateSwap });
        assert_eq!(rpc.state.lock().unwrap().last_tx_fee_payer, Some(relayer_pk));

        // Unlatched submit_fund_swap_from_pool before step() requests it must fail (P32-C-P1-3).
        let root_history = Pubkey([0x55u8; 32]).to_base58();
        let pool_fee_rec = Pubkey([0x66u8; 32]).to_base58();
        let fund_args = TransactArgs {
            proof: [0u8; 128],
            root: [0x01u8; 32],
            nf_0: [0x02u8; 32],
            nf_1: [0x03u8; 32],
            cm_0: [0x04u8; 32],
            cm_1: [0x05u8; 32],
            public_in: 0,
            public_out: 2_003_000_000,
            fee: 0,
            root_index: 0,
            flags: FLAG_HAS_ADAPTER_DATA_HASH,
            ct_0: [0u8; 89],
            ct_1: [0u8; 89],
            adapter_data_hash: Some(addrs.terms_hash),
        }
        .encode()
        .unwrap();
        assert!(matches!(
            alice_sess.submit_fund_swap_from_pool(
                root_history.clone(),
                pool_fee_rec.clone(),
                fund_args.clone(),
                Some(280_000)
            ),
            Err(ParnoteError::Refused { .. })
        ));

        // Step 2: Engine requests FundSwapFromPool; caller submits proved TransactArgs via submit_fund_swap_from_pool.
        clock.advance(5);
        let s2 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(s2.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::FundSwapFromPool });

        let fund_tx = alice_sess
            .submit_fund_swap_from_pool(root_history.clone(), pool_fee_rec.clone(), fund_args, Some(280_000))
            .unwrap();
        assert!(!fund_tx.wire_bytes.is_empty());
        assert_eq!(rpc.state.lock().unwrap().last_tx_fee_payer, Some(relayer_pk));

        // Bob locks, Alice sets Ready, Bob claims.
        clock.advance(5);
        assert_eq!(
            bob_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap().action,
            FfiSwapAction::Lock
        );
        target_wallet.mine(30);
        clock.advance(60);
        let mut a_ready = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        while matches!(a_ready.action, FfiSwapAction::Wait { .. }) {
            target_wallet.mine(1);
            clock.advance(60);
            a_ready = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        }
        assert_eq!(a_ready.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::SetReady });
        clock.advance(5);
        assert_eq!(
            bob_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap().action,
            FfiSwapAction::Escrow { kind: FfiEscrowIxKind::Claim }
        );

        // P32-C-P1-3: because settle_shielded == true, Bob's next step() MUST latch
        // SettleToPool without broadcasting SettlePublic!
        clock.advance(5);
        let before_count = rpc.state.lock().unwrap().broadcast_tx_count;
        let settle_step = bob_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(settle_step.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::SettleToPool });
        assert!(settle_step.tx_signature_b58.is_none());
        assert_eq!(rpc.state.lock().unwrap().broadcast_tx_count, before_count, "SettlePublic must NOT be broadcast");

        let settle_args = TransactArgs {
            proof: [0u8; 128],
            root: [0x01u8; 32],
            nf_0: [0x06u8; 32],
            nf_1: [0x07u8; 32],
            cm_0: [0x08u8; 32],
            cm_1: [0x09u8; 32],
            public_in: 2_000_000_000,
            public_out: 0,
            fee: 0,
            root_index: 0,
            flags: 0,
            ct_0: [0u8; 89],
            ct_1: [0u8; 89],
            adapter_data_hash: None,
        }
        .encode()
        .unwrap();
        let settle_tx = bob_sess.submit_settle_to_pool(root_history, pool_fee_rec, settle_args, Some(280_000)).unwrap();
        assert!(!settle_tx.wire_bytes.is_empty());

        clock.advance(5);
        assert_eq!(
            bob_sess.step(target_wallet.clone(), Some(target_wallet)).unwrap().action,
            FfiSwapAction::Done { outcome: FfiSwapOutcome::BobGotSol }
        );
    }

    #[test]
    fn client_adr004_seed_bridging_methods_match_core_vectors() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        // Bridged Zephyr & Monero canonical secrets -> ParnoteClient -> known-answer m/44'/501'/0'/0' SOL addresses.
        let mut ext_secret: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
        ext_secret[31] = 0x0f;
        let bridged_phrase =
            parnote_ffi_uniffi::derive_parnote_mnemonic_from_external("ZPH".into(), ext_secret.to_vec()).unwrap();
        let bridged_client = ParnoteClient::new_devnet(
            Some(bridged_phrase),
            String::new(),
            None,
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(bridged_client.wallet_public_solana_address(), "FdCDDkirRBdrjinrfMyZxF8pxq7DWL2LHZzYYiXe6x6v");

        let xmr_phrase =
            parnote_ffi_uniffi::derive_parnote_mnemonic_from_external("XMR".into(), ext_secret.to_vec()).unwrap();
        let xmr_client = ParnoteClient::new_devnet(
            Some(xmr_phrase),
            String::new(),
            None,
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(xmr_client.wallet_public_solana_address(), "Ch3eN6KGUoFhNJtWmR4RQ8Cjx6fbbiNBCk9tYaz23L11");

        // Reference mnemonic -> ParnoteClient -> Direction 2 target seed & CryptoNote spend key.
        let ref_client = ParnoteClient::new_devnet(
            Some("abandon ".repeat(23) + "art"),
            String::new(),
            None,
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&ref_client.derive_target_wallet_seed("ZPH".into()).unwrap()),
            "972f39675c54a898bf52b0a745cc0ef438a7f75f5174a924c767c82dc8a43a70"
        );
        assert_eq!(
            hex::encode(&ref_client.derive_target_wallet_seed("XMR".into()).unwrap()),
            "0133379deff872a31422f0ef0660a2a02bc1b38aac3eed85e9ddf1c83ff9a789"
        );
        assert_eq!(
            hex::encode(&ref_client.derive_cryptonote_spend_key("ZPH".into()).unwrap()),
            "3dd457c4d00d6bc5987b294b15cb6ed183992f7f024992149241c5df803a620c"
        );
        assert_eq!(
            hex::encode(&ref_client.derive_cryptonote_spend_key("XMR".into()).unwrap()),
            "724d8010485bc8cdc8539888be916c2d32dbe79a2af0752009fc4ccf7f2f0c05"
        );
        assert!(matches!(ref_client.derive_target_wallet_seed("zph".into()), Err(ParnoteError::Refused { .. })));
        assert!(matches!(ref_client.derive_cryptonote_spend_key(String::new()), Err(ParnoteError::Refused { .. })));
    }

    #[test]
    fn p32_c_p0_1_clock_none_advances_ready_timer_and_post_secret_resign() {
        // Use REAL wall clock (`clock = None` on ParnoteClient!) so SharedFfiClock
        // uses Instant::now() and advances continuously across step() calls without
        // ever resetting to 0.
        let now_utc = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let sim_clock = SimClock::new(now_utc);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(sim_clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        // Pass `clock: None` to Bob's client!
        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xD1u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            None,
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xD2u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            None,
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        fund_pk(&rpc, &alice.wallet_public_solana_address(), 5_000_000_000);
        fund_pk(&rpc, &bob.wallet_public_solana_address(), 5_000_000_000);

        let offer_a = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let tip0 = 50_000u64;
        let ffi_terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: bob.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: tip0,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: now_utc + 3_600,
            t_ready_deadline: now_utc + 10_800,
            t2: now_utc + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let core_terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: Pubkey::from_base58(&ffi_terms.alice_refund_auth).unwrap(),
            bob_claim_auth: Pubkey::from_base58(&ffi_terms.bob_claim_auth).unwrap(),
            S_a: hex::decode_n(&ffi_terms.s_a_hex).unwrap(),
            S_b: hex::decode_n(&ffi_terms.s_b_hex).unwrap(),
            U_a: hex::decode_n(&ffi_terms.u_a_hex).unwrap(),
            U_b: hex::decode_n(&ffi_terms.u_b_hex).unwrap(),
            alice_salt: hex::decode_n(&ffi_terms.alice_salt_hex).unwrap(),
            bob_salt: hex::decode_n(&ffi_terms.bob_salt_hex).unwrap(),
            zeph_height_hint: ffi_terms.zeph_height_hint,
            payout_amount: ffi_terms.payout_amount,
            claim_stipend: ffi_terms.claim_stipend,
            target_amount: ffi_terms.target_amount,
            t0: ffi_terms.t0,
            t_ready_deadline: ffi_terms.t_ready_deadline,
            t2: ffi_terms.t2,
            claim_window: ffi_terms.claim_window,
            target_min_conf: ffi_terms.target_min_conf,
            integrator_id: 0,
        };
        let state_addr = core_terms.addresses(&esc_id).state;
        // Put escrow directly into Ready state on chain.
        let ready_raw =
            encode_escrow_full(&core_terms, &esc_id, 0, Status::Ready, 0, now_utc - 10, now_utc + 1_800, [0u8; 32]);
        {
            let mut st = rpc.state.lock().unwrap();
            st.active_terms = Some(core_terms);
            st.active_status = Some(Status::Ready);
            st.active_tcd = now_utc + 1_800;
            st.accounts.insert(state_addr, (esc_id, ready_raw));
        }

        let tok_b = checked_token_for(&bob, &alice, FfiRole::Bob, &ffi_terms, FfiT0Profile::Standard, tip0);
        let tok_a = checked_token_for(&alice, &bob, FfiRole::Alice, &ffi_terms, FfiT0Profile::Standard, tip0);
        let target_wallet = Arc::new(SimTargetWallet::new(tip0));
        let bob_sess = bob
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms: ffi_terms.clone(),
                    checked_terms_token: tok_b,
                    key_index: 0,
                    opening: None,
                    target_destination: "BOB_ZPH".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();

        let alice_sess = alice
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Alice,
                    terms: ffi_terms,
                    checked_terms_token: tok_a,
                    key_index: 0,
                    opening: Some(FfiOpeningKind::OpenSwapPublic),
                    target_destination: "ALICE_ZPH".into(),
                    settle_destination: alice.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();

        let a1 = alice_sess.step(target_wallet.clone(), None).unwrap();
        assert!(matches!(a1.action, FfiSwapAction::Wait { .. }));
        std::thread::sleep(std::time::Duration::from_millis(20));
        let a2 = alice_sess.step(target_wallet.clone(), None).unwrap();
        assert!(matches!(a2.action, FfiSwapAction::Wait { .. }));
        // Verify Bob also progresses cleanly with `clock = None`.
        let b1 = bob_sess.step(target_wallet, None).unwrap();
        assert!(matches!(b1.action, FfiSwapAction::Wait { .. } | FfiSwapAction::Done { .. }));
    }

    #[test]
    fn p32_c_p0_2_zero_sol_onboarding_bob_and_underfunded_refusal() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x71u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x72u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();

        let bob_main_pk = Pubkey::from_base58(&bob.wallet_public_solana_address()).unwrap();
        let bob_auth_pk = Pubkey::from_base58(&bob.wallet_swap_auth_address(FfiRole::Bob, 0)).unwrap();

        let offer_a = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let tip0 = 200_000u64;
        let ffi_terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: bob.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: tip0,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let core_terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: Pubkey::from_base58(&ffi_terms.alice_refund_auth).unwrap(),
            bob_claim_auth: bob_auth_pk,
            S_a: hex::decode_n(&ffi_terms.s_a_hex).unwrap(),
            S_b: hex::decode_n(&ffi_terms.s_b_hex).unwrap(),
            U_a: hex::decode_n(&ffi_terms.u_a_hex).unwrap(),
            U_b: hex::decode_n(&ffi_terms.u_b_hex).unwrap(),
            alice_salt: hex::decode_n(&ffi_terms.alice_salt_hex).unwrap(),
            bob_salt: hex::decode_n(&ffi_terms.bob_salt_hex).unwrap(),
            zeph_height_hint: ffi_terms.zeph_height_hint,
            payout_amount: ffi_terms.payout_amount,
            claim_stipend: ffi_terms.claim_stipend,
            target_amount: ffi_terms.target_amount,
            t0: ffi_terms.t0,
            t_ready_deadline: ffi_terms.t_ready_deadline,
            t2: ffi_terms.t2,
            claim_window: ffi_terms.claim_window,
            target_min_conf: ffi_terms.target_min_conf,
            integrator_id: 0,
        };
        let state_addr = core_terms.addresses(&esc_id).state;
        let open_raw = encode_escrow_full(&core_terms, &esc_id, 0, Status::Open, 0, START_TS, 0, [0u8; 32]);
        {
            let mut st = rpc.state.lock().unwrap();
            st.active_terms = Some(core_terms.clone());
            st.active_status = Some(Status::Open);
            st.accounts.insert(state_addr, (esc_id, open_raw));
            // Zero-SOL onboarding Bob: main account has 0 lamports AND bob_claim_auth starts at 0!
            st.balances.insert(bob_main_pk, 0);
            st.balances.insert(bob_auth_pk, 0);
        }

        let tok_b = checked_token_for(&bob, &alice, FfiRole::Bob, &ffi_terms, FfiT0Profile::Standard, tip0);
        let target_wallet = Arc::new(SimTargetWallet::new(tip0));
        let bob_sess = bob
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms: ffi_terms,
                    checked_terms_token: tok_b,
                    key_index: 0,
                    opening: None,
                    target_destination: "BOB_ZPH".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();

        // Bob locks on target chain.
        assert_eq!(
            bob_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap().action,
            FfiSwapAction::Lock
        );

        // Move escrow to Ready on chain.
        let ready_raw =
            encode_escrow_full(&core_terms, &esc_id, 0, Status::Ready, 0, START_TS, START_TS + 1_800, [0u8; 32]);
        {
            let mut st = rpc.state.lock().unwrap();
            st.active_status = Some(Status::Ready);
            st.active_tcd = START_TS + 1_800;
            st.accounts.insert(state_addr, (esc_id, ready_raw));
        }

        // Case 1: BOTH bob_claim_auth and solana_main_account have 0 lamports ->
        // step() MUST refuse with Refused BEFORE writing SECRET_BROADCAST or broadcasting!
        let before_txs = rpc.state.lock().unwrap().broadcast_tx_count;
        let refused = bob_sess.step(target_wallet.clone(), Some(target_wallet.clone()));
        assert!(matches!(refused, Err(ParnoteError::Refused { .. })), "expected Refused, got {refused:?}");
        assert_eq!(rpc.state.lock().unwrap().broadcast_tx_count, before_txs);

        // Case 2: Credit bob_claim_auth with claim_stipend (3_000_000) while
        // solana_main_account STILL has 0 lamports! Bob must now claim cleanly
        // with fee_payer == bob_claim_auth!
        rpc.state.lock().unwrap().balances.insert(bob_auth_pk, 3_000_000);
        clock.advance(5);
        let claimed = bob_sess.step(target_wallet, Some(Arc::new(SimTargetWallet::new(tip0)))).unwrap();
        assert_eq!(claimed.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::Claim });
        assert_eq!(
            rpc.state.lock().unwrap().last_tx_fee_payer,
            Some(bob_auth_pk),
            "zero-SOL onboarding Bob must pay Claim tx fee from bob_claim_auth stipend"
        );
    }

    #[test]
    fn p32_c_p1_1_sync_wallet_prefix_zero_incremental_and_concurrent() {
        use parnote_sdk_core::pool::pool_state_pda;

        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        let (ps_pda, _) = pool_state_pda(&pool_id);
        let mut ps_data = vec![0u8; 1_144];
        ps_data[0] = 0x01;
        ps_data[1] = 3;
        ps_data[40..72].copy_from_slice(&[0x55u8; 32]);
        // Set a non-zero sync_acc at bytes 1112..1144 so a spoofed tail returning empty/unmatched
        // records yields Verified::Prefix(0)!
        ps_data[1112..1144].copy_from_slice(&[0xEEu8; 32]);
        rpc.state.lock().unwrap().accounts.insert(ps_pda, (pool_id, ps_data));

        let client = Arc::new(
            ParnoteClient::new_devnet(
                None,
                String::new(),
                Some(vec![0x81u8; 64]),
                make_client_config(None, None, None, None),
                pins_cfg,
                Some(Arc::new(clock)),
                Some(rpc.clone()),
                None,
                None,
            )
            .unwrap(),
        );

        // Concurrent sync_wallet calls on spoofed/mismatched head must serialize cleanly
        // and apply 0 records on Verified::Prefix(0).
        let c1 = client.clone();
        let c2 = client.clone();
        let t1 = std::thread::spawn(move || c1.sync_wallet(None, vec![0], None));
        let t2 = std::thread::spawn(move || c2.sync_wallet(None, vec![0], None));
        let r1 = t1.join().unwrap().unwrap();
        let r2 = t2.join().unwrap().unwrap();
        for r in [r1, r2] {
            assert_eq!(r.records_applied, 0);
            assert_eq!(r.next_leaf_index, 0);
            assert_eq!(r.verified, FfiTailVerified::Prefix { count: 0 });
            assert!(r.last_signature_b58.is_none());
        }

        // R2-P32-C-I-2: now populate a real genesis-anchored transact tx `sig1`,
        // sync to Head, and assert the 2nd incremental `sync_wallet(None, vec![0], None)`
        // passes `until = Some(sig1)` to `getSignaturesForAddress`!
        {
            use parnote_sdk_core::{
                pool::{TransactArgs, sync_step_raw},
                solana::message::{AccountMeta, Instruction, Message, Transaction},
            };
            let ta = TransactArgs {
                proof: [0u8; 128],
                root: [0x01u8; 32],
                nf_0: [0x01u8; 32],
                nf_1: [0x02u8; 32],
                cm_0: [0x03u8; 32],
                cm_1: [0x04u8; 32],
                public_in: 1_000_000,
                public_out: 0,
                fee: 0,
                root_index: 0,
                flags: 0,
                ct_0: [0u8; 89],
                ct_1: [0u8; 89],
                adapter_data_hash: None,
            };
            let acc_after = sync_step_raw(&[0u8; 32], true, &ta.cm_0, &ta.cm_1, &ta.nf_0, &ta.nf_1, &ta.ct_0, &ta.ct_1);
            let payer_sk = SigningKey::from_bytes(&[0x50u8; 32]);
            let payer_pk = Pubkey(payer_sk.verifying_key().to_bytes());
            let mut accounts = vec![AccountMeta::writable(payer_pk, true)];
            for i in 1u8..10 {
                accounts.push(AccountMeta::writable(Pubkey([0x50 + i; 32]), false));
            }
            let ix = Instruction { program_id: pool_id, accounts, data: ta.encode().unwrap() };
            let msg = Message::compile_legacy(&payer_pk, &[ix], [0x77u8; 32]).unwrap();
            let mut tx = Transaction::unsigned(msg);
            tx.sign(&[&payer_sk]).unwrap();
            let sig1 = bs58::encode(tx.signature()).into_string();
            let raw_b64 = base64_encode(&tx.serialize());

            let mut ps_head = vec![0u8; 1_144];
            ps_head[0] = 0x01;
            ps_head[1] = 3;
            ps_head[40..72].copy_from_slice(&[0x55u8; 32]);
            ps_head[1112..1144].copy_from_slice(&acc_after);

            let mut st = rpc.state.lock().unwrap();
            st.accounts.insert(ps_pda, (pool_id, ps_head));
            let sig_entry = json!({ "signature": sig1, "slot": 500, "err": null });
            st.sync_sigs_op1 = vec![sig_entry.clone()];
            st.sync_sigs_op2 = vec![sig_entry];
            st.sync_txs.insert(
                sig1.clone(),
                json!({
                    "slot": 500,
                    "transaction": [raw_b64, "base64"],
                    "meta": { "err": null, "innerInstructions": [] }
                }),
            );
            st.until_params_seen.clear();
            drop(st);

            let sync1 = client.sync_wallet(None, vec![0], None).unwrap();
            assert_eq!(sync1.records_applied, 1);
            assert_eq!(sync1.verified, FfiTailVerified::Head);
            assert_eq!(sync1.last_signature_b58.as_deref(), Some(sig1.as_str()));

            rpc.state.lock().unwrap().until_params_seen.clear();
            let sync2 = client.sync_wallet(None, vec![0], None).unwrap();
            assert_eq!(sync2.records_applied, 0);
            assert_eq!(sync2.verified, FfiTailVerified::Head);
            assert!(
                rpc.state.lock().unwrap().until_params_seen.iter().any(|u| u.as_deref() == Some(sig1.as_str())),
                "2nd incremental sync_wallet(None, ...) must pass until = Some(sig1)"
            );
        }
    }

    #[test]
    fn p32_c_p1_2_burned_keys_survive_restart_and_origin_receipt_persistence() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        let tmp = std::env::temp_dir().join(format!("parnote-burned-test-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&tmp);

        // Pre-seed a BurnedKeys store via BurnedKeysStore callback and verify persistence across restart.
        struct MemBurnedStore(Mutex<Option<Vec<u8>>>);
        impl BurnedKeysStore for MemBurnedStore {
            fn load_burned_keys(&self) -> Result<Option<Vec<u8>>, ParnoteError> {
                Ok(self.0.lock().unwrap().clone())
            }
            fn save_burned_keys(&self, bytes: Vec<u8>) -> Result<(), ParnoteError> {
                *self.0.lock().unwrap() = Some(bytes);
                Ok(())
            }
        }
        let mut burned = parnote_sdk_core::note::burned::BurnedKeys::new();
        burned.burn(7);
        let store = Arc::new(MemBurnedStore(Mutex::new(Some(burned.to_bytes()))));

        let c1 = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x91u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            Some(store.clone()),
            None,
        )
        .unwrap();
        // Key index 7 was burned -> must refuse issuing shielded address at index 7, while index 8 works!
        assert!(matches!(c1.wallet_shielded_address(7, 0), Err(ParnoteError::Refused { .. })));
        assert!(c1.wallet_shielded_address(8, 0).is_ok());

        // Also verify file-backed burned_keys_path survives restart.
        std::fs::write(&tmp, burned.to_bytes()).unwrap();
        let mut cfg = make_client_config(None, None, None, None);
        cfg.burned_keys_path = Some(tmp.to_string_lossy().into_owned());
        let c2 = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x91u8; 64]),
            cfg,
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc),
            None,
            None,
        )
        .unwrap();
        assert!(matches!(c2.wallet_shielded_address(7, 0), Err(ParnoteError::Refused { .. })));
        assert!(c2.wallet_shielded_address(8, 0).is_ok());
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn p32_c_p1_4_recovery_failed_plan_and_error_propagation() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xA5u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();

        let offer_a = bob.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let bob_auth_pk = Pubkey::from_base58(&bob.wallet_swap_auth_address(FfiRole::Bob, 0)).unwrap();
        let alice_auth_pk = Pubkey([0x61u8; 32]);

        // 1. Insert an EscrowState with an unsupported asset_chain_tag ("DOGE") ->
        // scan_seed_only_recovery MUST surface FfiRecoveryPlan::Failed (not Nothing).
        let bad_tag_terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new("DOGE").unwrap(),
            alice_refund_auth: alice_auth_pk,
            bob_claim_auth: bob_auth_pk,
            S_a: hex::decode_n(&offer_a.spend_pub_hex).unwrap(),
            S_b: hex::decode_n(&offer_b.spend_pub_hex).unwrap(),
            U_a: hex::decode_n(&offer_a.view_pub_hex).unwrap(),
            U_b: hex::decode_n(&offer_b.view_pub_hex).unwrap(),
            alice_salt: hex::decode_n(&offer_a.salt_hex).unwrap(),
            bob_salt: hex::decode_n(&offer_b.salt_hex).unwrap(),
            zeph_height_hint: 1000,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let bad_addr = bad_tag_terms.addresses(&esc_id).state;
        let bad_raw = encode_escrow_full(&bad_tag_terms, &esc_id, 0, Status::Open, 0, START_TS, 0, [0u8; 32]);
        rpc.state.lock().unwrap().accounts.insert(bad_addr, (esc_id, bad_raw));

        let found_bad = bob.scan_seed_only_recovery("DEST".into(), Some(2)).unwrap();
        assert_eq!(found_bad.len(), 1);
        assert!(
            matches!(found_bad[0].plan, FfiRecoveryPlan::Failed { .. }),
            "unsupported asset_chain_tag must surface Failed, got {:?}",
            found_bad[0].plan
        );

        // 2. Replace with valid ZPH terms, then inject error in `incoming_amounts_for_split` ->
        // recover_swap_session MUST propagate the error instead of downgrading to partial_terms!
        rpc.state.lock().unwrap().accounts.remove(&bad_addr);
        let ok_terms =
            SwapTerms { asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(), ..bad_tag_terms };
        let ok_addr = ok_terms.addresses(&esc_id).state;
        let ok_raw = encode_escrow_full(&ok_terms, &esc_id, 0, Status::Open, 0, START_TS, 0, [0u8; 32]);
        rpc.state.lock().unwrap().accounts.insert(ok_addr, (esc_id, ok_raw));

        let found_ok = bob.scan_seed_only_recovery("DEST".into(), Some(2)).unwrap();
        assert_eq!(found_ok.len(), 1);

        struct FailingTwoPhase(AtomicU64);
        impl CryptoNoteChainWalletTwoPhaseCallback for FailingTwoPhase {
            fn build_split_lock(
                &self,
                _: FfiSplitAddress,
                _: String,
                _: u64,
            ) -> Result<Option<FfiBuiltLock>, ParnoteError> {
                Ok(None)
            }
            fn relay_lock(&self, _: FfiBuiltLock) -> Result<FfiLockReceipt, ParnoteError> {
                Err(ParnoteError::Wallet { message: "unused".into() })
            }
            fn own_outgoing_to_split(&self, _: FfiSplitAddress, _: String) -> Result<FfiOwnOutgoing, ParnoteError> {
                Ok(FfiOwnOutgoing::Unknown)
            }
            fn sweep_confirmed(&self, _: Vec<String>, _: u32) -> Result<Option<String>, ParnoteError> {
                Ok(None)
            }
            fn incoming_amounts_for_split(
                &self,
                _: FfiSplitAddress,
                _: String,
                _: u64,
            ) -> Result<Vec<u64>, ParnoteError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(ParnoteError::Wallet { message: "view wallet daemon unreachable".into() })
            }
        }
        let fail_tp = Arc::new(FailingTwoPhase(AtomicU64::new(0)));
        let err = bob.recover_swap_session(
            FfiRecoverSwapParams {
                found: found_ok[0].clone(),
                candidate_amounts: vec![],
                max_conf: 100,
                target_destination: "BOB_ZPH".into(),
                settle_destination: bob.wallet_public_solana_address(),
                t0_profile: FfiT0Profile::Standard,
                wal_path: None,
                head_path: None,
                settle_shielded: false,
                forbid_main_account_linkage: None,
            },
            None,
            None,
            Some(fail_tp.clone()),
            None,
        );
        assert!(matches!(err, Err(ParnoteError::Wallet { .. })), "must propagate incoming_amounts_for_split error");
        assert_eq!(fail_tp.0.load(Ordering::SeqCst), 1);

        // 3. Mismatched S_b in raw_state_bytes MUST be rejected BEFORE calling incoming_amounts_for_split!
        let mut tampered_found = found_ok[0].clone();
        tampered_found.raw_state_bytes[136] ^= 0x01; // flip S_b
        let before_calls = fail_tp.0.load(Ordering::SeqCst);
        let mismatch = bob.recover_swap_session(
            FfiRecoverSwapParams {
                found: tampered_found,
                candidate_amounts: vec![],
                max_conf: 100,
                target_destination: "BOB_ZPH".into(),
                settle_destination: bob.wallet_public_solana_address(),
                t0_profile: FfiT0Profile::Standard,
                wal_path: None,
                head_path: None,
                settle_shielded: false,
                forbid_main_account_linkage: None,
            },
            None,
            None,
            Some(fail_tp.clone()),
            None,
        );
        assert!(matches!(mismatch, Err(ParnoteError::Refused { .. })));
        assert_eq!(
            fail_tp.0.load(Ordering::SeqCst),
            before_calls,
            "mismatched S_b/U_b must fail BEFORE invoking incoming_amounts_for_split"
        );
    }

    #[test]
    fn p32_c_p2_3_callback_reentrancy_cached_ok_router_refused() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        let client = Arc::new(
            ParnoteClient::new_devnet(
                None,
                String::new(),
                Some(vec![0xB7u8; 64]),
                make_client_config(None, None, None, None),
                pins_cfg,
                Some(Arc::new(clock)),
                Some(rpc.clone()),
                None,
                None,
            )
            .unwrap(),
        );

        // 1. Re-entrant router call from inside HTTP transport callback (worker thread)
        // MUST fail fast with ParnoteError::Refused instead of deadlocking!
        let saw_refused = Arc::new(AtomicBool::new(false));
        let c_hook = client.clone();
        let saw_hook = saw_refused.clone();
        rpc.state.lock().unwrap().rpc_hook = Some(Arc::new(move || {
            let res = c_hook.router_stats();
            if matches!(res, Err(ParnoteError::Refused { .. })) {
                saw_hook.store(true, Ordering::SeqCst);
            }
        }));
        let _ = client.public_sol_balance(None).unwrap();
        assert!(
            saw_refused.load(Ordering::SeqCst),
            "re-entrant router_stats from worker thread must fail fast with Refused"
        );
        rpc.state.lock().unwrap().rpc_hook = None;

        // 2. Re-entrant cached metadata accessors from inside wallet callback during step()
        // MUST succeed without deadlocking!
        let offer_a = client.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = client.new_swap_offer(FfiRole::Bob).unwrap();
        let key_idx = client.allocate_swap_key_index(FfiRole::Bob).unwrap();
        assert_eq!(key_idx, 0);
        client.mark_swap_key_abandoned(FfiRole::Bob, 0).unwrap();
        assert_eq!(client.allocate_swap_key_index(FfiRole::Bob).unwrap(), 0, "abandoned key index must be recycled");

        let terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: client.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: client.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let tok_b = checked_token_for(&client, &client, FfiRole::Bob, &terms, FfiT0Profile::Standard, 100);
        let sess = client
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms,
                    checked_terms_token: tok_b,
                    key_index: 0,
                    opening: None,
                    target_destination: "DEST".into(),
                    settle_destination: client.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();

        struct ReentrantWallet {
            sess: Arc<parnote_ffi_uniffi::ParnoteSwapSession>,
            checked: AtomicBool,
        }
        impl CryptoNoteChainWalletCallback for ReentrantWallet {
            fn get_chain_tip(&self) -> Result<u64, ParnoteError> {
                assert_eq!(self.sess.swap_id_hex().unwrap().len(), 64);
                assert!(!self.sess.state_address().unwrap().is_empty());
                assert!(!self.sess.vault_address().unwrap().is_empty());
                assert_eq!(self.sess.deployer_fee_bps().unwrap(), 0);
                // P32-F-I-04: non-cached session call re-entering from callback must fail fast with Refused!
                assert!(
                    matches!(self.sess.is_recovered(), Err(ParnoteError::Refused { .. })),
                    "re-entrant non-cached session method from callback must return Refused instead of deadlocking"
                );
                self.checked.store(true, Ordering::SeqCst);
                Ok(100)
            }
            fn is_chain_paused(&self) -> Result<bool, ParnoteError> {
                Ok(false)
            }
            fn get_receive_address(&self) -> Result<String, ParnoteError> {
                Ok("DEST".into())
            }
            fn estimate_fee(&self, _: u64) -> Result<u64, ParnoteError> {
                Ok(1000)
            }
            fn send_to_split_address(
                &self,
                _: FfiSplitAddress,
                _: String,
                _: u64,
            ) -> Result<FfiLockReceipt, ParnoteError> {
                Err(ParnoteError::Wallet { message: "unused".into() })
            }
            fn check_lock_output(&self, _: FfiLockCheckRequest) -> Result<FfiLockVerdict, ParnoteError> {
                Ok(FfiLockVerdict::NotFound)
            }
            fn sweep_split_output(&self, _: FfiSweepRequest) -> Result<FfiSweepReceipt, ParnoteError> {
                Err(ParnoteError::Wallet { message: "unused".into() })
            }
        }
        let rw = Arc::new(ReentrantWallet { sess: sess.clone(), checked: AtomicBool::new(false) });
        let _ = sess.step(rw.clone(), None).unwrap();
        assert!(rw.checked.load(Ordering::SeqCst), "cached session accessors must succeed inside wallet callback");
    }

    #[test]
    fn p32_f_p2_02_key_allocator_persists_across_client_restarts_and_records_evidence() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));
        let alloc_store = Arc::new(MemKeyAllocatorStore::new());

        let alice1 = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x51u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            Some(alloc_store.clone()),
        )
        .unwrap();
        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x52u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        fund_pk(&rpc, &alice1.wallet_public_solana_address(), 5_000_000_000);

        let k0 = alice1.allocate_swap_key_index(FfiRole::Alice).unwrap();
        assert_eq!(k0, 0);
        let offer_a = alice1.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: alice1.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: bob.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let core_terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: Pubkey::from_base58(&terms.alice_refund_auth).unwrap(),
            bob_claim_auth: Pubkey::from_base58(&terms.bob_claim_auth).unwrap(),
            S_a: hex::decode_n(&terms.s_a_hex).unwrap(),
            S_b: hex::decode_n(&terms.s_b_hex).unwrap(),
            U_a: hex::decode_n(&terms.u_a_hex).unwrap(),
            U_b: hex::decode_n(&terms.u_b_hex).unwrap(),
            alice_salt: hex::decode_n(&terms.alice_salt_hex).unwrap(),
            bob_salt: hex::decode_n(&terms.bob_salt_hex).unwrap(),
            zeph_height_hint: terms.zeph_height_hint,
            payout_amount: terms.payout_amount,
            claim_stipend: terms.claim_stipend,
            target_amount: terms.target_amount,
            t0: terms.t0,
            t_ready_deadline: terms.t_ready_deadline,
            t2: terms.t2,
            claim_window: terms.claim_window,
            target_min_conf: terms.target_min_conf,
            integrator_id: 0,
        };
        rpc.state.lock().unwrap().active_terms = Some(core_terms);
        let tok = checked_token_for(&alice1, &bob, FfiRole::Alice, &terms, FfiT0Profile::Standard, 100);
        let sess = alice1
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Alice,
                    terms: terms.clone(),
                    checked_terms_token: tok,
                    key_index: k0,
                    opening: Some(FfiOpeningKind::OpenSwapPublic),
                    target_destination: "ALICE_ZPH".into(),
                    settle_destination: alice1.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();
        let tw = Arc::new(SimTargetWallet::new(100));
        // Step 1 broadcasts OpenSwapPublic; Step 2 observes EscrowState on-chain and records evidence!
        assert_eq!(
            sess.step(tw.clone(), None).unwrap().action,
            FfiSwapAction::Escrow { kind: FfiEscrowIxKind::OpenSwapPublic }
        );
        clock.advance(5);
        let _ = sess.step(tw, None).unwrap();
        drop(sess);
        drop(alice1);

        // Restart client with the same KeyAllocatorStore: must NOT restart at 0 and must refuse reusing 0!
        let alice2 = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x51u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc),
            None,
            Some(alloc_store),
        )
        .unwrap();
        assert_eq!(alice2.allocate_swap_key_index(FfiRole::Alice).unwrap(), 1);
        let tok2 = checked_token_for(&alice2, &bob, FfiRole::Alice, &terms, FfiT0Profile::Standard, 100);
        let reuse = alice2.open_swap_session(
            FfiCreateSwapParams {
                role: FfiRole::Alice,
                terms,
                checked_terms_token: tok2,
                key_index: 0,
                opening: Some(FfiOpeningKind::OpenSwapPublic),
                target_destination: "ALICE_ZPH".into(),
                settle_destination: alice2.wallet_public_solana_address(),
                t0_profile: FfiT0Profile::Standard,
                wal_path: None,
                head_path: None,
                settle_shielded: false,
                forbid_main_account_linkage: None,
                include_oracle_memo: false,
                oracle_memo: None,
            },
            None,
            None,
        );
        assert!(
            matches!(reuse, Err(ParnoteError::Refused { .. })),
            "evidenced key_index 0 must be refused after restart"
        );
    }

    #[test]
    fn p32_f_p2_04_uniffi_callback_error_mapping_and_clock_recovery() {
        // Verify From<UnexpectedUniFFICallbackError> maps cleanly to ParnoteError::Other without panicking.
        let uniffi_err = uniffi::UnexpectedUniFFICallbackError::new("simulated Kotlin RuntimeException");
        let mapped: ParnoteError = uniffi_err.into();
        assert!(matches!(mapped, ParnoteError::Other { ref message } if message.contains("simulated Kotlin")));

        // Verify a failing MonotonicClockCallback returns Err from step() and leaves session usable once recovered.
        struct FlakyClock {
            fail: AtomicBool,
            utc: i64,
        }
        impl MonotonicClockCallback for FlakyClock {
            fn device_utc(&self) -> Result<i64, ParnoteError> {
                if self.fail.load(Ordering::SeqCst) {
                    Err(ParnoteError::Other { message: "host clock threw".into() })
                } else {
                    Ok(self.utc)
                }
            }
            fn monotonic_ms(&self) -> Result<u64, ParnoteError> {
                if self.fail.load(Ordering::SeqCst) {
                    Err(ParnoteError::Other { message: "host clock threw".into() })
                } else {
                    Ok(10_000)
                }
            }
        }
        let rpc_clock = SimClock::new(START_TS);
        let flaky = Arc::new(FlakyClock { fail: AtomicBool::new(false), utc: START_TS });
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(rpc_clock, pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));
        let client = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x63u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(flaky.clone()),
            Some(rpc),
            None,
            None,
        )
        .unwrap();
        let offer_a = client.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = client.new_swap_offer(FfiRole::Bob).unwrap();
        let terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: client.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: client.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let tok = checked_token_for(&client, &client, FfiRole::Bob, &terms, FfiT0Profile::Standard, 100);
        let sess = client
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms,
                    checked_terms_token: tok,
                    key_index: 0,
                    opening: None,
                    target_destination: "BOB_ZPH".into(),
                    settle_destination: client.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();
        let tw = Arc::new(SimTargetWallet::new(100));
        flaky.fail.store(true, Ordering::SeqCst);
        assert!(matches!(sess.step(tw.clone(), None), Err(ParnoteError::Other { .. })));
        flaky.fail.store(false, Ordering::SeqCst);
        assert!(sess.step(tw, None).is_ok(), "session must remain usable after transient callback error");
    }

    #[test]
    fn p32_f_p2_08_and_p2_06_terms_token_enforcement_and_origin_receipt_head_gate() {
        use parnote_sdk_core::pool::pool_state_pda;

        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        // Seed PoolState with non-zero sync_acc so tail sync returns Prefix(0), NOT Head.
        let (ps_pda, _) = pool_state_pda(&pool_id);
        let mut ps_data = vec![0u8; 1_144];
        ps_data[0] = 0x01;
        ps_data[1] = 3;
        ps_data[40..72].copy_from_slice(&[0x55u8; 32]);
        ps_data[1112..1144].copy_from_slice(&[0xDDu8; 32]);
        rpc.state.lock().unwrap().accounts.insert(ps_pda, (pool_id, ps_data));

        let client = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x64u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc),
            None,
            None,
        )
        .unwrap();

        let offer_a = client.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = client.new_swap_offer(FfiRole::Bob).unwrap();
        let terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: client.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: client.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let valid_tok = checked_token_for(&client, &client, FfiRole::Bob, &terms, FfiT0Profile::Standard, 100);
        // P32-F-P2-08: forged signature must be refused.
        let mut forged = valid_tok.clone();
        forged.signature_hex = "ff".repeat(64);
        let err_forged = client.open_swap_session(
            FfiCreateSwapParams {
                role: FfiRole::Bob,
                terms: terms.clone(),
                checked_terms_token: forged,
                key_index: 0,
                opening: None,
                target_destination: "BOB_ZPH".into(),
                settle_destination: client.wallet_public_solana_address(),
                t0_profile: FfiT0Profile::Standard,
                wal_path: None,
                head_path: None,
                settle_shielded: false,
                forbid_main_account_linkage: None,
                include_oracle_memo: false,
                oracle_memo: None,
            },
            None,
            None,
        );
        assert!(matches!(err_forged, Err(ParnoteError::Refused { .. })));

        // P32-F-P2-08: mismatched profile must be refused even with a genuine signature.
        let err_profile = client.open_swap_session(
            FfiCreateSwapParams {
                role: FfiRole::Bob,
                terms,
                checked_terms_token: valid_tok,
                key_index: 0,
                opening: None,
                target_destination: "BOB_ZPH".into(),
                settle_destination: client.wallet_public_solana_address(),
                t0_profile: FfiT0Profile::MakerBobForSolTaker,
                wal_path: None,
                head_path: None,
                settle_shielded: false,
                forbid_main_account_linkage: None,
                include_oracle_memo: false,
                oracle_memo: None,
            },
            None,
            None,
        );
        assert!(matches!(err_profile, Err(ParnoteError::Refused { .. })));

        // P32-F-P2-06: generate_origin_receipt must run a fresh tail sync and refuse unless Verified::Head is reached.
        let receipt_err = client.generate_origin_receipt(FfiOriginReceiptRequest {
            target_sig_b58: bs58::encode([0x44u8; 64]).into_string(),
            target_event: 0,
            challenge_hex: None,
            notes: vec![],
            dummies: vec![],
            sign_with_depositor_main_key: false,
        });
        assert!(
            matches!(receipt_err, Err(ParnoteError::Mirror { .. }) | Err(ParnoteError::Refused { .. })),
            "origin receipt must refuse when fresh tail sync does not reach Verified::Head, got {receipt_err:?}"
        );
    }

    #[test]
    fn p32_f_p2_07_and_r2_c_i1_refund_fee_payer_cap_and_close_unfunded_auth_payer() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x73u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x74u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();

        let alice_main_pk = Pubkey::from_base58(&alice.wallet_public_solana_address()).unwrap();
        let alice_auth0_pk = Pubkey::from_base58(&alice.wallet_swap_auth_address(FfiRole::Alice, 0)).unwrap();
        let alice_auth1_pk = Pubkey::from_base58(&alice.wallet_swap_auth_address(FfiRole::Alice, 1)).unwrap();

        let offer_a0 = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b0 = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let terms0 = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: bob.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a0.spend_pub_hex,
            s_b_hex: offer_b0.spend_pub_hex,
            u_a_hex: offer_a0.view_pub_hex,
            u_b_hex: offer_b0.view_pub_hex,
            alice_salt_hex: offer_a0.salt_hex,
            bob_salt_hex: offer_b0.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let core_terms0 = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: alice_auth0_pk,
            bob_claim_auth: Pubkey::from_base58(&terms0.bob_claim_auth).unwrap(),
            S_a: hex::decode_n(&terms0.s_a_hex).unwrap(),
            S_b: hex::decode_n(&terms0.s_b_hex).unwrap(),
            U_a: hex::decode_n(&terms0.u_a_hex).unwrap(),
            U_b: hex::decode_n(&terms0.u_b_hex).unwrap(),
            alice_salt: hex::decode_n(&terms0.alice_salt_hex).unwrap(),
            bob_salt: hex::decode_n(&terms0.bob_salt_hex).unwrap(),
            zeph_height_hint: terms0.zeph_height_hint,
            payout_amount: terms0.payout_amount,
            claim_stipend: terms0.claim_stipend,
            target_amount: terms0.target_amount,
            t0: terms0.t0,
            t_ready_deadline: terms0.t_ready_deadline,
            t2: terms0.t2,
            claim_window: terms0.claim_window,
            target_min_conf: terms0.target_min_conf,
            integrator_id: 0,
        };
        let state_addr0 = core_terms0.addresses(&esc_id).state;
        let tok0 = checked_token_for(&alice, &bob, FfiRole::Alice, &terms0, FfiT0Profile::Standard, 100);
        let sess0 = alice
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Alice,
                    terms: terms0.clone(),
                    checked_terms_token: tok0,
                    key_index: 0,
                    opening: Some(FfiOpeningKind::OpenSwapPublic),
                    target_destination: "ALICE_ZPH".into(),
                    settle_destination: alice.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();

        // Case A (P32-F-P2-07): Escrow is Open, clock moves past t_ready_deadline so Refund is required.
        // alice_main_pk has 0 lamports; alice_auth0_pk has EXACTLY rent (890_880) + 5_000 base fee (no extra priority fee).
        // Refund MUST cap priority fee and succeed with fee_payer == alice_auth0_pk!
        {
            let mut st = rpc.state.lock().unwrap();
            st.active_terms = Some(core_terms0.clone());
            st.active_status = Some(Status::Open);
            st.accounts.insert(
                state_addr0,
                (esc_id, encode_escrow_full(&core_terms0, &esc_id, 0, Status::Open, 0, START_TS, 0, [0u8; 32])),
            );
            st.balances.insert(alice_main_pk, 0);
            st.balances.insert(alice_auth0_pk, 890_880 + 5_000);
        }
        clock.advance(11_000);
        let tw = Arc::new(SimTargetWallet::new(100));
        let r_step = sess0.step(tw.clone(), None).unwrap();
        assert_eq!(r_step.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::Refund });
        assert_eq!(rpc.state.lock().unwrap().last_tx_fee_payer, Some(alice_auth0_pk));

        // Case B (R2-P32-C-I-1): Escrow is Unfunded past t0 -> CloseUnfunded must be paid by self-funded
        // alice_refund_auth when solana_main_account has 0 lamports!
        let now2 = clock.now();
        let terms1 = FfiSwapTerms {
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 1),
            t0: now2 + 3_600,
            t_ready_deadline: now2 + 10_800,
            t2: now2 + 21_600,
            ..terms0
        };
        let core_terms1 = SwapTerms {
            alice_refund_auth: alice_auth1_pk,
            t0: terms1.t0,
            t_ready_deadline: terms1.t_ready_deadline,
            t2: terms1.t2,
            ..core_terms0
        };
        let state_addr1 = core_terms1.addresses(&esc_id).state;
        let tok1 = checked_token_for(&alice, &bob, FfiRole::Alice, &terms1, FfiT0Profile::Standard, 100);
        let sess1 = alice
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Alice,
                    terms: terms1,
                    checked_terms_token: tok1,
                    key_index: 1,
                    opening: Some(FfiOpeningKind::CreateSwapShielded),
                    target_destination: "ALICE_ZPH".into(),
                    settle_destination: alice.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: Some(true),
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();
        {
            let mut st = rpc.state.lock().unwrap();
            st.active_terms = Some(core_terms1.clone());
            st.active_status = Some(Status::Unfunded);
            st.accounts.insert(
                state_addr1,
                (esc_id, encode_escrow_full(&core_terms1, &esc_id, 0, Status::Unfunded, 0, now2, 0, [0u8; 32])),
            );
            st.balances.insert(alice_main_pk, 0);
            st.balances.insert(alice_auth1_pk, 3_000_000);
        }
        clock.advance(4_000);
        let c_step = sess1.step(tw, None).unwrap();
        assert_eq!(c_step.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::CloseUnfunded });
        assert_eq!(rpc.state.lock().unwrap().last_tx_fee_payer, Some(alice_auth1_pk));
    }

    #[test]
    fn p32_r3_p2_01_cooperative_sliced_sync_preemption_and_origin_receipt() {
        use parnote_sdk_core::{
            pool::{TransactArgs, pool_state_pda, sync_step_raw},
            solana::message::{AccountMeta, Instruction, Message, Transaction},
        };
        use std::sync::Barrier;

        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));

        // Build a 35-tx backlog (> DEFAULT_SYNC_SLICE_SIGNATURES = 32) so BOTH
        // `sync_wallet(..., Some(2))` preemption AND `generate_origin_receipt`
        // over a multi-slice backlog (> 32 txs) are exercised end to end!
        let (ps_pda, _) = pool_state_pda(&pool_id);
        let payer_sk = SigningKey::from_bytes(&[0x50u8; 32]);
        let payer_pk = Pubkey(payer_sk.verifying_key().to_bytes());

        let build_backlog = |count: usize| -> (Vec<String>, Vec<Value>, BTreeMap<String, Value>, [u8; 32]) {
            let mut acc = [0u8; 32];
            let mut sigs_chrono = Vec::with_capacity(count);
            let mut tx_map = BTreeMap::new();
            let mut sig_entries_chrono = Vec::with_capacity(count);
            for i in 0..count {
                let b = (i + 1) as u8;
                let slot = 500 + if i + 1 == count && count >= 2 { (i - 1) as u64 } else { i as u64 };
                let mut nf0 = [0u8; 32];
                nf0[31] = b;
                let mut nf1 = [0u8; 32];
                nf1[31] = b.wrapping_add(1);
                let mut cm0 = [0u8; 32];
                cm0[31] = b.wrapping_add(2);
                let mut cm1 = [0u8; 32];
                cm1[31] = b.wrapping_add(3);
                let ta = TransactArgs {
                    proof: [0u8; 128],
                    root: [0x01u8; 32],
                    nf_0: nf0,
                    nf_1: nf1,
                    cm_0: cm0,
                    cm_1: cm1,
                    public_in: 1_000_000,
                    public_out: 0,
                    fee: 0,
                    root_index: 0,
                    flags: 0,
                    ct_0: [0u8; 89],
                    ct_1: [0u8; 89],
                    adapter_data_hash: None,
                };
                acc = sync_step_raw(&acc, true, &ta.cm_0, &ta.cm_1, &ta.nf_0, &ta.nf_1, &ta.ct_0, &ta.ct_1);
                let mut accounts = vec![AccountMeta::writable(payer_pk, true)];
                for j in 1u8..10 {
                    accounts.push(AccountMeta::writable(Pubkey([0x50 + j; 32]), false));
                }
                let ix = Instruction { program_id: pool_id, accounts, data: ta.encode().unwrap() };
                let msg = Message::compile_legacy(&payer_pk, &[ix], [b; 32]).unwrap();
                let mut tx = Transaction::unsigned(msg);
                tx.sign(&[&payer_sk]).unwrap();
                let sig = bs58::encode(tx.signature()).into_string();
                let raw_b64 = base64_encode(&tx.serialize());
                sig_entries_chrono.push(json!({ "signature": sig, "slot": slot, "err": null }));
                tx_map.insert(
                    sig.clone(),
                    json!({
                        "slot": slot,
                        "transaction": [raw_b64, "base64"],
                        "meta": { "err": null, "innerInstructions": [] }
                    }),
                );
                sigs_chrono.push(sig);
            }
            // RPC returns newest-first order.
            sig_entries_chrono.reverse();
            (sigs_chrono, sig_entries_chrono, tx_map, acc)
        };

        // Part A: 6-tx backlog with max_signatures_per_slice = 2; assert High-priority
        // check_agreed_terms preempts mid-sync BEFORE tx #6 completes!
        let (sigs6, sig_entries6, tx_map6, acc6) = build_backlog(6);
        let mut ps6 = vec![0u8; 1_144];
        ps6[0] = 0x01;
        ps6[1] = 3;
        ps6[40..72].copy_from_slice(&[0x55u8; 32]);
        ps6[1112..1144].copy_from_slice(&acc6);
        {
            let mut st = rpc.state.lock().unwrap();
            st.accounts.insert(ps_pda, (pool_id, ps6));
            st.sync_sigs_op1 = sig_entries6.clone();
            st.sync_sigs_op2 = sig_entries6;
            st.sync_txs = tx_map6;
        }

        let client = Arc::new(
            ParnoteClient::new_devnet(
                None,
                String::new(),
                Some(vec![0x82u8; 64]),
                make_client_config(None, None, None, None),
                pins_cfg.clone(),
                Some(Arc::new(clock.clone())),
                Some(rpc.clone()),
                None,
                None,
            )
            .unwrap(),
        );
        // Reject max_signatures_per_slice = Some(0) cleanly.
        assert!(matches!(client.sync_wallet(None, vec![0], Some(0)), Err(ParnoteError::Refused { .. })));

        // Prepare terms & PoK for the high-priority `check_agreed_terms` call.
        let offer_a = client.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = client.new_swap_offer(FfiRole::Bob).unwrap();
        let terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: client.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: client.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let peer_pok = client.prove_swap_keys(FfiRole::Bob, terms.clone()).unwrap();

        let tx_count = Arc::new(AtomicU64::new(0));
        let high_ran_before_tx6 = Arc::new(AtomicBool::new(false));
        let trigger_high = Arc::new(Barrier::new(2));

        let tx_count_h = tx_count.clone();
        let high_flag_h = high_ran_before_tx6.clone();
        let trigger_h = trigger_high.clone();
        rpc.state.lock().unwrap().method_hook = Some(Arc::new(move |method: &str| {
            if method == "getTransaction" {
                let n = tx_count_h.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 2 {
                    // End of slice 1: wake the High-priority thread and give it a brief moment
                    // to enqueue onto RouterPriority::High while slice 1 is finishing.
                    trigger_h.wait();
                    std::thread::sleep(std::time::Duration::from_millis(40));
                }
            } else if method == "getMinimumBalanceForRentExemption" {
                let seen = tx_count_h.load(Ordering::SeqCst);
                if seen < 6 {
                    high_flag_h.store(true, Ordering::SeqCst);
                }
            }
        }));

        let c_hi = client.clone();
        let trigger_hi = trigger_high.clone();
        let t_hi = std::thread::spawn(move || {
            trigger_hi.wait();
            c_hi.check_agreed_terms(FfiRole::Alice, terms, peer_pok, FfiT0Profile::Standard, 100).unwrap()
        });

        let summary = client.sync_wallet(None, vec![0], Some(2)).unwrap();
        let _tok = t_hi.join().unwrap();
        rpc.state.lock().unwrap().method_hook = None;

        assert!(
            high_ran_before_tx6.load(Ordering::SeqCst),
            "RouterPriority::High job must preempt between cooperative sync slices before tx #6 completes"
        );
        assert_eq!(summary.verified, FfiTailVerified::Head);
        assert_eq!(summary.records_applied, 6);
        assert_eq!(summary.last_signature_b58.as_deref(), Some(sigs6[5].as_str()));

        // Part B: fresh client on a 35-tx backlog (> DEFAULT_SYNC_SLICE_SIGNATURES = 32)
        // must succeed in generate_origin_receipt without truncation livelock!
        let (sigs35, sig_entries35, tx_map35, acc35) = build_backlog(35);
        let mut ps35 = vec![0u8; 1_144];
        ps35[0] = 0x01;
        ps35[1] = 3;
        ps35[40..72].copy_from_slice(&[0x55u8; 32]);
        ps35[1112..1144].copy_from_slice(&acc35);
        {
            let mut st = rpc.state.lock().unwrap();
            st.accounts.insert(ps_pda, (pool_id, ps35));
            st.sync_sigs_op1 = sig_entries35.clone();
            st.sync_sigs_op2 = sig_entries35;
            st.sync_txs = tx_map35;
        }
        let client35 = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x83u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc),
            None,
            None,
        )
        .unwrap();
        let receipt_bytes = client35
            .generate_origin_receipt(FfiOriginReceiptRequest {
                target_sig_b58: sigs35[34].clone(),
                target_event: 0,
                challenge_hex: None,
                notes: vec![],
                dummies: vec![],
                sign_with_depositor_main_key: false,
            })
            .unwrap();
        assert!(!receipt_bytes.is_empty(), "generate_origin_receipt must succeed over a 35-tx (>32 slice) backlog");
    }

    #[test]
    fn r3_p32_c_p2_2_bob_unfunded_never_records_evidence_and_recycles_cleanly() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));
        let bob_alloc = Arc::new(MemKeyAllocatorStore::new());

        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x84u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x85u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            Some(bob_alloc),
        )
        .unwrap();

        let k0 = bob.allocate_swap_key_index(FfiRole::Bob).unwrap();
        assert_eq!(k0, 0);
        let offer_a = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: bob.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let core_terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: Pubkey::from_base58(&terms.alice_refund_auth).unwrap(),
            bob_claim_auth: Pubkey::from_base58(&terms.bob_claim_auth).unwrap(),
            S_a: hex::decode_n(&terms.s_a_hex).unwrap(),
            S_b: hex::decode_n(&terms.s_b_hex).unwrap(),
            U_a: hex::decode_n(&terms.u_a_hex).unwrap(),
            U_b: hex::decode_n(&terms.u_b_hex).unwrap(),
            alice_salt: hex::decode_n(&terms.alice_salt_hex).unwrap(),
            bob_salt: hex::decode_n(&terms.bob_salt_hex).unwrap(),
            zeph_height_hint: terms.zeph_height_hint,
            payout_amount: terms.payout_amount,
            claim_stipend: terms.claim_stipend,
            target_amount: terms.target_amount,
            t0: terms.t0,
            t_ready_deadline: terms.t_ready_deadline,
            t2: terms.t2,
            claim_window: terms.claim_window,
            target_min_conf: terms.target_min_conf,
            integrator_id: 0,
        };
        let state_addr = core_terms.addresses(&esc_id).state;
        {
            let mut st = rpc.state.lock().unwrap();
            st.active_terms = Some(core_terms.clone());
            st.active_status = Some(Status::Unfunded);
            st.accounts.insert(
                state_addr,
                (esc_id, encode_escrow_full(&core_terms, &esc_id, 0, Status::Unfunded, 0, START_TS, 0, [0u8; 32])),
            );
        }

        // 1. Observing (Role::Bob, Status::Unfunded) via scan_seed_only_recovery,
        // recover_swap_session, AND step() must NOT record permanent evidence!
        let found = bob.scan_seed_only_recovery("BOB_ZPH".into(), Some(3)).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].status, FfiSwapStatus::Unfunded);
        let rec_sess = bob
            .recover_swap_session(
                FfiRecoverSwapParams {
                    found: found[0].clone(),
                    candidate_amounts: vec![terms.target_amount],
                    max_conf: 100,
                    target_destination: "BOB_ZPH".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                },
                None,
                None,
                None,
                None,
            )
            .unwrap();
        let tw = Arc::new(SimTargetWallet::new(100));
        let _ = rec_sess.step(tw.clone(), None).unwrap();

        // Simulate close_unfunded + mark_swap_key_abandoned -> index 0 MUST be recycled!
        rpc.state.lock().unwrap().accounts.remove(&state_addr);
        bob.mark_swap_key_abandoned(FfiRole::Bob, 0).unwrap();
        assert_eq!(
            bob.allocate_swap_key_index(FfiRole::Bob).unwrap(),
            0,
            "Bob index 0 from Status::Unfunded must recycle after mark_swap_key_abandoned"
        );

        // 2. Now fund the escrow to Status::Open and step Bob -> permanent evidence MUST be recorded!
        {
            let mut st = rpc.state.lock().unwrap();
            st.active_status = Some(Status::Open);
            st.accounts.insert(
                state_addr,
                (esc_id, encode_escrow_full(&core_terms, &esc_id, 0, Status::Open, 0, START_TS, 0, [0u8; 32])),
            );
        }
        let tok_b = checked_token_for(&bob, &alice, FfiRole::Bob, &terms, FfiT0Profile::Standard, 100);
        let bob_sess = bob
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms,
                    checked_terms_token: tok_b,
                    key_index: 0,
                    opening: None,
                    target_destination: "BOB_ZPH".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();
        let _ = bob_sess.step(tw, None).unwrap();
        bob.mark_swap_key_abandoned(FfiRole::Bob, 0).unwrap();
        assert_eq!(
            bob.allocate_swap_key_index(FfiRole::Bob).unwrap(),
            1,
            "Bob index 0 observed in Status::Open must be permanently evidenced and NOT recycled"
        );
    }

    #[test]
    fn p32_r3_i03_sigkill_header_only_wal_retry_and_live_wal_protection() {
        use parnote_sdk_core::{
            keys::WalletRoot,
            platform::native::{FileWal, OsRng},
            swap::wal::Ed25519WalRecord,
            wal::SwapWal,
        };

        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));
        let alloc_store = Arc::new(MemKeyAllocatorStore::new());
        let alice_root_bytes = [0x86u8; 64];

        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(alice_root_bytes.to_vec()),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            Some(alloc_store.clone()),
        )
        .unwrap();

        let base = std::env::temp_dir().join(format!(
            "parnote-uniffi-i03-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let wal_path = base.join("swap.wal");
        let head_path = base.join("swap.head");

        let offer_a = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = alice.new_swap_offer(FfiRole::Bob).unwrap();
        let terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: alice.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let core_terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: Pubkey::from_base58(&terms.alice_refund_auth).unwrap(),
            bob_claim_auth: Pubkey::from_base58(&terms.bob_claim_auth).unwrap(),
            S_a: hex::decode_n(&terms.s_a_hex).unwrap(),
            S_b: hex::decode_n(&terms.s_b_hex).unwrap(),
            U_a: hex::decode_n(&terms.u_a_hex).unwrap(),
            U_b: hex::decode_n(&terms.u_b_hex).unwrap(),
            alice_salt: hex::decode_n(&terms.alice_salt_hex).unwrap(),
            bob_salt: hex::decode_n(&terms.bob_salt_hex).unwrap(),
            zeph_height_hint: terms.zeph_height_hint,
            payout_amount: terms.payout_amount,
            claim_stipend: terms.claim_stipend,
            target_amount: terms.target_amount,
            t0: terms.t0,
            t_ready_deadline: terms.t_ready_deadline,
            t2: terms.t2,
            claim_window: terms.claim_window,
            target_min_conf: terms.target_min_conf,
            integrator_id: 0,
        };
        let swap_id = core_terms.addresses(&esc_id).terms_hash;
        let swap_id_hex = hex::encode(&swap_id);

        // 1. Simulate SIGKILL right after `bind_or_reserve_for_open` + header-only
        //    WAL write (`seq == 1`, 0 records, before `Negotiated` is appended).
        {
            let mut persisted = parnote_ffi_common::wallet_state::PersistedKeyAllocators::default();
            persisted.alice.reserve_explicit(0).unwrap();
            persisted.alice_bound_swaps.insert(0, swap_id_hex);
            *alloc_store.bytes.lock().unwrap() = Some(serde_json::to_vec(&persisted).unwrap());

            let wal_key = *WalletRoot::from_bytes(alice_root_bytes).wal_key();
            let fw = FileWal::open_with_head_path(&wal_path, &head_path).unwrap();
            let _hdr_only = SwapWal::<_, Ed25519WalRecord>::create(fw, wal_key, swap_id, &mut OsRng).unwrap();
        }
        drop(alice);

        // Recreate client from the crashed KeyAllocatorStore and retry open_swap_session directly!
        let alice_restarted = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(alice_root_bytes.to_vec()),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc),
            None,
            Some(alloc_store),
        )
        .unwrap();
        let tok =
            checked_token_for(&alice_restarted, &alice_restarted, FfiRole::Alice, &terms, FfiT0Profile::Standard, 100);
        let mk_params = || FfiCreateSwapParams {
            role: FfiRole::Alice,
            terms: terms.clone(),
            checked_terms_token: tok.clone(),
            key_index: 0,
            opening: Some(FfiOpeningKind::OpenSwapPublic),
            target_destination: "ALICE_ZPH".into(),
            settle_destination: alice_restarted.wallet_public_solana_address(),
            t0_profile: FfiT0Profile::Standard,
            wal_path: Some(wal_path.to_string_lossy().into_owned()),
            head_path: Some(head_path.to_string_lossy().into_owned()),
            settle_shielded: false,
            forbid_main_account_linkage: None,
            include_oracle_memo: false,
            oracle_memo: None,
        };

        // 2. Direct open_swap_session retry for the SAME swap MUST adopt the header-only WAL
        //    cleanly (idempotent bind_or_reserve_for_open) and write `Negotiated`!
        {
            let retried = alice_restarted.open_swap_session(mk_params(), None, None).unwrap();
            retried.mark_sweep_confirmed("sweep_live_rec".into()).unwrap();
        }
        // 3. Duplicate open_swap_session on a live WAL with records MUST fail AND MUST NOT
        //    release key_index 0 from the allocator!
        let dup = alice_restarted.open_swap_session(mk_params(), None, None);
        assert!(matches!(dup, Err(ParnoteError::Wal { .. })), "duplicate open_swap_session on live WAL must fail");
        assert_eq!(
            alice_restarted.allocate_swap_key_index(FfiRole::Alice).unwrap(),
            1,
            "failed duplicate open must NOT release live swap key_index 0"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn p32_r3_i04_best_effort_evidence_write_never_stalls_step() {
        struct FlakyAllocStore {
            bytes: Mutex<Option<Vec<u8>>>,
            fail_saves: AtomicBool,
        }
        impl KeyAllocatorStore for FlakyAllocStore {
            fn load_key_allocator(&self) -> Result<Option<Vec<u8>>, ParnoteError> {
                Ok(self.bytes.lock().unwrap().clone())
            }
            fn save_key_allocator(&self, bytes: Vec<u8>) -> Result<(), ParnoteError> {
                if self.fail_saves.load(Ordering::SeqCst) {
                    return Err(ParnoteError::Other { message: "transient keystore write failure".into() });
                }
                *self.bytes.lock().unwrap() = Some(bytes);
                Ok(())
            }
        }

        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0, 0));
        let flaky_alloc = Arc::new(FlakyAllocStore { bytes: Mutex::new(None), fail_saves: AtomicBool::new(false) });

        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x87u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc.clone()),
            None,
            Some(flaky_alloc.clone()),
        )
        .unwrap();

        let offer_a = bob.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let terms = FfiSwapTerms {
            asset_chain_tag: AssetChainTag::ZEPHYR_ZPH.into(),
            alice_refund_auth: bob.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: bob.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: offer_a.spend_pub_hex,
            s_b_hex: offer_b.spend_pub_hex,
            u_a_hex: offer_a.view_pub_hex,
            u_b_hex: offer_b.view_pub_hex,
            alice_salt_hex: offer_a.salt_hex,
            bob_salt_hex: offer_b.salt_hex,
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 3_000_000,
            target_amount: 100_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let core_terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: Pubkey::from_base58(&terms.alice_refund_auth).unwrap(),
            bob_claim_auth: Pubkey::from_base58(&terms.bob_claim_auth).unwrap(),
            S_a: hex::decode_n(&terms.s_a_hex).unwrap(),
            S_b: hex::decode_n(&terms.s_b_hex).unwrap(),
            U_a: hex::decode_n(&terms.u_a_hex).unwrap(),
            U_b: hex::decode_n(&terms.u_b_hex).unwrap(),
            alice_salt: hex::decode_n(&terms.alice_salt_hex).unwrap(),
            bob_salt: hex::decode_n(&terms.bob_salt_hex).unwrap(),
            zeph_height_hint: terms.zeph_height_hint,
            payout_amount: terms.payout_amount,
            claim_stipend: terms.claim_stipend,
            target_amount: terms.target_amount,
            t0: terms.t0,
            t_ready_deadline: terms.t_ready_deadline,
            t2: terms.t2,
            claim_window: terms.claim_window,
            target_min_conf: terms.target_min_conf,
            integrator_id: 0,
        };
        let state_addr = core_terms.addresses(&esc_id).state;
        rpc.state.lock().unwrap().accounts.insert(
            state_addr,
            (esc_id, encode_escrow_full(&core_terms, &esc_id, 0, Status::Open, 0, START_TS, 0, [0u8; 32])),
        );

        let tok = checked_token_for(&bob, &bob, FfiRole::Bob, &terms, FfiT0Profile::Standard, 100);
        let sess = bob
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms,
                    checked_terms_token: tok,
                    key_index: 0,
                    opening: None,
                    target_destination: "BOB_ZPH".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                None,
            )
            .unwrap();

        // Inject save failure on KeyAllocatorStore: step() MUST still succeed and lock!
        flaky_alloc.fail_saves.store(true, Ordering::SeqCst);
        let tw = Arc::new(SimTargetWallet::new(100));
        let s1 = sess.step(tw.clone(), Some(tw.clone())).unwrap();
        assert_eq!(s1.action, FfiSwapAction::Lock, "best-effort evidence failure must not stall step()");

        // Recover store: next step() retries and persists permanent evidence for index 0!
        flaky_alloc.fail_saves.store(false, Ordering::SeqCst);
        let _ = sess.step(tw.clone(), Some(tw)).unwrap();
        bob.mark_swap_key_abandoned(FfiRole::Bob, 0).unwrap();
        assert_eq!(bob.allocate_swap_key_index(FfiRole::Bob).unwrap(), 1, "retried evidence write must retire index 0");
    }

    #[test]
    fn or_01_uniffi_bilateral_oracle_memo_e2e_and_2x2_matrix() {
        assert!(super::default_include_oracle_memo());
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(50);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 50, 0));
        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x71u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap();
        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0x72u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc),
            None,
            None,
        )
        .unwrap();

        let a_offer = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let b_offer = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let terms = FfiSwapTerms {
            asset_chain_tag: "zephyr:ZPH".into(),
            alice_refund_auth: alice.wallet_swap_auth_address(FfiRole::Alice, 0),
            bob_claim_auth: bob.wallet_swap_auth_address(FfiRole::Bob, 0),
            s_a_hex: a_offer.spend_pub_hex.clone(),
            s_b_hex: b_offer.spend_pub_hex.clone(),
            u_a_hex: a_offer.view_pub_hex.clone(),
            u_b_hex: b_offer.view_pub_hex.clone(),
            alice_salt_hex: a_offer.salt_hex.clone(),
            bob_salt_hex: b_offer.salt_hex.clone(),
            zeph_height_hint: 100,
            payout_amount: 1_000_000_000,
            claim_stipend: 5_000_000,
            target_amount: 50_000_000_000_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 9_000,
            t2: START_TS + 20_000,
            claim_window: 1_800,
            target_min_conf: 20,
            integrator_id: 0,
        };
        let esc_b58 = esc_id.to_base58();
        let realized =
            super::compute_realized_price_e8("zephyr:ZPH".into(), terms.target_amount, terms.payout_amount, 50)
                .unwrap();
        let built = super::build_oracle_memo(terms.clone(), esc_b58.clone(), 50, realized, realized).unwrap();
        let parsed = super::parse_oracle_memo(built.canonical_memo.clone()).unwrap();
        assert_eq!(parsed, built);

        // 2x2 negotiation matrix
        let neg_on = super::negotiate_oracle_memo(
            None,
            true,
            Some(built.canonical_memo.clone()),
            terms.clone(),
            esc_b58.clone(),
            50,
        )
        .unwrap();
        assert!(neg_on.include_oracle_memo);
        assert_eq!(neg_on.oracle_memo.as_deref(), Some(built.canonical_memo.as_str()));

        let neg_off = super::negotiate_oracle_memo(None, false, None, terms.clone(), esc_b58.clone(), 50).unwrap();
        assert!(!neg_off.include_oracle_memo);
        assert!(neg_off.oracle_memo.is_none());

        // Unilateral memo MUST fail closed
        assert!(
            super::negotiate_oracle_memo(
                Some(false),
                true,
                Some(built.canonical_memo.clone()),
                terms.clone(),
                esc_b58.clone(),
                50
            )
            .is_err()
        );

        // Open Alice & Bob sessions with bilateral memo ON and verify accessors
        let tok_a = checked_token_for(&alice, &bob, FfiRole::Alice, &terms, FfiT0Profile::Standard, 100);
        let tok_b = checked_token_for(&bob, &alice, FfiRole::Bob, &terms, FfiT0Profile::Standard, 100);
        let a_sess = alice
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Alice,
                    terms: terms.clone(),
                    checked_terms_token: tok_a,
                    key_index: 0,
                    opening: Some(FfiOpeningKind::OpenSwapPublic),
                    target_destination: "ALICE_ZPH".into(),
                    settle_destination: alice.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: neg_on.include_oracle_memo,
                    oracle_memo: neg_on.oracle_memo.clone(),
                },
                None,
                None,
            )
            .unwrap();
        assert!(a_sess.include_oracle_memo().unwrap());
        assert_eq!(a_sess.oracle_memo().unwrap().as_deref(), Some(built.canonical_memo.as_str()));

        // Carbon M1-P2-01: mark_signed_external rejects SPL Memo v2 and
        // unexpected auxiliary instructions on forbidden instruction kinds.
        let built_close = a_sess.build_close_settled_state(false).unwrap();
        let decoded_close = parnote_sdk_core::solana::message::Transaction::decode(&built_close.wire_bytes).unwrap();
        let alice_root = parnote_sdk_core::keys::WalletRoot::from_bytes([0x71; 64]);
        let alice_sk = if parnote_sdk_core::keys::address(&alice_root.alice_refund_auth(0))
            == decoded_close.message.static_keys[0]
        {
            alice_root.alice_refund_auth(0)
        } else {
            alice_root.solana_main_account()
        };
        let close_ix = parnote_sdk_core::escrow::ix::close_settled_state(
            &parnote_sdk_core::escrow::ix::EscrowDeployment::new(esc_id, 50, Pubkey([0x55; 32])).unwrap(),
            &Pubkey::from_base58(&a_sess.state_address().unwrap()).unwrap(),
            &Pubkey::from_base58(&terms.alice_refund_auth).unwrap(),
            &Pubkey::from_base58(&terms.bob_claim_auth).unwrap(),
            false,
        );
        let memo_ix = parnote_sdk_core::solana::message::Instruction {
            program_id: parnote_sdk_core::solana::pubkey::well_known::spl_memo_v2(),
            accounts: vec![],
            data: built.canonical_memo.as_bytes().to_vec(),
        };
        let tx_p = parnote_sdk_core::solana::build::TxParams {
            fee_payer: decoded_close.message.static_keys[0],
            recent_blockhash: decoded_close.message.recent_blockhash,
            cu_limit: 35_000,
            unit_price: 0,
            tables: vec![],
        };
        let mut bad_memo_tx = parnote_sdk_core::solana::build::unsigned(&[close_ix.clone(), memo_ix], &tx_p).unwrap();
        bad_memo_tx.sign(&[&alice_sk]).unwrap();
        let err_memo = a_sess
            .mark_signed_external(
                FfiEscrowIxKind::CloseSettledState,
                parnote_sdk_core::hex::encode(&bad_memo_tx.signature()),
                200,
                bad_memo_tx.serialize(),
            )
            .unwrap_err();
        assert!(err_memo.to_string().contains("SPL Memo v2"), "expected SPL Memo v2 refusal, got: {err_memo}");

        let foreign_ix = parnote_sdk_core::solana::message::Instruction {
            program_id: Pubkey([0x66; 32]),
            accounts: vec![],
            data: vec![0xaa],
        };
        let mut bad_aux_tx = parnote_sdk_core::solana::build::unsigned(&[close_ix, foreign_ix], &tx_p).unwrap();
        bad_aux_tx.sign(&[&alice_sk]).unwrap();
        let err_aux = a_sess
            .mark_signed_external(
                FfiEscrowIxKind::CloseSettledState,
                parnote_sdk_core::hex::encode(&bad_aux_tx.signature()),
                200,
                bad_aux_tx.serialize(),
            )
            .unwrap_err();
        assert!(
            err_aux.to_string().contains("unexpected auxiliary instruction"),
            "expected auxiliary refusal, got: {err_aux}"
        );

        // Opening with include_oracle_memo=false but Some(memo) MUST fail closed
        let err = bob.open_swap_session(
            FfiCreateSwapParams {
                role: FfiRole::Bob,
                terms,
                checked_terms_token: tok_b,
                key_index: 0,
                opening: None,
                target_destination: "BOB_ZPH".into(),
                settle_destination: bob.wallet_public_solana_address(),
                t0_profile: FfiT0Profile::Standard,
                wal_path: None,
                head_path: None,
                settle_shielded: false,
                forbid_main_account_linkage: None,
                include_oracle_memo: false,
                oracle_memo: Some(built.canonical_memo),
            },
            None,
            None,
        );
        assert!(err.is_err());
    }
}
