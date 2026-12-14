// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-wallet callback, RPC failover, Bearer auth, separated WAL `.head`,
//! Bob `R3-C-I-1` recovery, and end-to-end `SOL <-> ZPH` swap integration tests
//! across the `parnote-ffi-frb` (Flutter / Dart) boundary.

use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use parnote_ffi_frb::{
    FfiBuiltLock, FfiClientConfig, FfiDevnetPinsConfig, FfiEndpointConfig, FfiHttpHeader, FfiLockCheckRequest,
    FfiNetwork, FfiPreparedStep, FfiSplitAddress, FfiSwapTerms, FfiSweepRequest, ParnoteClient, ParnoteError,
    build_oracle_memo, compute_realized_price_e8, decode_shielded_address, default_include_oracle_memo,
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
fn frb_production_constructors_fail_closed_and_never_panic() {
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

    let bad =
        ParnoteClient::new_mainnet(None, String::new(), Some(vec![1u8; 10]), minimal_config(), None, None, None, None);
    assert!(matches!(bad, Err(ParnoteError::Encoding { .. })));
    let zero_root =
        ParnoteClient::new_mainnet(None, String::new(), Some(vec![0u8; 64]), minimal_config(), None, None, None, None);
    assert!(matches!(zero_root, Err(ParnoteError::Refused { .. })));
    let _ = dummy_devnet_pins();
}

#[test]
fn frb_keys_external_root_shielded_address_and_wss_url_validation() {
    assert_eq!(sdk_version(), "3.0.0");
    let phrase = generate_mnemonic_24();
    assert_eq!(phrase.split_whitespace().count(), 24);

    let signer = SigningKey::from_bytes(&[0x55u8; 32]);
    let wallet_b58 = bs58::encode(signer.verifying_key().to_bytes()).into_string();
    let pool_b58 = bs58::encode([0x11u8; 32]).into_string();
    let msg = external_signer_derivation_message(wallet_b58.clone(), FfiNetwork::Devnet, pool_b58.clone()).unwrap();
    let sig = signer.sign(&msg).to_bytes().to_vec();

    assert!(derive_external_signer_root(
        wallet_b58.clone(),
        FfiNetwork::Devnet,
        pool_b58.clone(),
        sig.clone(),
        None,
        false,
    )
    .is_err());

    let r1 = derive_external_signer_root(
        wallet_b58.clone(),
        FfiNetwork::Devnet,
        pool_b58.clone(),
        sig.clone(),
        Some("flutter-vault-pass".into()),
        false,
    )
    .unwrap();
    assert_eq!(r1.len(), 64);

    assert!(matches!(decode_shielded_address("bad-addr".into()), Err(ParnoteError::Encoding { .. })));
    assert!(validate_wss_endpoint_url("wss://rpc.example.com".into(), false).is_ok());
    assert!(validate_wss_endpoint_url("ws://rpc.example.com".into(), false).is_err());
    assert!(validate_wss_endpoint_url("wss://127.0.0.1:8900".into(), false).is_err());
    assert!(validate_wss_endpoint_url("wss://127.0.0.1:8900".into(), true).is_ok());
    let _ = Arc::new(());
}

#[test]
fn frb_adr004_seed_bridging_ffi_parity_and_typed_errors() {
    use parnote_sdk_core::{
        hex,
        keys::{WalletRoot, derive_bip39_mnemonic_from_external},
    };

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
fn p32_c_p2_2_frb_redacted_debug_and_checked_external_signer() {
    let secret = "deadcafe".repeat(8);
    let split = FfiSplitAddress {
        prefix: 0xb8,
        spend_hex: "11".repeat(32),
        view_hex: "22".repeat(32),
        address: "ZEPH_FRB".into(),
    };
    assert!(
        !format!(
            "{:?}",
            FfiSweepRequest {
                split: split.clone(),
                spend_key_hex: secret.clone(),
                view_key_hex: secret.clone(),
                asset_type: "ZEPH".into(),
                restore_height: 1,
                destination: "D".into(),
            }
        )
        .contains(&secret)
    );
    assert!(
        !format!(
            "{:?}",
            FfiLockCheckRequest {
                split,
                view_key_hex: secret.clone(),
                asset_type: "ZEPH".into(),
                target_amount: 1,
                target_min_conf: 1,
                zeph_height_hint: 1,
                bound_tx_hash: None,
                bound_output_key: None,
            }
        )
        .contains(&secret)
    );
    assert!(!format!("{:?}", FfiBuiltLock { tx_hash: "h".into(), tx_metadata: vec![0xEE; 4], fee: 1 }).contains("238"));
    assert!(
        !format!("{:?}", FfiPreparedStep::RelayLock { tx_hash: "h".into(), tx_metadata: vec![0xDD; 4] })
            .contains("221")
    );
    assert!(
        !format!("{:?}", FfiHttpHeader { name: "Authorization".into(), value: "Bearer secret_frb_tok".into() })
            .contains("secret_frb_tok")
    );

    let signer = SigningKey::from_bytes(&[0x55u8; 32]);
    let w = bs58::encode(signer.verifying_key().to_bytes()).into_string();
    let p = bs58::encode([0x11u8; 32]).into_string();
    let msg = external_signer_derivation_message(w.clone(), FfiNetwork::Devnet, p.clone()).unwrap();
    let sig = signer.sign(&msg).to_bytes().to_vec();
    let mut bad = sig.clone();
    bad[0] ^= 1;
    assert_eq!(
        derive_external_signer_root_checked(
            w.clone(),
            FfiNetwork::Devnet,
            p.clone(),
            sig.clone(),
            sig.clone(),
            Some("pw".into()),
            false
        )
        .unwrap()
        .len(),
        64
    );
    assert!(derive_external_signer_root_checked(w, FfiNetwork::Devnet, p, sig, bad, Some("pw".into()), false).is_err());
}

#[test]
fn or_01_frb_oracle_memo_helpers_and_default_on() {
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
    use parnote_ffi_frb::{
        CryptoNoteChainWalletCallback, CryptoNoteChainWalletTwoPhaseCallback, FfiBuiltLock, FfiClientConfig,
        FfiCosignRequest, FfiCreateSwapParams, FfiDevnetPinsConfig, FfiEndpointConfig, FfiEscrowIxKind, FfiHttpHeader,
        FfiHttpResponse, FfiLockCheckRequest, FfiLockReceipt, FfiLockVerdict, FfiOpeningKind, FfiOwnOutgoing,
        FfiRecoverSwapParams, FfiResumeSwapParams, FfiRole, FfiSplitAddress, FfiSubscriptionMode, FfiSwapAction,
        FfiSwapOutcome, FfiSwapStatus, FfiSwapTerms, FfiSweepReceipt, FfiSweepRequest, FfiT0Profile,
        FrbBurnedKeysStore, FrbClockCallback, FrbFeePayerCallback, FrbHttpTransportCallback, FrbKeyAllocatorStore,
        FrbWalHeadStore, FrbWalletCallback, FrbWalletTwoPhaseCallback, HttpTransportCallback, MonotonicClockCallback,
        ParnoteClient, ParnoteError, WalHeadStore,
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
        d[0] = 1;
        d[1] = 3;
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
        d[0] = 2;
        d[1] = 3;
        d[2] = status as u8;
        d[3] = 0x02 | 0x01;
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
        active_status: Option<Status>,
        active_tcd: i64,
        active_revealed: [u8; 32],
        fail_op2_with_429: bool,
        headers_seen: Vec<(String, Vec<(String, String)>)>,
        registry_body: Option<Vec<u8>>,
    }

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
        ) -> Self {
            let pool_pd = Pubkey([0x12u8; 32]);
            let esc_pd = Pubkey([0x22u8; 32]);
            let loader = well_known::bpf_loader_upgradeable();
            let mut accounts = BTreeMap::new();
            accounts.insert(pool_id, (loader, make_program_acct(&pool_pd)));
            accounts.insert(pool_pd, (loader, make_program_data_acct(pool_elf, 0)));
            accounts.insert(escrow_id, (loader, make_program_acct(&esc_pd)));
            accounts.insert(esc_pd, (loader, make_program_data_acct(escrow_elf, 0)));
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
                    active_status: None,
                    active_tcd: 0,
                    active_revealed: [0u8; 32],
                    fail_op2_with_429: false,
                    headers_seen: Vec::new(),
                    registry_body: None,
                }),
            }
        }

        fn apply_escrow_tx(&self, st: &mut SimChainState, tx: &Transaction) {
            let sig_b58 = bs58::encode(tx.signature()).into_string();
            st.slot += 1;
            st.block_height += 1;
            st.landed.insert(sig_b58, st.slot);

            let Some(terms) = st.active_terms.clone() else {
                return;
            };
            let state_addr = terms.addresses(&st.escrow_prog).state;
            let now = self.clock.now();

            for ix in &tx.message.instructions {
                let prog = tx.message.static_keys[ix.program_id_index as usize];
                if prog != st.escrow_prog || ix.data.is_empty() {
                    continue;
                }
                match ix.data[0] {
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
                    0x06 => {
                        let status = st.active_status.unwrap_or(Status::Claimed);
                        let raw = encode_escrow_settled(&terms, &st.escrow_prog, status, now, st.active_revealed);
                        st.accounts.insert(state_addr, (st.escrow_prog, raw));
                    }
                    _ => {}
                }
            }
        }
    }

    impl HttpTransportCallback for SimSolanaRpc {
        fn get(&self, url: String, headers: Vec<FfiHttpHeader>) -> Result<FfiHttpResponse, ParnoteError> {
            let mut st = self.state.lock().unwrap();
            st.headers_seen.push((
                url.clone(),
                headers.into_iter().map(|mut h| (std::mem::take(&mut h.name), std::mem::take(&mut h.value))).collect(),
            ));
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
            let mut st = self.state.lock().unwrap();
            st.headers_seen.push((
                url.clone(),
                headers.into_iter().map(|mut h| (std::mem::take(&mut h.name), std::mem::take(&mut h.value))).collect(),
            ));

            if st.fail_op2_with_429 && url == OP2_URL {
                return Ok(FfiHttpResponse { status: 429, retry_after_s: Some(30), body: b"{}".to_vec() });
            }

            let req: Value = serde_json::from_slice(&body)
                .map_err(|e| ParnoteError::Encoding { message: format!("mock rpc json: {e}") })?;
            let method = req["method"].as_str().unwrap_or("");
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
                "getBalance" => json!({"context": {"slot": st.slot}, "value": 9_000_000_000u64}),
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
                "getSignaturesForAddress" => json!([]),
                other => return Err(ParnoteError::Rpc { message: format!("unhandled mock RPC method: {other}") }),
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
        lock_tx_hash: Mutex<Option<String>>,
        lock_amount: Mutex<u64>,
        lock_height: Mutex<Option<u64>>,
        sweep_confirmed: AtomicBool,
    }

    impl SimTargetWallet {
        fn new(tip: u64) -> Self {
            SimTargetWallet {
                tip: AtomicU64::new(tip),
                lock_tx_hash: Mutex::new(None),
                lock_amount: Mutex::new(0),
                lock_height: Mutex::new(None),
                sweep_confirmed: AtomicBool::new(false),
            }
        }
        fn mine(&self, blocks: u64) {
            self.tip.fetch_add(blocks, Ordering::SeqCst);
        }
    }

    impl CryptoNoteChainWalletCallback for SimTargetWallet {
        fn get_chain_tip(&self) -> Result<u64, ParnoteError> {
            Ok(self.tip.load(Ordering::SeqCst))
        }
        fn is_chain_paused(&self) -> Result<bool, ParnoteError> {
            Ok(false)
        }
        fn get_receive_address(&self) -> Result<String, ParnoteError> {
            Ok("ZEPHYR_FRB_ADDR".into())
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
            let h = "frb_lock_single".to_string();
            *self.lock_tx_hash.lock().unwrap() = Some(h.clone());
            *self.lock_amount.lock().unwrap() = amount;
            *self.lock_height.lock().unwrap() = Some(self.tip.load(Ordering::SeqCst));
            Ok(FfiLockReceipt { tx_hash: h, fee: 10_000_000 })
        }
        fn check_lock_output(&self, req: FfiLockCheckRequest) -> Result<FfiLockVerdict, ParnoteError> {
            let Some(tx_hash) = self.lock_tx_hash.lock().unwrap().clone() else {
                return Ok(FfiLockVerdict::NotFound);
            };
            let amount = *self.lock_amount.lock().unwrap();
            let height = self.lock_height.lock().unwrap().unwrap_or(self.tip.load(Ordering::SeqCst));
            let confs = self.tip.load(Ordering::SeqCst).saturating_sub(height) + 1;
            if amount < req.target_amount {
                return Ok(FfiLockVerdict::Rejected { reasons: vec!["underpaid".into()] });
            }
            if confs >= u64::from(req.target_min_conf) {
                Ok(FfiLockVerdict::Confirmed { tx_hash, output_key: "outkey_frb".into(), amount })
            } else {
                Ok(FfiLockVerdict::Pending { tx_hash, confirmations: confs })
            }
        }
        fn sweep_split_output(&self, _req: FfiSweepRequest) -> Result<FfiSweepReceipt, ParnoteError> {
            let amount = *self.lock_amount.lock().unwrap();
            Ok(FfiSweepReceipt {
                tx_hashes: vec!["frb_sweep_001".into()],
                amount,
                fee: 10_000_000,
                remaining_balance: Some(0),
            })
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
            *self.lock_amount.lock().unwrap() = amount;
            Ok(Some(FfiBuiltLock {
                tx_hash: "frb_lock_two_phase".into(),
                tx_metadata: vec![0xCDu8; 128],
                fee: 10_000_000,
            }))
        }
        fn relay_lock(&self, built: FfiBuiltLock) -> Result<FfiLockReceipt, ParnoteError> {
            *self.lock_tx_hash.lock().unwrap() = Some(built.tx_hash.clone());
            *self.lock_height.lock().unwrap() = Some(self.tip.load(Ordering::SeqCst));
            Ok(FfiLockReceipt { tx_hash: built.tx_hash.clone(), fee: built.fee })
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
            Ok(vec![1, *self.lock_amount.lock().unwrap()])
        }
    }

    struct MemHeadStore {
        heads: Mutex<BTreeMap<String, Vec<u8>>>,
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

    fn fund_pk(rpc: &SimSolanaRpc, addr_b58: &str, lamports: u64) {
        let pk = Pubkey::from_base58(addr_b58).unwrap();
        rpc.state.lock().unwrap().balances.insert(pk, lamports);
    }

    fn setup_pins(deployer_fee_bps: u16) -> (Pubkey, Vec<u8>, Pubkey, Vec<u8>, FfiDevnetPinsConfig) {
        let pool_id = Pubkey([0x11u8; 32]);
        let esc_id = Pubkey([0x21u8; 32]);
        let pool_elf = b"\x7fELF parnote pool frb\0\0\0\0".to_vec();
        let esc_elf = b"\x7fELF parnote escrow frb\0\0".to_vec();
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
                    bearer_token: bearer,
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
    fn frb_full_swap_failover_bearer_registry_wss_wal_head_and_bob_recovery() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(25);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 25));

        let reg_key = SigningKey::from_bytes(&[0x88u8; 32]);
        let reg_signer_b58 = bs58::encode(reg_key.verifying_key().to_bytes()).into_string();
        let mut reg_doc = json!({
            "version": 1,
            "sequence": 1,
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
                    "id": "community-frb",
                    "operator_id": "community-op",
                    "kind": "rpc",
                    "url": "https://community.frb.example",
                    "capabilities": ["bulk"],
                    "rps_avg_60s": 1,
                    "rps_cap": 50,
                    "budget_remaining_pct": 99,
                    "latency_ms": 30,
                    "checked_at": START_TS - 20
                }
            ]
        });
        let mut msg = REGISTRY_TAG.to_vec();
        msg.extend_from_slice(canonical_json(&reg_doc).unwrap().as_bytes());
        reg_doc["signature"] = json!(hex::encode(&reg_key.sign(&msg).to_bytes()));
        rpc.state.lock().unwrap().registry_body = Some(serde_json::to_vec(&reg_doc).unwrap());

        let alice = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xD1u8; 64]),
            make_client_config(
                Some("frb-soak-token".into()),
                Some(REGISTRY_URL.into()),
                Some(reg_signer_b58),
                Some("wss://127.0.0.1:1".into()),
            ),
            pins_cfg.clone(),
            Some(FrbClockCallback::from_arc(Arc::new(clock.clone()))),
            Some(FrbHttpTransportCallback::from_arc(rpc.clone())),
            None,
            None,
        )
        .unwrap();
        let bob = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xE2u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(FrbClockCallback::from_arc(Arc::new(clock.clone()))),
            Some(FrbHttpTransportCallback::from_arc(rpc.clone())),
            None,
            None,
        )
        .unwrap();
        fund_pk(&rpc, &alice.wallet_public_solana_address(), 9_000_000_000);
        fund_pk(&rpc, &bob.wallet_public_solana_address(), 9_000_000_000);

        // Fee disclosure, Bearer auth, failover, signed registry, and WSS polling fallback.
        assert_eq!(alice.deployer_fee_bps().unwrap(), 25);
        assert_eq!(alice.deployer_fee_disclosure(4_000_000_000).unwrap().deployer_fee_lamports, 10_000_000);
        assert!(rpc.state.lock().unwrap().headers_seen.iter().any(|(u, hs)| {
            u == OP1_URL && hs.iter().any(|(k, v)| k == "Authorization" && v == "Bearer frb-soak-token")
        }));
        rpc.state.lock().unwrap().fail_op2_with_429 = true;
        assert_eq!(alice.public_sol_balance(None).unwrap(), 9_000_000_000);
        assert!(alice.router_stats().unwrap().failovers >= 1);
        rpc.state.lock().unwrap().fail_op2_with_429 = false;
        assert_eq!(alice.fetch_and_merge_registry(0, 2).unwrap().nodes_merged, 1);
        assert!(matches!(
            alice.probe_wss_subscription(alice.wallet_public_solana_address(), "finalized".into()).unwrap(),
            FfiSubscriptionMode::PollingFallback { .. }
        ));

        // Negotiation + full SOL <-> ZPH swap lifecycle.
        let offer_a = alice.new_swap_offer(FfiRole::Alice).unwrap();
        let offer_b = bob.new_swap_offer(FfiRole::Bob).unwrap();
        let tip0 = 200_000u64;
        let target_amount = 750_000_000_000u64;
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

        let base = std::env::temp_dir().join(format!("parnote-frb-wal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let wal_a_path = base.join("alice.wal");
        let head_store_a = Arc::new(MemHeadStore { heads: Mutex::new(BTreeMap::new()) });
        let target_wallet = Arc::new(SimTargetWallet::new(tip0));

        let w_cb = FrbWalletCallback::from_arc(target_wallet.clone());
        let tp_cb = FrbWalletTwoPhaseCallback::from_arc(target_wallet.clone());
        let hs_cb = FrbWalHeadStore::from_arc(head_store_a.clone());

        let alice_sess = alice
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Alice,
                    terms: ffi_terms.clone(),
                    checked_terms_token: tok_a,
                    key_index: 0,
                    opening: Some(FfiOpeningKind::OpenSwapPublic),
                    target_destination: "ALICE_ZPH".into(),
                    settle_destination: alice.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: Some(wal_a_path.to_string_lossy().into_owned()),
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                Some(hs_cb.clone()),
                None,
            )
            .unwrap();
        let wal_snapshot = std::fs::read(&wal_a_path).unwrap();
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

        // P32-F-P2-09: step() borrows &FrbWalletCallback and Option<&FrbWalletTwoPhaseCallback>
        // so Dart handles are reused across ticks without being consumed or cloned.
        assert_eq!(
            alice_sess.step(&w_cb, Some(&tp_cb)).unwrap().action,
            FfiSwapAction::Escrow { kind: FfiEscrowIxKind::OpenSwapPublic }
        );
        clock.advance(5);
        assert_eq!(bob_sess.step(&w_cb, Some(&tp_cb)).unwrap().action, FfiSwapAction::Lock);

        // Bob R3-C-I-1 seed-only recovery via incoming_amounts_for_split.
        let found = bob.scan_seed_only_recovery("BOB_ZPH".into(), Some(2)).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].status, FfiSwapStatus::Open);
        let rec_sess = bob
            .recover_swap_session(
                FfiRecoverSwapParams {
                    found: found[0].clone(),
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
                Some(w_cb.clone()),
                Some(tp_cb.clone()),
                None,
            )
            .unwrap();
        assert!(rec_sess.is_recovered().unwrap());
        assert!(rec_sess.has_full_terms().unwrap());

        // Complete SetReady (clearing privacy jitter) -> Claim -> SettlePublic -> Sweep -> Done + early co-signed close.
        target_wallet.mine(30);
        clock.advance(60);
        let mut a2 = alice_sess.step(&w_cb, Some(&tp_cb)).unwrap();
        while matches!(a2.action, FfiSwapAction::Wait { .. }) {
            target_wallet.mine(1);
            clock.advance(60);
            a2 = alice_sess.step(&w_cb, Some(&tp_cb)).unwrap();
        }
        assert_eq!(a2.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::SetReady });
        clock.advance(5);
        assert_eq!(
            bob_sess.step(&w_cb, Some(&tp_cb)).unwrap().action,
            FfiSwapAction::Escrow { kind: FfiEscrowIxKind::Claim }
        );
        clock.advance(5);
        assert_eq!(
            bob_sess.step(&w_cb, Some(&tp_cb)).unwrap().action,
            FfiSwapAction::Escrow { kind: FfiEscrowIxKind::SettlePublic }
        );
        clock.advance(5);
        assert_eq!(
            bob_sess.step(&w_cb, Some(&tp_cb)).unwrap().action,
            FfiSwapAction::Done { outcome: FfiSwapOutcome::BobGotSol }
        );
        let mut a3 = alice_sess.step(&w_cb, Some(&tp_cb)).unwrap();
        while matches!(a3.action, FfiSwapAction::Wait { .. }) {
            clock.advance(60);
            target_wallet.mine(1);
            a3 = alice_sess.step(&w_cb, Some(&tp_cb)).unwrap();
        }
        assert_eq!(a3.action, FfiSwapAction::Sweep);
        target_wallet.sweep_confirmed.store(true, Ordering::SeqCst);
        clock.advance(30);
        assert_eq!(
            alice_sess.step(&w_cb, Some(&tp_cb)).unwrap().action,
            FfiSwapAction::Done { outcome: FfiSwapOutcome::AliceGotTarget }
        );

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
        assert_eq!(cosig.signer_pubkey, ffi_terms.bob_claim_auth);

        // Verify parity methods `broadcast_raw` and `on_open_failed` exist on FRB session.
        let _acks = alice_sess.broadcast_raw(close_tx.wire_bytes).unwrap();
        let _ = alice_sess.on_open_failed(FfiEscrowIxKind::CreateSwap, Some(6000));

        // Verify WalHeadStore callback detects stale WAL restore after closing session handle.
        let swap_id = alice_sess.swap_id_hex().unwrap();
        drop(alice_sess);
        std::fs::write(&wal_a_path, &wal_snapshot).unwrap();
        let rollback = alice.resume_swap_session(
            FfiResumeSwapParams {
                swap_id_hex: swap_id,
                target_destination: "ALICE_ZPH".into(),
                settle_destination: alice.wallet_public_solana_address(),
                t0_profile: FfiT0Profile::Standard,
                wal_path: wal_a_path.to_string_lossy().into_owned(),
                head_path: None,
                settle_shielded: false,
                forbid_main_account_linkage: None,
            },
            Some(hs_cb),
            None,
        );
        assert!(matches!(rollback, Err(ParnoteError::Wal { .. })), "WalHeadStore rollback must fail closed");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn frb_client_adr004_seed_bridging_methods_match_core_vectors() {
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0));

        let mut ext_secret: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
        ext_secret[31] = 0x0f;
        let bridged_phrase =
            parnote_ffi_frb::derive_parnote_mnemonic_from_external("ZPH".into(), ext_secret.to_vec()).unwrap();
        let bridged_client = ParnoteClient::new_devnet(
            Some(bridged_phrase),
            String::new(),
            None,
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(FrbClockCallback::from_arc(Arc::new(clock.clone()))),
            Some(FrbHttpTransportCallback::from_arc(rpc.clone())),
            None,
            None,
        )
        .unwrap();
        assert_eq!(bridged_client.wallet_public_solana_address(), "FdCDDkirRBdrjinrfMyZxF8pxq7DWL2LHZzYYiXe6x6v");

        let xmr_phrase =
            parnote_ffi_frb::derive_parnote_mnemonic_from_external("XMR".into(), ext_secret.to_vec()).unwrap();
        let xmr_client = ParnoteClient::new_devnet(
            Some(xmr_phrase),
            String::new(),
            None,
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(FrbClockCallback::from_arc(Arc::new(clock.clone()))),
            Some(FrbHttpTransportCallback::from_arc(rpc.clone())),
            None,
            None,
        )
        .unwrap();
        assert_eq!(xmr_client.wallet_public_solana_address(), "Ch3eN6KGUoFhNJtWmR4RQ8Cjx6fbbiNBCk9tYaz23L11");

        let ref_client = ParnoteClient::new_devnet(
            Some("abandon ".repeat(23) + "art"),
            String::new(),
            None,
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(FrbClockCallback::from_arc(Arc::new(clock))),
            Some(FrbHttpTransportCallback::from_arc(rpc)),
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
    fn p32_c_p1_5_frb_dart_fn_future_async_callbacks_end_to_end() {
        // Construct ALL Dart-facing callback handles using real async DartFnFuture closures!
        let clock = SimClock::new(START_TS);
        let (pool_id, pool_elf, esc_id, esc_elf, pins_cfg) = setup_pins(0);
        let rpc = Arc::new(SimSolanaRpc::new(clock.clone(), pool_id, &pool_elf, esc_id, &esc_elf, 0));

        let c_utc = clock.clone();
        let c_mono = clock.clone();
        let dart_clock = FrbClockCallback::new(
            move || {
                let v = c_utc.now();
                Box::pin(async move { Ok(v) })
            },
            move || {
                let v = c_mono.mono_ms.load(Ordering::SeqCst);
                Box::pin(async move { Ok(v) })
            },
        );
        let r_post = rpc.clone();
        let r_get = rpc.clone();
        let dart_http = FrbHttpTransportCallback::new(
            move |url, headers, body| {
                let r = r_post.clone();
                Box::pin(async move { r.post(url, headers, body) })
            },
            move |url, headers| {
                let r = r_get.clone();
                Box::pin(async move { r.get(url, headers) })
            },
        );
        let burned_mem = Arc::new(Mutex::new(None::<Vec<u8>>));
        let b_load = burned_mem.clone();
        let b_save = burned_mem;
        let dart_burned = FrbBurnedKeysStore::new(
            move || {
                let b = b_load.lock().unwrap().clone();
                Box::pin(async move { Ok(b) })
            },
            move |bytes| {
                *b_save.lock().unwrap() = Some(bytes);
                Box::pin(async move { Ok(()) })
            },
        );

        let alloc_mem = Arc::new(Mutex::new(None::<Vec<u8>>));
        let a_load = alloc_mem.clone();
        let a_save = alloc_mem;
        let dart_alloc = FrbKeyAllocatorStore::new(
            move || {
                let b = a_load.lock().unwrap().clone();
                Box::pin(async move { Ok(b) })
            },
            move |bytes| {
                *a_save.lock().unwrap() = Some(bytes);
                Box::pin(async move { Ok(()) })
            },
        );

        let client = ParnoteClient::new_devnet(
            None,
            String::new(),
            Some(vec![0xF5u8; 64]),
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(dart_clock),
            Some(dart_http),
            Some(dart_burned),
            Some(dart_alloc),
        )
        .unwrap();
        assert_eq!(client.public_sol_balance(None).unwrap(), 9_000_000_000);
        assert!(client.router_stats().is_ok());
        assert!(!client.calls_per_endpoint().unwrap().is_empty());

        let fp_sk = Arc::new(SigningKey::from_bytes(&[0x66u8; 32]));
        let fp1 = fp_sk.clone();
        let fp2 = fp_sk;
        let dart_fee_payer = FrbFeePayerCallback::new(
            move || {
                let pk = bs58::encode(fp1.verifying_key().to_bytes()).into_string();
                Box::pin(async move { Ok(pk) })
            },
            move |msg| {
                let sig = fp2.sign(&msg).to_bytes().to_vec();
                Box::pin(async move { Ok(sig) })
            },
        );
        let dart_wallet = FrbWalletCallback::new(
            || Box::pin(async { Ok(100u64) }),
            || Box::pin(async { Ok(false) }),
            || Box::pin(async { Ok("DART_ZPH".into()) }),
            |_| Box::pin(async { Ok(1000u64) }),
            |_, _| Box::pin(async { Ok(FfiLockReceipt { tx_hash: "h".into(), fee: 1000 }) }),
            |_| Box::pin(async { Ok(FfiLockVerdict::NotFound) }),
            |_| {
                Box::pin(async {
                    Ok(FfiSweepReceipt { tx_hashes: vec![], amount: 0, fee: 0, remaining_balance: Some(0) })
                })
            },
        );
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
            target_amount: 100_000,
            t0: START_TS + 3_600,
            t_ready_deadline: START_TS + 10_800,
            t2: START_TS + 21_600,
            claim_window: 1_800,
            target_min_conf: 30,
            integrator_id: 0,
        };
        let peer_pok = client.prove_swap_keys(FfiRole::Alice, terms.clone()).unwrap();
        let tok =
            client.check_agreed_terms(FfiRole::Bob, terms.clone(), peer_pok, FfiT0Profile::Standard, 100).unwrap();
        let sess = client
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms,
                    checked_terms_token: tok,
                    key_index: 0,
                    opening: None,
                    target_destination: "DART_ZPH".into(),
                    settle_destination: client.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                    settle_shielded: true,
                    forbid_main_account_linkage: None,
                    include_oracle_memo: false,
                    oracle_memo: None,
                },
                None,
                Some(dart_fee_payer),
            )
            .unwrap();
        // P32-F-P2-09: prove the SAME borrowed Dart wallet handle works across multiple step() ticks.
        let step1 = sess.step(&dart_wallet, None).unwrap();
        assert!(matches!(step1.action, FfiSwapAction::Wait { .. }));
        let step2 = sess.step(&dart_wallet, None).unwrap();
        assert!(matches!(step2.action, FfiSwapAction::Wait { .. }));
    }
}
