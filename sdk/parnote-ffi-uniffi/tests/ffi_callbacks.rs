// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-wallet callback, RPC failover, Bearer auth, separated WAL `.head`,
//! Bob `R3-C-I-1` recovery, and end-to-end `SOL <-> ZPH` swap integration tests
//! across the `parnote-ffi-uniffi` boundary.

use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use parnote_ffi_uniffi::{
    FfiClientConfig, FfiDevnetPinsConfig, FfiEndpointConfig, FfiNetwork, ParnoteClient, ParnoteError,
    decode_shielded_address, derive_cryptonote_spend_key_from_mnemonic, derive_external_signer_root,
    derive_parnote_mnemonic_from_external, derive_target_wallet_seed_from_mnemonic, external_signer_derivation_message,
    generate_mnemonic_24, sdk_version, validate_wss_endpoint_url,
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
    }
}

#[test]
fn production_constructors_fail_closed_and_never_panic() {
    let root = Some(vec![0x42u8; 64]);
    let res = ParnoteClient::new_mainnet(None, String::new(), root.clone(), minimal_config(), None, None);
    assert!(
        matches!(res, Err(ParnoteError::Refused { .. }) | Err(ParnoteError::Config { .. })),
        "unpinned mainnet must fail closed"
    );

    #[cfg(not(feature = "devnet"))]
    {
        let dev_res =
            ParnoteClient::new_devnet(None, String::new(), root, minimal_config(), dummy_devnet_pins(), None, None);
        assert!(
            matches!(dev_res, Err(ParnoteError::Config { .. })),
            "new_devnet must fail closed when devnet feature is disabled"
        );
    }

    // Invalid root length fails with typed Encoding error (never panics).
    let bad = ParnoteClient::new_mainnet(None, String::new(), Some(vec![1u8; 10]), minimal_config(), None, None);
    assert!(matches!(bad, Err(ParnoteError::Encoding { .. })));

    // Passing both mnemonic and root_bytes fails with typed Config error.
    let both = ParnoteClient::new_mainnet(
        Some(generate_mnemonic_24()),
        String::new(),
        Some(vec![1u8; 64]),
        minimal_config(),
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

    let ext_secret: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
    let zph_phrase = derive_parnote_mnemonic_from_external("ZPH".into(), ext_secret.to_vec()).unwrap();
    let xmr_phrase = derive_parnote_mnemonic_from_external("XMR".into(), ext_secret.to_vec()).unwrap();

    assert_eq!(
        zph_phrase,
        "mean explain boy twist cry tree give desert nephew zero neglect glow curious door spy remain truck proud reject improve amused harvest warm about"
    );
    assert_eq!(
        xmr_phrase,
        "embody cupboard train advance casual hold chicken question leader fiction scheme broom kick focus west burger ordinary city radio secret end sample traffic occur"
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
        CryptoNoteChainWalletCallback, CryptoNoteChainWalletTwoPhaseCallback, FfiBuiltLock, FfiClientConfig,
        FfiCosignRequest, FfiCreateSwapParams, FfiDevnetPinsConfig, FfiEndpointConfig, FfiEscrowIxKind, FfiHttpHeader,
        FfiHttpResponse, FfiLockCheckRequest, FfiLockReceipt, FfiLockVerdict, FfiOpeningKind, FfiOriginReceiptRequest,
        FfiOwnOutgoing, FfiRecoverSwapParams, FfiResumeSwapParams, FfiRole, FfiSplitAddress, FfiSubscriptionMode,
        FfiSwapAction, FfiSwapOutcome, FfiSwapStatus, FfiSwapTerms, FfiSweepReceipt, FfiSweepRequest, FfiT0Profile,
        HttpTransportCallback, MonotonicClockCallback, ParnoteClient, ParnoteError, WalHeadStore,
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
        fn device_utc(&self) -> i64 {
            self.utc.load(Ordering::SeqCst)
        }
        fn monotonic_ms(&self) -> u64 {
            self.mono_ms.load(Ordering::SeqCst)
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
        let mut d = vec![0u8; 216];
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
                    // SettlePublic (discriminant 0x06) or SettleToPool (discriminant 0x07): shrinks EscrowState to 216-byte Settled layout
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
                    _ => {}
                }
            }
        }
    }

    impl HttpTransportCallback for SimSolanaRpc {
        fn post(
            &self,
            url: String,
            headers: Vec<FfiHttpHeader>,
            body: Vec<u8>,
        ) -> Result<FfiHttpResponse, ParnoteError> {
            let mut st = self.state.lock().unwrap();
            st.headers_seen.push((url.clone(), headers.into_iter().map(|h| (h.name, h.value)).collect()));

            if url == REGISTRY_URL {
                let reg = st.registry_body.clone().unwrap_or_else(|| b"{}".to_vec());
                return Ok(FfiHttpResponse { status: 200, retry_after_s: None, body: reg });
            }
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
                                json!({
                                    "data": [base64_encode(data), "base64"],
                                    "owner": owner.to_base58(),
                                    "lamports": 2_000_000
                                })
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
                "getSignaturesForAddress" => json!([]),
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

        fn send_to_split_address(&self, _split: FfiSplitAddress, amount: u64) -> Result<FfiLockReceipt, ParnoteError> {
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
        fn build_split_lock(&self, _split: FfiSplitAddress, amount: u64) -> Result<Option<FfiBuiltLock>, ParnoteError> {
            self.built_count.fetch_add(1, Ordering::SeqCst);
            *self.lock_amount.lock().unwrap() = amount;
            Ok(Some(FfiBuiltLock {
                tx_hash: "lock_tx_two_phase_001".into(),
                tx_metadata: vec![0xABu8; 256],
                fee: 10_000_000,
            }))
        }

        fn relay_lock(&self, built: FfiBuiltLock) -> Result<FfiLockReceipt, ParnoteError> {
            self.relayed_count.fetch_add(1, Ordering::SeqCst);
            *self.lock_tx_hash.lock().unwrap() = Some(built.tx_hash.clone());
            *self.lock_height.lock().unwrap() = Some(self.tip.load(Ordering::SeqCst));
            Ok(FfiLockReceipt { tx_hash: built.tx_hash, fee: built.fee })
        }

        fn own_outgoing_to_split(&self, _split: FfiSplitAddress) -> Result<FfiOwnOutgoing, ParnoteError> {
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

        // Fetch and merge signed registry JSON + verify rollback refusal.
        let summary = client.fetch_and_merge_registry(0, 2).unwrap();
        assert_eq!(summary.sequence, 3);
        assert_eq!(summary.nodes_merged, 1);
        assert!(summary.confirmed_pins.iter().any(|p| p == "parnote_pool"));
        let rollback = client.fetch_and_merge_registry(4, 2);
        assert!(
            matches!(rollback, Err(ParnoteError::Refused { .. }) | Err(ParnoteError::Mirror { .. })),
            "registry rollback must fail closed, got: {rollback:?}"
        );

        // WSS unreachable port falls back cleanly to HTTP polling.
        let sub = client.subscribe_account(client.wallet_public_solana_address(), "finalized".into()).unwrap();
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
        )
        .unwrap();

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
        };
        let pok_a = alice.prove_swap_keys(FfiRole::Alice, ffi_terms.clone()).unwrap();
        let pok_b = bob.prove_swap_keys(FfiRole::Bob, ffi_terms.clone()).unwrap();
        alice
            .check_agreed_terms(FfiRole::Alice, ffi_terms.clone(), pok_b, FfiT0Profile::Standard, tip0, START_TS)
            .unwrap();
        bob.check_agreed_terms(FfiRole::Bob, ffi_terms.clone(), pok_a, FfiT0Profile::Standard, tip0, START_TS).unwrap();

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
                    key_index: 0,
                    opening: Some(FfiOpeningKind::OpenSwapPublic),
                    target_destination: "ALICE_ZPH_ADDR".into(),
                    settle_destination: alice.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                },
                Some(head_store_a),
            )
            .unwrap();
        let bob_sess = bob
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms: ffi_terms.clone(),
                    key_index: 0,
                    opening: None,
                    target_destination: "BOB_ZPH_ADDR".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                },
                Some(head_store_b),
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
                },
                None,
                Some(target_wallet.clone()),
                Some(target_wallet.clone()),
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
                },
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

        // 7. Bob settles vault (SettlePublic -> 216-byte Settled state) and finishes.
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
        let close_tx = alice_sess.build_close_settled_state(true).unwrap();
        let decoded = Transaction::decode(&close_tx.wire_bytes).unwrap();
        let own_bh = bs58::encode(decoded.message.recent_blockhash).into_string();
        let cosig = bob_sess
            .authorize_close(FfiCosignRequest {
                message_bytes: decoded.message.serialize(),
                own_blockhash_b58: own_bh,
                now_lo: clock.now(),
                now_hi: clock.now(),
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
            t_ready_deadline: START_TS + 5_400,
            t2: START_TS + 12_600,
            claim_window: 1_800,
            target_min_conf: 30,
        };

        let swap_id_hex = {
            let sess = alice
                .open_swap_session(
                    FfiCreateSwapParams {
                        role: FfiRole::Alice,
                        terms,
                        key_index: 0,
                        opening: Some(FfiOpeningKind::OpenSwapPublic),
                        target_destination: "DEST".into(),
                        settle_destination: alice.wallet_public_solana_address(),
                        t0_profile: FfiT0Profile::Standard,
                        wal_path: Some(wal_path.to_string_lossy().into_owned()),
                        head_path: Some(head_path.to_string_lossy().into_owned()),
                    },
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
                    },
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
            },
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
        };
        let addrs = core_terms.addresses(&esc_id);
        rpc.state.lock().unwrap().active_terms = Some(core_terms);

        let target_wallet = Arc::new(SimTargetWallet::new(tip0));
        let alice_sess = alice
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Alice,
                    terms: ffi_terms.clone(),
                    key_index: 0,
                    opening: Some(FfiOpeningKind::CreateSwapShielded),
                    target_destination: "ALICE_ZPH".into(),
                    settle_destination: alice.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                },
                None,
            )
            .unwrap();
        let bob_sess = bob
            .open_swap_session(
                FfiCreateSwapParams {
                    role: FfiRole::Bob,
                    terms: ffi_terms,
                    key_index: 0,
                    opening: None,
                    target_destination: "BOB_ZPH".into(),
                    settle_destination: bob.wallet_public_solana_address(),
                    t0_profile: FfiT0Profile::Standard,
                    wal_path: None,
                    head_path: None,
                },
                None,
            )
            .unwrap();

        // Step 1: CreateSwap -> Unfunded
        let s1 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(s1.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::CreateSwap });

        // Step 2: Engine requests FundSwapFromPool; caller submits proved TransactArgs via submit_fund_swap_from_pool.
        clock.advance(5);
        let s2 = alice_sess.step(target_wallet.clone(), Some(target_wallet.clone())).unwrap();
        assert_eq!(s2.action, FfiSwapAction::Escrow { kind: FfiEscrowIxKind::FundSwapFromPool });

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
        let fund_tx = alice_sess
            .submit_fund_swap_from_pool(root_history.clone(), pool_fee_rec.clone(), fund_args, Some(300_000))
            .unwrap();
        assert!(!fund_tx.wire_bytes.is_empty());

        // Bob locks, Alice sets Ready, Bob claims, then Bob settles shielded via submit_settle_to_pool.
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
        let settle_tx = bob_sess.submit_settle_to_pool(root_history, pool_fee_rec, settle_args, Some(300_000)).unwrap();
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

        // Bridged Zephyr secret -> ParnoteClient -> standard m/44'/501'/0'/0' SOL address.
        let ext_secret: Vec<u8> = (1u8..=32).collect();
        let bridged_phrase =
            parnote_ffi_uniffi::derive_parnote_mnemonic_from_external("ZPH".into(), ext_secret).unwrap();
        let bridged_client = ParnoteClient::new_devnet(
            Some(bridged_phrase),
            String::new(),
            None,
            make_client_config(None, None, None, None),
            pins_cfg.clone(),
            Some(Arc::new(clock.clone())),
            Some(rpc.clone()),
        )
        .unwrap();
        assert_eq!(bridged_client.wallet_public_solana_address(), "9Fn9MkwCFoyVsQCtUsH7sCmzM61PBQrAWn4LUMKcTmNa");

        // Reference mnemonic -> ParnoteClient -> Direction 2 target seed & CryptoNote spend key.
        let ref_client = ParnoteClient::new_devnet(
            Some("abandon ".repeat(23) + "art"),
            String::new(),
            None,
            make_client_config(None, None, None, None),
            pins_cfg,
            Some(Arc::new(clock)),
            Some(rpc),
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
}
