// SPDX-License-Identifier: MIT OR Apache-2.0
//! Golden vector parity (`spec/vectors/oracle_memo_v1.json`), deterministic
//! malformed-memo fuzz smoke, `O-08` strictness tests (unsafe ints, dup keys,
//! future timestamps, non-genesis zero prev_hash, sequence gaps, pinned roots),
//! and `O-01`/`OR-04` real standard Solana JSON-RPC replay catching tampered
//! `spot_sol_e8`/`ma_24h_sol_e8`/`sources`/`status`.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey};
use parnote_oracle_verify::{
    claims::{ClaimRecord, compute_claims_root_sha256},
    engine::{
        AdapterTier, CuratedAdapter, CuratedAdaptersFile, LAMPORTS_PER_SOL, SnapshotBuildInput,
        SolUsdInput, SolUsdSample, build_snapshot_payload, evaluate_adapter_legs, index_window,
    },
    jcs::{MAX_SAFE_INT, MIN_SAFE_INT, canonical_json, parse_integer_json},
    memo::{
        ParsedPnq1Memo, SPL_MEMO_V2_PROGRAM_ID, next_tick, prev_tick, realized_price_e8, snap_ask,
        snap_bid, tick_grid,
    },
    replay::{ReplayContext, RpcSignatureInfo, StandardSolanaRpc, replay_verify_snapshot},
    snapshot::{
        DEVNET_GENESIS_HASH, GENESIS_PREV_SNAPSHOT_SHA256, OracleEnv, PrevSnapshotState,
        VerificationPolicy, delegation_preimage, snapshot_preimage, verify_snapshot_chain,
        verify_snapshot_raw,
    },
    solana_tx::{
        BPF_LOADER_UPGRADEABLE_ID, COMPUTE_BUDGET_PROGRAM_ID, ObservedProgramData,
        decode_swap_terms_v3, encode_program_account, encode_program_data_account,
        encode_swap_terms_v3_minimal, parse_raw_solana_tx_json, program_data_pda_b58,
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[test]
fn spec_vectors_oracle_memo_v1_exact_parity() {
    let raw = std::fs::read_to_string("../../spec/vectors/oracle_memo_v1.json")
        .expect("read spec/vectors/oracle_memo_v1.json");
    let vecs: Value = serde_json::from_str(&raw).expect("parse vectors JSON");

    // 1. Tick grid
    let tg = &vecs["tick_grid"];
    let grid = tick_grid();
    assert_eq!(grid.len() as u64, tg["grid_len"].as_u64().unwrap());
    assert_eq!(grid[0], tg["first_tick_e8"].as_u64().unwrap());
    assert_eq!(*grid.last().unwrap(), tg["last_tick_e8"].as_u64().unwrap());
    let anchor = tg["anchor_e8"].as_u64().unwrap();
    assert_eq!(
        prev_tick(anchor).unwrap(),
        tg["anchor_prev_e8"].as_u64().unwrap()
    );
    assert_eq!(
        next_tick(anchor).unwrap(),
        tg["anchor_next_e8"].as_u64().unwrap()
    );
    for sample in tg["snap_samples"].as_array().unwrap() {
        let r = sample["raw_e8"].as_u64().unwrap();
        assert_eq!(
            snap_bid(r).unwrap(),
            sample["snap_bid_e8"].as_u64().unwrap()
        );
        assert_eq!(
            snap_ask(r).unwrap(),
            sample["snap_ask_e8"].as_u64().unwrap()
        );
    }

    // 2. PRICE_E8 vectors
    for v in vecs["price_e8_vectors"].as_array().unwrap() {
        let target: u64 = v["target_amount"].as_str().unwrap().parse().unwrap();
        let payout: u64 = v["payout_amount"].as_str().unwrap().parse().unwrap();
        let dec = v["target_decimals"].as_u64().unwrap() as u8;
        let bps = v["deployer_fee_bps"].as_u64().unwrap() as u16;
        let expected: u64 = v["expected_price_e8"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            realized_price_e8(target, payout, dec, bps).unwrap(),
            expected,
            "price_e8 vector {}",
            v["name"]
        );
    }

    // 3. Valid memos + realized-ratio cross-check
    for v in vecs["valid_memos"].as_array().unwrap() {
        let memo_str = v["memo"].as_str().unwrap();
        let parsed = ParsedPnq1Memo::parse(memo_str.as_bytes()).unwrap();
        assert_eq!(parsed.encode(), memo_str);
        assert_eq!(
            parsed.bid_e8,
            v["bid_e8"].as_str().unwrap().parse::<u64>().unwrap()
        );
        assert_eq!(
            parsed.ask_e8,
            v["ask_e8"].as_str().unwrap().parse::<u64>().unwrap()
        );
        if let Some(tag) = v["asset_chain_tag"].as_str() {
            let realized = parsed
                .verify_against_terms(
                    tag,
                    v["state_pda_b58"].as_str().unwrap(),
                    v["target_amount"].as_str().unwrap().parse().unwrap(),
                    v["payout_amount"].as_str().unwrap().parse().unwrap(),
                    v["deployer_fee_bps"].as_u64().unwrap() as u16,
                )
                .unwrap();
            assert_eq!(
                realized,
                v["expected_realized_e8"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            );
        }
    }

    // 4. Negative cross-checks
    for v in vecs["ratio_rejects"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let memo_str = v["memo"].as_str().unwrap();
        let parsed = ParsedPnq1Memo::parse(memo_str.as_bytes()).unwrap();
        let terms_res = parsed.verify_against_terms(
            v["asset_chain_tag"].as_str().unwrap(),
            v["state_pda_b58"].as_str().unwrap(),
            v["target_amount"].as_str().unwrap().parse().unwrap(),
            v["payout_amount"].as_str().unwrap().parse().unwrap(),
            v["deployer_fee_bps"].as_u64().unwrap() as u16,
        );
        assert!(
            terms_res.is_err(),
            "invalid_cross_check '{name}' MUST fail SwapTermsV3 cross-check"
        );
    }

    // 5. Negative memo wire corpus
    for v in vecs["invalid_memos"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let raw_bytes = hex::decode(v["raw_hex"].as_str().unwrap()).unwrap();
        assert!(
            ParsedPnq1Memo::parse(&raw_bytes).is_err(),
            "invalid_memo vector '{name}' MUST fail parsing"
        );
    }

    // 6. claims_root_sha256 + Snapshot JCS preimage vector
    let cr = &vecs["claims_root_vector"];
    let records: Vec<ClaimRecord> = cr["claims"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| ClaimRecord {
            claim_slot: r["claim_slot"].as_u64().unwrap(),
            init_slot: r["init_slot"].as_u64().unwrap(),
            adapter_program_id_b58: r["adapter_program_id_b58"].as_str().unwrap().into(),
            state_pda_b58: r["state_pda_b58"].as_str().unwrap().into(),
            asset: r["asset"].as_str().unwrap().into(),
            payout_lamports: r["payout_lamports"].as_u64().unwrap(),
            target_amount: r["target_amount"].as_u64().unwrap(),
            bid_e8: r["bid_e8"].as_u64().unwrap(),
            ask_e8: r["ask_e8"].as_u64().unwrap(),
        })
        .collect();
    assert_eq!(
        compute_claims_root_sha256(&records),
        cr["expected_claims_root_sha256"].as_str().unwrap()
    );

    let payload_jcs = canonical_json(&cr["sample_payload"]).unwrap();
    assert_eq!(payload_jcs, cr["expected_payload_jcs"].as_str().unwrap());
    let (_, preimage) = snapshot_preimage(&cr["sample_payload"]).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&preimage)),
        cr["expected_preimage_sha256"].as_str().unwrap()
    );
}

#[test]
fn deterministic_pnq1_parser_fuzz_smoke_zero_panics() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_byte = || -> u8 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };
    for i in 0..2_000 {
        let len = (i % 120) as usize;
        let mut buf = Vec::with_capacity(len);
        if i % 3 == 0 {
            buf.extend_from_slice(b"PNQ1:");
        }
        while buf.len() < len {
            buf.push(next_byte());
        }
        let _ = ParsedPnq1Memo::parse(&buf);
    }
}

struct MockStandardRpc {
    url: String,
    genesis: String,
    blockhashes: BTreeMap<u64, String>,
    accounts: BTreeMap<String, (String, Vec<u8>)>,
    sigs_by_addr: BTreeMap<String, Vec<RpcSignatureInfo>>,
    txs_by_sig: BTreeMap<String, Value>,
}

impl StandardSolanaRpc for MockStandardRpc {
    fn endpoint_url(&self) -> &str {
        &self.url
    }
    fn get_genesis_hash(&self) -> Result<String, String> {
        Ok(self.genesis.clone())
    }
    fn get_blockhash_at_slot(&self, slot: u64) -> Result<String, String> {
        self.blockhashes
            .get(&slot)
            .cloned()
            .ok_or_else(|| format!("missing block at slot {slot}"))
    }
    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String> {
        Ok(self.accounts.get(pubkey_b58).cloned())
    }
    fn get_signatures_for_address(
        &self,
        address_b58: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RpcSignatureInfo>, String> {
        let all = self
            .sigs_by_addr
            .get(address_b58)
            .cloned()
            .unwrap_or_default();
        let start = match before {
            Some(b) => all
                .iter()
                .position(|s| s.signature == b)
                .map(|i| i + 1)
                .unwrap_or(all.len()),
            None => 0,
        };
        Ok(all.into_iter().skip(start).take(limit).collect())
    }
    fn get_transaction_raw(&self, signature: &str) -> Result<Option<Value>, String> {
        Ok(self.txs_by_sig.get(signature).cloned())
    }
}

fn sign_payload_envelope(
    root_sk: &SigningKey,
    del_sk: &SigningKey,
    env: OracleEnv,
    genesis: &str,
    ts: i64,
    payload: &Value,
) -> String {
    let root_pk = bs58::encode(root_sk.verifying_key().to_bytes()).into_string();
    let del_pk = bs58::encode(del_sk.verifying_key().to_bytes()).into_string();
    let del_payload = json!({
        "cluster_genesis_hash": genesis,
        "delegated_pubkey": del_pk,
        "domain": "parnote-oracle-delegation-v1",
        "env": env.as_str(),
        "expires_at": ts + 86_400,
        "key_id": "dev-2026-12",
        "not_before": ts - 3_600,
        "root_pubkey": root_pk,
    });
    let del_sig = root_sk.sign(&delegation_preimage(&del_payload).unwrap());
    let (_, preimage) = snapshot_preimage(payload).unwrap();
    let snap_sig = del_sk.sign(&preimage);
    serde_json::to_string(&json!({
        "delegation": {
            "payload": del_payload,
            "root_signature": hex::encode(del_sig.to_bytes()),
        },
        "payload": payload,
        "signature": hex::encode(snap_sig.to_bytes()),
    }))
    .unwrap()
}

/// Builds raw standard Solana JSON-RPC `getTransaction` fixtures for a full
/// bilateral swap (`open_swap_public` -> `set_ready + PNQ1` -> `claim + PNQ1`).
#[allow(clippy::too_many_arguments)]
fn build_raw_solana_swap_fixtures(
    adapter_pid: &str,
    alice_auth: &str,
    bob_auth: &str,
    init_slot: u64,
    claim_slot: u64,
    payout: u64,
    target: u64,
    bid_e8: u64,
    ask_e8: u64,
    salt_seed: u8,
) -> (String, Vec<(RpcSignatureInfo, Value)>) {
    let terms_bytes = encode_swap_terms_v3_minimal(
        "zephyr:ZPH",
        alice_auth,
        bob_auth,
        payout,
        20_000_000,
        target,
        salt_seed,
    )
    .unwrap();
    let decoded = decode_swap_terms_v3(&terms_bytes, adapter_pid).unwrap();
    let state_pda = decoded.expected_state_pda_b58.clone();
    let memo_str = format!("PNQ1:ZPH:{state_pda}:{bid_e8}:{ask_e8}");

    let mut open_data = Vec::with_capacity(309);
    open_data.push(0x00);
    open_data.extend_from_slice(&terms_bytes);

    let init_sig = format!("sigInit{salt_seed}");
    let init_tx = json!({
        "slot": init_slot,
        "meta": { "err": null, "innerInstructions": [], "logMessages": [] },
        "transaction": {
            "signatures": [init_sig],
            "message": {
                "header": { "numRequiredSignatures": 1, "numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 2 },
                "accountKeys": [alice_auth, state_pda, COMPUTE_BUDGET_PROGRAM_ID, adapter_pid],
                "instructions": [
                    { "programIdIndex": 2, "accounts": [], "data": bs58::encode([2u8, 0, 0, 0]).into_string() },
                    { "programIdIndex": 3, "accounts": [0, 1], "data": bs58::encode(&open_data).into_string() },
                ],
            }
        }
    });

    let sr_sig = format!("sigSetReady{salt_seed}");
    let sr_tx = json!({
        "slot": init_slot + 50,
        "meta": { "err": null, "innerInstructions": [], "logMessages": [] },
        "transaction": {
            "signatures": [sr_sig],
            "message": {
                "header": { "numRequiredSignatures": 1, "numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 3 },
                "accountKeys": [alice_auth, state_pda, COMPUTE_BUDGET_PROGRAM_ID, adapter_pid, SPL_MEMO_V2_PROGRAM_ID],
                "instructions": [
                    { "programIdIndex": 2, "accounts": [], "data": bs58::encode([2u8, 0, 0, 0]).into_string() },
                    { "programIdIndex": 3, "accounts": [1, 0], "data": bs58::encode([0x01u8]).into_string() },
                    { "programIdIndex": 4, "accounts": [], "data": bs58::encode(memo_str.as_bytes()).into_string() },
                ],
            }
        }
    });

    let mut claim_data = Vec::with_capacity(33);
    claim_data.push(0x02);
    claim_data.extend_from_slice(&[0x77u8; 32]);
    let cl_sig = format!("sigClaim{salt_seed}");
    let cl_tx = json!({
        "slot": claim_slot,
        "meta": { "err": null, "innerInstructions": [], "logMessages": [] },
        "transaction": {
            "signatures": [cl_sig],
            "message": {
                "header": { "numRequiredSignatures": 1, "numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 3 },
                "accountKeys": [bob_auth, state_pda, COMPUTE_BUDGET_PROGRAM_ID, adapter_pid, SPL_MEMO_V2_PROGRAM_ID],
                "instructions": [
                    { "programIdIndex": 2, "accounts": [], "data": bs58::encode([2u8, 0, 0, 0]).into_string() },
                    { "programIdIndex": 3, "accounts": [1, 0], "data": bs58::encode(&claim_data).into_string() },
                    { "programIdIndex": 4, "accounts": [], "data": bs58::encode(memo_str.as_bytes()).into_string() },
                ],
            }
        }
    });

    let entries = vec![
        (
            RpcSignatureInfo {
                signature: cl_sig,
                slot: claim_slot,
                err: None,
            },
            cl_tx,
        ),
        (
            RpcSignatureInfo {
                signature: sr_sig,
                slot: init_slot + 50,
                err: None,
            },
            sr_tx,
        ),
        (
            RpcSignatureInfo {
                signature: init_sig,
                slot: init_slot,
                err: None,
            },
            init_tx,
        ),
    ];
    (state_pda, entries)
}

#[test]
fn o01_and_o08_real_raw_solana_json_replay_catches_tampered_spot_ma_and_strict_verifier() {
    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let genesis = DEVNET_GENESIS_HASH;
    let adapter_pid = "29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2";
    let alice_auth = bs58::encode([0xA1u8; 32]).into_string();
    let bob_auth = bs58::encode([0xB2u8; 32]).into_string();
    let elf = b"parnote-escrow-50bps-audited-elf";

    let adapter = CuratedAdapter {
        adapter_id: "parnote-escrow-50bps".into(),
        program_id: adapter_pid.into(),
        deployer_fee_bps: 50,
        upgrade_authority: None,
        elf_sha256: hex::encode(Sha256::digest(elf)),
        elf_len: elf.len(),
        pinned_deploy_slot: 1_000,
        tier: AdapterTier::Established,
    };
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![adapter.clone()],
    };

    let pdata_pda = program_data_pda_b58(adapter_pid).unwrap();
    let obs_pd = ObservedProgramData {
        deploy_slot: 1_000,
        upgrade_authority: None,
        elf_with_slack: [elf.as_slice(), &[0u8; 16]].concat(),
    };
    let mut accounts = BTreeMap::new();
    accounts.insert(
        adapter_pid.to_string(),
        (
            BPF_LOADER_UPGRADEABLE_ID.to_string(),
            encode_program_account(&pdata_pda).unwrap(),
        ),
    );
    accounts.insert(
        pdata_pda,
        (
            BPF_LOADER_UPGRADEABLE_ID.to_string(),
            encode_program_data_account(&obs_pd).unwrap(),
        ),
    );

    let (_pda, fixtures) = build_raw_solana_swap_fixtures(
        adapter_pid,
        &alice_auth,
        &bob_auth,
        200_000,
        200_300,
        2 * LAMPORTS_PER_SOL,
        100_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        1,
    );
    let mut reg_map = BTreeMap::new();
    reg_map.insert(adapter_pid.to_string(), 50u16);
    let mut parsed_txs = Vec::new();
    let mut sigs = Vec::new();
    let mut txs_by_sig = BTreeMap::new();
    for (si, raw_tx) in fixtures {
        parsed_txs.push(parse_raw_solana_tx_json(&raw_tx, &reg_map).unwrap());
        txs_by_sig.insert(si.signature.clone(), raw_tx);
        sigs.push(si);
    }

    let indexed = index_window(
        &parsed_txs,
        &reg_map,
        &BTreeMap::new(),
        200_000,
        250_000,
        500_000_000,
    );
    assert_eq!(indexed.bilateral_claims.len(), 1);

    let mut health_map = BTreeMap::new();
    health_map.insert(
        adapter_pid.to_string(),
        evaluate_adapter_legs(&adapter, &[obs_pd.clone(), obs_pd], None, 250_000),
    );
    let mut avg_7d = BTreeMap::new();
    avg_7d.insert(adapter_pid.to_string(), 10 * LAMPORTS_PER_SOL);

    let ts = 1_800_000_000i64;
    let bh = "BlockhashFinalized25000011111111111111111111";
    let payload1 = build_snapshot_payload(&SnapshotBuildInput {
        env: OracleEnv::Dev,
        cluster_genesis_hash: genesis,
        finalized_slot: 250_000,
        finalized_blockhash: bh,
        window_start_slot: 200_000,
        timestamp: ts,
        ttl_s: 240,
        sequence: 1,
        prev_snapshot_sha256: GENESIS_PREV_SNAPSHOT_SHA256,
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        adapter_health: &health_map,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &["ZPH".into()],
        ever_observed_assets: &BTreeSet::from(["ZPH".into()]),
        indexed: &indexed,
        sol_usd: &SolUsdInput {
            feeds: vec![
                SolUsdSample {
                    source: "coinbase".into(),
                    price_e8: 15_000_000_000,
                    timestamp: ts - 5,
                },
                SolUsdSample {
                    source: "kraken".into(),
                    price_e8: 15_010_000_000,
                    timestamp: ts - 4,
                },
                SolUsdSample {
                    source: "pyth".into(),
                    price_e8: 14_995_000_000,
                    timestamp: ts - 2,
                },
            ],
            pyth_cluster: "devnet".into(),
            pyth_price_e8: Some(14_995_000_000),
            pyth_slot: Some(249_990),
            sol_usd_at_last_swap_e8: None,
            max_feed_age_s: 60,
            trade_time_sol_usd_by_slot: BTreeMap::new(),
        },
    })
    .unwrap();

    let policy_dev = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: genesis.into(),
    };

    let snap1_raw =
        sign_payload_envelope(&dev_root, &del_sk, OracleEnv::Dev, genesis, ts, &payload1);
    let v1 = verify_snapshot_raw(&snap1_raw, &policy_dev, None, ts + 30).unwrap();

    let mut blockhashes = BTreeMap::new();
    blockhashes.insert(250_000u64, bh.to_string());
    let mut sigs_by_addr = BTreeMap::new();
    sigs_by_addr.insert(adapter_pid.to_string(), sigs);

    let rpc1 = MockStandardRpc {
        url: "https://rpc.provider-alpha.example.com".into(),
        genesis: genesis.into(),
        blockhashes: blockhashes.clone(),
        accounts: accounts.clone(),
        sigs_by_addr: sigs_by_addr.clone(),
        txs_by_sig: txs_by_sig.clone(),
    };
    let rpc2 = MockStandardRpc {
        url: "https://rpc.provider-beta.example.org".into(),
        genesis: genesis.into(),
        blockhashes: blockhashes.clone(),
        accounts: accounts.clone(),
        sigs_by_addr: sigs_by_addr.clone(),
        txs_by_sig: txs_by_sig.clone(),
    };

    // 1. Valid 2-RPC standard Solana JSON-RPC replay matches claims_root AND full payload_jcs byte-for-byte!
    let rep = replay_verify_snapshot(
        &v1,
        &adapters_file,
        &[&rpc1, &rpc2],
        genesis,
        &ReplayContext::default(),
    )
    .unwrap();
    assert!(rep.exact_payload_match);
    assert_eq!(rep.claims_count, 1);
    assert_eq!(rep.distinct_host_keys.len(), 2);

    // 2. O-01: Tamper `spot_sol_e8` (keeping claims_root_sha256 intact and validly re-signed by delegated key!) -> REJECTED!
    let mut tampered_spot_payload = payload1.clone();
    tampered_spot_payload["assets"][0]["spot_sol_e8"] = json!("9999999999");
    let tampered_spot_raw = sign_payload_envelope(
        &dev_root,
        &del_sk,
        OracleEnv::Dev,
        genesis,
        ts,
        &tampered_spot_payload,
    );
    let v_tampered_spot =
        verify_snapshot_raw(&tampered_spot_raw, &policy_dev, None, ts + 30).unwrap();
    assert!(
        replay_verify_snapshot(
            &v_tampered_spot,
            &adapters_file,
            &[&rpc1, &rpc2],
            genesis,
            &ReplayContext::default(),
        )
        .is_err(),
        "replay MUST catch tampered spot_sol_e8 even when signature & claims_root match"
    );

    // 3. O-01: Tamper `ma_24h_sol_e8` -> REJECTED!
    let mut tampered_ma_payload = payload1.clone();
    tampered_ma_payload["assets"][0]["ma_24h_sol_e8"] = json!("1111111111");
    let tampered_ma_raw = sign_payload_envelope(
        &dev_root,
        &del_sk,
        OracleEnv::Dev,
        genesis,
        ts,
        &tampered_ma_payload,
    );
    let v_tampered_ma = verify_snapshot_raw(&tampered_ma_raw, &policy_dev, None, ts + 30).unwrap();
    assert!(
        replay_verify_snapshot(
            &v_tampered_ma,
            &adapters_file,
            &[&rpc1, &rpc2],
            genesis,
            &ReplayContext::default(),
        )
        .is_err(),
        "replay MUST catch tampered ma_24h_sol_e8"
    );

    // 4. O-01: Same registrable host_key RPCs -> REJECTED!
    let rpc1_same_host = MockStandardRpc {
        url: "https://node2.provider-alpha.example.com".into(),
        genesis: genesis.into(),
        blockhashes,
        accounts,
        sigs_by_addr,
        txs_by_sig,
    };
    assert!(
        replay_verify_snapshot(
            &v1,
            &adapters_file,
            &[&rpc1, &rpc1_same_host],
            genesis,
            &ReplayContext::default(),
        )
        .is_err(),
        "replay MUST reject RPC endpoints sharing the same registrable host_key"
    );

    // 5. O-08: Reject sequence != 1 with all-zero prev_snapshot_sha256!
    let mut bad_zero_seq2 = payload1.clone();
    bad_zero_seq2["sequence"] = json!(2);
    bad_zero_seq2["prev_snapshot_sha256"] = json!(GENESIS_PREV_SNAPSHOT_SHA256);
    let bad_zero_raw = sign_payload_envelope(
        &dev_root,
        &del_sk,
        OracleEnv::Dev,
        genesis,
        ts,
        &bad_zero_seq2,
    );
    assert!(
        verify_snapshot_raw(&bad_zero_raw, &policy_dev, None, ts + 30).is_err(),
        "sequence != 1 with all-zero prev_snapshot_sha256 MUST fail"
    );

    // 6. O-08: Reject non-contiguous sequence gap (`1 -> 3`), accept valid `1 -> 2 -> 3` chain!
    let mut p2 = payload1.clone();
    p2["sequence"] = json!(2);
    p2["prev_snapshot_sha256"] = json!(v1.payload_sha256_hex);
    let snap2_raw = sign_payload_envelope(&dev_root, &del_sk, OracleEnv::Dev, genesis, ts, &p2);
    let v2 = verify_snapshot_raw(
        &snap2_raw,
        &policy_dev,
        Some(&PrevSnapshotState {
            sequence: 1,
            payload_sha256_hex: v1.payload_sha256_hex.clone(),
        }),
        ts + 30,
    )
    .unwrap();
    let mut p3 = payload1.clone();
    p3["sequence"] = json!(3);
    p3["prev_snapshot_sha256"] = json!(v2.payload_sha256_hex);
    let snap3_raw = sign_payload_envelope(&dev_root, &del_sk, OracleEnv::Dev, genesis, ts, &p3);
    // Skipping seq 2 (prev = seq 1, verifying seq 3 directly) MUST fail!
    assert!(
        verify_snapshot_raw(
            &snap3_raw,
            &policy_dev,
            Some(&PrevSnapshotState {
                sequence: 1,
                payload_sha256_hex: v1.payload_sha256_hex.clone(),
            }),
            ts + 30,
        )
        .is_err(),
        "non-contiguous sequence gap 1 -> 3 MUST fail"
    );
    // Verifying full contiguous chain [snap1, snap2, snap3] MUST pass!
    let chain = verify_snapshot_chain(
        &[&snap1_raw, &snap2_raw, &snap3_raw],
        &policy_dev,
        None,
        ts + 30,
    )
    .unwrap();
    assert_eq!(chain.len(), 3);

    // 7. O-08: Reject future timestamp (> now_utc + 60)
    assert!(
        verify_snapshot_raw(&snap1_raw, &policy_dev, None, ts - 61).is_err(),
        "timestamp > now_utc + 60 MUST fail"
    );
    assert!(verify_snapshot_raw(&snap1_raw, &policy_dev, None, ts - 60).is_ok());

    // 8. O-08: Reject integers outside [-(2^53 - 1), 2^53 - 1] and duplicate JSON keys!
    assert!(parse_integer_json(&format!("{{\"n\":{}}}", MAX_SAFE_INT)).is_ok());
    assert!(parse_integer_json(&format!("{{\"n\":{}}}", MIN_SAFE_INT)).is_ok());
    assert!(parse_integer_json(&format!("{{\"n\":{}}}", MAX_SAFE_INT + 1)).is_err());
    assert!(parse_integer_json(&format!("{{\"n\":{}}}", MIN_SAFE_INT - 1)).is_err());
    assert!(parse_integer_json(r#"{"a":1,"a":2}"#).is_err());
    assert!(parse_integer_json(r#"{"nested":{"x":1,"x":2}}"#).is_err());
    assert!(parse_integer_json(r#"{"a": 1.0}"#).is_err());
    assert!(parse_integer_json(r#"{"a": 1e5}"#).is_err());

    // 9. O-08: Compiled-in pinned prod policy fails closed until Phase 5 pins real key!
    let pinned_prod = VerificationPolicy::pinned(OracleEnv::Prod);
    assert!(verify_snapshot_raw(&snap1_raw, &pinned_prod, None, ts + 30).is_err());
}

#[test]
fn t3_1_closed_program_data_sol_usd_commit_multi_escrow_and_redaction() {
    use parnote_oracle_verify::{
        engine::{AdapterRuntimeStatus, ProgramDataLeg, evaluate_adapter_leg_outcomes},
        replay::{BoundedCachedRpc, fetch_adapter_program_data_leg},
        solana_tx::{host_key, redact_rpc_url},
    };
    use std::cell::Cell;

    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let genesis = DEVNET_GENESIS_HASH;
    let adapter_pid = "29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2";
    let alice_auth = bs58::encode([0xA1u8; 32]).into_string();
    let bob_auth = bs58::encode([0xB2u8; 32]).into_string();
    let elf = b"parnote-escrow-50bps-audited-elf";

    let adapter = CuratedAdapter {
        adapter_id: "parnote-escrow-50bps".into(),
        program_id: adapter_pid.into(),
        deployer_fee_bps: 50,
        upgrade_authority: None,
        elf_sha256: hex::encode(Sha256::digest(elf)),
        elf_len: elf.len(),
        pinned_deploy_slot: 1_000,
        tier: AdapterTier::Established,
    };
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![adapter.clone()],
    };
    let policy_dev = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: genesis.into(),
    };

    // 1. Closed ProgramData on both RPCs -> deterministic QUARANTINED (not UNVERIFIED) and replays!
    let pdata_pda = program_data_pda_b58(adapter_pid).unwrap();
    let mut closed_accounts = BTreeMap::new();
    closed_accounts.insert(
        adapter_pid.to_string(),
        (
            BPF_LOADER_UPGRADEABLE_ID.to_string(),
            encode_program_account(&pdata_pda).unwrap(),
        ),
    );
    // Intentionally omit `pdata_pda` to simulate closed ProgramData!
    let bh = "BlockhashFinalized25000011111111111111111111";
    let blockhashes = BTreeMap::from([(250_000u64, bh.to_string())]);
    let rpc_closed_1 = MockStandardRpc {
        url: "https://rpc1.alpha.example/v1?api-key=SECRET_KEY_ONE".into(),
        genesis: genesis.into(),
        blockhashes: blockhashes.clone(),
        accounts: closed_accounts.clone(),
        sigs_by_addr: BTreeMap::new(),
        txs_by_sig: BTreeMap::new(),
    };
    let rpc_closed_2 = MockStandardRpc {
        url: "https://rpc2.beta.example/v1?api-key=SECRET_KEY_TWO".into(),
        genesis: genesis.into(),
        blockhashes: blockhashes.clone(),
        accounts: closed_accounts,
        sigs_by_addr: BTreeMap::new(),
        txs_by_sig: BTreeMap::new(),
    };
    let leg1 = fetch_adapter_program_data_leg(&rpc_closed_1, adapter_pid).unwrap();
    let leg2 = fetch_adapter_program_data_leg(&rpc_closed_2, adapter_pid).unwrap();
    assert!(matches!(leg1, ProgramDataLeg::Invalid(_)));
    let h_closed = evaluate_adapter_leg_outcomes(&adapter, &[leg1, leg2], Some(240_000), 250_000);
    assert_eq!(h_closed.status, AdapterRuntimeStatus::Quarantined);
    assert_eq!(h_closed.quarantine_since_slot, Some(240_001));
    assert!(h_closed.newly_quarantined);

    // 2. Commit ALL SolUsdInput fields (sol_usd_at_last_swap_e8, max_feed_age_s,
    //    trade_time_sol_usd_by_slot) so ReplayContext::default() replays byte-for-byte!
    let obs_pd = ObservedProgramData {
        deploy_slot: 1_000,
        upgrade_authority: None,
        elf_with_slack: elf.to_vec(),
    };
    let mut open_accounts = BTreeMap::new();
    open_accounts.insert(
        adapter_pid.to_string(),
        (
            BPF_LOADER_UPGRADEABLE_ID.to_string(),
            encode_program_account(&pdata_pda).unwrap(),
        ),
    );
    open_accounts.insert(
        pdata_pda,
        (
            BPF_LOADER_UPGRADEABLE_ID.to_string(),
            encode_program_data_account(&obs_pd).unwrap(),
        ),
    );
    let (_pda, fixtures) = build_raw_solana_swap_fixtures(
        adapter_pid,
        &alice_auth,
        &bob_auth,
        200_000,
        200_300,
        2 * LAMPORTS_PER_SOL,
        100_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        7,
    );
    let reg_map = BTreeMap::from([(adapter_pid.to_string(), 50u16)]);
    let mut parsed_txs = Vec::new();
    let mut sigs = Vec::new();
    let mut txs_by_sig = BTreeMap::new();
    for (si, raw_tx) in fixtures {
        parsed_txs.push(parse_raw_solana_tx_json(&raw_tx, &reg_map).unwrap());
        txs_by_sig.insert(si.signature.clone(), raw_tx);
        sigs.push(si);
    }
    let indexed = index_window(
        &parsed_txs,
        &reg_map,
        &BTreeMap::new(),
        200_000,
        250_000,
        500_000_000,
    );
    let health_map = BTreeMap::from([(
        adapter_pid.to_string(),
        evaluate_adapter_legs(&adapter, &[obs_pd.clone(), obs_pd], None, 250_000),
    )]);
    let avg_7d = BTreeMap::from([(adapter_pid.to_string(), 10 * LAMPORTS_PER_SOL)]);
    let ts = 1_800_000_000i64;
    let payload_full_sol = build_snapshot_payload(&SnapshotBuildInput {
        env: OracleEnv::Dev,
        cluster_genesis_hash: genesis,
        finalized_slot: 250_000,
        finalized_blockhash: bh,
        window_start_slot: 200_000,
        timestamp: ts,
        ttl_s: 240,
        sequence: 1,
        prev_snapshot_sha256: GENESIS_PREV_SNAPSHOT_SHA256,
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        adapter_health: &health_map,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &["ZPH".into()],
        ever_observed_assets: &BTreeSet::from(["ZPH".into()]),
        indexed: &indexed,
        sol_usd: &SolUsdInput {
            feeds: vec![
                SolUsdSample {
                    source: "coinbase".into(),
                    price_e8: 16_000_000_000,
                    timestamp: ts - 5,
                },
                SolUsdSample {
                    source: "kraken".into(),
                    price_e8: 16_010_000_000,
                    timestamp: ts - 4,
                },
                SolUsdSample {
                    source: "pyth".into(),
                    price_e8: 15_995_000_000,
                    timestamp: ts - 2,
                },
            ],
            pyth_cluster: "devnet".into(),
            pyth_price_e8: Some(15_995_000_000),
            pyth_slot: Some(249_990),
            sol_usd_at_last_swap_e8: Some(14_000_000_000),
            max_feed_age_s: 30,
            trade_time_sol_usd_by_slot: BTreeMap::from([(200_300u64, 15_500_000_000u64)]),
        },
    })
    .unwrap();
    assert_eq!(
        payload_full_sol["sol_usd"]["sol_usd_at_last_swap_e8"],
        json!("14000000000")
    );
    assert_eq!(payload_full_sol["sol_usd"]["max_feed_age_s"], json!(30));
    assert_eq!(
        payload_full_sol["sol_usd"]["trade_time_sol_usd_by_slot"]["200300"],
        json!("15500000000")
    );

    let raw_snap = sign_payload_envelope(
        &dev_root,
        &del_sk,
        OracleEnv::Dev,
        genesis,
        ts,
        &payload_full_sol,
    );
    let verified = verify_snapshot_raw(&raw_snap, &policy_dev, None, ts + 10).unwrap();
    let sigs_by_addr = BTreeMap::from([(adapter_pid.to_string(), sigs)]);
    let rpc_ok_1 = MockStandardRpc {
        url: "https://rpc1.alpha.example/v1?api-key=SECRET_KEY_ONE".into(),
        genesis: genesis.into(),
        blockhashes: blockhashes.clone(),
        accounts: open_accounts.clone(),
        sigs_by_addr: sigs_by_addr.clone(),
        txs_by_sig: txs_by_sig.clone(),
    };
    let rpc_ok_2 = MockStandardRpc {
        url: "https://rpc2.beta.example/v1?api-key=SECRET_KEY_TWO".into(),
        genesis: genesis.into(),
        blockhashes: blockhashes.clone(),
        accounts: open_accounts.clone(),
        sigs_by_addr: sigs_by_addr.clone(),
        txs_by_sig: txs_by_sig.clone(),
    };
    let rep = replay_verify_snapshot(
        &verified,
        &adapters_file,
        &[&rpc_ok_1, &rpc_ok_2],
        genesis,
        &ReplayContext::default(),
    )
    .expect("committed SolUsdInput fields must replay cleanly with empty ReplayContext");
    assert!(rep.exact_payload_match);

    // 3. Keyed RPC URLs are redacted in error messages!
    assert_eq!(
        redact_rpc_url("https://user:pass@rpc1.alpha.example/v1?api-key=SECRET#bearer=TOK"),
        "https://rpc1.alpha.example/<redacted>"
    );
    let dup_err = replay_verify_snapshot(
        &verified,
        &adapters_file,
        &[&rpc_ok_1, &rpc_ok_1],
        genesis,
        &ReplayContext::default(),
    )
    .unwrap_err();
    assert!(
        !dup_err.contains("SECRET_KEY_ONE"),
        "leaked secret: {dup_err}"
    );
    let bad_genesis_err = replay_verify_snapshot(
        &verified,
        &adapters_file,
        &[&rpc_ok_1, &rpc_ok_2],
        "WrongGenesis1111111111111111111111111111111",
        &ReplayContext::default(),
    )
    .unwrap_err();
    assert!(
        !bad_genesis_err.contains("SECRET_KEY_ONE"),
        "leaked secret: {bad_genesis_err}"
    );
    let bad_url_err = host_key("https://bad host/v1?api-key=SUPERSECRET").unwrap_err();
    assert!(
        !bad_url_err.contains("SUPERSECRET"),
        "leaked secret: {bad_url_err}"
    );

    // 4. Multi-escrow tx still counts in eligible_swap_count without accepting memos!
    let t1 = encode_swap_terms_v3_minimal(
        "zephyr:ZPH",
        &alice_auth,
        &bob_auth,
        LAMPORTS_PER_SOL,
        20_000_000,
        50_000_000_000_000,
        11,
    )
    .unwrap();
    let t2 = encode_swap_terms_v3_minimal(
        "zephyr:ZPH",
        &alice_auth,
        &bob_auth,
        LAMPORTS_PER_SOL,
        20_000_000,
        50_000_000_000_000,
        22,
    )
    .unwrap();
    let d1 = decode_swap_terms_v3(&t1, adapter_pid).unwrap();
    let d2 = decode_swap_terms_v3(&t2, adapter_pid).unwrap();
    let mut open1 = vec![0x00u8];
    open1.extend_from_slice(&t1);
    let mut open2 = vec![0x00u8];
    open2.extend_from_slice(&t2);
    let multi_init_json = json!({
        "slot": 200_000,
        "meta": { "err": null, "innerInstructions": [], "logMessages": [] },
        "transaction": {
            "signatures": ["sigMultiInit"],
            "message": {
                "header": { "numRequiredSignatures": 1, "numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 1 },
                "accountKeys": [alice_auth, d1.expected_state_pda_b58, d2.expected_state_pda_b58, adapter_pid],
                "instructions": [
                    { "programIdIndex": 3, "accounts": [0, 1], "data": bs58::encode(&open1).into_string() },
                    { "programIdIndex": 3, "accounts": [0, 2], "data": bs58::encode(&open2).into_string() },
                ],
            }
        }
    });
    let mut claim_data = vec![0x02u8];
    claim_data.extend_from_slice(&[0x55u8; 32]);
    let memo1 = format!(
        "PNQ1:ZPH:{}:4991055603:5041090935",
        d1.expected_state_pda_b58
    );
    let multi_claim_json = json!({
        "slot": 200_400,
        "meta": { "err": null, "innerInstructions": [], "logMessages": [] },
        "transaction": {
            "signatures": ["sigMultiClaim"],
            "message": {
                "header": { "numRequiredSignatures": 1, "numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 2 },
                "accountKeys": [bob_auth, d1.expected_state_pda_b58, d2.expected_state_pda_b58, adapter_pid, SPL_MEMO_V2_PROGRAM_ID],
                "instructions": [
                    { "programIdIndex": 3, "accounts": [1, 0], "data": bs58::encode(&claim_data).into_string() },
                    { "programIdIndex": 3, "accounts": [2, 0], "data": bs58::encode(&claim_data).into_string() },
                    { "programIdIndex": 4, "accounts": [], "data": bs58::encode(memo1.as_bytes()).into_string() },
                ],
            }
        }
    });
    let multi_txs = vec![
        parse_raw_solana_tx_json(&multi_init_json, &reg_map).unwrap(),
        parse_raw_solana_tx_json(&multi_claim_json, &reg_map).unwrap(),
    ];
    let multi_indexed = index_window(
        &multi_txs,
        &reg_map,
        &BTreeMap::new(),
        200_000,
        250_000,
        500_000_000,
    );
    assert!(
        multi_indexed.bilateral_claims.is_empty(),
        "multi-escrow memos must never be accepted"
    );
    assert_eq!(
        multi_indexed
            .eligible_swaps_by_adapter
            .get(&(adapter_pid.to_string(), "ZPH".to_string())),
        Some(&2),
        "both swaps in multi-escrow txs must count in eligible_swap_count"
    );

    // 5. BoundedCachedRpc deduplicates repeated reads and stays bounded!
    struct CountingRpc<'a> {
        inner: &'a MockStandardRpc,
        tx_calls: Cell<usize>,
    }
    impl StandardSolanaRpc for CountingRpc<'_> {
        fn endpoint_url(&self) -> &str {
            self.inner.endpoint_url()
        }
        fn get_genesis_hash(&self) -> Result<String, String> {
            self.inner.get_genesis_hash()
        }
        fn get_blockhash_at_slot(&self, slot: u64) -> Result<String, String> {
            self.inner.get_blockhash_at_slot(slot)
        }
        fn get_account_info_raw(&self, pk: &str) -> Result<Option<(String, Vec<u8>)>, String> {
            self.inner.get_account_info_raw(pk)
        }
        fn get_signatures_for_address(
            &self,
            a: &str,
            b: Option<&str>,
            l: usize,
        ) -> Result<Vec<RpcSignatureInfo>, String> {
            self.inner.get_signatures_for_address(a, b, l)
        }
        fn get_transaction_raw(&self, sig: &str) -> Result<Option<Value>, String> {
            self.tx_calls.set(self.tx_calls.get() + 1);
            self.inner.get_transaction_raw(sig)
        }
    }
    let counting = CountingRpc {
        inner: &rpc_ok_1,
        tx_calls: Cell::new(0),
    };
    let cached = BoundedCachedRpc::new(&counting, 2);
    let _ = cached.get_transaction_raw("sigInit7").unwrap();
    let _ = cached.get_transaction_raw("sigInit7").unwrap();
    assert_eq!(counting.tx_calls.get(), 1, "cached tx should hit cache");
    let _ = cached.get_transaction_raw("sigSetReady7").unwrap();
    let _ = cached.get_transaction_raw("sigClaim7").unwrap();
    // Cap = 2 evicted sigInit7, so re-querying it fetches again (proving bounded eviction).
    let _ = cached.get_transaction_raw("sigInit7").unwrap();
    assert_eq!(counting.tx_calls.get(), 4);
}

/// `SwapTermsV3` is 308 bytes with the opaque `integrator_id` at offset 304:
/// the decoder exposes it, a different value derives a different `terms_hash`
/// and `EscrowState` PDA, and the 304-byte pre-v2.3 encoding is rejected.
#[test]
fn swap_terms_v3_integrator_id_is_decoded_and_bound() {
    let adapter_pid = "29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2";
    let alice = bs58::encode([0xa1u8; 32]).into_string();
    let bob = bs58::encode([0xb0u8; 32]).into_string();
    let base = encode_swap_terms_v3_minimal(
        "zephyr:ZPH",
        &alice,
        &bob,
        1_000_000_000,
        0,
        5_000_000_000_000,
        7,
    )
    .unwrap();
    assert_eq!(base.len(), 308);
    let d0 = decode_swap_terms_v3(&base, adapter_pid).unwrap();
    assert_eq!(d0.integrator_id, 0);
    let mut tagged = base;
    tagged[304..308].copy_from_slice(&0x8001_e240u32.to_le_bytes());
    let d1 = decode_swap_terms_v3(&tagged, adapter_pid).unwrap();
    assert_eq!(d1.integrator_id, 0x8001_e240);
    assert_ne!(d1.terms_hash, d0.terms_hash);
    assert_ne!(d1.expected_state_pda_b58, d0.expected_state_pda_b58);
    assert_eq!(
        (d1.payout_amount, d1.target_amount),
        (d0.payout_amount, d0.target_amount)
    );
    assert!(
        decode_swap_terms_v3(&base[..304], adapter_pid).is_err(),
        "pre-v2.3 304-byte terms"
    );
}
