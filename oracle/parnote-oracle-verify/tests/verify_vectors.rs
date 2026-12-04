// SPDX-License-Identifier: MIT OR Apache-2.0
//! Golden vector parity (`spec/vectors/oracle_memo_v1.json`), deterministic
//! malformed-memo fuzz smoke, and `OR-04` signature/chain/replay negative matrix.

use ed25519_dalek::{Signer, SigningKey};
use parnote_oracle_verify::{
    claims::{ClaimRecord, compute_claims_root_sha256},
    jcs::{canonical_json, parse_integer_json},
    memo::{
        ParsedPnq1Memo, next_tick, prev_tick, realized_price_e8, snap_ask, snap_bid, tick_grid,
    },
    replay::{FinalizedReplayRpc, replay_verify_snapshot},
    snapshot::{
        GENESIS_PREV_SNAPSHOT_SHA256, OracleEnv, PrevSnapshotState, VerificationPolicy,
        delegation_preimage, snapshot_preimage, verify_snapshot_raw,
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

    // 4. Negative cross-checks (valid PNQ1 syntax failing SwapTermsV3 cross-check)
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

    // 5. Negative memo wire corpus (raw_hex -> MUST fail parsing!)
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

struct MockReplayRpc {
    id: String,
    genesis: String,
    claims: Vec<ClaimRecord>,
}

impl FinalizedReplayRpc for MockReplayRpc {
    fn endpoint_id(&self) -> &str {
        &self.id
    }
    fn fetch_finalized_claims(&self, _: u64, _: u64) -> Result<Vec<ClaimRecord>, String> {
        Ok(self.claims.clone())
    }
    fn fetch_genesis_hash(&self) -> Result<String, String> {
        Ok(self.genesis.clone())
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_test_snapshot(
    root_sk: &SigningKey,
    del_sk: &SigningKey,
    env: OracleEnv,
    genesis: &str,
    seq: u64,
    ts: i64,
    ttl: i64,
    prev_sha: &str,
    claims_root: &str,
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
    let payload = json!({
        "assets": [],
        "claims_root_sha256": claims_root,
        "cluster_genesis_hash": genesis,
        "cross_rates": [],
        "domain": "parnote-oracle-v1",
        "env": env.as_str(),
        "expires_at": ts + ttl,
        "finalized_blockhash": "11111111111111111111111111111111",
        "finalized_slot": 250_000,
        "min_payout_lamports": "500000000",
        "prev_snapshot_sha256": prev_sha,
        "registry_sha256": "11".repeat(32),
        "sequence": seq,
        "sol_usd": { "feeds_used": [], "price_e8": null, "pyth_cluster": "devnet", "pyth_price_e8": null, "pyth_slot": null, "status": "STALE" },
        "timestamp": ts,
        "version": 1,
        "window_start_slot": 200_000,
    });
    let (_, preimage) = snapshot_preimage(&payload).unwrap();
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

#[test]
fn or_04_two_rpc_replay_and_full_negative_matrix() {
    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let genesis = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

    let policy_dev = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: genesis.into(),
    };
    let policy_prod = VerificationPolicy {
        env: OracleEnv::Prod,
        ..policy_dev.clone()
    };

    let claims = vec![ClaimRecord {
        claim_slot: 210_000,
        init_slot: 209_500,
        adapter_program_id_b58: "11111111111111111111111111111111".into(),
        state_pda_b58: "5TeWSsjg2gbxCyWVniXeCmwM7UtHTCK7svzJr5xYJzHf".into(),
        asset: "ZPH".into(),
        payout_lamports: 1_000_000_000,
        target_amount: 50_000_000_000_000,
        bid_e8: 4_991_055_603,
        ask_e8: 5_041_090_935,
    }];
    let claims_root = compute_claims_root_sha256(&claims);

    // 1. Valid seq 1 + valid seq 2 chained + 2-RPC replay byte-for-byte match
    let snap1_raw = sign_test_snapshot(
        &dev_root,
        &del_sk,
        OracleEnv::Dev,
        genesis,
        1,
        1_800_000_000,
        240,
        GENESIS_PREV_SNAPSHOT_SHA256,
        &claims_root,
    );
    let v1 = verify_snapshot_raw(&snap1_raw, &policy_dev, None, 1_800_000_060).unwrap();
    let rpc1 = MockReplayRpc {
        id: "rpc1".into(),
        genesis: genesis.into(),
        claims: claims.clone(),
    };
    let rpc2 = MockReplayRpc {
        id: "rpc2".into(),
        genesis: genesis.into(),
        claims: claims.clone(),
    };
    let rep = replay_verify_snapshot(&v1, &[&rpc1, &rpc2], genesis).unwrap();
    assert!(rep.exact_match);
    assert_eq!(rep.recomputed_claims_root_sha256, claims_root);

    let prev1 = PrevSnapshotState {
        sequence: v1.sequence,
        payload_sha256_hex: v1.payload_sha256_hex.clone(),
    };
    let snap2_raw = sign_test_snapshot(
        &dev_root,
        &del_sk,
        OracleEnv::Dev,
        genesis,
        2,
        1_800_000_120,
        240,
        &v1.payload_sha256_hex,
        &claims_root,
    );
    let v2 = verify_snapshot_raw(&snap2_raw, &policy_dev, Some(&prev1), 1_800_000_180).unwrap();
    assert_eq!(v2.sequence, 2);

    // 2. Tamper payload -> fails closed
    let tampered = snap1_raw.replace("250000", "250001");
    assert!(verify_snapshot_raw(&tampered, &policy_dev, None, 1_800_000_060).is_err());

    // 3. Expired snapshot -> fails closed
    assert!(verify_snapshot_raw(&snap1_raw, &policy_dev, None, 1_800_000_240).is_err());

    // 4. TTL outside 180..=300 (e.g. 60s or 600s) -> fails closed
    let short_ttl = sign_test_snapshot(
        &dev_root,
        &del_sk,
        OracleEnv::Dev,
        genesis,
        1,
        1_800_000_000,
        60,
        GENESIS_PREV_SNAPSHOT_SHA256,
        &claims_root,
    );
    assert!(verify_snapshot_raw(&short_ttl, &policy_dev, None, 1_800_000_010).is_err());

    // 5. Sequence regression -> fails closed
    assert!(verify_snapshot_raw(&snap1_raw, &policy_dev, Some(&prev1), 1_800_000_060).is_err());

    // 6. Broken prev_snapshot_sha256 hash chain -> fails closed
    let broken_chain = sign_test_snapshot(
        &dev_root,
        &del_sk,
        OracleEnv::Dev,
        genesis,
        2,
        1_800_000_120,
        240,
        &"ff".repeat(32),
        &claims_root,
    );
    assert!(verify_snapshot_raw(&broken_chain, &policy_dev, Some(&prev1), 1_800_000_180).is_err());

    // 7. Dev/prod root mix-up -> fails closed
    assert!(verify_snapshot_raw(&snap1_raw, &policy_prod, None, 1_800_000_060).is_err());

    // 8. Float literal in JSON -> fails closed
    assert!(parse_integer_json(r#"{"a": 1.0}"#).is_err());
    assert!(parse_integer_json(r#"{"a": 1e5}"#).is_err());

    // 9. Divergent 2-RPC claims -> fails closed
    let rpc_bad = MockReplayRpc {
        id: "rpc_bad".into(),
        genesis: genesis.into(),
        claims: Vec::new(),
    };
    assert!(replay_verify_snapshot(&v1, &[&rpc1, &rpc_bad], genesis).is_err());
    // Single RPC -> fails closed
    assert!(replay_verify_snapshot(&v1, &[&rpc1], genesis).is_err());
}
