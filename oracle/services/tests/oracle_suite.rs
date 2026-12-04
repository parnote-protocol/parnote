// SPDX-License-Identifier: AGPL-3.0-or-later
//! Comprehensive Oracle test suite covering `OR-02`, `OR-03`, `OR-04`,
//! anti-wash 2-tier capping, cross-adapter fee scaling / `INFORMATIONAL` /
//! `PROBATION` cap, `UNINITIALIZED` & `STALE` null prices, `SOL_DRIFT`,
//! isolated `oracle-signer`, and keyless read-only `oracle-api`.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, RwLock},
};

use ed25519_dalek::SigningKey;
use parnote_oracle_services::{
    adapters::{
        AdapterMonitor, AdapterRuntimeStatus, AdapterTier, CuratedAdapter, CuratedAdaptersFile,
        ObservedProgramData,
    },
    aggregator::{
        LAMPORTS_PER_SOL, SnapshotBuildInput, SolUsdInput, SolUsdSample, build_snapshot_payload,
    },
    api::{OracleApiServer, SnapshotStore},
    indexer::{
        COMPUTE_BUDGET_PROGRAM_ID, EscrowTxEvent, FinalizedTx, IndexedSwapTerms,
        IndexerRejectReason, TopLevelInstruction, extract_transaction, index_window,
    },
    signer::{IsolatedOracleSigner, issue_delegation_certificate},
};
use parnote_oracle_verify::{
    claims::ClaimRecord,
    memo::{ParsedPnq1Memo, SPL_MEMO_V2_PROGRAM_ID},
    replay::{FinalizedReplayRpc, replay_verify_snapshot},
    snapshot::{
        GENESIS_PREV_SNAPSHOT_SHA256, OracleEnv, PrevSnapshotState, VerificationPolicy,
        verify_snapshot_raw,
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ESC_50: &str = "29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2";
const ESC_0: &str = "39d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV3";
const ESC_PROB: &str = "49d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV4";
const PDA_1: &str = "5TeWSsjg2gbxCyWVniXeCmwM7UtHTCK7svzJr5xYJzHf";
const PDA_2: &str = "4wBqpZM9xaSheZzJSMawUKKwhdpChKbZ5eu5ky4Vigw";
const GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

fn cb_ix() -> TopLevelInstruction {
    TopLevelInstruction {
        program_id: COMPUTE_BUDGET_PROGRAM_ID.into(),
        accounts: vec![],
        data: vec![2, 0, 0, 0],
    }
}

fn memo_ix(data: &[u8], accounts: Vec<String>) -> TopLevelInstruction {
    TopLevelInstruction {
        program_id: SPL_MEMO_V2_PROGRAM_ID.into(),
        accounts,
        data: data.to_vec(),
    }
}

fn escrow_ix(program_id: &str) -> TopLevelInstruction {
    TopLevelInstruction {
        program_id: program_id.into(),
        accounts: vec![PDA_1.into()],
        data: vec![0x02],
    }
}

#[allow(clippy::too_many_arguments)]
fn make_bilateral_swap_txs(
    adapter_pid: &str,
    pda: &str,
    init_slot: u64,
    claim_slot: u64,
    payout: u64,
    target: u64,
    bid_e8: u64,
    ask_e8: u64,
    sr_memo: bool,
    cl_memo: bool,
) -> Vec<FinalizedTx> {
    let memo_str = format!("PNQ1:ZPH:{pda}:{bid_e8}:{ask_e8}");
    let init_tx = FinalizedTx {
        slot: init_slot,
        signature: format!("init-{pda}-{init_slot}"),
        meta_err: None,
        instructions: vec![cb_ix(), escrow_ix(adapter_pid)],
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            adapter_pid.into(),
            1,
            EscrowTxEvent::Init {
                terms: IndexedSwapTerms {
                    asset_chain_tag: "zephyr:ZPH".into(),
                    state_pda_b58: pda.into(),
                    payout_amount: payout,
                    target_amount: target,
                },
            },
        )),
    };

    let mut sr_ixs = vec![cb_ix(), escrow_ix(adapter_pid)];
    if sr_memo {
        sr_ixs.push(memo_ix(memo_str.as_bytes(), vec![]));
    }
    let sr_tx = FinalizedTx {
        slot: init_slot + 50,
        signature: format!("sr-{pda}-{init_slot}"),
        meta_err: None,
        instructions: sr_ixs,
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            adapter_pid.into(),
            1,
            EscrowTxEvent::SetReady {
                state_pda_b58: pda.into(),
            },
        )),
    };

    let mut cl_ixs = vec![cb_ix(), escrow_ix(adapter_pid)];
    if cl_memo {
        cl_ixs.push(memo_ix(memo_str.as_bytes(), vec![]));
    }
    let cl_tx = FinalizedTx {
        slot: claim_slot,
        signature: format!("cl-{pda}-{claim_slot}"),
        meta_err: None,
        instructions: cl_ixs,
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            adapter_pid.into(),
            1,
            EscrowTxEvent::Claim {
                state_pda_b58: pda.into(),
            },
        )),
    };

    vec![init_tx, sr_tx, cl_tx]
}

#[test]
fn or_02_strict_indexer_rejection_corpus_and_fuzz_smoke() {
    let mut adapters = BTreeMap::new();
    adapters.insert(ESC_50.to_string(), 50u16);

    let good_memo = format!("PNQ1:ZPH:{PDA_1}:4991055603:5041090935");

    // 1. meta.err != null -> MetaError
    let err_tx = FinalizedTx {
        slot: 200_500,
        signature: "bad-err".into(),
        meta_err: Some("InstructionError(0, Custom(1))".into()),
        instructions: vec![
            cb_ix(),
            escrow_ix(ESC_50),
            memo_ix(good_memo.as_bytes(), vec![]),
        ],
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            ESC_50.into(),
            1,
            EscrowTxEvent::Claim {
                state_pda_b58: PDA_1.into(),
            },
        )),
    };
    assert_eq!(
        extract_transaction(&err_tx, &adapters),
        Err(IndexerRejectReason::MetaError)
    );

    // 2. Memo at i+2 (non-adjacent) -> MemoWrongPosition
    let gap_tx = FinalizedTx {
        slot: 200_500,
        signature: "bad-pos".into(),
        meta_err: None,
        instructions: vec![
            cb_ix(),
            escrow_ix(ESC_50),
            cb_ix(),
            memo_ix(good_memo.as_bytes(), vec![]),
        ],
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            ESC_50.into(),
            1,
            EscrowTxEvent::Claim {
                state_pda_b58: PDA_1.into(),
            },
        )),
    };
    assert_eq!(
        extract_transaction(&gap_tx, &adapters),
        Err(IndexerRejectReason::MemoWrongPosition)
    );

    // 3. Non-zero accounts on Memo v2 -> NonZeroMemoAccounts
    let acc_tx = FinalizedTx {
        slot: 200_500,
        signature: "bad-acc".into(),
        meta_err: None,
        instructions: vec![
            cb_ix(),
            escrow_ix(ESC_50),
            memo_ix(good_memo.as_bytes(), vec![PDA_2.into()]),
        ],
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            ESC_50.into(),
            1,
            EscrowTxEvent::Claim {
                state_pda_b58: PDA_1.into(),
            },
        )),
    };
    assert_eq!(
        extract_transaction(&acc_tx, &adapters),
        Err(IndexerRejectReason::NonZeroMemoAccounts)
    );

    // 4. Multi-escrow in one tx -> MultipleEscrowInstructions
    let multi_esc = FinalizedTx {
        slot: 200_500,
        signature: "bad-multi-esc".into(),
        meta_err: None,
        instructions: vec![
            escrow_ix(ESC_50),
            memo_ix(good_memo.as_bytes(), vec![]),
            escrow_ix(ESC_50),
        ],
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            ESC_50.into(),
            0,
            EscrowTxEvent::Claim {
                state_pda_b58: PDA_1.into(),
            },
        )),
    };
    assert_eq!(
        extract_transaction(&multi_esc, &adapters),
        Err(IndexerRejectReason::MultipleEscrowInstructions)
    );

    // 5. Multi-memo in one tx -> MultipleMemoInstructions
    let multi_memo = FinalizedTx {
        slot: 200_500,
        signature: "bad-multi-memo".into(),
        meta_err: None,
        instructions: vec![
            escrow_ix(ESC_50),
            memo_ix(good_memo.as_bytes(), vec![]),
            memo_ix(good_memo.as_bytes(), vec![]),
        ],
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            ESC_50.into(),
            0,
            EscrowTxEvent::Claim {
                state_pda_b58: PDA_1.into(),
            },
        )),
    };
    assert_eq!(
        extract_transaction(&multi_memo, &adapters),
        Err(IndexerRejectReason::MultipleMemoInstructions)
    );

    // 6. In-tx Jito tip (SystemProgram transfer auxiliary ix) -> ForbiddenAuxiliaryInstruction
    let jito_tx = FinalizedTx {
        slot: 200_500,
        signature: "bad-jito".into(),
        meta_err: None,
        instructions: vec![
            cb_ix(),
            escrow_ix(ESC_50),
            memo_ix(good_memo.as_bytes(), vec![]),
            TopLevelInstruction {
                program_id: "11111111111111111111111111111111".into(),
                accounts: vec![PDA_1.into(), PDA_2.into()],
                data: vec![2, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0],
            },
        ],
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            ESC_50.into(),
            1,
            EscrowTxEvent::Claim {
                state_pda_b58: PDA_1.into(),
            },
        )),
    };
    assert_eq!(
        extract_transaction(&jito_tx, &adapters),
        Err(IndexerRejectReason::ForbiddenAuxiliaryInstruction)
    );

    // 7. Memo ONLY in inner CPI or logMessages MUST be completely ignored (memo == None)!
    let cpi_log_tx = FinalizedTx {
        slot: 200_500,
        signature: "cpi-and-logs".into(),
        meta_err: None,
        instructions: vec![cb_ix(), escrow_ix(ESC_50)],
        inner_instructions: vec![memo_ix(good_memo.as_bytes(), vec![])],
        log_messages: vec![format!(
            "Program log: Memo (len {}): \"{good_memo}\"",
            good_memo.len()
        )],
        decoded_escrow: Some((
            ESC_50.into(),
            1,
            EscrowTxEvent::Claim {
                state_pda_b58: PDA_1.into(),
            },
        )),
    };
    let ex = extract_transaction(&cpi_log_tx, &adapters).unwrap();
    assert!(
        ex.memo.is_none(),
        "inner CPI and logMessages memos MUST NEVER be trusted"
    );

    // 8. Memo on forbidden escrow ix (e.g., Refund / CancelMutual / Init) -> MemoOnForbiddenEscrowIx
    let bad_ix_tx = FinalizedTx {
        slot: 200_500,
        signature: "bad-escrow-kind".into(),
        meta_err: None,
        instructions: vec![
            cb_ix(),
            escrow_ix(ESC_50),
            memo_ix(good_memo.as_bytes(), vec![]),
        ],
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            ESC_50.into(),
            1,
            EscrowTxEvent::Other {
                state_pda_b58: PDA_1.into(),
            },
        )),
    };
    assert_eq!(
        extract_transaction(&bad_ix_tx, &adapters),
        Err(IndexerRejectReason::MemoOnForbiddenEscrowIx)
    );

    // 9. SwapTermsV3 realized-ratio out-of-band and wrong STATE_PDA rejected by index_window
    let out_of_band = make_bilateral_swap_txs(
        ESC_50,
        PDA_1,
        200_000,
        200_300,
        LAMPORTS_PER_SOL,
        50_000_000_000_000, // realized ~49.875 ZPH/SOL
        100_000_000,        // memo claims 1.0 ZPH/SOL -> wildly out of band!
        100_000_000,
        true,
        true,
    );
    let idx = index_window(
        &out_of_band,
        &adapters,
        &BTreeMap::new(),
        200_000,
        210_000,
        500_000_000,
    );
    assert!(idx.bilateral_claims.is_empty());
    assert_eq!(
        idx.eligible_swaps_by_adapter[&(ESC_50.into(), "ZPH".into())],
        1
    );

    // 10. Deterministic fuzz smoke on malformed memo inputs (0 panics)
    let mut seed: u64 = 0xCAFE_BABE_1234_5678;
    for i in 0..500 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let len = (i % 100) as usize;
        let data: Vec<u8> = (0..len)
            .map(|j| ((seed >> ((j % 8) * 8)) & 0xFF) as u8)
            .collect();
        let _ = ParsedPnq1Memo::parse(&data);
    }
}

#[test]
fn or_03_flip_flop_upgrade_within_one_cycle_retroactive_quarantine_and_persistence() {
    let elf = b"audited-escrow-ed25519-50bps-v3";
    let elf_sha = hex::encode(Sha256::digest(elf));

    let mut adapter = CuratedAdapter {
        adapter_id: "parnote-escrow-50bps".into(),
        program_id: ESC_50.into(),
        deployer_fee_bps: 50,
        upgrade_authority: Some("AuthPubkey111111111111111111111111111111111".into()),
        elf_sha256: elf_sha.clone(),
        elf_len: elf.len(),
        pinned_deploy_slot: 1_000,
        tier: AdapterTier::Established,
    };

    let mut monitor = AdapterMonitor::new();

    // Cycle 1: clean match -> ACTIVE
    let clean_obs = ObservedProgramData {
        deploy_slot: 1_000,
        upgrade_authority: adapter.upgrade_authority.clone(),
        elf_with_slack: [elf.as_slice(), &[0u8; 16]].concat(),
    };
    let h1 = monitor.evaluate(&adapter, &[clean_obs.clone(), clean_obs.clone()]);
    assert_eq!(h1.status, AdapterRuntimeStatus::Active);

    // Cycle 2: attacker upgrades to malicious ELF at slot 200_400 and restores exact audited ELF at slot 200_450!
    // ELF SHA-256 STILL matches, upgrade_authority STILL matches, ONLY ProgramData.slot bumped (1_000 -> 200_450)!
    let flip_flop_obs = ObservedProgramData {
        deploy_slot: 200_450,
        upgrade_authority: adapter.upgrade_authority.clone(),
        elf_with_slack: [elf.as_slice(), &[0u8; 16]].concat(),
    };
    let h2 = monitor.evaluate(&adapter, &[flip_flop_obs.clone(), flip_flop_obs.clone()]);
    assert_eq!(h2.status, AdapterRuntimeStatus::Quarantined);
    assert_eq!(h2.quarantine_since_slot, Some(200_450));
    assert!(
        h2.quarantine_reason
            .as_deref()
            .unwrap()
            .contains("ProgramData.slot")
    );

    // Cycle 3: stays QUARANTINED persistently even if queried again before oracle-adapters.json updates!
    let h3 = monitor.evaluate(&adapter, &[flip_flop_obs.clone(), flip_flop_obs.clone()]);
    assert_eq!(h3.status, AdapterRuntimeStatus::Quarantined);

    // Retroactive exclusion: swap claimed at slot 200_300 (< 200_450) survives in window,
    // swap claimed at slot 200_600 (>= 200_450) is RETROACTIVELY EXCLUDED!
    let mut reg_map = BTreeMap::new();
    reg_map.insert(ESC_50.to_string(), 50u16);
    let mut cutoffs = BTreeMap::new();
    cutoffs.insert(ESC_50.to_string(), h2.quarantine_since_slot.unwrap());

    let mut txs = make_bilateral_swap_txs(
        ESC_50,
        PDA_1,
        200_000,
        200_300,
        LAMPORTS_PER_SOL,
        50_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        true,
        true,
    );
    txs.extend(make_bilateral_swap_txs(
        ESC_50,
        PDA_2,
        200_460,
        200_650,
        LAMPORTS_PER_SOL,
        50_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        true,
        true,
    ));
    let indexed = index_window(&txs, &reg_map, &cutoffs, 200_000, 210_000, 500_000_000);
    assert_eq!(indexed.bilateral_claims.len(), 1);
    assert_eq!(indexed.bilateral_claims[0].state_pda_b58, PDA_1);

    // And in aggregator, quarantined adapter receives weight_applied_bps == 0!
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![adapter.clone()],
    };
    let mut health_map = BTreeMap::new();
    health_map.insert(ESC_50.to_string(), h2);
    let payload = build_snapshot_payload(&SnapshotBuildInput {
        env: OracleEnv::Dev,
        cluster_genesis_hash: GENESIS,
        finalized_slot: 210_000,
        finalized_blockhash: "11111111111111111111111111111111",
        window_start_slot: 200_000,
        timestamp: 1_800_000_000,
        ttl_s: 240,
        sequence: 1,
        prev_snapshot_sha256: GENESIS_PREV_SNAPSHOT_SHA256,
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        adapter_health: &health_map,
        avg_7d_daily_volume_lamports: &BTreeMap::new(),
        tracked_assets: &["ZPH".into()],
        ever_observed_assets: &BTreeSet::from(["ZPH".into()]),
        indexed: &indexed,
        sol_usd: &SolUsdInput {
            feeds: vec![
                SolUsdSample {
                    source: "coinbase".into(),
                    price_e8: 15_000_000_000,
                    timestamp: 1_799_999_990,
                },
                SolUsdSample {
                    source: "pyth".into(),
                    price_e8: 15_000_000_000,
                    timestamp: 1_799_999_995,
                },
            ],
            pyth_cluster: "devnet".into(),
            pyth_price_e8: Some(15_000_000_000),
            pyth_slot: Some(209_999),
            sol_usd_at_last_swap_e8: Some(15_000_000_000),
            max_feed_age_s: 60,
        },
    })
    .unwrap();
    let src = &payload["assets"][0]["sources"][0];
    assert_eq!(src["status"], json!("QUARANTINED"));
    assert_eq!(src["weight_applied_bps"], json!(0));
    assert_eq!(src["quarantine_since_slot"], json!(200_450));

    // Cycle 4: once oracle-adapters.json explicitly updates pinned_deploy_slot to newly audited 200_450 -> recovers!
    adapter.pinned_deploy_slot = 200_450;
    let h4 = monitor.evaluate(&adapter, &[flip_flop_obs.clone(), flip_flop_obs]);
    assert_eq!(h4.status, AdapterRuntimeStatus::Active);
}

struct MockReplayRpc {
    id: String,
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
        Ok(GENESIS.into())
    }
}

#[test]
fn or_04_end_to_end_pipeline_signer_api_replay_and_status_state_machine() {
    let elf50 = b"escrow-50bps-elf";
    let elf0 = b"escrow-0bps-elf";
    let elf_prob = b"escrow-prob-elf";
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![
            CuratedAdapter {
                adapter_id: "parnote-escrow-50bps".into(),
                program_id: ESC_50.into(),
                deployer_fee_bps: 50,
                upgrade_authority: None,
                elf_sha256: hex::encode(Sha256::digest(elf50)),
                elf_len: elf50.len(),
                pinned_deploy_slot: 1_000,
                tier: AdapterTier::Established,
            },
            CuratedAdapter {
                adapter_id: "community-0bps".into(),
                program_id: ESC_0.into(),
                deployer_fee_bps: 0,
                upgrade_authority: None,
                elf_sha256: hex::encode(Sha256::digest(elf0)),
                elf_len: elf0.len(),
                pinned_deploy_slot: 1_000,
                tier: AdapterTier::Informational,
            },
            CuratedAdapter {
                adapter_id: "probation-25bps".into(),
                program_id: ESC_PROB.into(),
                deployer_fee_bps: 25,
                upgrade_authority: None,
                elf_sha256: hex::encode(Sha256::digest(elf_prob)),
                elf_len: elf_prob.len(),
                pinned_deploy_slot: 1_000,
                tier: AdapterTier::Probation,
            },
        ],
    };

    let mut monitor = AdapterMonitor::new();
    let mut health_map = BTreeMap::new();
    for (ad, elf) in [
        (&adapters_file.adapters[0], elf50.as_slice()),
        (&adapters_file.adapters[1], elf0.as_slice()),
        (&adapters_file.adapters[2], elf_prob.as_slice()),
    ] {
        let obs = ObservedProgramData {
            deploy_slot: 1_000,
            upgrade_authority: None,
            elf_with_slack: elf.to_vec(),
        };
        health_map.insert(
            ad.program_id.clone(),
            monitor.evaluate(ad, &[obs.clone(), obs]),
        );
    }

    let mut reg_map = BTreeMap::new();
    for ad in &adapters_file.adapters {
        reg_map.insert(ad.program_id.clone(), ad.deployer_fee_bps);
    }

    // Populate bilateral swaps on 50bps, 0bps (INFORMATIONAL), and PROBATION (huge vol capped <= 2000 bps)
    let mut txs = make_bilateral_swap_txs(
        ESC_50,
        PDA_1,
        200_000,
        200_300,
        2 * LAMPORTS_PER_SOL,
        100_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        true,
        true,
    );
    txs.extend(make_bilateral_swap_txs(
        ESC_0,
        PDA_2,
        200_050,
        200_350,
        10 * LAMPORTS_PER_SOL,
        500_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        true,
        true,
    ));
    txs.extend(make_bilateral_swap_txs(
        ESC_PROB,
        PDA_1,
        200_100,
        200_400,
        10 * LAMPORTS_PER_SOL,
        500_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        true,
        true,
    ));

    let indexed = index_window(
        &txs,
        &reg_map,
        &BTreeMap::new(),
        200_000,
        210_000,
        500_000_000,
    );
    assert_eq!(indexed.bilateral_claims.len(), 3);

    // Issue two-tier delegation and sign snapshot with isolated oracle-signer
    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let del_pk = bs58::encode(del_sk.verifying_key().to_bytes()).into_string();
    let cert = issue_delegation_certificate(
        &dev_root,
        &del_pk,
        OracleEnv::Dev,
        GENESIS,
        "dev-2026-12",
        1_799_990_000,
        1_800_090_000,
    )
    .unwrap();
    let mut signer =
        IsolatedOracleSigner::new(del_sk, cert, OracleEnv::Dev, GENESIS.into()).unwrap();

    // Include an UNINITIALIZED asset ("XMR") alongside active "ZPH" to verify null prices!
    let payload1 = build_snapshot_payload(&SnapshotBuildInput {
        env: OracleEnv::Dev,
        cluster_genesis_hash: GENESIS,
        finalized_slot: 210_000,
        finalized_blockhash: "11111111111111111111111111111111",
        window_start_slot: 200_000,
        timestamp: 1_800_000_000,
        ttl_s: 240,
        sequence: signer.next_sequence(),
        prev_snapshot_sha256: signer.prev_snapshot_sha256(),
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        adapter_health: &health_map,
        avg_7d_daily_volume_lamports: &BTreeMap::new(),
        tracked_assets: &["ZPH".into(), "XMR".into()],
        ever_observed_assets: &BTreeSet::from(["ZPH".into()]),
        indexed: &indexed,
        sol_usd: &SolUsdInput {
            feeds: vec![
                SolUsdSample {
                    source: "coinbase".into(),
                    price_e8: 15_000_000_000,
                    timestamp: 1_799_999_990,
                },
                SolUsdSample {
                    source: "kraken".into(),
                    price_e8: 15_005_000_000,
                    timestamp: 1_799_999_992,
                },
                SolUsdSample {
                    source: "pyth".into(),
                    price_e8: 14_998_000_000,
                    timestamp: 1_799_999_995,
                },
            ],
            pyth_cluster: "devnet".into(),
            pyth_price_e8: Some(14_998_000_000),
            pyth_slot: Some(209_995),
            sol_usd_at_last_swap_e8: Some(15_000_000_000),
            max_feed_age_s: 60,
        },
    })
    .unwrap();

    // Check asset statuses & cross-adapter weight rules
    let assets = payload1["assets"].as_array().unwrap();
    let xmr = assets.iter().find(|a| a["asset"] == "XMR").unwrap();
    assert_eq!(xmr["status"], json!("UNINITIALIZED"));
    assert!(xmr["spot_sol_e8"].is_null());
    assert!(xmr["ma_24h_sol_e8"].is_null());

    let zph = assets.iter().find(|a| a["asset"] == "ZPH").unwrap();
    assert_eq!(zph["status"], json!("OK"));
    let srcs = zph["sources"].as_array().unwrap();
    let src0 = srcs
        .iter()
        .find(|s| s["adapter_id"] == "community-0bps")
        .unwrap();
    assert_eq!(src0["status"], json!("INFORMATIONAL"));
    assert_eq!(src0["weight_applied_bps"], json!(0));
    let src_prob = srcs
        .iter()
        .find(|s| s["adapter_id"] == "probation-25bps")
        .unwrap();
    assert_eq!(src_prob["status"], json!("PROBATION"));
    assert!(src_prob["weight_applied_bps"].as_u64().unwrap() <= 2_000);
    let src50 = srcs
        .iter()
        .find(|s| s["adapter_id"] == "parnote-escrow-50bps")
        .unwrap();
    assert!(src50["weight_applied_bps"].as_u64().unwrap() >= 8_000);

    let (sha1, signed1) = signer.sign_snapshot(&payload1).unwrap();
    let signed1_str = serde_json::to_string(&signed1).unwrap();

    // Publish to keyless read-only oracle-api & fetch over HTTP with CORS!
    let store = Arc::new(RwLock::new(SnapshotStore::new()));
    store.write().unwrap().publish_signed(1, signed1_str);
    let mut server = OracleApiServer::start("127.0.0.1:0", Arc::clone(&store)).unwrap();
    let base = server.base_url();

    let health_resp: Value = ureq::get(&format!("{base}/health"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(health_resp["keyless"], json!(true));

    let latest_resp = ureq::get(&format!("{base}/latest")).call().unwrap();
    assert_eq!(latest_resp.header("Access-Control-Allow-Origin"), Some("*"));
    let fetched_raw = latest_resp.into_string().unwrap();

    let seq1_raw = ureq::get(&format!("{base}/snapshot/1"))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    assert_eq!(fetched_raw, seq1_raw);

    // Verify with parnote-oracle-verify + 2-RPC deterministic replay!
    let policy = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: GENESIS.into(),
    };
    let verified = verify_snapshot_raw(&fetched_raw, &policy, None, 1_800_000_060).unwrap();
    assert_eq!(verified.payload_sha256_hex, sha1);

    let rpc1 = MockReplayRpc {
        id: "rpc1".into(),
        claims: indexed.bilateral_claims.clone(),
    };
    let rpc2 = MockReplayRpc {
        id: "rpc2".into(),
        claims: indexed.bilateral_claims.clone(),
    };
    let rep = replay_verify_snapshot(&verified, &[&rpc1, &rpc2], GENESIS).unwrap();
    assert!(rep.exact_match);
    assert_eq!(rep.claims_count, 3);

    // Verify STALE emits null prices and chains cleanly as sequence 2!
    let empty_indexed = index_window(
        &[],
        &reg_map,
        &BTreeMap::new(),
        500_000,
        510_000,
        500_000_000,
    );
    let payload2 = build_snapshot_payload(&SnapshotBuildInput {
        env: OracleEnv::Dev,
        cluster_genesis_hash: GENESIS,
        finalized_slot: 510_000,
        finalized_blockhash: "11111111111111111111111111111111",
        window_start_slot: 500_000,
        timestamp: 1_800_000_120,
        ttl_s: 240,
        sequence: signer.next_sequence(),
        prev_snapshot_sha256: signer.prev_snapshot_sha256(),
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        adapter_health: &health_map,
        avg_7d_daily_volume_lamports: &BTreeMap::new(),
        tracked_assets: &["ZPH".into()],
        ever_observed_assets: &BTreeSet::from(["ZPH".into()]),
        indexed: &empty_indexed,
        sol_usd: &SolUsdInput {
            feeds: vec![
                SolUsdSample {
                    source: "coinbase".into(),
                    price_e8: 16_000_000_000,
                    timestamp: 1_800_000_115,
                },
                SolUsdSample {
                    source: "pyth".into(),
                    price_e8: 16_000_000_000,
                    timestamp: 1_800_000_115,
                },
            ],
            pyth_cluster: "devnet".into(),
            pyth_price_e8: Some(16_000_000_000),
            pyth_slot: Some(509_999),
            sol_usd_at_last_swap_e8: Some(15_000_000_000), // > 300 bps SOL drift!
            max_feed_age_s: 60,
        },
    })
    .unwrap();
    assert_eq!(payload2["assets"][0]["status"], json!("STALE"));
    assert!(payload2["assets"][0]["spot_sol_e8"].is_null());
    assert!(payload2["assets"][0]["ma_24h_sol_e8"].is_null());
    assert_eq!(
        payload2["assets"][0]["sol_drift_since_last_swap"],
        json!(true)
    );

    let (_sha2, signed2) = signer.sign_snapshot(&payload2).unwrap();
    let prev1 = PrevSnapshotState {
        sequence: 1,
        payload_sha256_hex: sha1,
    };
    let v2 = verify_snapshot_raw(
        &serde_json::to_string(&signed2).unwrap(),
        &policy,
        Some(&prev1),
        1_800_000_180,
    )
    .unwrap();
    assert_eq!(v2.sequence, 2);

    server.stop();
}
