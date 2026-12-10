// SPDX-License-Identifier: AGPL-3.0-or-later
//! Comprehensive Oracle test suite covering `OR-02`, `OR-03`, `OR-04`, and
//! every R1 audit finding (`O-02`..`O-15`, `M3-P1-02`, `M3-P1-03`, `M3-P1-04`):
//! - Raw Solana JSON `getTransaction` decode + `oracle-collector` end-to-end pipeline + 2-RPC replay
//! - Intra-cycle flip-flop upgrade (`[X, Y)` excluded via `min(observed_slot, clean_slot + 1)`)
//! - Transient `< 2` RPC failure (`UNVERIFIED`, non-sticky) vs disk-persisted `QUARANTINED`
//! - Cohort-level `PROBATION` cap (`<= 2,000 bps` across 6 probation adapters) + `avg_7d == 0` + bucket-capped `vol_24h`
//! - Trade-time `SOL/USD` per swap + `>= 3` distinct fresh sources incl. Pyth + overflow `null`
//! - Memo strictly last ix, malformed-memo denominator accounting, reserved asset gating
//! - Stateful hardened `oracle-signer` (`1 -> 2 -> 3` across restarts + binary test + `0600` + clock skew)
//! - Reloading signature-verifying `oracle-api` (rejects tampered snapshots + `X-Content-Type-Options: nosniff`)
//! - Static UI CSP, static `noindex`/`dev-banner`, `UNVERIFIED` badge, and CLI shell-injection hardening

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use ed25519_dalek::SigningKey;
use parnote_oracle_services::{
    adapters::{
        AdapterMonitor, AdapterRuntimeStatus, AdapterTier, CuratedAdapter, CuratedAdaptersFile,
        ObservedProgramData,
    },
    aggregator::{
        LAMPORTS_PER_SOL, SnapshotBuildInput, SolUsdInput, SolUsdSample, asset_usd_e8,
        build_snapshot_payload, combine_sol_usd,
    },
    api::{OracleApiServer, SnapshotStore},
    collector::{CollectorCycleConfig, ever_observed_from_prev_snapshot, run_collector_cycle},
    indexer::{
        BPF_LOADER_UPGRADEABLE_ID, COMPUTE_BUDGET_PROGRAM_ID, EscrowTxEvent, FinalizedTx,
        IndexedSwapTerms, IndexerRejectReason, TopLevelInstruction, encode_swap_terms_v3_minimal,
        extract_transaction, index_window, index_window_with_assets, zephyr_assets,
    },
    signer::{IsolatedOracleSigner, issue_delegation_certificate, read_delegated_key_file_strict},
};
use parnote_oracle_verify::{
    memo::{ParsedPnq1Memo, SPL_MEMO_V2_PROGRAM_ID, realized_price_e8, snap_ask, snap_bid},
    replay::{ReplayContext, RpcSignatureInfo, StandardSolanaRpc, replay_verify_snapshot},
    snapshot::{GENESIS_PREV_SNAPSHOT_SHA256, OracleEnv, VerificationPolicy, verify_snapshot_raw},
    solana_tx::{ESCROW_STATE_SEED, TERMS_TAG, find_program_address},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ESC_50: &str = "29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2";
const ESC_0: &str = "39d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV3";
const PDA_1: &str = "5TeWSsjg2gbxCyWVniXeCmwM7UtHTCK7svzJr5xYJzHf";
const PDA_2: &str = "4wBqpZM9xaSheZzJSMawUKKwhdpChKbZ5eu5ky4Vigw";
const GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

fn temp_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "parnote_oracle_suite_{prefix}_{}_{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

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

fn sol_usd_3_feeds(price_e8: u64, ts: i64, pyth_slot: u64) -> SolUsdInput {
    SolUsdInput {
        feeds: vec![
            SolUsdSample {
                source: "coinbase".into(),
                price_e8,
                timestamp: ts - 10,
            },
            SolUsdSample {
                source: "kraken".into(),
                price_e8,
                timestamp: ts - 8,
            },
            SolUsdSample {
                source: "pyth".into(),
                price_e8,
                timestamp: ts - 5,
            },
        ],
        pyth_cluster: "devnet".into(),
        pyth_price_e8: Some(price_e8),
        pyth_slot: Some(pyth_slot),
        sol_usd_at_last_swap_e8: Some(price_e8),
        max_feed_age_s: 60,
        trade_time_sol_usd_by_slot: BTreeMap::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_bilateral_swap_txs_with_tag(
    adapter_pid: &str,
    asset_chain_tag: &str,
    asset_token: &str,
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
    let memo_str = format!("PNQ1:{asset_token}:{pda}:{bid_e8}:{ask_e8}");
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
                    asset_chain_tag: asset_chain_tag.into(),
                    state_pda_b58: pda.into(),
                    payout_amount: payout,
                    target_amount: target,
                    alice_refund_auth_b58: None,
                    bob_claim_auth_b58: None,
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
                signer_b58: None,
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
                signer_b58: None,
            },
        )),
    };

    vec![init_tx, sr_tx, cl_tx]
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
    make_bilateral_swap_txs_with_tag(
        adapter_pid,
        "zephyr:ZPH",
        "ZPH",
        pda,
        init_slot,
        claim_slot,
        payout,
        target,
        bid_e8,
        ask_e8,
        sr_memo,
        cl_memo,
    )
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
                signer_b58: None,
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
                signer_b58: None,
            },
        )),
    };
    assert_eq!(
        extract_transaction(&gap_tx, &adapters),
        Err(IndexerRejectReason::MemoWrongPosition)
    );

    // 2b. O-11: Memo NOT strictly the last top-level instruction (trailing ComputeBudget ix) -> MemoWrongPosition!
    let trailing_cb_tx = FinalizedTx {
        slot: 200_500,
        signature: "bad-trailing-cb".into(),
        meta_err: None,
        instructions: vec![
            cb_ix(),
            escrow_ix(ESC_50),
            memo_ix(good_memo.as_bytes(), vec![]),
            cb_ix(),
        ],
        inner_instructions: vec![],
        log_messages: vec![],
        decoded_escrow: Some((
            ESC_50.into(),
            1,
            EscrowTxEvent::Claim {
                state_pda_b58: PDA_1.into(),
                signer_b58: None,
            },
        )),
    };
    assert_eq!(
        extract_transaction(&trailing_cb_tx, &adapters),
        Err(IndexerRejectReason::MemoNotLastInstruction)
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
                signer_b58: None,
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
                signer_b58: None,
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
                signer_b58: None,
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
                signer_b58: None,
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
                signer_b58: None,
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

    // 9. O-11: Claim carrying a malformed PNQ1 memo STILL counts in eligible_swaps denominator
    // for memo_coverage_bps (preventing inflated coverage metrics)!
    let mut bad_memo_swap = make_bilateral_swap_txs(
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
    bad_memo_swap[2].instructions[2] = memo_ix(b"PNQ1:CORRUPTED:GARBAGE", vec![]);
    let idx_bad_memo = index_window(
        &bad_memo_swap,
        &adapters,
        &BTreeMap::new(),
        200_000,
        210_000,
        500_000_000,
    );
    assert!(idx_bad_memo.bilateral_claims.is_empty());
    assert_eq!(
        idx_bad_memo.eligible_swaps_by_adapter[&(ESC_50.into(), "ZPH".into())],
        1,
        "malformed-memo claim MUST still count in eligible_swaps denominator"
    );

    // 10. O-15: Reserved assets (ZSD, XMR) ignored by default unless explicitly enabled!
    let xmr_swap = make_bilateral_swap_txs_with_tag(
        ESC_50,
        "monero:XMR",
        "XMR",
        PDA_2,
        200_000,
        200_300,
        LAMPORTS_PER_SOL,
        50_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        true,
        true,
    );
    let idx_default = index_window(
        &xmr_swap,
        &adapters,
        &BTreeMap::new(),
        200_000,
        210_000,
        500_000_000,
    );
    assert!(
        idx_default.bilateral_claims.is_empty(),
        "reserved asset XMR MUST be gated off by default"
    );
    let idx_enabled = index_window_with_assets(
        &xmr_swap,
        &adapters,
        &BTreeMap::new(),
        200_000,
        210_000,
        500_000_000,
        &BTreeSet::from(["ZPH".into(), "XMR".into()]),
    );
    assert_eq!(idx_enabled.bilateral_claims.len(), 1);

    // 11. Deterministic fuzz smoke on malformed memo inputs (0 panics)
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
fn or_03_o04_o05_intra_cycle_flip_flop_cutoff_and_transient_vs_sticky_quarantine() {
    let dir = temp_dir("monitor");
    let state_path = dir.join("monitor.state.json");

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
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![adapter.clone()],
    };
    let reg_sha1 = adapters_file.registry_sha256().unwrap();

    let mut monitor = AdapterMonitor::open_persistent(state_path.clone()).unwrap();

    // Cycle 1 (finalized_slot = 200_350): clean match -> ACTIVE, clean_slot persisted as 200_350!
    let clean_obs = ObservedProgramData {
        deploy_slot: 1_000,
        upgrade_authority: adapter.upgrade_authority.clone(),
        elf_with_slack: [elf.as_slice(), &[0u8; 16]].concat(),
    };
    let h1 = monitor.evaluate_at(
        &adapter,
        &reg_sha1,
        &[clean_obs.clone(), clean_obs.clone()],
        200_350,
    );
    assert_eq!(h1.status, AdapterRuntimeStatus::Active);
    assert_eq!(h1.last_verified_clean_slot, Some(200_350));

    // O-05: Transient < 2 RPC failure -> UNVERIFIED (weight 0 current cycle ONLY, NOT sticky, NO cutoff)!
    let h_transient = monitor.evaluate_at(
        &adapter,
        &reg_sha1,
        std::slice::from_ref(&clean_obs),
        200_360,
    );
    assert_eq!(h_transient.status, AdapterRuntimeStatus::Unverified);
    assert!(h_transient.quarantine_since_slot.is_none());
    assert!(!h_transient.newly_quarantined);
    // Immediately recovers on next cycle WITHOUT changing oracle-adapters.json!
    let h_rec = monitor.evaluate_at(
        &adapter,
        &reg_sha1,
        &[clean_obs.clone(), clean_obs.clone()],
        200_370,
    );
    assert_eq!(h_rec.status, AdapterRuntimeStatus::Active);
    assert_eq!(h_rec.last_verified_clean_slot, Some(200_370));

    // O-04 / OR-03: Intra-cycle flip-flop upgrade!
    // Attacker upgrades to malicious ELF at slot X = 200_400, executes malicious swap at slot 200_420,
    // and restores exact audited ELF at slot Y = 200_450!
    // Cutoff MUST be min(200_450, last_verified_clean_slot + 1) = min(200_450, 200_371) = 200_371,
    // EXCLUDING swap at 200_420 (which fell inside [X, Y)) while preserving clean swap at 200_300!
    let flip_flop_obs = ObservedProgramData {
        deploy_slot: 200_450,
        upgrade_authority: adapter.upgrade_authority.clone(),
        elf_with_slack: [elf.as_slice(), &[0u8; 16]].concat(),
    };
    let h2 = monitor.evaluate_at(
        &adapter,
        &reg_sha1,
        &[flip_flop_obs.clone(), flip_flop_obs.clone()],
        200_500,
    );
    assert_eq!(h2.status, AdapterRuntimeStatus::Quarantined);
    assert!(h2.newly_quarantined);
    assert_eq!(
        h2.quarantine_since_slot,
        Some(200_371),
        "intra-cycle flip-flop cutoff MUST be min(observed_slot, last_verified_clean_slot + 1)"
    );

    // Verify swap at 200_300 survives while malicious swap at 200_420 (in [X, Y)) is EXCLUDED!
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
        200_200,
        200_420, // Executed on malicious ELF inside [X=200_400, Y=200_450)!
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

    // Verify DIVERGENT raised on transition cycle for affected asset ZPH (while a clean second
    // adapter keeps ZPH active), NOT unrelated asset XMR, and clears back to OK on subsequent cycle!
    let clean_pid = bs58::encode([0x77u8; 32]).into_string();
    let clean_adapter = CuratedAdapter {
        adapter_id: "parnote-escrow-clean".into(),
        program_id: clean_pid.clone(),
        deployer_fee_bps: 50,
        upgrade_authority: None,
        elf_sha256: elf_sha.clone(),
        elf_len: elf.len(),
        pinned_deploy_slot: 1_000,
        tier: AdapterTier::Established,
    };
    let dual_adapters = CuratedAdaptersFile {
        version: 1,
        adapters: vec![adapter.clone(), clean_adapter.clone()],
    };
    let clean_obs_2 = ObservedProgramData {
        deploy_slot: 1_000,
        upgrade_authority: None,
        elf_with_slack: elf.to_vec(),
    };
    let h_clean = monitor.evaluate_at(
        &clean_adapter,
        &dual_adapters.registry_sha256().unwrap(),
        &[clean_obs_2.clone(), clean_obs_2],
        200_500,
    );
    reg_map.insert(clean_pid.clone(), 50u16);
    txs.extend(make_bilateral_swap_txs(
        &clean_pid,
        PDA_1,
        200_050,
        200_350,
        2 * LAMPORTS_PER_SOL,
        100_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        true,
        true,
    ));
    let indexed_dual = index_window(&txs, &reg_map, &cutoffs, 200_000, 210_000, 500_000_000);
    let mut health_map = BTreeMap::new();
    health_map.insert(ESC_50.to_string(), h2);
    health_map.insert(clean_pid.clone(), h_clean.clone());
    let avg_7d = BTreeMap::from([
        (ESC_50.into(), 10 * LAMPORTS_PER_SOL),
        (clean_pid.clone(), 10 * LAMPORTS_PER_SOL),
    ]);
    let payload_transition = build_snapshot_payload(&SnapshotBuildInput {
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
        adapters_file: &dual_adapters,
        adapter_health: &health_map,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &["ZPH".into(), "XMR".into()],
        ever_observed_assets: &BTreeSet::from(["ZPH".into()]),
        indexed: &indexed_dual,
        sol_usd: &sol_usd_3_feeds(15_000_000_000, 1_800_000_000, 209_995),
    })
    .unwrap();
    let assets_arr = payload_transition["assets"].as_array().unwrap();
    let zph = assets_arr.iter().find(|a| a["asset"] == "ZPH").unwrap();
    let xmr = assets_arr.iter().find(|a| a["asset"] == "XMR").unwrap();
    assert_eq!(zph["status"], json!("DIVERGENT"));
    assert_eq!(xmr["status"], json!("UNINITIALIZED"));

    // O-05: Reload AdapterMonitor from disk across restart -> stays QUARANTINED (sticky!) with newly_quarantined == false!
    let mut restarted = AdapterMonitor::open_persistent(state_path).unwrap();
    let h3 = restarted.evaluate_at(
        &adapter,
        &reg_sha1,
        &[flip_flop_obs.clone(), flip_flop_obs.clone()],
        200_600,
    );
    assert_eq!(h3.status, AdapterRuntimeStatus::Quarantined);
    assert!(!h3.newly_quarantined);
    assert_eq!(h3.quarantine_since_slot, Some(200_371));

    // On subsequent cycle (newly_quarantined == false), ZPH is NO LONGER DIVERGENT (returns to OK)!
    let mut health_map_next = BTreeMap::new();
    health_map_next.insert(ESC_50.to_string(), h3);
    health_map_next.insert(clean_pid, h_clean);
    let payload_next = build_snapshot_payload(&SnapshotBuildInput {
        env: OracleEnv::Dev,
        cluster_genesis_hash: GENESIS,
        finalized_slot: 210_000,
        finalized_blockhash: "11111111111111111111111111111111",
        window_start_slot: 200_000,
        timestamp: 1_800_000_000,
        ttl_s: 240,
        sequence: 2,
        prev_snapshot_sha256: GENESIS_PREV_SNAPSHOT_SHA256,
        min_payout_lamports: 500_000_000,
        adapters_file: &dual_adapters,
        adapter_health: &health_map_next,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &["ZPH".into()],
        ever_observed_assets: &BTreeSet::from(["ZPH".into()]),
        indexed: &indexed_dual,
        sol_usd: &sol_usd_3_feeds(15_000_000_000, 1_800_000_000, 209_995),
    })
    .unwrap();
    assert_eq!(payload_next["assets"][0]["status"], json!("OK"));

    // Only when oracle-adapters.json explicitly updates its pin / registry_sha256 does quarantine clear!
    adapter.pinned_deploy_slot = 200_450;
    let updated_adapters = CuratedAdaptersFile {
        version: 1,
        adapters: vec![adapter.clone()],
    };
    let reg_sha2 = updated_adapters.registry_sha256().unwrap();
    let h4 = restarted.evaluate_at(
        &adapter,
        &reg_sha2,
        &[flip_flop_obs.clone(), flip_flop_obs],
        200_700,
    );
    assert_eq!(h4.status, AdapterRuntimeStatus::Active);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn o06_cohort_probation_cap_six_adapters_and_bucket_capped_vol_24h() {
    // 1 established adapter + 6 probation adapters (each with huge volume).
    // Combined weight across ALL 6 probation adapters MUST be <= 2_000 bps TOTAL,
    // and total across all adapters MUST be <= 10_000!
    let elf = b"escrow-v3-elf";
    let elf_sha = hex::encode(Sha256::digest(elf));

    let prob_pids: Vec<String> = (1..=6)
        .map(|i| bs58::encode([0xA0 + i as u8; 32]).into_string())
        .collect();
    let mut adapters = vec![CuratedAdapter {
        adapter_id: "established-main".into(),
        program_id: ESC_50.into(),
        deployer_fee_bps: 50,
        upgrade_authority: None,
        elf_sha256: elf_sha.clone(),
        elf_len: elf.len(),
        pinned_deploy_slot: 1_000,
        tier: AdapterTier::Established,
    }];
    for (idx, pid) in prob_pids.iter().enumerate() {
        adapters.push(CuratedAdapter {
            adapter_id: format!("probation-{}", idx + 1),
            program_id: pid.clone(),
            deployer_fee_bps: 50,
            upgrade_authority: None,
            elf_sha256: elf_sha.clone(),
            elf_len: elf.len(),
            pinned_deploy_slot: 1_000,
            // First 5 explicitly Probation; 6th declared Established with avg_7d == 0 -> MUST force PROBATION!
            tier: if idx == 5 {
                AdapterTier::Established
            } else {
                AdapterTier::Probation
            },
        });
    }
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: adapters.clone(),
    };

    let obs = ObservedProgramData {
        deploy_slot: 1_000,
        upgrade_authority: None,
        elf_with_slack: elf.to_vec(),
    };
    let mut monitor = AdapterMonitor::new();
    let reg_sha = adapters_file.registry_sha256().unwrap();
    let mut health_map = BTreeMap::new();
    let mut reg_map = BTreeMap::new();
    for ad in &adapters {
        health_map.insert(
            ad.program_id.clone(),
            monitor.evaluate_at(ad, &reg_sha, &[obs.clone(), obs.clone()], 250_000),
        );
        reg_map.insert(ad.program_id.clone(), ad.deployer_fee_bps);
    }

    // Main adapter: 2 SOL in 1 bucket.
    // Probation adapters: spam 20 swaps of 15 SOL each (= 300 SOL raw) inside ONE 15-min bucket
    // (capped to 30 SOL bucket-capped vol_24h)!
    let mut txs = make_bilateral_swap_txs(
        ESC_50,
        PDA_1,
        240_000,
        240_300,
        2 * LAMPORTS_PER_SOL,
        100_000_000_000_000,
        4_991_055_603,
        5_041_090_935,
        true,
        true,
    );
    for (i, pid) in prob_pids.iter().enumerate() {
        for j in 0..20u8 {
            let pda = bs58::encode([
                0x40 + i as u8,
                j,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
                7,
            ])
            .into_string();
            txs.extend(make_bilateral_swap_txs(
                pid,
                &pda,
                240_000 + j as u64,
                240_300 + j as u64, // All within ONE 2,250-slot 15-min bucket!
                15 * LAMPORTS_PER_SOL,
                750_000_000_000_000,
                4_991_055_603,
                5_041_090_935,
                true,
                true,
            ));
        }
    }

    let indexed = index_window(
        &txs,
        &reg_map,
        &BTreeMap::new(),
        200_000,
        250_000,
        500_000_000,
    );
    // Main adapter has non-zero 7d average; probation-6 has avg_7d == 0 -> forced PROBATION!
    let mut avg_7d = BTreeMap::new();
    avg_7d.insert(ESC_50.to_string(), 2 * LAMPORTS_PER_SOL);
    for pid in &prob_pids[..5] {
        avg_7d.insert(pid.clone(), 50 * LAMPORTS_PER_SOL);
    }

    let payload = build_snapshot_payload(&SnapshotBuildInput {
        env: OracleEnv::Dev,
        cluster_genesis_hash: GENESIS,
        finalized_slot: 250_000,
        finalized_blockhash: "11111111111111111111111111111111",
        window_start_slot: 200_000,
        timestamp: 1_800_000_000,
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
        sol_usd: &sol_usd_3_feeds(15_000_000_000, 1_800_000_000, 249_995),
    })
    .unwrap();

    let srcs = payload["assets"][0]["sources"].as_array().unwrap();
    let mut total_w = 0u64;
    let mut prob_cohort_w = 0u64;
    for s in srcs {
        let w = s["weight_applied_bps"].as_u64().unwrap();
        total_w += w;
        if s["adapter_id"].as_str().unwrap().starts_with("probation-") {
            assert_eq!(
                s["status"],
                json!("PROBATION"),
                "{} must be PROBATION (including avg_7d==0 adapter)",
                s["adapter_id"]
            );
            prob_cohort_w += w;
        }
    }
    assert!(
        prob_cohort_w <= 2_000,
        "cohort-level PROBATION weight across 6 adapters MUST be <= 2_000 bps, got {prob_cohort_w}"
    );
    assert_eq!(total_w, 10_000);
    let main_w = srcs
        .iter()
        .find(|s| s["adapter_id"] == "established-main")
        .unwrap()["weight_applied_bps"]
        .as_u64()
        .unwrap();
    assert!(main_w >= 8_000);
}

#[test]
fn o09_o10_trade_time_sol_usd_three_distinct_sources_and_overflow_null() {
    // 1. combine_sol_usd deduplicates duplicate source names and requires >= 3 distinct fresh sources incl. Pyth!
    let now = 1_800_000_000;
    let dup_input = SolUsdInput {
        feeds: vec![
            SolUsdSample {
                source: "coinbase".into(),
                price_e8: 15_000_000_000,
                timestamp: now - 5,
            },
            SolUsdSample {
                source: "coinbase".into(),
                price_e8: 15_000_000_000,
                timestamp: now - 4,
            },
            SolUsdSample {
                source: "pyth".into(),
                price_e8: 15_000_000_000,
                timestamp: now - 3,
            },
        ],
        pyth_cluster: "devnet".into(),
        pyth_price_e8: Some(15_000_000_000),
        pyth_slot: Some(209_995),
        sol_usd_at_last_swap_e8: None,
        max_feed_age_s: 60,
        trade_time_sol_usd_by_slot: BTreeMap::new(),
    };
    let (_price_dup, status_dup, block_dup) = combine_sol_usd(&dup_input, now, 210_000);
    assert_eq!(
        status_dup, "DEGRADED",
        "2x duplicate coinbase + 1x pyth = only 2 distinct sources -> MUST NOT be OK"
    );
    assert_eq!(block_dup["feeds_used"].as_array().unwrap().len(), 2);

    // 2. Stale Pyth slot or > 5s future skew MUST NOT reach OK (filtered down to < 3 / missing Pyth)!
    let mut stale_pyth = sol_usd_3_feeds(15_000_000_000, now, 209_995);
    stale_pyth.pyth_slot = Some(100_000); // far behind finalized_slot 210_000
    let (_price_stale_pyth, status_stale_pyth, _) = combine_sol_usd(&stale_pyth, now, 210_000);
    assert_eq!(status_stale_pyth, "DEGRADED");

    let mut future_skew = sol_usd_3_feeds(15_000_000_000, now, 209_995);
    future_skew.feeds[0].timestamp = now + 20; // > 5s future skew
    let (_price_fut, status_fut, _) = combine_sol_usd(&future_skew, now, 210_000);
    assert_eq!(status_fut, "DEGRADED");

    // 2b. 3 distinct fresh sources including fresh Pyth -> OK!
    let valid_3 = sol_usd_3_feeds(15_000_000_000, now, 209_995);
    let (price_ok, status_ok, _) = combine_sol_usd(&valid_3, now, 210_000);
    assert_eq!(price_ok, Some(15_000_000_000));
    assert_eq!(status_ok, "OK");

    // 3. Overflow in asset_usd_e8 returns None (published as null, never truncates via `as u64`)!
    assert_eq!(asset_usd_e8(1, u64::MAX), None);

    // 4. Trade-time SOL/USD per swap diverges cleanly from snapshot-time SOL/USD!
    let elf = b"escrow-50bps-elf";
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![CuratedAdapter {
            adapter_id: "parnote-escrow-50bps".into(),
            program_id: ESC_50.into(),
            deployer_fee_bps: 50,
            upgrade_authority: None,
            elf_sha256: hex::encode(Sha256::digest(elf)),
            elf_len: elf.len(),
            pinned_deploy_slot: 1_000,
            tier: AdapterTier::Established,
        }],
    };
    let mut monitor = AdapterMonitor::new();
    let obs = ObservedProgramData {
        deploy_slot: 1_000,
        upgrade_authority: None,
        elf_with_slack: elf.to_vec(),
    };
    let mut health_map = BTreeMap::new();
    health_map.insert(
        ESC_50.into(),
        monitor.evaluate_at(
            &adapters_file.adapters[0],
            &adapters_file.registry_sha256().unwrap(),
            &[obs.clone(), obs],
            210_000,
        ),
    );
    let mut reg_map = BTreeMap::new();
    reg_map.insert(ESC_50.into(), 50u16);
    let txs = make_bilateral_swap_txs(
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
    let indexed = index_window(
        &txs,
        &reg_map,
        &BTreeMap::new(),
        200_000,
        210_000,
        500_000_000,
    );

    // Snapshot-time SOL/USD = $200, but trade-time SOL/USD at slot 200_300 was $100!
    let mut sol_usd = sol_usd_3_feeds(20_000_000_000, now, 209_995);
    sol_usd
        .trade_time_sol_usd_by_slot
        .insert(200_300, 10_000_000_000);
    let payload = build_snapshot_payload(&SnapshotBuildInput {
        env: OracleEnv::Dev,
        cluster_genesis_hash: GENESIS,
        finalized_slot: 210_000,
        finalized_blockhash: "11111111111111111111111111111111",
        window_start_slot: 200_000,
        timestamp: now,
        ttl_s: 240,
        sequence: 1,
        prev_snapshot_sha256: GENESIS_PREV_SNAPSHOT_SHA256,
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        adapter_health: &health_map,
        avg_7d_daily_volume_lamports: &BTreeMap::from([(ESC_50.into(), 2 * LAMPORTS_PER_SOL)]),
        tracked_assets: &["ZPH".into()],
        ever_observed_assets: &BTreeSet::from(["ZPH".into()]),
        indexed: &indexed,
        sol_usd: &sol_usd,
    })
    .unwrap();
    let zph = &payload["assets"][0];
    let spot_sol: u64 = zph["spot_sol_e8"].as_str().unwrap().parse().unwrap();
    let spot_usd: u64 = zph["spot_usd_e8"].as_str().unwrap().parse().unwrap();
    let expected_usd_at_100 = asset_usd_e8(spot_sol, 10_000_000_000).unwrap();
    let would_be_at_200 = asset_usd_e8(spot_sol, 20_000_000_000).unwrap();
    assert_eq!(spot_usd, expected_usd_at_100);
    assert_ne!(spot_usd, would_be_at_200);
}

struct MockRawSolanaRpc {
    url: String,
    genesis: String,
    blockhashes: BTreeMap<u64, String>,
    accounts: BTreeMap<String, (String, Vec<u8>)>,
    sigs_by_addr: BTreeMap<String, Vec<RpcSignatureInfo>>,
    txs_by_sig: BTreeMap<String, Value>,
}

impl StandardSolanaRpc for MockRawSolanaRpc {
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
            .ok_or_else(|| format!("missing blockhash for slot {slot}"))
    }
    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String> {
        Ok(self.accounts.get(pubkey_b58).cloned())
    }
    fn get_signatures_for_address(
        &self,
        address_b58: &str,
        before: Option<&str>,
        _limit: usize,
    ) -> Result<Vec<RpcSignatureInfo>, String> {
        if before.is_some() {
            return Ok(Vec::new());
        }
        Ok(self
            .sigs_by_addr
            .get(address_b58)
            .cloned()
            .unwrap_or_default())
    }
    fn get_transaction_raw(&self, signature: &str) -> Result<Option<Value>, String> {
        Ok(self.txs_by_sig.get(signature).cloned())
    }
}

fn make_raw_tx_json(
    slot: u64,
    account_keys: Vec<&str>,
    num_required_signatures: u64,
    ixs: Vec<(usize, Vec<usize>, Vec<u8>)>,
) -> Value {
    let instructions: Vec<Value> = ixs
        .into_iter()
        .map(|(prog_idx, accs, data)| {
            json!({
                "programIdIndex": prog_idx,
                "accounts": accs,
                "data": bs58::encode(&data).into_string(),
            })
        })
        .collect();
    json!({
        "slot": slot,
        "meta": {
            "err": null,
            "innerInstructions": [],
            "logMessages": []
        },
        "transaction": {
            "message": {
                "header": { "numRequiredSignatures": num_required_signatures },
                "accountKeys": account_keys,
                "instructions": instructions,
            }
        }
    })
}

#[test]
fn o02_end_to_end_collector_pipeline_with_raw_solana_json_and_replay() {
    let dir = temp_dir("collector_e2e");
    let monitor_state = dir.join("monitor.state.json");
    let signer_state = dir.join("signer.state.json");
    let out_dir = dir.join("snapshots");

    let esc_bytes = [0x42u8; 32];
    let esc_pid = bs58::encode(esc_bytes).into_string();
    let pd_bytes = [0x43u8; 32];
    let pd_pubkey = bs58::encode(pd_bytes).into_string();
    let alice = bs58::encode([0x51u8; 32]).into_string();
    let bob = bs58::encode([0x52u8; 32]).into_string();

    let elf = b"parnote-escrow-ed25519-live-raw-v3";
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![CuratedAdapter {
            adapter_id: "parnote-escrow-50bps".into(),
            program_id: esc_pid.clone(),
            deployer_fee_bps: 50,
            upgrade_authority: None,
            elf_sha256: hex::encode(Sha256::digest(elf)),
            elf_len: elf.len(),
            pinned_deploy_slot: 1_000,
            tier: AdapterTier::Established,
        }],
    };

    // Build real 304-byte SwapTermsV3 + derived off-curve Ed25519 PDA!
    let terms_raw = encode_swap_terms_v3_minimal(
        "zephyr:ZPH",
        &alice,
        &bob,
        2 * LAMPORTS_PER_SOL,
        5_000_000,
        100_000_000_000_000,
        1,
    )
    .unwrap();
    let mut hasher = Sha256::new();
    hasher.update(TERMS_TAG);
    hasher.update(esc_bytes);
    hasher.update(terms_raw);
    let terms_hash: [u8; 32] = hasher.finalize().into();
    let (state_pda_bytes, _bump) =
        find_program_address(&[ESCROW_STATE_SEED, &terms_hash], &esc_bytes).unwrap();
    let state_pda = bs58::encode(state_pda_bytes).into_string();

    // Build Program & ProgramData accounts
    let mut prog_data_ptr = Vec::with_capacity(36);
    prog_data_ptr.extend_from_slice(&2u32.to_le_bytes());
    prog_data_ptr.extend_from_slice(&pd_bytes);
    let mut pd_raw = Vec::with_capacity(45 + elf.len());
    pd_raw.extend_from_slice(&3u32.to_le_bytes());
    pd_raw.extend_from_slice(&1_000u64.to_le_bytes());
    pd_raw.push(0u8); // upgrade_authority = None
    pd_raw.extend_from_slice(&[0u8; 32]);
    pd_raw.extend_from_slice(elf);

    let mut accounts = BTreeMap::new();
    accounts.insert(
        esc_pid.clone(),
        (BPF_LOADER_UPGRADEABLE_ID.into(), prog_data_ptr),
    );
    accounts.insert(pd_pubkey, (BPF_LOADER_UPGRADEABLE_ID.into(), pd_raw));

    // Build raw finalized Solana getTransaction JSON for init, set_ready, claim
    let memo_str = format!("PNQ1:ZPH:{state_pda}:4991055603:5041090935");
    let mut init_data = vec![0x00u8];
    init_data.extend_from_slice(&terms_raw);
    let tx_init = make_raw_tx_json(
        200_000,
        vec![&alice, &state_pda, &esc_pid],
        1,
        vec![(2, vec![0, 1], init_data)],
    );
    let tx_sr = make_raw_tx_json(
        200_050,
        vec![&alice, &state_pda, &esc_pid, SPL_MEMO_V2_PROGRAM_ID],
        1,
        vec![
            (2, vec![1, 0], vec![0x01]),
            (3, vec![], memo_str.as_bytes().to_vec()),
        ],
    );
    let mut claim_data = vec![0x02u8];
    claim_data.extend_from_slice(&[0x99u8; 32]);
    let tx_claim = make_raw_tx_json(
        200_300,
        vec![&bob, &state_pda, &esc_pid, SPL_MEMO_V2_PROGRAM_ID],
        1,
        vec![
            (2, vec![1, 0], claim_data),
            (3, vec![], memo_str.as_bytes().to_vec()),
        ],
    );

    let sigs = vec![
        RpcSignatureInfo {
            signature: "sig-claim".into(),
            slot: 200_300,
            err: None,
        },
        RpcSignatureInfo {
            signature: "sig-sr".into(),
            slot: 200_050,
            err: None,
        },
        RpcSignatureInfo {
            signature: "sig-init".into(),
            slot: 200_000,
            err: None,
        },
    ];
    let mut sigs_by_addr = BTreeMap::new();
    sigs_by_addr.insert(esc_pid.clone(), sigs);
    let mut txs_by_sig = BTreeMap::new();
    txs_by_sig.insert("sig-init".into(), tx_init);
    txs_by_sig.insert("sig-sr".into(), tx_sr);
    txs_by_sig.insert("sig-claim".into(), tx_claim);
    let mut blockhashes = BTreeMap::new();
    blockhashes.insert(
        210_000,
        "FinalizedBlockhash1111111111111111111111111".into(),
    );

    let rpc1 = MockRawSolanaRpc {
        url: "https://rpc-one.provider-a.example".into(),
        genesis: GENESIS.into(),
        blockhashes: blockhashes.clone(),
        accounts: accounts.clone(),
        sigs_by_addr: sigs_by_addr.clone(),
        txs_by_sig: txs_by_sig.clone(),
    };
    let rpc2 = MockRawSolanaRpc {
        url: "https://rpc-two.provider-b.org".into(),
        genesis: GENESIS.into(),
        blockhashes,
        accounts,
        sigs_by_addr,
        txs_by_sig,
    };

    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let del_pk = bs58::encode(del_sk.verifying_key().to_bytes()).into_string();
    let now = 1_800_000_000i64;
    let cert = issue_delegation_certificate(
        &dev_root,
        &del_pk,
        OracleEnv::Dev,
        GENESIS,
        "dev-e2e-key",
        now - 10_000,
        now + 86_400,
    )
    .unwrap();

    let mut monitor = AdapterMonitor::open_persistent(monitor_state).unwrap();
    let mut signer = IsolatedOracleSigner::open_persistent(
        del_sk,
        cert,
        OracleEnv::Dev,
        GENESIS.into(),
        signer_state,
        true,
    )
    .unwrap();

    let sol_usd = sol_usd_3_feeds(15_000_000_000, now, 209_995);
    let avg_7d = BTreeMap::from([(esc_pid, 2 * LAMPORTS_PER_SOL)]);
    let enabled = BTreeSet::from(["ZPH".into()]);
    let tracked = vec!["ZPH".into()];

    let cfg = CollectorCycleConfig {
        env: OracleEnv::Dev,
        expected_genesis_hash: GENESIS,
        window_start_slot: 200_000,
        finalized_slot: 210_000,
        timestamp: Some(now),
        sign_now_utc: Some(now),
        clock: None,
        ttl_s: 240,
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &tracked,
        enabled_assets: &enabled,
        ever_observed_assets: &enabled,
        sol_usd: &sol_usd,
        sol_usd_source: None,
    };

    let out = run_collector_cycle(
        &[&rpc1, &rpc2],
        &mut monitor,
        &mut signer,
        &cfg,
        Some(&out_dir),
    )
    .unwrap();
    assert_eq!(out.sequence, 1);
    assert_eq!(out.bilateral_claims_count, 1);
    assert!(out_dir.join("snapshot_1.json").exists());

    // Independent verify + real standard Solana JSON-RPC 2-endpoint replay!
    let policy = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: GENESIS.into(),
    };
    let verified = verify_snapshot_raw(&out.signed_json, &policy, None, now + 30).unwrap();
    assert_eq!(verified.payload_sha256_hex, out.payload_sha256);

    let replay_ctx = ReplayContext {
        enabled_assets: Some(enabled.clone()),
        sol_usd_at_last_swap_e8: sol_usd.sol_usd_at_last_swap_e8,
        max_feed_age_s: Some(sol_usd.max_feed_age_s),
        ..ReplayContext::default()
    };
    let replay_ok = replay_verify_snapshot(
        &verified,
        &adapters_file,
        &[&rpc1, &rpc2],
        GENESIS,
        &replay_ctx,
    )
    .unwrap();
    assert!(replay_ok.exact_payload_match);
    assert_eq!(replay_ok.claims_count, 1);

    // N-O6: a simulated 45 s RPC scan (22 s + 23 s across the two RPC legs).
    // (a) Negative control: a timestamp stamped BEFORE the scan is rejected by the
    //     signer's <= 30 s clock-skew check once the scan has taken 45 s.
    let pre_scan = now + 1;
    let stale_clock = AtomicI64::new(pre_scan);
    let stale_now = || -> Result<i64, String> { Ok(stale_clock.load(Ordering::SeqCst)) };
    let slow1 = SlowScanRpc::new(&rpc1, &stale_clock, 22);
    let slow2 = SlowScanRpc::new(&rpc2, &stale_clock, 23);
    let pre_stamped = CollectorCycleConfig {
        timestamp: Some(pre_scan),
        sign_now_utc: None,
        clock: Some(&stale_now),
        ..cfg
    };
    let err = run_collector_cycle(
        &[&slow1, &slow2],
        &mut monitor,
        &mut signer,
        &pre_stamped,
        None,
    )
    .err()
    .expect("a pre-scan timestamp must fail the 30 s skew check after a 45 s scan");
    assert!(err.contains("by 45s"), "unexpected error: {err}");
    assert_eq!(stale_clock.load(Ordering::SeqCst), pre_scan + 45);

    // (b) Production path (timestamp None): stamped after the scan, signs cleanly.
    let sim_clock = AtomicI64::new(pre_scan);
    let sim_now = || -> Result<i64, String> { Ok(sim_clock.load(Ordering::SeqCst)) };
    let slow1 = SlowScanRpc::new(&rpc1, &sim_clock, 22);
    let slow2 = SlowScanRpc::new(&rpc2, &sim_clock, 23);
    let post_stamped = CollectorCycleConfig {
        timestamp: None,
        sign_now_utc: None,
        clock: Some(&sim_now),
        ..cfg
    };
    let out2 = run_collector_cycle(
        &[&slow1, &slow2],
        &mut monitor,
        &mut signer,
        &post_stamped,
        Some(&out_dir),
    )
    .expect("post-scan timestamp must sign cleanly after a 45 s scan");
    assert_eq!(out2.sequence, 2);
    let post_scan = pre_scan + 45;
    let payload2 = &out2.signed_envelope["payload"];
    assert_eq!(payload2["timestamp"], json!(post_scan));
    assert_eq!(payload2["expires_at"], json!(post_scan + 240));
    let verified2 = verify_snapshot_raw(&out2.signed_json, &policy, None, post_scan + 5).unwrap();
    assert_eq!(verified2.payload_sha256_hex, out2.payload_sha256);

    // (c) C-P2-02: SOL/USD samples are fetched AFTER the full 45 s scan and
    //     BEFORE the post-scan timestamp is stamped (exactly once per cycle).
    let order_clock = AtomicI64::new(post_scan);
    let events: std::cell::RefCell<Vec<(&'static str, i64)>> = std::cell::RefCell::new(Vec::new());
    let order_now = || -> Result<i64, String> {
        let t = order_clock.load(Ordering::SeqCst);
        events.borrow_mut().push(("clock", t));
        Ok(t)
    };
    let fetch_sol_usd = || -> Result<SolUsdInput, String> {
        let t = order_clock.load(Ordering::SeqCst);
        events.borrow_mut().push(("sol_usd", t));
        // Fresh quote stamped at fetch time: would be 45 s stale if fetched pre-scan.
        Ok(sol_usd_3_feeds(15_000_000_000, t, 209_995))
    };
    let slow1 = SlowScanRpc::new(&rpc1, &order_clock, 22);
    let slow2 = SlowScanRpc::new(&rpc2, &order_clock, 23);
    let ordered = CollectorCycleConfig {
        timestamp: None,
        sign_now_utc: None,
        clock: Some(&order_now),
        sol_usd_source: Some(&fetch_sol_usd),
        ..cfg
    };
    let out3 = run_collector_cycle(&[&slow1, &slow2], &mut monitor, &mut signer, &ordered, None)
        .expect("post-scan SOL/USD fetch must sign cleanly");
    assert_eq!(out3.sequence, 3);
    let ev = events.borrow().clone();
    let scan_done = post_scan + 45;
    assert_eq!(
        ev.iter().filter(|(k, _)| *k == "sol_usd").count(),
        1,
        "SOL/USD must be fetched exactly once: {ev:?}"
    );
    assert_eq!(
        ev[0],
        ("sol_usd", scan_done),
        "SOL/USD fetched before scan end: {ev:?}"
    );
    assert!(
        ev[1..]
            .iter()
            .all(|(k, t)| *k == "clock" && *t == scan_done),
        "timestamp must be stamped after the SOL/USD fetch: {ev:?}"
    );
    assert_eq!(
        out3.signed_envelope["payload"]["timestamp"],
        json!(scan_done)
    );

    let _ = fs::remove_dir_all(&dir);
}

/// RPC wrapper that advances a simulated wall clock once, on its first
/// `getSignaturesForAddress` page, to model a long `216,000`-slot scan.
struct SlowScanRpc<'a> {
    inner: &'a MockRawSolanaRpc,
    clock: &'a AtomicI64,
    delay_s: i64,
    advanced: AtomicBool,
}

impl<'a> SlowScanRpc<'a> {
    fn new(inner: &'a MockRawSolanaRpc, clock: &'a AtomicI64, delay_s: i64) -> Self {
        Self {
            inner,
            clock,
            delay_s,
            advanced: AtomicBool::new(false),
        }
    }
}

impl StandardSolanaRpc for SlowScanRpc<'_> {
    fn endpoint_url(&self) -> &str {
        self.inner.endpoint_url()
    }
    fn get_genesis_hash(&self) -> Result<String, String> {
        self.inner.get_genesis_hash()
    }
    fn get_blockhash_at_slot(&self, slot: u64) -> Result<String, String> {
        self.inner.get_blockhash_at_slot(slot)
    }
    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String> {
        self.inner.get_account_info_raw(pubkey_b58)
    }
    fn get_signatures_for_address(
        &self,
        address_b58: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RpcSignatureInfo>, String> {
        if !self.advanced.swap(true, Ordering::SeqCst) {
            self.clock.fetch_add(self.delay_s, Ordering::SeqCst);
        }
        self.inner
            .get_signatures_for_address(address_b58, before, limit)
    }
    fn get_transaction_raw(&self, signature: &str) -> Result<Option<Value>, String> {
        self.inner.get_transaction_raw(signature)
    }
}

#[test]
fn o03_o12_signer_persistence_across_restarts_and_hardening() {
    let dir = temp_dir("signer_persist");
    let state_path = dir.join("signer.state.json");
    let key_path = dir.join("delegated.key");
    let cert_path = dir.join("delegation.json");

    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let del_pk = bs58::encode(del_sk.verifying_key().to_bytes()).into_string();
    let now = 1_800_000_000i64;
    let cert = issue_delegation_certificate(
        &dev_root,
        &del_pk,
        OracleEnv::Dev,
        GENESIS,
        "key-persist-v1",
        now - 3600,
        now + 86_400,
    )
    .unwrap();

    // 1. O-12: Mode 0644 key file MUST be rejected!
    fs::write(&key_path, hex::encode(del_sk.to_bytes())).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        read_delegated_key_file_strict(&key_path).is_err(),
        "mode 0644 delegated key file MUST be rejected"
    );
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read_delegated_key_file_strict(&key_path).is_ok());
    fs::write(&cert_path, serde_json::to_string_pretty(&cert).unwrap()).unwrap();

    // 2. Missing state without allow_genesis_init MUST be rejected!
    assert!(
        IsolatedOracleSigner::open_persistent(
            del_sk.clone(),
            cert.clone(),
            OracleEnv::Dev,
            GENESIS.into(),
            state_path.clone(),
            false,
        )
        .is_err()
    );

    let make_payload = |seq: u64, prev: &str, ts: i64, exp: i64| {
        json!({
            "domain": "parnote-oracle-v1",
            "version": 1,
            "env": "dev",
            "cluster_genesis_hash": GENESIS,
            "sequence": seq,
            "prev_snapshot_sha256": prev,
            "timestamp": ts,
            "expires_at": exp,
            "window_start_slot": 200_000,
            "finalized_slot": 210_000,
            "claims_root_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
            "assets": []
        })
    };

    // 3. Sign sequence 1 via actual oracle-signer binary (--init-genesis)
    let p1 = make_payload(1, GENESIS_PREV_SNAPSHOT_SHA256, now, now + 240);
    let mut child1 = Command::new(env!("CARGO_BIN_EXE_oracle-signer"))
        .args([
            "dev",
            GENESIS,
            key_path.to_str().unwrap(),
            cert_path.to_str().unwrap(),
            state_path.to_str().unwrap(),
            "--init-genesis",
            "--now-utc",
            &now.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child1
        .stdin
        .as_mut()
        .unwrap()
        .write_all(serde_json::to_string(&p1).unwrap().as_bytes())
        .unwrap();
    let out1 = child1.wait_with_output().unwrap();
    assert!(
        out1.status.success(),
        "oracle-signer seq 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let env1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    let jcs1 = parnote_oracle_verify::jcs::canonical_json(&env1["payload"]).unwrap();
    let sha1 = hex::encode(Sha256::digest(jcs1.as_bytes()));

    // 4. Restart oracle-signer -> MUST refuse equivocating sequence 1!
    let mut equiv_child = Command::new(env!("CARGO_BIN_EXE_oracle-signer"))
        .args([
            "dev",
            GENESIS,
            key_path.to_str().unwrap(),
            cert_path.to_str().unwrap(),
            state_path.to_str().unwrap(),
            "--now-utc",
            &now.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    equiv_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(serde_json::to_string(&p1).unwrap().as_bytes())
        .unwrap();
    let out_equiv = equiv_child.wait_with_output().unwrap();
    assert!(
        !out_equiv.status.success(),
        "restarted oracle-signer MUST refuse sequence 1 equivocation"
    );

    // 5. Restart oracle-signer -> signs sequence 2 cleanly!
    let p2 = make_payload(2, &sha1, now + 10, now + 250);
    let mut child2 = Command::new(env!("CARGO_BIN_EXE_oracle-signer"))
        .args([
            "dev",
            GENESIS,
            key_path.to_str().unwrap(),
            cert_path.to_str().unwrap(),
            state_path.to_str().unwrap(),
            "--now-utc",
            &(now + 10).to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child2
        .stdin
        .as_mut()
        .unwrap()
        .write_all(serde_json::to_string(&p2).unwrap().as_bytes())
        .unwrap();
    let out2 = child2.wait_with_output().unwrap();
    assert!(
        out2.status.success(),
        "oracle-signer seq 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // 6. Reopen in-process and sign sequence 3 -> verifies full 1 -> 2 -> 3 persistence!
    let mut signer3 = IsolatedOracleSigner::open_persistent(
        del_sk,
        cert,
        OracleEnv::Dev,
        GENESIS.into(),
        state_path,
        false,
    )
    .unwrap();
    assert_eq!(signer3.next_sequence(), 3);
    let sha2 = signer3.prev_snapshot_sha256().to_string();

    // Reject |timestamp - now_utc| > 30s!
    let skewed = make_payload(3, &sha2, now + 100, now + 340);
    assert!(
        signer3.sign_snapshot_at(&skewed, now + 20).is_err(),
        "clock skew > 30s MUST be rejected"
    );
    // Reject checked_sub overflow!
    let overflow_ttl = make_payload(3, &sha2, i64::MIN, 10);
    assert!(signer3.sign_snapshot_at(&overflow_ttl, i64::MIN).is_err());

    let p3 = make_payload(3, &sha2, now + 20, now + 260);
    let (_sha3, _env3) = signer3.sign_snapshot_at(&p3, now + 20).unwrap();
    assert_eq!(signer3.next_sequence(), 4);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn o14_oracle_api_live_reloader_verifies_signatures_and_rejects_tampered() {
    let dir = temp_dir("api_reload");

    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let del_pk = bs58::encode(del_sk.verifying_key().to_bytes()).into_string();
    let now = 1_800_000_000i64;
    let cert = issue_delegation_certificate(
        &dev_root,
        &del_pk,
        OracleEnv::Dev,
        GENESIS,
        "api-reload-key",
        now - 3600,
        now + 86_400,
    )
    .unwrap();
    let mut signer =
        IsolatedOracleSigner::new(del_sk, cert, OracleEnv::Dev, GENESIS.into()).unwrap();

    let policy = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: GENESIS.into(),
    };

    let store = Arc::new(RwLock::new(SnapshotStore::new()));
    let clock = Arc::new(move || now + 30);
    let mut server = OracleApiServer::start_with_reloader(
        "127.0.0.1:0",
        Arc::clone(&store),
        dir.clone(),
        policy,
        Duration::from_millis(50),
        Some(clock),
    )
    .unwrap();
    let base = server.base_url();

    // Write valid snapshot 1 dynamically AFTER server startup!
    let p1 = json!({
        "domain": "parnote-oracle-v1",
        "version": 1,
        "env": "dev",
        "cluster_genesis_hash": GENESIS,
        "sequence": 1,
        "prev_snapshot_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
        "timestamp": now,
        "expires_at": now + 240,
        "window_start_slot": 200_000,
        "finalized_slot": 210_000,
        "finalized_blockhash": "11111111111111111111111111111111",
        "claims_root_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
        "registry_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
        "assets": []
    });
    let (sha1, env1) = signer.sign_snapshot_at(&p1, now).unwrap();
    fs::write(
        dir.join("snapshot_1.json"),
        serde_json::to_string(&env1).unwrap(),
    )
    .unwrap();

    // Poll until reloader picks up snapshot 1
    let mut loaded_seq1 = false;
    for _ in 0..40 {
        if let Ok(resp) = ureq::get(&format!("{base}/latest")).call() {
            assert_eq!(resp.header("X-Content-Type-Options"), Some("nosniff"));
            assert_eq!(resp.header("Access-Control-Allow-Origin"), Some("*"));
            let body: Value = resp.into_json().unwrap();
            if body["payload"]["sequence"] == json!(1) {
                loaded_seq1 = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        loaded_seq1,
        "oracle-api reloader MUST pick up verified snapshot_1.json"
    );

    // Drop a TAMPERED snapshot_2.json -> reloader MUST reject it!
    let p2 = json!({
        "domain": "parnote-oracle-v1",
        "version": 1,
        "env": "dev",
        "cluster_genesis_hash": GENESIS,
        "sequence": 2,
        "prev_snapshot_sha256": sha1,
        "timestamp": now + 10,
        "expires_at": now + 250,
        "window_start_slot": 200_000,
        "finalized_slot": 210_100,
        "finalized_blockhash": "11111111111111111111111111111111",
        "claims_root_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
        "registry_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
        "assets": []
    });
    let (_sha2, env2) = signer.sign_snapshot_at(&p2, now + 10).unwrap();
    let mut tampered2 = env2.clone();
    tampered2["payload"]["finalized_slot"] = json!(999_999);
    fs::write(
        dir.join("snapshot_2.json"),
        serde_json::to_string(&tampered2).unwrap(),
    )
    .unwrap();
    thread::sleep(Duration::from_millis(150));
    let latest_after_tamper: Value = ureq::get(&format!("{base}/latest"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(
        latest_after_tamper["payload"]["sequence"],
        json!(1),
        "oracle-api MUST NEVER publish a tampered snapshot"
    );

    // Replace with authentic snapshot_2.json -> reloader picks up sequence 2 dynamically!
    fs::write(
        dir.join("snapshot_2.json"),
        serde_json::to_string(&env2).unwrap(),
    )
    .unwrap();
    let mut loaded_seq2 = false;
    for _ in 0..40 {
        if let Ok(resp) = ureq::get(&format!("{base}/latest")).call() {
            let body: Value = resp.into_json().unwrap();
            if body["payload"]["sequence"] == json!(2) {
                loaded_seq2 = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        loaded_seq2,
        "oracle-api reloader MUST pick up authentic snapshot_2.json"
    );

    server.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn o07_o13_ui_csp_static_dev_banner_and_cli_injection_hardening() {
    let ui_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ui");
    let html = fs::read_to_string(ui_dir.join("index.html")).unwrap();
    let js = fs::read_to_string(ui_dir.join("app.js")).unwrap();

    // 1. Static HTML checks: strict CSP, static robots meta, visible dev banner, UNVERIFIED badge!
    assert!(html.contains(
        r#"<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; connect-src 'self' https://oracle-api-dev.parnote.org https://oracle-api.parnote.org">"#
    ));
    assert!(html.contains(r#"<meta name="robots" content="noindex, nofollow">"#));
    assert!(
        !html.contains("robots-meta"),
        "robots meta MUST be static and never toggled by JS"
    );
    assert!(
        !html.contains(r#"id="dev-banner" class="dev-banner" hidden"#),
        "DEV banner MUST be visible by default even on fetch error"
    );
    assert!(html.contains("Browser preview - verify locally with oracle-verify"));
    // Cache-busters are the first 8 hex digits of the SHA-256 of the referenced file
    // (`Dockerfile.ui` re-derives the `app.js` one after pinning the Devnet root).
    for name in ["app.js", "styles.css", "theme.js"] {
        let digest = hex::encode(Sha256::digest(fs::read(ui_dir.join(name)).unwrap()));
        assert!(
            html.contains(&format!("{name}?v={}\"", &digest[..8])),
            "index.html cache-buster for {name} MUST be {}",
            &digest[..8]
        );
    }

    // 2. Static JS checks on executable code lines: never interpolates untrusted
    // del.root_pubkey, p.cluster_genesis_hash, or p.timestamp!
    let js_code: String = js
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!js_code.contains("del.root_pubkey"));
    assert!(!js_code.contains("p.cluster_genesis_hash"));
    assert!(!js_code.contains("--now-utc ${p.timestamp}"));
    assert!(!js_code.contains("devBanner.hidden"));
    assert!(!js_code.contains("robotsMeta"));
    assert!(js_code.contains("--now-utc \"$(date +%s)\""));
    assert!(js_code.contains("fmtUtc(p.timestamp)") && js_code.contains("fmtUtc(p.expires_at)"));
    // CSP `script-src 'self'; style-src 'self'`: untrusted API JSON reaches the page only
    // through textContent / title, never through markup, inline style or code evaluation.
    for banned in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        ".style.",
    ] {
        assert!(!js_code.contains(banned), "app.js MUST NOT use {banned}");
    }
    assert!(js_code.contains("verifyBadge.textContent = \"Browser preview - verify locally with oracle-verify\""));

    // 3. Dynamic execution test via node if installed on PATH
    if let Ok(status) = Command::new("node").arg("--version").output()
        && status.status.success()
    {
        let script = format!(
            r#"
const assert = require("assert");
const ui = require({:?});

// Reject shell-injection sequence
assert.throws(() => ui.buildVerifyCliCommand({{ payload: {{ sequence: "1; rm -rf /" }} }}, "https://oracle-api-dev.parnote.org"));

// Reject unsafe API origin (non-https non-loopback or javascript:)
assert.throws(() => ui.buildVerifyCliCommand({{ payload: {{ sequence: 42 }} }}, "http://evil.example.com"));
assert.throws(() => ui.buildVerifyCliCommand({{ payload: {{ sequence: 42 }} }}, "javascript:alert(1)"));

// Poisoned untrusted API JSON fields MUST NOT appear in generated CLI command!
const cmd = ui.buildVerifyCliCommand({{
  delegation: {{ payload: {{ root_pubkey: "$(id); EVIL_ROOT" }} }},
  payload: {{
    sequence: 42,
    env: "prod",
    cluster_genesis_hash: "$(whoami); EVIL_GENESIS",
    timestamp: "0; EVIL_TS"
  }}
}}, "https://oracle-api-dev.parnote.org/evil/path?x=1#y");

assert(cmd.includes("https://oracle-api-dev.parnote.org/snapshot/42"));
assert(cmd.includes("--env 'dev'"));
assert(cmd.includes('--now-utc "$(date +%s)"'));
assert(!cmd.includes("EVIL_ROOT"));
assert(!cmd.includes("EVIL_GENESIS"));
assert(!cmd.includes("EVIL_TS"));
assert(!cmd.includes("/evil/path"));

// Human-readable UTC alongside the raw epoch; malformed values are shown raw.
assert.strictEqual(ui.fmtUtc(1796421571), "2026-12-04 21:59:31 UTC (1796421571)");
assert.strictEqual(ui.fmtUtc("0"), "1970-01-01 00:00:00 UTC (0)");
assert.strictEqual(ui.fmtUtc(undefined), "undefined");
assert.strictEqual(ui.fmtUtc("1796421571; EVIL"), "1796421571; EVIL");
assert.strictEqual(ui.fmtUtc(-5), "-5");
assert.strictEqual(ui.fmtUtc(1.5), "1.5");
assert.strictEqual(ui.fmtUtc("999999999999999"), "999999999999999");

// Exact e8 rendering: integer strings only, anything else is shown raw.
assert.strictEqual(ui.fmtE8("72859193885"), "728.59193885");
assert.strictEqual(ui.fmtE8("1"), "0.00000001");
assert.strictEqual(ui.fmtE8(null), "No data");
assert.strictEqual(ui.fmtE8(undefined, "No swaps"), "No swaps");
assert.strictEqual(ui.fmtE8("12; EVIL"), "12; EVIL");
assert.strictEqual(ui.fmtE8("18446744073709551615"), "184467440737.09551615");

// Compact rendering: about 5 significant digits, >= 2 decimals, half-up, no float drift.
for (const [e8, want] of [
  ["72859193885", "728.59"],
  ["5923000000", "59.23"],
  ["8129000", "0.08129"],
  ["8129499", "0.08129"],
  ["8129500", "0.0813"],
  ["100000000", "1.00"],
  ["401230000", "4.0123"],
  ["99996000", "1.00"],
  ["1", "0.00000001"],
  ["0", "0.00"],
  ["1500000000000", "15,000.00"],
  ["123456789012345", "1,234,567.89"],
  ["18446744073709551615", "184,467,440,737.10"],
]) {{
  assert.strictEqual(ui.fmtCompactE8(e8), want, e8);
}}
for (const bad of [null, undefined, "", "1.5", "-1", "1e8", "12; EVIL", {{}}]) {{
  assert.strictEqual(ui.fmtCompactE8(bad), null);
}}
assert.strictEqual(ui.exactE8Title("72859193885"), "exact 728.59193885 (72859193885 e8)");

assert.strictEqual(ui.noPriceText("UNINITIALIZED"), "No swaps observed yet");
assert.strictEqual(ui.noPriceText("STALE"), "No swaps in the last 24h");

// Status notes: "only because of SOL/USD" is claimed only when no other cause applies.
const degraded = {{ asset: "ZPH", status: "DEGRADED", eligible_swap_count: 9, memo_coverage_bps: 10000, sol_drift_since_last_swap: false, sol_drift_bps: 0 }};
let notes = ui.statusNotes(degraded, {{ status: "DEGRADED" }});
assert.strictEqual(notes.length, 1);
assert(notes[0].includes("only because the external SOL/USD reference is DEGRADED"));
notes = ui.statusNotes({{ ...degraded, memo_coverage_bps: 4000 }}, {{ status: "STALE" }});
assert.strictEqual(notes.length, 2);
assert(!notes.join(" ").includes("only because"));
notes = ui.statusNotes({{ ...degraded, sol_drift_since_last_swap: true, sol_drift_bps: 450 }}, {{ status: "OK" }});
assert.deepStrictEqual(notes, ["SOL/USD moved 450 bps since the last swap (limit 300)."]);
assert.deepStrictEqual(ui.statusNotes({{ asset: "ZPH", status: "OK" }}, {{ status: "OK" }}), []);
assert(ui.statusNotes({{ asset: "ZYS", status: "UNINITIALIZED" }}, null)[0].includes("No eligible ZYS swap"));
assert(ui.statusNotes({{ asset: "ZSD", status: "STALE" }}, null)[0].includes("last 24h"));

assert.strictEqual(
  ui.solUsdSummary({{ status: "DEGRADED", price_e8: "5923000000", feeds_used: [{{ source: "coinbase" }}, {{ source: "kraken" }}] }}),
  "$59.23 - DEGRADED (coinbase, kraken); OK needs 3 within 300 bps, including Pyth"
);
assert.strictEqual(
  ui.solUsdSummary({{ status: "STALE", price_e8: null, feeds_used: [] }}),
  "Unavailable - STALE: 0 fresh sources; OK needs 3 within 300 bps, including Pyth"
);
assert.strictEqual(ui.solUsdSummary(undefined), "Unavailable - STALE: 0 fresh sources; OK needs 3 within 300 bps, including Pyth");

// Full render against a minimal DOM stub: four assets, two of them without any swap.
// Nothing may render as "null", "undefined" or "NaN", and markup stays inert text.
function node(tag) {{
  return {{
    tag, className: "", textContent: "", title: "", children: [],
    appendChild(c) {{ this.children.push(c); return c; }},
    replaceChildren(...cs) {{ this.children = cs; this.textContent = ""; }},
  }};
}}
const byId = {{}};
global.document = {{
  createElement: node,
  createTextNode: (t) => ({{ tag: 'text', textContent: String(t), children: [] }}),
  getElementById: (id) => (byId[id] = byId[id] || node("div")),
}};
const priced = (asset, spot, usd, status) => ({{
  asset, status, spot_sol_e8: spot, spot_usd_e8: usd, ma_24h_sol_e8: spot, ma_24h_usd_e8: usd,
  eligible_swap_count: 3, bilateral_memo_swap_count: 3, memo_coverage_bps: 10000,
  one_sided_memo_count: 0, cost_to_move_sol_lamports: "6000000000", sol_drift_bps: 0,
  sol_drift_since_last_swap: false, adapter_divergence_bps: 0, spot_vs_ma_divergence_bps: 0,
  sources: [{{ adapter_id: "a", status: "ACTIVE", deployer_fee_bps: 50, weight_applied_bps: 10000,
    program_data_slot: 1, bilateral_memo_swaps: 3, eligible_swaps: 3, spot_sol_e8: spot, quarantine_reason: null }}],
}});
const empty = (asset, status) => ({{
  ...priced(asset, null, null, status), eligible_swap_count: 0, bilateral_memo_swap_count: 0, memo_coverage_bps: 0,
}});
ui.renderSnapshot({{ payload: {{
  env: "dev", sequence: 1744, timestamp: 1796421571, expires_at: 1796421811,
  window_start_slot: 1, finalized_slot: 2, claims_root_sha256: "aa", registry_sha256: "bb", prev_snapshot_sha256: "cc",
  sol_usd: {{ status: "DEGRADED", price_e8: "5923000000", pyth_cluster: "devnet", pyth_slot: null, pyth_price_e8: null,
    feeds_used: [{{ source: "coinbase" }}, {{ source: "kraken" }}] }},
  assets: [
    priced("ZPH", "72859193885", "8129000", "DEGRADED"),
    empty("ZRS", "UNINITIALIZED"),
    {{ ...priced("ZSD", "401230000", null, "DEGRADED"), asset: "ZSD<img src=x>" }},
    empty("ZYS", "STALE"),
  ],
}} }}, "https://oracle-api-dev.parnote.org");
const texts = [];
(function walk(n) {{ if (n.textContent) texts.push(n.textContent); if (n.title) texts.push(n.title); n.children.forEach(walk); }})(
  {{ textContent: "", children: Object.values(byId) }}
);
const all = texts.join("\n");
assert(!/\bnull\b|undefined|NaN/.test(all), all);
for (const want of [
  "728.59 ZPH per SOL", "exact 728.59193885", "exact 728.59193885 (72859193885 e8)",
  "$0.08129 per ZPH", "exact $0.08129000",
  "No swaps observed yet", "No swaps in the last 24h",
  "USD value unavailable (no SOL/USD reference)",
  "only because the external SOL/USD reference is DEGRADED",
  "devnet / no fresh Pyth sample",
  "Browser preview - verify locally with oracle-verify",
]) {{
  assert(all.includes(want), want + "\n" + all);
}}
// 24h MA is rendered for both units: the compact USD price appears for spot and for the MA.
assert.strictEqual(all.split("$0.08129 per ZPH").length - 1, 2);
assert.strictEqual(byId["verify-badge"].textContent, "Browser preview - verify locally with oracle-verify");
"#,
            ui_dir.join("app.js").to_str().unwrap()
        );
        let out = Command::new("node").args(["-e", &script]).output().unwrap();
        assert!(
            out.status.success(),
            "node UI hardening test failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn or_04_stale_informational_and_sol_drift_state_machine() {
    let elf0 = b"escrow-0bps-elf";
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![CuratedAdapter {
            adapter_id: "community-0bps".into(),
            program_id: ESC_0.into(),
            deployer_fee_bps: 0,
            upgrade_authority: None,
            elf_sha256: hex::encode(Sha256::digest(elf0)),
            elf_len: elf0.len(),
            pinned_deploy_slot: 1_000,
            tier: AdapterTier::Informational,
        }],
    };
    let mut monitor = AdapterMonitor::new();
    let obs = ObservedProgramData {
        deploy_slot: 1_000,
        upgrade_authority: None,
        elf_with_slack: elf0.to_vec(),
    };
    let mut health_map = BTreeMap::new();
    health_map.insert(
        ESC_0.into(),
        monitor.evaluate_at(
            &adapters_file.adapters[0],
            &adapters_file.registry_sha256().unwrap(),
            &[obs.clone(), obs],
            510_000,
        ),
    );
    let reg_map = BTreeMap::from([(ESC_0.into(), 0u16)]);
    let empty_indexed = index_window(
        &[],
        &reg_map,
        &BTreeMap::new(),
        500_000,
        510_000,
        500_000_000,
    );
    let mut sol_usd = sol_usd_3_feeds(16_000_000_000, 1_800_000_120, 509_995);
    sol_usd.sol_usd_at_last_swap_e8 = Some(15_000_000_000); // > 300 bps SOL drift!

    let payload = build_snapshot_payload(&SnapshotBuildInput {
        env: OracleEnv::Dev,
        cluster_genesis_hash: GENESIS,
        finalized_slot: 510_000,
        finalized_blockhash: "11111111111111111111111111111111",
        window_start_slot: 500_000,
        timestamp: 1_800_000_120,
        ttl_s: 240,
        sequence: 1,
        prev_snapshot_sha256: GENESIS_PREV_SNAPSHOT_SHA256,
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        adapter_health: &health_map,
        avg_7d_daily_volume_lamports: &BTreeMap::new(),
        tracked_assets: &["ZPH".into()],
        ever_observed_assets: &BTreeSet::from(["ZPH".into()]),
        indexed: &empty_indexed,
        sol_usd: &sol_usd,
    })
    .unwrap();
    let zph = &payload["assets"][0];
    assert_eq!(zph["status"], json!("STALE"));
    assert!(zph["spot_sol_e8"].is_null());
    assert!(zph["ma_24h_sol_e8"].is_null());
    assert_eq!(zph["sol_drift_since_last_swap"], json!(true));
    assert_eq!(zph["sources"][0]["status"], json!("INFORMATIONAL"));
    assert_eq!(zph["sources"][0]["weight_applied_bps"], json!(0));
}

#[test]
fn r2_m3_p1_01_and_p2_tls_pyth_prev_replay_and_key_rotation() {
    let now = 1_800_000_000i64;

    // 1. R2-M3-P2-01: combine_sol_usd clears pyth_price_e8 when stale or mismatched!
    let mut mismatch_pyth = sol_usd_3_feeds(15_000_000_000, now, 209_995);
    mismatch_pyth.pyth_price_e8 = Some(99_000_000_000); // contradicts feed sample!
    let (_p, st_mis, obj_mis) = combine_sol_usd(&mismatch_pyth, now, 210_000);
    assert_eq!(st_mis, "DEGRADED");
    assert!(obj_mis["pyth_price_e8"].is_null());
    assert!(obj_mis["pyth_slot"].is_null());

    let mut stale_pyth = sol_usd_3_feeds(15_000_000_000, now, 209_995);
    stale_pyth.pyth_slot = Some(100_000); // stale slot
    let (_p2, st_stale, obj_stale) = combine_sol_usd(&stale_pyth, now, 210_000);
    assert_eq!(st_stale, "DEGRADED");
    assert!(obj_stale["pyth_price_e8"].is_null());
    assert!(obj_stale["pyth_slot"].is_null());

    // 2. N-O2: Rotating delegated key_id on same (env, genesis) continues sequence 1 -> 2!
    let dir = temp_dir("key_rotation");
    let state_path = dir.join("signer.state.json");
    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let del_sk_1 = SigningKey::from_bytes(&[0x33; 32]);
    let del_sk_2 = SigningKey::from_bytes(&[0x44; 32]);
    let cert1 = issue_delegation_certificate(
        &dev_root,
        &bs58::encode(del_sk_1.verifying_key().to_bytes()).into_string(),
        OracleEnv::Dev,
        GENESIS,
        "key-rot-1",
        now - 3600,
        now + 86_400,
    )
    .unwrap();
    let cert2 = issue_delegation_certificate(
        &dev_root,
        &bs58::encode(del_sk_2.verifying_key().to_bytes()).into_string(),
        OracleEnv::Dev,
        GENESIS,
        "key-rot-2",
        now - 3600,
        now + 86_400,
    )
    .unwrap();

    let mut signer1 = IsolatedOracleSigner::open_persistent(
        del_sk_1,
        cert1,
        OracleEnv::Dev,
        GENESIS.into(),
        state_path.clone(),
        true,
    )
    .unwrap();
    let p1 = json!({
        "domain": "parnote-oracle-v1",
        "version": 1,
        "env": "dev",
        "cluster_genesis_hash": GENESIS,
        "sequence": 1,
        "prev_snapshot_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
        "timestamp": now,
        "expires_at": now + 240,
        "window_start_slot": 200_000,
        "finalized_slot": 210_000,
        "finalized_blockhash": "11111111111111111111111111111111",
        "claims_root_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
        "registry_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
        "assets": []
    });
    let (sha1, _) = signer1.sign_snapshot_at(&p1, now).unwrap();

    // Rotate to del_sk_2 ("key-rot-2") using same state file -> MUST continue at sequence 2!
    let mut signer2 = IsolatedOracleSigner::open_persistent(
        del_sk_2,
        cert2,
        OracleEnv::Dev,
        GENESIS.into(),
        state_path,
        false,
    )
    .unwrap();
    assert_eq!(signer2.next_sequence(), 2);
    assert_eq!(signer2.prev_snapshot_sha256(), sha1);
    assert!(
        signer2.sign_snapshot_at(&p1, now).is_err(),
        "rotated key MUST NOT reset to sequence 1"
    );
    let mut p2 = p1.clone();
    p2["sequence"] = json!(2);
    p2["prev_snapshot_sha256"] = json!(sha1);
    assert!(signer2.sign_snapshot_at(&p2, now).is_ok());

    // 3. R2-M3-P1-01: oracle-collector rejects plaintext http:// RPC on --env prod!
    let out = Command::new(env!("CARGO_BIN_EXE_oracle-collector"))
        .args([
            "--env",
            "prod",
            "--adapters-file",
            "/tmp/a.json",
            "--monitor-state",
            "/tmp/m.json",
            "--delegated-key-file",
            "/tmp/k.hex",
            "--delegation-cert-file",
            "/tmp/c.json",
            "--signer-state",
            "/tmp/s.json",
            "--out-dir",
            "/tmp/out",
            "--rpc",
            "http://rpc1.example.com",
            "--rpc",
            "https://rpc2.example.org",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "oracle-collector MUST reject plaintext http:// RPC when --env prod"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("https://"),
        "error message should mention https://"
    );

    // 4. N-O1: ReplayContext::from_prev_snapshot extracts previously quarantined adapters!
    let elf = b"escrow-v3-elf";
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![CuratedAdapter {
            adapter_id: "quar-adapter".into(),
            program_id: ESC_50.into(),
            deployer_fee_bps: 50,
            upgrade_authority: None,
            elf_sha256: hex::encode(Sha256::digest(elf)),
            elf_len: elf.len(),
            pinned_deploy_slot: 1_000,
            tier: AdapterTier::Established,
        }],
    };
    let reg_sha = adapters_file.registry_sha256().unwrap();
    let prev_snap = parnote_oracle_verify::snapshot::VerifiedSnapshot {
        env: OracleEnv::Dev,
        sequence: 1,
        delegated_pubkey_b58: "11111111111111111111111111111111".into(),
        timestamp: now,
        expires_at: now + 240,
        window_start_slot: 200_000,
        finalized_slot: 210_000,
        finalized_blockhash: "11111111111111111111111111111111".into(),
        claims_root_sha256: GENESIS_PREV_SNAPSHOT_SHA256.into(),
        registry_sha256: reg_sha,
        prev_snapshot_sha256: GENESIS_PREV_SNAPSHOT_SHA256.into(),
        payload_jcs: "{}".into(),
        payload_sha256_hex: GENESIS_PREV_SNAPSHOT_SHA256.into(),
        payload: json!({
            "assets": [{
                "asset": "ZPH",
                "sources": [{
                    "program_id": ESC_50,
                    "status": "QUARANTINED",
                    "quarantine_since_slot": 200_371
                }]
            }]
        }),
    };
    let ctx = ReplayContext::from_prev_snapshot(&prev_snap, &adapters_file);
    assert_eq!(
        ctx.previously_quarantined_adapters.get(ESC_50),
        Some(&200_371)
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Builds two distinct-host mock RPCs serving one upgradeable adapter whose
/// `ProgramData` carries `elf` deployed at `deploy_slot`, with no transactions.
fn g3_f15_rpcs(
    esc_bytes: [u8; 32],
    pd_bytes: [u8; 32],
    elf: &[u8],
    deploy_slot: u64,
    blockhashes: &BTreeMap<u64, String>,
) -> (MockRawSolanaRpc, MockRawSolanaRpc) {
    let mut prog_data_ptr = Vec::with_capacity(36);
    prog_data_ptr.extend_from_slice(&2u32.to_le_bytes());
    prog_data_ptr.extend_from_slice(&pd_bytes);
    let mut pd_raw = Vec::with_capacity(45 + elf.len());
    pd_raw.extend_from_slice(&3u32.to_le_bytes());
    pd_raw.extend_from_slice(&deploy_slot.to_le_bytes());
    pd_raw.push(0u8); // upgrade_authority = None
    pd_raw.extend_from_slice(&[0u8; 32]);
    pd_raw.extend_from_slice(elf);
    let mut accounts = BTreeMap::new();
    accounts.insert(
        bs58::encode(esc_bytes).into_string(),
        (BPF_LOADER_UPGRADEABLE_ID.into(), prog_data_ptr),
    );
    accounts.insert(
        bs58::encode(pd_bytes).into_string(),
        (BPF_LOADER_UPGRADEABLE_ID.into(), pd_raw),
    );
    let mk = |url: &str| MockRawSolanaRpc {
        url: url.into(),
        genesis: GENESIS.into(),
        blockhashes: blockhashes.clone(),
        accounts: accounts.clone(),
        sigs_by_addr: BTreeMap::new(),
        txs_by_sig: BTreeMap::new(),
    };
    (
        mk("https://rpc-one.provider-a.example"),
        mk("https://rpc-two.provider-b.org"),
    )
}

/// `G3-F15`: the transition cycle in which an adapter is newly quarantined by a
/// disguised intra-cycle flip-flop (pinned ELF restored, only `ProgramData.slot`
/// moved) MUST replay byte-for-byte when chained to the preceding clean snapshot:
/// the signer's cutoff is `last_verified_clean_slot + 1 = prev.finalized_slot + 1`,
/// and `ReplayContext::from_prev_snapshot` must now derive that clean slot.
#[test]
fn g3_f15_transition_cycle_replay_reproduces_signer_cutoff() {
    let dir = temp_dir("g3_f15_transition");
    let esc_bytes = [0x61u8; 32];
    let esc_pid = bs58::encode(esc_bytes).into_string();
    let pd_bytes = [0x62u8; 32];
    let elf = b"parnote-escrow-ed25519-g3-f15-v3";
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![CuratedAdapter {
            adapter_id: "g3-f15-or03".into(),
            program_id: esc_pid.clone(),
            deployer_fee_bps: 10,
            upgrade_authority: None,
            elf_sha256: hex::encode(Sha256::digest(elf)),
            elf_len: elf.len(),
            pinned_deploy_slot: 1_000,
            tier: AdapterTier::Probation,
        }],
    };

    const F1: u64 = 210_000; // clean cycle finalized slot (live: seq 47)
    const F2: u64 = 210_512; // transition cycle finalized slot (live: seq 48)
    const FLIP_RESTORE_SLOT: u64 = 210_027; // final ProgramData.slot after the flip-flop
    let blockhashes = BTreeMap::from([
        (
            F1,
            "FinalizedBlockhash1111111111111111111111111".to_string(),
        ),
        (
            F2,
            "FinalizedBlockhash2222222222222222222222222".to_string(),
        ),
    ]);

    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let del_pk = bs58::encode(del_sk.verifying_key().to_bytes()).into_string();
    let now = 1_800_000_000i64;
    let cert = issue_delegation_certificate(
        &dev_root,
        &del_pk,
        OracleEnv::Dev,
        GENESIS,
        "dev-g3-f15-key",
        now - 10_000,
        now + 86_400,
    )
    .unwrap();
    let mut monitor = AdapterMonitor::open_persistent(dir.join("monitor.state.json")).unwrap();
    let mut signer = IsolatedOracleSigner::open_persistent(
        del_sk,
        cert,
        OracleEnv::Dev,
        GENESIS.into(),
        dir.join("signer.state.json"),
        true,
    )
    .unwrap();
    let policy = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: GENESIS.into(),
    };
    let avg_7d = BTreeMap::from([(esc_pid.clone(), 0u64)]);
    let enabled = BTreeSet::from(["ZPH".into()]);
    let tracked = vec!["ZPH".into()];

    // Cycle 1 (sequence 1): adapter clean at the pinned slot.
    let sol_usd_1 = sol_usd_3_feeds(15_000_000_000, now, F1 - 5);
    let (a1, b1) = g3_f15_rpcs(esc_bytes, pd_bytes, elf, 1_000, &blockhashes);
    let cfg1 = CollectorCycleConfig {
        env: OracleEnv::Dev,
        expected_genesis_hash: GENESIS,
        window_start_slot: F1 - 10_000,
        finalized_slot: F1,
        timestamp: Some(now),
        sign_now_utc: Some(now),
        clock: None,
        ttl_s: 240,
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &tracked,
        enabled_assets: &enabled,
        ever_observed_assets: &enabled,
        sol_usd: &sol_usd_1,
        sol_usd_source: None,
    };
    let out1 = run_collector_cycle(&[&a1, &b1], &mut monitor, &mut signer, &cfg1, None).unwrap();
    assert_eq!(out1.sequence, 1);
    assert_eq!(monitor.last_verified_clean_slot(&esc_pid), Some(F1));

    // Cycle 2 (sequence 2): ELF byte-identical to the pin, only ProgramData.slot moved.
    let now2 = now + 60;
    let sol_usd_2 = sol_usd_3_feeds(15_000_000_000, now2, F2 - 5);
    let (a2, b2) = g3_f15_rpcs(esc_bytes, pd_bytes, elf, FLIP_RESTORE_SLOT, &blockhashes);
    let cfg2 = CollectorCycleConfig {
        window_start_slot: F2 - 10_000,
        finalized_slot: F2,
        timestamp: Some(now2),
        sign_now_utc: Some(now2),
        sol_usd: &sol_usd_2,
        ..cfg1
    };
    let out2 = run_collector_cycle(&[&a2, &b2], &mut monitor, &mut signer, &cfg2, None).unwrap();
    assert_eq!(out2.sequence, 2);
    let src2 = &out2.signed_envelope["payload"]["assets"][0]["sources"][0];
    assert_eq!(src2["status"], json!("QUARANTINED"));
    assert_eq!(
        src2["quarantine_since_slot"],
        json!(F1 + 1),
        "signer cutoff MUST be last_verified_clean_slot + 1 = prev.finalized_slot + 1"
    );

    let prev_verified = verify_snapshot_raw(&out1.signed_json, &policy, None, now + 5).unwrap();
    let verified2 = verify_snapshot_raw(&out2.signed_json, &policy, None, now2 + 5).unwrap();

    // The fix: the clean slot is derived from the immediately preceding snapshot.
    let ctx = ReplayContext::from_prev_snapshot(&prev_verified, &adapters_file);
    assert_eq!(ctx.last_verified_clean_slots.get(&esc_pid), Some(&F1));
    assert!(ctx.previously_quarantined_adapters.is_empty());
    let report = replay_verify_snapshot(&verified2, &adapters_file, &[&a2, &b2], GENESIS, &ctx)
        .expect("transition cycle MUST replay byte-for-byte when chained to the clean predecessor");
    assert!(report.exact_payload_match);
    assert_eq!(report.payload_jcs_sha256, out2.payload_sha256);

    // Negative control: the pre-fix context (no clean slot) computes the cutoff
    // from the observed slot (210_027 != 210_001) and MUST diverge.
    let pre_fix_ctx = ReplayContext {
        last_verified_clean_slots: BTreeMap::new(),
        ..ctx.clone()
    };
    let err = replay_verify_snapshot(
        &verified2,
        &adapters_file,
        &[&a2, &b2],
        GENESIS,
        &pre_fix_ctx,
    )
    .expect_err("replay without the predecessor's clean slot MUST NOT reproduce the cutoff");
    assert!(
        err.contains("payload_jcs diverged"),
        "unexpected error: {err}"
    );

    // The sticky cycle after it still replays via the quarantine carry-over and
    // derives no clean slot for the quarantined adapter.
    let ctx3 = ReplayContext::from_prev_snapshot(&verified2, &adapters_file);
    assert_eq!(
        ctx3.previously_quarantined_adapters.get(&esc_pid),
        Some(&(F1 + 1))
    );
    assert!(ctx3.last_verified_clean_slots.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

/// `G3-F15`: only `ACTIVE`/`PROBATION`/`INFORMATIONAL` listings (in every asset)
/// yield a clean slot; `UNVERIFIED` and a `registry_sha256` mismatch yield none.
#[test]
fn g3_f15_from_prev_snapshot_clean_slot_rules() {
    let now = 1_800_000_000i64;
    let elf = b"escrow-v3-elf";
    let mk_adapter = |id: &str, pid: &str| CuratedAdapter {
        adapter_id: id.into(),
        program_id: pid.into(),
        deployer_fee_bps: 50,
        upgrade_authority: None,
        elf_sha256: hex::encode(Sha256::digest(elf)),
        elf_len: elf.len(),
        pinned_deploy_slot: 1_000,
        tier: AdapterTier::Established,
    };
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![mk_adapter("a", ESC_50), mk_adapter("b", ESC_0)],
    };
    let mk_prev = |registry_sha256: String, payload: Value| {
        parnote_oracle_verify::snapshot::VerifiedSnapshot {
            env: OracleEnv::Dev,
            sequence: 7,
            delegated_pubkey_b58: "11111111111111111111111111111111".into(),
            timestamp: now,
            expires_at: now + 240,
            window_start_slot: 200_000,
            finalized_slot: 210_000,
            finalized_blockhash: "11111111111111111111111111111111".into(),
            claims_root_sha256: GENESIS_PREV_SNAPSHOT_SHA256.into(),
            registry_sha256,
            prev_snapshot_sha256: GENESIS_PREV_SNAPSHOT_SHA256.into(),
            payload_jcs: "{}".into(),
            payload_sha256_hex: GENESIS_PREV_SNAPSHOT_SHA256.into(),
            payload,
        }
    };
    let reg_sha = adapters_file.registry_sha256().unwrap();
    let payload = json!({
        "assets": [
            { "asset": "ZPH", "sources": [
                { "program_id": ESC_50, "status": "ACTIVE" },
                { "program_id": ESC_0, "status": "PROBATION" }
            ]},
            { "asset": "ZSD", "sources": [
                { "program_id": ESC_50, "status": "ACTIVE" },
                { "program_id": ESC_0, "status": "UNVERIFIED" }
            ]}
        ]
    });
    let ctx = ReplayContext::from_prev_snapshot(&mk_prev(reg_sha, payload.clone()), &adapters_file);
    assert_eq!(
        ctx.last_verified_clean_slots,
        BTreeMap::from([(ESC_50.to_string(), 210_000)])
    );

    let other = mk_prev(GENESIS_PREV_SNAPSHOT_SHA256.into(), payload);
    let ctx = ReplayContext::from_prev_snapshot(&other, &adapters_file);
    assert!(ctx.last_verified_clean_slots.is_empty());
    assert!(ctx.previously_quarantined_adapters.is_empty());
}

#[test]
fn t3_1_oracle_api_bounded_store_and_expired_chain_gap_recovery() {
    let dir = temp_dir("api_gap_recovery");
    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let del_pk = bs58::encode(del_sk.verifying_key().to_bytes()).into_string();
    let t0 = 1_800_000_000i64;
    let cert = issue_delegation_certificate(
        &dev_root,
        &del_pk,
        OracleEnv::Dev,
        GENESIS,
        "gap-key",
        t0 - 3600,
        t0 + 86_400,
    )
    .unwrap();
    let mut signer =
        IsolatedOracleSigner::new(del_sk, cert, OracleEnv::Dev, GENESIS.into()).unwrap();
    let policy = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: GENESIS.into(),
    };

    let make_snap = |signer: &mut IsolatedOracleSigner, seq: u64, prev_sha: &str, ts: i64| {
        let p = json!({
            "domain": "parnote-oracle-v1",
            "version": 1,
            "env": "dev",
            "cluster_genesis_hash": GENESIS,
            "sequence": seq,
            "prev_snapshot_sha256": prev_sha,
            "timestamp": ts,
            "expires_at": ts + 240,
            "window_start_slot": 200_000,
            "finalized_slot": 210_000 + seq * 10,
            "finalized_blockhash": "11111111111111111111111111111111",
            "claims_root_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
            "registry_sha256": GENESIS_PREV_SNAPSHOT_SHA256,
            "assets": []
        });
        let (sha, env) = signer.sign_snapshot_at(&p, ts).unwrap();
        (sha, serde_json::to_string(&env).unwrap())
    };

    let (sha1, s1) = make_snap(&mut signer, 1, GENESIS_PREV_SNAPSHOT_SHA256, t0);
    let (sha2, s2) = make_snap(&mut signer, 2, &sha1, t0 + 100);
    let (sha3, s3) = make_snap(&mut signer, 3, &sha2, t0 + 200);
    let (sha4, s4) = make_snap(&mut signer, 4, &sha3, t0 + 600);
    let (sha5, s5) = make_snap(&mut signer, 5, &sha4, t0 + 700);
    let (_sha6, s6) = make_snap(&mut signer, 6, &sha5, t0 + 1_200);

    // 1. Store bounded to capacity = 3, loads seq 1 at t0 + 10.
    let store = Arc::new(RwLock::new(SnapshotStore::with_capacity(3)));
    fs::write(dir.join("snapshot_1.json"), &s1).unwrap();
    assert_eq!(
        SnapshotStore::reload_verified_dir_locked(&store, &dir, &policy, t0 + 10),
        1
    );
    assert_eq!(store.read().unwrap().latest_sequence(), Some(1));

    // 2. Write seq 2, 3 (expired at t0 + 650) and seq 4 (fresh at t0 + 650):
    //    reload_verified_dir_locked MUST cryptographically bridge expired 2->3 and publish 4!
    fs::write(dir.join("snapshot_2.json"), &s2).unwrap();
    fs::write(dir.join("snapshot_3.json"), &s3).unwrap();
    fs::write(dir.join("snapshot_4.json"), &s4).unwrap();
    assert!(SnapshotStore::reload_verified_dir_locked(&store, &dir, &policy, t0 + 650) >= 1);
    {
        let g = store.read().unwrap();
        assert_eq!(g.latest_sequence(), Some(4));
        assert!(
            g.stored_count() <= 3,
            "by_seq must stay bounded at capacity 3"
        );
        assert!(g.get(1).is_none(), "oldest seq 1 must have been evicted");
        assert!(g.get(4).is_some(), "latest seq 4 must remain present");
    }

    // 3. While seq 4 is still fresh (t0 + 700 < t0 + 840), a gap (missing seq 5, only seq 6 if fresh)
    //    MUST NOT skip; once seq 4 has expired (t0 + 1250 >= t0 + 840) and seq 5 is absent,
    //    re-anchoring to fresh valid seq 6 succeeds!
    let _ = fs::remove_file(dir.join("snapshot_5.json"));
    fs::write(dir.join("snapshot_6.json"), &s6).unwrap();
    // At t0 + 1250, seq 4 is expired (expires at t0 + 840) and seq 6 is fresh (expires at t0 + 1440).
    assert_eq!(
        SnapshotStore::reload_verified_dir_locked(&store, &dir, &policy, t0 + 1_250),
        1
    );
    assert_eq!(store.read().unwrap().latest_sequence(), Some(6));
    // Unused variable silence
    let _ = s5;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t3_1_collector_closed_program_data_quarantines_and_pin_update_resets_clean_slot() {
    let dir = temp_dir("closed_pd_collector");
    let esc_bytes = [0x81u8; 32];
    let esc_pid = bs58::encode(esc_bytes).into_string();
    let pd_bytes = [0x82u8; 32];
    let elf = b"parnote-escrow-closed-pd-test-v3";
    let mut adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![CuratedAdapter {
            adapter_id: "closed-pd-test".into(),
            program_id: esc_pid.clone(),
            deployer_fee_bps: 50,
            upgrade_authority: None,
            elf_sha256: hex::encode(Sha256::digest(elf)),
            elf_len: elf.len(),
            pinned_deploy_slot: 1_000,
            tier: AdapterTier::Established,
        }],
    };
    const F1: u64 = 210_000;
    const F2: u64 = 210_500;
    let blockhashes = BTreeMap::from([
        (F1, "BlockhashClosed111111111111111111111111111".to_string()),
        (F2, "BlockhashClosed222222222222222222222222222".to_string()),
    ]);

    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let del_sk = SigningKey::from_bytes(&[0x33; 32]);
    let del_pk = bs58::encode(del_sk.verifying_key().to_bytes()).into_string();
    let now = 1_800_000_000i64;
    let cert = issue_delegation_certificate(
        &dev_root,
        &del_pk,
        OracleEnv::Dev,
        GENESIS,
        "closed-pd-key",
        now - 10_000,
        now + 86_400,
    )
    .unwrap();
    let mut monitor = AdapterMonitor::open_persistent(dir.join("monitor.state.json")).unwrap();
    let mut signer = IsolatedOracleSigner::open_persistent(
        del_sk,
        cert,
        OracleEnv::Dev,
        GENESIS.into(),
        dir.join("signer.state.json"),
        true,
    )
    .unwrap();
    let policy = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: GENESIS.into(),
    };
    let avg_7d = BTreeMap::from([(esc_pid.clone(), 10 * LAMPORTS_PER_SOL)]);
    let enabled = BTreeSet::from(["ZPH".into()]);
    let tracked = vec!["ZPH".into()];

    // Cycle 1: adapter is clean at F1.
    let sol_usd_1 = sol_usd_3_feeds(15_000_000_000, now, F1 - 5);
    let (a1, b1) = g3_f15_rpcs(esc_bytes, pd_bytes, elf, 1_000, &blockhashes);
    let cfg1 = CollectorCycleConfig {
        env: OracleEnv::Dev,
        expected_genesis_hash: GENESIS,
        window_start_slot: F1 - 10_000,
        finalized_slot: F1,
        timestamp: Some(now),
        sign_now_utc: Some(now),
        clock: None,
        ttl_s: 240,
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &tracked,
        enabled_assets: &enabled,
        ever_observed_assets: &enabled,
        sol_usd: &sol_usd_1,
        sol_usd_source: None,
    };
    let out1 = run_collector_cycle(&[&a1, &b1], &mut monitor, &mut signer, &cfg1, None).unwrap();
    assert_eq!(monitor.last_verified_clean_slot(&esc_pid), Some(F1));

    // Cycle 2: ProgramData is CLOSED (removed) on both RPCs -> MUST quarantine deterministically (NOT UNVERIFIED)!
    let mut a2 = a1;
    let mut b2 = b1;
    let pd_b58 = bs58::encode(pd_bytes).into_string();
    a2.accounts.remove(&pd_b58);
    b2.accounts.remove(&pd_b58);
    let now2 = now + 60;
    let sol_usd_2 = sol_usd_3_feeds(15_000_000_000, now2, F2 - 5);
    let cfg2 = CollectorCycleConfig {
        window_start_slot: F2 - 10_000,
        finalized_slot: F2,
        timestamp: Some(now2),
        sign_now_utc: Some(now2),
        sol_usd: &sol_usd_2,
        ..cfg1
    };
    let out2 = run_collector_cycle(&[&a2, &b2], &mut monitor, &mut signer, &cfg2, None).unwrap();
    let src2 = &out2.signed_envelope["payload"]["assets"][0]["sources"][0];
    assert_eq!(src2["status"], json!("QUARANTINED"));
    assert_eq!(src2["quarantine_since_slot"], json!(F1 + 1));

    // Replay cycle 2 chained to cycle 1 MUST match byte-for-byte!
    let prev_v = verify_snapshot_raw(&out1.signed_json, &policy, None, now + 5).unwrap();
    let cur_v = verify_snapshot_raw(&out2.signed_json, &policy, None, now2 + 5).unwrap();
    let ctx = ReplayContext::from_prev_snapshot(&prev_v, &adapters_file);
    let rep = replay_verify_snapshot(&cur_v, &adapters_file, &[&a2, &b2], GENESIS, &ctx)
        .expect("closed ProgramData quarantine cycle must replay byte-for-byte");
    assert!(rep.exact_payload_match);

    // Updating the adapter pin MUST clear the stale clean slot from the old pin!
    adapters_file.adapters[0].pinned_deploy_slot = F2 + 100;
    let new_reg_sha = adapters_file.registry_sha256().unwrap();
    let h_after_pin_bump = monitor.evaluate_observations_at(
        &adapters_file.adapters[0],
        &new_reg_sha,
        &[
            parnote_oracle_services::adapters::ProgramDataLeg::Invalid("closed".into()),
            parnote_oracle_services::adapters::ProgramDataLeg::Invalid("closed".into()),
        ],
        F2 + 200,
    );
    assert_eq!(h_after_pin_bump.status, AdapterRuntimeStatus::Quarantined);
    assert_eq!(
        h_after_pin_bump.quarantine_since_slot,
        Some(0),
        "stale clean slot from old pin must not leak into new pin's cutoff"
    );
    assert!(monitor.last_verified_clean_slot(&esc_pid).is_none());

    let _ = fs::remove_dir_all(&dir);
}

/// All four Zephyr assets (`ZPH`, `ZRS`, `ZSD`, `ZYS`) through the real collector
/// pipeline and the independent 2-RPC replay:
/// - assets with swaps are priced in `/SOL` and USD, cross-rated, and replay byte-for-byte
///   with a default `ReplayContext` (the asset set comes from the signed payload);
/// - assets without any swap ever are `UNINITIALIZED` with `null` prices, and become
///   `STALE` only after a first swap has aged out of the 24h window;
/// - a `ZPH`-only snapshot over the very same window (which holds a `ZSD` swap) still
///   replays, so the wider collector default stays backward-compatible.
#[test]
fn zephyr_all_four_assets_priced_replayed_and_backward_compatible() {
    let dir = temp_dir("zephyr_four_assets");
    let esc_bytes = [0x71u8; 32];
    let esc_pid = bs58::encode(esc_bytes).into_string();
    let pd_bytes = [0x72u8; 32];
    let alice = bs58::encode([0x51u8; 32]).into_string();
    let bob = bs58::encode([0x52u8; 32]).into_string();
    let elf = b"parnote-escrow-ed25519-four-assets-v3";
    let adapters_file = CuratedAdaptersFile {
        version: 1,
        adapters: vec![CuratedAdapter {
            adapter_id: "parnote-escrow-50bps".into(),
            program_id: esc_pid.clone(),
            deployer_fee_bps: 50,
            upgrade_authority: None,
            elf_sha256: hex::encode(Sha256::digest(elf)),
            elf_len: elf.len(),
            pinned_deploy_slot: 1_000,
            tier: AdapterTier::Established,
        }],
    };

    const F1: u64 = 210_000;
    const F2: u64 = 510_000; // > 24h (216,000 slots) after both claims
    let blockhashes = BTreeMap::from([
        (
            F1,
            "FinalizedBlockhash1111111111111111111111111".to_string(),
        ),
        (
            F2,
            "FinalizedBlockhash2222222222222222222222222".to_string(),
        ),
    ]);
    let (mut rpc1, mut rpc2) = g3_f15_rpcs(esc_bytes, pd_bytes, elf, 1_000, &blockhashes);

    // One real bilateral swap (derived PDA, raw getTransaction JSON) per priced asset.
    let payout = 2 * LAMPORTS_PER_SOL;
    let mut sigs = Vec::new();
    for (token, target, init_slot) in [
        ("ZPH", 100_000_000_000_000u64, 200_000u64), // about 50 ZPH per SOL
        ("ZSD", 8_000_000_000_000u64, 200_400u64),   // about 4 ZSD per SOL
    ] {
        let tag = format!("zephyr:{token}");
        let terms_raw =
            encode_swap_terms_v3_minimal(&tag, &alice, &bob, payout, 5_000_000, target, 1).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(TERMS_TAG);
        hasher.update(esc_bytes);
        hasher.update(terms_raw);
        let terms_hash: [u8; 32] = hasher.finalize().into();
        let (pda_bytes, _) =
            find_program_address(&[ESCROW_STATE_SEED, &terms_hash], &esc_bytes).unwrap();
        let state_pda = bs58::encode(pda_bytes).into_string();
        let realized = realized_price_e8(target, payout, 12, 50).unwrap();
        let memo = format!(
            "PNQ1:{token}:{state_pda}:{}:{}",
            snap_bid(realized).unwrap(),
            snap_ask(realized).unwrap()
        );
        let mut init_data = vec![0x00u8];
        init_data.extend_from_slice(&terms_raw);
        let mut claim_data = vec![0x02u8];
        claim_data.extend_from_slice(&[0x99u8; 32]);
        let txs = [
            (
                "init",
                init_slot,
                make_raw_tx_json(
                    init_slot,
                    vec![&alice, &state_pda, &esc_pid],
                    1,
                    vec![(2, vec![0, 1], init_data)],
                ),
            ),
            (
                "sr",
                init_slot + 50,
                make_raw_tx_json(
                    init_slot + 50,
                    vec![&alice, &state_pda, &esc_pid, SPL_MEMO_V2_PROGRAM_ID],
                    1,
                    vec![
                        (2, vec![1, 0], vec![0x01]),
                        (3, vec![], memo.as_bytes().to_vec()),
                    ],
                ),
            ),
            (
                "claim",
                init_slot + 300,
                make_raw_tx_json(
                    init_slot + 300,
                    vec![&bob, &state_pda, &esc_pid, SPL_MEMO_V2_PROGRAM_ID],
                    1,
                    vec![
                        (2, vec![1, 0], claim_data),
                        (3, vec![], memo.as_bytes().to_vec()),
                    ],
                ),
            ),
        ];
        for (kind, slot, tx) in txs {
            let signature = format!("sig-{token}-{kind}");
            for rpc in [&mut rpc1, &mut rpc2] {
                rpc.txs_by_sig.insert(signature.clone(), tx.clone());
            }
            sigs.push(RpcSignatureInfo {
                signature,
                slot,
                err: None,
            });
        }
    }
    sigs.sort_by_key(|s| std::cmp::Reverse(s.slot)); // newest first, as the RPC returns them
    for rpc in [&mut rpc1, &mut rpc2] {
        rpc.sigs_by_addr.insert(esc_pid.clone(), sigs.clone());
    }

    let dev_root = SigningKey::from_bytes(&[0x11; 32]);
    let prod_root = SigningKey::from_bytes(&[0x22; 32]);
    let now = 1_800_000_000i64;
    let policy = VerificationPolicy {
        env: OracleEnv::Dev,
        dev_root_pubkey_b58: bs58::encode(dev_root.verifying_key().to_bytes()).into_string(),
        prod_root_pubkey_b58: bs58::encode(prod_root.verifying_key().to_bytes()).into_string(),
        expected_cluster_genesis_hash: GENESIS.into(),
    };
    let new_signer = |name: &str| {
        let del_sk = SigningKey::from_bytes(&[0x33; 32]);
        let del_pk = bs58::encode(del_sk.verifying_key().to_bytes()).into_string();
        let cert = issue_delegation_certificate(
            &dev_root,
            &del_pk,
            OracleEnv::Dev,
            GENESIS,
            "dev-four-assets-key",
            now - 10_000,
            now + 86_400,
        )
        .unwrap();
        IsolatedOracleSigner::open_persistent(
            del_sk,
            cert,
            OracleEnv::Dev,
            GENESIS.into(),
            dir.join(format!("{name}.signer.json")),
            true,
        )
        .unwrap()
    };

    let avg_7d = BTreeMap::from([(esc_pid.clone(), 2 * LAMPORTS_PER_SOL)]);
    let enabled = zephyr_assets();
    let tracked: Vec<String> = enabled.iter().cloned().collect();
    assert_eq!(tracked, ["ZPH", "ZRS", "ZSD", "ZYS"]);
    let sol_usd_1 = sol_usd_3_feeds(15_000_000_000, now, F1 - 5);
    let replay_ctx = ReplayContext {
        sol_usd_at_last_swap_e8: sol_usd_1.sol_usd_at_last_swap_e8,
        max_feed_age_s: Some(sol_usd_1.max_feed_age_s),
        ..ReplayContext::default()
    };

    // Cycle 1: nothing observed before (genesis), swaps for ZPH and ZSD in the window.
    let mut signer = new_signer("four");
    let mut monitor = AdapterMonitor::open_persistent(dir.join("four.monitor.json")).unwrap();
    let ever_1 = ever_observed_from_prev_snapshot(None, signer.prev_snapshot_sha256());
    assert!(ever_1.is_empty());
    let cfg1 = CollectorCycleConfig {
        env: OracleEnv::Dev,
        expected_genesis_hash: GENESIS,
        window_start_slot: F1 - 10_000,
        finalized_slot: F1,
        timestamp: Some(now),
        sign_now_utc: Some(now),
        clock: None,
        ttl_s: 240,
        min_payout_lamports: 500_000_000,
        adapters_file: &adapters_file,
        avg_7d_daily_volume_lamports: &avg_7d,
        tracked_assets: &tracked,
        enabled_assets: &enabled,
        ever_observed_assets: &ever_1,
        sol_usd: &sol_usd_1,
        sol_usd_source: None,
    };
    let out1 =
        run_collector_cycle(&[&rpc1, &rpc2], &mut monitor, &mut signer, &cfg1, None).unwrap();
    assert_eq!(out1.bilateral_claims_count, 2);
    let p1 = &out1.signed_envelope["payload"];
    let assets1 = p1["assets"].as_array().unwrap();
    let names: Vec<&str> = assets1
        .iter()
        .map(|a| a["asset"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["ZPH", "ZRS", "ZSD", "ZYS"]);
    const PRICE_KEYS: [&str; 4] = [
        "spot_sol_e8",
        "spot_usd_e8",
        "ma_24h_sol_e8",
        "ma_24h_usd_e8",
    ];
    let e8 = |a: &Value, k: &str| -> u64 { a[k].as_str().unwrap().parse().unwrap() };
    for (i, lo, hi) in [(0usize, 49u64, 51u64), (2, 3, 5)] {
        let a = &assets1[i];
        assert_eq!(a["status"], json!("OK"), "{a}");
        assert_eq!(a["bilateral_memo_swap_count"], json!(1));
        for k in ["spot_sol_e8", "ma_24h_sol_e8"] {
            let v = e8(a, k);
            assert!(v > lo * 100_000_000 && v < hi * 100_000_000, "{k}={v}");
        }
        // USD per asset = floor(SOL/USD * 1e8 / asset-per-SOL), integer-only.
        assert_eq!(
            e8(a, "spot_usd_e8"),
            asset_usd_e8(e8(a, "spot_sol_e8"), 15_000_000_000).unwrap()
        );
        assert_eq!(e8(a, "ma_24h_usd_e8"), e8(a, "spot_usd_e8"));
    }
    for i in [1usize, 3] {
        let a = &assets1[i];
        assert_eq!(a["status"], json!("UNINITIALIZED"), "{a}");
        assert_eq!(a["eligible_swap_count"], json!(0));
        assert_eq!(a["sources"].as_array().unwrap().len(), 1);
        for k in PRICE_KEYS {
            assert!(a[k].is_null(), "{k} MUST be null without swaps");
        }
    }
    let cross = p1["cross_rates"].as_array().unwrap();
    assert_eq!(cross.len(), 1);
    assert_eq!(cross[0]["base"], json!("ZPH"));
    assert_eq!(cross[0]["quote"], json!("ZSD"));
    let expected_rate = (e8(&assets1[2], "spot_sol_e8") as u128 * 100_000_000
        / e8(&assets1[0], "spot_sol_e8") as u128) as u64;
    assert_eq!(cross[0]["rate_e8"], json!(expected_rate.to_string()));

    let verified1 = verify_snapshot_raw(&out1.signed_json, &policy, None, now + 30).unwrap();
    let report1 = replay_verify_snapshot(
        &verified1,
        &adapters_file,
        &[&rpc1, &rpc2],
        GENESIS,
        &replay_ctx,
    )
    .expect("four-asset snapshot MUST replay with the default replay context");
    assert!(report1.exact_payload_match);
    assert_eq!(report1.claims_count, 2);

    // Backward compatibility: a ZPH-only collector over the same window (it holds a
    // ZSD swap) signs one asset and one claim, and still replays byte-for-byte.
    let mut legacy_signer = new_signer("legacy");
    let mut legacy_monitor =
        AdapterMonitor::open_persistent(dir.join("legacy.monitor.json")).unwrap();
    let zph_only = BTreeSet::from(["ZPH".to_string()]);
    let zph_tracked = vec!["ZPH".to_string()];
    let legacy_cfg = CollectorCycleConfig {
        tracked_assets: &zph_tracked,
        enabled_assets: &zph_only,
        ever_observed_assets: &zph_only,
        ..cfg1
    };
    let legacy = run_collector_cycle(
        &[&rpc1, &rpc2],
        &mut legacy_monitor,
        &mut legacy_signer,
        &legacy_cfg,
        None,
    )
    .unwrap();
    assert_eq!(legacy.bilateral_claims_count, 1);
    let lp = &legacy.signed_envelope["payload"];
    assert_eq!(lp["assets"].as_array().unwrap().len(), 1);
    assert!(lp["cross_rates"].as_array().unwrap().is_empty());
    // The ZPH entry is identical whether or not the other assets are tracked.
    assert_eq!(lp["assets"][0], assets1[0]);
    let legacy_verified =
        verify_snapshot_raw(&legacy.signed_json, &policy, None, now + 30).unwrap();
    let legacy_report = replay_verify_snapshot(
        &legacy_verified,
        &adapters_file,
        &[&rpc1, &rpc2],
        GENESIS,
        &replay_ctx,
    )
    .expect("ZPH-only snapshot MUST keep replaying next to ZSD swaps");
    assert_eq!(legacy_report.claims_count, 1);
    // Negative control: forcing the wider asset set onto the ZPH-only snapshot
    // changes the claims root, which is why the replay baseline stays ZPH-only.
    let widened = ReplayContext {
        enabled_assets: Some(enabled.clone()),
        ..replay_ctx.clone()
    };
    let err = replay_verify_snapshot(
        &legacy_verified,
        &adapters_file,
        &[&rpc1, &rpc2],
        GENESIS,
        &widened,
    )
    .expect_err("a widened asset set MUST NOT reproduce a ZPH-only claims root");
    assert!(
        err.contains("claims_root_sha256"),
        "unexpected error: {err}"
    );

    // Cycle 2, more than 24h later with no new swap: the set carried forward from
    // the hash-chained predecessor turns ZPH and ZSD STALE; ZRS and ZYS, never
    // swapped, stay UNINITIALIZED. All prices are null and the snapshot replays.
    let ever_2 =
        ever_observed_from_prev_snapshot(Some(&out1.signed_json), signer.prev_snapshot_sha256());
    assert_eq!(
        ever_2,
        BTreeSet::from(["ZPH".to_string(), "ZSD".to_string()])
    );
    let now2 = now + 120;
    let sol_usd_2 = sol_usd_3_feeds(15_000_000_000, now2, F2 - 5);
    let cfg2 = CollectorCycleConfig {
        window_start_slot: F2 - 216_000,
        finalized_slot: F2,
        timestamp: Some(now2),
        sign_now_utc: Some(now2),
        ever_observed_assets: &ever_2,
        sol_usd: &sol_usd_2,
        ..cfg1
    };
    let out2 =
        run_collector_cycle(&[&rpc1, &rpc2], &mut monitor, &mut signer, &cfg2, None).unwrap();
    assert_eq!(out2.sequence, 2);
    assert_eq!(out2.bilateral_claims_count, 0);
    let p2 = &out2.signed_envelope["payload"];
    let statuses: Vec<&str> = p2["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["status"].as_str().unwrap())
        .collect();
    assert_eq!(
        statuses,
        ["STALE", "UNINITIALIZED", "STALE", "UNINITIALIZED"]
    );
    for a in p2["assets"].as_array().unwrap() {
        for k in PRICE_KEYS {
            assert!(a[k].is_null(), "{k} MUST be null without swaps in 24h");
        }
    }
    assert!(p2["cross_rates"].as_array().unwrap().is_empty());
    let verified2 = verify_snapshot_raw(&out2.signed_json, &policy, None, now2 + 30).unwrap();
    let report2 = replay_verify_snapshot(
        &verified2,
        &adapters_file,
        &[&rpc1, &rpc2],
        GENESIS,
        &replay_ctx,
    )
    .expect("zero-swap four-asset snapshot MUST replay");
    assert!(report2.exact_payload_match);

    let _ = fs::remove_dir_all(&dir);
}
