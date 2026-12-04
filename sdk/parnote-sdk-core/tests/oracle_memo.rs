// SPDX-License-Identifier: MIT OR Apache-2.0
//! `OR-01` regression suite and independent spec vector verification for
//! `ADR-005` bilateral SPL Memo v2 quote commitments (`spec/ORACLE_AND_MEMO.md`).

mod common;

use common::TestRng;
use parnote_sdk_core::{
    escrow::{
        AssetChainTag, Status, SwapTerms, T0Profile,
        ix::{self as eix, EscrowDeployment, EscrowIxKind},
        state::{EscrowFull, EscrowState},
    },
    hex,
    keys::{WalletRoot, address},
    platform::MemWal,
    solana::{
        Message, Pubkey,
        build::{TxParams, unsigned_memo_with_fallback},
        compute_budget::{
            DEADLINE_IX_CU_LIMIT, DEADLINE_IX_WITH_MEMO_CU_LIMIT, SET_READY_WITH_MEMO_CU_LIMIT,
            with_budget_explicit_price,
        },
        message::{Instruction, PACKET_LIMIT, decode_transaction},
        pubkey::well_known,
    },
    swap::{
        Action, DEFAULT_INCLUDE_ORACLE_MEMO, Observation, OracleMemo, OracleMemoConfig, Prepared, QuorumHeight,
        QuorumObs, Role, SessionParams, SwapSession, TargetObs,
        engine::{CosignRequest, SECRET_RESIGN_INTERVAL_MS},
        negotiation::new_offer,
        oracle_memo::{
            ANCHOR_TICK_E8, asset_memo_info, build_tick_grid, is_on_tick, next_tick, prev_tick, realized_price_e8,
            snap_ask, snap_bid,
        },
        rules::Clocks,
    },
    wallet::LockVerdict,
};
use serde_json::Value;

const T_START: i64 = 1_900_000_000;

fn setup_pair(deployer_fee_bps: u16) -> (WalletRoot, WalletRoot, EscrowDeployment, SwapTerms, Pubkey) {
    let mut rng = TestRng::new("or01-setup");
    let alice_root = WalletRoot::from_bytes([0x11; 64]);
    let bob_root = WalletRoot::from_bytes([0x22; 64]);
    let program_id = Pubkey([0x77; 32]);
    let fee_recipient = if deployer_fee_bps == 0 { well_known::SYSTEM_PROGRAM } else { Pubkey([0x88; 32]) };
    let deployment = EscrowDeployment::new(program_id, deployer_fee_bps, fee_recipient).unwrap();

    let a_offer = new_offer(Role::Alice, &alice_root.swap_seed(), &program_id, &mut rng);
    let b_offer = new_offer(Role::Bob, &bob_root.swap_seed(), &program_id, &mut rng);
    let alice_auth = address(&alice_root.alice_refund_auth(0));
    let bob_auth = address(&bob_root.bob_claim_auth(0));

    let terms = SwapTerms {
        asset_chain_tag: AssetChainTag::new("zephyr:ZPH").unwrap(),
        alice_refund_auth: alice_auth,
        bob_claim_auth: bob_auth,
        S_a: a_offer.spend_pub,
        S_b: b_offer.spend_pub,
        U_a: a_offer.view_pub,
        U_b: b_offer.view_pub,
        alice_salt: a_offer.salt,
        bob_salt: b_offer.salt,
        zeph_height_hint: 1000,
        payout_amount: 1_000_000_000,      // 1 SOL
        claim_stipend: 5_000_000,          // 0.005 SOL
        target_amount: 50_000_000_000_000, // 50 ZPH
        t0: T_START + 3_600,
        t_ready_deadline: T_START + 7_200,
        t2: T_START + 20_000,
        claim_window: 1_800,
        target_min_conf: 10,
    };
    let state_pda = terms.addresses(&program_id).state;
    (alice_root, bob_root, deployment, terms, state_pda)
}

fn make_full_state(terms: &SwapTerms, program: &Pubkey, status: Status, t_claim_deadline: i64) -> EscrowState {
    let addrs = terms.addresses(program);
    EscrowState::Full(EscrowFull {
        terms_hash: addrs.terms_hash,
        asset_chain_tag: terms.asset_chain_tag,
        alice_refund_auth: terms.alice_refund_auth,
        bob_claim_auth: terms.bob_claim_auth,
        S_a: terms.S_a,
        S_b: terms.S_b,
        U_a: terms.U_a,
        U_b: terms.U_b,
        alice_salt: terms.alice_salt,
        bob_salt: terms.bob_salt,
        zeph_height_hint: terms.zeph_height_hint,
        payout_amount: terms.payout_amount,
        deployer_fee: 0,
        claim_stipend: terms.claim_stipend,
        open_ts: T_START,
        t0: terms.t0,
        t_ready_deadline: terms.t_ready_deadline,
        t2: terms.t2,
        claim_window: terms.claim_window,
        t_claim_deadline,
        revealed_scalar: [0u8; 32],
        settled_at: 0,
        status,
        flags: 0,
        state_bump: addrs.state_bump,
        vault_bump: addrs.vault_bump,
    })
}

#[test]
fn oracle_memo_v1_spec_vectors_match_rust_byte_for_byte() {
    let raw = std::fs::read_to_string("../../spec/vectors/oracle_memo_v1.json")
        .expect("read spec/vectors/oracle_memo_v1.json");
    let vec: Value = serde_json::from_str(&raw).unwrap();

    // 1. Tick grid verification
    let grid = build_tick_grid();
    let tg = &vec["tick_grid"];
    assert_eq!(grid.len() as u64, tg["grid_len"].as_u64().unwrap());
    assert_eq!(grid[0], tg["first_tick_e8"].as_u64().unwrap());
    assert_eq!(*grid.last().unwrap(), tg["last_tick_e8"].as_u64().unwrap());
    assert_eq!(prev_tick(ANCHOR_TICK_E8).unwrap(), tg["anchor_prev_e8"].as_u64().unwrap());
    assert_eq!(next_tick(ANCHOR_TICK_E8).unwrap(), tg["anchor_next_e8"].as_u64().unwrap());
    for s in tg["snap_samples"].as_array().unwrap() {
        let r = s["raw_e8"].as_u64().unwrap();
        assert_eq!(snap_bid(r).unwrap(), s["snap_bid_e8"].as_u64().unwrap());
        assert_eq!(snap_ask(r).unwrap(), s["snap_ask_e8"].as_u64().unwrap());
    }

    // 2. Realized PRICE_E8 vectors
    for pv in vec["price_e8_vectors"].as_array().unwrap() {
        let tag = pv["asset_chain_tag"].as_str().unwrap();
        let (asset, dec) = asset_memo_info(tag).unwrap();
        assert_eq!(asset, pv["memo_asset"].as_str().unwrap());
        assert_eq!(dec as u64, pv["target_decimals"].as_u64().unwrap());
        let got = realized_price_e8(
            pv["target_amount"].as_str().unwrap().parse().unwrap(),
            pv["payout_amount"].as_str().unwrap().parse().unwrap(),
            dec,
            pv["deployer_fee_bps"].as_u64().unwrap() as u16,
        )
        .unwrap();
        assert_eq!(got.to_string(), pv["expected_price_e8"].as_str().unwrap());
    }

    // 3. Valid memos + ratio checks
    for vm in vec["valid_memos"].as_array().unwrap() {
        let s = vm["memo"].as_str().unwrap();
        let parsed = OracleMemo::parse(s.as_bytes())
            .unwrap_or_else(|e| panic!("failed on {}: {e}", vm["name"].as_str().unwrap()));
        assert_eq!(parsed.encode(), s);
        assert_eq!(parsed.state_pda.to_base58(), vm["state_pda_b58"].as_str().unwrap());
        assert_eq!(parsed.bid_e8.to_string(), vm["bid_e8"].as_str().unwrap());
        assert_eq!(parsed.ask_e8.to_string(), vm["ask_e8"].as_str().unwrap());
        assert!(is_on_tick(parsed.bid_e8) && is_on_tick(parsed.ask_e8));
        if let Some(tag) = vm["asset_chain_tag"].as_str() {
            let (_, _, _, mut terms, _) = setup_pair(0);
            terms.asset_chain_tag = AssetChainTag::new(tag).unwrap();
            terms.target_amount = vm["target_amount"].as_str().unwrap().parse().unwrap();
            terms.payout_amount = vm["payout_amount"].as_str().unwrap().parse().unwrap();
            let pda = Pubkey::from_base58(vm["state_pda_b58"].as_str().unwrap()).unwrap();
            let bps = vm["deployer_fee_bps"].as_u64().unwrap() as u16;
            let got = parsed.validate_against_terms(&terms, &pda, bps).unwrap();
            assert_eq!(got.to_string(), vm["expected_realized_e8"].as_str().unwrap());
        }
    }

    // 4. Ratio rejects
    for rr in vec["ratio_rejects"].as_array().unwrap() {
        let parsed = OracleMemo::parse(rr["memo"].as_str().unwrap().as_bytes()).unwrap();
        let (_, _, _, mut terms, _) = setup_pair(0);
        terms.asset_chain_tag = AssetChainTag::new(rr["asset_chain_tag"].as_str().unwrap()).unwrap();
        terms.target_amount = rr["target_amount"].as_str().unwrap().parse().unwrap();
        terms.payout_amount = rr["payout_amount"].as_str().unwrap().parse().unwrap();
        let pda = Pubkey::from_base58(rr["state_pda_b58"].as_str().unwrap()).unwrap();
        let bps = rr["deployer_fee_bps"].as_u64().unwrap() as u16;
        assert!(parsed.validate_against_terms(&terms, &pda, bps).is_err(), "expected ratio reject for {}", rr["name"]);
    }

    // 5. Invalid memo corpus
    for im in vec["invalid_memos"].as_array().unwrap() {
        let raw = hex::decode(im["raw_hex"].as_str().unwrap()).unwrap();
        assert!(OracleMemo::parse(&raw).is_err(), "expected parse reject for {}", im["name"]);
    }
}

#[test]
fn or_01_bilateral_2x2_matrix_unilateral_rejection_and_ratio_refusal() {
    const {
        assert!(DEFAULT_INCLUDE_ORACLE_MEMO);
    }
    let (_, _, deployment, terms, state_pda) = setup_pair(50);
    let realized = realized_price_e8(terms.target_amount, terms.payout_amount, 12, 50).unwrap();
    let bid = snap_bid(realized).unwrap();
    let ask = next_tick(bid).unwrap();
    let good_memo = OracleMemo::new("ZPH", state_pda, bid, ask).unwrap().encode();

    // (true, true) + valid memo => enabled
    let c_tt = OracleMemoConfig::negotiate(true, true, Some(&good_memo), &terms, &state_pda, 50).unwrap();
    assert!(c_tt.include_oracle_memo);
    assert_eq!(c_tt.memo.as_deref(), Some(good_memo.as_str()));

    // (true, false), (false, true), (false, false) + None => disabled
    for (a, b) in [(true, false), (false, true), (false, false)] {
        let c = OracleMemoConfig::negotiate(a, b, None, &terms, &state_pda, 50).unwrap();
        assert!(!c.include_oracle_memo);
        assert!(c.memo.is_none());
        // Unilateral memo attempt MUST be rejected
        assert!(OracleMemoConfig::negotiate(a, b, Some(&good_memo), &terms, &state_pda, 50).is_err());
    }

    // (true, true) without memo string MUST be rejected
    assert!(OracleMemoConfig::negotiate(true, true, None, &terms, &state_pda, 50).is_err());

    // Out-of-band realized ratio MUST be rejected
    let far_bid = snap_bid(realized * 2).unwrap();
    let far_ask = next_tick(far_bid).unwrap();
    let bad_ratio_memo = OracleMemo::new("ZPH", state_pda, far_bid, far_ask).unwrap().encode();
    assert!(
        OracleMemoConfig::negotiate(true, true, Some(&bad_ratio_memo), &terms, &state_pda, 50).is_err(),
        "out-of-band ratio must fail closed"
    );
    let _ = deployment;
}

#[test]
fn or_01_set_ready_and_claim_memo_order_wal_persistence_and_omission_rules() {
    let (alice_root, bob_root, deployment, terms, state_pda) = setup_pair(50);
    let realized = realized_price_e8(terms.target_amount, terms.payout_amount, 12, 50).unwrap();
    let bid = snap_bid(realized).unwrap();
    let ask = next_tick(bid).unwrap();
    let memo = OracleMemo::new("ZPH", state_pda, bid, ask).unwrap();
    let memo_str = memo.encode();
    let memo_cfg = OracleMemoConfig::negotiate(true, true, Some(&memo_str), &terms, &state_pda, 50).unwrap();

    let mut rng = TestRng::new("or01-flow");
    let alice_params = SessionParams {
        deployment,
        destination: "ALICE_ZPH".into(),
        settle_destination: address(&alice_root.solana_main_account()),
        t0_profile: T0Profile::Standard,
    };
    let bob_params = SessionParams {
        deployment,
        destination: "BOB_ZPH".into(),
        settle_destination: address(&bob_root.solana_main_account()),
        t0_profile: T0Profile::Standard,
    };

    // Persist WAL before any signature and verify resume preserves memo config
    let mut alice = SwapSession::create_with_memo(
        MemWal::default(),
        *alice_root.wal_key(),
        Role::Alice,
        terms.clone(),
        0,
        Some(EscrowIxKind::OpenSwapPublic),
        &alice_root.swap_seed(),
        &alice_params,
        &memo_cfg,
        &mut rng,
    )
    .unwrap();
    assert!(alice.include_oracle_memo());
    assert_eq!(alice.oracle_memo(), Some(memo_str.as_str()));

    let saved_wal = alice.wal().storage().clone();
    let swap_id = terms.addresses(&deployment.program_id).terms_hash;
    alice = SwapSession::resume(
        saved_wal,
        *alice_root.wal_key(),
        swap_id,
        &alice_root.swap_seed(),
        &alice_params,
        &mut rng,
    )
    .unwrap();
    assert!(alice.include_oracle_memo());
    assert_eq!(alice.oracle_memo(), Some(memo_str.as_str()));

    // 1. OpenSwapPublic MUST NEVER carry an oracle memo
    let obs_open_absent = Observation {
        quorum: Some(QuorumObs { state: None, clocks: Clocks { now_lo: T_START, now_hi: T_START }, min_slot: 100 }),
        quorum_height: Some(QuorumHeight { min_block_height: 100, max_block_height: 100, max_slot: 100 }),
        landed: vec![],
        device_utc: T_START,
        monotonic_ms: 1_000,
        target: None,
    };
    let act = alice.decide(&obs_open_absent, &mut rng).unwrap();
    assert_eq!(act, Action::Escrow(EscrowIxKind::OpenSwapPublic));
    let prep = alice.prepare(&act, &address(&alice_root.solana_main_account()), &mut rng).unwrap();
    let open_ixs = match prep {
        Prepared::Escrow { ixs, .. } => {
            assert_eq!(ixs.len(), 1, "open_swap_public must never carry memo");
            ixs
        }
        _ => panic!("expected Prepared::Escrow"),
    };
    let mut open_tx = parnote_sdk_core::solana::build::unsigned(
        &open_ixs,
        &TxParams {
            fee_payer: address(&alice_root.solana_main_account()),
            recent_blockhash: [0x12; 32],
            cu_limit: 100_000,
            unit_price: 0,
            tables: vec![],
        },
    )
    .unwrap();
    open_tx.sign(&[&alice_root.solana_main_account()]).unwrap();
    let open_sig = open_tx.signature();
    alice.mark_signed(EscrowIxKind::OpenSwapPublic, &open_sig, 150, &open_tx.serialize(), &mut rng).unwrap();

    // 2. Alice SetReady attempt 0: carries memo with fixed instruction order [CU_limit, CU_price, set_ready, memo_v2]
    let open_state = make_full_state(&terms, &deployment.program_id, Status::Open, 0);
    let mut obs_open_locked = Observation {
        quorum: Some(QuorumObs {
            state: Some(open_state.clone()),
            clocks: Clocks { now_lo: T_START + 600, now_hi: T_START + 600 },
            min_slot: 200,
        }),
        quorum_height: Some(QuorumHeight { min_block_height: 200, max_block_height: 200, max_slot: 200 }),
        landed: vec![open_sig],
        device_utc: T_START + 600,
        monotonic_ms: 2_000,
        target: Some(TargetObs {
            tip: 1010,
            paused: false,
            lock: LockVerdict::Confirmed {
                tx_hash: "aa".repeat(32),
                output_key: "bb".repeat(32),
                amount: terms.target_amount,
            },
            sweep_confirmed: None,
        }),
    };
    // First tick records jitter target; advance tip past jitter (+4 blocks)
    let _ = alice.decide(&obs_open_locked, &mut rng).unwrap();
    obs_open_locked.target.as_mut().unwrap().tip = 1020;
    let act_sr = alice.decide(&obs_open_locked, &mut rng).unwrap();
    assert_eq!(act_sr, Action::Escrow(EscrowIxKind::SetReady));
    let prep_sr = alice.prepare(&act_sr, &terms.alice_refund_auth, &mut rng).unwrap();
    let (sr_ixs, sr_cu, sr_esc) = match prep_sr {
        Prepared::Escrow { ixs, cu_limit, escalated, .. } => (ixs, cu_limit, escalated),
        _ => panic!("expected Prepared::Escrow"),
    };
    assert_eq!(sr_ixs.len(), 2);
    assert_eq!(sr_cu, Some(SET_READY_WITH_MEMO_CU_LIMIT));
    assert!(!sr_esc, "initial set_ready must keep normal fee policy");
    assert_eq!(sr_ixs[1].program_id, well_known::spl_memo_v2());
    assert!(sr_ixs[1].accounts.is_empty());
    assert_eq!(sr_ixs[1].data, memo_str.as_bytes());

    let (mut sr_tx, attached) = unsigned_memo_with_fallback(
        &sr_ixs[0],
        Some(&sr_ixs[1]),
        &TxParams {
            fee_payer: terms.alice_refund_auth,
            recent_blockhash: [0x33; 32],
            cu_limit: SET_READY_WITH_MEMO_CU_LIMIT,
            unit_price: 0,
            tables: vec![],
        },
    )
    .unwrap();
    assert!(attached);
    assert_eq!(sr_tx.message.instructions.len(), 4);
    assert_eq!(
        sr_tx.message.static_keys[sr_tx.message.instructions[0].program_id_index as usize],
        well_known::compute_budget()
    );
    assert_eq!(
        sr_tx.message.static_keys[sr_tx.message.instructions[1].program_id_index as usize],
        well_known::compute_budget()
    );
    assert_eq!(
        sr_tx.message.static_keys[sr_tx.message.instructions[2].program_id_index as usize],
        deployment.program_id
    );
    assert_eq!(
        sr_tx.message.static_keys[sr_tx.message.instructions[3].program_id_index as usize],
        well_known::spl_memo_v2()
    );
    assert!(sr_tx.message.instructions[3].accounts.is_empty());

    // Mark set_ready attempt 0 signed and expired, then test set_ready re-sign near t_ready_deadline
    sr_tx.sign(&[&alice_root.alice_refund_auth(0)]).unwrap();
    let sr_wire = sr_tx.serialize();
    alice.mark_signed(EscrowIxKind::SetReady, &sr_tx.signature(), 250, &sr_wire, &mut rng).unwrap();

    let near_deadline = terms.t_ready_deadline - 300; // < 900s remaining
    let obs_sr_resign = Observation {
        quorum: Some(QuorumObs {
            state: Some(open_state),
            clocks: Clocks { now_lo: near_deadline, now_hi: near_deadline },
            min_slot: 400,
        }),
        quorum_height: Some(QuorumHeight { min_block_height: 300, max_block_height: 300, max_slot: 400 }),
        landed: vec![],
        device_utc: near_deadline,
        monotonic_ms: 50_000,
        target: Some(TargetObs {
            tip: 1030,
            paused: false,
            lock: LockVerdict::Confirmed {
                tx_hash: "aa".repeat(32),
                output_key: "bb".repeat(32),
                amount: terms.target_amount,
            },
            sweep_confirmed: None,
        }),
    };
    let act_sr2 = alice.decide(&obs_sr_resign, &mut rng).unwrap();
    assert_eq!(act_sr2, Action::Escrow(EscrowIxKind::SetReady));
    let prep_sr2 = alice.prepare(&act_sr2, &terms.alice_refund_auth, &mut rng).unwrap();
    if let Prepared::Escrow { ixs, cu_limit, escalated, .. } = prep_sr2 {
        assert_eq!(ixs.len(), 1, "set_ready re-sign near t_ready_deadline must drop memo");
        assert_eq!(cu_limit, Some(DEADLINE_IX_CU_LIMIT));
        assert!(escalated, "set_ready re-sign near t_ready_deadline must escalate fees");
    } else {
        panic!("expected Prepared::Escrow");
    }

    // 3. Bob Claim: initial attempt attaches memo when now_hi <= tcd - 900,
    //    Rebroadcast keeps original bytes, re-sign omits memo!
    let bob_wal = MemWal::default();
    let mut bob = SwapSession::create_with_memo(
        bob_wal,
        *bob_root.wal_key(),
        Role::Bob,
        terms.clone(),
        0,
        None,
        &bob_root.swap_seed(),
        &bob_params,
        &memo_cfg,
        &mut rng,
    )
    .unwrap();
    // Simulate Bob locked target chain
    let obs_bob_open = Observation {
        quorum: Some(QuorumObs {
            state: Some(make_full_state(&terms, &deployment.program_id, Status::Open, 0)),
            clocks: Clocks { now_lo: T_START + 100, now_hi: T_START + 100 },
            min_slot: 150,
        }),
        quorum_height: Some(QuorumHeight { min_block_height: 150, max_block_height: 150, max_slot: 150 }),
        landed: vec![],
        device_utc: T_START + 100,
        monotonic_ms: 1_000,
        target: Some(TargetObs { tip: 1005, paused: false, lock: LockVerdict::NotFound, sweep_confirmed: None }),
    };
    let act_lock = bob.decide(&obs_bob_open, &mut rng).unwrap();
    assert_eq!(act_lock, Action::Lock);
    let _ = bob.prepare(&act_lock, &terms.bob_claim_auth, &mut rng).unwrap();
    bob.mark_lock_sent(&"aa".repeat(32), &mut rng).unwrap();

    // Ready with tcd = T_START + 5000; test exact boundary now_hi == tcd - 900
    let tcd = T_START + 5_000;
    let ready_state = make_full_state(&terms, &deployment.program_id, Status::Ready, tcd);
    let obs_claim_ok = Observation {
        quorum: Some(QuorumObs {
            state: Some(ready_state.clone()),
            clocks: Clocks { now_lo: tcd - 900, now_hi: tcd - 900 },
            min_slot: 300,
        }),
        quorum_height: Some(QuorumHeight { min_block_height: 300, max_block_height: 300, max_slot: 300 }),
        landed: vec![],
        device_utc: tcd - 900,
        monotonic_ms: 10_000,
        target: Some(TargetObs { tip: 1020, paused: false, lock: LockVerdict::NotFound, sweep_confirmed: None }),
    };
    let act_c0 = bob.decide(&obs_claim_ok, &mut rng).unwrap();
    assert_eq!(act_c0, Action::Escrow(EscrowIxKind::Claim));
    let prep_c0 = bob.prepare(&act_c0, &terms.bob_claim_auth, &mut rng).unwrap();
    let c0_ixs = match prep_c0 {
        Prepared::Escrow { ixs, cu_limit, .. } => {
            assert_eq!(cu_limit, Some(DEADLINE_IX_WITH_MEMO_CU_LIMIT));
            ixs
        }
        _ => panic!("expected Prepared::Escrow"),
    };
    assert_eq!(c0_ixs.len(), 2, "initial claim at now_hi == tcd - 900 must attach memo");
    let (mut c0_tx, attached) = unsigned_memo_with_fallback(
        &c0_ixs[0],
        Some(&c0_ixs[1]),
        &TxParams {
            fee_payer: terms.bob_claim_auth,
            recent_blockhash: [0x44; 32],
            cu_limit: DEADLINE_IX_WITH_MEMO_CU_LIMIT,
            unit_price: 1000,
            tables: vec![],
        },
    )
    .unwrap();
    assert!(attached);
    c0_tx.sign(&[&bob_root.bob_claim_auth(0)]).unwrap();
    let c0_wire = c0_tx.serialize();
    bob.mark_signed(EscrowIxKind::Claim, &c0_tx.signature(), 400, &c0_wire, &mut rng).unwrap();

    // Identical-bytes rebroadcast (before SECRET_RESIGN_INTERVAL_MS) MUST keep original memo-bearing wire bytes!
    let mut obs_rebroadcast = obs_claim_ok.clone();
    obs_rebroadcast.monotonic_ms = 15_000;
    let act_rb = bob.decide(&obs_rebroadcast, &mut rng).unwrap();
    match act_rb {
        Action::Rebroadcast { kind: EscrowIxKind::Claim, txs } => {
            assert_eq!(txs.len(), 1);
            assert_eq!(txs[0], c0_wire, "rebroadcast must preserve identical signed wire bytes");
            let decoded = decode_transaction(&txs[0]).unwrap();
            assert_eq!(decoded.instructions.len(), 4);
        }
        other => panic!("expected Rebroadcast, got {other:?}"),
    }

    // Re-sign after SECRET_RESIGN_INTERVAL_MS MUST omit memo!
    let mut obs_resign = obs_claim_ok.clone();
    obs_resign.monotonic_ms = 10_000 + SECRET_RESIGN_INTERVAL_MS + 1;
    let act_c1 = bob.decide(&obs_resign, &mut rng).unwrap();
    assert_eq!(act_c1, Action::Escrow(EscrowIxKind::Claim));
    let prep_c1 = bob.prepare(&act_c1, &terms.bob_claim_auth, &mut rng).unwrap();
    if let Prepared::Escrow { ixs, cu_limit, escalated, .. } = prep_c1 {
        assert_eq!(ixs.len(), 1, "any claim re-sign must omit oracle memo");
        assert_eq!(cu_limit, Some(DEADLINE_IX_CU_LIMIT));
        assert!(escalated);
    } else {
        panic!("expected Prepared::Escrow");
    }

    // 4. Initial Claim with now_hi > tcd - 900 (e.g. tcd - 899) MUST omit memo even on attempt 0!
    let bob2_wal = MemWal::default();
    let mut bob2 = SwapSession::create_with_memo(
        bob2_wal,
        *bob_root.wal_key(),
        Role::Bob,
        terms.clone(),
        0,
        None,
        &bob_root.swap_seed(),
        &bob_params,
        &memo_cfg,
        &mut rng,
    )
    .unwrap();
    let act_l2 = bob2.decide(&obs_bob_open, &mut rng).unwrap();
    let _ = bob2.prepare(&act_l2, &terms.bob_claim_auth, &mut rng).unwrap();
    bob2.mark_lock_sent(&"aa".repeat(32), &mut rng).unwrap();

    let obs_claim_late = Observation {
        quorum: Some(QuorumObs {
            state: Some(ready_state),
            clocks: Clocks { now_lo: tcd - 899, now_hi: tcd - 899 },
            min_slot: 300,
        }),
        quorum_height: Some(QuorumHeight { min_block_height: 300, max_block_height: 300, max_slot: 300 }),
        landed: vec![],
        device_utc: tcd - 899,
        monotonic_ms: 10_000,
        target: Some(TargetObs { tip: 1020, paused: false, lock: LockVerdict::NotFound, sweep_confirmed: None }),
    };
    let act_late = bob2.decide(&obs_claim_late, &mut rng).unwrap();
    assert_eq!(act_late, Action::Escrow(EscrowIxKind::Claim));
    let prep_late = bob2.prepare(&act_late, &terms.bob_claim_auth, &mut rng).unwrap();
    if let Prepared::Escrow { ixs, cu_limit, .. } = prep_late {
        assert_eq!(ixs.len(), 1, "initial claim with now_hi > tcd - 900 must omit memo");
        assert_eq!(cu_limit, Some(DEADLINE_IX_CU_LIMIT));
    } else {
        panic!("expected Prepared::Escrow");
    }

    // 5. Packet-size fallback: oversized memo falls back to non-memo tx <= 1,232 B
    let oversized_memo =
        Instruction { program_id: well_known::spl_memo_v2(), accounts: vec![], data: vec![b'A'; PACKET_LIMIT] };
    let claim_ix = eix::claim(&deployment, &terms, &terms.addresses(&deployment.program_id), &[1u8; 32]);
    let (fallback_tx, was_attached) = unsigned_memo_with_fallback(
        &claim_ix,
        Some(&oversized_memo),
        &TxParams {
            fee_payer: terms.bob_claim_auth,
            recent_blockhash: [0x55; 32],
            cu_limit: DEADLINE_IX_CU_LIMIT,
            unit_price: 1000,
            tables: vec![],
        },
    )
    .unwrap();
    assert!(!was_attached, "oversized memo must automatically fall back to non-memo tx");
    assert!(fallback_tx.serialize().len() <= PACKET_LIMIT);
}

#[test]
fn or_01_cosign_cancel_mutual_and_early_close_refuse_memo_instruction() {
    let (alice_root, bob_root, deployment, terms, state_pda) = setup_pair(50);
    let realized = realized_price_e8(terms.target_amount, terms.payout_amount, 12, 50).unwrap();
    let bid = snap_bid(realized).unwrap();
    let ask = next_tick(bid).unwrap();
    let memo = OracleMemo::new("ZPH", state_pda, bid, ask).unwrap();
    let memo_cfg = OracleMemoConfig::negotiate(true, true, Some(&memo.encode()), &terms, &state_pda, 50).unwrap();

    let mut rng = TestRng::new("or01-cosign");
    let bob_params = SessionParams {
        deployment,
        destination: "BOB_ZPH".into(),
        settle_destination: address(&bob_root.solana_main_account()),
        t0_profile: T0Profile::Standard,
    };
    let mut bob = SwapSession::create_with_memo(
        MemWal::default(),
        *bob_root.wal_key(),
        Role::Bob,
        terms.clone(),
        0,
        None,
        &bob_root.swap_seed(),
        &bob_params,
        &memo_cfg,
        &mut rng,
    )
    .unwrap();

    let addrs = terms.addresses(&deployment.program_id);
    let payer = address(&alice_root.solana_main_account());
    let bh = [0x99; 32];
    let clocks = Clocks { now_lo: T_START, now_hi: T_START };

    // cancel_mutual with SPL Memo v2 MUST be explicitly refused
    let cancel_ix = eix::cancel_mutual(&deployment, &terms, &addrs);
    let cancel_with_memo = with_budget_explicit_price(&[cancel_ix, memo.to_instruction()], 35_000, 100);
    let cancel_msg = Message::compile_v0(&payer, &cancel_with_memo, &[], bh).unwrap();
    let err_cancel = bob
        .authorize_cancel(
            &CosignRequest {
                msg: &cancel_msg,
                own_blockhash: &bh,
                clocks: &clocks,
                device_utc: T_START,
                max_fee_lamports: 100_000,
            },
            true,
            &mut rng,
        )
        .unwrap_err();
    assert!(
        err_cancel.to_string().contains("oracle memo is strictly forbidden"),
        "unexpected cancel error: {err_cancel}"
    );

    // Record terminal Claimed so early close preconditions pass except for the Memo instruction
    let mut settled_full = match make_full_state(&terms, &deployment.program_id, Status::Claimed, T_START + 5_000) {
        EscrowState::Full(f) => f,
        _ => unreachable!(),
    };
    settled_full.flags = 0x02; // FLAG_VAULT_SETTLED
    let obs_done = Observation {
        quorum: Some(QuorumObs { state: Some(EscrowState::Full(settled_full)), clocks, min_slot: 500 }),
        quorum_height: Some(QuorumHeight { min_block_height: 500, max_block_height: 500, max_slot: 500 }),
        landed: vec![],
        device_utc: T_START,
        monotonic_ms: 20_000,
        target: None,
    };
    let _ = bob.decide(&obs_done, &mut rng).unwrap();

    let close_ix =
        eix::close_settled_state(&deployment, &addrs.state, &terms.alice_refund_auth, &terms.bob_claim_auth, true);
    let close_with_memo = with_budget_explicit_price(&[close_ix, memo.to_instruction()], 35_000, 100);
    let close_msg = Message::compile_v0(&payer, &close_with_memo, &[], bh).unwrap();
    let err_close = bob
        .authorize_close(
            &CosignRequest {
                msg: &close_msg,
                own_blockhash: &bh,
                clocks: &clocks,
                device_utc: T_START,
                max_fee_lamports: 100_000,
            },
            true,
            &mut rng,
        )
        .unwrap_err();
    assert!(err_close.to_string().contains("oracle memo is strictly forbidden"), "unexpected close error: {err_close}");
}

#[test]
fn or_01_forbidden_instructions_never_carry_memo() {
    let (alice_root, bob_root, deployment, terms, state_pda) = setup_pair(50);
    let realized = realized_price_e8(terms.target_amount, terms.payout_amount, 12, 50).unwrap();
    let bid = snap_bid(realized).unwrap();
    let ask = next_tick(bid).unwrap();
    let memo = OracleMemo::new("ZPH", state_pda, bid, ask).unwrap();
    let memo_cfg = OracleMemoConfig::negotiate(true, true, Some(&memo.encode()), &terms, &state_pda, 50).unwrap();

    let mut rng = TestRng::new("or01-forbidden");
    let alice_params = SessionParams {
        deployment,
        destination: "ALICE_ZPH".into(),
        settle_destination: address(&alice_root.solana_main_account()),
        t0_profile: T0Profile::Standard,
    };
    let bob_params = SessionParams {
        deployment,
        destination: "BOB_ZPH".into(),
        settle_destination: address(&bob_root.solana_main_account()),
        t0_profile: T0Profile::Standard,
    };

    // CreateSwap, CloseUnfunded, Refund, SettlePublic never attach memo
    let mut alice = SwapSession::create_with_memo(
        MemWal::default(),
        *alice_root.wal_key(),
        Role::Alice,
        terms.clone(),
        0,
        Some(EscrowIxKind::CreateSwap),
        &alice_root.swap_seed(),
        &alice_params,
        &memo_cfg,
        &mut rng,
    )
    .unwrap();
    let obs_absent = Observation {
        quorum: Some(QuorumObs { state: None, clocks: Clocks { now_lo: T_START, now_hi: T_START }, min_slot: 100 }),
        quorum_height: Some(QuorumHeight { min_block_height: 100, max_block_height: 100, max_slot: 100 }),
        landed: vec![],
        device_utc: T_START,
        monotonic_ms: 1_000,
        target: None,
    };
    let a1 = alice.decide(&obs_absent, &mut rng).unwrap();
    assert_eq!(a1, Action::Escrow(EscrowIxKind::CreateSwap));
    if let Prepared::Escrow { ixs, .. } = alice.prepare(&a1, &terms.alice_refund_auth, &mut rng).unwrap() {
        assert_eq!(ixs.len(), 1, "create_swap must never carry memo");
    }

    // CloseUnfunded at t0
    let obs_unfunded_t0 = Observation {
        quorum: Some(QuorumObs {
            state: Some(make_full_state(&terms, &deployment.program_id, Status::Unfunded, 0)),
            clocks: Clocks { now_lo: terms.t0, now_hi: terms.t0 },
            min_slot: 200,
        }),
        quorum_height: Some(QuorumHeight { min_block_height: 200, max_block_height: 200, max_slot: 200 }),
        landed: vec![],
        device_utc: terms.t0,
        monotonic_ms: 2_000,
        target: None,
    };
    let a2 = alice.decide(&obs_unfunded_t0, &mut rng).unwrap();
    assert_eq!(a2, Action::Escrow(EscrowIxKind::CloseUnfunded));
    if let Prepared::Escrow { ixs, .. } = alice.prepare(&a2, &terms.alice_refund_auth, &mut rng).unwrap() {
        assert_eq!(ixs.len(), 1, "close_unfunded must never carry memo");
    }

    // Refund from Open at t0 (no lock visible)
    let obs_refund = Observation {
        quorum: Some(QuorumObs {
            state: Some(make_full_state(&terms, &deployment.program_id, Status::Open, 0)),
            clocks: Clocks { now_lo: terms.t0, now_hi: terms.t0 },
            min_slot: 300,
        }),
        quorum_height: Some(QuorumHeight { min_block_height: 300, max_block_height: 300, max_slot: 300 }),
        landed: vec![],
        device_utc: terms.t0,
        monotonic_ms: 3_000,
        target: Some(TargetObs { tip: 1010, paused: false, lock: LockVerdict::NotFound, sweep_confirmed: None }),
    };
    let a3 = alice.decide(&obs_refund, &mut rng).unwrap();
    assert_eq!(a3, Action::Escrow(EscrowIxKind::Refund));
    if let Prepared::Escrow { ixs, .. } = alice.prepare(&a3, &terms.alice_refund_auth, &mut rng).unwrap() {
        assert_eq!(ixs.len(), 1, "refund must never carry memo");
    }

    // Punish & SettlePublic on Bob never carry memo
    let mut bob = SwapSession::create_with_memo(
        MemWal::default(),
        *bob_root.wal_key(),
        Role::Bob,
        terms.clone(),
        0,
        None,
        &bob_root.swap_seed(),
        &bob_params,
        &memo_cfg,
        &mut rng,
    )
    .unwrap();
    let obs_punish = Observation {
        quorum: Some(QuorumObs {
            state: Some(make_full_state(&terms, &deployment.program_id, Status::Open, 0)),
            clocks: Clocks { now_lo: terms.t2, now_hi: terms.t2 },
            min_slot: 400,
        }),
        quorum_height: Some(QuorumHeight { min_block_height: 400, max_block_height: 400, max_slot: 400 }),
        landed: vec![],
        device_utc: terms.t2,
        monotonic_ms: 4_000,
        target: None,
    };
    let b1 = bob.decide(&obs_punish, &mut rng).unwrap();
    assert_eq!(b1, Action::Escrow(EscrowIxKind::Punish));
    if let Prepared::Escrow { ixs, .. } = bob.prepare(&b1, &terms.bob_claim_auth, &mut rng).unwrap() {
        assert_eq!(ixs.len(), 1, "punish must never carry memo");
    }

    let obs_settle = Observation {
        quorum: Some(QuorumObs {
            state: Some(make_full_state(&terms, &deployment.program_id, Status::Punished, 0)),
            clocks: Clocks { now_lo: terms.t2 + 60, now_hi: terms.t2 + 60 },
            min_slot: 500,
        }),
        quorum_height: Some(QuorumHeight { min_block_height: 500, max_block_height: 500, max_slot: 500 }),
        landed: vec![],
        device_utc: terms.t2 + 60,
        monotonic_ms: 5_000,
        target: None,
    };
    let b2 = bob.decide(&obs_settle, &mut rng).unwrap();
    assert_eq!(b2, Action::Escrow(EscrowIxKind::SettlePublic));
    if let Prepared::Escrow { ixs, .. } = bob.prepare(&b2, &terms.bob_claim_auth, &mut rng).unwrap() {
        assert_eq!(ixs.len(), 1, "settle_public must never carry memo");
    }
}
