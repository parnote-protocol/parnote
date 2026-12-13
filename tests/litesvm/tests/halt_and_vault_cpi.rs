// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 5 v2.3 LiteSVM regression suite on the KS1 mainnet-parity runtime:
//!
//! 1. Mock-vault SBPF CPI caller (`tests/litesvm/mock-vault-program`): proves
//!    v2 `parnote-maker-vault` PDA signers (`invoke_signed` from 0-data
//!    System-owned vault PDAs as `payer == alice_refund_auth` and
//!    `bob_claim_auth == recipient`) drive the full swap lifecycle against BOTH
//!    `parnote-escrow-secp256k1` and `parnote-escrow-ed25519`.
//! 2. Live `LastRestartSlot` (`sol_get_sysvar`, SIMD-0047 / SIMD-0127) &
//!    clock-jump regression tests on `parnote-escrow-ed25519` (restart and
//!    non-restart paths past `t2`), and the absence of any restart gate on
//!    `parnote-escrow-secp256k1` `claim` (a rolled-back claim stays re-claimable).
//! 3. Unified `BOND-D7` `is_unpayable(deployer_fee_recipient)` check for a
//!    non-System-owned (program-owned, non-executable, non-Sysvar) fee recipient
//!    on BOTH `parnote-escrow-ed25519` and `parnote-escrow-secp256k1`.

use std::path::PathBuf;

use parnote_litesvm_tests::{
    codes::escrow as ee,
    consts::{FeeBuild, LAMPORTS_PER_SOL, NOW0, RENT_MIN_0, S_A_SECRET, S_B_SECRET, key, read_elf, seed},
    escrow::{self, RETENTION, fixture_swap},
    hex32,
    pex::{self, SecpFullView, SecpSettledView, secp_swap, serr},
    svm::Env,
};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_last_restart_slot::LastRestartSlot;

const RESTART_PUNISH_GRACE_SLOTS: u64 = 216_000;
const MOCK_VAULT_SEED: &[u8] = b"mock-vault";
const SECP_OPEN: u8 = 0;
const SECP_READY: u8 = 1;
const SECP_CLAIMED: u8 = 2;
const SECP_REFUNDED: u8 = 3;
const SECP_CANCELLED: u8 = 5;

fn mock_vault_id() -> Address {
    let h: [u8; 32] = Sha256::digest(b"parnote-v23-litesvm-mock-vault-program-id").into();
    Address::new_from_array(h)
}

fn mock_vault_elf_path() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/mock-vault-program/target/deploy/parnote_mock_vault_program.so"
    ))
}

fn mock_vault_pda(tag: u8) -> (Address, u8) {
    Address::find_program_address(&[MOCK_VAULT_SEED, &[tag]], &mock_vault_id())
}

/// Wraps an inner escrow instruction so `mock-vault-program` signs for the
/// given `(tag, bump)` vault PDA(s) via `invoke_signed`. Any inner account
/// matching a listed vault PDA has `is_signer` cleared in the outer tx (so the
/// outer transaction never signs for the PDA: only `invoke_signed` does!).
fn wrap_cpi(inner: Instruction, pda_signers: &[(u8, u8)]) -> Instruction {
    assert!((1..=2).contains(&pda_signers.len()));
    let pda_addrs: Vec<Address> = pda_signers.iter().map(|(tag, _)| mock_vault_pda(*tag).0).collect();
    let mut data = Vec::with_capacity(1 + 2 * pda_signers.len() + inner.data.len());
    data.push(pda_signers.len() as u8);
    for &(tag, bump) in pda_signers {
        data.push(tag);
        data.push(bump);
    }
    data.extend_from_slice(&inner.data);

    let mut accounts = Vec::with_capacity(1 + inner.accounts.len());
    accounts.push(AccountMeta::new_readonly(inner.program_id, false));
    for m in inner.accounts {
        let is_pda = pda_addrs.contains(&m.pubkey);
        accounts.push(AccountMeta {
            pubkey: m.pubkey,
            is_signer: if is_pda { false } else { m.is_signer },
            is_writable: m.is_writable,
        });
    }
    Instruction { program_id: mock_vault_id(), accounts, data }
}

fn env_with_mock_vault(build: FeeBuild) -> Env {
    let mut env = pex::env(build);
    env.svm.add_program(mock_vault_id(), &read_elf(&mock_vault_elf_path())).expect("load mock-vault-program ELF");
    let (alice_v, _) = mock_vault_pda(b'A');
    let (bob_v, _) = mock_vault_pda(b'B');
    env.set_lamports(&alice_v, 100 * LAMPORTS_PER_SOL);
    env.set_lamports(&bob_v, 100 * LAMPORTS_PER_SOL);
    env
}

fn set_clock_slot_and_time(env: &mut Env, slot: u64, unix_timestamp: i64) {
    let mut c = env.clock();
    c.slot = slot;
    c.unix_timestamp = unix_timestamp;
    env.svm.set_sysvar(&c);
}

// ===========================================================================
// 1. LastRestartSlot Sysvar ID Verification
// ===========================================================================

#[test]
fn last_restart_slot_sysvar_id_matches_solana_sdk() {
    let parsed: Address = "SysvarLastRestartS1ot1111111111111111111111".parse().unwrap();
    assert_eq!(parsed, solana_last_restart_slot::sysvar::ID);
    assert_eq!(parsed.to_bytes(), hex32("06a7d5171906dde1cd3f947dcab4c8f4f4f51bad0f9813b800d289471fc00000"));
}

// ===========================================================================
// 2. Mock-Vault CPI Full Lifecycle: parnote-escrow-secp256k1
// ===========================================================================

#[test]
fn mock_vault_cpi_full_lifecycle_secp256k1() {
    let mut env = env_with_mock_vault(FeeBuild::Bps5);
    let (alice_v, alice_bump) = mock_vault_pda(b'A');
    let (bob_v, bob_bump) = mock_vault_pda(b'B');
    let dfr = FeeBuild::Bps5.deployer_fee_recipient();
    env.set_lamports(&dfr, RENT_MIN_0);

    // --- Path A: open_swap_public -> set_ready -> claim -> settle_public -> early co-signed close ---
    let mut s_claim = secp_swap(0);
    s_claim.terms.alice = alice_v;
    s_claim.terms.bob = bob_v;
    s_claim.terms.alice_salt = [0xC1; 16];
    let t = &s_claim.terms;

    env.warp(NOW0 + 10);
    env.send(&[wrap_cpi(pex::secp_open_public(&alice_v, t), &[(b'A', alice_bump)])])
        .expect("CPI open_swap_public (payer == alice_refund_auth == alice_vault)");
    assert_eq!(SecpFullView::parse(&env.data(&t.state())).status, SECP_OPEN);

    env.warp(t.t0 + 1);
    env.send(&[wrap_cpi(pex::secp_set_ready(t, false), &[(b'A', alice_bump)])]).expect("CPI set_ready");
    let fv = SecpFullView::parse(&env.data(&t.state()));
    assert_eq!(fv.status, SECP_READY);

    env.warp(t.t0 + 2);
    env.send(&[wrap_cpi(pex::secp_claim(t, &s_claim.u_b), &[(b'B', bob_bump)])]).expect("CPI claim");
    assert_eq!(SecpFullView::parse(&env.data(&t.state())).status, SECP_CLAIMED);

    let bob_before = env.lamports(&bob_v);
    let dfr_before = env.lamports(&dfr);
    // recipient == winner_auth == bob_vault, fee_payer == bob_vault!
    env.send(&[wrap_cpi(pex::secp_settle_public(t, &bob_v, &bob_v, &dfr, true, &bob_v), &[(b'B', bob_bump)])])
        .expect("CPI settle_public (recipient == bob_claim_auth == fee_payer == bob_vault)");
    assert_eq!(env.lamports(&t.vault()), 0);
    assert_eq!(env.lamports(&bob_v) - bob_before, t.payout);
    assert_eq!(env.lamports(&dfr) - dfr_before, t.fee(FeeBuild::Bps5));
    assert_eq!(SecpSettledView::parse(&env.data(&t.state())).status, SECP_CLAIMED);

    let alice_before = env.lamports(&alice_v);
    let state_rent = env.lamports(&t.state());
    env.send(&[wrap_cpi(pex::secp_close_settled(t, true, true), &[(b'A', alice_bump), (b'B', bob_bump)])])
        .expect("CPI early co-signed close_settled_state");
    assert_eq!(env.lamports(&t.state()), 0);
    assert_eq!(env.lamports(&alice_v) - alice_before, state_rent);

    // --- Path B: open_swap_public -> set_ready -> refund -> settle_public -> post-retention close ---
    let mut s_ref = secp_swap(1);
    s_ref.terms.alice = alice_v;
    s_ref.terms.bob = bob_v;
    s_ref.terms.alice_salt = [0xC2; 16];
    let t = &s_ref.terms;

    env.set_time(NOW0 + 10);
    env.send(&[wrap_cpi(pex::secp_open_public(&alice_v, t), &[(b'A', alice_bump)])])
        .expect("CPI open_swap_public refund path");
    env.warp(t.t0 + 1);
    let bob_before_st = env.lamports(&bob_v);
    env.send(&[wrap_cpi(pex::secp_set_ready(t, true), &[(b'A', alice_bump)])])
        .expect("CPI set_ready with stipend to bob_vault");
    assert_eq!(env.lamports(&bob_v) - bob_before_st, t.stipend);
    let tcd = SecpFullView::parse(&env.data(&t.state())).t_claim_deadline;

    env.warp(tcd);
    env.send(&[wrap_cpi(pex::secp_refund(t, Some(&s_ref.u_a)), &[(b'A', alice_bump)])]).expect("CPI refund");
    assert_eq!(SecpFullView::parse(&env.data(&t.state())).status, SECP_REFUNDED);

    let alice_before = env.lamports(&alice_v);
    env.send(&[wrap_cpi(pex::secp_settle_public(t, &alice_v, &alice_v, &dfr, false, &alice_v), &[(b'A', alice_bump)])])
        .expect("CPI settle_public refund (recipient == alice_refund_auth == fee_payer == alice_vault)");
    assert_eq!(env.lamports(&t.vault()), 0);
    assert_eq!(env.lamports(&alice_v) - alice_before, t.payout + t.fee(FeeBuild::Bps5));
    let settled_at = SecpSettledView::parse(&env.data(&t.state())).settled_at;
    env.warp(settled_at + pex::RETENTION_S);
    env.send(&[pex::secp_close_settled(t, false, false)]).expect("permissionless close_settled_state after retention");
    assert_eq!(env.lamports(&t.state()), 0);

    // --- Path C: open_swap_public -> cancel_mutual (co-signed by both vault PDAs) -> settle_public -> close ---
    let mut s_can = secp_swap(0);
    s_can.terms.alice = alice_v;
    s_can.terms.bob = bob_v;
    s_can.terms.alice_salt = [0xC3; 16];
    let t = &s_can.terms;

    env.set_time(NOW0 + 10);
    env.send(&[wrap_cpi(pex::secp_open_public(&alice_v, t), &[(b'A', alice_bump)])])
        .expect("CPI open_swap_public cancel path");
    env.send(&[wrap_cpi(pex::secp_cancel(t), &[(b'A', alice_bump), (b'B', bob_bump)])]).expect("CPI cancel_mutual");
    assert_eq!(SecpFullView::parse(&env.data(&t.state())).status, SECP_CANCELLED);
    env.send(&[wrap_cpi(pex::secp_settle_public(t, &alice_v, &alice_v, &dfr, false, &alice_v), &[(b'A', alice_bump)])])
        .expect("CPI settle_public cancelled");
    env.send(&[wrap_cpi(pex::secp_close_settled(t, true, true), &[(b'A', alice_bump), (b'B', bob_bump)])])
        .expect("CPI close cancelled");
    assert_eq!(env.lamports(&t.state()), 0);
}

// ===========================================================================
// 3. Mock-Vault CPI Full Lifecycle: parnote-escrow-ed25519
// ===========================================================================

#[test]
fn mock_vault_cpi_full_lifecycle_ed25519() {
    let mut env = env_with_mock_vault(FeeBuild::Bps5);
    let (alice_v, alice_bump) = mock_vault_pda(b'A');
    let (bob_v, bob_bump) = mock_vault_pda(b'B');
    let dfr = FeeBuild::Bps5.deployer_fee_recipient();
    env.set_lamports(&dfr, RENT_MIN_0);
    let sa = hex32(S_A_SECRET);
    let sb = hex32(S_B_SECRET);

    // --- Path A: open_swap_public -> set_ready -> claim -> settle_public -> early co-signed close ---
    let mut t = fixture_swap(0);
    t.alice = alice_v;
    t.bob = bob_v;
    t.alice_salt = [0xD1; 16];

    env.warp(NOW0 + 10);
    env.send(&[wrap_cpi(escrow::open_public(&alice_v, &t), &[(b'A', alice_bump)])])
        .expect("ed25519 CPI open_swap_public (payer == alice_refund_auth == alice_vault)");
    assert_eq!(env.data(&t.state())[2], escrow::OPEN);

    env.warp(t.t0 + 1);
    env.send(&[wrap_cpi(escrow::set_ready(&t), &[(b'A', alice_bump)])]).expect("ed25519 CPI set_ready");
    assert_eq!(env.data(&t.state())[2], escrow::READY);

    env.warp(t.t0 + 2);
    env.send(&[wrap_cpi(escrow::claim(&t, &sb), &[(b'B', bob_bump)])]).expect("ed25519 CPI claim");
    assert_eq!(env.data(&t.state())[2], escrow::CLAIMED);

    let bob_before = env.lamports(&bob_v);
    let dfr_before = env.lamports(&dfr);
    env.send(&[wrap_cpi(
        escrow::settle_public(&t, &bob_v, &bob_v, &bob_v, AccountMeta::new(dfr, false)),
        &[(b'B', bob_bump)],
    )])
    .expect("ed25519 CPI settle_public claim (recipient == bob_claim_auth == fee_payer == bob_vault)");
    assert_eq!(env.lamports(&t.vault()), 0);
    assert_eq!(env.lamports(&bob_v) - bob_before, t.payout);
    assert_eq!(env.lamports(&dfr) - dfr_before, FeeBuild::Bps5.fee(t.payout));
    assert_eq!(env.data(&t.state())[2], escrow::CLAIMED);

    let alice_before = env.lamports(&alice_v);
    let state_rent = env.lamports(&t.state());
    env.send(&[wrap_cpi(escrow::close_settled(&t, true), &[(b'A', alice_bump), (b'B', bob_bump)])])
        .expect("ed25519 CPI early co-signed close_settled_state");
    assert_eq!(env.lamports(&t.state()), 0);
    assert_eq!(env.lamports(&alice_v) - alice_before, state_rent);

    // --- Path B: open_swap_public -> set_ready -> refund -> settle_public -> post-retention close ---
    let mut t = fixture_swap(1);
    t.alice = alice_v;
    t.bob = bob_v;
    t.alice_salt = [0xD2; 16];

    env.set_time(NOW0 + 10);
    env.send(&[wrap_cpi(escrow::open_public(&alice_v, &t), &[(b'A', alice_bump)])])
        .expect("ed25519 CPI open refund path");
    env.warp(t.t0 + 1);
    let bob_before_st = env.lamports(&bob_v);
    env.send(&[wrap_cpi(escrow::set_ready(&t), &[(b'A', alice_bump)])]).expect("ed25519 CPI set_ready with stipend");
    assert_eq!(env.lamports(&bob_v) - bob_before_st, t.stipend);
    let tcd = escrow::i64_at(&env.data(&t.state()), 336);

    env.warp(tcd);
    env.send(&[wrap_cpi(escrow::refund(&t, &sa), &[(b'A', alice_bump)])]).expect("ed25519 CPI refund");
    env.send(&[wrap_cpi(
        escrow::settle_public(&t, &alice_v, &alice_v, &alice_v, AccountMeta::new_readonly(dfr, false)),
        &[(b'A', alice_bump)],
    )])
    .expect("ed25519 CPI settle_public refund");
    let settled_at = escrow::i64_at(&env.data(&t.state()), 8);
    env.warp(settled_at + RETENTION);
    env.send(&[escrow::close_settled(&t, false)]).expect("ed25519 permissionless close");
    assert_eq!(env.lamports(&t.state()), 0);

    // --- Path C: open_swap_public -> cancel_mutual -> settle_public -> close ---
    let mut t = fixture_swap(0);
    t.alice = alice_v;
    t.bob = bob_v;
    t.alice_salt = [0xD3; 16];

    env.set_time(NOW0 + 10);
    env.send(&[wrap_cpi(escrow::open_public(&alice_v, &t), &[(b'A', alice_bump)])])
        .expect("ed25519 CPI open cancel path");
    env.send(&[wrap_cpi(escrow::cancel(&t), &[(b'A', alice_bump), (b'B', bob_bump)])])
        .expect("ed25519 CPI cancel_mutual");
    env.send(&[wrap_cpi(
        escrow::settle_public(&t, &alice_v, &alice_v, &alice_v, AccountMeta::new_readonly(dfr, false)),
        &[(b'A', alice_bump)],
    )])
    .expect("ed25519 CPI settle_public cancel");
    env.send(&[wrap_cpi(escrow::close_settled(&t, true), &[(b'A', alice_bump), (b'B', bob_bump)])])
        .expect("ed25519 CPI close cancel");
    assert_eq!(env.lamports(&t.state()), 0);

    // --- Path D: open_swap_public -> punish -> settle_public -> close ---
    let mut t = fixture_swap(0);
    t.alice = alice_v;
    t.bob = bob_v;
    t.alice_salt = [0xD4; 16];

    env.set_time(NOW0 + 10);
    env.send(&[wrap_cpi(escrow::open_public(&alice_v, &t), &[(b'A', alice_bump)])])
        .expect("ed25519 CPI open punish path");
    env.warp(t.t2);
    env.send(&[wrap_cpi(escrow::punish(&t), &[(b'B', bob_bump)])]).expect("ed25519 CPI punish");
    let bob_before = env.lamports(&bob_v);
    env.send(&[wrap_cpi(
        escrow::settle_public(&t, &bob_v, &bob_v, &bob_v, AccountMeta::new_readonly(dfr, false)),
        &[(b'B', bob_bump)],
    )])
    .expect("ed25519 CPI settle_public punish");
    assert_eq!(env.lamports(&bob_v) - bob_before, t.payout + FeeBuild::Bps5.fee(t.payout));
    env.send(&[wrap_cpi(escrow::close_settled(&t, true), &[(b'A', alice_bump), (b'B', bob_bump)])])
        .expect("ed25519 CPI close punish");
    assert_eq!(env.lamports(&t.state()), 0);
}

// ===========================================================================
// 4. LastRestartSlot Live Syscall & Clock-Jump Regression: ed25519
// ===========================================================================

#[test]
fn ed25519_last_restart_slot_grace_and_post_t2_refund_cancel() {
    let mut env = pex::env(FeeBuild::Bps5);
    let sa = hex32(S_A_SECRET);

    // Prepare 4 swaps opened before t0 and moved to Ready (3 for post-restart, 1 for fresh validator).
    let mut swaps = Vec::new();
    for i in 0u8..4 {
        let mut t = fixture_swap(0);
        t.alice_salt = [0xE0 + i; 16];
        env.set_time(NOW0 + 10);
        env.send(&[escrow::open_public(&key(seed::PAYER), &t)]).expect("open");
        env.set_time(t.t0 + 1);
        env.send(&[escrow::set_ready(&t)]).expect("set_ready");
        swaps.push(t);
    }

    // Simulate a +19h Clock jump past t2 with LastRestartSlot set to restart_slot.
    let restart_slot = 500_000u64;
    let jumped_ts = swaps[0].t2 + 19 * 3_600;
    env.svm.set_sysvar(&LastRestartSlot { last_restart_slot: restart_slot });

    // (a) While slot < restart_slot + 216_000 (including 1 slot before grace expiry):
    //     punish is REJECTED with RestartGraceActive!
    set_clock_slot_and_time(&mut env, restart_slot + 100, jumped_ts);
    env.expect_custom(&[escrow::punish(&swaps[0])], ee::RESTART_GRACE_ACTIVE, "punish during restart grace");
    set_clock_slot_and_time(&mut env, restart_slot + RESTART_PUNISH_GRACE_SLOTS - 1, jumped_ts);
    env.expect_custom(&[escrow::punish(&swaps[0])], ee::RESTART_GRACE_ACTIVE, "punish 1 slot before grace expiry");

    // (b) refund(s_a) SUCCEEDS even though now >= t2!
    env.send(&[escrow::refund(&swaps[0], &sa)]).expect("refund(s_a) succeeds past t2 during restart grace");
    assert_eq!(env.data(&swaps[0].state())[2], escrow::REFUNDED);

    // (c) cancel_mutual SUCCEEDS even though now >= t2!
    env.send(&[escrow::cancel(&swaps[1])]).expect("cancel_mutual succeeds past t2 during restart grace");
    assert_eq!(env.data(&swaps[1].state())[2], escrow::CANCELLED);

    // (d) Once slot >= restart_slot + 216_000, punish SUCCEEDS!
    set_clock_slot_and_time(&mut env, restart_slot + RESTART_PUNISH_GRACE_SLOTS, jumped_ts);
    env.send(&[escrow::punish(&swaps[2])]).expect("punish succeeds once grace delay elapses");
    assert_eq!(env.data(&swaps[2].state())[2], escrow::PUNISHED);

    // (e) Fresh validator (last_restart_slot == 0) bypasses the grace delay immediately at low slot!
    env.svm.set_sysvar(&LastRestartSlot { last_restart_slot: 0 });
    set_clock_slot_and_time(&mut env, 50, jumped_ts);
    env.send(&[escrow::punish(&swaps[3])]).expect("punish succeeds immediately when last_restart_slot == 0");
    assert_eq!(env.data(&swaps[3].state())[2], escrow::PUNISHED);
}

// ===========================================================================
// 4b. Non-Restart (`last_restart_slot == 0`) Paths Past t2: ed25519
// ===========================================================================

#[test]
fn ed25519_no_restart_open_punish_open_refund_and_ready_refund_past_t2() {
    let mut env = pex::env(FeeBuild::Bps5);
    let sa = hex32(S_A_SECRET);
    env.svm.set_sysvar(&LastRestartSlot { last_restart_slot: 0 });
    // Swaps 0 and 1 stay Open; swaps 2 and 3 move to Ready at t0 + 1.
    let mut swaps = Vec::new();
    for i in 0u8..4 {
        let mut t = fixture_swap(0);
        t.alice_salt = [0xA0 + i; 16];
        env.set_time(NOW0 + 10);
        env.send(&[escrow::open_public(&key(seed::PAYER), &t)]).expect("open");
        swaps.push(t);
    }
    env.warp(swaps[2].t0 + 1);
    env.send(&[escrow::set_ready(&swaps[2])]).expect("set_ready");
    env.send(&[escrow::set_ready(&swaps[3])]).expect("set_ready");
    let tcd = escrow::i64_at(&env.data(&swaps[2].state()), 336);
    assert!(tcd < swaps[2].t2, "the claim window closes before t2");

    // Open -> Punished at t2 (no restart: no grace, at a low slot).
    set_clock_slot_and_time(&mut env, 100, swaps[0].t2);
    env.send(&[escrow::punish(&swaps[0])]).expect("Open -> Punished at t2 without a restart");
    assert_eq!(env.data(&swaps[0].state())[2], escrow::PUNISHED);

    // Open -> Refunded past t2 (refund has no t2 upper bound).
    set_clock_slot_and_time(&mut env, 101, swaps[1].t2 + 3_600);
    env.send(&[escrow::refund(&swaps[1], &sa)]).expect("Open -> Refunded past t2 without a restart");
    assert_eq!(env.data(&swaps[1].state())[2], escrow::REFUNDED);

    // Ready -> Refunded(s_a) exactly 1 second past t2; claim stays closed.
    set_clock_slot_and_time(&mut env, 102, swaps[2].t2 + 1);
    env.expect_custom(&[escrow::claim(&swaps[2], &hex32(S_B_SECRET))], ee::WINDOW_CLOSED, "claim past t2");
    env.send(&[escrow::refund(&swaps[2], &sa)]).expect("Ready -> Refunded(s_a) 1 s past t2 without a restart");
    assert_eq!(env.data(&swaps[2].state())[2], escrow::REFUNDED);
    // The documented overlap past t2 (ESCROW_ED25519.md 6.3): punish is also live from Ready.
    env.send(&[escrow::punish(&swaps[3])]).expect("Ready -> Punished 1 s past t2 without a restart");
    assert_eq!(env.data(&swaps[3].state())[2], escrow::PUNISHED);
}

// ===========================================================================
// 5. No Restart Gate on secp256k1 `claim` (a rolled-back claim stays re-claimable)
// ===========================================================================

#[test]
fn secp256k1_claim_is_never_blocked_by_a_cluster_restart() {
    let mut env = pex::env(FeeBuild::Bps5);

    // Swap 0: set_ready at slot 42_000; a cluster restart at a later slot rolls
    // back Bob's unfinalized claim(u_b) (Alice may already have seen u_b). Bob's
    // re-claim MUST succeed while the (lagged) Clock is below t_claim_deadline.
    let mut s0 = secp_swap(0);
    s0.terms.alice_salt = [0xF1; 16];
    let t0 = &s0.terms;
    env.set_time(NOW0 + 10);
    env.send(&[pex::secp_open_public(&key(seed::PAYER), t0)]).expect("open s0");
    let ready_slot = 42_000u64;
    set_clock_slot_and_time(&mut env, ready_slot, t0.t0 + 1);
    env.send(&[pex::secp_set_ready(t0, false)]).expect("set_ready s0");
    let fv0 = SecpFullView::parse(&env.data(&t0.state()));
    assert_eq!(fv0.status, SECP_READY);
    env.svm.set_sysvar(&LastRestartSlot { last_restart_slot: ready_slot + 1 });
    set_clock_slot_and_time(&mut env, ready_slot + 2, fv0.t_claim_deadline - 100);
    env.send(&[pex::secp_claim(t0, &s0.u_b)]).expect("re-claim after a cluster restart succeeds");
    let fv = SecpFullView::parse(&env.data(&t0.state()));
    assert_eq!((fv.status, fv.revealed_secret), (SECP_CLAIMED, s0.u_b));

    // Swap 1: after a second restart (slot R), at t_claim_deadline only
    // Alice's refund(u_a) is possible.
    const R: u64 = 9_000_000;
    let mut s1 = secp_swap(0);
    s1.terms.alice_salt = [0xF2; 16];
    let t1 = &s1.terms;
    set_clock_slot_and_time(&mut env, R + 10, NOW0 + 10);
    env.send(&[pex::secp_open_public(&key(seed::PAYER), t1)]).expect("open s1");
    set_clock_slot_and_time(&mut env, R + 11, t1.t0 + 1);
    env.send(&[pex::secp_set_ready(t1, false)]).expect("set_ready s1");
    let fv1 = SecpFullView::parse(&env.data(&t1.state()));
    env.svm.set_sysvar(&LastRestartSlot { last_restart_slot: R + 12 });
    set_clock_slot_and_time(&mut env, R + 13, fv1.t_claim_deadline);
    env.expect_custom(&[pex::secp_claim(t1, &s1.u_b)], serr::WINDOW_CLOSED, "claim at t_claim_deadline");
    env.send(&[pex::secp_refund(t1, Some(&s1.u_a))]).expect("refund(u_a) at t_claim_deadline");
    assert_eq!(SecpFullView::parse(&env.data(&t1.state())).status, SECP_REFUNDED);

    // Swap 2: re-claim at t_claim_deadline - 1 after a restart.
    let mut s2 = secp_swap(0);
    s2.terms.alice_salt = [0xF3; 16];
    let t2 = &s2.terms;
    set_clock_slot_and_time(&mut env, R + 20, NOW0 + 10);
    env.send(&[pex::secp_open_public(&key(seed::PAYER), t2)]).expect("open s2");
    set_clock_slot_and_time(&mut env, R + 21, t2.t0 + 1);
    env.send(&[pex::secp_set_ready(t2, false)]).expect("set_ready s2");
    let fv2 = SecpFullView::parse(&env.data(&t2.state()));
    env.svm.set_sysvar(&LastRestartSlot { last_restart_slot: R + 22 });
    set_clock_slot_and_time(&mut env, R + 23, fv2.t_claim_deadline - 1);
    env.send(&[pex::secp_claim(t2, &s2.u_b)]).expect("claim at t_claim_deadline - 1 after a restart");
    assert_eq!(SecpFullView::parse(&env.data(&t2.state())).status, SECP_CLAIMED);
}

// ===========================================================================
// 6. Unified BOND-D7 is_unpayable(deployer_fee_recipient) on Both Escrows
// ===========================================================================

#[test]
fn bond_d7_non_system_owned_fee_recipient_skipped_on_both_escrows() {
    let mut env = pex::env(FeeBuild::Bps5);
    let dfr = FeeBuild::Bps5.deployer_fee_recipient();
    // Make DEPLOYER_FEE_RECIPIENT owned by a non-System program (non-executable, non-Sysvar, rent-exempt).
    let custom_owner = Address::new_from_array([0x77; 32]);
    env.svm
        .set_account(
            dfr,
            Account {
                lamports: 10 * LAMPORTS_PER_SOL,
                data: vec![0u8; 8],
                owner: custom_owner,
                executable: false,
                rent_epoch: 0,
            },
        )
        .expect("set program-owned dfr");

    // 1. ed25519: Claimed settles with read-only non-System-owned DFR; unpaid fee swept to fee_payer.
    let mut te = fixture_swap(0);
    te.alice_salt = [0xB7; 16];
    env.set_time(NOW0 + 10);
    env.send(&[escrow::open_public(&key(seed::PAYER), &te)]).expect("open ed25519");
    env.warp(te.t0 + 1);
    env.send(&[escrow::set_ready(&te)]).expect("set_ready ed25519");
    env.warp(te.t0 + 2);
    env.send(&[escrow::claim(&te, &hex32(S_B_SECRET))]).expect("claim ed25519");
    let fp0 = env.lamports(&key(seed::FEE_PAYER));
    let dfr0 = env.lamports(&dfr);
    env.send(&[escrow::settle_public(
        &te,
        &te.bob,
        &key(seed::WALLET),
        &key(seed::FEE_PAYER),
        AccountMeta::new_readonly(dfr, false),
    )])
    .expect("ed25519 Claimed settles with read-only non-System-owned DFR (BOND-D7)");
    assert_eq!(env.lamports(&dfr), dfr0, "program-owned DFR untouched");
    assert_eq!(env.lamports(&key(seed::FEE_PAYER)) - fp0, FeeBuild::Bps5.fee(te.payout));
    assert_eq!(env.lamports(&te.vault()), 0);

    // 2. secp256k1: Claimed settles with read-only non-System-owned DFR; unpaid fee swept to fee_payer.
    let mut ss = secp_swap(0);
    ss.terms.alice_salt = [0xB8; 16];
    let ts = &ss.terms;
    env.set_time(NOW0 + 10);
    env.send(&[pex::secp_open_public(&key(seed::PAYER), ts)]).expect("open secp");
    env.warp(ts.t0 + 1);
    env.send(&[pex::secp_set_ready(ts, false)]).expect("set_ready secp");
    env.warp(ts.t0 + 2);
    env.send(&[pex::secp_claim(ts, &ss.u_b)]).expect("claim secp");
    let fp0 = env.lamports(&key(seed::FEE_PAYER));
    env.send(&[pex::secp_settle_public(ts, &ts.bob, &key(seed::WALLET), &dfr, false, &key(seed::FEE_PAYER))])
        .expect("secp Claimed settles with read-only non-System-owned DFR (BOND-D7)");
    assert_eq!(env.lamports(&dfr), dfr0, "program-owned DFR untouched");
    assert_eq!(env.lamports(&key(seed::FEE_PAYER)) - fp0, ts.fee(FeeBuild::Bps5));
    assert_eq!(env.lamports(&ts.vault()), 0);
}
