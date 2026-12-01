// SPDX-License-Identifier: MIT OR Apache-2.0
//! `RootHistory` ring wraparound and terminal tree capacity on the compiled
//! pool ELF (Gate 2 audit B-P2-1 / B-P2-2), by state surgery on `PoolState`:
//!
//! - `root_head = 4094`: two deposits in consecutive slots write their roots at
//!   `RootHistory[4095]` and, after the wrap, `RootHistory[0]` (overwriting the
//!   empty root); real withdrawal proofs then verify against both slots.
//! - `next_leaf_index = 2^32 - 2`: one deposit fills the tree to `2^32`, after
//!   which a deposit with non-zero commitments is rejected (`BadCommitments`)
//!   without any state change.
//!
//! `root_index` is an unbound lookup hint (`PROTOCOL_POOL.md` Section 5.2.2), so
//! a fixture proof stays valid when only its `root_index` points at the slot
//! that now holds its root.

use parnote_litesvm_tests::{
    codes::pool as pe,
    consts::{FeeBuild, NOW0, key, seed},
    pool::{self, EMPTY_ROOT, Keys, Proof},
    svm::{Env, Opts},
};

const BUILD: FeeBuild = FeeBuild::Bps0;

fn surgery(env: &mut Env, at: usize, bytes: &[u8]) {
    let ps = pool::pool_state();
    let mut a = env.account(&ps).expect("pool_state");
    a.data[at..at + bytes.len()].copy_from_slice(bytes);
    env.svm.set_account(ps, a).expect("PoolState surgery");
}

fn history(env: &Env, i: usize) -> [u8; 32] {
    env.data(&env.root_history())[32 * i..32 * i + 32].try_into().expect("32 bytes")
}

fn deposit_keys() -> Keys {
    Keys { depositor: key(seed::DEPOSITOR), depositor_signs: true, ..Keys::payer_only(key(seed::PAYER)) }
}

/// `p` with `root_index` replaced (calldata bytes 313..315).
fn at_index(env: &Env, p: &Proof, root_index: u16, k: &Keys) -> solana_instruction::Instruction {
    let mut d = p.data();
    d[313..315].copy_from_slice(&root_index.to_le_bytes());
    let (nf0, nf1) = p.nf_pdas();
    pool::transact_raw(d, &env.root_history(), nf0, nf1, k)
}

#[test]
fn root_history_wraparound_with_real_withdrawals() {
    let mut env = Env::initialized(BUILD, Opts::default());
    surgery(&mut env, 72, &4094u16.to_le_bytes());
    assert_eq!(env.pool_state().root_head, 4094);
    let empty = parnote_litesvm_tests::hex32(EMPTY_ROOT);
    assert_eq!(history(&env, 0), empty);

    // pre_1 -> RootHistory[4095], pre_2 -> RootHistory[0] (wraparound), each in its own slot.
    let (wd1, wd2) = (pool::proof("wd1"), pool::proof("wd2_adapter"));
    env.warp(NOW0 + 1);
    env.send(&[pool::transact(pool::proof("pre_1"), &env.root_history(), &deposit_keys())]).expect("pre_1");
    assert_eq!(env.pool_state().root_head, 4095);
    assert_eq!(history(&env, 4095), *wd1.root(), "the root after pre_1 sits at RootHistory[4095]");
    env.warp(NOW0 + 2);
    env.send(&[pool::transact(pool::proof("pre_2"), &env.root_history(), &deposit_keys())]).expect("pre_2");
    let s = env.pool_state();
    assert_eq!(s.root_head, 0, "the head wrapped from 4095 to 0");
    assert_eq!(history(&env, 0), *wd2.root(), "the root after pre_2 overwrote RootHistory[0]");
    assert_eq!(s.current_root, *wd2.root());
    assert_eq!(history(&env, 4095), *wd1.root(), "RootHistory[4095] is still live");

    // The empty root left the ring: a deposit proving against it now fails.
    env.warp(NOW0 + 3);
    env.expect_custom(
        &[pool::transact(pool::proof("pre_3"), &env.root_history(), &deposit_keys())],
        pe::UNKNOWN_ROOT,
        "deposit against the overwritten empty root",
    );

    // wd1 (spends pre_1's notes): its fixture index 1 is empty, index 4095 holds its root.
    let x = key(seed::RECIPIENT);
    let k1 = Keys { recipient: x, fee_recipient: key(seed::RELAYER), ..Keys::payer_only(key(seed::PAYER)) };
    env.expect_custom(&[at_index(&env, wd1, 1, &k1)], pe::UNKNOWN_ROOT, "wd1 at its prefix index 1");
    let x0 = env.lamports(&x);
    env.send(&[at_index(&env, wd1, 4095, &k1)]).expect("withdrawal against RootHistory[4095]");
    assert_eq!(env.lamports(&x) - x0, wd1.public_out);
    assert_eq!(env.pool_state().root_head, 1, "the withdrawal's change notes advance the head to 1");

    // wd2_adapter (spends pre_2's notes, adapter-bound to the signing keypair X) against RootHistory[0].
    env.warp(NOW0 + 4);
    let k2 = Keys { recipient: x, recipient_signs: true, ..Keys::payer_only(key(seed::PAYER)) };
    let x1 = env.lamports(&x);
    env.send(&[at_index(&env, wd2, 0, &k2)]).expect("withdrawal against RootHistory[0]");
    assert_eq!(env.lamports(&x) - x1, wd2.public_out);
    assert_eq!(env.pool_state().next_leaf_index, 8);
}

#[test]
fn terminal_tree_capacity_by_state_surgery() {
    let mut env = Env::initialized(BUILD, Opts::default());
    let cap = 1u64 << 32;
    surgery(&mut env, 16, &(cap - 2).to_le_bytes());
    let k = deposit_keys();
    env.warp(NOW0 + 1);
    let before = env.pool_state();
    env.send(&[pool::transact(pool::proof("dep_a"), &env.root_history(), &k)]).expect("the last two leaves");
    let s = env.pool_state();
    assert_eq!(s.next_leaf_index, cap, "the tree is full");
    assert_eq!(s.root_head, before.root_head + 1);
    assert_eq!(s.tracked_tvl, before.tracked_tvl + pool::proof("dep_a").public_in);

    // At 2^32 only a terminal exit (both commitments zero) is accepted; a deposit is not.
    env.warp(NOW0 + 2);
    let ps_bytes = env.data(&pool::pool_state());
    let vault = env.lamports(&pool::pool_vault());
    env.expect_custom(
        &[pool::transact(pool::proof("dep_b"), &env.root_history(), &k)],
        pe::BAD_COMMITMENTS,
        "a non-zero-commitment deposit at next_leaf_index = 2^32",
    );
    assert_eq!(env.data(&pool::pool_state()), ps_bytes, "PoolState unchanged");
    assert_eq!(env.lamports(&pool::pool_vault()), vault, "vault unchanged");
}
