// SPDX-License-Identifier: CC0-1.0
//! Property tests for the parnote-pool reference model.

use parnote_spec_ref_state_machine::pool::*;
use parnote_spec_ref_state_machine::toy::ToyPoolCrypto;
use proptest::prelude::*;

const C: ToyPoolCrypto = ToyPoolCrypto;
const RENT: u64 = 890_880;
const PAYER: Key = Key(1);
const DEPOSITOR: Key = Key(2);
const RECIPIENT: Key = Key(3);
const FEE_RCPT: Key = Key(4);
const GRIEFER: Key = Key(5);
const KEYS: AccountKeys = AccountKeys { payer: PAYER, depositor: DEPOSITOR, recipient: RECIPIENT, fee_recipient: FEE_RCPT, recipient_is_signer: false };

fn fr(seed: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    for chunk in b.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_be_bytes());
    }
    b[0] &= 0x1f;
    b
}

fn fresh_pool() -> PoolState {
    let mut p = PoolState::initialize(&C, 1_800_000_000, 1_000, RENT);
    p.balances.insert(PAYER, 1_000_000_000_000);
    p.balances.insert(DEPOSITOR, 50_000 * LAMPORTS_PER_SOL);
    p.balances.insert(GRIEFER, 1_000_000_000);
    p
}

fn input(p: &PoolState, seq: u64, pin: u64, pout: u64, fee: u64) -> TransactInput {
    TransactInput {
        proof: { let mut x = [0u8; 128]; x[0] = 1; x },
        root: p.root_history[p.root_head as usize],
        nf_0: fr(seq * 2 + 1_000_001),
        nf_1: fr(seq * 2 + 1_000_002),
        cm_0: fr(seq * 2 + 7),
        cm_1: fr(seq * 2 + 8),
        public_in: pin,
        public_out: pout,
        fee,
        root_index: p.root_head,
        flags: 0,
        adapter_data_hash: None,
        ct: [7u8; 178],
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Deposit(u64),
    DepositFee(u64, u64),
    Withdraw(u64, u64),
    Transfer(u64),
    Donate(u64),
    GriefNf(u64),
    NextSlot,
    NextDay,
}

fn any_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (1u64..200 * LAMPORTS_PER_SOL).prop_map(Op::Deposit),
        (1u64..200 * LAMPORTS_PER_SOL, prop_oneof![Just(1u64), 1u64..1_000_000, 1u64..400 * LAMPORTS_PER_SOL]).prop_map(|(a, f)| Op::DepositFee(a, f)),
        (1u64..200 * LAMPORTS_PER_SOL, 0u64..1_000_000).prop_map(|(a, f)| Op::Withdraw(a, f)),
        (0u64..1_000_000).prop_map(Op::Transfer),
        (1u64..1_000_000).prop_map(Op::Donate),
        (1u64..2_000_000).prop_map(Op::GriefNf),
        Just(Op::NextSlot),
        Just(Op::NextDay),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, .. ProptestConfig::default() })]

    /// Solvency, conservation, TVL monotone rule, and full exit to tracked_tvl == 0.
    #[test]
    fn solvency_and_conservation(ops in proptest::collection::vec(any_op(), 1..40)) {
        let mut p = fresh_pool();
        let total0 = p.total_lamports();
        let (mut now, mut slot, mut seq) = (1_800_000_000i64, 1_001u64, 0u64);
        for op in ops {
            seq += 1;
            let before = p.clone();
            let r = match op {
                Op::Deposit(a) => Some(p.transact(&C, now, slot, &input(&p, seq, a, 0, 0), &KEYS, &mut Trace::default())),
                Op::DepositFee(a, f) => Some(p.transact(&C, now, slot, &input(&p, seq, a, 0, f), &KEYS, &mut Trace::default())),
                Op::Withdraw(a, f) => Some(p.transact(&C, now, slot, &input(&p, seq, 0, a, f), &KEYS, &mut Trace::default())),
                Op::Transfer(f) => Some(p.transact(&C, now, slot, &input(&p, seq, 0, 0, f), &KEYS, &mut Trace::default())),
                Op::Donate(a) => { p.donate_to_vault(GRIEFER, a); None }
                Op::GriefNf(a) => { p.grief_nullifier(GRIEFER, fr((seq + 1) * 2 + 1_000_001), a); None }
                Op::NextSlot => { slot += 1; None }
                Op::NextDay => { now += 86_400; slot += 345_600; None }
            };
            if let Some(r) = r {
                match r {
                    Ok(_) => {
                        // An accepted increase never exceeds the cap at that time.
                        prop_assert!(p.tracked_tvl <= before.tracked_tvl || p.tracked_tvl <= tvl_cap(p.deploy_ts, now));
                        // Exact TVL and vault deltas, including a deposit that also pays a fee.
                        let (pin, pout, fee) = match op { Op::Deposit(a) => (a, 0, 0), Op::DepositFee(a, f) => (a, 0, f), Op::Withdraw(a, f) => (0, a, f), Op::Transfer(f) => (0, 0, f), _ => unreachable!() };
                        prop_assert_eq!(p.tracked_tvl as i128, before.tracked_tvl as i128 + pin as i128 - pout as i128 - fee as i128);
                        prop_assert_eq!(p.vault_lamports as i128, before.vault_lamports as i128 + pin as i128 - pout as i128 - fee as i128);
                        prop_assert_eq!(p.balance(FEE_RCPT), before.balance(FEE_RCPT) + fee);
                        prop_assert_eq!(p.balance(RECIPIENT), before.balance(RECIPIENT) + pout);
                        prop_assert_eq!(before.balance(DEPOSITOR) - p.balance(DEPOSITOR), pin);
                    }
                    Err(e) => {
                        // The cap is never what rejects a non-increasing TVL.
                        prop_assert!(e != PoolError::TvlCapExceeded || matches!(op, Op::Deposit(_) | Op::DepositFee(..)));
                        if let (PoolError::TvlCapExceeded, Op::DepositFee(a, f)) = (e, op) { prop_assert!(a > f, "cap blocks only a net increase"); }
                        prop_assert_eq!(p.tracked_tvl, before.tracked_tvl, "atomic failure");
                        prop_assert_eq!(p.vault_lamports, before.vault_lamports);
                        prop_assert_eq!(&p.balances, &before.balances);
                        prop_assert_eq!(&p.nf_accounts, &before.nf_accounts);
                    }
                }
            }
            prop_assert!(p.vault_lamports as u128 >= p.tracked_tvl as u128 + p.vault_rent_floor as u128);
            prop_assert_eq!(p.total_lamports(), total0);
            prop_assert!(p.next_leaf_index % 2 == 0 && p.next_leaf_index <= TREE_CAPACITY);
        }
        // Everyone can always exit: withdrawing the entire tracked TVL never hits the rent floor.
        let all = p.tracked_tvl;
        if all > 0 {
            seq += 1;
            let r = p.transact(&C, now, slot + 1, &input(&p, seq, 0, all, 0), &KEYS, &mut Trace::default());
            prop_assert!(r.is_ok(), "final full withdrawal failed: {:?}", r);
            prop_assert_eq!(p.tracked_tvl, 0);
            prop_assert!(p.vault_lamports >= p.vault_rent_floor);
        }
    }

    /// Canonical `< r` rejection happens BEFORE root lookup, Groth16 and nullifier PDA derivation.
    #[test]
    fn noncanonical_rejected_first(which in 0usize..5, hi in any::<[u8; 32]>(), spend_first in any::<bool>(), bad_root in any::<bool>(), bad_proof in any::<bool>()) {
        let mut p = fresh_pool();
        let mut x = hi;
        x[0] |= 0x31; // >= 0x30644e72... so always >= r
        if x.as_slice() < R_BN254_BE.as_slice() { x[0] = 0xff; }
        let ok_in = input(&p, 1, 0, 0, 0);
        if spend_first {
            p.transact(&C, 1_800_000_000, 1_001, &ok_in, &KEYS, &mut Trace::default()).unwrap();
        }
        let mut i = input(&p, 1, 0, 0, 0);
        match which { 0 => i.root = x, 1 => i.nf_0 = x, 2 => i.nf_1 = x, 3 => i.cm_0 = x, _ => i.cm_1 = x }
        if bad_root { i.root_index = 4095; }
        if bad_proof { i.proof[0] = 0; }
        let mut tr = Trace::default();
        prop_assert_eq!(p.transact(&C, 1_800_000_000, 1_002, &i, &KEYS, &mut tr), Err(PoolError::NonCanonicalInput));
        prop_assert_eq!(tr, Trace::default());
    }
}

#[test]
fn flags_and_amount_rules() {
    let mut p = fresh_pool();
    let mut i = input(&p, 1, 0, 0, 0);
    i.flags = 0x04;
    assert_eq!(p.transact(&C, 1_800_000_000, 1_001, &i, &KEYS, &mut Trace::default()), Err(PoolError::ReservedFlags));
    i.flags = FLAG_HAS_ADAPTER_DATA_HASH;
    assert_eq!(p.transact(&C, 1_800_000_000, 1_001, &i, &KEYS, &mut Trace::default()), Err(PoolError::AdapterHashMismatch));
    i.adapter_data_hash = Some([9u8; 32]);
    assert!(p.transact(&C, 1_800_000_000, 1_001, &i, &KEYS, &mut Trace::default()).is_ok());
    let i = input(&p, 2, 1, 1, 0);
    assert_eq!(p.transact(&C, 1_800_000_000, 1_001, &i, &KEYS, &mut Trace::default()), Err(PoolError::BothPublicAmounts));
    let mut i = input(&p, 3, 0, 0, 0);
    i.nf_1 = i.nf_0;
    assert_eq!(p.transact(&C, 1_800_000_000, 1_001, &i, &KEYS, &mut Trace::default()), Err(PoolError::DuplicateNullifier));
    let mut i = input(&p, 4, 0, 0, 0);
    i.cm_1 = [0u8; 32];
    assert_eq!(p.transact(&C, 1_800_000_000, 1_001, &i, &KEYS, &mut Trace::default()), Err(PoolError::BadCommitments));
    let mut i = input(&p, 5, 0, 0, 0);
    i.proof[0] = 0;
    assert_eq!(p.transact(&C, 1_800_000_000, 1_001, &i, &KEYS, &mut Trace::default()), Err(PoolError::InvalidProof));
}

#[test]
fn nullifiers_canonical_and_griefing_immune() {
    let mut p = fresh_pool();
    let i = input(&p, 1, 0, 0, 0);
    // Pre-fund both nullifier PDA addresses with 1 lamport and with more than rent.
    assert!(p.grief_nullifier(GRIEFER, i.nf_0, 1));
    assert!(p.grief_nullifier(GRIEFER, i.nf_1, RENT + 5));
    let payer_before = p.balance(PAYER);
    assert!(p.transact(&C, 1_800_000_000, 1_001, &i, &KEYS, &mut Trace::default()).is_ok());
    assert_eq!(payer_before - p.balance(PAYER), RENT - 1, "payer tops up only the shortfall");
    // Replay (same nullifiers, any root) is a double-spend.
    let mut again = input(&p, 2, 0, 0, 0);
    again.nf_0 = i.nf_0;
    assert_eq!(p.transact(&C, 1_800_000_000, 1_001, &again, &KEYS, &mut Trace::default()), Err(PoolError::NullifierSpent));
    let mut again = input(&p, 3, 0, 0, 0);
    again.nf_1 = i.nf_1;
    assert_eq!(p.transact(&C, 1_800_000_000, 1_001, &again, &KEYS, &mut Trace::default()), Err(PoolError::NullifierSpent));
}

#[test]
fn root_history_ring() {
    let mut p = fresh_pool();
    let empty = p.root_history[0];
    // Two transacts in the same slot: the second overwrites ring[head].
    let a = input(&p, 1, 0, 0, 0);
    let (_, r1) = p.transact(&C, 1_800_000_000, 1_001, &a, &KEYS, &mut Trace::default()).unwrap();
    let head1 = p.root_head;
    assert_eq!(head1, 1);
    let b = input(&p, 2, 0, 0, 0);
    let (_, r2) = p.transact(&C, 1_800_000_000, 1_001, &b, &KEYS, &mut Trace::default()).unwrap();
    assert_eq!(p.root_head, head1);
    assert_eq!(p.root_history[head1 as usize], r2);
    assert_ne!(r1, r2);
    // A proof against the overwritten same-slot root is rejected; the older-slot root still works.
    let mut stale = input(&p, 3, 0, 0, 0);
    stale.root = r1;
    stale.root_index = head1;
    assert_eq!(p.transact(&C, 1_800_000_000, 1_002, &stale, &KEYS, &mut Trace::default()), Err(PoolError::UnknownRoot));
    let mut old = input(&p, 4, 0, 0, 0);
    old.root = empty;
    old.root_index = 0;
    assert!(p.transact(&C, 1_800_000_000, 1_002, &old, &KEYS, &mut Trace::default()).is_ok());
    assert_eq!(p.root_head, 2);
    // Index out of range and zero root always reject.
    let mut bad = input(&p, 5, 0, 0, 0);
    bad.root_index = 4096;
    assert_eq!(p.transact(&C, 1_800_000_000, 1_003, &bad, &KEYS, &mut Trace::default()), Err(PoolError::UnknownRoot));
    let mut zero = input(&p, 6, 0, 0, 0);
    zero.root = [0u8; 32];
    zero.root_index = 100;
    assert_eq!(p.transact(&C, 1_800_000_000, 1_003, &zero, &KEYS, &mut Trace::default()), Err(PoolError::UnknownRoot));
    // Ring wraps after 4096 slot advances: the empty root at index 0 is eventually overwritten.
    for s in 0..4096u64 {
        p.push_root(2_000 + s, fr(s + 77));
    }
    assert_ne!(p.root_history[0], empty);
    assert_eq!(p.root_head, ((2 + 4096) % 4096) as u16);
}

#[test]
fn terminal_exit_boundary() {
    let mut p = fresh_pool();
    p.set_next_leaf_index_for_test(TREE_CAPACITY - 2);
    let mut z = input(&p, 1, 0, 0, 0);
    z.cm_0 = [0u8; 32];
    z.cm_1 = [0u8; 32];
    assert_eq!(p.transact(&C, 1_800_000_000, 1_001, &z, &KEYS, &mut Trace::default()), Err(PoolError::BadCommitments));
    let last = input(&p, 2, 0, 0, 0);
    let (idx, _) = p.transact(&C, 1_800_000_000, 1_001, &last, &KEYS, &mut Trace::default()).unwrap();
    assert_eq!(idx, TREE_CAPACITY - 2);
    assert_eq!(p.next_leaf_index, TREE_CAPACITY);
    // Full tree: only terminal exits (cm_0 == cm_1 == 0), no insertion, root unchanged.
    let nonzero = input(&p, 3, 0, 0, 0);
    assert_eq!(p.transact(&C, 1_800_000_000, 1_002, &nonzero, &KEYS, &mut Trace::default()), Err(PoolError::BadCommitments));
    let root = p.current_root;
    let mut exit = input(&p, 4, 0, 0, 0);
    exit.cm_0 = [0u8; 32];
    exit.cm_1 = [0u8; 32];
    let (idx, r) = p.transact(&C, 1_800_000_000, 1_002, &exit, &KEYS, &mut Trace::default()).unwrap();
    assert_eq!((idx, r), (TREE_CAPACITY, root));
    assert_eq!(p.next_leaf_index, TREE_CAPACITY);
}

#[test]
fn tvl_cap_ramp_and_rule() {
    let d = 1_800_000_000i64;
    assert_eq!(tvl_cap(d, d - 1), TVL_START);
    assert_eq!(tvl_cap(d, d), TVL_START);
    assert_eq!(tvl_cap(d, d + TVL_RAMP_S - 1), TVL_START + ((TVL_END - TVL_START) as u128 * (TVL_RAMP_S as u128 - 1) / TVL_RAMP_S as u128) as u64);
    assert_eq!(tvl_cap(d, d + TVL_RAMP_S), u64::MAX);
    let mut prev = 0;
    for k in (0..=TVL_RAMP_S).step_by(9_973) {
        let c = tvl_cap(d, d + k);
        assert!(c >= prev);
        prev = c;
    }
    // Deposit over the cap is rejected; a withdrawal while above the cap is allowed.
    let mut p = fresh_pool();
    let over = input(&p, 1, TVL_START + 1, 0, 0);
    assert_eq!(p.transact(&C, d, 1_001, &over, &KEYS, &mut Trace::default()), Err(PoolError::TvlCapExceeded));
    let at = input(&p, 2, TVL_START, 0, 0);
    assert!(p.transact(&C, d, 1_001, &at, &KEYS, &mut Trace::default()).is_ok());
    assert_eq!(p.tracked_tvl, TVL_START);
    let w = input(&p, 3, 0, 1, 0);
    assert!(p.transact(&C, d, 1_002, &w, &KEYS, &mut Trace::default()).is_ok());
    // packing bijection
    for (a, b, c) in [(0u64, 0u64, 0u64), (u64::MAX, 0, u64::MAX), (1, 2, 3), (0, u64::MAX, 5)] {
        assert_eq!(unpack_amounts(&pack_amounts(a, b, c)), Some((a, b, c)));
        assert!(is_canonical_fr(&pack_amounts(a, b, c)));
    }
}

/// The cap only ever blocks net increases, even when tracked_tvl is above cap(now)
/// (reachable if the cluster clock regresses).
#[test]
fn cap_never_blocks_non_increasing() {
    let d = 1_800_000_000i64;
    let mut p = fresh_pool();
    p.tracked_tvl = 500 * LAMPORTS_PER_SOL;
    p.vault_lamports = p.tracked_tvl + p.vault_rent_floor;
    p.balances.insert(DEPOSITOR, 0);
    assert!(p.tracked_tvl > tvl_cap(d, d - 10));
    let w = input(&p, 1, 0, 100 * LAMPORTS_PER_SOL, 5_000);
    assert!(p.transact(&C, d - 10, 1_001, &w, &KEYS, &mut Trace::default()).is_ok(), "withdrawal above cap");
    let t = input(&p, 2, 0, 0, 5_000);
    assert!(p.transact(&C, d - 10, 1_002, &t, &KEYS, &mut Trace::default()).is_ok(), "fee-only transfer above cap");
    assert!(p.tracked_tvl > tvl_cap(d, d - 10), "still above the cap");
    let z = input(&p, 3, 0, 0, 0);
    assert!(p.transact(&C, d - 10, 1_003, &z, &KEYS, &mut Trace::default()).is_ok(), "equal TVL above cap");
    p.balances.insert(DEPOSITOR, LAMPORTS_PER_SOL);
    let dep = input(&p, 4, LAMPORTS_PER_SOL, 0, 0);
    assert!(p.tracked_tvl + LAMPORTS_PER_SOL > tvl_cap(d, d - 10));
    assert_eq!(p.transact(&C, d - 10, 1_004, &dep, &KEYS, &mut Trace::default()), Err(PoolError::TvlCapExceeded));
}

fn any_key() -> impl Strategy<Value = Key> {
    prop_oneof![
        Just(PAYER), Just(DEPOSITOR), Just(RECIPIENT), Just(FEE_RCPT), Just(GRIEFER),
        Just(KEY_POOL_STATE), Just(KEY_ROOT_HISTORY), Just(KEY_POOL_VAULT), Just(KEY_NF_0), Just(KEY_NF_1),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4096, .. ProptestConfig::default() })]

    /// Account rules of Section 5.2.1 for every aliasing of the four caller-chosen accounts:
    /// `ForbiddenAlias` iff `payer` or a USED depositor / recipient / fee_recipient is one of
    /// the pool's own accounts; `RecipientNotSigner` iff a public withdrawal carries
    /// FLAG_HAS_ADAPTER_DATA_HASH and the recipient did not sign; otherwise exact lamport
    /// conservation with the live step order (payer rent, deposit, withdrawal, fee).
    #[test]
    fn aliasing_signer_rule_and_live_step_order(
        payer in any_key(), depositor in any_key(), recipient in any_key(), fee_recipient in any_key(),
        signer in any::<bool>(), flags in 0u8..4, kind in 0u8..3,
        amount in prop_oneof![Just(1u64), 1u64..3 * LAMPORTS_PER_SOL], fee in prop_oneof![Just(0u64), 1u64..2_000_000],
        payer_bal in prop_oneof![Just(0u64), Just(2 * RENT - 1), Just(2 * RENT), 0u64..5 * LAMPORTS_PER_SOL],
    ) {
        let mut p = fresh_pool();
        // Seed the pool with 10 SOL so withdrawals and fees are payable.
        p.transact(&C, 1_800_000_000, 1_001, &input(&p, 1, 10 * LAMPORTS_PER_SOL, 0, 0), &KEYS, &mut Trace::default()).unwrap();
        for k in [PAYER, DEPOSITOR, RECIPIENT, FEE_RCPT, GRIEFER] { p.balances.insert(k, payer_bal); }
        let (pin, pout) = match kind { 0 => (amount, 0), 1 => (0, amount), _ => (0, 0) };
        let mut i = input(&p, 2, pin, pout, fee);
        i.flags = flags;
        i.adapter_data_hash = (flags & FLAG_HAS_ADAPTER_DATA_HASH != 0).then_some([3u8; 32]);
        let keys = AccountKeys { payer, depositor, recipient, fee_recipient, recipient_is_signer: signer };
        let own = |k: Key| POOL_OWN_ACCOUNTS.contains(&k);
        let alias = own(payer) || (pin > 0 && own(depositor)) || (pout > 0 && own(recipient)) || (fee > 0 && own(fee_recipient));
        let need_sig = pout > 0 && flags & FLAG_HAS_ADAPTER_DATA_HASH != 0;
        let before = p.clone();
        let total0 = p.total_lamports();
        let r = p.transact(&C, 1_800_000_000, 1_002, &i, &keys, &mut Trace::default());
        if alias {
            prop_assert_eq!(r, Err(PoolError::ForbiddenAlias));
        } else if need_sig && !signer {
            prop_assert_eq!(r, Err(PoolError::RecipientNotSigner));
        } else {
            // Live step order: payer first funds two nullifier accounts, then the (possibly aliased)
            // depositor must still hold public_in.
            let payer_after_rent = payer_bal.checked_sub(2 * RENT);
            let dep_ok = match payer_after_rent {
                None => false,
                Some(rest) => pin == 0 || (if depositor == payer { rest } else { payer_bal }) >= pin,
            };
            if !dep_ok {
                prop_assert_eq!(r, Err(PoolError::InsufficientFunds));
            } else {
                prop_assert!(r.is_ok(), "unexpected {:?}", r);
                prop_assert_eq!(p.tracked_tvl as i128, before.tracked_tvl as i128 + pin as i128 - pout as i128 - fee as i128);
                // Per-key net change equals the sum of every role the key plays.
                for k in [PAYER, DEPOSITOR, RECIPIENT, FEE_RCPT, GRIEFER] {
                    let mut d = 0i128;
                    if k == payer { d -= 2 * RENT as i128; }
                    if k == depositor { d -= pin as i128; }
                    if k == recipient { d += pout as i128; }
                    if k == fee_recipient { d += fee as i128; }
                    prop_assert_eq!(p.balance(k) as i128 - before.balance(k) as i128, d, "key {:?}", k);
                }
            }
        }
        if r.is_err() {
            prop_assert_eq!(p.tracked_tvl, before.tracked_tvl);
            prop_assert_eq!(&p.balances, &before.balances);
            prop_assert_eq!(&p.nf_accounts, &before.nf_accounts);
        }
        prop_assert_eq!(p.total_lamports(), total0);
        prop_assert!(p.vault_lamports as u128 >= p.tracked_tvl as u128 + p.vault_rent_floor as u128);
    }
}

/// P0-1: a proof that binds an adapter data hash and withdraws to a PDA can only be executed
/// with the PDA's signer privilege, that is through the adapter's `invoke_signed`. A ripped
/// top-level copy of the same instruction (no signer) is rejected and moves nothing.
#[test]
fn adapter_bound_withdrawal_requires_recipient_signer() {
    let mut p = fresh_pool();
    p.transact(&C, 1_800_000_000, 1_001, &input(&p, 1, 5 * LAMPORTS_PER_SOL, 0, 0), &KEYS, &mut Trace::default()).unwrap();
    let vault_pda = Key(77);
    let mut i = input(&p, 2, 0, 2 * LAMPORTS_PER_SOL, 0);
    i.flags = FLAG_HAS_ADAPTER_DATA_HASH;
    i.adapter_data_hash = Some([0xabu8; 32]); // terms_hash
    let ripped = AccountKeys { recipient: vault_pda, ..KEYS };
    let before = p.clone();
    assert_eq!(p.transact(&C, 1_800_000_000, 1_002, &i, &ripped, &mut Trace::default()), Err(PoolError::RecipientNotSigner));
    assert_eq!(p.balance(vault_pda), 0);
    assert_eq!(p.total_lamports(), before.total_lamports());
    assert!(p.nf_accounts == before.nf_accounts, "the nullifiers stay unspent, so the CPI path can still use the proof");
    let via_cpi = AccountKeys { recipient: vault_pda, recipient_is_signer: true, ..KEYS };
    assert!(p.transact(&C, 1_800_000_000, 1_002, &i, &via_cpi, &mut Trace::default()).is_ok());
    assert_eq!(p.balance(vault_pda), 2 * LAMPORTS_PER_SOL);
    // Without the adapter flag the rule does not apply (plain public withdrawal).
    let j = input(&p, 3, 0, 1, 0);
    assert!(p.transact(&C, 1_800_000_000, 1_003, &j, &KEYS, &mut Trace::default()).is_ok());
    // A deposit or private transfer with the adapter flag needs no recipient signature.
    let mut d = input(&p, 4, 1, 0, 0);
    d.flags = FLAG_HAS_ADAPTER_DATA_HASH;
    d.adapter_data_hash = Some([1u8; 32]);
    assert!(p.transact(&C, 1_800_000_000, 1_004, &d, &KEYS, &mut Trace::default()).is_ok());
}

/// A deposit that also pays a fee: the fee leaves the vault after the deposit arrived
/// (live step order), `tracked_tvl` moves by `public_in - fee`, and a fee larger than
/// `tracked_tvl + public_in` is a clean rejection.
#[test]
fn deposit_with_fee() {
    let mut p = fresh_pool();
    let i = input(&p, 1, LAMPORTS_PER_SOL, 0, 5_000);
    assert!(p.transact(&C, 1_800_000_000, 1_001, &i, &KEYS, &mut Trace::default()).is_ok());
    assert_eq!(p.tracked_tvl, LAMPORTS_PER_SOL - 5_000);
    assert_eq!(p.vault_lamports, RENT + LAMPORTS_PER_SOL - 5_000);
    assert_eq!(p.balance(FEE_RCPT), 5_000);
    // fee == tracked_tvl + public_in drains exactly to the rent floor.
    let all = p.tracked_tvl + 7;
    let j = input(&p, 2, 7, 0, all);
    assert!(p.transact(&C, 1_800_000_000, 1_002, &j, &KEYS, &mut Trace::default()).is_ok());
    assert_eq!((p.tracked_tvl, p.vault_lamports), (0, RENT));
    // One lamport more is a shortfall, even though the vault still holds the rent floor.
    let k = input(&p, 3, 7, 0, 8);
    assert_eq!(p.transact(&C, 1_800_000_000, 1_003, &k, &KEYS, &mut Trace::default()), Err(PoolError::Insolvent));
    // Donations never cover a shortfall of tracked funds.
    assert!(p.donate_to_vault(GRIEFER, 1_000));
    assert_eq!(p.transact(&C, 1_800_000_000, 1_003, &k, &KEYS, &mut Trace::default()), Err(PoolError::Insolvent));
}

#[test]
fn payee_below_rent_and_aliasing_deferral() {
    let mut p = fresh_pool();
    p.transact(&C, 1_800_000_000, 1_001, &input(&p, 1, 5 * LAMPORTS_PER_SOL, 0, 0), &KEYS, &mut Trace::default())
        .unwrap();
    // Sub-rent recipient rejected.
    let w_sub = input(&p, 2, 0, RENT - 1, 0);
    assert_eq!(
        p.transact_with_payee_rent(&C, 1_800_000_000, 1_002, &w_sub, &KEYS, RENT, RENT, &mut Trace::default()),
        Err(PoolError::PayeeBelowRent)
    );
    // Sub-rent fee_recipient rejected.
    let f_sub = input(&p, 3, 0, RENT, RENT - 1);
    assert_eq!(
        p.transact_with_payee_rent(&C, 1_800_000_000, 1_002, &f_sub, &KEYS, RENT, RENT, &mut Trace::default()),
        Err(PoolError::PayeeBelowRent)
    );
    // Aliasing deferral: recipient == fee_recipient and recipient + fee >= RENT succeeds even if each alone < RENT.
    let aliased = AccountKeys { fee_recipient: RECIPIENT, ..KEYS };
    let w_alias = input(&p, 4, 0, RENT / 2, RENT - RENT / 2);
    assert!(
        p.transact_with_payee_rent(&C, 1_800_000_000, 1_002, &w_alias, &aliased, RENT, RENT, &mut Trace::default())
            .is_ok()
    );
    assert_eq!(p.balance(RECIPIENT), RENT);
}
