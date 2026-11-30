// SPDX-License-Identifier: MIT OR Apache-2.0
//! Differential test: the pure `parnote_pool::state` machine against the
//! frozen reference model `spec/ref-state-machine/src/pool.rs`.
//!
//! Both machines run the same random operation sequences with the same toy
//! cryptography (`ToyPoolCrypto` of the reference crate), and after every
//! operation the results (accepted value or error variant) and the complete
//! states are compared: every `PoolState` field, every `RootHistory` slot, the
//! vault, all external balances and all nullifier accounts. The on-chain
//! runtime effects are modelled by a ledger with the same atomicity as the
//! Solana runtime (a failed instruction changes nothing).
//!
//! The account checks the reference model does not model (`[ext]` in
//! `parnote_pool::state`) are held valid here and tested separately.

use std::collections::{BTreeMap, BTreeSet};

use parnote_cpi::{TransactArgs, TransactView};
use parnote_pool::{
    constants::{ROOT_HISTORY_LEN, TREE_CAPACITY, TREE_DEPTH},
    error::PoolError,
    layout::{PoolStateAccount, RootHistory},
    state::{
        InitParams, LamportLedger, NfAccount, NullifierAccounts, Payee, PoolCrypto, Trace, TransactEnv, TransactKeys,
        commit_transact, execute_lamport_flows, initialize_state, validate_transact,
    },
};
use parnote_spec_ref_state_machine::{pool as r, toy::ToyPoolCrypto};

const RENT: u64 = 890_880;
const DEPLOY_TS: i64 = 1_800_000_000;
const SLOT0: u64 = 1_000;
const PROGRAM_ID: [u8; 32] = [0xA5; 32];

// ---------------------------------------------------------------------------
// Key mapping: reference `Key(u32)` <-> 32-byte keys.
// ---------------------------------------------------------------------------

fn key32(k: r::Key) -> [u8; 32] {
    let mut out = [0xC3u8; 32];
    out[..4].copy_from_slice(&k.0.to_le_bytes());
    out
}

fn key_id(k: &[u8; 32]) -> r::Key {
    r::Key(u32::from_le_bytes(k[..4].try_into().unwrap()))
}

// ---------------------------------------------------------------------------
// Toy crypto adapter: delegates to the reference `ToyPoolCrypto`.
// ---------------------------------------------------------------------------

struct Toy {
    zeros: [[u8; 32]; TREE_DEPTH + 1],
}

impl Toy {
    fn new() -> Self {
        let c = ToyPoolCrypto;
        let mut zeros = [[0u8; 32]; TREE_DEPTH + 1];
        for i in 0..TREE_DEPTH {
            zeros[i + 1] = r::PoolCrypto::hash2(&c, &zeros[i], &zeros[i]);
        }
        Toy { zeros }
    }
}

fn ref_input(v: &TransactView<'_>) -> r::TransactInput {
    r::TransactInput {
        proof: *v.proof,
        root: *v.root,
        nf_0: *v.nf_0,
        nf_1: *v.nf_1,
        cm_0: *v.cm_0,
        cm_1: *v.cm_1,
        public_in: v.public_in,
        public_out: v.public_out,
        fee: v.fee,
        root_index: v.root_index,
        flags: v.flags,
        adapter_data_hash: v.adapter_data_hash.copied(),
        ct: *v.ct,
    }
}

fn ref_keys(k: &TransactKeys<'_>) -> r::AccountKeys {
    r::AccountKeys {
        payer: key_id(k.payer),
        depositor: key_id(k.depositor),
        recipient: key_id(k.recipient),
        fee_recipient: key_id(k.fee_recipient),
        recipient_is_signer: k.recipient_is_signer,
    }
}

impl PoolCrypto for Toy {
    fn hash2(&self, l: &[u8; 32], rr: &[u8; 32]) -> Result<[u8; 32], PoolError> {
        Ok(r::PoolCrypto::hash2(&ToyPoolCrypto, l, rr))
    }
    fn zeros(&self) -> &[[u8; 32]; TREE_DEPTH + 1] {
        &self.zeros
    }
    fn ext_hash(&self, input: &TransactView<'_>, keys: &TransactKeys<'_>) -> [u8; 32] {
        r::PoolCrypto::ext_hash(&ToyPoolCrypto, &ref_input(input), &ref_keys(keys))
    }
    fn verify_groth16(&self, proof: &[u8; 128], publics: &[[u8; 32]; 7]) -> bool {
        r::PoolCrypto::verify_groth16(&ToyPoolCrypto, proof, publics)
    }
    fn sync_step(&self, acc: &[u8; 32], inserted: u8, input: &TransactView<'_>) -> [u8; 32] {
        r::PoolCrypto::sync_step(&ToyPoolCrypto, acc, inserted, &ref_input(input))
    }
}

// ---------------------------------------------------------------------------
// Runtime model for the on-chain machine.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct World {
    balances: BTreeMap<r::Key, u64>,
    vault: u64,
    nf_lamports: BTreeMap<[u8; 32], u64>,
    spent: BTreeSet<[u8; 32]>,
}

struct Pool {
    state: PoolStateAccount,
    history: Box<RootHistory>,
    world: World,
}

struct Runtime<'a> {
    world: &'a mut World,
    nf: [[u8; 32]; 2],
    payer: r::Key,
    depositor: r::Key,
    recipient: r::Key,
    fee_recipient: r::Key,
}

impl NullifierAccounts for Runtime<'_> {
    fn load(&mut self, nf_0: &[u8; 32], nf_1: &[u8; 32]) -> Result<[NfAccount; 2], PoolError> {
        let st = |nf: &[u8; 32]| {
            if self.world.spent.contains(nf) {
                NfAccount::Spent
            } else {
                NfAccount::System { lamports: *self.world.nf_lamports.get(nf).unwrap_or(&0) }
            }
        };
        Ok([st(nf_0), st(nf_1)])
    }
}

impl Runtime<'_> {
    fn debit(&mut self, k: r::Key, amount: u64) -> Result<(), PoolError> {
        let b = self.world.balances.entry(k).or_insert(0);
        *b = b.checked_sub(amount).ok_or(PoolError::InsufficientFunds)?;
        Ok(())
    }
}

impl LamportLedger for Runtime<'_> {
    type Error = PoolError;
    fn fund_nullifier(&mut self, i: usize, amount: u64) -> Result<(), PoolError> {
        self.debit(self.payer, amount)?;
        *self.world.nf_lamports.entry(self.nf[i]).or_insert(0) += amount;
        Ok(())
    }
    fn assign_nullifier(&mut self, i: usize) -> Result<(), PoolError> {
        assert!(self.world.spent.insert(self.nf[i]), "assign of a spent nullifier");
        self.world.nf_lamports.entry(self.nf[i]).or_insert(0);
        Ok(())
    }
    fn deposit(&mut self, amount: u64) -> Result<(), PoolError> {
        self.debit(self.depositor, amount)?;
        self.world.vault += amount;
        Ok(())
    }
    fn pay_from_vault(&mut self, to: Payee, amount: u64) -> Result<(), PoolError> {
        self.world.vault = self.world.vault.checked_sub(amount).ok_or(PoolError::Insolvent)?;
        let k = match to {
            Payee::Recipient => self.recipient,
            Payee::FeeRecipient => self.fee_recipient,
        };
        *self.world.balances.entry(k).or_insert(0) += amount;
        Ok(())
    }
}

impl Pool {
    fn new(balances: &BTreeMap<r::Key, u64>) -> Self {
        let mut state = PoolStateAccount::zeroed();
        let mut history: Box<RootHistory> = vec![[0u8; 32]; ROOT_HISTORY_LEN].into_boxed_slice().try_into().unwrap();
        let p = InitParams {
            state_bump: 255,
            vault_bump: 254,
            deploy_ts: DEPLOY_TS,
            slot: SLOT0,
            rent_min_0: RENT,
            root_history_key: &key32(r::KEY_ROOT_HISTORY),
        };
        initialize_state(&mut state, &mut history, &Toy::new(), &p);
        Pool { state, history, world: World { balances: balances.clone(), vault: RENT, ..Default::default() } }
    }

    /// One `transact`, atomically (a failure leaves everything unchanged).
    fn transact(
        &mut self,
        toy: &Toy,
        data: &[u8],
        keys: &r::AccountKeys,
        now_ts: i64,
        slot: u64,
        trace: &mut Trace,
    ) -> Result<(u64, [u8; 32]), PoolError> {
        let input = TransactView::parse(data).map_err(|_| PoolError::InvalidInstructionData)?;
        let own = [r::KEY_POOL_STATE, r::KEY_ROOT_HISTORY, r::KEY_POOL_VAULT, r::KEY_NF_0, r::KEY_NF_1].map(key32);
        let (payer, depositor, recipient, fee_recipient) =
            (key32(keys.payer), key32(keys.depositor), key32(keys.recipient), key32(keys.fee_recipient));
        let tk = TransactKeys {
            program_id: &PROGRAM_ID,
            own: [&own[0], &own[1], &own[2], &own[3], &own[4]],
            payer: &payer,
            depositor: &depositor,
            recipient: &recipient,
            fee_recipient: &fee_recipient,
            payer_is_signer: true,
            depositor_is_signer: true,
            recipient_is_signer: keys.recipient_is_signer,
            payer_is_writable: true,
            depositor_is_writable: true,
            recipient_is_writable: true,
            fee_recipient_is_writable: true,
        };
        let mut world = self.world.clone();
        let mut rt = Runtime {
            world: &mut world,
            nf: [*input.nf_0, *input.nf_1],
            payer: keys.payer,
            depositor: keys.depositor,
            recipient: keys.recipient,
            fee_recipient: keys.fee_recipient,
        };
        let env = TransactEnv { now_ts, vault_lamports: rt.world.vault, rent_min_0: RENT };
        let plan = validate_transact(&self.state, &self.history, &input, &tk, &env, toy, &mut rt, trace)?;
        execute_lamport_flows(&mut rt, &plan, &input)?;
        assert_eq!(rt.world.vault, plan.new_vault, "live step order reproduces the step-12 balance");
        let mut state = self.state.clone();
        let mut history = self.history.clone();
        let out = commit_transact(&mut state, &mut history, &plan, &input, slot, toy)?;
        self.state = state;
        self.history = history;
        self.world = world;
        Ok(out)
    }
}

fn assert_same(m: &r::PoolState, p: &Pool, ctx: &str) {
    assert_eq!(p.state.next_leaf_index(), m.next_leaf_index, "{ctx}: next_leaf_index");
    assert_eq!(p.state.tracked_tvl(), m.tracked_tvl, "{ctx}: tracked_tvl");
    assert_eq!(p.state.vault_rent_floor(), m.vault_rent_floor, "{ctx}: vault_rent_floor");
    assert_eq!(p.state.deploy_ts(), m.deploy_ts, "{ctx}: deploy_ts");
    assert_eq!(p.state.root_head(), m.root_head, "{ctx}: root_head");
    assert_eq!(p.state.last_root_slot(), m.last_root_slot, "{ctx}: last_root_slot");
    assert_eq!(p.state.current_root, m.current_root, "{ctx}: current_root");
    assert_eq!(p.state.sync_accumulator, m.sync_accumulator, "{ctx}: sync_accumulator");
    for lvl in 1..TREE_DEPTH {
        assert_eq!(p.state.filled_subtrees[lvl - 1], m.filled_subtrees[lvl], "{ctx}: filled_subtrees[{lvl}]");
    }
    assert!(p.history.iter().eq(m.root_history.iter()), "{ctx}: root history");
    assert_eq!(p.world.vault, m.vault_lamports, "{ctx}: vault");
    let nonzero =
        |b: &BTreeMap<r::Key, u64>| b.iter().filter(|(_, v)| **v > 0).map(|(k, v)| (*k, *v)).collect::<Vec<_>>();
    assert_eq!(nonzero(&p.world.balances), nonzero(&m.balances), "{ctx}: balances");
    let mine: BTreeMap<[u8; 32], (bool, u64)> = p
        .world
        .nf_lamports
        .iter()
        .map(|(nf, l)| (*nf, (p.world.spent.contains(nf), *l)))
        .chain(p.world.spent.iter().filter(|nf| !p.world.nf_lamports.contains_key(*nf)).map(|nf| (*nf, (true, 0))))
        .collect();
    let theirs: BTreeMap<[u8; 32], (bool, u64)> = m
        .nf_accounts
        .iter()
        .map(|(nf, a)| match a {
            r::NfAccount::System { lamports } => (*nf, (false, *lamports)),
            r::NfAccount::Spent { lamports } => (*nf, (true, *lamports)),
        })
        .collect();
    assert_eq!(mine, theirs, "{ctx}: nullifier accounts");
    // Solvency invariant (PROTOCOL_POOL.md Section 4.2).
    assert!(
        p.world.vault as u128 >= p.state.tracked_tvl() as u128 + p.state.vault_rent_floor() as u128,
        "{ctx}: solvency"
    );
}

// ---------------------------------------------------------------------------
// Random operation generator (deterministic splitmix64).
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
    fn fr(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for c in b.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_be_bytes());
        }
        b[0] &= 0x1f;
        b
    }
    fn amount(&mut self) -> u64 {
        match self.below(6) {
            0 => 0,
            1 => 1 + self.below(1_000_000),
            2 => 1 + self.below(200 * r::LAMPORTS_PER_SOL),
            3 => self.below(5_000 * r::LAMPORTS_PER_SOL),
            4 => u64::MAX - self.below(3),
            _ => 1 + self.below(10 * r::LAMPORTS_PER_SOL),
        }
    }
    fn key(&mut self) -> r::Key {
        match self.below(20) {
            0 => r::KEY_POOL_STATE,
            1 => r::KEY_ROOT_HISTORY,
            2 => r::KEY_POOL_VAULT,
            3 => r::KEY_NF_0,
            4 => r::KEY_NF_1,
            n => r::Key(1 + (n as u32 % 5)),
        }
    }
}

struct Case {
    data: Vec<u8>,
    keys: r::AccountKeys,
}

fn gen_case(rng: &mut Rng, m: &r::PoolState, used_nfs: &[[u8; 32]]) -> Case {
    let (pin, pout) = match rng.below(5) {
        0 => (rng.amount(), 0),
        1 => (0, rng.amount()),
        2 => (0, 0),
        3 => (rng.amount(), rng.amount()),
        _ => (rng.amount().min(300 * r::LAMPORTS_PER_SOL), 0),
    };
    let fee = if rng.chance(1, 2) { 0 } else { rng.amount().min(if rng.chance(1, 4) { u64::MAX } else { 1_000_000 }) };
    let mut flags = rng.below(4) as u8;
    let mut adapter = (flags & 2 != 0).then(|| rng.fr());
    let terminal = m.next_leaf_index == TREE_CAPACITY;
    let mut cm = [rng.fr(), rng.fr()];
    if terminal != rng.chance(1, 12) {
        if terminal {
            cm = [[0; 32]; 2];
        } else if rng.chance(1, 2) {
            cm[rng.below(2) as usize] = [0; 32];
        }
    }
    let mut nf = [rng.fr(), rng.fr()];
    if !used_nfs.is_empty() && rng.chance(1, 10) {
        nf[rng.below(2) as usize] = used_nfs[rng.below(used_nfs.len() as u64) as usize];
    }
    if rng.chance(1, 25) {
        nf[1] = nf[0];
    }
    let (mut root_index, mut root) = (m.root_head, m.root_history[m.root_head as usize]);
    match rng.below(14) {
        0 => root_index = rng.below(4096) as u16,
        1 => root = [0; 32],
        2 => root[31] ^= 1,
        3 => {
            // An older, still valid ring slot (or an empty one).
            root_index = rng.below(4096) as u16;
            root = m.root_history[root_index as usize];
        }
        _ => {}
    }
    let mut proof = [0u8; 128];
    proof[0] = if rng.chance(1, 15) { 0 } else { 1 };
    // Non-canonical public inputs (>= r) in a random position.
    let mut publics = [root, nf[0], nf[1], cm[0], cm[1]];
    if rng.chance(1, 15) {
        let i = rng.below(5) as usize;
        publics[i][0] |= 0x40;
    }
    let [root, n0, n1, c0, c1] = publics;
    let args = TransactArgs {
        proof,
        root,
        nf_0: n0,
        nf_1: n1,
        cm_0: c0,
        cm_1: c1,
        public_in: pin,
        public_out: pout,
        fee,
        root_index,
        flags: flags & 3,
        ct_0: core::array::from_fn(|i| (i as u8).wrapping_mul(rng.below(255) as u8 | 1)),
        ct_1: [rng.below(256) as u8; 89],
        adapter_data_hash: adapter,
    };
    let mut data = args.encode().unwrap().as_slice().to_vec();
    // Wire-level faults: reserved bits, or a flags bit 1 that disagrees with the length.
    if rng.chance(1, 20) {
        flags |= 1 << (2 + rng.below(6));
        data[315] = flags;
    } else if rng.chance(1, 20) {
        data[315] ^= 2;
        adapter = None;
        let _ = adapter;
    }
    let keys = r::AccountKeys {
        payer: if rng.chance(1, 12) { rng.key() } else { r::Key(1 + rng.below(2) as u32) },
        depositor: if rng.chance(1, 4) { rng.key() } else { r::Key(2) },
        recipient: if rng.chance(1, 4) { rng.key() } else { r::Key(3) },
        fee_recipient: if rng.chance(1, 4) { rng.key() } else { r::Key(4) },
        recipient_is_signer: rng.chance(1, 2),
    };
    Case { data, keys }
}

fn run_sequence(seed: u64, ops: usize, hist: &mut BTreeMap<String, u64>) -> [u64; 2] {
    let mut rng = Rng(seed);
    let toy = Toy::new();
    let c = ToyPoolCrypto;
    let mut m = r::PoolState::initialize(&c, DEPLOY_TS, SLOT0, RENT);
    for (k, b) in [(1u32, 1_000_000_000_000u64), (2, 50_000 * r::LAMPORTS_PER_SOL), (3, 5), (4, 0), (5, 1_000_000_000)]
    {
        m.balances.insert(r::Key(k), b);
    }
    let mut p = Pool::new(&m.balances);
    assert_same(&m, &p, "init");
    let (mut now, mut slot) = (DEPLOY_TS, SLOT0);
    let mut used = Vec::new();
    let mut tally = [0u64; 2];
    for step in 0..ops {
        let ctx = format!("seed {seed} step {step}");
        match rng.below(20) {
            0 => {
                let amt = rng.below(2_000_000);
                let from = r::Key(1 + rng.below(5) as u32);
                if m.donate_to_vault(from, amt) {
                    *p.world.balances.get_mut(&from).unwrap() -= amt;
                    p.world.vault += amt;
                }
            }
            1 => {
                let nf = if !used.is_empty() && rng.chance(1, 3) {
                    used[rng.below(used.len() as u64) as usize]
                } else {
                    rng.fr()
                };
                let amt = rng.below(2_000_000);
                if m.grief_nullifier(r::Key(5), nf, amt) {
                    *p.world.balances.get_mut(&r::Key(5)).unwrap() -= amt;
                    *p.world.nf_lamports.entry(nf).or_insert(0) += amt;
                }
            }
            2 => slot += 1 + rng.below(3),
            3 => now += rng.below(10 * 86_400) as i64,
            4 if rng.chance(1, 8) => {
                // Jump near capacity on both machines (reference test hook).
                let n = TREE_CAPACITY - 2 * rng.below(3);
                m.set_next_leaf_index_for_test(n);
                p.state.set_next_leaf_index(n);
            }
            _ => {
                let case = gen_case(&mut rng, &m, &used);
                let mut t_ref = r::Trace::default();
                let mut t_new = Trace::default();
                let input = TransactView::parse(&case.data).unwrap();
                let want = m.transact(&c, now, slot, &ref_input(&input), &case.keys, &mut t_ref);
                let got = p.transact(&toy, &case.data, &case.keys, now, slot, &mut t_new);
                match (&want, &got) {
                    (Ok(a), Ok(b)) => {
                        assert_eq!(a, b, "{ctx}: accepted value");
                        used.extend([*input.nf_0, *input.nf_1]);
                        tally[0] += 1;
                    }
                    (Err(a), Err(b)) => {
                        assert_eq!(format!("{a:?}"), format!("{b:?}"), "{ctx}: error variant");
                        *hist.entry(format!("{a:?}")).or_insert(0) += 1;
                        tally[1] += 1;
                    }
                    _ => panic!("{ctx}: reference {want:?} vs on-chain machine {got:?}"),
                }
                assert_eq!(
                    (t_ref.root_lookups, t_ref.proof_verifications, t_ref.pda_derivations),
                    (t_new.root_lookups, t_new.proof_verifications, t_new.pda_derivations),
                    "{ctx}: check order trace"
                );
            }
        }
        assert_same(&m, &p, &ctx);
    }
    tally
}

#[test]
fn differential_against_reference_model() {
    let mut total = [0u64; 2];
    let mut hist = BTreeMap::new();
    for seed in 0..400u64 {
        let t = run_sequence(seed, 60, &mut hist);
        total[0] += t[0];
        total[1] += t[1];
    }
    eprintln!("accepted {} rejected {} by variant {hist:?}", total[0], total[1]);
    // Every reference error variant must be reached (no vacuous coverage).
    for v in [
        "ReservedFlags",
        "AdapterHashMismatch",
        "BothPublicAmounts",
        "NonCanonicalInput",
        "DuplicateNullifier",
        "BadCommitments",
        "UnknownRoot",
        "InvalidProof",
        "NullifierSpent",
        "InsufficientFunds",
        "Insolvent",
        "TvlCapExceeded",
        "ForbiddenAlias",
        "RecipientNotSigner",
    ] {
        assert!(hist.get(v).copied().unwrap_or(0) > 0, "variant {v} never exercised");
    }
    // The generator must exercise both outcomes substantially.
    assert!(total[0] > 2_000, "accepted transactions: {}", total[0]);
    assert!(total[1] > 2_000, "rejected transactions: {}", total[1]);
}
