// SPDX-License-Identifier: MIT OR Apache-2.0
//! The differential engine: every action runs on the compiled SBPFv3 ELFs in
//! `LiteSVM` and, in parallel, on a composite reference built from
//! `spec/ref-state-machine` (one `pool::PoolState` plus one `escrow::Escrow` per
//! swap, glued by a lamport ledger of every tracked account). After each action
//! the engine asserts exact parity of the return status (error code included),
//! of every `PoolState` byte (`tracked_tvl`, `sync_accumulator`, roots,
//! subtrees, ...), of the whole `RootHistory`, of every `EscrowState` byte (full
//! and settled layouts), of nullifier ownership, of the `transact` return data,
//! and of the lamport balance of every tracked account.
//!
//! The reference crate abstracts three things that the engine supplies:
//!
//! - **Cryptography.** Poseidon (`solana-poseidon`, the validator's own
//!   implementation), SHA-256 (`ext_hash` and the sync accumulator, re-written
//!   from `PROTOCOL_POOL.md` Sections 6 and 11 in `parnote-litesvm-tests`),
//!   Ed25519 (`curve25519-dalek`, Section 4 rules re-written from the spec) and
//!   Groth16 as an oracle: a proof verifies iff it is one of the fixture proofs
//!   with exactly its public inputs (sound for the `DEVNET_TEST_ONLY` key, and
//!   any disagreement would itself be reported as a divergence).
//! - **Account-level checks** the reference model assumes (account counts,
//!   signer and writable flags, PDA identity, state existence, data lengths).
//!   The engine predicts these `[ext]` errors from the program's documented
//!   check order and only consults the reference model when they pass.
//! - **The runtime.** A System `Transfer` that cannot be covered fails with
//!   System error `1`; the post-transaction rent-state rule (with SIMD-0392,
//!   active on `mainnet-beta`) rejects a transaction that leaves a credited
//!   empty account below rent or debits a sub-rent account.

use std::{cell::RefCell, collections::BTreeMap, sync::OnceLock};

use litesvm::{LiteSVM, types::TransactionResult};
use parnote_litesvm_tests::{
    codes,
    consts::{FeeBuild, NOW0, S_A, S_A_SECRET, S_B, S_B_SECRET, SYSTEM, U_A, U_B, key, kp, pool_id, seed},
    curve,
    escrow::{self as esc, FullFields, Terms, fixture_swap},
    hex32,
    pool::{self as pl, Keys, PREFIX, PoolStateView, Proof},
    svm::{Env, Opts, cu_limit_ix, signers_for},
};
use parnote_spec_ref_state_machine::{escrow as re, pool as rp};
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

use crate::input::{self, Action, Config};

type P = [u8; 32];
type REscrow = re::Escrow<P, P>;

// ---------------------------------------------------------------------------
// Engine self-test: deliberate reference faults (off unless a test enables one).
// ---------------------------------------------------------------------------

thread_local! {
    static FAULT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// Injects reference fault `n` (0 = none) on this thread, to prove that the
/// engine reports a divergence when the reference is wrong (see `tests/replay.rs`).
#[doc(hidden)]
pub fn inject_fault(n: u8) {
    FAULT.with(|f| f.set(n));
}

fn fault(n: u8) -> bool {
    FAULT.with(|f| f.get() == n)
}

// ---------------------------------------------------------------------------
// Reference-side cryptography.
// ---------------------------------------------------------------------------

/// Real Ed25519 group for the escrow reference model.
pub struct Group;

impl re::EscrowGroup for Group {
    type Point = P;
    type Scalar = P;
    fn point_check(&self, p: &P) -> bool {
        curve::point_check(p) || (fault(7) && curve::torsion_points().contains(p))
    }
    fn add(&self, a: &P, b: &P) -> P {
        curve::add(a, b)
    }
    fn neg(&self, a: &P) -> P {
        curve::neg(a)
    }
    fn is_identity(&self, a: &P) -> bool {
        *a == curve::identity()
    }
    fn scalar_canonical(&self, s: &P) -> bool {
        curve::scalar_canonical(s)
    }
    fn mul_base(&self, s: &P) -> P {
        curve::mul_base(s)
    }
}

/// Fixture proof bytes -> public inputs (the Groth16 oracle).
fn valid_proofs() -> &'static BTreeMap<[u8; 128], [[u8; 32]; 7]> {
    static V: OnceLock<BTreeMap<[u8; 128], [[u8; 32]; 7]>> = OnceLock::new();
    V.get_or_init(|| pl::proofs().values().map(|p| (p.proof, p.publics)).collect())
}

/// Menu index of a fixture proof (for seed sequences).
pub fn proof_index(name: &str) -> u8 {
    proof_list().iter().position(|p| p.name == name).unwrap_or_else(|| panic!("unknown proof {name}")) as u8
}

/// Fixture proofs in a fixed order (menu index).
fn proof_list() -> &'static Vec<&'static Proof> {
    static L: OnceLock<Vec<&'static Proof>> = OnceLock::new();
    L.get_or_init(|| pl::proofs().values().collect())
}

/// Real pool cryptography; `keys` resolves reference keys to addresses.
struct Crypto<'a> {
    addr: &'a dyn Fn(rp::Key) -> Address,
}

impl rp::PoolCrypto for Crypto<'_> {
    fn hash2(&self, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        use solana_poseidon::{Endianness, Parameters, hashv};
        hashv(Parameters::Bn254X5, Endianness::BigEndian, &[l, r]).expect("canonical Poseidon inputs").to_bytes()
    }
    fn ext_hash(&self, i: &rp::TransactInput, k: &rp::AccountKeys) -> [u8; 32] {
        pl::ext_hash(
            &pool_id(),
            i.flags,
            &(self.addr)(k.depositor),
            &(self.addr)(k.recipient),
            &(self.addr)(k.fee_recipient),
            i.adapter_data_hash.as_ref(),
            i.public_in,
            i.public_out,
            i.fee,
            &i.ct[..89],
            &i.ct[89..],
        )
    }
    fn verify_groth16(&self, proof: &[u8; 128], publics: &[[u8; 32]; 7]) -> bool {
        fault(6) || valid_proofs().get(proof) == Some(publics)
    }
    fn sync_step(&self, acc: &[u8; 32], inserted: u8, i: &rp::TransactInput) -> [u8; 32] {
        let mut h = pl::sync_step(acc, inserted == 1, &i.cm_0, &i.cm_1, &i.nf_0, &i.nf_1, &i.ct[..89], &i.ct[89..]);
        h[31] ^= fault(5) as u8;
        h
    }
}

/// Parses `transact` data (494 or 526 bytes) into the reference input.
fn ref_input(d: &[u8]) -> rp::TransactInput {
    let b32 = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().expect("32") };
    let u64_at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
    rp::TransactInput {
        proof: d[1..129].try_into().expect("128"),
        root: b32(129),
        nf_0: b32(161),
        nf_1: b32(193),
        cm_0: b32(225),
        cm_1: b32(257),
        public_in: u64_at(289),
        public_out: u64_at(297),
        fee: u64_at(305),
        root_index: u16::from_le_bytes([d[313], d[314]]),
        flags: d[315],
        adapter_data_hash: (d.len() == 526).then(|| b32(494)),
        ct: d[316..494].try_into().expect("178"),
    }
}

// ---------------------------------------------------------------------------
// The composite reference model.
// ---------------------------------------------------------------------------

/// What a tracked address is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Plain,
    PoolState,
    PoolVault,
    RootHistory,
    Nf([u8; 32]),
    EscrowState(usize),
    EscrowVault(usize),
}

/// One swap: its terms, the reference escrow (once opened) and the known secrets.
#[derive(Clone, Debug)]
pub struct Swap {
    pub terms: Terms,
    pub esc: Option<REscrow>,
}

impl Swap {
    fn live(&self) -> bool {
        self.esc.as_ref().is_some_and(|e| !e.closed)
    }
}

/// Expected outcome of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    Ok,
    /// `InstructionError(1, Custom(code))` (index 0 is the compute budget instruction).
    Custom(u32),
    /// `InsufficientFundsForRent` from the post-transaction rent-state check.
    Rent,
}

/// System program error of a failed `Transfer` (`SystemError::ResultWithNegativeLamports`).
const SYSTEM_INSUFFICIENT: u32 = 1;

fn pool_code(e: rp::PoolError) -> u32 {
    if e == rp::PoolError::InsufficientFunds { SYSTEM_INSUFFICIENT } else { 0x5000 + e as u32 }
}

fn escrow_code(e: re::EscrowError) -> u32 {
    let c = 0x6000 + e as u32;
    if fault(2) && e == re::EscrowError::WindowClosed { c + 1 } else { c }
}

/// The composite reference state.
#[derive(Clone)]
pub struct Model {
    pub build: FeeBuild,
    pub rent0: u64,
    pub now: i64,
    pub slot: u64,
    pub same_slot: bool,
    pub pool: Option<rp::PoolState>,
    pub pool_state_lamports: u64,
    pub pre_vault: u64,
    pub pre_nf: BTreeMap<[u8; 32], u64>,
    pub reg: Vec<(Address, Kind)>,
    /// Balances of `Plain`, `RootHistory`, `EscrowState` and `EscrowVault` accounts.
    pub lamports: BTreeMap<Address, u64>,
    pub swaps: Vec<Swap>,
    /// Escrow slot (0 to 4) -> index into `swaps`.
    pub slots: [usize; 5],
    pub customs: u16,
}

/// The actors that can sign (test keypairs).
const ACTORS: [u8; 8] = [
    seed::PAYER,
    seed::DEPOSITOR,
    seed::RECIPIENT,
    seed::RELAYER,
    seed::ALICE,
    seed::BOB,
    seed::FEE_PAYER,
    seed::WALLET,
];
/// A system account that starts at 0 lamports and is used as a fresh destination.
const FRESH: u8 = 0x50;

impl Model {
    fn rent(&self, size: usize) -> u64 {
        (128 + size as u64) * (self.rent0 / 128)
    }

    fn kind(&self, a: &Address) -> Kind {
        self.reg.iter().find(|(x, _)| x == a).map(|(_, k)| *k).unwrap_or(Kind::Plain)
    }

    fn register(&mut self, a: Address, k: Kind, lamports: u64) {
        if !self.reg.iter().any(|(x, _)| *x == a) {
            self.reg.push((a, k));
            if matches!(k, Kind::Plain | Kind::RootHistory | Kind::EscrowState(_) | Kind::EscrowVault(_)) {
                self.lamports.insert(a, lamports);
            }
        }
    }

    /// Reference key of an address within a `transact` call.
    fn key_of(&self, a: &Address, nf: &[Address; 2]) -> rp::Key {
        if *a == pl::pool_state() {
            rp::KEY_POOL_STATE
        } else if *a == root_history() {
            rp::KEY_ROOT_HISTORY
        } else if *a == pl::pool_vault() {
            rp::KEY_POOL_VAULT
        } else if *a == nf[0] {
            rp::KEY_NF_0
        } else if *a == nf[1] {
            rp::KEY_NF_1
        } else {
            rp::Key(self.reg.iter().position(|(x, _)| x == a).expect("registered address") as u32)
        }
    }

    fn addr_of(&self, k: rp::Key, nf: &[Address; 2]) -> Address {
        match k {
            rp::KEY_POOL_STATE => pl::pool_state(),
            rp::KEY_ROOT_HISTORY => root_history(),
            rp::KEY_POOL_VAULT => pl::pool_vault(),
            rp::KEY_NF_0 => nf[0],
            rp::KEY_NF_1 => nf[1],
            rp::Key(i) => self.reg[i as usize].0,
        }
    }

    /// Lamports of any tracked address.
    pub fn bal(&self, a: &Address) -> u64 {
        match self.kind(a) {
            Kind::PoolState => self.pool_state_lamports,
            Kind::PoolVault => self.pool.as_ref().map(|p| p.vault_lamports).unwrap_or(self.pre_vault),
            Kind::Nf(n) => self.nf_lamports(&n),
            _ => *self.lamports.get(a).unwrap_or(&0),
        }
    }

    fn set_bal(&mut self, a: &Address, v: u64) {
        match self.kind(a) {
            Kind::PoolState => self.pool_state_lamports = v,
            Kind::PoolVault => match self.pool.as_mut() {
                Some(p) => p.vault_lamports = v,
                None => self.pre_vault = v,
            },
            Kind::Nf(n) => match self.pool.as_mut() {
                Some(p) => {
                    let e = p.nf_accounts.entry(n).or_insert(rp::NfAccount::System { lamports: 0 });
                    match e {
                        rp::NfAccount::System { lamports } | rp::NfAccount::Spent { lamports } => *lamports = v,
                    }
                }
                None => {
                    self.pre_nf.insert(n, v);
                }
            },
            _ => {
                self.lamports.insert(*a, v);
            }
        }
    }

    fn nf_lamports(&self, n: &[u8; 32]) -> u64 {
        match &self.pool {
            Some(p) => match p.nf_accounts.get(n) {
                Some(rp::NfAccount::System { lamports } | rp::NfAccount::Spent { lamports }) => *lamports,
                None => 0,
            },
            None => *self.pre_nf.get(n).unwrap_or(&0),
        }
    }

    fn nf_spent(&self, n: &[u8; 32]) -> bool {
        matches!(self.pool.as_ref().and_then(|p| p.nf_accounts.get(n)), Some(rp::NfAccount::Spent { .. }))
    }

    /// `(lamports, data size, program-owned)` as the runtime sees the account.
    fn info(&self, a: &Address) -> (u64, usize, bool) {
        let l = self.bal(a);
        match self.kind(a) {
            Kind::Plain | Kind::EscrowVault(_) => (l, 0, false),
            Kind::PoolState => (l, if self.pool.is_some() { pl::POOL_STATE_LEN } else { 0 }, self.pool.is_some()),
            Kind::PoolVault => (l, 0, self.pool.is_some()),
            Kind::RootHistory => (l, pl::ROOT_HISTORY_BYTES, true),
            Kind::Nf(n) => (l, 0, self.nf_spent(&n)),
            Kind::EscrowState(s) => match &self.swaps[s].esc {
                Some(e) if !e.closed => (l, if e.vault_settled { esc::SETTLED_LEN } else { esc::FULL_LEN }, true),
                _ => (l, 0, false),
            },
        }
    }

    fn program_owned(&self, a: &Address) -> bool {
        self.info(a).2
    }

    /// The post-transaction rent-state rule with SIMD-0392 (`litesvm::utils::rent`).
    fn rent_ok(&self, before: &Model) -> bool {
        if fault(1) {
            return true;
        }
        self.reg.iter().all(|(a, _)| {
            let (pre, pre_size, pre_prog) = before.info(a);
            let (post, post_size, post_prog) = self.info(a);
            if (pre, pre_size, pre_prog) == (post, post_size, post_prog) {
                return true;
            }
            let rent_paying = post > 0 && post < self.rent(post_size);
            !rent_paying || (pre > 0 && pre_prog == post_prog && post_size <= pre_size && post >= pre)
        })
    }

    /// Starts a transaction: the clock advances one slot unless `SameSlot` was requested.
    fn begin_tx(&mut self) {
        if self.same_slot {
            self.same_slot = false;
        } else {
            self.slot += 1;
        }
    }

    fn swap_idx(&self, slot: u8) -> usize {
        self.slots[(slot % 5) as usize]
    }
}

pub fn root_history() -> Address {
    key(seed::ROOT_HISTORY)
}

/// Lamport ledger roles of one escrow instruction.
struct Roles {
    v: Vec<(re::Acct, Address)>,
}

const FREE_ACCTS: [re::Acct; 7] = [
    re::Acct::Wallet,
    re::Acct::FeePayer,
    re::Acct::Relayer,
    re::Acct::Griefer,
    re::Acct::Payer,
    re::Acct::AliceRefundAuth,
    re::Acct::BobClaimAuth,
];

impl Roles {
    fn new() -> Self {
        Roles { v: Vec::new() }
    }
    /// A role the reference model hard-codes (distinct addresses by construction).
    fn fixed(&mut self, a: re::Acct, addr: Address) {
        assert!(!self.v.iter().any(|(x, y)| *x == a || *y == addr), "harness: fixed escrow roles overlap");
        self.v.push((a, addr));
    }
    /// A caller-chosen account: reuses the role of an aliased address.
    fn param(&mut self, addr: Address) -> re::Acct {
        if let Some((a, _)) = self.v.iter().find(|(_, y)| *y == addr) {
            return *a;
        }
        let a = *FREE_ACCTS.iter().find(|a| !self.v.iter().any(|(x, _)| x == *a)).expect("free ledger role");
        self.v.push((a, addr));
        a
    }
    fn ledger(&self, m: &Model) -> re::Ledger {
        let mut l = re::Ledger::default();
        for (a, addr) in &self.v {
            *l.at(*a) = m.bal(addr);
        }
        l
    }
    /// Applies `after - before` of every role to the model.
    fn apply(&self, m: &mut Model, before: &re::Ledger, after: &re::Ledger) {
        for (a, addr) in &self.v {
            let d = after.get(*a) as i128 - before.get(*a) as i128;
            if d != 0 {
                let v = (m.bal(addr) as i128 + d) as u64;
                m.set_bal(addr, v);
            }
        }
    }
}

fn ref_terms(t: &Terms) -> re::Terms<P> {
    re::Terms {
        asset_chain_tag: t.tag,
        s_a: t.s_a,
        s_b: t.s_b,
        u_a: t.u_a,
        u_b: t.u_b,
        payout_amount: t.payout,
        claim_stipend: t.stipend,
        t0: t.t0,
        t_ready_deadline: t.t_ready_deadline,
        claim_window: t.claim_window,
        t2: t.t2,
    }
}

/// The `EscrowState` bytes the reference escrow implies.
fn escrow_bytes(t: &Terms, e: &REscrow) -> Vec<u8> {
    let mut revealed = e.revealed.unwrap_or([0u8; 32]);
    revealed[0] ^= fault(8) as u8;
    if e.vault_settled {
        esc::encode_settled(t, e.status as u8, e.stipend_disbursed, e.settled_at, &revealed).to_vec()
    } else {
        esc::encode_full(
            t,
            &FullFields {
                status: e.status as u8,
                stipend_disbursed: e.stipend_disbursed,
                vault_settled: false,
                deployer_fee: e.deployer_fee,
                open_ts: e.open_ts,
                t_claim_deadline: e.t_claim_deadline,
                revealed,
                settled_at: e.settled_at,
            },
        )
        .to_vec()
    }
}

/// The `PoolState` bytes the reference pool implies.
fn pool_bytes(p: &rp::PoolState) -> Vec<u8> {
    PoolStateView {
        kind: 1,
        version: 3,
        state_bump: pl::pda(&[b"pool-state"]).1,
        vault_bump: pl::pda(&[b"pool-vault"]).1,
        deploy_ts: p.deploy_ts,
        next_leaf_index: p.next_leaf_index,
        tracked_tvl: p.tracked_tvl + fault(3) as u64,
        vault_rent_floor: p.vault_rent_floor,
        root_history: root_history().to_bytes(),
        root_head: p.root_head,
        last_root_slot: p.last_root_slot,
        current_root: p.current_root,
        filled_subtrees: p.filled_subtrees[1..].to_vec(),
        sync_accumulator: p.sync_accumulator,
    }
    .encode()
}

// ---------------------------------------------------------------------------
// Planning: the instruction to send and the reference prediction.
// ---------------------------------------------------------------------------

/// A planned transaction.
struct Plan {
    label: String,
    ixs: Vec<Instruction>,
    expect: Expect,
    /// The model after success (`None` when the expectation is a failure).
    after: Option<Model>,
    /// Expected `transact` return data for a top-level `transact`.
    ret: Option<(u64, [u8; 32])>,
}

impl Plan {
    fn fail(label: String, ixs: Vec<Instruction>, code: u32) -> Plan {
        Plan { label, ixs, expect: Expect::Custom(code), after: None, ret: None }
    }
    /// A successful reference step, subject to the runtime rent rule.
    fn ok(label: String, ixs: Vec<Instruction>, before: &Model, after: Model) -> Plan {
        if after.rent_ok(before) {
            Plan { label, ixs, expect: Expect::Ok, after: Some(after), ret: None }
        } else {
            Plan { label, ixs, expect: Expect::Rent, after: None, ret: None }
        }
    }
}

fn is_actor(a: &Address) -> bool {
    ACTORS.iter().any(|s| key(*s) == *a)
}

/// The runtime merges duplicate account metas: an address is a signer (writable)
/// in an instruction iff any of its metas is.
fn signs(ix: &Instruction, a: &Address) -> bool {
    ix.accounts.iter().any(|m| m.pubkey == *a && m.is_signer)
}

fn writable(ix: &Instruction, a: &Address) -> bool {
    ix.accounts.iter().any(|m| m.pubkey == *a && m.is_writable)
}

/// Account menu for `transact` positions and pool fee recipients.
fn key_menu(m: &Model, sel: u8, nf: &[Address; 2]) -> Address {
    let s = m.swap_idx(sel >> 4);
    let t = &m.swaps[s].terms;
    match sel % 16 {
        0 => key(seed::PAYER),
        1 => key(seed::DEPOSITOR),
        2 => key(seed::RECIPIENT),
        3 => key(seed::RELAYER),
        4 => key(seed::ALICE),
        5 => key(seed::BOB),
        6 => key(seed::FEE_PAYER),
        7 => key(seed::WALLET),
        8 => pl::pool_state(),
        9 => root_history(),
        10 => pl::pool_vault(),
        11 => nf[0],
        12 => nf[1],
        13 => t.vault(),
        14 => t.state(),
        _ => {
            if m.build == FeeBuild::Bps0 {
                key(seed::WALLET)
            } else {
                m.build.deployer_fee_recipient()
            }
        }
    }
}

/// Funded signers usable as `payer` / `fee_payer`.
fn signer_menu(sel: u8) -> Address {
    key([seed::PAYER, seed::FEE_PAYER, seed::DEPOSITOR, seed::WALLET, seed::RECIPIENT, seed::ALICE, seed::BOB]
        [(sel % 7) as usize])
}

const WARPS: [i64; 20] = [
    1, 59, 60, 61, 599, 600, 601, 1_199, 1_200, 1_800, 3_600, 7_199, 7_200, 7_201, 7_856, 10_801, 86_400, 2_592_000,
    7_776_000, 0,
];

fn amount_menu(m: &Model, sel: u8) -> u64 {
    [1, 999, m.rent0 - 1, m.rent0, 12_345, 1_000_000_000, 777, m.rent0 + 1][(sel % 8) as usize]
}

/// Scalar menu of `claim` / `refund`.
fn scalar_menu(sel: u8, raw: &[u8; 32]) -> [u8; 32] {
    let l = hex32(curve::L_LE);
    match sel % 10 {
        0..=2 => hex32(S_B_SECRET),
        3..=5 => hex32(S_A_SECRET),
        6 => [0u8; 32],
        7 => l,
        8 => curve::add_le(&hex32(S_B_SECRET), &l),
        _ => *raw,
    }
}

impl Model {
    fn plan(&self, a: &Action) -> Option<Plan> {
        match a {
            Action::Warp { .. } | Action::SameSlot | Action::Donate { .. } | Action::Define { .. } => None,
            Action::Initialize { payer } => Some(self.plan_initialize(signer_menu(*payer))),
            Action::Transact { .. } => Some(self.plan_transact(a)),
            Action::Open { slot, payer } => Some(self.plan_open(self.swap_idx(*slot), signer_menu(*payer), true)),
            Action::Create { slot, payer } => Some(self.plan_open(self.swap_idx(*slot), signer_menu(*payer), false)),
            Action::Fund { slot, proof, fee_recipient, variant } => {
                Some(self.plan_fund(self.swap_idx(*slot), *proof, *fee_recipient, *variant))
            }
            Action::SetReady { slot } => Some(self.plan_set_ready(self.swap_idx(*slot))),
            Action::Claim { slot, scalar, raw } => {
                Some(self.plan_reveal(self.swap_idx(*slot), true, scalar_menu(*scalar, raw)))
            }
            Action::Refund { slot, scalar, raw } => {
                Some(self.plan_reveal(self.swap_idx(*slot), false, scalar_menu(*scalar, raw)))
            }
            Action::Punish { slot } => Some(self.plan_simple(self.swap_idx(*slot), true)),
            Action::Cancel { slot } => Some(self.plan_simple(self.swap_idx(*slot), false)),
            Action::SettlePublic { slot, dest, fee_payer, dfr_writable } => Some(self.plan_settle_public(
                self.swap_idx(*slot),
                *dest,
                signer_menu(*fee_payer),
                dfr_writable & 1 == 1,
            )),
            Action::SettleToPool { slot, proof, fee_payer, fee_recipient, dfr_writable, variant } => {
                Some(self.plan_settle_to_pool(
                    self.swap_idx(*slot),
                    *proof,
                    signer_menu(*fee_payer),
                    *fee_recipient,
                    dfr_writable & 1 == 1,
                    *variant,
                ))
            }
            Action::CloseSettled { slot, signers, malformed } => {
                Some(self.plan_close_settled(self.swap_idx(*slot), *signers, *malformed))
            }
            Action::CloseUnfunded { slot, dest } => Some(self.plan_close_unfunded(self.swap_idx(*slot), *dest)),
        }
    }

    fn plan_initialize(&self, payer: Address) -> Plan {
        let ix = pl::init_ix(&payer, &root_history());
        let label = format!("initialize payer {payer}");
        if self.pool.is_some() {
            return Plan::fail(label, vec![ix], codes::pool::ALREADY_INITIALIZED);
        }
        let shortfall = self.rent(pl::POOL_STATE_LEN).saturating_sub(self.pool_state_lamports);
        if self.bal(&payer) < shortfall + self.rent0 {
            return Plan::fail(label, vec![ix], SYSTEM_INSUFFICIENT);
        }
        let mut after = self.clone();
        let crypto = Crypto { addr: &|_| SYSTEM };
        let mut p = rp::PoolState::initialize(&crypto, self.now, self.slot, self.rent0);
        p.vault_lamports += self.pre_vault;
        for (n, l) in &self.pre_nf {
            p.nf_accounts.insert(*n, rp::NfAccount::System { lamports: *l });
        }
        after.pool = Some(p);
        after.pre_nf.clear();
        after.pre_vault = 0;
        after.pool_state_lamports += shortfall;
        let pb = self.bal(&payer) - shortfall - self.rent0;
        after.set_bal(&payer, pb);
        Plan::ok(label, vec![ix], self, after)
    }

    /// Runs the reference `transact` on a clone; returns the result and the model after it.
    #[allow(clippy::too_many_arguments)]
    fn ref_transact(
        &self,
        input: &rp::TransactInput,
        nf: &[Address; 2],
        payer: Address,
        depositor: Address,
        recipient: Address,
        recipient_signs: bool,
        fee_recipient: Address,
    ) -> (Result<(u64, [u8; 32]), rp::PoolError>, Model) {
        let mut after = self.clone();
        let keys = rp::AccountKeys {
            payer: self.key_of(&payer, nf),
            depositor: self.key_of(&depositor, nf),
            recipient: self.key_of(&recipient, nf),
            fee_recipient: self.key_of(&fee_recipient, nf),
            recipient_is_signer: recipient_signs,
        };
        let pool = after.pool.as_mut().expect("initialized pool");
        let mut tracked: Vec<(rp::Key, Address)> = Vec::new();
        for (k, a) in [
            (keys.payer, payer),
            (keys.depositor, depositor),
            (keys.recipient, recipient),
            (keys.fee_recipient, fee_recipient),
        ] {
            if !rp::POOL_OWN_ACCOUNTS.contains(&k) && !tracked.iter().any(|(x, _)| *x == k) {
                tracked.push((k, a));
            }
        }
        pool.balances = tracked.iter().map(|(k, a)| (*k, self.bal(a))).collect();
        let addr = |k: rp::Key| self.addr_of(k, nf);
        let crypto = Crypto { addr: &addr };
        let r = pool.transact(&crypto, self.now, self.slot, input, &keys, &mut rp::Trace::default());
        let bals = std::mem::take(&mut pool.balances);
        if r.is_ok() {
            for (k, a) in &tracked {
                after.set_bal(a, *bals.get(k).unwrap_or(&0));
            }
        }
        (r, after)
    }

    fn plan_transact(&self, a: &Action) -> Plan {
        let Action::Transact { proof, payer, depositor, recipient, fee_recipient, signers, mutation, p1, p2 } = a
        else {
            unreachable!()
        };
        let p = proof_list()[*proof as usize % proof_list().len()];
        let mut d = p.data();
        let mut label = format!("transact {}", p.name);
        // Mutations of the calldata (Section 5.2.2 offsets).
        match mutation % 16 {
            4 => {
                d[315] ^= 1 << (p1 % 8);
                label += &format!(" flags^{:#x}", 1u8 << (p1 % 8));
            }
            5 => {
                d[313..315].copy_from_slice(&p2.to_le_bytes());
                label += &format!(" root_index={p2}");
            }
            6 => {
                let at = [289, 297, 305][(p1 % 3) as usize];
                let v = u64::from_le_bytes(d[at..at + 8].try_into().unwrap());
                let nv = match p2 % 4 {
                    0 => v.wrapping_add(1),
                    1 => v.wrapping_sub(1),
                    2 => 0,
                    _ => u64::MAX,
                };
                d[at..at + 8].copy_from_slice(&nv.to_le_bytes());
                label += &format!(" amount@{at}={nv}");
            }
            7 | 14 => {
                let at = if mutation % 16 == 14 { 129 } else { [161, 193][(p1 % 2) as usize] };
                let x: [u8; 32] = d[at..at + 32].try_into().unwrap();
                d[at..at + 32].copy_from_slice(&pl::add_r(&x));
                label += &format!(" +r@{at}");
            }
            8 => {
                let at = [225, 257][(p1 % 2) as usize];
                d[at..at + 32].fill(0);
                label += &format!(" zero cm@{at}");
            }
            9 => {
                let nf0 = d[161..193].to_vec();
                d[193..225].copy_from_slice(&nf0);
                label += " nf_1=nf_0";
            }
            10 => {
                let at = 1 + (*p2 as usize % 128);
                d[at] ^= p1 | 1;
                label += &format!(" proof[{}]^{:#x}", at - 1, p1 | 1);
            }
            11 => {
                let at = 316 + (*p2 as usize % 178);
                d[at] ^= p1 | 1;
                label += &format!(" ct[{}]^{:#x}", at - 316, p1 | 1);
            }
            12 => {
                if p1 % 2 == 0 {
                    d.pop();
                } else {
                    d.push(*p1);
                }
                label += &format!(" len={}", d.len());
            }
            13 => {
                d[315] ^= 0x02;
                if d.len() == 526 {
                    d.truncate(494);
                } else {
                    d.extend_from_slice(&[*p1; 32]);
                }
                label += " adapter-hash toggled";
            }
            15 => {
                d[1 + 32] ^= 0x80;
                label += " G2 sign bit flipped";
            }
            _ => {}
        }
        let valid_len = d.len() == 494 || d.len() == 526;
        let (nf0, nf1) = if valid_len {
            (pl::nf_pda(d[161..193].try_into().unwrap()), pl::nf_pda(d[193..225].try_into().unwrap()))
        } else {
            p.nf_pdas()
        };
        let nf = [nf0, nf1];
        let payer = key_menu(self, *payer, &nf);
        let depositor = key_menu(self, *depositor, &nf);
        let recipient = key_menu(self, *recipient, &nf);
        let fee_recipient = key_menu(self, *fee_recipient, &nf);
        let k = Keys {
            payer,
            depositor,
            depositor_signs: is_actor(&depositor) && signers & 1 == 0,
            recipient,
            recipient_signs: is_actor(&recipient) && signers & 2 != 0,
            fee_recipient,
        };
        let mut ix = pl::transact_raw(d.clone(), &root_history(), nf0, nf1, &k);
        ix.accounts[5].is_signer = is_actor(&payer);
        let (payer_signs, depositor_signs, recipient_signs) =
            (signs(&ix, &payer), signs(&ix, &depositor), signs(&ix, &recipient));
        label += &format!(
            " payer {payer} dep {depositor}{} rcpt {recipient}{} fee {fee_recipient}",
            if depositor_signs { "(s)" } else { "" },
            if recipient_signs { "(s)" } else { "" }
        );
        let ixs = vec![ix];
        if !valid_len {
            return Plan::fail(label, ixs, codes::pool::INVALID_INSTRUCTION_DATA);
        }
        if self.pool.is_none() {
            return Plan::fail(label, ixs, codes::pool::INVALID_POOL_STATE);
        }
        let input = ref_input(&d);
        let (r, after) = self.ref_transact(&input, &nf, payer, depositor, recipient, recipient_signs, fee_recipient);
        use rp::PoolError as E;
        match r {
            Err(e @ (E::ReservedFlags | E::AdapterHashMismatch | E::BothPublicAmounts | E::ForbiddenAlias)) => {
                Plan::fail(label, ixs, pool_code(e))
            }
            _ if !payer_signs || (input.public_in > 0 && !depositor_signs) => {
                Plan::fail(label, ixs, codes::pool::MISSING_SIGNATURE)
            }
            Err(e) => Plan::fail(label, ixs, pool_code(e)),
            Ok(ret) => {
                let mut plan = Plan::ok(label, ixs, self, after);
                plan.ret = Some(ret);
                plan
            }
        }
    }

    fn plan_open(&self, s: usize, payer: Address, public: bool) -> Plan {
        let sw = &self.swaps[s];
        let t = &sw.terms;
        let ix = if public { esc::open_public(&payer, t) } else { esc::create(&payer, t) };
        let label = format!("{} swap#{s} payer {payer}", if public { "open_swap_public" } else { "create_swap" });
        if sw.live() {
            return Plan::fail(label, vec![ix], codes::escrow::STATE_ALREADY_EXISTS);
        }
        let mut roles = Roles::new();
        roles.fixed(re::Acct::Payer, payer);
        roles.fixed(re::Acct::State, t.state());
        roles.fixed(re::Acct::Vault, t.vault());
        let before = roles.ledger(self);
        let mut l = before;
        let (bps, rent400) = (self.build.bps(), self.rent(esc::FULL_LEN));
        let r = if public {
            REscrow::open_swap_public(&Group, ref_terms(t), self.now, bps, self.rent0, rent400, &mut l)
        } else {
            REscrow::create_swap(&Group, ref_terms(t), self.now, bps, self.rent0, rent400, &mut l)
        };
        match r {
            Err(e) => Plan::fail(label, vec![ix], escrow_code(e)),
            Ok(e) => {
                let mut after = self.clone();
                roles.apply(&mut after, &before, &l);
                after.swaps[s].esc = Some(e);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    /// `[ext]` checks shared by every instruction on an existing state: the state
    /// must exist (`InvalidEscrowState`) and, for full-layout instructions, not be
    /// settled (`if_settled`).
    fn loaded(&self, s: usize, if_settled: u32) -> Result<&REscrow, u32> {
        match &self.swaps[s].esc {
            Some(e) if !e.closed => {
                if e.vault_settled {
                    Err(if_settled)
                } else {
                    Ok(e)
                }
            }
            _ => Err(codes::escrow::INVALID_ESCROW_STATE),
        }
    }

    fn plan_fund(&self, s: usize, proof: u8, fee_sel: u8, variant: u8) -> Plan {
        let t = &self.swaps[s].terms;
        let p = proof_list()[proof as usize % proof_list().len()];
        let payer = key(seed::PAYER);
        let nf = [p.nf_pdas().0, p.nf_pdas().1];
        let fee_recipient = key_menu(self, fee_sel, &nf);
        let caller_flags = match variant % 4 {
            0 | 1 => p.flags & !0x02,
            2 => p.flags | 0x02,
            _ => p.flags | 0x04,
        };
        let ix = esc::fund_raw(t, &payer, p.fields(caller_flags), esc::pool_tail(p, &root_history(), &fee_recipient));
        let label =
            format!("fund_swap_from_pool swap#{s} {} flags {caller_flags:#x} fee_recipient {fee_recipient}", p.name);
        let e = match self.loaded(s, codes::escrow::WRONG_STATUS) {
            Ok(e) => *e,
            Err(c) => return Plan::fail(label, vec![ix], c),
        };
        if caller_flags & !0x03 != 0 {
            return Plan::fail(label, vec![ix], codes::escrow::INVALID_INSTRUCTION_DATA);
        }
        let fee_acct = if fee_recipient == t.vault() {
            re::Acct::Vault
        } else if fee_recipient == t.state() {
            re::Acct::State
        } else if fee_recipient == pl::pool_vault() {
            re::Acct::PoolVault
        } else {
            re::Acct::Relayer
        };
        // Pre-CPI checks (status, window, pool fee_recipient alias, amounts).
        let w = re::PoolWithdrawal {
            accepted: false,
            public_out: p.public_out,
            pool_fee: p.fee,
            pool_fee_recipient: fee_acct,
        };
        let mut probe = e;
        match probe.fund_swap_from_pool(self.now, w, &mut re::Ledger::default()) {
            Err(re::EscrowError::WithdrawalRejected) => {}
            Err(err) => return Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => unreachable!("a rejected withdrawal never funds"),
        }
        if p.public_in != 0 || p.public_out == 0 {
            return Plan::fail(label, vec![ix], codes::escrow::WITHDRAWAL_REJECTED);
        }
        if self.pool.is_none() {
            return Plan::fail(label, vec![ix], codes::pool::INVALID_POOL_STATE);
        }
        // The CPI: flags | 0x02, adapter_data_hash = terms_hash, recipient = vault (signed).
        let mut d = vec![0x01];
        d.extend(p.fields(caller_flags | 0x02));
        d.extend_from_slice(&t.hash());
        let (r, mut after) = self.ref_transact(&ref_input(&d), &nf, payer, payer, t.vault(), true, fee_recipient);
        if let Err(err) = r {
            return Plan::fail(label, vec![ix], pool_code(err));
        }
        // Post-CPI: vault >= vault_required (reference fund on the pre-CPI ledger).
        let mut roles = Roles::new();
        roles.fixed(re::Acct::PoolVault, pl::pool_vault());
        roles.fixed(re::Acct::Vault, t.vault());
        if !matches!(fee_acct, re::Acct::Vault | re::Acct::State | re::Acct::PoolVault) {
            roles.fixed(re::Acct::Relayer, fee_recipient);
        }
        let mut l = roles.ledger(self);
        let mut e2 = e;
        let w = re::PoolWithdrawal { accepted: true, ..w };
        match e2.fund_swap_from_pool(self.now, w, &mut l) {
            Err(err) => Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => {
                assert_eq!(
                    l.get(re::Acct::Vault),
                    after.bal(&t.vault()),
                    "harness: pool and escrow views of the vault agree"
                );
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    fn plan_set_ready(&self, s: usize) -> Plan {
        let t = &self.swaps[s].terms;
        let ix = esc::set_ready(t);
        let label = format!("set_ready swap#{s}");
        let e = match self.loaded(s, codes::escrow::WRONG_STATUS) {
            Ok(e) => *e,
            Err(c) => return Plan::fail(label, vec![ix], c),
        };
        let mut roles = Roles::new();
        roles.fixed(re::Acct::Vault, t.vault());
        roles.fixed(re::Acct::BobClaimAuth, t.bob);
        let before = roles.ledger(self);
        let mut l = before;
        let mut e2 = e;
        match e2.set_ready(self.now, self.rent0, &mut l) {
            Err(err) => Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => {
                let mut after = self.clone();
                roles.apply(&mut after, &before, &l);
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    fn plan_reveal(&self, s: usize, claim: bool, scalar: [u8; 32]) -> Plan {
        let t = &self.swaps[s].terms;
        let ix = if claim { esc::claim(t, &scalar) } else { esc::refund(t, &scalar) };
        let label = format!(
            "{} swap#{s} s={}..",
            if claim { "claim" } else { "refund" },
            parnote_litesvm_tests::to_hex(&scalar[..4])
        );
        let e = match self.loaded(s, codes::escrow::WRONG_STATUS) {
            Ok(e) => *e,
            Err(c) => return Plan::fail(label, vec![ix], c),
        };
        let mut e2 = e;
        let r = if claim { e2.claim(&Group, self.now, scalar) } else { e2.refund(&Group, self.now, scalar) };
        match r {
            Err(err) => Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => {
                let mut after = self.clone();
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    fn plan_simple(&self, s: usize, punish: bool) -> Plan {
        let t = &self.swaps[s].terms;
        let ix = if punish { esc::punish(t) } else { esc::cancel(t) };
        let label = format!("{} swap#{s}", if punish { "punish" } else { "cancel_mutual" });
        let e = match self.loaded(s, codes::escrow::WRONG_STATUS) {
            Ok(e) => *e,
            Err(c) => return Plan::fail(label, vec![ix], c),
        };
        let mut e2 = e;
        let r = if punish { e2.punish(self.now) } else { e2.cancel_mutual(self.now) };
        match r {
            Err(err) => Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => {
                let mut after = self.clone();
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    /// The winner auth of a terminal state (Alice otherwise, as an honest client would try).
    fn winner(&self, s: usize) -> Address {
        let t = &self.swaps[s].terms;
        match self.swaps[s].esc.map(|e| e.status) {
            Some(re::Status::Claimed | re::Status::Punished) => t.bob,
            _ => t.alice,
        }
    }

    fn dfr_meta(&self, writable: bool) -> AccountMeta {
        let d = self.build.deployer_fee_recipient();
        if writable { AccountMeta::new(d, false) } else { AccountMeta::new_readonly(d, false) }
    }

    /// `[ext]` part of `load_for_settlement`.
    fn settle_loaded(&self, s: usize) -> Result<REscrow, u32> {
        let e = *self.loaded(s, codes::escrow::ALREADY_SETTLED)?;
        if !e.status.is_terminal() {
            return Err(codes::escrow::WRONG_STATUS);
        }
        Ok(e)
    }

    fn settle_accounts(&self, fee_payer: Address, dfr_writable: bool, roles: &mut Roles) -> re::SettleAccounts {
        let fp = roles.param(fee_payer);
        re::SettleAccounts { fee_payer: fp, deployer_fee_recipient_writable: dfr_writable && self.build.bps() > 0 }
    }

    fn plan_settle_public(&self, s: usize, dest_sel: u8, fee_payer: Address, dfr_writable: bool) -> Plan {
        let t = &self.swaps[s].terms;
        let dest = match dest_sel % 12 {
            0..=3 => key(seed::WALLET),
            4 => key(seed::RECIPIENT),
            5 => t.alice,
            6 => t.bob,
            7 => key(FRESH),
            8 => t.vault(),
            9 => t.state(),
            10 => pl::pool_vault(),
            _ => {
                if self.build == FeeBuild::Bps0 {
                    key(seed::FEE_PAYER)
                } else {
                    self.build.deployer_fee_recipient()
                }
            }
        };
        let winner = self.winner(s);
        let ix = esc::settle_public(t, &winner, &dest, &fee_payer, self.dfr_meta(dfr_writable));
        let dfr_writable = writable(&ix, &self.build.deployer_fee_recipient());
        let label = format!("settle_public swap#{s} dest {dest} fee_payer {fee_payer} dfr_w {dfr_writable}");
        let e = match self.settle_loaded(s) {
            Ok(e) => e,
            Err(c) => return Plan::fail(label, vec![ix], c),
        };
        let mut roles = Roles::new();
        roles.fixed(re::Acct::Vault, t.vault());
        roles.fixed(re::Acct::State, t.state());
        roles.fixed(re::Acct::DeployerFeeRecipient, self.build.deployer_fee_recipient());
        let acc = self.settle_accounts(fee_payer, dfr_writable, &mut roles);
        let dest_acct = if dest == t.vault() || dest == t.state() {
            roles.param(dest)
        } else if self.program_owned(&dest) {
            // A program-owned destination fails DestinationNotSystemOwned before any
            // transfer; `PoolVault` is the reference model's program-owned account.
            re::Acct::PoolVault
        } else {
            roles.param(dest)
        };
        let before = roles.ledger(self);
        let mut l = before;
        let mut e2 = e;
        match e2.settle(self.now, re::Settlement::Public { destination: dest_acct }, acc, self.rent0, &mut l) {
            Err(err) => Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => {
                let mut after = self.clone();
                roles.apply(&mut after, &before, &l);
                if fault(4) {
                    let v = after.bal(&fee_payer) + 1;
                    after.set_bal(&fee_payer, v);
                }
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    fn plan_settle_to_pool(
        &self,
        s: usize,
        proof: u8,
        fee_payer: Address,
        fee_sel: u8,
        dfr_writable: bool,
        variant: u8,
    ) -> Plan {
        let t = &self.swaps[s].terms;
        let p = proof_list()[proof as usize % proof_list().len()];
        let nf = [p.nf_pdas().0, p.nf_pdas().1];
        let fee_recipient = key_menu(self, fee_sel, &nf);
        let flags = match variant % 4 {
            0 | 1 => p.flags,
            2 => p.flags | 0x02,
            _ => p.flags | 0x08,
        };
        let winner = self.winner(s);
        let ix = esc::settle_to_pool_raw(
            t,
            &winner,
            &fee_payer,
            self.dfr_meta(dfr_writable),
            p.fields(flags),
            esc::pool_tail(p, &root_history(), &fee_recipient),
        );
        let dfr_writable = writable(&ix, &self.build.deployer_fee_recipient());
        let label = format!(
            "settle_to_pool swap#{s} {} flags {flags:#x} fee_payer {fee_payer} fee_recipient {fee_recipient} dfr_w {dfr_writable}",
            p.name
        );
        let e = match self.settle_loaded(s) {
            Ok(e) => e,
            Err(c) => return Plan::fail(label, vec![ix], c),
        };
        if flags & !0x03 != 0 {
            return Plan::fail(label, vec![ix], codes::escrow::INVALID_INSTRUCTION_DATA);
        }
        let mut roles = Roles::new();
        roles.fixed(re::Acct::Vault, t.vault());
        roles.fixed(re::Acct::State, t.state());
        roles.fixed(re::Acct::PoolVault, pl::pool_vault());
        roles.fixed(re::Acct::DeployerFeeRecipient, self.build.deployer_fee_recipient());
        let acc = self.settle_accounts(fee_payer, dfr_writable, &mut roles);
        let fee_acct = roles.param(fee_recipient);
        let how = |accepted: bool| re::Settlement::ToPool {
            deposit_accepted: accepted,
            pool_fee: p.fee,
            pool_fee_recipient: fee_acct,
            has_adapter_data_hash: flags & 0x02 != 0,
        };
        // Pre-CPI checks (fee_payer alias, recipient writability, flag, pool fee_recipient alias, amounts).
        let mut probe = e;
        match probe.settle(self.now, how(false), acc, self.rent0, &mut roles.ledger(self)) {
            Err(re::EscrowError::DepositRejected) => {}
            Err(err) => return Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => unreachable!("a rejected deposit never settles"),
        }
        if p.public_in != e.winner_amount() || p.public_out != 0 {
            return Plan::fail(label, vec![ix], codes::escrow::DEPOSIT_REJECTED);
        }
        if self.pool.is_none() {
            return Plan::fail(label, vec![ix], codes::pool::INVALID_POOL_STATE);
        }
        // The CPI: payer = fee_payer, depositor = vault (signed), recipient = fee_payer.
        let mut d = vec![0x01];
        d.extend(p.fields(flags));
        let (r, mut after) =
            self.ref_transact(&ref_input(&d), &nf, fee_payer, t.vault(), fee_payer, false, fee_recipient);
        if let Err(err) = r {
            return Plan::fail(label, vec![ix], pool_code(err));
        }
        // Escrow steps after the CPI: deployer fee and zero-dust sweep (L1 - Lmid).
        let l0 = roles.ledger(self);
        let mut lmid = l0;
        assert!(
            lmid.transfer(re::Acct::Vault, re::Acct::PoolVault, e.winner_amount())
                && lmid.transfer(re::Acct::PoolVault, fee_acct, p.fee)
        );
        let mut l1 = l0;
        let mut e2 = e;
        match e2.settle(self.now, how(true), acc, self.rent0, &mut l1) {
            Err(err) => Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => {
                roles.apply(&mut after, &lmid, &l1);
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    fn plan_close_settled(&self, s: usize, signers: u8, malformed: u8) -> Plan {
        let t = &self.swaps[s].terms;
        let cosigned = signers & 3 == 3;
        let mut ix = esc::close_settled(t, cosigned);
        if signers & 3 == 1 {
            ix.accounts[1].is_signer = true;
        }
        let label = format!("close_settled_state swap#{s} signers {} malformed {}", signers & 3, malformed % 8);
        match malformed % 8 {
            5 => {
                ix.data.push(0);
                return Plan::fail(label, vec![ix], codes::escrow::INVALID_INSTRUCTION_DATA);
            }
            6 => {
                ix.accounts.push(AccountMeta::new_readonly(SYSTEM, false));
                return Plan::fail(label, vec![ix], codes::escrow::WRONG_ACCOUNT_COUNT);
            }
            7 => {
                ix.accounts.pop();
                return Plan::fail(label, vec![ix], codes::escrow::WRONG_ACCOUNT_COUNT);
            }
            _ => {}
        }
        let e = match &self.swaps[s].esc {
            Some(e) if !e.closed => *e,
            _ => return Plan::fail(label, vec![ix], codes::escrow::INVALID_ESCROW_STATE),
        };
        if !e.vault_settled {
            return Plan::fail(label, vec![ix], codes::escrow::NOT_SETTLED);
        }
        let mut roles = Roles::new();
        roles.fixed(re::Acct::State, t.state());
        roles.fixed(re::Acct::AliceRefundAuth, t.alice);
        let before = roles.ledger(self);
        let mut l = before;
        let mut e2 = e;
        match e2.close(self.now, cosigned, &mut l) {
            Err(err) => Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => {
                let mut after = self.clone();
                roles.apply(&mut after, &before, &l);
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    fn plan_close_unfunded(&self, s: usize, dest_sel: u8) -> Plan {
        let t = &self.swaps[s].terms;
        let dest = if dest_sel % 4 == 3 { t.bob } else { t.alice };
        let ix = esc::close_unfunded(t, &dest);
        let label = format!("close_unfunded swap#{s} dest {dest}");
        let e = match self.loaded(s, codes::escrow::WRONG_STATUS) {
            Ok(e) => *e,
            Err(c) => return Plan::fail(label, vec![ix], c),
        };
        if dest != t.alice {
            return Plan::fail(label, vec![ix], codes::escrow::WRONG_AUTHORITY);
        }
        let mut roles = Roles::new();
        roles.fixed(re::Acct::Vault, t.vault());
        roles.fixed(re::Acct::State, t.state());
        roles.fixed(re::Acct::AliceRefundAuth, t.alice);
        let before = roles.ledger(self);
        let mut l = before;
        let mut e2 = e;
        match e2.close_unfunded(self.now, &mut l) {
            Err(err) => Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(()) => {
                let mut after = self.clone();
                roles.apply(&mut after, &before, &l);
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    /// Model-only actions (no transaction); mirrored on the runtime by the engine.
    fn apply_local(&mut self, svm: &mut LiteSVM, a: &Action) {
        match a {
            Action::Warp { sel, raw } => {
                let d = WARPS[(*sel as usize) % WARPS.len()];
                self.now += if d == 0 { (*raw % 10_000_000) as i64 } else { d };
                self.slot += 1;
            }
            Action::SameSlot => self.same_slot = true,
            Action::Donate { target, amount, which } => {
                let amt = amount_menu(self, *amount);
                let s = self.swap_idx(*which);
                let p = proof_list()[*which as usize % proof_list().len()];
                let t = &self.swaps[s].terms;
                let addr = match target % 11 {
                    0 => pl::pool_vault(),
                    1 => pl::pool_state(),
                    2 => p.nf_pdas().0,
                    3 => p.nf_pdas().1,
                    4 | 5 => t.vault(),
                    6 => t.state(),
                    7 => self.build.deployer_fee_recipient(),
                    8 => t.alice,
                    9 => t.bob,
                    _ => key(FRESH),
                };
                if addr == SYSTEM {
                    return;
                }
                let v = self.bal(&addr) + amt;
                self.set_bal(&addr, v);
                let acc = svm.get_account(&addr).unwrap_or(solana_account::Account {
                    lamports: 0,
                    data: vec![],
                    owner: SYSTEM,
                    executable: false,
                    rent_epoch: 0,
                });
                svm.set_account(addr, solana_account::Account { lamports: acc.lamports + amt, ..acc }).expect("donate");
            }
            Action::Define { slot, p } => self.define(3 + slot % 2, p),
            _ => unreachable!(),
        }
    }

    /// A custom swap (slots 3 and 4) from the template with menu-selected fields.
    fn define(&mut self, slot: u8, p: &[u8; 10]) {
        let cur = self.slots[slot as usize];
        if self.swaps[cur].live() {
            return;
        }
        self.customs += 1;
        let mut t = custom_template(self.customs);
        let points = special_points();
        for (i, k) in [&mut t.s_a, &mut t.s_b, &mut t.u_a, &mut t.u_b].into_iter().enumerate() {
            if let Some(pt) = points.get(p[i] as usize) {
                *k = *pt;
            }
        }
        let r = self.rent0;
        if let Some(v) = [r - 1, r, 2 * r + 1, u64::MAX / 2, u64::MAX, 1_000_000_000].get(p[4] as usize % 10) {
            t.payout = *v;
        }
        if let Some(v) = [0, 1, r - 1, r, 3_000_000, u64::MAX].get(p[5] as usize % 10) {
            t.stipend = *v;
        }
        if let Some(v) = [-1i64, 0, 1, 60, 900, 3_600].get(p[6] as usize % 10) {
            t.t0 = self.now.saturating_add(*v);
        }
        if let Some(v) = [-1i64, 0, 1, 7_200].get(p[7] as usize % 6) {
            t.t_ready_deadline = t.t0.saturating_add(*v);
        }
        if let Some(v) = [1_199u32, 1_200, 1_800, u32::MAX].get(p[8] as usize % 6) {
            t.claim_window = *v;
        }
        let min_t2 = t.t_ready_deadline.saturating_add(t.claim_window as i64).saturating_add(esc::MIN_REFUND_WINDOW);
        t.t2 = match p[9] % 6 {
            0 => min_t2.saturating_sub(1),
            1 => min_t2,
            2 => min_t2.saturating_add(1),
            3 => i64::MAX,
            _ => min_t2.saturating_add(3_600),
        };
        let idx = self.swaps.len();
        self.register(t.state(), Kind::EscrowState(idx), 0);
        self.register(t.vault(), Kind::EscrowVault(idx), 0);
        self.swaps.push(Swap { terms: t, esc: None });
        self.slots[slot as usize] = idx;
    }
}

/// Keys used by custom swaps: the four standard keys, then special points.
fn special_points() -> &'static Vec<[u8; 32]> {
    static V: OnceLock<Vec<[u8; 32]>> = OnceLock::new();
    V.get_or_init(|| {
        let sa = hex32(S_A);
        let t8 = curve::torsion_points()[1];
        let p2 = curve::point_vectors().into_iter().find(|v| v.id.ends_with("P2_s2_G")).expect("P2 vector").point;
        vec![
            sa,
            hex32(S_B),
            hex32(U_A),
            hex32(U_B),
            curve::neg(&sa),
            curve::identity(),
            t8,
            curve::add(&sa, &t8),
            hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex32("0100000000000000000000000000000000000000000000000000000000000080"),
            p2,
            hex32("0200000000000000000000000000000000000000000000000000000000000000"),
        ]
    })
}

fn custom_template(n: u16) -> Terms {
    let mut t = fixture_swap(0);
    t.alice_salt = [0xc0; 16];
    t.alice_salt[..2].copy_from_slice(&n.to_le_bytes());
    t.payout = 1_000_000_000;
    t.stipend = 3_000_000;
    t.t0 = NOW0 + 1_800;
    t.t_ready_deadline = NOW0 + 1_800 + 3_600;
    t.claim_window = 1_800;
    t.t2 = NOW0 + 1_800 + 3_600 + 1_800 + 7_200 + 600;
    t
}

// ---------------------------------------------------------------------------
// The engine.
// ---------------------------------------------------------------------------

/// The runtime and the reference, advanced in lockstep.
#[derive(Clone)]
pub struct Engine {
    pub svm: LiteSVM,
    pub model: Model,
    pub trace: Vec<String>,
    pub cfg: Config,
}

/// Every tracked address of a fresh environment.
fn initial_model(env: &Env) -> Model {
    let mut m = Model {
        build: env.build,
        rent0: env.rent0,
        now: env.now(),
        slot: env.slot(),
        same_slot: false,
        pool: None,
        pool_state_lamports: env.lamports(&pl::pool_state()),
        pre_vault: env.lamports(&pl::pool_vault()),
        pre_nf: BTreeMap::new(),
        reg: Vec::new(),
        lamports: BTreeMap::new(),
        swaps: Vec::new(),
        slots: [0, 1, 2, 3, 4],
        customs: 0,
    };
    let mut plain: Vec<Address> = ACTORS.iter().map(|s| key(*s)).collect();
    plain.push(key(FRESH));
    if env.build != FeeBuild::Bps0 {
        plain.push(env.build.deployer_fee_recipient());
    }
    for a in plain {
        m.register(a, Kind::Plain, env.lamports(&a));
    }
    m.register(pl::pool_state(), Kind::PoolState, 0);
    m.register(pl::pool_vault(), Kind::PoolVault, 0);
    m.register(root_history(), Kind::RootHistory, env.lamports(&root_history()));
    for p in proof_list() {
        for n in [p.nf0(), p.nf1()] {
            m.register(pl::nf_pda(n), Kind::Nf(*n), 0);
        }
    }
    for i in 0..5 {
        let t = if i < 3 { fixture_swap(i) } else { custom_template(0x100 + i as u16) };
        m.register(t.state(), Kind::EscrowState(i), env.lamports(&t.state()));
        m.register(t.vault(), Kind::EscrowVault(i), env.lamports(&t.vault()));
        m.swaps.push(Swap { terms: t, esc: None });
    }
    m
}

impl Engine {
    fn new_fresh(build: FeeBuild) -> Engine {
        let env = Env::fresh(build, Opts::fuzz());
        let model = initial_model(&env);
        let e = Engine { svm: env.svm, model, trace: Vec::new(), cfg: Config { build: 0, fresh: true } };
        e.check("snapshot");
        e
    }

    /// The canonical prefix, run through the engine itself (every step checked).
    fn new_prefixed(build: FeeBuild) -> Engine {
        let mut e = Engine::new_fresh(build);
        e.step(&Action::Initialize { payer: 0 });
        assert!(e.model.pool.is_some(), "prefix: initialize");
        let idx = |n: &str| proof_list().iter().position(|p| p.name == n).unwrap() as u8;
        for (j, name) in PREFIX.iter().enumerate() {
            e.step(&Action::Warp { sel: 0, raw: 0 });
            e.step(&Action::Transact {
                proof: idx(name),
                payer: 0,
                depositor: 1,
                recipient: 0,
                fee_recipient: 0,
                signers: 0,
                mutation: 0,
                p1: 0,
                p2: 0,
            });
            assert_eq!(e.model.pool.as_ref().unwrap().next_leaf_index, 2 * (j as u64 + 1), "prefix: {name}");
        }
        e.trace.clear();
        e
    }

    fn sync_clock(&mut self) {
        let mut c = self.svm.get_sysvar::<Clock>();
        c.unix_timestamp = self.model.now;
        c.slot = self.model.slot;
        self.svm.set_sysvar(&c);
    }

    /// Runs one action on both sides and checks parity.
    pub fn step(&mut self, a: &Action) {
        match self.model.plan_prepare(a) {
            None => {
                self.model.apply_local(&mut self.svm, a);
                self.sync_clock();
                self.trace.push(format!("{a:?}"));
                self.check(&format!("{a:?}"));
            }
            Some(()) => {
                self.model.begin_tx();
                self.sync_clock();
                let plan = self.model.plan(a).expect("transaction action");
                self.trace.push(format!("{} -> expect {:?}", plan.label, plan.expect));
                let r = self.send(&plan.ixs);
                self.compare_outcome(&plan, &r);
                if let Some(after) = plan.after {
                    self.model = after;
                }
                self.check(&plan.label);
            }
        }
    }

    #[allow(clippy::result_large_err)] // litesvm's own result type
    fn send(&mut self, ixs: &[Instruction]) -> TransactionResult {
        let mut all = vec![cu_limit_ix(1_400_000)];
        all.extend_from_slice(ixs);
        let payer = kp(seed::GAS);
        let signers = signers_for(&all, payer);
        let msg = Message::new(&all, Some(&payer.pubkey()));
        let tx = Transaction::new(&signers, msg, self.svm.latest_blockhash());
        self.svm.send_transaction(tx)
    }

    fn fail(&self, what: &str) -> ! {
        panic!(
            "DIVERGENCE ({:?}, {}): {what}\n--- trace ({} steps) ---\n{}",
            self.model.build,
            if self.cfg.fresh { "fresh" } else { "prefixed" },
            self.trace.len(),
            self.trace.join("\n")
        );
    }

    fn compare_outcome(&self, plan: &Plan, r: &TransactionResult) {
        let got = match r {
            Ok(_) => Expect::Ok,
            Err(f) => match &f.err {
                TransactionError::InstructionError(1, InstructionError::Custom(c)) => Expect::Custom(*c),
                TransactionError::InsufficientFundsForRent { .. } => Expect::Rent,
                other => {
                    let logs = f.meta.logs.join("\n");
                    self.fail(&format!(
                        "{}: unexpected runtime error {other:?} (expected {:?})\n{logs}",
                        plan.label, plan.expect
                    ))
                }
            },
        };
        if got != plan.expect {
            let logs = match r {
                Ok(m) => m.logs.join("\n"),
                Err(f) => f.meta.logs.join("\n"),
            };
            self.fail(&format!("{}: ELF {got:?} != reference {:?}\n{logs}", plan.label, plan.expect));
        }
        if let (Some((leaf, root)), Ok(m)) = (plan.ret, r) {
            let mut want = leaf.to_le_bytes().to_vec();
            want.extend_from_slice(&root);
            if m.return_data.program_id != pool_id() || m.return_data.data != want {
                self.fail(&format!("{}: return data {:?} != reference {:?}", plan.label, m.return_data, want));
            }
        }
    }

    /// Full state parity.
    pub fn check(&self, label: &str) {
        let m = &self.model;
        for (a, kind) in &m.reg {
            let acc = self.svm.get_account(a);
            let lam = acc.as_ref().map(|x| x.lamports).unwrap_or(0);
            if lam != m.bal(a) {
                self.fail(&format!("after {label}: lamports of {a} ({kind:?}): ELF {lam} != reference {}", m.bal(a)));
            }
            let owner = acc.as_ref().filter(|x| x.lamports > 0).map(|x| x.owner).unwrap_or(SYSTEM);
            let data = acc.as_ref().filter(|x| x.lamports > 0).map(|x| x.data.as_slice()).unwrap_or(&[]);
            let expect_data: Option<Vec<u8>> = match kind {
                Kind::PoolState => m.pool.as_ref().map(pool_bytes),
                Kind::RootHistory => Some(match &m.pool {
                    Some(p) => p.root_history.concat(),
                    None => vec![0u8; pl::ROOT_HISTORY_BYTES],
                }),
                Kind::EscrowState(s) => match &m.swaps[*s].esc {
                    Some(e) if !e.closed => Some(escrow_bytes(&m.swaps[*s].terms, e)),
                    _ => None,
                },
                _ => None,
            };
            let program_owned = match kind {
                Kind::PoolState => m.pool.is_some(),
                Kind::PoolVault => m.pool.is_some(),
                Kind::RootHistory => true,
                Kind::Nf(n) => m.nf_spent(n),
                Kind::EscrowState(s) => m.swaps[*s].live(),
                Kind::Plain | Kind::EscrowVault(_) => false,
            };
            let want_owner = match kind {
                Kind::EscrowState(_) if program_owned => parnote_litesvm_tests::consts::escrow_id(),
                _ if program_owned => pool_id(),
                _ => SYSTEM,
            };
            if lam > 0 && owner != want_owner {
                self.fail(&format!("after {label}: owner of {a} ({kind:?}): ELF {owner} != reference {want_owner}"));
            }
            match expect_data {
                Some(want) => {
                    if data != want.as_slice() {
                        let at = data
                            .iter()
                            .zip(want.iter())
                            .position(|(x, y)| x != y)
                            .unwrap_or(data.len().min(want.len()));
                        self.fail(&format!(
                            "after {label}: data of {a} ({kind:?}) differs at byte {at} (len ELF {} reference {})",
                            data.len(),
                            want.len()
                        ));
                    }
                }
                None => {
                    if lam > 0 && !data.is_empty() {
                        self.fail(&format!(
                            "after {label}: {a} ({kind:?}) must hold no data, has {} bytes",
                            data.len()
                        ));
                    }
                }
            }
        }
    }
}

impl Model {
    /// `None` for model-only actions, `Some(())` for transaction actions.
    fn plan_prepare(&self, a: &Action) -> Option<()> {
        match a {
            Action::Warp { .. } | Action::SameSlot | Action::Donate { .. } | Action::Define { .. } => None,
            _ => Some(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Snapshots and the entry point.
// ---------------------------------------------------------------------------

thread_local! {
    static SNAPSHOTS: RefCell<BTreeMap<(FeeBuild, bool), Engine>> = const { RefCell::new(BTreeMap::new()) };
}

/// The engine snapshot for a configuration (built once per thread).
pub fn snapshot(cfg: Config) -> Engine {
    let build = [FeeBuild::Bps0, FeeBuild::Bps5, FeeBuild::Bps200][cfg.build as usize % 3];
    SNAPSHOTS.with(|s| {
        let mut s = s.borrow_mut();
        let e = s
            .entry((build, cfg.fresh))
            .or_insert_with(|| if cfg.fresh { Engine::new_fresh(build) } else { Engine::new_prefixed(build) });
        let mut e = e.clone();
        e.cfg = cfg;
        e
    })
}

/// Runs one fuzz input and returns the step trace (labels and expectations).
pub fn run_traced(data: &[u8]) -> Vec<String> {
    let (cfg, acts) = input::decode(data);
    let mut e = snapshot(cfg);
    for a in &acts {
        e.step(a);
    }
    e.trace
}

/// Runs one fuzz input; panics on any divergence. Returns the number of actions.
pub fn run(data: &[u8]) -> usize {
    let (cfg, acts) = input::decode(data);
    let mut e = snapshot(cfg);
    for a in &acts {
        e.step(a);
    }
    acts.len()
}
