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
    consts::{
        FeeBuild, NOW0, S_A, S_A_SECRET, S_B, S_B_SECRET, SYSTEM, U_A, U_B, escrow_id, key, keypair_of, kp, pool_id,
        seed,
    },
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
use solana_last_restart_slot::LastRestartSlot;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

use crate::input::{self, Action, Config, Fault};

type P = [u8; 32];
type REscrow = re::Escrow<P, P>;

// ---------------------------------------------------------------------------
// Engine self-test: deliberate reference faults (off unless a test enables one).
// ---------------------------------------------------------------------------

thread_local! {
    static FAULT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

thread_local! {
    static SIGNED_SENDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SEND_LOG: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

/// Signs every transaction with the test keypairs (default: unsigned, see `Engine::send`).
#[doc(hidden)]
pub fn set_signed_sends(on: bool) {
    SIGNED_SENDS.with(|c| c.set(on));
}

/// Starts (`true`) or stops recording a summary of every runtime result; returns the log.
#[doc(hidden)]
pub fn record_sends(on: bool) -> Vec<String> {
    SEND_LOG.with(|l| {
        let mut l = l.borrow_mut();
        let out = l.take().unwrap_or_default();
        if on {
            *l = Some(Vec::new());
        }
        out
    })
}

/// Injects reference fault `n` (0 = none) on this thread, to prove that the
/// engine reports a divergence when the reference is wrong (see `tests/replay.rs`).
#[doc(hidden)]
pub fn inject_fault(n: u8) {
    FAULT.with(|f| f.set(n));
}

fn injected(n: u8) -> bool {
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
        curve::point_check(p) || (injected(7) && curve::torsion_points().contains(p))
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
        injected(6) || valid_proofs().get(proof) == Some(publics)
    }
    fn sync_step(&self, acc: &[u8; 32], inserted: u8, i: &rp::TransactInput) -> [u8; 32] {
        let mut h = pl::sync_step(acc, inserted == 1, &i.cm_0, &i.cm_1, &i.nf_0, &i.nf_1, &i.ct[..89], &i.ct[89..]);
        h[31] ^= injected(5) as u8;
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
    /// `InstructionError(Plan::fail_ix, Custom(code))` (index 0 is the compute budget instruction).
    Custom(u32),
    /// `InsufficientFundsForRent` from the post-transaction rent-state check.
    Rent,
}

/// System program error of a failed `Transfer` (`SystemError::ResultWithNegativeLamports`).
const SYSTEM_INSUFFICIENT: u32 = 1;

fn pool_code(e: rp::PoolError) -> u32 {
    match e {
        rp::PoolError::InsufficientFunds => SYSTEM_INSUFFICIENT,
        rp::PoolError::PayeeBelowRent => codes::pool::PAYEE_BELOW_RENT,
        _ => 0x5000 + e as u32,
    }
}

fn escrow_code(e: re::EscrowError) -> u32 {
    let c = match e {
        re::EscrowError::RestartGraceActive => codes::escrow::RESTART_GRACE_ACTIVE,
        _ => 0x6000 + e as u32,
    };
    if injected(2) && e == re::EscrowError::WindowClosed { c + 1 } else { c }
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
    /// Account metas of the other instruction of a [`Action::Batch2`] (privileges
    /// are merged across the transaction); empty otherwise.
    pub extra: Vec<AccountMeta>,
    /// The live `LastRestartSlot` sysvar (`punish` grace, `ESCROW_ED25519.md` 6.2).
    pub last_restart_slot: u64,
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

    /// Reference key of an address within a `transact` call. Total: an
    /// untracked address (never produced by the menus, which only name tracked
    /// accounts or the instruction's own nullifier accounts) gets a synthetic
    /// key `reg.len() + i` from `ext`, far below the reserved pool keys at
    /// `u32::MAX - 4..=u32::MAX` (Gate 2 Round-2 R2-B-P1-1).
    fn key_of(&self, a: &Address, nf: &[Address; 2], ext: &[Address]) -> rp::Key {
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
        } else if let Some(i) = self.reg.iter().position(|(x, _)| x == a) {
            rp::Key(i as u32)
        } else {
            let i = ext.iter().position(|x| x == a).expect("harness: untracked transact accounts are listed in ext");
            rp::Key((self.reg.len() + i) as u32)
        }
    }

    fn addr_of(&self, k: rp::Key, nf: &[Address; 2], ext: &[Address]) -> Address {
        match k {
            rp::KEY_POOL_STATE => pl::pool_state(),
            rp::KEY_ROOT_HISTORY => root_history(),
            rp::KEY_POOL_VAULT => pl::pool_vault(),
            rp::KEY_NF_0 => nf[0],
            rp::KEY_NF_1 => nf[1],
            rp::Key(i) => match self.reg.get(i as usize) {
                Some((a, _)) => *a,
                None => ext[i as usize - self.reg.len()],
            },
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
        if injected(1) {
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
        integrator_id: t.integrator,
    }
}

/// The `EscrowState` bytes the reference escrow implies.
fn escrow_bytes(t: &Terms, e: &REscrow) -> Vec<u8> {
    let mut revealed = e.revealed.unwrap_or([0u8; 32]);
    revealed[0] ^= injected(8) as u8;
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
        tracked_tvl: p.tracked_tvl + injected(3) as u64,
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
    /// The model after the reference accepted every instruction (`None` on a
    /// reference error). It is committed only when `expect == Expect::Ok`: a
    /// rent-rule failure rolls the whole transaction back.
    after: Option<Model>,
    /// Expected `transact` return data for a top-level `transact`.
    ret: Option<(u64, [u8; 32])>,
    /// Index of the failing instruction for `Expect::Custom` (0 is the compute budget instruction).
    fail_ix: u8,
    /// Fault 14 only: commit `after` even though the transaction fails.
    keep_after_failure: bool,
}

impl Plan {
    fn fail(label: String, ixs: Vec<Instruction>, code: u32) -> Plan {
        Plan { label, ixs, expect: Expect::Custom(code), after: None, ret: None, fail_ix: 1, keep_after_failure: false }
    }
    /// A successful reference step, subject to the runtime rent rule.
    fn ok(label: String, ixs: Vec<Instruction>, before: &Model, after: Model) -> Plan {
        let expect = if after.rent_ok(before) { Expect::Ok } else { Expect::Rent };
        Plan { label, ixs, expect, after: Some(after), ret: None, fail_ix: 1, keep_after_failure: false }
    }
}

fn is_actor(a: &Address) -> bool {
    ACTORS.iter().any(|s| key(*s) == *a)
}

/// Address at position `i` of an instruction.
fn at(ix: &Instruction, i: usize) -> Address {
    ix.accounts[i].pubkey
}

/// Exact account counts: trailing accounts are rejected, not ignored (fault 13
/// models a program that ignores them).
fn bad_count(ix: &Instruction, n: usize) -> bool {
    if injected(13) { ix.accounts.len() < n } else { ix.accounts.len() != n }
}

impl Model {
    /// The runtime merges account metas across the whole transaction: an address
    /// is a signer (writable) in every instruction iff any of its metas in any
    /// instruction is. `extra` holds the metas of the other instruction of a
    /// [`Action::Batch2`].
    fn signs(&self, ix: &Instruction, a: &Address) -> bool {
        ix.accounts.iter().chain(self.extra.iter()).any(|m| m.pubkey == *a && m.is_signer)
    }

    fn writable(&self, ix: &Instruction, a: &Address) -> bool {
        ix.accounts.iter().chain(self.extra.iter()).any(|m| m.pubkey == *a && m.is_writable)
    }

    /// The account at position `i` signs.
    fn sg(&self, ix: &Instruction, i: usize) -> bool {
        self.signs(ix, &ix.accounts[i].pubkey)
    }

    /// The account at position `i` is not writable (fault 12 ignores read-only metas).
    fn not_writable(&self, ix: &Instruction, i: usize) -> bool {
        !injected(12) && !self.writable(ix, &ix.accounts[i].pubkey)
    }
}

// ---------------------------------------------------------------------------
// Processor-guard faults (`input::Fault`): the planner mutates the instruction,
// then predicts the `[ext]` error in the program's documented check order.
// ---------------------------------------------------------------------------

/// Fault classes (`Fault::fault % 32`; `0` and `14..=31` mean no fault).
pub mod fk {
    /// Clear the writable flag of one account the program requires writable.
    pub const READ_ONLY: u8 = 1;
    /// Append a read-only account.
    pub const PLUS_ONE: u8 = 2;
    /// Drop the last account.
    pub const MINUS_ONE: u8 = 3;
    /// Replace the System program account.
    pub const SYSTEM: u8 = 4;
    /// Clear the signer flag of an authority, the payer or the fee payer (stored key, unsigned).
    pub const UNSIGNED: u8 = 5;
    /// Replace an authority with another actor (signed), or with the loser of a settlement.
    pub const WRONG_SIGNER: u8 = 6;
    /// Replace the escrow vault with the vault of the swap in slot `arg` (possibly its own).
    pub const VAULT: u8 = 7;
    /// Replace the `parnote-pool` program account.
    pub const POOL_PROGRAM: u8 = 8;
    /// Replace `pool_state`, `root_history` or `pool_vault`.
    pub const POOL_STATE: u8 = 9;
    pub const ROOT_HISTORY: u8 = 10;
    pub const POOL_VAULT: u8 = 11;
    /// Calldata length (526 B, 493 B, 495 B, 1 B) of `fund_swap_from_pool` and `settle_to_pool`.
    pub const DATA_LEN: u8 = 12;
    /// Nullifier PDAs: canonical, swapped, a non-canonical bump, another proof's PDA, `nf_0` twice.
    pub const NULLIFIER: u8 = 13;
}

fn fault_kind(f: Fault) -> u8 {
    let k = f.fault % 32;
    if k < 14 { k } else { 0 }
}

/// Where an instruction keeps the accounts a fault can target.
struct Shape {
    /// Accounts a read-only flip may hit; each is checked by the program itself
    /// before any CPI (a read-only account in a CPI tail would surface as a
    /// runtime privilege error, not a program error, and is not generated).
    ro: &'static [usize],
    system: Option<usize>,
    unsign: &'static [usize],
    auth: &'static [usize],
    vault: Option<usize>,
    pool_program: Option<usize>,
    /// Positions of `pool_state`, `root_history`, `pool_vault`.
    pool: Option<[usize; 3]>,
    data_len: bool,
}

const NO_SHAPE: Shape = Shape {
    ro: &[],
    system: None,
    unsign: &[],
    auth: &[],
    vault: None,
    pool_program: None,
    pool: None,
    data_len: false,
};
const INITIALIZE: Shape = Shape { ro: &[0, 1, 2, 3], system: Some(4), unsign: &[0], pool: Some([1, 3, 2]), ..NO_SHAPE };
const TRANSACT: Shape =
    Shape { ro: &[0, 1, 2, 3, 4, 5, 6, 7, 8], system: Some(9), unsign: &[5], pool: Some([0, 1, 2]), ..NO_SHAPE };
const OPEN: Shape = Shape { ro: &[0, 1, 2], system: Some(3), unsign: &[0], vault: Some(2), ..NO_SHAPE };
const CREATE: Shape = Shape { ro: &[0, 1], system: Some(2), unsign: &[0], ..NO_SHAPE };
const FUND: Shape = Shape {
    ro: &[0, 1, 2],
    system: Some(3),
    unsign: &[0],
    vault: Some(2),
    pool_program: Some(4),
    pool: Some([5, 6, 7]),
    data_len: true,
    ..NO_SHAPE
};
const SET_READY: Shape =
    Shape { ro: &[0, 2, 3], system: Some(4), unsign: &[1], auth: &[1, 3], vault: Some(2), ..NO_SHAPE };
const REVEAL: Shape = Shape { ro: &[0], unsign: &[1], auth: &[1], ..NO_SHAPE };
const CANCEL: Shape = Shape { ro: &[0], unsign: &[1, 2], auth: &[1, 2], ..NO_SHAPE };
const SETTLE_PUBLIC: Shape =
    Shape { ro: &[0, 2, 3, 5], system: Some(6), unsign: &[1, 5], auth: &[1], vault: Some(2), ..NO_SHAPE };
const SETTLE_TO_POOL: Shape = Shape {
    ro: &[0, 2, 4],
    system: Some(5),
    unsign: &[1, 4],
    auth: &[1],
    vault: Some(2),
    pool_program: Some(6),
    pool: Some([7, 8, 9]),
    data_len: true,
};
const CLOSE_SETTLED: Shape = Shape { ro: &[0, 1], auth: &[1, 2], ..NO_SHAPE };
const CLOSE_UNFUNDED: Shape = Shape { ro: &[0, 1, 2], system: Some(3), vault: Some(1), ..NO_SHAPE };

/// An address that is never tracked (a substitute that must always be rejected).
const OUTSIDER: u8 = 0x51;

/// A non-canonical PDA of `seeds` under `parnote-pool` (a bump below the canonical one
/// that is off the curve), or an unrelated PDA if none exists.
fn non_canonical_pda(seeds: &[&[u8]]) -> Address {
    let (_, canonical) = Address::find_program_address(seeds, &pool_id());
    (0..canonical)
        .rev()
        .find_map(|b| {
            let bump = [b];
            let mut s: Vec<&[u8]> = seeds.to_vec();
            s.push(&bump);
            Address::create_program_address(&s, &pool_id()).ok()
        })
        .unwrap_or_else(|| pl::pda(&[b"parnote-fuzz-non-canonical"]).0)
}

fn non_canonical_vault() -> Address {
    static V: OnceLock<Address> = OnceLock::new();
    *V.get_or_init(|| non_canonical_pda(&[b"pool-vault"]))
}

/// Substitutes for the System program slot (all read-only, never the System program).
fn system_sub(arg: u8) -> Address {
    [key(seed::WALLET), escrow_id(), pool_id(), key(FRESH)][(arg % 4) as usize]
}

/// Substitutes for the `parnote-pool` program slot.
fn program_sub(arg: u8) -> Address {
    [escrow_id(), key(seed::WALLET), SYSTEM, key(FRESH)][(arg % 4) as usize]
}

/// The nullifier accounts sent for nullifiers `nf` under fault `f` (`other`
/// supplies another proof's PDA).
fn nf_accounts(f: Fault, nf: &[[u8; 32]; 2], other: &Proof) -> [Address; 2] {
    let canon = [pl::nf_pda(&nf[0]), pl::nf_pda(&nf[1])];
    if fault_kind(f) != fk::NULLIFIER {
        return canon;
    }
    match f.arg % 6 {
        1 => [canon[1], canon[0]],
        2 => [non_canonical_pda(&[b"nf", &nf[0]]), canon[1]],
        3 => [canon[0], non_canonical_pda(&[b"nf", &nf[1]])],
        4 => [pl::nf_pda(other.nf0()), canon[1]],
        5 => [canon[0], canon[0]],
        _ => canon,
    }
}

/// Reference errors of `transact` steps 2 to 10 (before the nullifier PDAs of step 11).
fn before_step11(e: rp::PoolError) -> bool {
    use rp::PoolError as E;
    matches!(
        e,
        E::ReservedFlags
            | E::AdapterHashMismatch
            | E::BothPublicAmounts
            | E::ForbiddenAlias
            | E::RecipientNotSigner
            | E::NonCanonicalInput
            | E::DuplicateNullifier
            | E::BadCommitments
            | E::UnknownRoot
            | E::InvalidProof
    )
}

impl Model {
    /// Substitutes for `pool_state`, `root_history` and `pool_vault` (writable
    /// metas; never a program or reserved account, which the runtime would
    /// demote to read-only).
    fn pool_sub(&self, arg: u8) -> Address {
        match arg % 9 {
            0 => key(seed::WALLET),
            1 => pl::pool_state(),
            2 => root_history(),
            3 => pl::pool_vault(),
            4 => self.swaps[self.slots[0]].terms.vault(),
            5 => key(OUTSIDER),
            6 => non_canonical_vault(),
            7 => key(FRESH),
            // A pool-owned zero-data account at another address once `pre_1` is
            // spent (always in the prefixed configuration).
            _ => pl::nf_pda(pl::proof(PREFIX[0]).nf0()),
        }
    }

    /// Applies fault `f` to `ix`; returns a label suffix.
    fn apply_fault(&self, ix: &mut Instruction, f: Fault, sh: &Shape, loser: Option<Address>) -> String {
        let a = f.arg as usize;
        let mut set = |i: usize, addr: Address, what: &str| -> String {
            ix.accounts[i].pubkey = addr;
            format!(" [{what} #{i} = {addr}]")
        };
        match fault_kind(f) {
            fk::READ_ONLY if !sh.ro.is_empty() => {
                let i = sh.ro[a % sh.ro.len()];
                ix.accounts[i].is_writable = false;
                format!(" [read-only #{i}]")
            }
            fk::PLUS_ONE => {
                ix.accounts.push(AccountMeta::new_readonly(key(seed::WALLET), false));
                " [+1 account]".into()
            }
            fk::MINUS_ONE => {
                ix.accounts.pop();
                " [-1 account]".into()
            }
            fk::SYSTEM => sh.system.map(|i| set(i, system_sub(f.arg), "system")).unwrap_or_default(),
            fk::UNSIGNED if !sh.unsign.is_empty() => {
                let i = sh.unsign[a % sh.unsign.len()];
                ix.accounts[i].is_signer = false;
                format!(" [unsigned #{i}]")
            }
            fk::WRONG_SIGNER if !sh.auth.is_empty() => {
                let i = sh.auth[(a & 1) % sh.auth.len()];
                let who = match loser {
                    Some(l) if a & 1 == 1 => l,
                    _ => key(ACTORS[(a >> 1) % ACTORS.len()]),
                };
                set(i, who, "authority")
            }
            fk::VAULT => {
                sh.vault.map(|i| set(i, self.swaps[self.swap_idx(f.arg)].terms.vault(), "vault")).unwrap_or_default()
            }
            fk::POOL_PROGRAM => sh.pool_program.map(|i| set(i, program_sub(f.arg), "pool program")).unwrap_or_default(),
            k @ (fk::POOL_STATE | fk::ROOT_HISTORY | fk::POOL_VAULT) => match sh.pool {
                Some(pos) => {
                    let (i, what) = match k {
                        fk::POOL_STATE => (pos[0], "pool_state"),
                        fk::ROOT_HISTORY => (pos[1], "root_history"),
                        _ => (pos[2], "pool_vault"),
                    };
                    set(i, self.pool_sub(f.arg), what)
                }
                None => String::new(),
            },
            fk::DATA_LEN if sh.data_len => {
                match a % 4 {
                    0 => ix.data.extend_from_slice(&[0xa5; 32]),
                    1 => {
                        ix.data.pop();
                    }
                    2 => ix.data.push(0),
                    _ => ix.data.truncate(1),
                }
                format!(" [data length {}]", ix.data.len())
            }
            _ => String::new(),
        }
    }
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

const WARPS: [i64; 22] = [
    1, 59, 60, 61, 599, 600, 601, 1_199, 1_200, 1_800, 3_600, 7_199, 7_200, 7_201, 7_856, 10_801, 2_592_000, 7_776_000,
    0, 86_399, 86_400, 86_401,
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
            Action::Warp { .. }
            | Action::SameSlot
            | Action::Donate { .. }
            | Action::Define { .. }
            | Action::Batch2 { .. } => None,
            Action::Initialize { payer, fault } => Some(self.plan_initialize(signer_menu(*payer), *fault)),
            Action::Transact { .. } => Some(self.plan_transact(a)),
            Action::Open { slot, payer, fault } => {
                Some(self.plan_open(self.swap_idx(*slot), signer_menu(*payer), true, *fault))
            }
            Action::Create { slot, payer, fault } => {
                Some(self.plan_open(self.swap_idx(*slot), signer_menu(*payer), false, *fault))
            }
            Action::Fund { slot, proof, fee_recipient, variant, payer, fault } => Some(self.plan_fund(
                self.swap_idx(*slot),
                *proof,
                *fee_recipient,
                *variant,
                signer_menu(*payer),
                *fault,
            )),
            Action::SetReady { slot, fault } => Some(self.plan_set_ready(self.swap_idx(*slot), *fault)),
            Action::Claim { slot, scalar, raw, fault } => {
                Some(self.plan_reveal(self.swap_idx(*slot), true, scalar_menu(*scalar, raw), *fault))
            }
            Action::Refund { slot, scalar, raw, fault } => {
                Some(self.plan_reveal(self.swap_idx(*slot), false, scalar_menu(*scalar, raw), *fault))
            }
            Action::Punish { slot, fault } => Some(self.plan_simple(self.swap_idx(*slot), true, *fault)),
            Action::Cancel { slot, fault } => Some(self.plan_simple(self.swap_idx(*slot), false, *fault)),
            Action::SettlePublic { slot, dest, fee_payer, dfr_writable, fault } => Some(self.plan_settle_public(
                self.swap_idx(*slot),
                *dest,
                signer_menu(*fee_payer),
                dfr_writable & 1 == 1,
                *fault,
            )),
            Action::SettleToPool { slot, proof, fee_payer, fee_recipient, dfr_writable, variant, fault } => {
                Some(self.plan_settle_to_pool(
                    self.swap_idx(*slot),
                    *proof,
                    signer_menu(*fee_payer),
                    *fee_recipient,
                    dfr_writable & 1 == 1,
                    *variant,
                    *fault,
                ))
            }
            Action::CloseSettled { slot, signers, malformed, fault } => {
                Some(self.plan_close_settled(self.swap_idx(*slot), *signers, *malformed, *fault))
            }
            Action::CloseUnfunded { slot, dest, fault } => {
                Some(self.plan_close_unfunded(self.swap_idx(*slot), *dest, *fault))
            }
        }
    }

    fn plan_initialize(&self, payer: Address, fault: Fault) -> Plan {
        use codes::pool as c;
        let mut ix = pl::init_ix(&payer, &root_history());
        let mut label = format!("initialize payer {payer}");
        label += &self.apply_fault(&mut ix, fault, &INITIALIZE, None);
        // initialize.rs: count, payer signer, writability, System program, PDAs,
        // AlreadyInitialized, then the RootHistory rules (any other account fails them).
        let ext = 'ext: {
            if bad_count(&ix, 5) {
                break 'ext Some(c::WRONG_ACCOUNT_COUNT);
            }
            if !self.sg(&ix, 0) {
                break 'ext Some(c::MISSING_SIGNATURE);
            }
            if (0..4).any(|i| self.not_writable(&ix, i)) {
                break 'ext Some(c::ACCOUNT_NOT_WRITABLE);
            }
            if at(&ix, 4) != SYSTEM {
                break 'ext Some(c::INVALID_SYSTEM_PROGRAM);
            }
            if at(&ix, 1) != pl::pool_state() {
                break 'ext Some(c::INVALID_POOL_STATE);
            }
            if at(&ix, 2) != pl::pool_vault() {
                break 'ext Some(c::INVALID_POOL_VAULT);
            }
            if self.pool.is_some() {
                break 'ext Some(c::ALREADY_INITIALIZED);
            }
            if at(&ix, 3) != root_history() {
                break 'ext Some(c::INVALID_ROOT_HISTORY);
            }
            None
        };
        if let Some(code) = ext {
            return Plan::fail(label, vec![ix], code);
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
        let mut ext: Vec<Address> = Vec::new();
        for a in [payer, depositor, recipient, fee_recipient] {
            if !nf.contains(&a) && !self.reg.iter().any(|(x, _)| *x == a) && !ext.contains(&a) {
                ext.push(a);
            }
        }
        let keys = rp::AccountKeys {
            payer: self.key_of(&payer, nf, &ext),
            depositor: self.key_of(&depositor, nf, &ext),
            recipient: self.key_of(&recipient, nf, &ext),
            fee_recipient: self.key_of(&fee_recipient, nf, &ext),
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
        let addr = |k: rp::Key| self.addr_of(k, nf, &ext);
        let crypto = Crypto { addr: &addr };
        let acct_rent = |a: &Address| -> u64 {
            match self.kind(a) {
                Kind::EscrowState(s) => match self.swaps[s].esc {
                    Some(e) if !e.closed => self.rent(if e.vault_settled { esc::SETTLED_LEN } else { esc::FULL_LEN }),
                    _ => self.rent0,
                },
                _ => self.rent0,
            }
        };
        let (rcpt_rent, fee_rent) = (acct_rent(&recipient), acct_rent(&fee_recipient));
        let r = pool.transact_with_payee_rent(
            &crypto,
            self.now,
            self.slot,
            input,
            &keys,
            rcpt_rent,
            fee_rent,
            &mut rp::Trace::default(),
        );
        let bals = std::mem::take(&mut pool.balances);
        if r.is_ok() {
            for (k, a) in &tracked {
                after.set_bal(a, *bals.get(k).unwrap_or(&0));
            }
        }
        (r, after)
    }

    /// `parnote-pool` account checks of `transact` before step 2, on the five
    /// pool accounts at `base` (top level: `0`; inside an escrow CPI: the pool
    /// tail): writability, then `pool_state`, `root_history`, `pool_vault`.
    fn pool_account_checks(&self, ix: &Instruction, base: usize) -> Option<u32> {
        use codes::pool as c;
        if (base..base + 5).any(|i| self.not_writable(ix, i)) {
            return Some(c::ACCOUNT_NOT_WRITABLE);
        }
        if at(ix, base) != pl::pool_state() || self.pool.is_none() {
            return Some(c::INVALID_POOL_STATE);
        }
        if at(ix, base + 1) != root_history() {
            return Some(c::INVALID_ROOT_HISTORY);
        }
        if at(ix, base + 2) != pl::pool_vault() {
            return Some(c::INVALID_POOL_VAULT);
        }
        None
    }

    /// The pool verdict once its account checks passed: a reference error of
    /// steps 2 to 10 first, then a substituted nullifier PDA (step 11), then
    /// the remaining reference result.
    fn pool_verdict(
        r: &Result<(u64, [u8; 32]), rp::PoolError>,
        nf: &[Address; 2],
        canon: &[Address; 2],
    ) -> Option<u32> {
        match r {
            Err(e) if before_step11(*e) => Some(pool_code(*e)),
            _ if nf != canon && !injected(11) => Some(codes::pool::NULLIFIER_PDA_MISMATCH),
            Err(e) => Some(pool_code(*e)),
            Ok(_) => None,
        }
    }

    fn plan_transact(&self, a: &Action) -> Plan {
        let Action::Transact { proof, payer, depositor, recipient, fee_recipient, signers, mutation, p1, p2, fault } =
            a
        else {
            unreachable!()
        };
        let pidx = *proof as usize % proof_list().len();
        let p = proof_list()[pidx];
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
            7 => {
                // `+ r` on each of root, nf_0, nf_1, cm_0, cm_1.
                let at = [129, 161, 193, 225, 257][(p1 % 5) as usize];
                let x: [u8; 32] = d[at..at + 32].try_into().unwrap();
                d[at..at + 32].copy_from_slice(&pl::add_r(&x));
                label += &format!(" +r@{at}");
            }
            14 => {
                // root = root + r, 0, R_BN254 or 0xff..ff.
                let x: [u8; 32] = d[129..161].try_into().unwrap();
                let (v, what) = match p1 % 4 {
                    0 => (pl::add_r(&x), "root+r"),
                    1 => ([0u8; 32], "zero"),
                    2 => (pl::R_BN254, "R_BN254"),
                    _ => ([0xff; 32], "0xff..ff"),
                };
                d[129..161].copy_from_slice(&v);
                label += &format!(" root={what}");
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
        let nf_vals: [[u8; 32]; 2] = if valid_len {
            [d[161..193].try_into().unwrap(), d[193..225].try_into().unwrap()]
        } else {
            [*p.nf0(), *p.nf1()]
        };
        let canon = [pl::nf_pda(&nf_vals[0]), pl::nf_pda(&nf_vals[1])];
        let nf = nf_accounts(*fault, &nf_vals, proof_list()[(pidx + 1) % proof_list().len()]);
        // Menu entries 11 and 12 are the instruction's nullifier accounts #3 and #4.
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
        let mut ix = pl::transact_raw(d.clone(), &root_history(), nf[0], nf[1], &k);
        ix.accounts[5].is_signer = is_actor(&payer);
        label += &self.apply_fault(&mut ix, *fault, &TRANSACT, None);
        if nf != canon {
            label += &format!(" [nf accounts {} {}]", nf[0], nf[1]);
        }
        let (payer_signs, depositor_signs, recipient_signs) =
            (self.signs(&ix, &payer), self.signs(&ix, &depositor), self.signs(&ix, &recipient));
        label += &format!(
            " payer {payer} dep {depositor}{} rcpt {recipient}{} fee {fee_recipient}",
            if depositor_signs { "(s)" } else { "" },
            if recipient_signs { "(s)" } else { "" }
        );
        // transact.rs: data length, account count, System program, then the pool accounts.
        let ext = 'ext: {
            if !valid_len {
                break 'ext Some(codes::pool::INVALID_INSTRUCTION_DATA);
            }
            if bad_count(&ix, 10) {
                break 'ext Some(codes::pool::WRONG_ACCOUNT_COUNT);
            }
            if at(&ix, 9) != SYSTEM {
                break 'ext Some(codes::pool::INVALID_SYSTEM_PROGRAM);
            }
            self.pool_account_checks(&ix, 0)
        };
        let not_writable = |x: &Address| !injected(12) && !self.writable(&ix, x);
        let input = (ext.is_none()).then(|| ref_input(&d));
        let verdict = match (&ext, &input) {
            (Some(code), _) => Err(*code),
            (None, Some(input)) => {
                let (r, after) =
                    self.ref_transact(input, &nf, payer, depositor, recipient, recipient_signs, fee_recipient);
                use rp::PoolError as E;
                match r {
                    Err(e @ (E::ReservedFlags | E::AdapterHashMismatch | E::BothPublicAmounts | E::ForbiddenAlias)) => {
                        Err(pool_code(e))
                    }
                    // [ext] writability of every account whose balance can change (step 3).
                    _ if not_writable(&payer)
                        || (input.public_in > 0 && not_writable(&depositor))
                        || (input.public_out > 0 && not_writable(&recipient))
                        || (input.fee > 0 && not_writable(&fee_recipient)) =>
                    {
                        Err(codes::pool::ACCOUNT_NOT_WRITABLE)
                    }
                    _ if !payer_signs || (input.public_in > 0 && !depositor_signs) => {
                        Err(codes::pool::MISSING_SIGNATURE)
                    }
                    _ => match Model::pool_verdict(&r, &nf, &canon) {
                        Some(code) => Err(code),
                        None => Ok((r.expect("pool verdict"), after)),
                    },
                }
            }
            (None, None) => unreachable!(),
        };
        match verdict {
            Err(code) => Plan::fail(label, vec![ix], code),
            Ok((ret, after)) => {
                let mut plan = Plan::ok(label, vec![ix], self, after);
                plan.ret = Some(ret);
                plan
            }
        }
    }

    fn plan_open(&self, s: usize, payer: Address, public: bool, fault: Fault) -> Plan {
        use codes::escrow as c;
        let sw = &self.swaps[s];
        let t = &sw.terms;
        let mut ix = if public { esc::open_public(&payer, t) } else { esc::create(&payer, t) };
        let mut label = format!("{} swap#{s} payer {payer}", if public { "open_swap_public" } else { "create_swap" });
        label += &self.apply_fault(&mut ix, fault, if public { &OPEN } else { &CREATE }, None);
        // open.rs: count, payer signer and writable, state writable, System
        // program, state existence, then (public) the vault.
        let n = if public { 4 } else { 3 };
        let ext = 'ext: {
            if bad_count(&ix, n) {
                break 'ext Some(c::WRONG_ACCOUNT_COUNT);
            }
            if !self.sg(&ix, 0) {
                break 'ext Some(c::MISSING_SIGNATURE);
            }
            if self.not_writable(&ix, 0) || self.not_writable(&ix, 1) {
                break 'ext Some(c::ACCOUNT_NOT_WRITABLE);
            }
            if at(&ix, n - 1) != SYSTEM {
                break 'ext Some(c::INVALID_SYSTEM_PROGRAM);
            }
            if sw.live() {
                if !public {
                    break 'ext Some(c::STATE_ALREADY_EXISTS);
                }
                let e = sw.esc.expect("live swap has escrow");
                if e.vault_settled || e.status != re::Status::Unfunded {
                    break 'ext Some(c::STATE_ALREADY_EXISTS);
                }
                if self.now >= t.t0 {
                    break 'ext Some(c::WINDOW_CLOSED);
                }
            }
            if public {
                if at(&ix, 2) != t.vault() && !injected(10) {
                    break 'ext Some(c::INVALID_ESCROW_VAULT);
                }
                if self.not_writable(&ix, 2) {
                    break 'ext Some(c::ACCOUNT_NOT_WRITABLE);
                }
            }
            None
        };
        if let Some(code) = ext {
            return Plan::fail(label, vec![ix], code);
        }
        let mut roles = Roles::new();
        roles.fixed(re::Acct::Payer, payer);
        roles.fixed(re::Acct::State, t.state());
        roles.fixed(re::Acct::Vault, t.vault());
        let before = roles.ledger(self);
        let mut l = before;
        let (bps, rent400) = (self.build.bps(), self.rent(esc::FULL_LEN));
        let r = if sw.live() {
            let mut e = sw.esc.expect("live unfunded swap");
            e.fund_unfunded_public(self.now, rent400, &mut l).map(|_| e)
        } else if public {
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

    /// `check_vault`: the canonical vault of this swap, then writable.
    fn vault_check(&self, ix: &Instruction, i: usize, t: &Terms) -> Option<u32> {
        if at(ix, i) != t.vault() && !injected(10) {
            return Some(codes::escrow::INVALID_ESCROW_VAULT);
        }
        if self.not_writable(ix, i) {
            return Some(codes::escrow::ACCOUNT_NOT_WRITABLE);
        }
        None
    }

    /// `require_auth`: the stored key, then its signature.
    fn auth_check(&self, ix: &Instruction, i: usize, key: &Address, unsigned_ok: bool) -> Option<u32> {
        if at(ix, i) != *key {
            return Some(codes::escrow::WRONG_AUTHORITY);
        }
        if !self.sg(ix, i) && !unsigned_ok {
            return Some(codes::escrow::MISSING_SIGNATURE);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_fund(&self, s: usize, proof: u8, fee_sel: u8, variant: u8, payer: Address, fault: Fault) -> Plan {
        use codes::escrow as c;
        let t = &self.swaps[s].terms;
        let pidx = proof as usize % proof_list().len();
        let p = proof_list()[pidx];
        let canon = [p.nf_pdas().0, p.nf_pdas().1];
        let nf = nf_accounts(fault, &[*p.nf0(), *p.nf1()], proof_list()[(pidx + 1) % proof_list().len()]);
        let fee_recipient = key_menu(self, fee_sel, &nf);
        let caller_flags = match variant % 4 {
            0 | 1 => p.flags & !0x02,
            2 => p.flags | 0x02,
            _ => p.flags | 0x04,
        };
        let mut tail = esc::pool_tail(p, &root_history(), &fee_recipient);
        tail[3].pubkey = nf[0];
        tail[4].pubkey = nf[1];
        let mut ix = esc::fund_raw(t, &payer, p.fields(caller_flags), tail);
        let mut label = format!(
            "fund_swap_from_pool swap#{s} {} payer {payer} flags {caller_flags:#x} fee_recipient {fee_recipient}",
            p.name
        );
        label += &self.apply_fault(&mut ix, fault, &FUND, None);
        if nf != canon {
            label += &format!(" [nf accounts {} {}]", nf[0], nf[1]);
        }
        // fund.rs: data length, count, payer, state, System program, pool program,
        // state load, vault, reserved flags; then the pre-CPI checks.
        let ext = 'ext: {
            if ix.data.len() != 494 {
                break 'ext Err(c::INVALID_INSTRUCTION_DATA);
            }
            if bad_count(&ix, 11) {
                break 'ext Err(c::WRONG_ACCOUNT_COUNT);
            }
            if !self.sg(&ix, 0) {
                break 'ext Err(c::MISSING_SIGNATURE);
            }
            if self.not_writable(&ix, 0) || self.not_writable(&ix, 1) {
                break 'ext Err(c::ACCOUNT_NOT_WRITABLE);
            }
            if at(&ix, 3) != SYSTEM {
                break 'ext Err(c::INVALID_SYSTEM_PROGRAM);
            }
            if at(&ix, 4) != pool_id() {
                break 'ext Err(c::INVALID_POOL_PROGRAM);
            }
            let e = match self.loaded(s, c::WRONG_STATUS) {
                Ok(e) => *e,
                Err(code) => break 'ext Err(code),
            };
            if let Some(code) = self.vault_check(&ix, 2, t) {
                break 'ext Err(code);
            }
            if caller_flags & !0x03 != 0 {
                break 'ext Err(c::INVALID_INSTRUCTION_DATA);
            }
            Ok(e)
        };
        let e = match ext {
            Ok(e) => e,
            Err(code) => return Plan::fail(label, vec![ix], code),
        };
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
            return Plan::fail(label, vec![ix], c::WITHDRAWAL_REJECTED);
        }
        // The CPI: flags | 0x02, adapter_data_hash = terms_hash, recipient = vault (signed).
        if let Some(code) = self.pool_account_checks(&ix, 5) {
            return Plan::fail(label, vec![ix], code);
        }
        let mut d = vec![0x01];
        d.extend(p.fields(caller_flags | 0x02));
        d.extend_from_slice(&t.hash());
        let (r, mut after) = self.ref_transact(&ref_input(&d), &nf, payer, payer, t.vault(), true, fee_recipient);
        if let Some(code) = Model::pool_verdict(&r, &nf, &canon) {
            return Plan::fail(label, vec![ix], code);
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

    fn plan_set_ready(&self, s: usize, fault: Fault) -> Plan {
        use codes::escrow as c;
        let t = &self.swaps[s].terms;
        let mut ix = esc::set_ready(t);
        let mut label = format!("set_ready swap#{s}");
        label += &self.apply_fault(&mut ix, fault, &SET_READY, None);
        // transitions.rs: count, state writable, System program, load, Alice
        // (key, signature), Bob (key; writable when a stipend is paid), vault.
        let ext = 'ext: {
            if bad_count(&ix, 5) {
                break 'ext Err(c::WRONG_ACCOUNT_COUNT);
            }
            if self.not_writable(&ix, 0) {
                break 'ext Err(c::ACCOUNT_NOT_WRITABLE);
            }
            if at(&ix, 4) != SYSTEM {
                break 'ext Err(c::INVALID_SYSTEM_PROGRAM);
            }
            let e = match self.loaded(s, c::WRONG_STATUS) {
                Ok(e) => *e,
                Err(code) => break 'ext Err(code),
            };
            if let Some(code) = self.auth_check(&ix, 1, &t.alice, false) {
                break 'ext Err(code);
            }
            if at(&ix, 3) != t.bob {
                break 'ext Err(c::WRONG_AUTHORITY);
            }
            // `bob_claim_auth` must be writable only when a stipend is paid to it: it is
            // always a system-owned wallet here, never unpayable (executable or Sysvar-owned).
            if e.terms.claim_stipend > 0 && self.not_writable(&ix, 3) {
                break 'ext Err(c::ACCOUNT_NOT_WRITABLE);
            }
            if let Some(code) = self.vault_check(&ix, 2, t) {
                break 'ext Err(code);
            }
            Ok(e)
        };
        let e = match ext {
            Ok(e) => e,
            Err(code) => return Plan::fail(label, vec![ix], code),
        };
        let mut roles = Roles::new();
        roles.fixed(re::Acct::Vault, t.vault());
        roles.fixed(re::Acct::BobClaimAuth, t.bob);
        let before = roles.ledger(self);
        let mut l = before;
        let mut e2 = e;
        match e2.set_ready(self.now, self.rent0, false, &mut l) {
            Err(err) => Plan::fail(label, vec![ix], escrow_code(err)),
            Ok(_stipend) => {
                let mut after = self.clone();
                roles.apply(&mut after, &before, &l);
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    fn plan_reveal(&self, s: usize, claim: bool, scalar: [u8; 32], fault: Fault) -> Plan {
        use codes::escrow as c;
        let t = &self.swaps[s].terms;
        let mut ix = if claim { esc::claim(t, &scalar) } else { esc::refund(t, &scalar) };
        let mut label = format!(
            "{} swap#{s} s={}..",
            if claim { "claim" } else { "refund" },
            parnote_litesvm_tests::to_hex(&scalar[..4])
        );
        label += &self.apply_fault(&mut ix, fault, &REVEAL, None);
        let auth = if claim { t.bob } else { t.alice };
        let ext = 'ext: {
            if bad_count(&ix, 2) {
                break 'ext Err(c::WRONG_ACCOUNT_COUNT);
            }
            if self.not_writable(&ix, 0) {
                break 'ext Err(c::ACCOUNT_NOT_WRITABLE);
            }
            let e = match self.loaded(s, c::WRONG_STATUS) {
                Ok(e) => *e,
                Err(code) => break 'ext Err(code),
            };
            if let Some(code) = self.auth_check(&ix, 1, &auth, false) {
                break 'ext Err(code);
            }
            Ok(e)
        };
        let mut e2 = match ext {
            Ok(e) => e,
            Err(code) => return Plan::fail(label, vec![ix], code),
        };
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

    fn plan_simple(&self, s: usize, punish: bool, fault: Fault) -> Plan {
        use codes::escrow as c;
        let t = &self.swaps[s].terms;
        let mut ix = if punish { esc::punish(t) } else { esc::cancel(t) };
        let mut label = format!("{} swap#{s}", if punish { "punish" } else { "cancel_mutual" });
        label += &self.apply_fault(&mut ix, fault, if punish { &REVEAL } else { &CANCEL }, None);
        let ext = 'ext: {
            if bad_count(&ix, if punish { 2 } else { 3 }) {
                break 'ext Err(c::WRONG_ACCOUNT_COUNT);
            }
            if self.not_writable(&ix, 0) {
                break 'ext Err(c::ACCOUNT_NOT_WRITABLE);
            }
            let e = match self.loaded(s, c::WRONG_STATUS) {
                Ok(e) => *e,
                Err(code) => break 'ext Err(code),
            };
            let auths: &[(usize, Address)] = if punish { &[(1, t.bob)] } else { &[(1, t.alice), (2, t.bob)] };
            for (i, k) in auths {
                if let Some(code) = self.auth_check(&ix, *i, k, false) {
                    break 'ext Err(code);
                }
            }
            Ok(e)
        };
        let mut e2 = match ext {
            Ok(e) => e,
            Err(code) => return Plan::fail(label, vec![ix], code),
        };
        let r = if punish { e2.punish(self.now, self.slot, self.last_restart_slot) } else { e2.cancel_mutual() };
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

    /// The other party of [`Model::winner`].
    fn loser(&self, s: usize) -> Address {
        let t = &self.swaps[s].terms;
        if self.winner(s) == t.bob { t.alice } else { t.bob }
    }

    fn dfr_meta(&self, writable: bool) -> AccountMeta {
        let d = self.build.deployer_fee_recipient();
        if writable { AccountMeta::new(d, false) } else { AccountMeta::new_readonly(d, false) }
    }

    /// `load_for_settlement`: state writable, `fee_payer` (signature,
    /// writable), System program, `deployer_fee_recipient`, state load, winner
    /// auth (key, signature), vault. `dfr`, `fee_payer`, `system` are positions.
    fn settle_ext(&self, ix: &Instruction, s: usize, fee_payer: usize, system: usize) -> Result<REscrow, u32> {
        use codes::escrow as c;
        let t = &self.swaps[s].terms;
        if self.not_writable(ix, 0) {
            return Err(c::ACCOUNT_NOT_WRITABLE);
        }
        if !self.sg(ix, fee_payer) {
            return Err(c::MISSING_SIGNATURE);
        }
        if self.not_writable(ix, fee_payer) {
            return Err(c::ACCOUNT_NOT_WRITABLE);
        }
        if at(ix, system) != SYSTEM {
            return Err(c::INVALID_SYSTEM_PROGRAM);
        }
        let e = *self.loaded(s, c::ALREADY_SETTLED)?;
        if !e.status.is_terminal() {
            return Err(c::WRONG_STATUS);
        }
        if let Some(code) = self.auth_check(ix, 1, &self.winner(s), injected(9)) {
            return Err(code);
        }
        if let Some(code) = self.vault_check(ix, 2, t) {
            return Err(code);
        }
        Ok(e)
    }

    fn settle_accounts(&self, fee_payer: Address, dfr_writable: bool, roles: &mut Roles) -> re::SettleAccounts {
        let fp = roles.param(fee_payer);
        // `DEPLOYER_FEE_RECIPIENT` is the System program (executable, hence unpayable) exactly
        // at 0 bps, and otherwise the system-owned test recipient; it is never an escrow
        // PDA (any other account in its slot fails `WrongDeployerFeeRecipient` first).
        re::SettleAccounts {
            fee_payer: fp,
            deployer_fee_recipient_is_escrow_pda: false,
            deployer_fee_recipient_writable: dfr_writable && self.build.bps() > 0,
            deployer_fee_recipient_unpayable: self.build.bps() == 0,
        }
    }

    fn plan_settle_public(&self, s: usize, dest_sel: u8, fee_payer: Address, dfr_writable: bool, fault: Fault) -> Plan {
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
        let mut ix = esc::settle_public(t, &winner, &dest, &fee_payer, self.dfr_meta(dfr_writable));
        let mut label = format!("settle_public swap#{s} dest {dest} fee_payer {fee_payer}");
        label += &self.apply_fault(&mut ix, fault, &SETTLE_PUBLIC, Some(self.loser(s)));
        let dfr_writable = self.writable(&ix, &self.build.deployer_fee_recipient());
        label += &format!(" dfr_w {dfr_writable}");
        let ext =
            if bad_count(&ix, 7) { Err(codes::escrow::WRONG_ACCOUNT_COUNT) } else { self.settle_ext(&ix, s, 5, 6) };
        let e = match ext {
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
            // settle.rs: the destination's writability is checked after settle_check.
            Ok(()) if self.not_writable(&ix, 3) => Plan::fail(label, vec![ix], codes::escrow::ACCOUNT_NOT_WRITABLE),
            Ok(()) => {
                let mut after = self.clone();
                roles.apply(&mut after, &before, &l);
                if injected(4) {
                    let v = after.bal(&fee_payer) + 1;
                    after.set_bal(&fee_payer, v);
                }
                after.swaps[s].esc = Some(e2);
                Plan::ok(label, vec![ix], self, after)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_settle_to_pool(
        &self,
        s: usize,
        proof: u8,
        fee_payer: Address,
        fee_sel: u8,
        dfr_writable: bool,
        variant: u8,
        fault: Fault,
    ) -> Plan {
        use codes::escrow as c;
        let t = &self.swaps[s].terms;
        let pidx = proof as usize % proof_list().len();
        let p = proof_list()[pidx];
        let canon = [p.nf_pdas().0, p.nf_pdas().1];
        let nf = nf_accounts(fault, &[*p.nf0(), *p.nf1()], proof_list()[(pidx + 1) % proof_list().len()]);
        let fee_recipient = key_menu(self, fee_sel, &nf);
        let flags = match variant % 4 {
            0 | 1 => p.flags,
            2 => p.flags | 0x02,
            _ => p.flags | 0x08,
        };
        let winner = self.winner(s);
        let mut tail = esc::pool_tail(p, &root_history(), &fee_recipient);
        tail[3].pubkey = nf[0];
        tail[4].pubkey = nf[1];
        let mut ix =
            esc::settle_to_pool_raw(t, &winner, &fee_payer, self.dfr_meta(dfr_writable), p.fields(flags), tail);
        let mut label = format!(
            "settle_to_pool swap#{s} {} flags {flags:#x} fee_payer {fee_payer} fee_recipient {fee_recipient}",
            p.name
        );
        label += &self.apply_fault(&mut ix, fault, &SETTLE_TO_POOL, Some(self.loser(s)));
        if nf != canon {
            label += &format!(" [nf accounts {} {}]", nf[0], nf[1]);
        }
        let dfr_writable = self.writable(&ix, &self.build.deployer_fee_recipient());
        label += &format!(" dfr_w {dfr_writable}");
        // settle.rs: data length, count, load_for_settlement, pool program, reserved flags.
        let ext = 'ext: {
            if ix.data.len() != 494 {
                break 'ext Err(c::INVALID_INSTRUCTION_DATA);
            }
            if bad_count(&ix, 13) {
                break 'ext Err(c::WRONG_ACCOUNT_COUNT);
            }
            let e = match self.settle_ext(&ix, s, 4, 5) {
                Ok(e) => e,
                Err(code) => break 'ext Err(code),
            };
            if at(&ix, 6) != pool_id() {
                break 'ext Err(c::INVALID_POOL_PROGRAM);
            }
            if flags & !0x03 != 0 {
                break 'ext Err(c::INVALID_INSTRUCTION_DATA);
            }
            Ok(e)
        };
        let e = match ext {
            Ok(e) => e,
            Err(code) => return Plan::fail(label, vec![ix], code),
        };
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
            return Plan::fail(label, vec![ix], c::DEPOSIT_REJECTED);
        }
        // The CPI: payer = fee_payer, depositor = vault (signed), recipient = fee_payer.
        if let Some(code) = self.pool_account_checks(&ix, 7) {
            return Plan::fail(label, vec![ix], code);
        }
        let mut d = vec![0x01];
        d.extend(p.fields(flags));
        let (r, mut after) =
            self.ref_transact(&ref_input(&d), &nf, fee_payer, t.vault(), fee_payer, false, fee_recipient);
        if let Some(code) = Model::pool_verdict(&r, &nf, &canon) {
            return Plan::fail(label, vec![ix], code);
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

    fn plan_close_settled(&self, s: usize, signers: u8, malformed: u8, fault: Fault) -> Plan {
        use codes::escrow as c;
        let t = &self.swaps[s].terms;
        let mut ix = esc::close_settled(t, signers & 3 == 3);
        if signers & 3 == 1 {
            ix.accounts[1].is_signer = true;
        }
        let mut label = format!("close_settled_state swap#{s} signers {} malformed {}", signers & 3, malformed % 8);
        match malformed % 8 {
            5 => {
                ix.data.push(0);
                return Plan::fail(label, vec![ix], c::INVALID_INSTRUCTION_DATA);
            }
            6 => {
                ix.accounts.push(AccountMeta::new_readonly(SYSTEM, false));
                return Plan::fail(label, vec![ix], c::WRONG_ACCOUNT_COUNT);
            }
            7 => {
                ix.accounts.pop();
                return Plan::fail(label, vec![ix], c::WRONG_ACCOUNT_COUNT);
            }
            _ => {}
        }
        label += &self.apply_fault(&mut ix, fault, &CLOSE_SETTLED, None);
        // close.rs: count, state writable, load (settled layout), Alice (key,
        // writable), Bob (key), then close_check with both signatures.
        let ext = 'ext: {
            if bad_count(&ix, 3) {
                break 'ext Err(c::WRONG_ACCOUNT_COUNT);
            }
            if self.not_writable(&ix, 0) {
                break 'ext Err(c::ACCOUNT_NOT_WRITABLE);
            }
            let e = match &self.swaps[s].esc {
                Some(e) if !e.closed => *e,
                _ => break 'ext Err(c::INVALID_ESCROW_STATE),
            };
            if !e.vault_settled {
                break 'ext Err(c::NOT_SETTLED);
            }
            if at(&ix, 1) != t.alice {
                break 'ext Err(c::WRONG_AUTHORITY);
            }
            if self.not_writable(&ix, 1) {
                break 'ext Err(c::ACCOUNT_NOT_WRITABLE);
            }
            if at(&ix, 2) != t.bob {
                break 'ext Err(c::WRONG_AUTHORITY);
            }
            Ok(e)
        };
        let e = match ext {
            Ok(e) => e,
            Err(code) => return Plan::fail(label, vec![ix], code),
        };
        let cosigned = self.sg(&ix, 1) && self.sg(&ix, 2);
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

    fn plan_close_unfunded(&self, s: usize, dest_sel: u8, fault: Fault) -> Plan {
        use codes::escrow as c;
        let t = &self.swaps[s].terms;
        let dest = if dest_sel % 4 == 3 { t.bob } else { t.alice };
        let mut ix = esc::close_unfunded(t, &dest);
        let mut label = format!("close_unfunded swap#{s} dest {dest}");
        label += &self.apply_fault(&mut ix, fault, &CLOSE_UNFUNDED, None);
        // close.rs: count, state writable, System program, load, destination
        // (key, writable), vault.
        let ext = 'ext: {
            if bad_count(&ix, 4) {
                break 'ext Err(c::WRONG_ACCOUNT_COUNT);
            }
            if self.not_writable(&ix, 0) {
                break 'ext Err(c::ACCOUNT_NOT_WRITABLE);
            }
            if at(&ix, 3) != SYSTEM {
                break 'ext Err(c::INVALID_SYSTEM_PROGRAM);
            }
            let e = match self.loaded(s, c::WRONG_STATUS) {
                Ok(e) => *e,
                Err(code) => break 'ext Err(code),
            };
            if at(&ix, 2) != t.alice {
                break 'ext Err(c::WRONG_AUTHORITY);
            }
            if self.not_writable(&ix, 2) {
                break 'ext Err(c::ACCOUNT_NOT_WRITABLE);
            }
            if let Some(code) = self.vault_check(&ix, 1, t) {
                break 'ext Err(code);
            }
            Ok(e)
        };
        let e = match ext {
            Ok(e) => e,
            Err(code) => return Plan::fail(label, vec![ix], code),
        };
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
    t.t2 = NOW0 + 1_800 + 3_600 + 1_800 + esc::MIN_REFUND_WINDOW + 600;
    // Opaque integrator_id: zero for template 0, a distinct non-zero value otherwise.
    t.integrator = (n as u32).wrapping_mul(0x9e37_79b9);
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
        extra: Vec::new(),
        last_restart_slot: 0,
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
        let e = Engine { svm: env.svm, model, trace: Vec::new(), cfg: Config { build: 0, fresh: true, restart: 0 } };
        e.check("snapshot");
        e
    }

    /// The canonical prefix, run through the engine itself (every step checked).
    fn new_prefixed(build: FeeBuild) -> Engine {
        let mut e = Engine::new_fresh(build);
        e.step(&Action::Initialize { payer: 0, fault: Fault::NONE });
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
                fault: Fault::NONE,
            });
            assert_eq!(e.model.pool.as_ref().unwrap().next_leaf_index, 2 * (j as u64 + 1), "prefix: {name}");
        }
        e.trace.clear();
        e
    }

    /// Applies a [`Config::restart`] regime to a fresh snapshot copy: regimes
    /// `1..=3` first move the slot past `RESTART_PUNISH_GRACE_SLOTS` so every
    /// `last_restart_slot` below is non-zero and reachable.
    fn apply_restart(&mut self, regime: u8) {
        let (slot, lrs) = restart_regime(regime, self.model.slot);
        self.model.slot = slot;
        self.model.last_restart_slot = lrs;
        self.svm.set_sysvar(&LastRestartSlot { last_restart_slot: lrs });
        self.sync_clock();
    }

    fn sync_clock(&mut self) {
        let mut c = self.svm.get_sysvar::<Clock>();
        c.unix_timestamp = self.model.now;
        c.slot = self.model.slot;
        self.svm.set_sysvar(&c);
    }

    /// Runs one action on both sides and checks parity.
    pub fn step(&mut self, a: &Action) {
        match a {
            Action::Batch2 { first, second } if is_tx(first) && is_tx(second) => self.step_batch(first, second),
            Action::Batch2 { first, second } => {
                self.step(first);
                self.step(second);
            }
            _ if !is_tx(a) => {
                self.model.apply_local(&mut self.svm, a);
                self.sync_clock();
                self.trace.push(format!("{a:?}"));
                self.check(&format!("{a:?}"));
            }
            _ => {
                self.model.begin_tx();
                self.sync_clock();
                let plan = self.model.plan(a).expect("transaction action");
                self.run_plan(plan);
            }
        }
    }

    fn run_plan(&mut self, plan: Plan) {
        self.trace.push(format!("{} -> expect {:?} at {}", plan.label, plan.expect, plan.fail_ix));
        let r = self.send(&plan.ixs);
        self.compare_outcome(&plan, &r);
        if plan.expect == Expect::Ok || plan.keep_after_failure {
            let mut after = plan.after.expect("reference model after the transaction");
            after.extra.clear();
            self.model = after;
        }
        self.check(&plan.label);
    }

    /// Two instructions in one transaction: one slot, privileges merged across
    /// both instructions, the rent rule on the whole transaction, and an atomic
    /// rollback when either instruction fails. The instructions do not depend on
    /// the merged privileges, but the second may depend on the model after the
    /// first (for example the winner after a `claim`), so the plan iterates to a
    /// fixed point; without one (never observed) the pair runs as two steps.
    fn step_batch(&mut self, first: &Action, second: &Action) {
        let mut m = self.model.clone();
        m.begin_tx();
        let Some(plan) = m.plan_batch(first, second) else {
            self.trace.push("batch without a fixed point: two transactions".into());
            self.step(first);
            self.step(second);
            return;
        };
        self.model = m;
        self.sync_clock();
        self.run_plan(plan);
    }

    #[allow(clippy::result_large_err)] // litesvm's own result type
    fn send(&mut self, ixs: &[Instruction]) -> TransactionResult {
        let mut all = vec![cu_limit_ix(1_400_000)];
        all.extend_from_slice(ixs);
        let payer = kp(seed::GAS);
        debug_assert!(
            all.iter()
                .flat_map(|ix| ix.accounts.iter())
                .filter(|m| m.is_signer)
                .all(|m| keypair_of(&m.pubkey).is_some()),
            "harness: every signer is a test actor, so the transaction could be signed for real"
        );
        let msg = Message::new(&all, Some(&payer.pubkey()));
        // Signatures are not verified (`Opts::fuzz`); the signer flags come from
        // the message header, so an unsigned transaction with one default
        // signature per required signer behaves identically
        // (`unsigned_sends_match_signed_sends` in tests/replay.rs) and saves one
        // host Ed25519 signature per signer.
        let tx = if SIGNED_SENDS.with(|c| c.get()) {
            Transaction::new(&signers_for(&all, payer), msg, self.svm.latest_blockhash())
        } else {
            Transaction::new_unsigned(msg)
        };
        let r = self.svm.send_transaction(tx);
        SEND_LOG.with(|l| {
            if let Some(log) = l.borrow_mut().as_mut() {
                log.push(match &r {
                    Ok(m) => format!("ok cu={} ret={:?}", m.compute_units_consumed, m.return_data),
                    Err(f) => format!("err {:?} cu={}", f.err, f.meta.compute_units_consumed),
                });
            }
        });
        r
    }

    fn fail(&self, what: &str) -> ! {
        panic!(
            "ERROR: DIVERGENCE ({:?}, {}): {what}\n--- trace ({} steps) ---\n{}",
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
                TransactionError::InstructionError(i, InstructionError::Custom(c)) if *i == plan.fail_ix => {
                    Expect::Custom(*c)
                }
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

/// `true` for the actions that send a transaction.
fn is_tx(a: &Action) -> bool {
    !matches!(
        a,
        Action::Warp { .. } | Action::SameSlot | Action::Donate { .. } | Action::Define { .. } | Action::Batch2 { .. }
    )
}

fn metas(ixs: &[Instruction]) -> Vec<AccountMeta> {
    ixs.iter().flat_map(|ix| ix.accounts.iter().cloned()).collect()
}

impl Model {
    /// The plan of `[first, second]` in one transaction (see [`Engine::step_batch`]).
    fn plan_batch(&self, first: &Action, second: &Action) -> Option<Plan> {
        let p1 = self.plan(first).expect("transaction action");
        let mut ixs2 = p1.after.as_ref().unwrap_or(self).plan(second).expect("transaction action").ixs;
        for _ in 0..4 {
            let mut m0 = self.clone();
            m0.extra = metas(&ixs2);
            let p1 = m0.plan(first).expect("transaction action");
            let mut m1 = p1.after.clone().unwrap_or_else(|| self.clone());
            m1.extra = metas(&p1.ixs);
            let p2 = m1.plan(second).expect("transaction action");
            if p2.ixs != ixs2 {
                ixs2 = p2.ixs;
                continue;
            }
            let label = format!("batch [{} | {}]", p1.label, p2.label);
            let ixs = [p1.ixs, p2.ixs].concat();
            let fail = |code: u32, at: u8, after: Option<Model>| Plan {
                label: label.clone(),
                ixs: ixs.clone(),
                expect: Expect::Custom(code),
                keep_after_failure: after.is_some(),
                after,
                ret: None,
                fail_ix: at,
            };
            return Some(match (p1.expect, p2.expect) {
                (Expect::Custom(code), _) => fail(code, 1, None),
                // Atomic rollback: nothing of the first instruction survives (fault 14 keeps it).
                (_, Expect::Custom(code)) => fail(code, 2, if injected(14) { p1.after } else { None }),
                _ => {
                    let mut after = p2.after.expect("reference model after the batch");
                    after.extra.clear();
                    let mut plan = Plan::ok(label, ixs, self, after);
                    plan.ret = p2.ret;
                    plan
                }
            });
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Snapshots and the entry point.
// ---------------------------------------------------------------------------

thread_local! {
    static SNAPSHOTS: RefCell<BTreeMap<(FeeBuild, bool), Engine>> = const { RefCell::new(BTreeMap::new()) };
}

/// `(start slot, last_restart_slot)` of a [`Config::restart`] regime from the
/// snapshot slot: `0` keeps both (`last_restart_slot == 0`, no grace); `1`
/// restarts at the start slot (grace active for every reachable slot); `2`
/// puts the grace boundary `RESTART_GRACE_BOUNDARY_SLOTS` slots into the run
/// (grace active, then elapsed); `3` restarts long before the run (elapsed).
pub fn restart_regime(regime: u8, slot: u64) -> (u64, u64) {
    let grace = re::RESTART_PUNISH_GRACE_SLOTS;
    let base = slot + RESTART_SLOT_OFFSET;
    match regime & 3 {
        0 => (slot, 0),
        1 => (base, base),
        2 => (base, base + RESTART_GRACE_BOUNDARY_SLOTS - grace),
        _ => (base, base - grace - 10_000),
    }
}

/// Slot jump of the restart regimes (past `RESTART_PUNISH_GRACE_SLOTS`).
const RESTART_SLOT_OFFSET: u64 = 1_000_000;
/// Slots into the run at which regime `2` leaves the restart grace.
pub const RESTART_GRACE_BOUNDARY_SLOTS: u64 = 6;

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
        if cfg.restart != 0 {
            e.apply_restart(cfg.restart);
        }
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

/// Plans every transaction action of `data` against the snapshot model without
/// sending anything (the totality sweep of `tests/replay.rs`); model-only
/// actions are skipped. Returns the number of plans.
#[doc(hidden)]
pub fn plan_only(data: &[u8]) -> usize {
    let (cfg, acts) = input::decode(data);
    let mut m = snapshot(cfg).model;
    m.begin_tx();
    acts.iter().filter(|a| is_tx(a)).filter_map(|a| m.plan(a)).count()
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
