// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 2.3 bounded `AWS Kani` proof harnesses for `parnote-pool`
//! (`PROTOCOL_POOL.md` Section 15, obligations P-1 to P-9 and P-14).
//!
//! Compiled only under `cfg(kani)` (`cargo kani`); normal, `cargo test` and
//! `cargo-build-sbf` builds never see this module.
//!
//! # Method
//!
//! Every harness calls the production functions of [`crate::math`] and
//! [`crate::state`] on fully symbolic inputs. The runtime is reached only
//! through the three traits of [`crate::state`], which the harnesses implement
//! with models that over-approximate production behaviour:
//!
//! | Trait | Model | Why it is sound |
//! | :--- | :--- | :--- |
//! | [`PoolCrypto`] | `hash2`, `sync_step`, `verify_groth16`: any value; `ext_hash`: `Truncate248_MSB(any)` | production outputs are a subset; `ext_hash` is always a `Truncate248_MSB` image |
//! | [`NullifierAccounts`] | any `Spent` / `System { lamports }` state, or a derivation error | covers every account state step 11 can observe |
//! | [`LamportLedger`] | a balance per account key; aliased keys share one balance; every move is logged and conserves its two balances | the System `Transfer` and direct lamport moves of step 13 |
//!
//! Spec values (`R_BN254`, `100 SOL`, `7,776,000 s`, `4096`, `2^32`) are
//! written as literals or recomputed independently here, so a mutation of a
//! production constant cannot silently change an assertion.
//!
//! # Assumptions, stubs and bounds
//!
//! None of these harnesses calls `kani::assume`. Pre-states that the program
//! itself guarantees inductively (for example `next_leaf_index` even and
//! `<= 2^32`) are expressed as `if pre { assert!(post) }`, and the five pool
//! accounts #0 to #4 are fixed, distinct identities (the canonical PDAs and
//! the bound `RootHistory` checked by `check_pool_accounts` and
//! `NullifierAccounts::load`).
//!
//! Harnesses 1, 2, 4 and 6 stub `math::tvl_cap` with an arbitrary value
//! ([`stub_tvl_cap`], an over-approximation); the cap is proven by
//! `kani_tvl_ramp_unix_timestamp` and `tests/tvl_cap_exhaustive.rs`.
//! `RootHistory` is accessed at concrete offsets only ([`any_history`],
//! `kani_root_history_4096`). The Phase 2.3 report gives the measurements
//! behind both choices.

use core::cell::RefCell;

use parnote_cpi::{TransactView, hash::truncate248_msb};

use crate::{
    constants::{POOL_STATE_LEN, ROOT_HISTORY_ACCOUNT_LEN, TREE_DEPTH},
    crypto::ZEROS,
    error::PoolError,
    layout::{PoolStateAccount, RootHistory, root_history_mut},
    math::{
        check_commitments, is_canonical_fr, next_root_head, pack_amounts, solvency, tvl_cap, tvl_cap_allows,
        unpack_amounts,
    },
    state::{
        InitParams, LamportLedger, NfAccount, NullifierAccounts, Payee, PoolCrypto, Trace, TransactEnv, TransactKeys,
        TransactPlan, check_pool_state_header, commit_transact, execute_lamport_flows, initialize_state, push_root,
        validate_transact,
    },
};

// ---------------------------------------------------------------------------
// Independent specification values
// ---------------------------------------------------------------------------

/// `R_BN254` as four big-endian `u64` limbs (most significant first).
const R_LIMBS: [u64; 4] = [0x3064_4e72_e131_a029, 0xb850_45b6_8181_585d, 0x2833_e848_79b9_7091, 0x43e1_f593_f000_0001];
/// `100 SOL` in lamports.
const SPEC_TVL_START: u64 = 100_000_000_000;
/// `90.0` days in seconds.
const SPEC_RAMP_S: i128 = 7_776_000;
/// Tree capacity `2^32`.
const SPEC_CAPACITY: u64 = 4_294_967_296;
/// `RootHistory` length.
const SPEC_HISTORY_LEN: u32 = 4096;

fn be_limb(x: &[u8; 32], i: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&x[8 * i..8 * i + 8]);
    u64::from_be_bytes(b)
}

/// `u256_be(x) < R_BN254`, by limb comparison (independent of `math::is_canonical_fr`).
fn spec_lt_r(x: &[u8; 32]) -> bool {
    let l = [be_limb(x, 0), be_limb(x, 1), be_limb(x, 2), be_limb(x, 3)];
    if l[0] != R_LIMBS[0] {
        return l[0] < R_LIMBS[0];
    }
    if l[1] != R_LIMBS[1] {
        return l[1] < R_LIMBS[1];
    }
    if l[2] != R_LIMBS[2] {
        return l[2] < R_LIMBS[2];
    }
    l[3] < R_LIMBS[3]
}

// ---------------------------------------------------------------------------
// Models of the runtime traits
// ---------------------------------------------------------------------------

/// Stub of [`tvl_cap`] for the harnesses whose properties do not depend on
/// the cap value: any `u64`. The cap itself is proven by
/// `kani_tvl_ramp_unix_timestamp` and the exhaustive test `tests/tvl_cap_exhaustive.rs`.
///
/// Every call returns an independent value, so this over-approximates the
/// production cap (which is one fixed function of `now - deploy_ts`) and
/// removes the 128-bit division from these proofs; CBMC does not finish
/// reasoning about that division in reasonable time (Phase 2.3 report).
fn stub_tvl_cap(_deploy_ts: i64, _now_ts: i64) -> u64 {
    kani::any()
}

/// Over-approximating crypto oracle.
struct ModelCrypto;

impl PoolCrypto for ModelCrypto {
    fn hash2(&self, _left: &[u8; 32], _right: &[u8; 32]) -> Result<[u8; 32], PoolError> {
        if kani::any() { Ok(kani::any()) } else { Err(PoolError::HashFailed) }
    }
    fn zeros(&self) -> &[[u8; 32]; TREE_DEPTH + 1] {
        &ZEROS
    }
    fn ext_hash(&self, _input: &TransactView<'_>, _keys: &TransactKeys<'_>) -> [u8; 32] {
        // Production: Truncate248_MSB(SHA256(preimage)); every such value is a
        // Truncate248_MSB image, and every image is reachable here.
        truncate248_msb(&kani::any())
    }
    fn verify_groth16(&self, _proof: &[u8; 128], publics: &[[u8; 32]; 7]) -> bool {
        // P-1: the pairing (and the G1 multiplication that aliases `x` and
        // `x + r`) is never reached with a non-canonical public input.
        for x in publics {
            assert!(spec_lt_r(x), "Groth16 reached with a public input >= r");
        }
        kani::any()
    }
    fn sync_step(&self, _acc: &[u8; 32], _inserted: u8, _input: &TransactView<'_>) -> [u8; 32] {
        kani::any()
    }
}

/// Step 11 model: any observable state of the two nullifier accounts.
struct ModelNullifiers {
    states: [NfAccount; 2],
    derivation_fails: bool,
    called: bool,
}

impl ModelNullifiers {
    /// `System { lamports }` with the given balances, or `Spent`, chosen symbolically.
    fn new(lamports: [u64; 2]) -> Self {
        let pick = |l: u64| if kani::any() { NfAccount::Spent } else { NfAccount::System { lamports: l } };
        ModelNullifiers { states: [pick(lamports[0]), pick(lamports[1])], derivation_fails: kani::any(), called: false }
    }
}

impl NullifierAccounts for ModelNullifiers {
    fn load(&mut self, nf_0: &[u8; 32], nf_1: &[u8; 32]) -> Result<[NfAccount; 2], PoolError> {
        // P-1: PDA derivation is never reached with a non-canonical nullifier.
        assert!(spec_lt_r(nf_0) && spec_lt_r(nf_1), "nullifier PDA derived from a value >= r");
        self.called = true;
        if self.derivation_fails { Err(PoolError::NullifierPdaMismatch) } else { Ok(self.states) }
    }
}

/// Symbolic instruction data buffers (the parsed `transact` fields).
struct Bufs {
    proof: [u8; 128],
    root: [u8; 32],
    nf_0: [u8; 32],
    nf_1: [u8; 32],
    cm_0: [u8; 32],
    cm_1: [u8; 32],
    ct_0: [u8; 89],
    ct_1: [u8; 89],
    ct: [u8; 178],
    adapter_data_hash: [u8; 32],
}

impl Bufs {
    fn any() -> Self {
        Bufs {
            proof: [0u8; 128],
            root: kani::any(),
            nf_0: kani::any(),
            nf_1: kani::any(),
            cm_0: kani::any(),
            cm_1: kani::any(),
            ct_0: [0u8; 89],
            ct_1: [0u8; 89],
            ct: [0u8; 178],
            adapter_data_hash: kani::any(),
        }
    }

    /// A `TransactView` with symbolic amounts, `flags` and presence of
    /// `adapter_data_hash` (the 494 / 526 byte length, independent of
    /// `flags`, exactly as `TransactView::parse` reports it), and
    /// `root_index = HIST_SLOT` (the lookup itself is harness 4).
    fn view(&self) -> TransactView<'_> {
        self.view_at(HIST_SLOT as u16)
    }

    /// [`Bufs::view`] with the given `root_index`.
    fn view_at(&self, root_index: u16) -> TransactView<'_> {
        TransactView {
            proof: &self.proof,
            root: &self.root,
            nf_0: &self.nf_0,
            nf_1: &self.nf_1,
            cm_0: &self.cm_0,
            cm_1: &self.cm_1,
            public_in: kani::any(),
            public_out: kani::any(),
            fee: kani::any(),
            root_index,
            flags: kani::any(),
            ct_0: &self.ct_0,
            ct_1: &self.ct_1,
            ct: &self.ct,
            adapter_data_hash: if kani::any() { Some(&self.adapter_data_hash) } else { None },
        }
    }
}

/// A `PoolState` with every field symbolic (as stored by earlier instructions).
fn any_state() -> PoolStateAccount {
    let mut s = PoolStateAccount::zeroed();
    s.kind = 0x01;
    s.version = 3;
    s.set_deploy_ts(kani::any());
    s.set_next_leaf_index(kani::any());
    s.set_tracked_tvl(kani::any());
    s.set_vault_rent_floor(kani::any());
    s.set_root_head(kani::any());
    s.set_last_root_slot(kani::any());
    s.current_root = kani::any();
    s
}

/// The populated `RootHistory` slot of the harnesses.
const HIST_SLOT: usize = 7;

/// A `RootHistory` that is zero except a symbolic root at [`HIST_SLOT`].
///
/// The step 9 comparison `history[root_index] != root` reads the 131,072-byte
/// account byte by byte; at a symbolic index CBMC lowers every byte read to a
/// case split over the whole account (more than 18 GiB). The populated slot
/// and `root_index` are therefore concrete (`root_index = HIST_SLOT` outside
/// harness 4); the lookup itself is index-independent code (one bounds check,
/// one zero check, one comparison), run on every index class in
/// `kani_root_history_4096`.
///
/// The account data is a zero-filled 131,072-byte buffer (one `calloc` in the
/// model; built by value, every step of a Kani trace would print all of it)
/// viewed through the production [`root_history_mut`].
fn any_history(account: &mut [u8]) -> &mut RootHistory {
    history_with_root_at(account, HIST_SLOT)
}

/// A zero `RootHistory` with a symbolic root at the concrete index `slot`.
fn history_with_root_at(account: &mut [u8], slot: usize) -> &mut RootHistory {
    let h = zero_history(account);
    h[slot] = kani::any();
    h
}

/// Zero-filled `RootHistory` account data (as created by the deployer, Section 4.3).
fn history_account() -> Vec<u8> {
    vec![0u8; ROOT_HISTORY_ACCOUNT_LEN]
}

/// The production `RootHistory` view of `account`, which must be zero-filled.
fn zero_history(account: &mut [u8]) -> &mut RootHistory {
    let Some(h) = root_history_mut(account) else { unreachable!() };
    h
}

/// Account keys: identities `0..=4` are accounts #0 to #4, `5..=8` are fresh wallets.
const KEYS: [[u8; 32]; 9] = [[0; 32], [1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32], [7; 32], [8; 32]];
/// Identity of `pool_vault` (account #2).
const VAULT: usize = 2;
/// Identities of `nf_0` and `nf_1` (accounts #3 and #4).
const NF: [usize; 2] = [3, 4];

/// Caller-chosen account positions #5 to #8: each may be any of the nine identities.
#[derive(Clone, Copy)]
struct Roles {
    payer: usize,
    depositor: usize,
    recipient: usize,
    fee_recipient: usize,
}

impl Roles {
    fn any() -> Self {
        let id = || kani::any::<u8>() as usize % KEYS.len();
        Roles { payer: id(), depositor: id(), recipient: id(), fee_recipient: id() }
    }

    fn keys(&self) -> TransactKeys<'static> {
        TransactKeys {
            program_id: &[0xAA; 32],
            own: [&KEYS[0], &KEYS[1], &KEYS[2], &KEYS[3], &KEYS[4]],
            payer: &KEYS[self.payer],
            depositor: &KEYS[self.depositor],
            recipient: &KEYS[self.recipient],
            fee_recipient: &KEYS[self.fee_recipient],
            payer_is_signer: kani::any(),
            depositor_is_signer: kani::any(),
            recipient_is_signer: kani::any(),
            payer_is_writable: kani::any(),
            depositor_is_writable: kani::any(),
            recipient_is_writable: kani::any(),
            fee_recipient_is_writable: kani::any(),
        }
    }
}

/// A lamport move `(from, to, amount)` between account identities.
type Move = (usize, usize, u64);

/// Step 13 ledger: one balance per identity, so aliased keys share one live
/// balance. Each move holds both balances mutably at once, as an
/// `AccountInfo`-style lamport transfer does: a move whose source and
/// destination alias panics (a double borrow), which Kani reports. Each
/// successful move conserves the sum of its two balances (asserted) and is
/// recorded, so the harness can check the exact move list of step 13; exact
/// per-account conservation under any aliasing follows from both.
struct AliasLedger {
    bal: [RefCell<u64>; 9],
    roles: Roles,
    vault_debit_failed: bool,
    log: [Move; 5],
    moves: usize,
}

impl AliasLedger {
    fn new(bal: [u64; 9], roles: Roles) -> Self {
        AliasLedger { bal: bal.map(RefCell::new), roles, vault_debit_failed: false, log: [(0, 0, 0); 5], moves: 0 }
    }

    fn mv(&mut self, from: usize, to: usize, amount: u64) -> Result<(), PoolError> {
        let mut src = self.bal[from].borrow_mut();
        let mut dst = self.bal[to].borrow_mut();
        let Some(s) = src.checked_sub(amount) else {
            if from == VAULT {
                self.vault_debit_failed = true;
            }
            return Err(PoolError::InsufficientFunds);
        };
        let d = dst.checked_add(amount).ok_or(PoolError::ArithmeticOverflow)?;
        assert_eq!(s as u128 + d as u128, *src as u128 + *dst as u128);
        *src = s;
        *dst = d;
        assert!(self.moves < self.log.len());
        self.log[self.moves] = (from, to, amount);
        self.moves += 1;
        Ok(())
    }

    fn balances(&self) -> [u64; 9] {
        core::array::from_fn(|i| *self.bal[i].borrow())
    }
}

impl LamportLedger for AliasLedger {
    type Error = PoolError;
    fn fund_nullifier(&mut self, i: usize, amount: u64) -> Result<(), PoolError> {
        assert!(amount > 0);
        self.mv(self.roles.payer, NF[i], amount)
    }
    fn assign_nullifier(&mut self, _i: usize) -> Result<(), PoolError> {
        Ok(())
    }
    fn deposit(&mut self, amount: u64) -> Result<(), PoolError> {
        assert!(amount > 0);
        self.mv(self.roles.depositor, VAULT, amount)
    }
    fn pay_from_vault(&mut self, to: Payee, amount: u64) -> Result<(), PoolError> {
        assert!(amount > 0);
        let dst = match to {
            Payee::Recipient => self.roles.recipient,
            Payee::FeeRecipient => self.roles.fee_recipient,
        };
        self.mv(VAULT, dst, amount)
    }
}

/// One symbolic `transact` validation (steps 2 to 12) on a symbolic state.
struct Validated {
    plan: Result<TransactPlan, PoolError>,
    trace: Trace,
    nullifiers_loaded: bool,
    /// The nullifier account states the step 11 model reported.
    nf_states: [NfAccount; 2],
    /// The step 11 model reported a PDA derivation failure.
    derivation_fails: bool,
}

fn run_validate(
    state: &PoolStateAccount,
    history: &RootHistory,
    input: &TransactView<'_>,
    keys: &TransactKeys<'_>,
    env: &TransactEnv,
    nf_lamports: [u64; 2],
) -> Validated {
    let mut nfs = ModelNullifiers::new(nf_lamports);
    let mut trace = Trace::default();
    let plan = validate_transact(state, history, input, keys, env, &ModelCrypto, &mut nfs, &mut trace);
    Validated {
        plan,
        trace,
        nullifiers_loaded: nfs.called,
        nf_states: nfs.states,
        derivation_fails: nfs.derivation_fails,
    }
}

// ---------------------------------------------------------------------------
// Harness 1: solvency, rent floor, deposit-with-fee and the live step order
// ---------------------------------------------------------------------------

/// P-3, P-4: step 12 in exact integers, the rent floor, the one-sided amount
/// rule, and step 13 (a) to (d) on the live vault balance, including a
/// deposit that carries a fee.
#[kani::proof]
#[kani::unwind(33)]
#[kani::stub(crate::math::tvl_cap, stub_tvl_cap)]
fn kani_pool_solvency_and_rent_floor() {
    // Part A: `solvency` alone, complete characterisation.
    let tracked: u64 = kani::any();
    let vault: u64 = kani::any();
    let floor: u64 = kani::any();
    let pin: u64 = kani::any();
    let pout: u64 = kani::any();
    let fee: u64 = kani::any();
    let deploy_ts: i64 = kani::any();
    let now_ts: i64 = kani::any();
    let r = solvency(tracked, vault, floor, pin, pout, fee, deploy_ts, now_ts);

    let inflow = tracked as u128 + pin as u128;
    let outflow = pout as u128 + fee as u128;
    let vault_in = vault as u128 + pin as u128;
    // Every condition of step 12 except the cap (the cap value is arbitrary
    // here, see `stub_tvl_cap`; it is only consulted on a net increase).
    let uncapped_ok = inflow >= outflow
        && inflow - outflow <= u64::MAX as u128
        && vault_in >= outflow
        && vault_in - outflow >= (inflow - outflow) + floor as u128
        && vault_in - outflow <= u64::MAX as u128;
    if r.is_ok() {
        assert!(uncapped_ok);
    }
    if uncapped_ok && inflow - outflow <= tracked as u128 {
        // No net increase: the cap is never consulted.
        assert!(r.is_ok());
    }
    if let Ok(s) = r {
        // Exact accounting: tracked_tvl' = tracked_tvl + public_in - public_out - fee.
        assert_eq!(s.new_tvl as u128 + outflow, inflow);
        assert_eq!(s.new_vault as u128 + outflow, vault_in);
        // Solvency invariant with the rent floor excluded from tracked_tvl.
        assert!(s.new_vault as u128 >= s.new_tvl as u128 + floor as u128);
    }
    // Inductive step: from a solvent vault, withdrawing all of tracked_tvl
    // (last-lamport withdrawal, any split between public_out and fee) never
    // fails, whatever the TVL cap and donations.
    if vault as u128 >= tracked as u128 + floor as u128 && pin == 0 && outflow == tracked as u128 {
        assert!(r.is_ok());
    }
    // A shortfall of tracked_tvl is never covered by donations.
    if inflow < outflow {
        assert_eq!(r, Err(PoolError::Insolvent));
    }

    // Part B: full validation then step 13 against the live vault balance.
    let state = any_state();
    let mut account = history_account();
    let history = any_history(&mut account);
    let bufs = Bufs::any();
    let input = bufs.view();
    let roles = Roles::any();
    let keys = roles.keys();
    let bal: [u64; 9] = kani::any();
    let env = TransactEnv { now_ts: kani::any(), vault_lamports: bal[VAULT], rent_min_0: kani::any() };
    let v = run_validate(&state, history, &input, &keys, &env, [bal[NF[0]], bal[NF[1]]]);
    if let Ok(plan) = v.plan {
        // P-3: one-sided public amounts.
        assert!(!(input.public_in > 0 && input.public_out > 0));
        let floor = state.vault_rent_floor() as u128;
        assert!(plan.new_vault as u128 >= plan.new_tvl as u128 + floor);
        assert_eq!(
            plan.new_tvl as u128 + input.public_out as u128 + input.fee as u128,
            state.tracked_tvl() as u128 + input.public_in as u128
        );
        let mut ledger = AliasLedger::new(bal, roles);
        let flows = execute_lamport_flows(&mut ledger, &plan, &input);
        // Step 12 guarantees (c) and (d) never fail on the vault balance:
        // with a deposit carrying a fee, the deposit arrives first.
        assert!(!ledger.vault_debit_failed);
        if flows.is_ok() {
            let after = ledger.balances();
            assert_eq!(after[VAULT], plan.new_vault);
            assert!(after[VAULT] as u128 >= plan.new_tvl as u128 + floor);
        }
        kani::cover!(input.public_in > 0 && input.fee > 0 && flows.is_ok(), "deposit with fee executes");
    }
}

// ---------------------------------------------------------------------------
// Harness 2: canonical `< r` check and the packing bijection
// ---------------------------------------------------------------------------

/// P-1, P-2: `is_canonical_fr` is exactly `u256_be(x) < r`; packing is a
/// bijection onto the values with bytes `[0, 8)` zero and always canonical;
/// a non-canonical public input never reaches the root lookup, Groth16 or the
/// nullifier PDA derivation.
#[kani::proof]
#[kani::unwind(33)]
#[kani::stub(crate::math::tvl_cap, stub_tvl_cap)]
fn kani_bn254_scalar_and_packing_bijection() {
    // (a) The canonical check, for every 32-byte value.
    let x: [u8; 32] = kani::any();
    assert_eq!(is_canonical_fr(&x), spec_lt_r(&x));

    // (b) pack / unpack.
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let c: u64 = kani::any();
    let p = pack_amounts(a, b, c);
    assert_eq!(unpack_amounts(&p), Some((a, b, c)));
    assert!(spec_lt_r(&p));
    // Numeric layout: a + b * 2^64 + c * 2^128 as big-endian limbs.
    assert_eq!((be_limb(&p, 0), be_limb(&p, 1), be_limb(&p, 2), be_limb(&p, 3)), (0, c, b, a));
    let q: [u8; 32] = kani::any();
    match unpack_amounts(&q) {
        Some((qa, qb, qc)) => assert_eq!(pack_amounts(qa, qb, qc), q),
        None => assert!(be_limb(&q, 0) != 0),
    }
    let (a2, b2, c2): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    if pack_amounts(a2, b2, c2) == p {
        assert_eq!((a2, b2, c2), (a, b, c));
    }

    // (c) Step 6 happens before steps 9, 10 and 11.
    let state = any_state();
    let mut account = history_account();
    let history = any_history(&mut account);
    let bufs = Bufs::any();
    let input = bufs.view();
    let keys = Roles::any().keys();
    let env = TransactEnv { now_ts: kani::any(), vault_lamports: kani::any(), rent_min_0: kani::any() };
    let v = run_validate(&state, history, &input, &keys, &env, [kani::any(), kani::any()]);
    let canonical = spec_lt_r(input.root)
        && spec_lt_r(input.nf_0)
        && spec_lt_r(input.nf_1)
        && spec_lt_r(input.cm_0)
        && spec_lt_r(input.cm_1);
    if !canonical {
        assert!(v.plan.is_err());
        assert_eq!(v.trace, Trace::default());
        assert!(!v.nullifiers_loaded);
    }
    if v.trace.root_lookups > 0 {
        assert!(canonical);
    }
    kani::cover!(!canonical && v.plan == Err(PoolError::NonCanonicalInput), "non-canonical input rejected at step 6");
    kani::cover!(v.plan.is_ok(), "a canonical transaction validates");
}

// ---------------------------------------------------------------------------
// Harness 3: the TVL ramp on `Clock::unix_timestamp`
// ---------------------------------------------------------------------------

/// P-5: `100 SOL` at deployment, `u64::MAX` from `7,776,000 s` on, and the
/// cap enforced only on a net increase of `tracked_tvl`, for every
/// `deploy_ts`, `now_ts: i64` (`Clock::unix_timestamp`, never the slot).
///
/// Scope split (Phase 2.3 report, Section 4): `tvl_cap` reads its arguments
/// only through `elapsed = now_ts as i128 - deploy_ts as i128`. This harness
/// proves symbolically every property that does not depend on the value of
/// the one 128-bit division on the ramp (`0 < elapsed < 7,776,000`), and that
/// the ramp branch cannot panic or overflow (Kani's arithmetic checks). The
/// ramp values themselves (exact formula, `100 SOL <= cap < 10,000 SOL`,
/// step monotonicity) range over exactly 7,775,999 integers and are checked
/// exhaustively by `tests/tvl_cap_exhaustive.rs`; CBMC did not finish the
/// symbolic version of those division properties within 58 minutes.
#[kani::proof]
fn kani_tvl_ramp_unix_timestamp() {
    let deploy_ts: i64 = kani::any();
    let now_ts: i64 = kani::any();
    let cap = tvl_cap(deploy_ts, now_ts);
    let e = now_ts as i128 - deploy_ts as i128;
    // Before (or at) deployment: 100 SOL. From the end of the ramp: u64::MAX.
    if e <= 0 {
        assert_eq!(cap, SPEC_TVL_START);
    }
    if e >= SPEC_RAMP_S {
        assert_eq!(cap, u64::MAX);
    }
    kani::cover!(e > 0 && e < SPEC_RAMP_S, "the ramp branch is reachable");

    // Net-increase-only enforcement: a non-increasing tracked_tvl is always allowed.
    let tracked: u64 = kani::any();
    let new_tvl: u64 = kani::any();
    let allows = tvl_cap_allows(deploy_ts, now_ts, tracked, new_tvl);
    if new_tvl <= tracked {
        assert!(allows);
    }
    // A net increase is checked against the cap of the same timestamp.
    if new_tvl > tracked && e <= 0 {
        assert_eq!(allows, new_tvl <= SPEC_TVL_START);
    }
    if e >= SPEC_RAMP_S {
        assert!(allows);
    }

    // Through step 12: an instruction that does not increase tracked_tvl is
    // never rejected by the cap, whatever the timestamp.
    let pin: u64 = kani::any();
    let pout: u64 = kani::any();
    let fee: u64 = kani::any();
    let r = solvency(tracked, kani::any(), kani::any(), pin, pout, fee, deploy_ts, now_ts);
    if pin as u128 <= pout as u128 + fee as u128 {
        assert!(r != Err(PoolError::TvlCapExceeded));
    }
    kani::cover!(r == Err(PoolError::TvlCapExceeded), "a net deposit above the cap is rejected");

    // PoolState header & reserved-bytes validation (OC-N3, M32).
    check_state_header_corruption();
}

// ---------------------------------------------------------------------------
// Harness 4: `RootHistory(4096)`
// ---------------------------------------------------------------------------

/// One `push_root` on a fresh zero-filled account holding a symbolic root at
/// [`HIST_SLOT`], at a concrete ring position (see `kani_root_history_4096`).
fn check_push_root(head: u16, last: u64, slot: u64) {
    let mut state = any_state();
    state.set_root_head(head);
    state.set_last_root_slot(last);
    let mut account = history_account();
    let history = any_history(&mut account);
    let probed = history[HIST_SLOT];
    let root: [u8; 32] = kani::any();
    push_root(&mut state, history, slot, root);
    let (head2, last2) = if slot > last { ((head as u32 + 1) % SPEC_HISTORY_LEN, slot) } else { (head as u32, last) };
    assert_eq!(state.root_head() as u32, head2);
    assert_eq!(state.last_root_slot(), last2);
    let at_head = history[head2 as usize];
    assert_eq!(at_head, root);
    if head2 as usize != HIST_SLOT {
        let at_probe = history[HIST_SLOT];
        assert_eq!(at_probe, probed);
    }
    let untouched = if head2 == 100 { 101 } else { 100 };
    let zero = history[untouched];
    assert_eq!(zero, [0u8; 32]);
}

/// One step 9 lookup inside `validate_transact` at a concrete `root_index`,
/// against a history holding a symbolic root at [`HIST_SLOT`], with a
/// symbolic `root` (zero, equal to the stored root, or anything else).
fn check_lookup(root_index: u16, populated: usize) {
    let mut account = history_account();
    let history = history_with_root_at(&mut account, populated);
    let state = any_state();
    let bufs = Bufs::any();
    let input = bufs.view_at(root_index);
    let keys = Roles::any().keys();
    let env = TransactEnv { now_ts: kani::any(), vault_lamports: kani::any(), rent_min_0: kani::any() };
    let v = run_validate(&state, history, &input, &keys, &env, [kani::any(), kani::any()]);
    assert!(v.trace.root_lookups <= 1);
    if v.trace.proof_verifications > 0 {
        assert!((root_index as u32) < SPEC_HISTORY_LEN);
        assert!(*input.root != [0u8; 32]);
        let entry = history[root_index as usize];
        assert_eq!(entry, *input.root);
    }
    if v.trace.root_lookups == 1 && (root_index as u32 >= SPEC_HISTORY_LEN || *input.root == [0u8; 32]) {
        assert_eq!(v.plan, Err(PoolError::UnknownRoot));
        assert_eq!(v.trace.proof_verifications, 0);
    }
    if root_index as usize == HIST_SLOT {
        kani::cover!(v.trace.proof_verifications > 0, "a known root passes the lookup");
    }
    if root_index == 4095 {
        kani::cover!(v.trace.proof_verifications > 0, "a known root at the last slot 4095 passes the lookup");
    }
}

/// `initialize` effect 3 (Section 5.1) on a symbolic prior account content
/// and symbolic parameters: the base case of every inductive invariant
/// (`next_leaf_index` even and `<= 2^32`, `root_head < 4096`, the solvency
/// invariant with `tracked_tvl = 0` and `vault = vault_rent_floor`).
fn check_initialize() {
    let mut state = any_state();
    state.filled_subtrees = kani::any();
    state.sync_accumulator = kani::any();
    let mut account = history_account();
    let history = zero_history(&mut account);
    let key: [u8; 32] = kani::any();
    let p = InitParams {
        state_bump: kani::any(),
        vault_bump: kani::any(),
        deploy_ts: kani::any(),
        slot: kani::any(),
        rent_min_0: kani::any(),
        root_history_key: &key,
    };
    initialize_state(&mut state, history, &ModelCrypto, &p);
    assert_eq!((state.kind, state.version), (0x01, 3));
    assert_eq!((state.state_bump, state.vault_bump), (p.state_bump, p.vault_bump));
    assert!(state.reserved_is_zero());
    assert_eq!(check_pool_state_header(&state), Ok(()));
    assert_eq!(state.deploy_ts(), p.deploy_ts);
    assert_eq!(state.next_leaf_index(), 0);
    assert_eq!(state.tracked_tvl(), 0);
    assert_eq!(state.vault_rent_floor(), p.rent_min_0);
    assert_eq!(state.root_history, key);
    assert_eq!(state.root_head(), 0);
    assert_eq!(state.last_root_slot(), p.slot);
    assert_eq!(state.current_root, ZEROS[32]);
    for k in 0..TREE_DEPTH - 1 {
        assert_eq!(state.filled_subtrees[k], ZEROS[k + 1]);
    }
    assert_eq!(state.sync_accumulator, [0u8; 32]);
    // Section 5.1: `history[0] = zeros[32]` (the empty root); every other
    // slot keeps the deployer's zero fill.
    let first = history[0];
    let second = history[1];
    let last = history[4095];
    assert_eq!(first, ZEROS[32]);
    assert_eq!((second, last), ([0u8; 32], [0u8; 32]));
}

/// Validates `check_pool_state_header` against arbitrary 1,144-byte account data:
/// accepts iff `kind == 0x01`, `version == 3`, and both reserved ranges (`4..8`, `74..80`) are zero.
fn check_state_header_corruption() {
    let raw: [u8; POOL_STATE_LEN] = kani::any();
    let Some(s) = PoolStateAccount::from_bytes(&raw) else { unreachable!() };
    let reserved_zero = raw[4] == 0
        && raw[5] == 0
        && raw[6] == 0
        && raw[7] == 0
        && raw[74] == 0
        && raw[75] == 0
        && raw[76] == 0
        && raw[77] == 0
        && raw[78] == 0
        && raw[79] == 0;
    let header_ok = raw[0] == 0x01 && raw[1] == 3 && reserved_zero;
    let res = check_pool_state_header(s);
    assert_eq!(
        res.is_ok(),
        header_ok,
        "PoolState header must reject invalid kind, version, or non-zero reserved bytes"
    );
    if !header_ok {
        assert_eq!(res, Err(PoolError::InvalidPoolState));
    }
    kani::cover!(raw[0] == 0x01 && raw[1] == 3 && !reserved_zero, "non-zero PoolState reserved bytes rejected");
}

/// P-6: O(1) lookup; `root_index >= 4096` or a zero root always rejects;
/// same-slot update overwrites `root_head`, a later slot advances it modulo
/// 4096; no other entry changes.
///
/// Part (a) proves the ring rule `next_root_head` for every `u16` head and
/// every `u64` slot pair. `push_root` is that rule plus one store at
/// `root_head & 4095`, and the lookup is one bounds check, one zero check and
/// one comparison at `root_index`; both are index-independent code. Parts (b)
/// and (c) run them on the real 131,072-byte account at concrete positions
/// covering every case (advance, advance into and wrap from the last slot
/// 4095, same-slot overwrite including at 4095, an older slot, the first and
/// last slots, out-of-range indices): at a symbolic offset CBMC lowers each
/// account access to a case split over the whole account (more than 15 GiB,
/// Phase 2.3 report Section 4). Part (d) proves the base case written by
/// `initialize` (Section 5.1).
#[kani::proof]
#[kani::unwind(33)]
#[kani::stub(crate::math::tvl_cap, stub_tvl_cap)]
fn kani_root_history_4096() {
    // (a) The ring update rule, fully symbolic.
    let head: u16 = kani::any();
    let last: u64 = kani::any();
    let slot: u64 = kani::any();
    let (h2, l2) = next_root_head(head, last, slot);
    if slot > last {
        assert_eq!(h2 as u32, (head as u32 + 1) % SPEC_HISTORY_LEN);
        assert_eq!(l2, slot);
    } else {
        assert_eq!((h2, l2), (head, last));
    }
    if head < SPEC_HISTORY_LEN as u16 {
        assert!(h2 < SPEC_HISTORY_LEN as u16);
    }

    // (b) push_root on the real account layout.
    check_push_root(1000, 41, 42); // advance
    check_push_root(4095, 41, 42); // advance with wrap to 0
    check_push_root(HIST_SLOT as u16 - 1, 41, u64::MAX); // advance onto a stored root
    check_push_root(HIST_SLOT as u16, 42, 42); // same slot: overwrite in place
    check_push_root(0, u64::MAX, 0); // an older slot never advances
    check_push_root(4094, 41, 42); // advance into the last slot 4095
    check_push_root(4095, 42, 42); // same slot: overwrite the last slot in place

    // (c) The step 9 lookup inside validate_transact.
    check_lookup(HIST_SLOT as u16, HIST_SLOT); // the stored root
    check_lookup(0, HIST_SLOT); // a zero (never written) slot
    check_lookup(4095, 4095); // a stored root at the last slot
    check_lookup(4096, HIST_SLOT); // first out-of-range index
    check_lookup(u16::MAX, HIST_SLOT); // largest index

    // (d) The base case written by `initialize`.
    check_initialize();
}

// ---------------------------------------------------------------------------
// Harness 5: the terminal exit boundary
// ---------------------------------------------------------------------------

/// P-7: below `2^32` both commitments are non-zero and the pair is inserted
/// (`+2`); at exactly `2^32` both are zero, nothing is inserted (`+0`) and the
/// root is unchanged; `next_leaf_index` stays even and `<= 2^32`.
#[kani::proof]
#[kani::unwind(33)]
fn kani_terminal_exit_boundary() {
    let nli: u64 = kani::any();
    let bufs = Bufs::any();
    let input = bufs.view();
    let z0 = *input.cm_0 == [0u8; 32];
    let z1 = *input.cm_1 == [0u8; 32];
    let r = check_commitments(nli, input.cm_0, input.cm_1);
    if nli == SPEC_CAPACITY {
        assert_eq!(r, if z0 && z1 { Ok(true) } else { Err(PoolError::BadCommitments) });
    } else {
        assert_eq!(r, if !z0 && !z1 { Ok(false) } else { Err(PoolError::BadCommitments) });
    }

    // Inductive step of `next_leaf_index % 2 == 0 && next_leaf_index <= 2^32`.
    let mut state = any_state();
    // A concrete ring position (the ring is harness 4): a non-terminal commit
    // advances `root_head` from `HIST_SLOT` and writes `HIST_SLOT + 1`.
    state.set_root_head(HIST_SLOT as u16);
    state.set_last_root_slot(41);
    state.set_next_leaf_index(nli);
    state.filled_subtrees = kani::any();
    let mut account = history_account();
    let history = zero_history(&mut account);
    let invariant = nli % 2 == 0 && nli <= SPEC_CAPACITY;
    if let (Ok(terminal), true) = (r, invariant) {
        let plan = TransactPlan { terminal, nf_topup: [0; 2], new_tvl: kani::any(), new_vault: kani::any() };
        let before = state.clone();
        let slot: u64 = 42;
        if let Ok((leaf_idx, new_root)) = commit_transact(&mut state, history, &plan, &input, slot, &ModelCrypto) {
            assert_eq!(leaf_idx, nli);
            let after = state.next_leaf_index();
            assert!(after % 2 == 0 && after <= SPEC_CAPACITY);
            if nli == SPEC_CAPACITY {
                assert!(terminal);
                assert_eq!(after, nli);
                assert_eq!(new_root, before.current_root);
                assert_eq!(state.current_root, before.current_root);
                assert_eq!(state.root_head(), before.root_head());
                assert_eq!(state.last_root_slot(), before.last_root_slot());
                for k in 0..TREE_DEPTH - 1 {
                    assert_eq!(state.filled_subtrees[k], before.filled_subtrees[k]);
                }
            } else {
                assert!(!terminal);
                assert_eq!(after, nli + 2);
                assert_eq!(state.current_root, new_root);
            }
            assert_eq!(state.tracked_tvl(), plan.new_tvl);
        }
        kani::cover!(nli == SPEC_CAPACITY - 2 && !terminal, "the last pair below capacity is inserted");
        kani::cover!(nli == SPEC_CAPACITY && terminal, "terminal exit at capacity");
    }
}

// ---------------------------------------------------------------------------
// Harness 6: aliasing, flags, the adapter signer rule and conservation
// ---------------------------------------------------------------------------

/// P-8 (account side), P-9, P-14, step 2: reserved flags reject first;
/// `ForbiddenAlias` on accounts #0 to #4 for `payer` and every used
/// `depositor` / `recipient` / `fee_recipient`; `recipient` must sign when
/// `public_out > 0 && flags & 0x02 != 0`; and under every permitted aliasing
/// among `payer`, `depositor`, `recipient`, `fee_recipient`, step 13 conserves
/// lamports exactly per account, with no move whose source and destination
/// alias (no double borrow). Step 7 rejects duplicate nullifiers before steps 9
/// to 11, and an accepted transaction has distinct, unspent, canonically
/// derived nullifier accounts (P-8).
#[kani::proof]
#[kani::unwind(33)]
#[kani::stub(crate::math::tvl_cap, stub_tvl_cap)]
fn kani_aliasing_flags_and_adapter_signer() {
    let state = any_state();
    let mut account = history_account();
    let history = any_history(&mut account);
    let bufs = Bufs::any();
    let input = bufs.view();
    let roles = Roles::any();
    let keys = roles.keys();
    let before: [u64; 9] = kani::any();
    let env = TransactEnv { now_ts: kani::any(), vault_lamports: before[VAULT], rent_min_0: kani::any() };
    let v = run_validate(&state, history, &input, &keys, &env, [before[NF[0]], before[NF[1]]]);

    let deposit = input.public_in > 0;
    let withdraw = input.public_out > 0;
    let pays_fee = input.fee > 0;
    let own = |id: usize| id < 5;
    let flags_ok = input.flags & 0xFC == 0;
    let adapter_ok = (input.flags & 0x02 != 0) == input.adapter_data_hash.is_some();
    let alias = own(roles.payer)
        || (deposit && own(roles.depositor))
        || (withdraw && own(roles.recipient))
        || (pays_fee && own(roles.fee_recipient));

    // Step 2 first.
    if !flags_ok {
        assert_eq!(v.plan, Err(PoolError::ReservedFlags));
    }
    // Step 3 alias rule, before any signer or later check.
    if flags_ok && adapter_ok && !(deposit && withdraw) && alias {
        assert_eq!(v.plan, Err(PoolError::ForbiddenAlias));
    }

    // P-8 step 7: duplicate nullifiers reject before the root lookup,
    // Groth16 and the nullifier PDA derivation.
    if input.nf_0 == input.nf_1 {
        assert!(v.plan.is_err());
        assert!(v.trace == Trace::default(), "duplicate nullifiers reached step 9");
        assert!(!v.nullifiers_loaded);
    }

    let Ok(plan) = v.plan else {
        return;
    };
    // P-8 steps 7 and 11: distinct nullifiers, canonical PDAs, neither spent.
    assert!(input.nf_0 != input.nf_1);
    assert!(!v.derivation_fails);
    assert!(matches!(v.nf_states, [NfAccount::System { .. }, NfAccount::System { .. }]));
    assert!(flags_ok);
    assert!(!alias);
    assert!(keys.payer_is_signer && keys.payer_is_writable);
    if deposit {
        assert!(keys.depositor_is_signer && keys.depositor_is_writable);
    }
    if withdraw {
        assert!(keys.recipient_is_writable);
    }
    if pays_fee {
        assert!(keys.fee_recipient_is_writable);
    }
    // P-14: an adapter-bound withdrawal executes only with the recipient's signature.
    if withdraw && input.flags & 0x02 != 0 {
        assert!(keys.recipient_is_signer);
    }

    // Step 13 under every permitted aliasing.
    let mut ledger = AliasLedger::new(before, roles);
    let flows = execute_lamport_flows(&mut ledger, &plan, &input);
    assert!(!ledger.vault_debit_failed);
    if flows.is_err() {
        return;
    }
    // Exactly the moves of step 13 (a) to (d), in this order, on the aliased
    // identities: with per-move conservation this is exact per-account
    // conservation (each account changes by its credits minus its debits).
    let mut expected: [Move; 5] = [(0, 0, 0); 5];
    let mut n = 0;
    for (i, nf) in NF.iter().enumerate() {
        if plan.nf_topup[i] > 0 {
            expected[n] = (roles.payer, *nf, plan.nf_topup[i]);
            n += 1;
        }
    }
    if deposit {
        expected[n] = (roles.depositor, VAULT, input.public_in);
        n += 1;
    }
    if withdraw {
        expected[n] = (VAULT, roles.recipient, input.public_out);
        n += 1;
    }
    if pays_fee {
        expected[n] = (VAULT, roles.fee_recipient, input.fee);
        n += 1;
    }
    assert_eq!(ledger.moves, n);
    for (got, want) in ledger.log.iter().zip(expected.iter()) {
        assert!(got.0 == want.0 && got.1 == want.1 && got.2 == want.2);
    }
    let after = ledger.balances();
    assert_eq!(after[VAULT], plan.new_vault);
    // Nullifier accounts end exactly rent-exempt (griefing dust absorbed).
    for (i, nf) in NF.iter().enumerate() {
        assert_eq!(after[*nf], before[*nf].max(env.rent_min_0));
        assert_eq!(plan.nf_topup[i], env.rent_min_0.saturating_sub(before[*nf]));
    }
    kani::cover!(roles.payer == roles.depositor && deposit && roles.recipient == roles.payer, "payer = depositor");
    kani::cover!(
        withdraw && pays_fee && roles.recipient == roles.fee_recipient && roles.fee_recipient == roles.payer,
        "recipient = fee_recipient = payer"
    );
}
