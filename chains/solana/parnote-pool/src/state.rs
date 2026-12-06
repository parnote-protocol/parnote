// SPDX-License-Identifier: MIT OR Apache-2.0
//! The pure `parnote-pool` state machine.
//!
//! This module is the on-chain counterpart of the reference model
//! `spec/ref-state-machine/src/pool.rs`, factored for the Phase 2.3 Kani
//! proofs: it performs no syscalls, touches no `AccountView`, and reaches the
//! runtime only through three small traits.
//!
//! | Reference model (`pool.rs`) | Here |
//! | :--- | :--- |
//! | `PoolCrypto` (`hash2`, `ext_hash`, `verify_groth16`, `sync_step`) | [`PoolCrypto`] (plus `zeros`, which the model stores in `PoolState`) |
//! | `PoolState::initialize` | [`initialize_state`] |
//! | `PoolState::transact` steps 1 to 12 | [`validate_transact`] (returns a [`TransactPlan`]) |
//! | `PoolState::transact` step 13 (balances) | [`execute_lamport_flows`] over a [`LamportLedger`] |
//! | `PoolState::transact` commit, `insert_pair`, `push_root` | [`commit_transact`], [`insert_pair`], [`push_root`] |
//! | `nf_accounts` lookup in step 11 | [`NullifierAccounts::load`] |
//! | `AccountKeys` (`Key` identities, `recipient_is_signer`) | [`TransactKeys`] (32-byte keys, signer and writable flags) |
//! | `Trace` | [`Trace`] |
//!
//! Additions the model abstracts away (they never fire in the model because
//! it assumes well-formed accounts) are marked `[ext]` below: the `payer` and
//! `depositor` signer checks and writability of every account that is debited
//! or credited (all from `PROTOCOL_POOL.md` Section 5.2.3 step 3).

#![forbid(unsafe_code)]

use parnote_cpi::TransactView;

use crate::{
    constants::{
        FLAG_HAS_ADAPTER_DATA_HASH, FLAGS_DEFINED, POOL_STATE_KIND, POOL_STATE_VERSION, ROOT_HISTORY_LEN, TREE_DEPTH,
    },
    error::PoolError,
    layout::{PoolStateAccount, RootHistory},
    math::{all_canonical, check_commitments, next_root_head, pack_amounts, rent_shortfall, solvency},
};

/// Cryptographic oracle (reference model `PoolCrypto`).
///
/// On chain: `sol_poseidon`, `sol_sha256` and the alt_bn128 syscalls
/// ([`crate::crypto::ChainCrypto`]). Kani harnesses and the differential tests
/// substitute their own implementations.
pub trait PoolCrypto {
    /// `Poseidon(left, right)` (Section 9).
    fn hash2(&self, left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32], PoolError>;
    /// `zeros[k]` for `k` in `0..=32`, consistent with [`PoolCrypto::hash2`].
    fn zeros(&self) -> &[[u8; 32]; TREE_DEPTH + 1];
    /// `ext_hash` (Section 6).
    fn ext_hash(&self, input: &TransactView<'_>, keys: &TransactKeys<'_>) -> [u8; 32];
    /// Groth16 verification against the embedded key; `true` iff the full
    /// 32-byte pairing result equals `0x00..01` (Section 7.3).
    fn verify_groth16(&self, proof: &[u8; 128], publics: &[[u8; 32]; 7]) -> bool;
    /// One sync accumulator step (Section 11).
    fn sync_step(&self, acc: &[u8; 32], inserted: u8, input: &TransactView<'_>) -> [u8; 32];
}

/// The account keys and privileges of one `transact` call (Section 5.2.1).
#[derive(Clone, Copy, Debug)]
pub struct TransactKeys<'a> {
    /// The `parnote-pool` program ID (enters `ext_hash`).
    pub program_id: &'a [u8; 32],
    /// Accounts #0 to #4 as passed: `pool_state`, `root_history`, `pool_vault`, `nf_0`, `nf_1`.
    pub own: [&'a [u8; 32]; 5],
    /// Account #5.
    pub payer: &'a [u8; 32],
    /// Account #6.
    pub depositor: &'a [u8; 32],
    /// Account #7.
    pub recipient: &'a [u8; 32],
    /// Account #8.
    pub fee_recipient: &'a [u8; 32],
    /// `[ext]` Account #5 signed.
    pub payer_is_signer: bool,
    /// `[ext]` Account #6 signed.
    pub depositor_is_signer: bool,
    /// Account #7 signed (reference `recipient_is_signer`).
    pub recipient_is_signer: bool,
    /// `[ext]` Account #5 is writable.
    pub payer_is_writable: bool,
    /// `[ext]` Account #6 is writable.
    pub depositor_is_writable: bool,
    /// `[ext]` Account #7 is writable.
    pub recipient_is_writable: bool,
    /// `[ext]` Account #8 is writable.
    pub fee_recipient_is_writable: bool,
}

impl TransactKeys<'_> {
    #[inline]
    fn is_own(&self, k: &[u8; 32]) -> bool {
        self.own.contains(&k)
    }
}

/// State of a nullifier PDA as seen by the runtime (reference `NfAccount`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NfAccount {
    /// System-owned, zero data, possibly pre-funded with griefing dust.
    System {
        /// Current balance (dust).
        lamports: u64,
    },
    /// Owned by `parnote-pool`: the nullifier is spent.
    Spent,
}

/// Step 11 account access.
pub trait NullifierAccounts {
    /// Derives both nullifier PDAs with canonical `find_program_address(&[b"nf", &nf_i], program_id)`
    /// (never a caller-supplied bump, never a capped search), requires the
    /// passed accounts #3 and #4 to equal them, requires `nf_0_pda != nf_1_pda`,
    /// and reports the state of each account.
    fn load(&mut self, nf_0: &[u8; 32], nf_1: &[u8; 32]) -> Result<[NfAccount; 2], PoolError>;
}

/// Counters proving the mandated check order (reference `Trace`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    /// Step 9 executions.
    pub root_lookups: u32,
    /// Step 10 executions.
    pub proof_verifications: u32,
    /// Step 11 PDA derivations.
    pub pda_derivations: u32,
}

/// Live values read from the runtime before validation.
#[derive(Clone, Copy, Debug)]
pub struct TransactEnv {
    /// `Clock::unix_timestamp`.
    pub now_ts: i64,
    /// Live `pool_vault` balance (donations included).
    pub vault_lamports: u64,
    /// `Rent::minimum_balance(0)` now (nullifier rent).
    pub rent_min_0: u64,
}

/// The outcome of a successful validation (steps 1 to 12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactPlan {
    /// `next_leaf_index == 2^32`: no leaf is inserted.
    pub terminal: bool,
    /// Rent shortfall of each nullifier PDA, paid by `payer` in step 13 (a).
    pub nf_topup: [u64; 2],
    /// `tracked_tvl` after the instruction.
    pub new_tvl: u64,
    /// Expected `pool_vault` balance after step 13.
    pub new_vault: u64,
}

/// Validates the `PoolState` header (`kind`, `version`, and zero reserved padding).
#[inline]
pub fn check_pool_state_header(state: &PoolStateAccount) -> Result<(), PoolError> {
    if state.kind != POOL_STATE_KIND || state.version != POOL_STATE_VERSION || !state.reserved_is_zero() {
        return Err(PoolError::InvalidPoolState);
    }
    Ok(())
}

/// `PROTOCOL_POOL.md` Section 5.2.3 steps 2 to 12, in the mandated order
/// (step 1, the fixed layout, is [`TransactView::parse`]).
///
/// No state is modified. The canonical `< r` check (step 6) runs before the
/// root lookup (step 9), Groth16 (step 10) and the nullifier PDA derivation
/// (step 11); [`Trace`] records how far execution got.
#[allow(clippy::too_many_arguments)]
pub fn validate_transact<C: PoolCrypto, N: NullifierAccounts>(
    state: &PoolStateAccount,
    history: &RootHistory,
    input: &TransactView<'_>,
    keys: &TransactKeys<'_>,
    env: &TransactEnv,
    crypto: &C,
    nullifiers: &mut N,
    trace: &mut Trace,
) -> Result<TransactPlan, PoolError> {
    // 2. Flags: reserved bits, then presence of adapter_data_hash.
    if input.flags & !FLAGS_DEFINED != 0 {
        return Err(PoolError::ReservedFlags);
    }
    if (input.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0) != input.adapter_data_hash.is_some() {
        return Err(PoolError::AdapterHashMismatch);
    }
    // 3. Amounts, then the account rules that depend on which amounts are used.
    let deposit = input.public_in > 0;
    let withdraw = input.public_out > 0;
    let pays_fee = input.fee > 0;
    if deposit && withdraw {
        return Err(PoolError::BothPublicAmounts);
    }
    if keys.is_own(keys.payer)
        || (deposit && keys.is_own(keys.depositor))
        || (withdraw && keys.is_own(keys.recipient))
        || (pays_fee && keys.is_own(keys.fee_recipient))
    {
        return Err(PoolError::ForbiddenAlias);
    }
    // [ext] writability of every account whose balance can change.
    if !keys.payer_is_writable
        || (deposit && !keys.depositor_is_writable)
        || (withdraw && !keys.recipient_is_writable)
        || (pays_fee && !keys.fee_recipient_is_writable)
    {
        return Err(PoolError::AccountNotWritable);
    }
    // [ext] payer always signs; depositor signs iff public_in > 0.
    if !keys.payer_is_signer || (deposit && !keys.depositor_is_signer) {
        return Err(PoolError::MissingSignature);
    }
    if withdraw && input.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0 && !keys.recipient_is_signer {
        return Err(PoolError::RecipientNotSigner);
    }
    // 4 to 6. Pack, ext_hash, then canonical < r on all seven public inputs
    // BEFORE any PDA, RootHistory or Groth16 work.
    let packed = pack_amounts(input.public_in, input.public_out, input.fee);
    let ext = crypto.ext_hash(input, keys);
    let publics = [*input.root, *input.nf_0, *input.nf_1, *input.cm_0, *input.cm_1, packed, ext];
    if !all_canonical(&publics) {
        return Err(PoolError::NonCanonicalInput);
    }
    // 7. Distinct nullifiers.
    if input.nf_0 == input.nf_1 {
        return Err(PoolError::DuplicateNullifier);
    }
    // 8. Commitments versus tree capacity (terminal exit).
    let terminal = check_commitments(state.next_leaf_index(), input.cm_0, input.cm_1)?;
    // 9. O(1) root lookup; an index >= 4096 or a zero root always rejects.
    trace.root_lookups += 1;
    let idx = input.root_index as usize;
    if idx >= ROOT_HISTORY_LEN || *input.root == [0u8; 32] || history[idx] != *input.root {
        return Err(PoolError::UnknownRoot);
    }
    // 10. Groth16.
    trace.proof_verifications += 1;
    if !crypto.verify_groth16(input.proof, &publics) {
        return Err(PoolError::InvalidProof);
    }
    // 11. Canonical nullifier PDAs; reject a spent nullifier.
    trace.pda_derivations += 2;
    let nfs = nullifiers.load(input.nf_0, input.nf_1)?;
    let mut nf_topup = [0u64; 2];
    for (topup, nf) in nf_topup.iter_mut().zip(nfs.iter()) {
        match nf {
            NfAccount::Spent => return Err(PoolError::NullifierSpent),
            NfAccount::System { lamports } => *topup = rent_shortfall(env.rent_min_0, *lamports),
        }
    }
    // 12. TVL accounting and solvency in exact integers against the live vault.
    let s = solvency(
        state.tracked_tvl(),
        env.vault_lamports,
        state.vault_rent_floor(),
        input.public_in,
        input.public_out,
        input.fee,
        state.deploy_ts(),
        env.now_ts,
    )?;
    Ok(TransactPlan { terminal, nf_topup, new_tvl: s.new_tvl, new_vault: s.new_vault })
}

/// A beneficiary of a vault payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payee {
    /// Account #7 (`public_out`).
    Recipient,
    /// Account #8 (`fee`).
    FeeRecipient,
}

/// Step 13 lamport movements. Aliased keys share one live balance.
pub trait LamportLedger {
    /// Error type of the runtime operations.
    type Error: From<PoolError>;
    /// (a) System `Transfer` of `amount > 0` from `payer` to nullifier PDA `i`.
    fn fund_nullifier(&mut self, i: usize, amount: u64) -> Result<(), Self::Error>;
    /// (a) System `Assign` of nullifier PDA `i` to `parnote-pool` (`invoke_signed`).
    fn assign_nullifier(&mut self, i: usize) -> Result<(), Self::Error>;
    /// (b) System `Transfer` of `amount > 0` from `depositor` to `pool_vault`.
    fn deposit(&mut self, amount: u64) -> Result<(), Self::Error>;
    /// (c) and (d) Debit `pool_vault` and credit `to` by `amount > 0`.
    fn pay_from_vault(&mut self, to: Payee, amount: u64) -> Result<(), Self::Error>;
}

/// `PROTOCOL_POOL.md` Section 5.2.3 step 13 (a) to (d), in exactly this order.
pub fn execute_lamport_flows<L: LamportLedger>(
    ledger: &mut L,
    plan: &TransactPlan,
    input: &TransactView<'_>,
) -> Result<(), L::Error> {
    for (i, topup) in plan.nf_topup.iter().enumerate() {
        if *topup > 0 {
            ledger.fund_nullifier(i, *topup)?;
        }
        ledger.assign_nullifier(i)?;
    }
    if input.public_in > 0 {
        ledger.deposit(input.public_in)?;
    }
    if input.public_out > 0 {
        ledger.pay_from_vault(Payee::Recipient, input.public_out)?;
    }
    if input.fee > 0 {
        ledger.pay_from_vault(Payee::FeeRecipient, input.fee)?;
    }
    Ok(())
}

/// Pair insert (Section 9, reference `insert_pair`): `cm_0` at `next_leaf_index`
/// and `cm_1` at `next_leaf_index + 1`, then `next_leaf_index += 2`.
///
/// The caller guarantees `next_leaf_index < 2^32` (non-terminal). The level
/// loop is written exactly as in the reference model and the spec.
#[allow(clippy::needless_range_loop)]
pub fn insert_pair<C: PoolCrypto>(
    state: &mut PoolStateAccount,
    crypto: &C,
    cm_0: &[u8; 32],
    cm_1: &[u8; 32],
) -> Result<[u8; 32], PoolError> {
    let zeros = crypto.zeros();
    let next = state.next_leaf_index();
    let mut node = crypto.hash2(cm_0, cm_1)?;
    let mut idx = next >> 1;
    for lvl in 1..TREE_DEPTH {
        if idx & 1 == 0 {
            state.filled_subtrees[lvl - 1] = node;
            node = crypto.hash2(&node, &zeros[lvl])?;
        } else {
            node = crypto.hash2(&state.filled_subtrees[lvl - 1], &node)?;
        }
        idx >>= 1;
    }
    state.set_next_leaf_index(next.checked_add(2).ok_or(PoolError::ArithmeticOverflow)?);
    state.current_root = node;
    Ok(node)
}

/// Root history update (Section 10, reference `push_root`).
pub fn push_root(state: &mut PoolStateAccount, history: &mut RootHistory, slot: u64, root: [u8; 32]) {
    let (head, last) = next_root_head(state.root_head(), state.last_root_slot(), slot);
    state.set_root_head(head);
    state.set_last_root_slot(last);
    history[head as usize & (ROOT_HISTORY_LEN - 1)] = root;
}

/// Commit after a successful step 13: `tracked_tvl`, steps 14 and 15, and the
/// step-16 return value `(leaf_idx, new_root)`.
pub fn commit_transact<C: PoolCrypto>(
    state: &mut PoolStateAccount,
    history: &mut RootHistory,
    plan: &TransactPlan,
    input: &TransactView<'_>,
    slot: u64,
    crypto: &C,
) -> Result<(u64, [u8; 32]), PoolError> {
    state.set_tracked_tvl(plan.new_tvl);
    let leaf_idx = state.next_leaf_index();
    let new_root = if plan.terminal {
        state.current_root
    } else {
        let root = insert_pair(state, crypto, input.cm_0, input.cm_1)?;
        push_root(state, history, slot, root);
        root
    };
    state.sync_accumulator = crypto.sync_step(&state.sync_accumulator, (!plan.terminal) as u8, input);
    Ok((leaf_idx, new_root))
}

/// `initialize` parameters (Section 5.1).
#[derive(Clone, Copy, Debug)]
pub struct InitParams<'a> {
    /// Canonical bump of the `PoolState` PDA.
    pub state_bump: u8,
    /// Canonical bump of the pool vault PDA.
    pub vault_bump: u8,
    /// `Clock::unix_timestamp`.
    pub deploy_ts: i64,
    /// `Clock::slot`.
    pub slot: u64,
    /// `Rent::minimum_balance(0)`.
    pub rent_min_0: u64,
    /// Address of the `RootHistory` account being bound.
    pub root_history_key: &'a [u8; 32],
}

/// `initialize` effect 3 (Section 5.1, reference `PoolState::initialize`).
pub fn initialize_state<C: PoolCrypto>(
    state: &mut PoolStateAccount,
    history: &mut RootHistory,
    crypto: &C,
    p: &InitParams<'_>,
) {
    let zeros = crypto.zeros();
    *state = PoolStateAccount::zeroed();
    state.kind = crate::constants::POOL_STATE_KIND;
    state.version = crate::constants::POOL_STATE_VERSION;
    state.state_bump = p.state_bump;
    state.vault_bump = p.vault_bump;
    state.set_deploy_ts(p.deploy_ts);
    state.set_next_leaf_index(0);
    state.set_tracked_tvl(0);
    state.set_vault_rent_floor(p.rent_min_0);
    state.root_history = *p.root_history_key;
    state.set_root_head(0);
    state.set_last_root_slot(p.slot);
    state.current_root = zeros[TREE_DEPTH];
    for (k, filled) in state.filled_subtrees.iter_mut().enumerate() {
        *filled = zeros[k + 1];
    }
    state.sync_accumulator = [0u8; 32];
    history[0] = zeros[TREE_DEPTH];
}
