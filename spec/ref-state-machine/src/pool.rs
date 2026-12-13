// SPDX-License-Identifier: CC0-1.0
//! `parnote-pool` reference model (PROTOCOL_POOL.md Sections 5 to 12).

use std::collections::BTreeMap;

pub const ROOT_HISTORY_LEN: usize = 4096;
pub const TREE_DEPTH: usize = 32;
pub const TREE_CAPACITY: u64 = 1 << 32;
pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
pub const TVL_START: u64 = 100 * LAMPORTS_PER_SOL;
pub const TVL_END: u64 = 10_000 * LAMPORTS_PER_SOL;
pub const TVL_RAMP_S: i64 = 7_776_000;
pub const FLAG_BIND_FEE_RECIPIENT: u8 = 0x01;
pub const FLAG_HAS_ADAPTER_DATA_HASH: u8 = 0x02;

/// BN254 scalar field modulus r, big-endian.
pub const R_BN254_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

pub fn is_canonical_fr(x: &[u8; 32]) -> bool {
    x.as_slice() < R_BN254_BE.as_slice()
}

pub fn pack_amounts(public_in: u64, public_out: u64, fee: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[8..16].copy_from_slice(&fee.to_be_bytes());
    out[16..24].copy_from_slice(&public_out.to_be_bytes());
    out[24..32].copy_from_slice(&public_in.to_be_bytes());
    out
}

pub fn unpack_amounts(p: &[u8; 32]) -> Option<(u64, u64, u64)> {
    if p[..8] != [0u8; 8] {
        return None;
    }
    let f = |r: std::ops::Range<usize>| u64::from_be_bytes(p[r].try_into().unwrap());
    Some((f(24..32), f(16..24), f(8..16)))
}

pub fn tvl_cap(deploy_ts: i64, now_ts: i64) -> u64 {
    let elapsed = now_ts as i128 - deploy_ts as i128;
    if elapsed <= 0 {
        return TVL_START;
    }
    if elapsed >= TVL_RAMP_S as i128 {
        return u64::MAX;
    }
    (TVL_START as u128 + (TVL_END - TVL_START) as u128 * elapsed as u128 / TVL_RAMP_S as u128) as u64
}

/// Cryptographic oracle. Production uses Poseidon, SHA-256 and the Groth16 syscalls;
/// tests use [`crate::toy::ToyPoolCrypto`].
pub trait PoolCrypto {
    fn hash2(&self, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32];
    fn ext_hash(&self, input: &TransactInput, keys: &AccountKeys) -> [u8; 32];
    fn verify_groth16(&self, proof: &[u8; 128], publics: &[[u8; 32]; 7]) -> bool;
    fn sync_step(&self, acc: &[u8; 32], inserted: u8, input: &TransactInput) -> [u8; 32];
}

/// Account key identities (32-byte keys in production; small ids in the model).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(pub u32);

/// Reserved identities of the pool's own accounts in a `transact` call
/// (accounts #0 to #4 of PROTOCOL_POOL.md Section 5.2.1). `KEY_NF_0` / `KEY_NF_1`
/// stand for "the address passed as this call's `nf_0` / `nf_1` PDA".
pub const KEY_POOL_STATE: Key = Key(u32::MAX);
pub const KEY_ROOT_HISTORY: Key = Key(u32::MAX - 1);
pub const KEY_POOL_VAULT: Key = Key(u32::MAX - 2);
pub const KEY_NF_0: Key = Key(u32::MAX - 3);
pub const KEY_NF_1: Key = Key(u32::MAX - 4);
pub const POOL_OWN_ACCOUNTS: [Key; 5] = [KEY_POOL_STATE, KEY_ROOT_HISTORY, KEY_POOL_VAULT, KEY_NF_0, KEY_NF_1];

#[derive(Clone, Copy, Debug)]
pub struct AccountKeys {
    pub payer: Key,
    pub depositor: Key,
    pub recipient: Key,
    pub fee_recipient: Key,
    /// Whether account #7 (`recipient`) carries the signer privilege. Only the program
    /// that owns a PDA can set this for the PDA (`invoke_signed`); a keypair sets it by
    /// signing the transaction.
    pub recipient_is_signer: bool,
}

#[derive(Clone, Debug)]
pub struct TransactInput {
    pub proof: [u8; 128],
    pub root: [u8; 32],
    pub nf_0: [u8; 32],
    pub nf_1: [u8; 32],
    pub cm_0: [u8; 32],
    pub cm_1: [u8; 32],
    pub public_in: u64,
    pub public_out: u64,
    pub fee: u64,
    pub root_index: u16,
    pub flags: u8,
    pub adapter_data_hash: Option<[u8; 32]>,
    pub ct: [u8; 178],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolError {
    ReservedFlags,
    AdapterHashMismatch,
    BothPublicAmounts,
    NonCanonicalInput,
    DuplicateNullifier,
    BadCommitments,
    UnknownRoot,
    InvalidProof,
    NullifierSpent,
    InsufficientFunds,
    Insolvent,
    TvlCapExceeded,
    /// `payer`, or a used `depositor` / `recipient` / `fee_recipient`, equals one of the
    /// pool's own accounts (Section 5.2.1).
    ForbiddenAlias,
    /// `public_out > 0 && flags & FLAG_HAS_ADAPTER_DATA_HASH != 0` but `recipient` did not sign
    /// (Section 5.2.1; closes the instruction-ripping / vault-bricking attack).
    RecipientNotSigner,
    /// A pool exit (`public_out` or `fee`) would leave the payee below its rent-exempt minimum
    /// (`0x501D`, with aliasing deferral when `recipient == fee_recipient && fee > 0`).
    PayeeBelowRent,
}

/// Counters proving the mandated check order (canonical `< r` first).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    pub root_lookups: u32,
    pub proof_verifications: u32,
    pub pda_derivations: u32,
}

/// Nullifier PDA account state as seen by the runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NfAccount {
    /// System-owned, zero data, possibly pre-funded with griefing dust.
    System { lamports: u64 },
    /// Owned by parnote-pool: the nullifier is spent.
    Spent { lamports: u64 },
}

#[derive(Clone, Debug)]
pub struct PoolState {
    pub deploy_ts: i64,
    pub next_leaf_index: u64,
    pub tracked_tvl: u64,
    pub vault_rent_floor: u64,
    pub vault_lamports: u64,
    pub root_history: Vec<[u8; 32]>,
    pub root_head: u16,
    pub last_root_slot: u64,
    pub current_root: [u8; 32],
    pub filled_subtrees: [[u8; 32]; TREE_DEPTH],
    pub zeros: [[u8; 32]; TREE_DEPTH + 1],
    pub sync_accumulator: [u8; 32],
    /// Nullifier PDA accounts keyed by nullifier bytes.
    pub nf_accounts: BTreeMap<[u8; 32], NfAccount>,
    /// External account balances (payer, depositor, recipient, fee recipient, donors).
    pub balances: BTreeMap<Key, u64>,
    pub rent_min_0: u64,
}

impl PoolState {
    /// `initialize`: RootHistory zero-filled, `history[0] = empty_root`, vault funded with the rent floor.
    pub fn initialize<C: PoolCrypto>(c: &C, deploy_ts: i64, slot: u64, rent_min_0: u64) -> Self {
        let mut zeros = [[0u8; 32]; TREE_DEPTH + 1];
        for i in 0..TREE_DEPTH {
            zeros[i + 1] = c.hash2(&zeros[i], &zeros[i]);
        }
        let mut root_history = vec![[0u8; 32]; ROOT_HISTORY_LEN];
        root_history[0] = zeros[TREE_DEPTH];
        let mut filled = [[0u8; 32]; TREE_DEPTH];
        filled.copy_from_slice(&zeros[..TREE_DEPTH]);
        PoolState {
            deploy_ts,
            next_leaf_index: 0,
            tracked_tvl: 0,
            vault_rent_floor: rent_min_0,
            vault_lamports: rent_min_0,
            root_history,
            root_head: 0,
            last_root_slot: slot,
            current_root: zeros[TREE_DEPTH],
            filled_subtrees: filled,
            zeros,
            sync_accumulator: [0u8; 32],
            nf_accounts: BTreeMap::new(),
            balances: BTreeMap::new(),
            rent_min_0,
        }
    }

    pub fn balance(&self, k: Key) -> u64 {
        *self.balances.get(&k).unwrap_or(&0)
    }

    /// Total lamports in the modelled universe (conservation check).
    pub fn total_lamports(&self) -> u128 {
        let nf: u128 = self
            .nf_accounts
            .values()
            .map(|a| match a {
                NfAccount::System { lamports } | NfAccount::Spent { lamports } => *lamports as u128,
            })
            .sum();
        self.vault_lamports as u128 + nf + self.balances.values().map(|x| *x as u128).sum::<u128>()
    }

    /// Anyone may donate lamports to the pool vault; they are never tracked.
    pub fn donate_to_vault(&mut self, from: Key, amount: u64) -> bool {
        let b = self.balance(from);
        if b < amount {
            return false;
        }
        self.balances.insert(from, b - amount);
        self.vault_lamports += amount;
        true
    }

    /// Anyone may pre-fund a nullifier PDA address with dust (1-lamport griefing attempt).
    pub fn grief_nullifier(&mut self, from: Key, nf: [u8; 32], amount: u64) -> bool {
        let b = self.balance(from);
        if b < amount {
            return false;
        }
        let e = self.nf_accounts.entry(nf).or_insert(NfAccount::System { lamports: 0 });
        match e {
            NfAccount::System { lamports } | NfAccount::Spent { lamports } => *lamports += amount,
        }
        self.balances.insert(from, b - amount);
        true
    }

    /// `transact` (PROTOCOL_POOL.md Section 5). All-or-nothing: on error the state is unchanged.
    pub fn transact<C: PoolCrypto>(
        &mut self,
        c: &C,
        now_ts: i64,
        slot: u64,
        input: &TransactInput,
        keys: &AccountKeys,
        trace: &mut Trace,
    ) -> Result<(u64, [u8; 32]), PoolError> {
        self.transact_impl(c, now_ts, slot, input, keys, None, trace)
    }

    /// `transact` enforcing `PayeeBelowRent` (`0x501D`) on pool exits with aliasing deferral when
    /// `recipient == fee_recipient && fee > 0` (matches `parnote-pool` processor `pay_from_vault`).
    #[allow(clippy::too_many_arguments)]
    pub fn transact_with_payee_rent<C: PoolCrypto>(
        &mut self,
        c: &C,
        now_ts: i64,
        slot: u64,
        input: &TransactInput,
        keys: &AccountKeys,
        recipient_rent_min: u64,
        fee_recipient_rent_min: u64,
        trace: &mut Trace,
    ) -> Result<(u64, [u8; 32]), PoolError> {
        self.transact_impl(c, now_ts, slot, input, keys, Some((recipient_rent_min, fee_recipient_rent_min)), trace)
    }

    #[allow(clippy::too_many_arguments)]
    fn transact_impl<C: PoolCrypto>(
        &mut self,
        c: &C,
        now_ts: i64,
        slot: u64,
        input: &TransactInput,
        keys: &AccountKeys,
        payee_rent_mins: Option<(u64, u64)>,
        trace: &mut Trace,
    ) -> Result<(u64, [u8; 32]), PoolError> {
        // 1-2. parse, flags
        if input.flags & !(FLAG_BIND_FEE_RECIPIENT | FLAG_HAS_ADAPTER_DATA_HASH) != 0 {
            return Err(PoolError::ReservedFlags);
        }
        if (input.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0) != input.adapter_data_hash.is_some() {
            return Err(PoolError::AdapterHashMismatch);
        }
        // 3. amounts, then the account rules that depend on which amounts are used
        if input.public_in > 0 && input.public_out > 0 {
            return Err(PoolError::BothPublicAmounts);
        }
        let own = |k: Key| POOL_OWN_ACCOUNTS.contains(&k);
        if own(keys.payer)
            || (input.public_in > 0 && own(keys.depositor))
            || (input.public_out > 0 && own(keys.recipient))
            || (input.fee > 0 && own(keys.fee_recipient))
        {
            return Err(PoolError::ForbiddenAlias);
        }
        if input.public_out > 0 && input.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0 && !keys.recipient_is_signer {
            return Err(PoolError::RecipientNotSigner);
        }
        // 4-6. pack, ext_hash, canonical < r on all 7 public inputs BEFORE any PDA / root / proof work
        let packed = pack_amounts(input.public_in, input.public_out, input.fee);
        let ext = c.ext_hash(input, keys);
        let publics = [input.root, input.nf_0, input.nf_1, input.cm_0, input.cm_1, packed, ext];
        if !publics.iter().all(is_canonical_fr) {
            return Err(PoolError::NonCanonicalInput);
        }
        // 7. distinct nullifiers
        if input.nf_0 == input.nf_1 {
            return Err(PoolError::DuplicateNullifier);
        }
        // 8. commitments vs tree capacity (terminal exit)
        let terminal = self.next_leaf_index == TREE_CAPACITY;
        let zero = [0u8; 32];
        let cm_ok = if terminal {
            input.cm_0 == zero && input.cm_1 == zero
        } else {
            input.cm_0 != zero && input.cm_1 != zero
        };
        if !cm_ok {
            return Err(PoolError::BadCommitments);
        }
        // 9. O(1) root lookup
        trace.root_lookups += 1;
        let idx = input.root_index as usize;
        if idx >= ROOT_HISTORY_LEN || input.root == zero || self.root_history[idx] != input.root {
            return Err(PoolError::UnknownRoot);
        }
        // 10. Groth16
        trace.proof_verifications += 1;
        if !c.verify_groth16(&input.proof, &publics) {
            return Err(PoolError::InvalidProof);
        }
        // 11. canonical nullifier PDAs (find_program_address, never a caller bump)
        trace.pda_derivations += 2;
        for nf in [&input.nf_0, &input.nf_1] {
            if matches!(self.nf_accounts.get(nf), Some(NfAccount::Spent { .. })) {
                return Err(PoolError::NullifierSpent);
            }
        }
        let topup = |a: Option<&NfAccount>, rent: u64| match a {
            Some(NfAccount::System { lamports }) => rent.saturating_sub(*lamports),
            _ => rent,
        };
        let need_0 = topup(self.nf_accounts.get(&input.nf_0), self.rent_min_0);
        let need_1 = topup(self.nf_accounts.get(&input.nf_1), self.rent_min_0);
        // 12. TVL accounting and solvency, in exact integers, against the live vault balance.
        //     A shortfall (`vault + public_in < public_out + fee`) is a rejection, never a wrap.
        let new_tvl = (self.tracked_tvl as u128 + input.public_in as u128)
            .checked_sub(input.public_out as u128 + input.fee as u128)
            .ok_or(PoolError::Insolvent)?;
        if new_tvl > u64::MAX as u128 {
            return Err(PoolError::TvlCapExceeded);
        }
        let new_tvl = new_tvl as u64;
        if new_tvl > self.tracked_tvl && new_tvl > tvl_cap(self.deploy_ts, now_ts) {
            return Err(PoolError::TvlCapExceeded);
        }
        let new_vault = (self.vault_lamports as u128 + input.public_in as u128)
            .checked_sub(input.public_out as u128 + input.fee as u128)
            .ok_or(PoolError::Insolvent)?;
        if new_vault < new_tvl as u128 + self.vault_rent_floor as u128 {
            return Err(PoolError::Insolvent);
        }
        // 13. Lamport flows in the mandated order, each against live balances:
        //     (a) nullifier rent shortfall from payer, (b) deposit depositor -> vault,
        //     (c) vault -> recipient, (d) vault -> fee_recipient. Aliased keys share one balance.
        let mut bal = self.balances.clone();
        let mut vault = self.vault_lamports as u128;
        let mut debit = |k: Key, amt: u64| -> Result<(), PoolError> {
            let b = bal.get(&k).copied().unwrap_or(0);
            if b < amt {
                return Err(PoolError::InsufficientFunds);
            }
            bal.insert(k, b - amt);
            Ok(())
        };
        debit(keys.payer, need_0 + need_1)?; // (a)
        if input.public_in > 0 {
            debit(keys.depositor, input.public_in)?; // (b)
            vault += input.public_in as u128;
        }
        let mut credit = |k: Key, amt: u64| -> u64 {
            let entry = bal.entry(k).or_insert(0);
            *entry += amt;
            *entry
        };
        if input.public_out > 0 {
            let defer_aliased_rent = input.fee > 0 && keys.recipient == keys.fee_recipient;
            vault = vault.checked_sub(input.public_out as u128).expect("step 12 guarantees (c)"); // (c)
            let post = credit(keys.recipient, input.public_out);
            if let Some((rcpt_min, _)) = payee_rent_mins {
                if !defer_aliased_rent && post < rcpt_min {
                    return Err(PoolError::PayeeBelowRent);
                }
            }
        }
        if input.fee > 0 {
            vault = vault.checked_sub(input.fee as u128).expect("step 12 guarantees (d)"); // (d)
            let post = credit(keys.fee_recipient, input.fee);
            if let Some((_, fee_min)) = payee_rent_mins {
                if post < fee_min {
                    return Err(PoolError::PayeeBelowRent);
                }
            }
        }
        assert_eq!(vault, new_vault, "live step order reproduces the step-12 balance");

        // ---- commit (no failure past this point) ----
        self.balances = bal;
        for (nf, need) in [(input.nf_0, need_0), (input.nf_1, need_1)] {
            let prev = match self.nf_accounts.get(&nf) {
                Some(NfAccount::System { lamports }) => *lamports,
                _ => 0,
            };
            self.nf_accounts.insert(nf, NfAccount::Spent { lamports: prev + need });
        }
        self.tracked_tvl = new_tvl;
        self.vault_lamports = new_vault as u64;
        let leaf_idx = self.next_leaf_index;
        let new_root = if terminal {
            self.current_root
        } else {
            let root = self.insert_pair(c, &input.cm_0, &input.cm_1);
            self.push_root(slot, root);
            root
        };
        self.sync_accumulator = c.sync_step(&self.sync_accumulator, (!terminal) as u8, input);
        Ok((leaf_idx, new_root))
    }

    fn insert_pair<C: PoolCrypto>(&mut self, c: &C, cm_0: &[u8; 32], cm_1: &[u8; 32]) -> [u8; 32] {
        let mut node = c.hash2(cm_0, cm_1);
        let mut idx = self.next_leaf_index >> 1;
        for lvl in 1..TREE_DEPTH {
            if idx & 1 == 0 {
                self.filled_subtrees[lvl] = node;
                node = c.hash2(&node, &self.zeros[lvl]);
            } else {
                node = c.hash2(&self.filled_subtrees[lvl], &node);
            }
            idx >>= 1;
        }
        self.next_leaf_index += 2;
        self.current_root = node;
        node
    }

    /// Same-slot root update overwrites `ring[head]`; a later slot advances `head`.
    pub fn push_root(&mut self, slot: u64, root: [u8; 32]) {
        if slot > self.last_root_slot {
            self.root_head = ((self.root_head as usize + 1) & (ROOT_HISTORY_LEN - 1)) as u16;
            self.last_root_slot = slot;
        }
        self.root_history[self.root_head as usize] = root;
    }

    /// Test hook: jump the tree to a given (even) leaf index without inserting.
    pub fn set_next_leaf_index_for_test(&mut self, n: u64) {
        assert!(n % 2 == 0 && n <= TREE_CAPACITY);
        self.next_leaf_index = n;
    }
}
