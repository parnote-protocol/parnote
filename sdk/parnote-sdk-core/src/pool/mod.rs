// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-pool` client: `transact` encoding (`PROTOCOL_POOL.md` Section 5.2),
//! `ext_hash` (Section 6), the `PoolState` view (Section 4.1), the sync
//! accumulator (Section 11) and return data (Section 12).

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::{
    consts::*,
    crypto::bn254::{is_canonical, pack_amounts, truncate248},
    error::{Result, err},
    solana::{
        message::{AccountMeta, Instruction},
        pubkey::{Pubkey, well_known::SYSTEM_PROGRAM},
        rent::{RentFloor, check_credit},
    },
};

/// `["pool-state"]` PDA.
pub fn pool_state_pda(pool_program: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"pool-state"], pool_program)
}

/// `["pool-vault"]` PDA.
pub fn pool_vault_pda(pool_program: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"pool-vault"], pool_program)
}

/// `["nf", nf]` PDA (canonical bump, uncapped search).
pub fn nullifier_pda(pool_program: &Pubkey, nf: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"nf", nf], pool_program)
}

/// `recipient_signer_required(flags, public_out)` (Section 5.2.1 rule 4).
pub fn recipient_signer_required(flags: u8, public_out: u64) -> bool {
    public_out > 0 && flags & FLAG_HAS_ADAPTER_DATA_HASH != 0
}

/// `TransactArgs` of `CPI_INTERFACE.md` Section 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactArgs {
    pub proof: [u8; PROOF_LEN],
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
    pub ct_0: [u8; CT_LEN],
    pub ct_1: [u8; CT_LEN],
    pub adapter_data_hash: Option<[u8; 32]>,
}

impl TransactArgs {
    /// The 493 field bytes (Section 5.2.2 bytes 1 to 493) with the given flags byte.
    pub fn fields(&self, flags: u8) -> [u8; TRANSACT_FIELDS_LEN] {
        let mut d = [0u8; TRANSACT_FIELDS_LEN];
        d[0..128].copy_from_slice(&self.proof);
        d[128..160].copy_from_slice(&self.root);
        d[160..192].copy_from_slice(&self.nf_0);
        d[192..224].copy_from_slice(&self.nf_1);
        d[224..256].copy_from_slice(&self.cm_0);
        d[256..288].copy_from_slice(&self.cm_1);
        d[288..296].copy_from_slice(&self.public_in.to_le_bytes());
        d[296..304].copy_from_slice(&self.public_out.to_le_bytes());
        d[304..312].copy_from_slice(&self.fee.to_le_bytes());
        d[312..314].copy_from_slice(&self.root_index.to_le_bytes());
        d[314] = flags;
        d[315..404].copy_from_slice(&self.ct_0);
        d[404..493].copy_from_slice(&self.ct_1);
        d
    }

    /// Top-level `transact` data: `0x01 || fields || adapter_data_hash?` (494 or 526 bytes).
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate_static()?;
        let mut d = Vec::with_capacity(TRANSACT_DATA_LEN_ADAPTER);
        d.push(0x01);
        d.extend_from_slice(&self.fields(self.flags));
        match (self.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0, &self.adapter_data_hash) {
            (true, Some(h)) => d.extend_from_slice(h),
            (false, None) => {}
            _ => return Err(err!(Refused, "adapter_data_hash presence must match flags bit 1")),
        }
        Ok(d)
    }

    /// Parses 494 / 526 bytes of `transact` data.
    pub fn decode(d: &[u8]) -> Result<Self> {
        if d.first() != Some(&0x01) || (d.len() != TRANSACT_DATA_LEN && d.len() != TRANSACT_DATA_LEN_ADAPTER) {
            return Err(err!(Encoding, "not transact data ({} bytes)", d.len()));
        }
        let mut a = Self::decode_fields(&d[1..1 + TRANSACT_FIELDS_LEN])?;
        let has = a.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0;
        match (has, d.len()) {
            (true, TRANSACT_DATA_LEN_ADAPTER) => a.adapter_data_hash = Some(d[494..526].try_into().expect("32")),
            (false, TRANSACT_DATA_LEN) => {}
            _ => return Err(err!(Encoding, "transact length does not match flags bit 1")),
        }
        Ok(a)
    }

    /// Parses the 493 field bytes (used for adapter instruction data).
    pub fn decode_fields(f: &[u8]) -> Result<Self> {
        if f.len() != TRANSACT_FIELDS_LEN {
            return Err(err!(Encoding, "transact fields must be 493 bytes"));
        }
        let b32 = |o: usize| -> [u8; 32] { f[o..o + 32].try_into().expect("32") };
        let u = |o: usize| u64::from_le_bytes(f[o..o + 8].try_into().expect("8"));
        Ok(TransactArgs {
            proof: f[0..128].try_into().expect("128"),
            root: b32(128),
            nf_0: b32(160),
            nf_1: b32(192),
            cm_0: b32(224),
            cm_1: b32(256),
            public_in: u(288),
            public_out: u(296),
            fee: u(304),
            root_index: u16::from_le_bytes([f[312], f[313]]),
            flags: f[314],
            ct_0: f[315..404].try_into().expect("89"),
            ct_1: f[404..493].try_into().expect("89"),
            adapter_data_hash: None,
        })
    }

    /// Checks the pool would apply before Groth16 (steps 2, 3 amount rule, 6, 7).
    pub fn validate_static(&self) -> Result<()> {
        if self.flags & !0x03 != 0 {
            return Err(err!(Refused, "reserved flag bits set"));
        }
        if self.public_in > 0 && self.public_out > 0 {
            return Err(err!(Refused, "public_in and public_out are both non-zero"));
        }
        let packed = pack_amounts(self.public_in, self.public_out, self.fee);
        for x in [&self.root, &self.nf_0, &self.nf_1, &self.cm_0, &self.cm_1, &packed] {
            if !is_canonical(x) {
                return Err(err!(Refused, "non-canonical public input"));
            }
        }
        if self.nf_0 == self.nf_1 {
            return Err(err!(Refused, "duplicate nullifiers"));
        }
        if self.root_index as usize >= ROOT_HISTORY_LEN || self.root == [0u8; 32] {
            return Err(err!(Refused, "root index out of range or zero root"));
        }
        Ok(())
    }

    /// `SHA256("parnote-ct-v3" || ct_0 || ct_1)`.
    pub fn ct_hash(&self) -> [u8; 32] {
        ct_hash(&self.ct_0, &self.ct_1)
    }
}

/// `SHA256("parnote-ct-v3" || ct_0[89] || ct_1[89])`.
pub fn ct_hash(ct_0: &[u8; CT_LEN], ct_1: &[u8; CT_LEN]) -> [u8; 32] {
    Sha256::new().chain_update(CT_TAG).chain_update(ct_0).chain_update(ct_1).finalize().into()
}

/// Inputs of `ext_hash` (raw keys; the conditional zeroing is applied here).
#[derive(Clone, Copy, Debug)]
pub struct ExtInputs<'a> {
    pub program_id: &'a Pubkey,
    pub flags: u8,
    pub depositor: &'a Pubkey,
    pub recipient: &'a Pubkey,
    pub fee_recipient: &'a Pubkey,
    pub adapter_data_hash: Option<&'a [u8; 32]>,
    pub public_in: u64,
    pub public_out: u64,
    pub fee: u64,
    pub ct_0: &'a [u8; CT_LEN],
    pub ct_1: &'a [u8; CT_LEN],
}

/// The 231-byte `ext_hash` preimage.
pub fn ext_preimage(i: &ExtInputs<'_>) -> Result<Vec<u8>> {
    if i.flags & !0x03 != 0 {
        return Err(err!(Refused, "reserved flag bits set"));
    }
    let z = [0u8; 32];
    let mut p = Vec::with_capacity(231);
    p.extend_from_slice(EXT_TAG);
    p.extend_from_slice(&i.program_id.0);
    p.push(i.flags);
    p.extend_from_slice(if i.public_in > 0 { &i.depositor.0 } else { &z });
    p.extend_from_slice(if i.public_out > 0 { &i.recipient.0 } else { &z });
    p.extend_from_slice(if i.flags & FLAG_BIND_FEE_RECIPIENT != 0 { &i.fee_recipient.0 } else { &z });
    if i.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0 {
        p.extend_from_slice(i.adapter_data_hash.ok_or_else(|| err!(Refused, "flags bit 1 needs adapter_data_hash"))?);
    } else {
        p.extend_from_slice(&z);
    }
    p.extend_from_slice(&i.public_in.to_le_bytes());
    p.extend_from_slice(&i.public_out.to_le_bytes());
    p.extend_from_slice(&i.fee.to_le_bytes());
    p.extend_from_slice(&ct_hash(i.ct_0, i.ct_1));
    debug_assert_eq!(p.len(), 231);
    Ok(p)
}

/// `ext_hash = Truncate248_MSB(SHA256(preimage))`.
pub fn ext_hash(i: &ExtInputs<'_>) -> Result<[u8; 32]> {
    let full: [u8; 32] = Sha256::digest(ext_preimage(i)?).into();
    Ok(truncate248(&full))
}

/// Accounts #5 to #8 of `transact` with signer flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactKeys {
    pub payer: Pubkey,
    pub depositor: Pubkey,
    pub depositor_signs: bool,
    pub recipient: Pubkey,
    pub recipient_signs: bool,
    pub fee_recipient: Pubkey,
}

impl TransactKeys {
    /// Unused positions repeat `payer` (keeps lookup tables small, rule 1).
    pub fn payer_only(payer: Pubkey) -> Self {
        TransactKeys {
            payer,
            depositor: payer,
            depositor_signs: false,
            recipient: payer,
            recipient_signs: false,
            fee_recipient: payer,
        }
    }
}

/// Addresses of one pool deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolAccounts {
    pub program_id: Pubkey,
    pub pool_state: Pubkey,
    pub pool_vault: Pubkey,
    /// `PoolState.root_history` as read from chain (the SDK pins the program, not this address).
    pub root_history: Pubkey,
}

impl PoolAccounts {
    /// Constructs [`PoolAccounts`] from a verified on-chain [`crate::pins::VerifiedPins`] witness.
    /// Production and FFI callers should use this constructor.
    pub fn from_verified(pins: &crate::pins::VerifiedPins, root_history: Pubkey) -> Self {
        Self::new(pins.pins().pool().program_id, root_history)
    }

    /// Raw constructor for tests and devnet harnesses; production callers
    /// should use [`PoolAccounts::from_verified`].
    pub fn new(program_id: Pubkey, root_history: Pubkey) -> Self {
        PoolAccounts {
            program_id,
            pool_state: pool_state_pda(&program_id).0,
            pool_vault: pool_vault_pda(&program_id).0,
            root_history,
        }
    }
}

/// The 10-account top-level `transact` instruction.
pub fn transact_ix(pool: &PoolAccounts, args: &TransactArgs, k: &TransactKeys) -> Result<Instruction> {
    let data = args.encode()?;
    let (nf0, _) = nullifier_pda(&pool.program_id, &args.nf_0);
    let (nf1, _) = nullifier_pda(&pool.program_id, &args.nf_1);
    let forbidden = [pool.pool_state, pool.root_history, pool.pool_vault, nf0, nf1];
    let used = [
        (true, k.payer),
        (args.public_in > 0, k.depositor),
        (args.public_out > 0, k.recipient),
        (args.fee > 0, k.fee_recipient),
    ];
    for (u, key) in used {
        if u && forbidden.contains(&key) {
            return Err(err!(Refused, "{key} aliases a pool account (rule 2)"));
        }
    }
    if args.public_in > 0 && !k.depositor_signs {
        return Err(err!(Refused, "deposit needs the depositor signature"));
    }
    if recipient_signer_required(args.flags, args.public_out) && !k.recipient_signs {
        return Err(err!(Refused, "adapter-bound withdrawal needs the recipient signature (rule 4)"));
    }
    Ok(Instruction {
        program_id: pool.program_id,
        accounts: alloc::vec![
            AccountMeta::writable(pool.pool_state, false),
            AccountMeta::writable(pool.root_history, false),
            AccountMeta::writable(pool.pool_vault, false),
            AccountMeta::writable(nf0, false),
            AccountMeta::writable(nf1, false),
            AccountMeta::writable(k.payer, true),
            AccountMeta::writable(k.depositor, k.depositor_signs),
            AccountMeta::writable(k.recipient, k.recipient_signs),
            AccountMeta::writable(k.fee_recipient, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    })
}

/// Live balances the SDK checks before a withdrawal or fee payment (E-3).
#[derive(Clone, Copy, Debug)]
pub struct PayeeBalances {
    pub recipient: u64,
    pub fee_recipient: u64,
}

/// SDK-side guards for a plain (non-adapter) `transact`:
/// - never pay a sub-rent amount to an empty account (SIMD-0392, Gate 2 `E-3`);
/// - never produce a proof with `flags & 0x02 == 0` that pays an
///   adapter-controlled (off-curve, program-derived) account
///   (`CPI_INTERFACE.md` Section 3 item 4).
pub fn check_plain_transact(
    args: &TransactArgs,
    k: &TransactKeys,
    bal: &PayeeBalances,
    rent: &RentFloor,
) -> Result<()> {
    if args.public_out > 0 {
        if args.flags & FLAG_HAS_ADAPTER_DATA_HASH == 0 && !k.recipient.is_on_curve() {
            return Err(err!(Refused, "plain withdrawal to an off-curve (program-derived) recipient"));
        }
        // Track 1 PROTOCOL_POOL.md Section 5.2.1: when `recipient == fee_recipient && fee > 0`,
        // the payee's rent-exemption check applies to the combined credit (`public_out + fee`).
        let credit = if k.fee_recipient == k.recipient && args.fee > 0 {
            args.public_out.saturating_add(args.fee)
        } else {
            args.public_out
        };
        check_credit("recipient", bal.recipient, credit, rent)?;
    }
    if args.fee > 0 {
        let fee_balance = if k.fee_recipient == k.recipient && args.public_out > 0 {
            bal.recipient.saturating_add(args.public_out)
        } else {
            bal.fee_recipient
        };
        check_credit("fee_recipient", fee_balance, args.fee, rent)?;
    }
    Ok(())
}

/// The 40-byte return data `(leaf_idx, new_root)`.
pub fn parse_return_data(program_id: &Pubkey, returning: &Pubkey, d: &[u8]) -> Result<(u64, [u8; 32])> {
    if returning != program_id || d.len() != 40 {
        return Err(err!(Encoding, "return data not from the pool or not 40 bytes"));
    }
    Ok((u64::from_le_bytes(d[..8].try_into().expect("8")), d[8..40].try_into().expect("32")))
}

/// One sync accumulator step (Section 11).
pub fn sync_step(acc: &[u8; 32], inserted: bool, a: &TransactArgs) -> [u8; 32] {
    sync_step_raw(acc, inserted, &a.cm_0, &a.cm_1, &a.nf_0, &a.nf_1, &a.ct_0, &a.ct_1)
}

#[allow(clippy::too_many_arguments)]
pub fn sync_step_raw(
    acc: &[u8; 32],
    inserted: bool,
    cm_0: &[u8; 32],
    cm_1: &[u8; 32],
    nf_0: &[u8; 32],
    nf_1: &[u8; 32],
    ct_0: &[u8; CT_LEN],
    ct_1: &[u8; CT_LEN],
) -> [u8; 32] {
    Sha256::new()
        .chain_update(SYNC_TAG)
        .chain_update(acc)
        .chain_update([inserted as u8])
        .chain_update(cm_0)
        .chain_update(cm_1)
        .chain_update(nf_0)
        .chain_update(nf_1)
        .chain_update(ct_0)
        .chain_update(ct_1)
        .finalize()
        .into()
}

/// `cap(now)` (Section 8).
pub fn tvl_cap(deploy_ts: i64, now: i64) -> u64 {
    let dt = now as i128 - deploy_ts as i128;
    if dt <= 0 {
        return TVL_START;
    }
    if dt >= TVL_RAMP_S as i128 {
        return u64::MAX;
    }
    let add = (TVL_END - TVL_START) as u128 * dt as u128 / TVL_RAMP_S as u128;
    TVL_START + add as u64
}

/// `true` iff the cap does not reject a move from `tracked` to `new_tvl` at `now`.
pub fn tvl_accept(deploy_ts: i64, now: i64, tracked: u64, new_tvl: u64) -> bool {
    new_tvl <= tracked || new_tvl <= tvl_cap(deploy_ts, now)
}

/// The 1,144-byte `PoolState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolState {
    pub state_bump: u8,
    pub vault_bump: u8,
    pub deploy_ts: i64,
    pub next_leaf_index: u64,
    pub tracked_tvl: u64,
    pub vault_rent_floor: u64,
    pub root_history: Pubkey,
    pub root_head: u16,
    pub last_root_slot: u64,
    pub current_root: [u8; 32],
    pub filled_subtrees: Vec<[u8; 32]>,
    pub sync_accumulator: [u8; 32],
}

impl PoolState {
    /// Decodes and validates header, version, reserved bytes and invariants.
    pub fn decode(d: &[u8]) -> Result<Self> {
        if d.len() != POOL_STATE_LEN {
            return Err(err!(Encoding, "PoolState must be 1,144 bytes, got {}", d.len()));
        }
        if d[0] != 0x01 || d[1] != 3 || d[4..8] != [0; 4] || d[74..80] != [0; 6] {
            return Err(err!(Encoding, "PoolState kind/version/reserved mismatch"));
        }
        let u = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
        let b32 = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().expect("32") };
        let s = PoolState {
            state_bump: d[2],
            vault_bump: d[3],
            deploy_ts: u(8) as i64,
            next_leaf_index: u(16),
            tracked_tvl: u(24),
            vault_rent_floor: u(32),
            root_history: Pubkey(b32(40)),
            root_head: u16::from_le_bytes([d[72], d[73]]),
            last_root_slot: u(80),
            current_root: b32(88),
            filled_subtrees: (1..32).map(|k| b32(120 + 32 * (k - 1))).collect(),
            sync_accumulator: b32(1112),
        };
        if !s.next_leaf_index.is_multiple_of(2) || s.next_leaf_index > TREE_CAPACITY || s.root_head as usize >= 4096 {
            return Err(err!(Encoding, "PoolState invariants violated"));
        }
        Ok(s)
    }
}

/// Where a `transact` was found in a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransactLocation {
    TopLevel { index: u8 },
    Inner { outer_index: u8, inner_index: u8 },
}
