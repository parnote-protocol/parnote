// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-pool` instruction builders, the `DEVNET_TEST_ONLY` proof fixtures,
//! `ext_hash` (Section 6), the sync accumulator (Section 11) and the 1,144-byte
//! `PoolState` view (Section 4.1).

use std::{collections::BTreeMap, sync::OnceLock};

use serde_json::Value;
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use crate::{
    consts::{SYSTEM, pool_id},
    hex, hex32,
};

pub const POOL_STATE_LEN: usize = 1_144;
pub const ROOT_HISTORY_LEN: usize = 4_096;
pub const ROOT_HISTORY_BYTES: usize = 131_072;
pub const CT_LEN: usize = 89;
pub const FIELDS_LEN: usize = 493;

/// `R_BN254`, big-endian.
pub const R_BN254: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8,
    0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// `zeros[32]`, the empty Merkle root (`spec/vectors` `merkle.zero_subtrees`).
pub const EMPTY_ROOT: &str = "2f68a1c58e257e42a17a6c61dff5551ed560b9922ab119d5ac8e184c9734ead9";

pub fn pda(seeds: &[&[u8]]) -> (Address, u8) {
    Address::find_program_address(seeds, &pool_id())
}

/// The `["pool-state"]` PDA (derived once per process).
pub fn pool_state() -> Address {
    static A: OnceLock<Address> = OnceLock::new();
    *A.get_or_init(|| pda(&[b"pool-state"]).0)
}

/// The `["pool-vault"]` PDA (derived once per process).
pub fn pool_vault() -> Address {
    static A: OnceLock<Address> = OnceLock::new();
    *A.get_or_init(|| pda(&[b"pool-vault"]).0)
}

/// Bound of each PDA memo table (cleared when full, so a long campaign keeps a
/// bounded RSS).
pub const PDA_CACHE_MAX: usize = 65_536;

/// The `["nf", nf]` PDA (memoized: the fuzzer derives the same few thousand
/// nullifier PDAs millions of times).
pub fn nf_pda(nf: &[u8; 32]) -> Address {
    static M: OnceLock<std::sync::Mutex<BTreeMap<[u8; 32], Address>>> = OnceLock::new();
    let m = M.get_or_init(Default::default);
    if let Some(a) = m.lock().expect("nf_pda cache").get(nf) {
        return *a;
    }
    let a = pda(&[b"nf", nf]).0;
    let mut g = m.lock().expect("nf_pda cache");
    if g.len() >= PDA_CACHE_MAX {
        g.clear();
    }
    g.insert(*nf, a);
    a
}

/// A real `DEVNET_TEST_ONLY` Groth16 proof with its public statement and calldata
/// (`fixtures/proofs.json`).
#[derive(Clone, Debug)]
pub struct Proof {
    pub name: String,
    pub kind: String,
    pub note: String,
    pub proof: [u8; 128],
    /// `root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash`.
    pub publics: [[u8; 32]; 7],
    pub public_in: u64,
    pub public_out: u64,
    pub fee: u64,
    /// The flags bound into `ext_hash` (bit 1 included for adapter-bound proofs).
    pub flags: u8,
    pub ct0: [u8; CT_LEN],
    pub ct1: [u8; CT_LEN],
    /// Index of `root` in `RootHistory` after the canonical prefix.
    pub root_index: u16,
    pub adapter_data_hash: Option<[u8; 32]>,
}

impl Proof {
    pub fn root(&self) -> &[u8; 32] {
        &self.publics[0]
    }
    pub fn nf0(&self) -> &[u8; 32] {
        &self.publics[1]
    }
    pub fn nf1(&self) -> &[u8; 32] {
        &self.publics[2]
    }
    pub fn cm0(&self) -> &[u8; 32] {
        &self.publics[3]
    }
    pub fn cm1(&self) -> &[u8; 32] {
        &self.publics[4]
    }

    pub fn nf_pdas(&self) -> (Address, Address) {
        (nf_pda(self.nf0()), nf_pda(self.nf1()))
    }

    /// The 493 `transact` field bytes (`PROTOCOL_POOL.md` Section 5.2.2 bytes 1 to 493).
    pub fn fields(&self, flags: u8) -> Vec<u8> {
        let mut d = Vec::with_capacity(FIELDS_LEN);
        d.extend_from_slice(&self.proof);
        for x in &self.publics[..5] {
            d.extend_from_slice(x);
        }
        d.extend_from_slice(&self.public_in.to_le_bytes());
        d.extend_from_slice(&self.public_out.to_le_bytes());
        d.extend_from_slice(&self.fee.to_le_bytes());
        d.extend_from_slice(&self.root_index.to_le_bytes());
        d.push(flags);
        d.extend_from_slice(&self.ct0);
        d.extend_from_slice(&self.ct1);
        debug_assert_eq!(d.len(), FIELDS_LEN);
        d
    }

    /// Top-level `transact` data: `0x01`, the fields with the proof's own flags,
    /// then `adapter_data_hash` iff bit 1 is set (494 or 526 bytes).
    pub fn data(&self) -> Vec<u8> {
        let mut d = vec![0x01];
        d.extend(self.fields(self.flags));
        if let Some(h) = &self.adapter_data_hash {
            d.extend_from_slice(h);
        }
        d
    }
}

fn u64_field(m: &Value, k: &str) -> u64 {
    m[k].as_str().unwrap_or_else(|| panic!("{k}")).parse().expect("u64")
}

/// Parses `fixtures/proofs.json`.
pub fn parse_proofs(text: &str) -> BTreeMap<String, Proof> {
    let v: Value = serde_json::from_str(text).expect("proofs.json");
    let mut out = BTreeMap::new();
    for m in v["proofs"].as_array().expect("proofs array") {
        let publics: Vec<[u8; 32]> =
            m["publics_be_hex"].as_array().expect("publics").iter().map(|x| hex32(x.as_str().expect("hex"))).collect();
        let p = Proof {
            name: m["name"].as_str().expect("name").to_string(),
            kind: m["kind"].as_str().expect("kind").to_string(),
            note: m["note"].as_str().unwrap_or("").to_string(),
            proof: hex(m["proof_128_hex"].as_str().expect("proof")).try_into().expect("128 bytes"),
            publics: publics.try_into().expect("7 publics"),
            public_in: u64_field(m, "public_in"),
            public_out: u64_field(m, "public_out"),
            fee: u64_field(m, "fee"),
            flags: m["flags"].as_u64().expect("flags") as u8,
            ct0: hex(m["ct_0_hex"].as_str().expect("ct0")).try_into().expect("89 bytes"),
            ct1: hex(m["ct_1_hex"].as_str().expect("ct1")).try_into().expect("89 bytes"),
            root_index: m["root_index"].as_u64().expect("root_index") as u16,
            adapter_data_hash: m["adapter_data_hash_hex"].as_str().map(hex32),
        };
        out.insert(p.name.clone(), p);
    }
    out
}

pub const PROOFS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/proofs.json");

/// Every fixture proof, keyed by name.
pub fn proofs() -> &'static BTreeMap<String, Proof> {
    static P: OnceLock<BTreeMap<String, Proof>> = OnceLock::new();
    P.get_or_init(|| {
        let text = std::fs::read_to_string(PROOFS_PATH).unwrap_or_else(|e| panic!("read {PROOFS_PATH}: {e}"));
        parse_proofs(&text)
    })
}

/// The fixture proof `name`.
pub fn proof(name: &str) -> &'static Proof {
    proofs().get(name).unwrap_or_else(|| panic!("unknown fixture proof {name}"))
}

/// Names of the six canonical prefix deposits, in insertion order.
pub const PREFIX: [&str; 6] = ["pre_1", "pre_2", "pre_3", "pre_4", "pre_5", "pre_6"];

/// `initialize` (`0x00`).
pub fn init_ix(payer: &Address, root_history: &Address) -> Instruction {
    Instruction {
        program_id: pool_id(),
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(pool_state(), false),
            AccountMeta::new(pool_vault(), false),
            AccountMeta::new(*root_history, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
        data: vec![0x00],
    }
}

/// Accounts #5 to #8 of `transact` with their signer flags.
#[derive(Clone, Copy, Debug)]
pub struct Keys {
    pub payer: Address,
    pub depositor: Address,
    pub depositor_signs: bool,
    pub recipient: Address,
    pub recipient_signs: bool,
    pub fee_recipient: Address,
}

impl Keys {
    /// `payer` everywhere (unused positions repeat the payer).
    pub fn payer_only(payer: Address) -> Self {
        Keys {
            payer,
            depositor: payer,
            depositor_signs: false,
            recipient: payer,
            recipient_signs: false,
            fee_recipient: payer,
        }
    }
}

/// `transact` (`0x01`) with explicit data and nullifier accounts.
pub fn transact_raw(data: Vec<u8>, root_history: &Address, nf0: Address, nf1: Address, k: &Keys) -> Instruction {
    Instruction {
        program_id: pool_id(),
        accounts: vec![
            AccountMeta::new(pool_state(), false),
            AccountMeta::new(*root_history, false),
            AccountMeta::new(pool_vault(), false),
            AccountMeta::new(nf0, false),
            AccountMeta::new(nf1, false),
            AccountMeta::new(k.payer, true),
            AccountMeta::new(k.depositor, k.depositor_signs),
            AccountMeta::new(k.recipient, k.recipient_signs),
            AccountMeta::new(k.fee_recipient, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
        data,
    }
}

/// Top-level `transact` of a fixture proof.
pub fn transact(p: &Proof, root_history: &Address, k: &Keys) -> Instruction {
    let (nf0, nf1) = p.nf_pdas();
    transact_raw(p.data(), root_history, nf0, nf1, k)
}

/// `PROTOCOL_POOL.md` Section 7.1.
pub fn pack_amounts(public_in: u64, public_out: u64, fee: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[8..16].copy_from_slice(&fee.to_be_bytes());
    out[16..24].copy_from_slice(&public_out.to_be_bytes());
    out[24..32].copy_from_slice(&public_in.to_be_bytes());
    out
}

/// `PROTOCOL_POOL.md` Section 6 (independent re-implementation).
#[allow(clippy::too_many_arguments)]
pub fn ext_hash(
    program_id: &Address,
    flags: u8,
    depositor: &Address,
    recipient: &Address,
    fee_recipient: &Address,
    adapter_data_hash: Option<&[u8; 32]>,
    public_in: u64,
    public_out: u64,
    fee: u64,
    ct0: &[u8],
    ct1: &[u8],
) -> [u8; 32] {
    let zero = [0u8; 32];
    let ct_hash: [u8; 32] =
        Sha256::new().chain_update(b"parnote-ct-v3").chain_update(ct0).chain_update(ct1).finalize().into();
    let full: [u8; 32] = Sha256::new()
        .chain_update(b"parnote-ext-v3")
        .chain_update(program_id.as_ref())
        .chain_update([flags])
        .chain_update(if public_in > 0 { depositor.as_ref() } else { &zero })
        .chain_update(if public_out > 0 { recipient.as_ref() } else { &zero })
        .chain_update(if flags & 0x01 != 0 { fee_recipient.as_ref() } else { &zero })
        .chain_update(if flags & 0x02 != 0 { adapter_data_hash.unwrap_or(&zero) } else { &zero })
        .chain_update(public_in.to_le_bytes())
        .chain_update(public_out.to_le_bytes())
        .chain_update(fee.to_le_bytes())
        .chain_update(ct_hash)
        .finalize()
        .into();
    let mut out = [0u8; 32];
    out[1..].copy_from_slice(&full[..31]);
    out
}

/// One step of the sync accumulator (Section 11).
#[allow(clippy::too_many_arguments)]
pub fn sync_step(
    acc: &[u8; 32],
    inserted: bool,
    cm0: &[u8],
    cm1: &[u8],
    nf0: &[u8],
    nf1: &[u8],
    ct0: &[u8],
    ct1: &[u8],
) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"parnote-sync-v3")
        .chain_update(acc)
        .chain_update([inserted as u8])
        .chain_update(cm0)
        .chain_update(cm1)
        .chain_update(nf0)
        .chain_update(nf1)
        .chain_update(ct0)
        .chain_update(ct1)
        .finalize()
        .into()
}

/// `x + R_BN254` (big-endian, no overflow for the values used).
pub fn add_r(x: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut c = 0u16;
    for i in (0..32).rev() {
        let s = x[i] as u16 + R_BN254[i] as u16 + c;
        out[i] = s as u8;
        c = s >> 8;
    }
    out
}

/// The 1,144-byte `PoolState` (Section 4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolStateView {
    pub kind: u8,
    pub version: u8,
    pub state_bump: u8,
    pub vault_bump: u8,
    pub deploy_ts: i64,
    pub next_leaf_index: u64,
    pub tracked_tvl: u64,
    pub vault_rent_floor: u64,
    pub root_history: [u8; 32],
    pub root_head: u16,
    pub last_root_slot: u64,
    pub current_root: [u8; 32],
    /// Levels 1 to 31.
    pub filled_subtrees: Vec<[u8; 32]>,
    pub sync_accumulator: [u8; 32],
}

impl PoolStateView {
    pub fn parse(d: &[u8]) -> Self {
        assert_eq!(d.len(), POOL_STATE_LEN, "PoolState is 1,144 bytes");
        let u64_at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
        let b32 = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().expect("32") };
        assert_eq!(&d[4..8], &[0; 4], "reserved");
        assert_eq!(&d[74..80], &[0; 6], "reserved");
        PoolStateView {
            kind: d[0],
            version: d[1],
            state_bump: d[2],
            vault_bump: d[3],
            deploy_ts: u64_at(8) as i64,
            next_leaf_index: u64_at(16),
            tracked_tvl: u64_at(24),
            vault_rent_floor: u64_at(32),
            root_history: b32(40),
            root_head: u16::from_le_bytes([d[72], d[73]]),
            last_root_slot: u64_at(80),
            current_root: b32(88),
            filled_subtrees: (1..32).map(|k| b32(120 + 32 * (k - 1))).collect(),
            sync_accumulator: b32(1112),
        }
    }

    /// Writes the layout back (for byte-exact comparisons with a model).
    pub fn encode(&self) -> Vec<u8> {
        let mut d = vec![0u8; POOL_STATE_LEN];
        d[0] = self.kind;
        d[1] = self.version;
        d[2] = self.state_bump;
        d[3] = self.vault_bump;
        d[8..16].copy_from_slice(&self.deploy_ts.to_le_bytes());
        d[16..24].copy_from_slice(&self.next_leaf_index.to_le_bytes());
        d[24..32].copy_from_slice(&self.tracked_tvl.to_le_bytes());
        d[32..40].copy_from_slice(&self.vault_rent_floor.to_le_bytes());
        d[40..72].copy_from_slice(&self.root_history);
        d[72..74].copy_from_slice(&self.root_head.to_le_bytes());
        d[80..88].copy_from_slice(&self.last_root_slot.to_le_bytes());
        d[88..120].copy_from_slice(&self.current_root);
        for (k, s) in self.filled_subtrees.iter().enumerate() {
            d[120 + 32 * k..152 + 32 * k].copy_from_slice(s);
        }
        d[1112..1144].copy_from_slice(&self.sync_accumulator);
        d
    }
}
