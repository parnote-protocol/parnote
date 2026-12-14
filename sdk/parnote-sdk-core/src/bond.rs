// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-bond` client (`BOND.md`, v2.3 pre-freeze draft): the 168-byte
//! `BondState` strict codec, the Tor v3 onion address of the advertised key,
//! the PDAs, the 220-byte `adapter_data_hash` preimage and the 9 instruction
//! builders (`0x00..=0x08`), byte-identical to the on-chain processor.
//! `parnote-bond` is zero-fee (`BOND-D12`): no builder takes a deployer fee
//! recipient, and `withdraw_to_pool` deposits the full `bonded_lamports`.

use alloc::{string::String, vec::Vec};

use sha2::{Digest, Sha256};
use sha3::Sha3_256;

use crate::{
    adapters::escrow_ed25519::escrow::ix::pool_tail,
    consts::FLAG_HAS_ADAPTER_DATA_HASH,
    error::{Result, err},
    pool::{PoolAccounts, TransactArgs},
    solana::{
        message::{AccountMeta, Instruction},
        pubkey::{Pubkey, well_known::SYSTEM_PROGRAM},
    },
};

pub const BOND_STATE_LEN: usize = 168;
pub const BOND_VERSION: u8 = 1;
pub const BOND_SEED: &[u8] = b"parnote-bond-v1";
pub const VAULT_SEED: &[u8] = b"parnote-bond-vault-v1";
pub const ADAPTER_HASH_TAG: &[u8; 20] = b"parnote-bond-fund-v1";
pub const ADAPTER_HASH_PREIMAGE_LEN: usize = 220;
pub const CREATE_BOND_DATA_LEN: usize = 65;
pub const UPDATE_DESCRIPTOR_DATA_LEN: usize = 41;
/// On-chain floor and rounding step of `bonded_lamports` (0.05 SOL).
pub const MIN_BOND_LAMPORTS: u64 = 50_000_000;
/// Account counts of `0x00..=0x08`.
pub const IX_ACCOUNTS: [usize; 9] = [5, 11, 5, 2, 3, 2, 2, 6, 13];
pub const MAX_IX_ACCOUNTS: usize = 13;
/// `transact` flag bit 0 (`bind_fee_recipient`) and the defined flags.
pub const FLAG_BIND_FEE_RECIPIENT: u8 = 0x01;
pub const FLAGS_DEFINED: u8 = 0x03;
/// `memcmp` discovery offsets.
pub const COLD_AUTHORITY_OFFSET: usize = 16;
pub const HOT_PUBKEY_OFFSET: usize = 48;
/// Bits `0..=6` of `supported_assets_bitmask` (`ZPH, ZSD, ZRS, ZYS, XMR, LTC, BTC`).
pub const ASSET_BITS: [(&str, u64); 7] = [
    ("zephyr:ZPH", 1 << 0),
    ("zephyr:ZSD", 1 << 1),
    ("zephyr:ZRS", 1 << 2),
    ("zephyr:ZYS", 1 << 3),
    ("monero:XMR", 1 << 4),
    ("litecoin:LTC", 1 << 5),
    ("bitcoin:BTC", 1 << 6),
];

/// The cluster delays (`BOND.md` Section 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BondCluster {
    Devnet,
    Mainnet,
}

impl BondCluster {
    /// Off-chain activation age a discovery client requires (`funded_slot + delay`).
    pub fn activation_delay_slots(&self) -> u64 {
        match self {
            BondCluster::Devnet => 150,
            BondCluster::Mainnet => 216_000,
        }
    }

    /// On-chain unbonding delay (`request_unlock` to `withdraw_*`).
    pub fn unbonding_delay_slots(&self) -> u64 {
        match self {
            BondCluster::Devnet => 600,
            BondCluster::Mainnet => 1_512_000,
        }
    }
}

/// `BondState.state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum BondStatus {
    Unfunded = 0,
    Active = 1,
    Unlocking = 2,
}

impl BondStatus {
    pub fn from_u8(b: u8) -> Result<Self> {
        Ok(match b {
            0 => BondStatus::Unfunded,
            1 => BondStatus::Active,
            2 => BondStatus::Unlocking,
            _ => return Err(err!(Encoding, "unknown bond state {b}")),
        })
    }
}

/// `bonded_lamports >= MIN_BOND_LAMPORTS` and a multiple of it.
pub fn bond_amount_ok(bonded_lamports: u64) -> bool {
    bonded_lamports >= MIN_BOND_LAMPORTS && bonded_lamports.is_multiple_of(MIN_BOND_LAMPORTS)
}

/// The 168-byte `BondState` (`BOND.md` Section 5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondState {
    pub state: BondStatus,
    pub bond_bump: u8,
    pub vault_bump: u8,
    pub bonded_lamports: u64,
    pub cold_authority: Pubkey,
    pub hot_pubkey: Pubkey,
    pub onion_v3_pubkey: [u8; 32],
    /// Any `u64`; `0` is the maker-discovery soft-pause (`BOND-D11`).
    pub supported_assets_bitmask: u64,
    pub descriptor_rev: u64,
    pub funded_slot: u64,
    pub unlock_requested_slot: u64,
    pub descriptor_updated_slot: u64,
    pub salt: [u8; 16],
}

impl BondState {
    /// Strict decoding, exactly the on-chain `layout::decode`: 168 bytes,
    /// `version == 1`, zero `_reserved0`, a known state and a valid
    /// `bonded_lamports` (`BOND-D2`). Every `u64` bitmask is accepted (`BOND-D11`).
    pub fn decode_strict(d: &[u8]) -> Result<Self> {
        if d.len() != BOND_STATE_LEN || d[0] != BOND_VERSION {
            return Err(err!(Encoding, "not a 168-byte BondState version 1"));
        }
        if d[4..8] != [0u8; 4] {
            return Err(err!(Encoding, "BondState _reserved0 is non-zero"));
        }
        let u = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
        let bonded = u(8);
        if !bond_amount_ok(bonded) {
            return Err(err!(Encoding, "BondState bonded_lamports {bonded} is below or off the 0.05 SOL grid"));
        }
        Ok(BondState {
            state: BondStatus::from_u8(d[1])?,
            bond_bump: d[2],
            vault_bump: d[3],
            bonded_lamports: bonded,
            cold_authority: Pubkey(d[16..48].try_into().expect("32")),
            hot_pubkey: Pubkey(d[48..80].try_into().expect("32")),
            onion_v3_pubkey: d[80..112].try_into().expect("32"),
            supported_assets_bitmask: u(112),
            descriptor_rev: u(120),
            funded_slot: u(128),
            unlock_requested_slot: u(136),
            descriptor_updated_slot: u(144),
            salt: d[152..168].try_into().expect("16"),
        })
    }

    pub fn encode(&self) -> [u8; BOND_STATE_LEN] {
        let mut d = [0u8; BOND_STATE_LEN];
        d[0] = BOND_VERSION;
        d[1] = self.state as u8;
        d[2] = self.bond_bump;
        d[3] = self.vault_bump;
        d[8..16].copy_from_slice(&self.bonded_lamports.to_le_bytes());
        d[16..48].copy_from_slice(&self.cold_authority.0);
        d[48..80].copy_from_slice(&self.hot_pubkey.0);
        d[80..112].copy_from_slice(&self.onion_v3_pubkey);
        d[112..120].copy_from_slice(&self.supported_assets_bitmask.to_le_bytes());
        d[120..128].copy_from_slice(&self.descriptor_rev.to_le_bytes());
        d[128..136].copy_from_slice(&self.funded_slot.to_le_bytes());
        d[136..144].copy_from_slice(&self.unlock_requested_slot.to_le_bytes());
        d[144..152].copy_from_slice(&self.descriptor_updated_slot.to_le_bytes());
        d[152..168].copy_from_slice(&self.salt);
        d
    }

    /// The `<56 chars>.onion` address of the advertised Tor v3 key.
    pub fn onion_address(&self) -> String {
        onion_v3_address(&self.onion_v3_pubkey)
    }

    /// Discovery rule (`BOND-D11`): an `Active` bond, activated at least
    /// `activation_delay_slots` ago, whose bitmask has the asset's bit.
    pub fn serves(&self, asset_chain_tag: &str, slot: u64, cluster: BondCluster) -> bool {
        let Some((_, bit)) = ASSET_BITS.iter().find(|(t, _)| *t == asset_chain_tag) else {
            return false;
        };
        self.state == BondStatus::Active
            && self.supported_assets_bitmask & bit != 0
            && slot >= self.funded_slot.saturating_add(cluster.activation_delay_slots())
    }
}

/// Tor v3 onion address: `base32(pubkey || checksum[0..2] || 0x03) + ".onion"`
/// (lowercase RFC 4648, no padding) with
/// `checksum = SHA3-256(".onion checksum" || pubkey || 0x03)`.
pub fn onion_v3_address(pubkey: &[u8; 32]) -> String {
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(pubkey);
    h.update([0x03u8]);
    let c = h.finalize();
    let mut raw = [0u8; 35];
    raw[..32].copy_from_slice(pubkey);
    raw[32..34].copy_from_slice(&c[..2]);
    raw[34] = 0x03;
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut s = String::with_capacity(62);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in raw {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            s.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    debug_assert_eq!(bits, 0);
    s.push_str(".onion");
    s
}

/// `bond_pda` and `vault_pda` with their canonical bumps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BondAddresses {
    pub bond: Pubkey,
    pub bond_bump: u8,
    pub vault: Pubkey,
    pub vault_bump: u8,
}

impl BondAddresses {
    pub fn derive(program_id: &Pubkey, cold_authority: &Pubkey, salt: &[u8; 16]) -> Self {
        let (bond, bond_bump) = Pubkey::find_program_address(&[BOND_SEED, &cold_authority.0, salt], program_id);
        let (vault, vault_bump) = Pubkey::find_program_address(&[VAULT_SEED, &bond.0], program_id);
        BondAddresses { bond, bond_bump, vault, vault_bump }
    }
}

/// One `parnote-bond` deployment as pinned by the SDK (zero-fee, `BOND-D12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BondDeployment {
    pub program_id: Pubkey,
    /// `parnote_cpi::POOL_PROGRAM_ID` of the cluster (bound into `adapter_data_hash`).
    pub pool_program_id: Pubkey,
    pub cluster: BondCluster,
}

impl BondDeployment {
    pub const fn new(program_id: Pubkey, pool_program_id: Pubkey, cluster: BondCluster) -> Self {
        BondDeployment { program_id, pool_program_id, cluster }
    }

    /// The 220-byte `adapter_data_hash` preimage (Section 6).
    pub fn adapter_preimage(
        &self,
        a: &BondAddresses,
        bonded_lamports: u64,
        cold: &Pubkey,
        hot: &Pubkey,
    ) -> [u8; ADAPTER_HASH_PREIMAGE_LEN] {
        let mut p = [0u8; ADAPTER_HASH_PREIMAGE_LEN];
        p[0..20].copy_from_slice(ADAPTER_HASH_TAG);
        p[20..52].copy_from_slice(&self.program_id.0);
        p[52..84].copy_from_slice(&self.pool_program_id.0);
        p[84..116].copy_from_slice(&a.bond.0);
        p[116..148].copy_from_slice(&a.vault.0);
        p[148..156].copy_from_slice(&bonded_lamports.to_le_bytes());
        p[156..188].copy_from_slice(&cold.0);
        p[188..220].copy_from_slice(&hot.0);
        p
    }

    /// `SHA256(preimage)`: the hash `fund_bond_from_pool` appends and the funding proof binds.
    pub fn adapter_data_hash(&self, a: &BondAddresses, bonded_lamports: u64, cold: &Pubkey, hot: &Pubkey) -> [u8; 32] {
        Sha256::digest(self.adapter_preimage(a, bonded_lamports, cold, hot)).into()
    }

    fn ix(&self, data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
        Instruction { program_id: self.program_id, accounts, data }
    }

    /// The pool accounts of a pool CPI builder must target the pool program
    /// this deployment pins (and binds into `adapter_data_hash`). A mismatch
    /// would build an instruction the bond program rejects on chain, so it is
    /// refused here with a typed `Config` error.
    fn check_pool(&self, pool: &PoolAccounts) -> Result<()> {
        if pool.program_id != self.pool_program_id {
            return Err(err!(
                Config,
                "PoolProgramMismatch: pool.program_id differs from the bond deployment pool_program_id"
            ));
        }
        Ok(())
    }
}

/// A bond's creation parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BondSpec {
    pub bonded_lamports: u64,
    pub cold_authority: Pubkey,
    pub hot_pubkey: Pubkey,
    pub salt: [u8; 16],
    pub onion_v3_pubkey: [u8; 32],
    pub supported_assets_bitmask: u64,
}

impl BondSpec {
    pub fn addresses(&self, d: &BondDeployment) -> BondAddresses {
        BondAddresses::derive(&d.program_id, &self.cold_authority, &self.salt)
    }
}

/// `create_bond` (`0x00`, 65 B): `fee_payer` (w, s), `cold_authority` (s), `hot_pubkey` (s), `bond_pda` (w), System.
pub fn create_bond(d: &BondDeployment, fee_payer: &Pubkey, b: &BondSpec) -> Result<Instruction> {
    if !bond_amount_ok(b.bonded_lamports) {
        return Err(err!(Refused, "InvalidBondAmount"));
    }
    if b.cold_authority == b.hot_pubkey {
        return Err(err!(Refused, "InvalidAuthority: cold == hot"));
    }
    if b.onion_v3_pubkey == [0u8; 32] {
        return Err(err!(Refused, "InvalidOnionPubkey"));
    }
    let a = b.addresses(d);
    if fee_payer == &a.bond {
        return Err(err!(Refused, "fee_payer aliases bond_pda"));
    }
    let mut data = Vec::with_capacity(CREATE_BOND_DATA_LEN);
    data.push(0x00);
    data.extend_from_slice(&b.bonded_lamports.to_le_bytes());
    data.extend_from_slice(&b.salt);
    data.extend_from_slice(&b.onion_v3_pubkey);
    data.extend_from_slice(&b.supported_assets_bitmask.to_le_bytes());
    Ok(d.ix(
        data,
        alloc::vec![
            AccountMeta::writable(*fee_payer, true),
            AccountMeta::readonly(b.cold_authority, true),
            AccountMeta::readonly(b.hot_pubkey, true),
            AccountMeta::writable(a.bond, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    ))
}

/// `fund_bond_from_pool` (`0x01`, 494 B, permissionless). `args` is the proof
/// generated with flags bit 1 and `adapter_data_hash` of Section 6
/// (`public_in == 0`, `public_out == bonded_lamports`, `recipient = vault_pda`);
/// the instruction carries the caller flags (bit 0 only).
pub fn fund_bond_from_pool(
    d: &BondDeployment,
    pool: &PoolAccounts,
    payer: &Pubkey,
    b: &BondSpec,
    args: &TransactArgs,
    pool_fee_recipient: &Pubkey,
) -> Result<Instruction> {
    d.check_pool(pool)?;
    args.validate_static()?;
    let a = b.addresses(d);
    if args.public_in != 0 || args.public_out != b.bonded_lamports {
        return Err(err!(Refused, "InvalidTransactArgs: public_in == 0 and public_out == bonded_lamports"));
    }
    if args.flags & !FLAGS_DEFINED != 0 {
        return Err(err!(Refused, "InvalidTransactArgs: undefined flags"));
    }
    let expected = d.adapter_data_hash(&a, b.bonded_lamports, &b.cold_authority, &b.hot_pubkey);
    if args.flags & FLAG_HAS_ADAPTER_DATA_HASH == 0 || args.adapter_data_hash != Some(expected) {
        return Err(err!(Refused, "the funding proof must bind flags bit 1 and the bond adapter_data_hash"));
    }
    if pool_fee_recipient == &a.bond || pool_fee_recipient == &a.vault {
        return Err(err!(Refused, "AliasedRecipient: pool fee_recipient aliases a bond PDA"));
    }
    let mut acc = alloc::vec![
        AccountMeta::writable(*payer, true),
        AccountMeta::writable(a.bond, false),
        AccountMeta::writable(a.vault, false),
        AccountMeta::readonly(SYSTEM_PROGRAM, false),
        AccountMeta::readonly(pool.program_id, false),
    ];
    acc.extend(pool_tail(pool, args, pool_fee_recipient));
    let mut data = alloc::vec![0x01];
    data.extend_from_slice(&args.fields(args.flags & FLAG_BIND_FEE_RECIPIENT));
    Ok(d.ix(data, acc))
}

/// `close_unfunded` (`0x02`): `cold_authority` (s), `bond_pda` (w), `vault_pda` (w), `rent_recipient` (w), System.
pub fn close_unfunded(d: &BondDeployment, b: &BondSpec, rent_recipient: &Pubkey) -> Result<Instruction> {
    let a = b.addresses(d);
    if rent_recipient == &a.bond || rent_recipient == &a.vault {
        return Err(err!(Refused, "AliasedRecipient"));
    }
    Ok(d.ix(
        alloc::vec![0x02],
        alloc::vec![
            AccountMeta::readonly(b.cold_authority, true),
            AccountMeta::writable(a.bond, false),
            AccountMeta::writable(a.vault, false),
            AccountMeta::writable(*rent_recipient, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    ))
}

/// `update_descriptor` (`0x03`, 41 B): `authority` (hot or cold, s), `bond_pda` (w).
/// Every `u64` bitmask is valid; `0` pauses discovery (`BOND-D11`).
pub fn update_descriptor(
    d: &BondDeployment,
    authority: &Pubkey,
    bond: &Pubkey,
    onion_v3_pubkey: &[u8; 32],
    supported_assets_bitmask: u64,
) -> Result<Instruction> {
    if *onion_v3_pubkey == [0u8; 32] {
        return Err(err!(Refused, "InvalidOnionPubkey"));
    }
    let mut data = Vec::with_capacity(UPDATE_DESCRIPTOR_DATA_LEN);
    data.push(0x03);
    data.extend_from_slice(onion_v3_pubkey);
    data.extend_from_slice(&supported_assets_bitmask.to_le_bytes());
    Ok(d.ix(data, alloc::vec![AccountMeta::readonly(*authority, true), AccountMeta::writable(*bond, false)]))
}

/// `rotate_hot_key` (`0x04`): `cold_authority` (s), `new_hot_pubkey` (s), `bond_pda` (w).
pub fn rotate_hot_key(d: &BondDeployment, cold: &Pubkey, new_hot: &Pubkey, bond: &Pubkey) -> Result<Instruction> {
    if cold == new_hot {
        return Err(err!(Refused, "InvalidAuthority: new_hot == cold"));
    }
    Ok(d.ix(
        alloc::vec![0x04],
        alloc::vec![
            AccountMeta::readonly(*cold, true),
            AccountMeta::readonly(*new_hot, true),
            AccountMeta::writable(*bond, false),
        ],
    ))
}

/// `request_unlock` (`0x05`): `cold_authority` (s), `bond_pda` (w).
pub fn request_unlock(d: &BondDeployment, cold: &Pubkey, bond: &Pubkey) -> Instruction {
    d.ix(alloc::vec![0x05], alloc::vec![AccountMeta::readonly(*cold, true), AccountMeta::writable(*bond, false)])
}

/// `cancel_unlock` (`0x06`): `cold_authority` (s), `bond_pda` (w).
pub fn cancel_unlock(d: &BondDeployment, cold: &Pubkey, bond: &Pubkey) -> Instruction {
    d.ix(alloc::vec![0x06], alloc::vec![AccountMeta::readonly(*cold, true), AccountMeta::writable(*bond, false)])
}

/// `withdraw_public` (`0x07`, 6 accounts): `cold_authority` (s), `bond_pda` (w),
/// `vault_pda` (w), `exit_recipient` (w), `rent_recipient` (w), System. The whole
/// vault goes to `exit_recipient` (zero fee).
pub fn withdraw_public(
    d: &BondDeployment,
    b: &BondSpec,
    exit_recipient: &Pubkey,
    rent_recipient: &Pubkey,
) -> Result<Instruction> {
    let a = b.addresses(d);
    for k in [exit_recipient, rent_recipient] {
        if k == &a.bond || k == &a.vault {
            return Err(err!(Refused, "AliasedRecipient"));
        }
    }
    Ok(d.ix(
        alloc::vec![0x07],
        alloc::vec![
            AccountMeta::readonly(b.cold_authority, true),
            AccountMeta::writable(a.bond, false),
            AccountMeta::writable(a.vault, false),
            AccountMeta::writable(*exit_recipient, false),
            AccountMeta::writable(*rent_recipient, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
        ],
    ))
}

/// `withdraw_to_pool` (`0x08`, 494 B, 13 accounts): a pool deposit of the full
/// bond (`public_in == bonded_lamports`, zero fee), `public_out == 0` and flags
/// bit 1 clear.
pub fn withdraw_to_pool(
    d: &BondDeployment,
    pool: &PoolAccounts,
    payer: &Pubkey,
    b: &BondSpec,
    rent_recipient: &Pubkey,
    args: &TransactArgs,
    pool_fee_recipient: &Pubkey,
) -> Result<Instruction> {
    d.check_pool(pool)?;
    args.validate_static()?;
    let a = b.addresses(d);
    if args.public_in != b.bonded_lamports || args.public_out != 0 {
        return Err(err!(Refused, "InvalidTransactArgs: public_in == bonded_lamports, public_out == 0"));
    }
    if args.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0
        || args.flags & !FLAGS_DEFINED != 0
        || args.adapter_data_hash.is_some()
    {
        return Err(err!(Refused, "InvalidTransactArgs: withdraw_to_pool flags"));
    }
    for k in [rent_recipient, pool_fee_recipient] {
        if k == &a.bond || k == &a.vault {
            return Err(err!(Refused, "AliasedRecipient"));
        }
    }
    let mut acc = alloc::vec![
        AccountMeta::writable(*payer, true),
        AccountMeta::readonly(b.cold_authority, true),
        AccountMeta::writable(a.bond, false),
        AccountMeta::writable(a.vault, false),
        AccountMeta::writable(*rent_recipient, false),
        AccountMeta::readonly(SYSTEM_PROGRAM, false),
        AccountMeta::readonly(pool.program_id, false),
    ];
    acc.extend(pool_tail(pool, args, pool_fee_recipient));
    let mut data = alloc::vec![0x08];
    data.extend_from_slice(&args.fields(args.flags));
    Ok(d.ix(data, acc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_checksum_of_a_published_address() {
        // Decode a published v3 address and re-derive it from its key.
        let a = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";
        let mut bits: Vec<u8> = Vec::new();
        let (mut acc, mut n) = (0u64, 0u32);
        for c in a.bytes() {
            acc = (acc << 5) | b"abcdefghijklmnopqrstuvwxyz234567".iter().position(|x| *x == c).unwrap() as u64;
            n += 5;
            if n >= 8 {
                n -= 8;
                bits.push((acc >> n) as u8);
            }
        }
        assert_eq!(bits.len(), 35);
        assert_eq!(bits[34], 0x03);
        let pk: [u8; 32] = bits[..32].try_into().unwrap();
        assert_eq!(onion_v3_address(&pk), alloc::format!("{a}.onion"));
    }

    fn spec(bonded_lamports: u64) -> BondSpec {
        BondSpec {
            bonded_lamports,
            cold_authority: Pubkey([3; 32]),
            hot_pubkey: Pubkey([4; 32]),
            salt: [5; 16],
            onion_v3_pubkey: [6; 32],
            supported_assets_bitmask: 1,
        }
    }

    fn args(public_in: u64, public_out: u64, adapter_data_hash: Option<[u8; 32]>) -> TransactArgs {
        TransactArgs {
            proof: [0; 128],
            root: [1; 32],
            nf_0: [2; 32],
            nf_1: [3; 32],
            cm_0: [4; 32],
            cm_1: [5; 32],
            public_in,
            public_out,
            fee: 0,
            root_index: 0,
            flags: if adapter_data_hash.is_some() { FLAG_HAS_ADAPTER_DATA_HASH } else { 0 },
            ct_0: [0; 89],
            ct_1: [0; 89],
            adapter_data_hash,
        }
    }

    /// `fund_bond_from_pool` and `withdraw_to_pool` refuse pool accounts whose
    /// `program_id` is not the deployment's pinned `pool_program_id`.
    #[test]
    fn pool_cpi_builders_reject_a_foreign_pool_program() {
        let d = BondDeployment::new(Pubkey([1; 32]), Pubkey([2; 32]), BondCluster::Devnet);
        let good = PoolAccounts {
            program_id: Pubkey([2; 32]),
            pool_state: Pubkey([20; 32]),
            root_history: Pubkey([21; 32]),
            pool_vault: Pubkey([22; 32]),
        };
        let bad = PoolAccounts { program_id: Pubkey([7; 32]), ..good };
        let (payer, rent, relayer) = (Pubkey([30; 32]), Pubkey([32; 32]), Pubkey([33; 32]));
        let b = spec(MIN_BOND_LAMPORTS);
        let a = b.addresses(&d);
        let h = d.adapter_data_hash(&a, b.bonded_lamports, &b.cold_authority, &b.hot_pubkey);
        let fund = args(0, b.bonded_lamports, Some(h));
        assert!(fund_bond_from_pool(&d, &good, &payer, &b, &fund, &relayer).is_ok());
        let e = fund_bond_from_pool(&d, &bad, &payer, &b, &fund, &relayer).unwrap_err();
        assert!(matches!(&e, crate::error::Error::Config(m) if m.starts_with("PoolProgramMismatch")), "{e}");
        let wd = args(b.bonded_lamports, 0, None);
        assert!(withdraw_to_pool(&d, &good, &payer, &b, &rent, &wd, &relayer).is_ok());
        let e = withdraw_to_pool(&d, &bad, &payer, &b, &rent, &wd, &relayer).unwrap_err();
        assert!(matches!(&e, crate::error::Error::Config(m) if m.starts_with("PoolProgramMismatch")), "{e}");
    }

    #[test]
    fn bond_amount_grid() {
        assert!(!bond_amount_ok(0) && !bond_amount_ok(MIN_BOND_LAMPORTS - 1) && !bond_amount_ok(MIN_BOND_LAMPORTS + 1));
        assert!(bond_amount_ok(MIN_BOND_LAMPORTS) && bond_amount_ok(123 * MIN_BOND_LAMPORTS));
        assert!(!bond_amount_ok(u64::MAX));
    }
}
