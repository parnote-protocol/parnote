// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 5 PEX harness: `parnote-bond` (`spec/BOND.md`) and
//! `parnote-escrow-secp256k1` (`spec/ESCROW_SECP256K1.md`).
//!
//! Like the rest of this crate, everything here is an independent
//! re-implementation against the draft specs (instruction encoders, PDAs, the
//! 221-byte adapter preimage, the 316-byte terms and `terms_hash`, the 168,
//! 448 and 312-byte layouts, BIP327 / BIP341 Taproot reconstruction), never a
//! call into the production crates.

use std::{collections::BTreeMap, path::PathBuf, sync::OnceLock};

use k256::{
    AffinePoint, ProjectivePoint, Scalar, U256,
    elliptic_curve::{
        PrimeField,
        ops::Reduce,
        point::AffineCoordinates,
        sec1::{FromEncodedPoint, ToEncodedPoint},
    },
};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use crate::{
    consts::{FeeBuild, LAMPORTS_PER_SOL, NOW0, SYSTEM, key, pool_id, read_elf, seed, solana_target},
    pool::{self, Proof},
    svm::{Env, Opts},
};

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The `parnote-bond` program ID used in `LiteSVM` (`SHA256("parnote-pex-litesvm-bond-program-id")`).
pub fn bond_id() -> Address {
    Address::new_from_array(sha(&[b"parnote-pex-litesvm-bond-program-id"]))
}

/// The `parnote-escrow-secp256k1` program ID used in `LiteSVM`.
pub fn secp_id() -> Address {
    Address::new_from_array(sha(&[b"parnote-pex-litesvm-escrow-secp256k1-program-id"]))
}

/// Additional test actors (keypair seeds).
pub mod pseed {
    pub const COLD: u8 = 21;
    pub const HOT: u8 = 22;
    pub const HOT2: u8 = 23;
    pub const COLD2: u8 = 24;
    pub const EXIT: u8 = 25;
    pub const RENT: u8 = 26;
    pub const NEWHOT: u8 = 27;
}

/// The single zero-fee `parnote-bond` ELF (`BOND.md` `BOND-D12`), the same on every fee build.
pub fn bond_elf_path() -> PathBuf {
    solana_target().join("deploy-bond/parnote_bond_program.so")
}

pub fn secp_elf_path(b: FeeBuild) -> PathBuf {
    solana_target().join(format!("deploy-secp-{}/parnote_escrow_secp256k1_program.so", b.bps()))
}

/// [`Env::prefixed`] with both PEX programs loaded (`parnote-escrow-secp256k1` of
/// build `b`, the zero-fee `parnote-bond`) and the PEX
/// actors funded (cold keys hold SOL for fees they never pay: `GAS` pays).
pub fn env(b: FeeBuild) -> Env {
    env_with(b, Opts::default())
}

pub fn env_with(b: FeeBuild, opts: Opts) -> Env {
    let mut e = Env::prefixed(b, opts);
    e.svm.add_program(bond_id(), &read_elf(&bond_elf_path())).expect("load parnote-bond ELF");
    e.svm.add_program(secp_id(), &read_elf(&secp_elf_path(b))).expect("load parnote-escrow-secp256k1 ELF");
    for s in [pseed::COLD, pseed::COLD2] {
        e.set_lamports(&key(s), LAMPORTS_PER_SOL);
    }
    e
}

pub const PEX_PROOFS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/pex_proofs.json");
pub const PEX_PARAMS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/pex_params.json");

/// Every PEX fixture proof, keyed by name.
pub fn pex_proofs() -> &'static BTreeMap<String, Proof> {
    static P: OnceLock<BTreeMap<String, Proof>> = OnceLock::new();
    P.get_or_init(|| {
        let text = std::fs::read_to_string(PEX_PROOFS_PATH).unwrap_or_else(|e| panic!("read {PEX_PROOFS_PATH}: {e}"));
        pool::parse_proofs(&text)
    })
}

pub fn pex_proof(name: &str) -> &'static Proof {
    pex_proofs().get(name).unwrap_or_else(|| panic!("unknown PEX fixture proof {name}"))
}

// ===========================================================================
// parnote-bond
// ===========================================================================

/// The bond floor and rounding step, and the devnet delay (`BOND.md` Section 9).
pub const MIN_BOND_LAMPORTS: u64 = 50_000_000;
pub const UNBONDING_DELAY_SLOTS: u64 = 600;
pub const BOND_LEN: usize = 168;

/// Bond error codes (`BOND.md` Section 8).
pub mod berr {
    pub const INVALID_INSTRUCTION_DATA: u32 = 0x1000;
    pub const WRONG_ACCOUNT_COUNT: u32 = 0x1001;
    pub const MISSING_SIGNER: u32 = 0x1002;
    pub const ACCOUNT_NOT_WRITABLE: u32 = 0x1003;
    pub const INVALID_SYSTEM_PROGRAM: u32 = 0x1004;
    pub const INVALID_POOL_PROGRAM: u32 = 0x1005;
    pub const INVALID_PDA: u32 = 0x1006;
    pub const INVALID_OWNER: u32 = 0x1007;
    pub const ACCOUNT_ALREADY_INITIALIZED: u32 = 0x1008;
    pub const INVALID_STATE: u32 = 0x1009;
    pub const INVALID_BOND_AMOUNT: u32 = 0x100A;
    pub const INVALID_AUTHORITY: u32 = 0x100B;
    pub const INVALID_ONION_PUBKEY: u32 = 0x100C;
    /// Reserved: never returned since v2.3 (`assets == 0` is the soft-pause).
    pub const INVALID_ASSETS_BITMASK: u32 = 0x100D;
    pub const ALIASED_RECIPIENT: u32 = 0x100E;
    pub const INVALID_TRANSACT_ARGS: u32 = 0x100F;
    pub const VAULT_BALANCE_MISMATCH: u32 = 0x1010;
    pub const UNBONDING_NOT_ELAPSED: u32 = 0x1011;
    pub const ARITHMETIC_OVERFLOW: u32 = 0x1012;
}

/// A bond's creation parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BondSpec {
    pub bonded: u64,
    pub cold: Address,
    pub hot: Address,
    pub salt: [u8; 16],
    pub onion: [u8; 32],
    pub assets: u64,
}

/// Fixture bond A: 1 SOL, cold `COLD`, hot `HOT`.
pub fn bond_a() -> BondSpec {
    BondSpec {
        bonded: 1_000_000_000,
        cold: key(pseed::COLD),
        hot: key(pseed::HOT),
        salt: [0xa5; 16],
        onion: [0x0a; 32],
        assets: 0b110_0000,
    }
}

/// Fixture bond B: 5 SOL, cold `COLD2`, hot `HOT2`.
pub fn bond_b() -> BondSpec {
    BondSpec {
        bonded: 5_000_000_000,
        cold: key(pseed::COLD2),
        hot: key(pseed::HOT2),
        salt: [0xb6; 16],
        onion: [0x0b; 32],
        assets: 0b001_1111,
    }
}

/// Fixture bond C: the 0.05 SOL floor, cold `COLD`, hot `HOT`, its own salt.
pub fn bond_c() -> BondSpec {
    BondSpec { bonded: MIN_BOND_LAMPORTS, salt: [0xc7; 16], ..bond_a() }
}

impl BondSpec {
    pub fn pda_bump(&self) -> (Address, u8) {
        Address::find_program_address(&[b"parnote-bond-v1", self.cold.as_ref(), &self.salt], &bond_id())
    }
    pub fn pda(&self) -> Address {
        self.pda_bump().0
    }
    pub fn vault_bump(&self) -> (Address, u8) {
        Address::find_program_address(&[b"parnote-bond-vault-v1", self.pda().as_ref()], &bond_id())
    }
    pub fn vault(&self) -> Address {
        self.vault_bump().0
    }
    /// The 220-byte preimage with every component explicit (for tampering).
    #[allow(clippy::too_many_arguments)]
    pub fn preimage_of(
        tag: &[u8],
        program: &Address,
        pool: &Address,
        bond: &Address,
        vault: &Address,
        bonded: u64,
        cold: &Address,
        hot: &Address,
    ) -> Vec<u8> {
        let mut p = Vec::with_capacity(220);
        p.extend_from_slice(tag);
        p.extend_from_slice(program.as_ref());
        p.extend_from_slice(pool.as_ref());
        p.extend_from_slice(bond.as_ref());
        p.extend_from_slice(vault.as_ref());
        p.extend_from_slice(&bonded.to_le_bytes());
        p.extend_from_slice(cold.as_ref());
        p.extend_from_slice(hot.as_ref());
        p
    }
    pub fn preimage(&self) -> Vec<u8> {
        Self::preimage_of(
            b"parnote-bond-fund-v1",
            &bond_id(),
            &pool_id(),
            &self.pda(),
            &self.vault(),
            self.bonded,
            &self.cold,
            &self.hot,
        )
    }
    pub fn adapter_hash(&self) -> [u8; 32] {
        let p = self.preimage();
        assert_eq!(p.len(), 220);
        sha(&[&p])
    }
}

/// The decoded 168-byte `BondState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondView {
    pub version: u8,
    pub state: u8,
    pub bonded: u64,
    pub bond_bump: u8,
    pub vault_bump: u8,
    pub cold: Address,
    pub hot: Address,
    pub onion: [u8; 32],
    pub assets: u64,
    pub descriptor_rev: u64,
    pub funded_slot: u64,
    pub unlock_requested_slot: u64,
    pub salt: [u8; 16],
    pub descriptor_updated_slot: u64,
}

impl BondView {
    pub fn parse(d: &[u8]) -> Self {
        assert_eq!(d.len(), BOND_LEN, "BondState is 168 bytes");
        assert_eq!(&d[4..8], &[0; 4], "reserved0");
        let a = |o: usize| Address::new_from_array(d[o..o + 32].try_into().unwrap());
        let u = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        BondView {
            version: d[0],
            state: d[1],
            bond_bump: d[2],
            vault_bump: d[3],
            bonded: u(8),
            cold: a(16),
            hot: a(48),
            onion: d[80..112].try_into().unwrap(),
            assets: u(112),
            descriptor_rev: u(120),
            funded_slot: u(128),
            unlock_requested_slot: u(136),
            descriptor_updated_slot: u(144),
            salt: d[152..168].try_into().unwrap(),
        }
    }
}

fn bix(data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: bond_id(), accounts, data }
}

/// `create_bond` (`0x00`).
pub fn create_bond(fee_payer: &Address, b: &BondSpec) -> Instruction {
    let mut d = vec![0x00];
    d.extend_from_slice(&b.bonded.to_le_bytes());
    d.extend_from_slice(&b.salt);
    d.extend_from_slice(&b.onion);
    d.extend_from_slice(&b.assets.to_le_bytes());
    bix(
        d,
        vec![
            AccountMeta::new(*fee_payer, true),
            AccountMeta::new_readonly(b.cold, true),
            AccountMeta::new_readonly(b.hot, true),
            AccountMeta::new(b.pda(), false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `fund_bond_from_pool` (`0x01`): `0x01 || fields(flags)` (494 B).
pub fn fund_bond(payer: &Address, b: &BondSpec, p: &Proof, flags: u8, fee_recipient: &Address) -> Instruction {
    let mut d = vec![0x01];
    d.extend(p.fields(flags));
    let (nf0, nf1) = p.nf_pdas();
    bix(
        d,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(b.pda(), false),
            AccountMeta::new(b.vault(), false),
            AccountMeta::new_readonly(SYSTEM, false),
            AccountMeta::new_readonly(pool_id(), false),
            AccountMeta::new(pool::pool_state(), false),
            AccountMeta::new(key(seed::ROOT_HISTORY), false),
            AccountMeta::new(pool::pool_vault(), false),
            AccountMeta::new(nf0, false),
            AccountMeta::new(nf1, false),
            AccountMeta::new(*fee_recipient, false),
        ],
    )
}

/// `close_unfunded` (`0x02`).
pub fn bond_close_unfunded(b: &BondSpec, rent_recipient: &Address) -> Instruction {
    bix(
        vec![0x02],
        vec![
            AccountMeta::new_readonly(b.cold, true),
            AccountMeta::new(b.pda(), false),
            AccountMeta::new(b.vault(), false),
            AccountMeta::new(*rent_recipient, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `update_descriptor` (`0x03`).
pub fn update_descriptor(authority: &Address, b: &BondSpec, onion: &[u8; 32], assets: u64) -> Instruction {
    let mut d = vec![0x03];
    d.extend_from_slice(onion);
    d.extend_from_slice(&assets.to_le_bytes());
    bix(d, vec![AccountMeta::new_readonly(*authority, true), AccountMeta::new(b.pda(), false)])
}

/// `rotate_hot_key` (`0x04`).
pub fn rotate_hot_key(cold: &Address, new_hot: &Address, b: &BondSpec) -> Instruction {
    bix(
        vec![0x04],
        vec![
            AccountMeta::new_readonly(*cold, true),
            AccountMeta::new_readonly(*new_hot, true),
            AccountMeta::new(b.pda(), false),
        ],
    )
}

/// `request_unlock` (`0x05`) / `cancel_unlock` (`0x06`).
pub fn unlock(cold: &Address, b: &BondSpec, request: bool) -> Instruction {
    bix(
        vec![if request { 0x05 } else { 0x06 }],
        vec![AccountMeta::new_readonly(*cold, true), AccountMeta::new(b.pda(), false)],
    )
}

/// `withdraw_public` (`0x07`, 6 accounts, zero fee).
pub fn withdraw_public(b: &BondSpec, exit: &Address, rent: &Address) -> Instruction {
    bix(
        vec![0x07],
        vec![
            AccountMeta::new_readonly(b.cold, true),
            AccountMeta::new(b.pda(), false),
            AccountMeta::new(b.vault(), false),
            AccountMeta::new(*exit, false),
            AccountMeta::new(*rent, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `withdraw_to_pool` (`0x08`, 13 accounts, zero fee): `0x08 || fields(flags)` (494 B).
pub fn withdraw_to_pool(
    payer: &Address,
    b: &BondSpec,
    rent: &Address,
    p: &Proof,
    flags: u8,
    fee_recipient: &Address,
) -> Instruction {
    let mut d = vec![0x08];
    d.extend(p.fields(flags));
    let (nf0, nf1) = p.nf_pdas();
    bix(
        d,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(b.cold, true),
            AccountMeta::new(b.pda(), false),
            AccountMeta::new(b.vault(), false),
            AccountMeta::new(*rent, false),
            AccountMeta::new_readonly(SYSTEM, false),
            AccountMeta::new_readonly(pool_id(), false),
            AccountMeta::new(pool::pool_state(), false),
            AccountMeta::new(key(seed::ROOT_HISTORY), false),
            AccountMeta::new(pool::pool_vault(), false),
            AccountMeta::new(nf0, false),
            AccountMeta::new(nf1, false),
            AccountMeta { pubkey: *fee_recipient, is_signer: false, is_writable: p.fee > 0 },
        ],
    )
}

// ===========================================================================
// parnote-escrow-secp256k1
// ===========================================================================

pub const SECP_FULL_LEN: usize = 448;
pub const SECP_SETTLED_LEN: usize = 312;
pub const RETENTION_S: i64 = 2_592_000;
pub const SECRETLESS_MARGIN_S: i64 = 3_600;

/// secp escrow error codes (`SECP-D4`, base `0x7000`, reference order).
pub mod serr {
    pub const WINDOW_GUARD: u32 = 0x7000;
    pub const BAD_POINT: u32 = 0x7001;
    pub const ROGUE_KEY: u32 = 0x7002;
    pub const PAYOUT_BELOW_RENT: u32 = 0x7003;
    pub const STIPEND_BELOW_RENT: u32 = 0x7004;
    pub const UNDERFUNDED: u32 = 0x7006;
    pub const WRONG_STATUS: u32 = 0x7008;
    pub const WINDOW_CLOSED: u32 = 0x7009;
    pub const BAD_SCALAR: u32 = 0x700A;
    pub const SCALAR_MISMATCH: u32 = 0x700B;
    pub const ALREADY_SETTLED: u32 = 0x700C;
    pub const NOT_SETTLED: u32 = 0x700D;
    pub const RETENTION_ACTIVE: u32 = 0x700E;
    pub const DEPOSIT_REJECTED: u32 = 0x700F;
    pub const WITHDRAWAL_REJECTED: u32 = 0x7010;
    pub const FORBIDDEN_ALIAS: u32 = 0x7011;
    pub const DESTINATION_NOT_SYSTEM_OWNED: u32 = 0x7012;
    pub const FEE_RECIPIENT_NOT_WRITABLE: u32 = 0x7013;
    pub const ADAPTER_FLAG_FORBIDDEN: u32 = 0x7014;
    pub const BAD_ASSET_TAG: u32 = 0x7015;
    pub const BAD_REFUND_KEY: u32 = 0x7016;
    pub const BAD_TERMS: u32 = 0x7017;
    pub const INVALID_INSTRUCTION_DATA: u32 = 0x7019;
    pub const WRONG_ACCOUNT_COUNT: u32 = 0x701A;
    pub const MISSING_SIGNATURE: u32 = 0x701B;
    pub const ACCOUNT_NOT_WRITABLE: u32 = 0x701C;
    pub const INVALID_ESCROW_STATE: u32 = 0x701D;
    pub const WRONG_AUTHORITY: u32 = 0x701F;
    pub const STATE_ALREADY_EXISTS: u32 = 0x7023;
}

/// A secp256k1 scalar from 32 big-endian bytes (reduced mod `N`).
pub fn scalar(b: &[u8; 32]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(&(*b).into())
}

pub fn scalar_bytes(s: &Scalar) -> [u8; 32] {
    s.to_bytes().into()
}

/// `s * G`, SEC1 compressed.
pub fn compressed(s: &Scalar) -> [u8; 33] {
    (ProjectivePoint::GENERATOR * s).to_affine().to_encoded_point(true).as_bytes().try_into().unwrap()
}

/// `SwapTermsSecp256k1` (316 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecpTerms {
    pub tag: [u8; 16],
    pub alice: Address,
    pub bob: Address,
    pub u_a: [u8; 33],
    pub u_b: [u8; 33],
    pub bob_refund_xonly: [u8; 32],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub hint: u64,
    pub payout: u64,
    pub stipend: u64,
    pub target: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t_target_refund: i64,
    pub claim_window: u32,
    pub conf: u32,
    pub network_id: [u8; 32],
    /// Opaque `integrator_id` (offset 312; `0` = no integrator).
    pub integrator: u32,
}

/// A fixture swap with its two secret key shares.
#[derive(Clone, Debug)]
pub struct SecpSwap {
    pub terms: SecpTerms,
    pub u_a: [u8; 32],
    pub u_b: [u8; 32],
}

fn tag16(s: &str) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..s.len()].copy_from_slice(s.as_bytes());
    t
}

/// Fixture swap `i` (`S0`: LTC, no stipend; `S1`: BTC, stipend `rent_min(0)`).
pub fn secp_swap(i: usize) -> SecpSwap {
    let u_a = sha(&[b"parnote-pex-litesvm-u_a", &[i as u8]]);
    let u_b = sha(&[b"parnote-pex-litesvm-u_b", &[i as u8]]);
    let refund = sha(&[b"parnote-pex-litesvm-bob-refund", &[i as u8]]);
    let xonly: [u8; 32] = compressed(&scalar(&refund))[1..].try_into().unwrap();
    let (tag, payout, stipend, cw) = match i {
        0 => ("litecoin:LTC", 1_500_000_000, 0, 1_800u32),
        _ => ("bitcoin:BTC", 1_000_000_000, crate::consts::RENT_MIN_0, 3_600u32),
    };
    let t0 = NOW0 + 3_600;
    let t_rd = NOW0 + 7_200;
    SecpSwap {
        terms: SecpTerms {
            tag: tag16(tag),
            alice: key(seed::ALICE),
            bob: key(seed::BOB),
            u_a: compressed(&scalar(&u_a)),
            u_b: compressed(&scalar(&u_b)),
            bob_refund_xonly: xonly,
            alice_salt: [0x5a + i as u8; 16],
            bob_salt: [0x6b + i as u8; 16],
            hint: 2_900_000 + i as u64,
            payout,
            stipend,
            target: 100_000,
            t0,
            t_ready_deadline: t_rd,
            t_target_refund: t_rd + cw as i64 + 86_400,
            claim_window: cw,
            conf: 2,
            network_id: sha(&[b"genesis", tag.as_bytes()]),
            // S0 has no integrator; S1 carries a non-zero opaque ID with the top bit set.
            integrator: if i == 0 { 0 } else { 0x8001_e240 },
        },
        u_a: scalar_bytes(&scalar(&u_a)),
        u_b: scalar_bytes(&scalar(&u_b)),
    }
}

impl SecpTerms {
    pub fn bytes(&self) -> [u8; 316] {
        let mut t = Vec::with_capacity(316);
        t.extend_from_slice(&self.tag);
        t.extend_from_slice(self.alice.as_ref());
        t.extend_from_slice(self.bob.as_ref());
        t.extend_from_slice(&self.u_a);
        t.extend_from_slice(&self.u_b);
        t.extend_from_slice(&self.bob_refund_xonly);
        t.extend_from_slice(&[0u8; 6]);
        t.extend_from_slice(&self.alice_salt);
        t.extend_from_slice(&self.bob_salt);
        t.extend_from_slice(&self.hint.to_le_bytes());
        t.extend_from_slice(&self.payout.to_le_bytes());
        t.extend_from_slice(&self.stipend.to_le_bytes());
        t.extend_from_slice(&self.target.to_le_bytes());
        t.extend_from_slice(&self.t0.to_le_bytes());
        t.extend_from_slice(&self.t_ready_deadline.to_le_bytes());
        t.extend_from_slice(&self.t_target_refund.to_le_bytes());
        t.extend_from_slice(&self.claim_window.to_le_bytes());
        t.extend_from_slice(&self.conf.to_le_bytes());
        t.extend_from_slice(&self.network_id);
        t.extend_from_slice(&self.integrator.to_le_bytes());
        t.try_into().expect("316 bytes")
    }
    pub fn hash(&self) -> [u8; 32] {
        sha(&[b"parnote-secp-v02", secp_id().as_ref(), &self.bytes()])
    }
    pub fn state_bump(&self) -> (Address, u8) {
        Address::find_program_address(&[b"escrow-secp-st", &self.hash()], &secp_id())
    }
    pub fn vault_bump(&self) -> (Address, u8) {
        Address::find_program_address(&[b"escrow-secp-vt", &self.hash()], &secp_id())
    }
    pub fn state(&self) -> Address {
        self.state_bump().0
    }
    pub fn vault(&self) -> Address {
        self.vault_bump().0
    }
    pub fn fee(&self, b: FeeBuild) -> u64 {
        b.fee(self.payout)
    }
    pub fn vault_required(&self, b: FeeBuild) -> u64 {
        self.payout + self.fee(b) + self.stipend
    }
}

fn six(data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: secp_id(), accounts, data }
}

fn swith(disc: u8, rest: &[u8]) -> Vec<u8> {
    let mut d = vec![disc];
    d.extend_from_slice(rest);
    d
}

/// `open_swap_public` (`0x00`).
pub fn secp_open_public(payer: &Address, t: &SecpTerms) -> Instruction {
    six(
        swith(0x00, &t.bytes()),
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(t.state(), false),
            AccountMeta::new(t.vault(), false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `create_swap` (`0x09`).
pub fn secp_create(payer: &Address, t: &SecpTerms) -> Instruction {
    six(
        swith(0x09, &t.bytes()),
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(t.state(), false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `fund_swap_from_pool` (`0x0a`).
pub fn secp_fund(payer: &Address, t: &SecpTerms, p: &Proof, fee_recipient: &Address) -> Instruction {
    let mut d = vec![0x0a];
    d.extend(p.fields(p.flags & 0x01));
    let (nf0, nf1) = p.nf_pdas();
    six(
        d,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(t.state(), false),
            AccountMeta::new(t.vault(), false),
            AccountMeta::new_readonly(SYSTEM, false),
            AccountMeta::new_readonly(pool_id(), false),
            AccountMeta::new(pool::pool_state(), false),
            AccountMeta::new(key(seed::ROOT_HISTORY), false),
            AccountMeta::new(pool::pool_vault(), false),
            AccountMeta::new(nf0, false),
            AccountMeta::new(nf1, false),
            AccountMeta::new(*fee_recipient, false),
        ],
    )
}

/// `set_ready` (`0x01`): state, vault, alice (s), bob (w iff `bob_writable`), System.
pub fn secp_set_ready(t: &SecpTerms, bob_writable: bool) -> Instruction {
    six(
        vec![0x01],
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta::new(t.vault(), false),
            AccountMeta::new_readonly(t.alice, true),
            AccountMeta { pubkey: t.bob, is_signer: false, is_writable: bob_writable },
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `claim(u_b)` (`0x02`).
pub fn secp_claim(t: &SecpTerms, u_b: &[u8; 32]) -> Instruction {
    six(swith(0x02, u_b), vec![AccountMeta::new(t.state(), false), AccountMeta::new_readonly(t.bob, true)])
}

/// `refund(u_a)` (`0x03`, 33 B) or the secretless form (`u_a = None`, 1 B).
pub fn secp_refund(t: &SecpTerms, u_a: Option<&[u8; 32]>) -> Instruction {
    let d = match u_a {
        Some(u) => swith(0x03, u),
        None => vec![0x03],
    };
    six(d, vec![AccountMeta::new(t.state(), false), AccountMeta::new_readonly(t.alice, true)])
}

/// `cancel_mutual` (`0x05`).
pub fn secp_cancel(t: &SecpTerms) -> Instruction {
    six(
        vec![0x05],
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta::new_readonly(t.alice, true),
            AccountMeta::new_readonly(t.bob, true),
        ],
    )
}

/// `settle_public` (`0x06`).
pub fn secp_settle_public(
    t: &SecpTerms,
    winner: &Address,
    dest: &Address,
    dfr: &Address,
    dfr_writable: bool,
    fee_payer: &Address,
) -> Instruction {
    six(
        vec![0x06],
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta::new_readonly(*winner, true),
            AccountMeta::new(t.vault(), false),
            AccountMeta::new(*dest, false),
            AccountMeta { pubkey: *dfr, is_signer: false, is_writable: dfr_writable },
            AccountMeta::new(*fee_payer, true),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `settle_to_pool` (`0x07`).
#[allow(clippy::too_many_arguments)]
pub fn secp_settle_to_pool(
    t: &SecpTerms,
    winner: &Address,
    dfr: &Address,
    dfr_writable: bool,
    fee_payer: &Address,
    p: &Proof,
    fee_recipient: &Address,
) -> Instruction {
    let mut d = vec![0x07];
    d.extend(p.fields(p.flags));
    let (nf0, nf1) = p.nf_pdas();
    six(
        d,
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta::new_readonly(*winner, true),
            AccountMeta::new(t.vault(), false),
            AccountMeta { pubkey: *dfr, is_signer: false, is_writable: dfr_writable },
            AccountMeta::new(*fee_payer, true),
            AccountMeta::new_readonly(SYSTEM, false),
            AccountMeta::new_readonly(pool_id(), false),
            AccountMeta::new(pool::pool_state(), false),
            AccountMeta::new(key(seed::ROOT_HISTORY), false),
            AccountMeta::new(pool::pool_vault(), false),
            AccountMeta::new(nf0, false),
            AccountMeta::new(nf1, false),
            AccountMeta { pubkey: *fee_recipient, is_signer: false, is_writable: p.fee > 0 },
        ],
    )
}

/// `close_settled_state` (`0x08`).
pub fn secp_close_settled(t: &SecpTerms, alice_signs: bool, bob_signs: bool) -> Instruction {
    six(
        vec![0x08],
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta { pubkey: t.alice, is_signer: alice_signs, is_writable: true },
            AccountMeta { pubkey: t.bob, is_signer: bob_signs, is_writable: false },
        ],
    )
}

/// `close_unfunded` (`0x0b`).
pub fn secp_close_unfunded(t: &SecpTerms) -> Instruction {
    six(
        vec![0x0b],
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta::new(t.vault(), false),
            AccountMeta::new(t.alice, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// The decoded `EscrowStateFull` fields the tests read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecpFullView {
    pub status: u8,
    pub flags: u8,
    pub terms_hash: [u8; 32],
    pub revealed_secret: [u8; 32],
    pub deployer_fee: u64,
    pub t_claim_deadline: i64,
    pub settled_at: i64,
    pub integrator: u32,
}

impl SecpFullView {
    pub fn parse(d: &[u8]) -> Self {
        assert_eq!(d.len(), SECP_FULL_LEN);
        assert_eq!((d[0], d[1]), (1, 1), "version 1, kind Full");
        assert_eq!(&d[412..448], &[0u8; 36], "reserved (no ready_slot; integrator_id at 408..412)");
        let i = |o: usize| i64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        SecpFullView {
            status: d[2],
            flags: d[3],
            terms_hash: d[8..40].try_into().unwrap(),
            revealed_secret: d[240..272].try_into().unwrap(),
            deployer_fee: u64::from_le_bytes(d[280..288].try_into().unwrap()),
            t_claim_deadline: i(328),
            settled_at: i(344),
            integrator: u32::from_le_bytes(d[408..412].try_into().unwrap()),
        }
    }
}

/// The decoded `EscrowStateSettled` (every field: the seed-only recovery record).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecpSettledView {
    pub status: u8,
    pub flags: u8,
    pub settled_at: i64,
    pub hint: u64,
    pub alice: Address,
    pub bob: Address,
    pub terms_hash: [u8; 32],
    pub bob_refund_xonly: [u8; 32],
    pub t_target_refund: i64,
    pub counterparty_u: [u8; 33],
    pub recovery_salt: [u8; 16],
    pub revealed_secret: [u8; 32],
    pub tag: [u8; 16],
    pub network_id: [u8; 32],
    pub integrator: u32,
}

impl SecpSettledView {
    pub fn parse(d: &[u8]) -> Self {
        assert_eq!(d.len(), SECP_SETTLED_LEN);
        assert_eq!((d[0], d[1]), (1, 2), "version 1, kind Settled");
        assert_eq!(&d[4..8], &[0u8; 4]);
        assert_eq!(&d[193..200], &[0u8; 7]);
        assert_eq!(&d[300..312], &[0u8; 12]);
        SecpSettledView {
            status: d[2],
            flags: d[3],
            settled_at: i64::from_le_bytes(d[8..16].try_into().unwrap()),
            hint: u64::from_le_bytes(d[16..24].try_into().unwrap()),
            alice: Address::new_from_array(d[24..56].try_into().unwrap()),
            bob: Address::new_from_array(d[56..88].try_into().unwrap()),
            terms_hash: d[88..120].try_into().unwrap(),
            bob_refund_xonly: d[120..152].try_into().unwrap(),
            t_target_refund: i64::from_le_bytes(d[152..160].try_into().unwrap()),
            counterparty_u: d[160..193].try_into().unwrap(),
            recovery_salt: d[200..216].try_into().unwrap(),
            revealed_secret: d[216..248].try_into().unwrap(),
            tag: d[248..264].try_into().unwrap(),
            network_id: d[264..296].try_into().unwrap(),
            integrator: u32::from_le_bytes(d[296..300].try_into().unwrap()),
        }
    }
}

// ---------------------------------------------------------------------------
// Taproot Key-Handover reconstruction (`ESCROW_SECP256K1.md` Section 8).
// ---------------------------------------------------------------------------

fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let t = sha(&[tag.as_bytes()]);
    let mut all: Vec<&[u8]> = vec![&t, &t];
    all.extend_from_slice(parts);
    sha(&all)
}

/// Minimal BIP-342 `CScriptNum` push of a locktime in `[500_000_000, u32::MAX]`.
pub fn cscriptnum_push(t: i64) -> Vec<u8> {
    assert!((500_000_000..=u32::MAX as i64).contains(&t));
    let le = (t as u32).to_le_bytes();
    let mut v = if t >= 0x8000_0000 { vec![0x05] } else { vec![0x04] };
    v.extend_from_slice(&le);
    if t >= 0x8000_0000 {
        v.push(0);
    }
    v
}

/// The Tapleaf script.
pub fn tapleaf(terms_hash: &[u8; 32], t_target_refund: i64, bob_refund_xonly: &[u8; 32]) -> Vec<u8> {
    let mut s = vec![0x20];
    s.extend_from_slice(terms_hash);
    s.push(0x75);
    s.extend(cscriptnum_push(t_target_refund));
    s.extend_from_slice(&[0xb1, 0x75, 0x20]);
    s.extend_from_slice(bob_refund_xonly);
    s.push(0xac);
    s
}

fn decompress(c: &[u8; 33]) -> AffinePoint {
    let ep = k256::EncodedPoint::from_bytes(c).expect("SEC1");
    Option::from(AffinePoint::from_encoded_point(&ep)).expect("on curve")
}

/// BIP327 `KeyAgg([U_a, U_b])` (coefficients and aggregate point).
pub fn key_agg(u_a: &[u8; 33], u_b: &[u8; 33]) -> (Scalar, Scalar, AffinePoint) {
    let l = tagged("KeyAgg list", &[u_a, u_b]);
    let coeff = |pk: &[u8; 33]| {
        if pk == u_b && u_b != u_a { Scalar::ONE } else { scalar(&tagged("KeyAgg coefficient", &[&l, pk])) }
    };
    let (a1, a2) = (coeff(u_a), coeff(u_b));
    let q = (ProjectivePoint::from(decompress(u_a)) * a1 + ProjectivePoint::from(decompress(u_b)) * a2).to_affine();
    (a1, a2, q)
}

/// The P2TR output x-only key from the public recovery fields alone.
pub fn output_key(u_a: &[u8; 33], u_b: &[u8; 33], terms_hash: &[u8; 32], t_ref: i64, xonly: &[u8; 32]) -> [u8; 32] {
    let (_, _, q) = key_agg(u_a, u_b);
    let qx: [u8; 32] = q.x().into();
    let script = tapleaf(terms_hash, t_ref, xonly);
    let leaf = tagged("TapLeaf", &[&[0xc0, script.len() as u8], &script]);
    let t = scalar(&tagged("TapTweak", &[&qx, &leaf]));
    let mut c = [0x02u8; 33];
    c[1..].copy_from_slice(&qx);
    let out = (ProjectivePoint::from(decompress(&c)) + ProjectivePoint::GENERATOR * t).to_affine();
    out.x().into()
}

/// The key-path private key `d_Q` from both shares.
pub fn spend_key(u_a: &[u8; 32], u_b: &[u8; 32], terms_hash: &[u8; 32], t_ref: i64, xonly: &[u8; 32]) -> [u8; 32] {
    let (ca, cb) = (compressed(&scalar(u_a)), compressed(&scalar(u_b)));
    let (a1, a2, q) = key_agg(&ca, &cb);
    let qx: [u8; 32] = q.x().into();
    let script = tapleaf(terms_hash, t_ref, xonly);
    let leaf = tagged("TapLeaf", &[&[0xc0, script.len() as u8], &script]);
    let t = scalar(&tagged("TapTweak", &[&qx, &leaf]));
    let mut d = a1 * scalar(u_a) + a2 * scalar(u_b);
    if bool::from(q.y_is_odd()) {
        d = -d;
    }
    scalar_bytes(&(d + t))
}

/// `true` iff `Option<Scalar>::from_repr` accepts the bytes (`0 <= s < N`).
pub fn is_canonical_repr(b: &[u8; 32]) -> bool {
    Option::<Scalar>::from(Scalar::from_repr((*b).into())).is_some()
}
