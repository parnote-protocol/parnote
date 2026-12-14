// SPDX-License-Identifier: MIT OR Apache-2.0
//! `EscrowState` decoders (`ESCROW_ED25519.md` Section 8). Both decoders
//! validate kind, version, reserved bytes and status/flag invariants and fail
//! closed on anything unexpected. The opaque `integrator_id` (full offset 332,
//! settled offset 216) is decoded as is: every value is accepted.

use crate::{
    consts::{ESCROW_STATE_FULL_LEN, ESCROW_STATE_SETTLED_LEN},
    error::{Result, err},
    escrow::{AssetChainTag, Status},
    solana::pubkey::Pubkey,
};

pub const FLAG_STIPEND_DISBURSED: u8 = 0x01;
pub const FLAG_VAULT_SETTLED: u8 = 0x02;

/// The 400-byte full layout (`kind = 1`).
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowFull {
    pub status: Status,
    pub flags: u8,
    pub state_bump: u8,
    pub vault_bump: u8,
    pub terms_hash: [u8; 32],
    pub alice_refund_auth: Pubkey,
    pub bob_claim_auth: Pubkey,
    pub S_a: [u8; 32],
    pub S_b: [u8; 32],
    pub U_a: [u8; 32],
    pub U_b: [u8; 32],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub zeph_height_hint: u64,
    pub payout_amount: u64,
    pub deployer_fee: u64,
    pub claim_stipend: u64,
    pub open_ts: i64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t2: i64,
    pub claim_window: u32,
    /// Opaque `integrator_id` copied from the terms (offset 332, any value).
    pub integrator_id: u32,
    pub t_claim_deadline: i64,
    pub revealed_scalar: [u8; 32],
    pub settled_at: i64,
    pub asset_chain_tag: AssetChainTag,
}

impl EscrowFull {
    pub fn stipend_disbursed(&self) -> bool {
        self.flags & FLAG_STIPEND_DISBURSED != 0
    }
}

/// The 220-byte settled layout (`kind = 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowSettled {
    pub status: Status,
    pub flags: u8,
    pub state_bump: u8,
    pub vault_bump: u8,
    pub settled_at: i64,
    pub zeph_height_hint: u64,
    pub alice_refund_auth: Pubkey,
    pub bob_claim_auth: Pubkey,
    pub recovery_salt: [u8; 16],
    pub counterparty_u: [u8; 32],
    pub revealed_scalar: [u8; 32],
    pub asset_chain_tag: AssetChainTag,
    pub counterparty_s: [u8; 32],
    /// Opaque `integrator_id` kept from the full layout (offset 216, any value).
    pub integrator_id: u32,
}

/// Either layout.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EscrowState {
    Full(EscrowFull),
    Settled(EscrowSettled),
}

impl EscrowState {
    pub fn decode(d: &[u8]) -> Result<Self> {
        match d.len() {
            ESCROW_STATE_FULL_LEN => decode_full(d).map(EscrowState::Full),
            ESCROW_STATE_SETTLED_LEN => decode_settled(d).map(EscrowState::Settled),
            n => Err(err!(Encoding, "EscrowState must be 400 or 220 bytes, got {n}")),
        }
    }

    pub fn status(&self) -> Status {
        match self {
            EscrowState::Full(f) => f.status,
            EscrowState::Settled(s) => s.status,
        }
    }

    pub fn vault_settled(&self) -> bool {
        matches!(self, EscrowState::Settled(_))
    }

    pub fn auths(&self) -> (Pubkey, Pubkey) {
        match self {
            EscrowState::Full(f) => (f.alice_refund_auth, f.bob_claim_auth),
            EscrowState::Settled(s) => (s.alice_refund_auth, s.bob_claim_auth),
        }
    }

    pub fn asset_chain_tag(&self) -> AssetChainTag {
        match self {
            EscrowState::Full(f) => f.asset_chain_tag,
            EscrowState::Settled(s) => s.asset_chain_tag,
        }
    }

    pub fn revealed_scalar(&self) -> [u8; 32] {
        match self {
            EscrowState::Full(f) => f.revealed_scalar,
            EscrowState::Settled(s) => s.revealed_scalar,
        }
    }

    /// The opaque `integrator_id` stored in either layout.
    pub fn integrator_id(&self) -> u32 {
        match self {
            EscrowState::Full(f) => f.integrator_id,
            EscrowState::Settled(s) => s.integrator_id,
        }
    }
}

fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().expect("4"))
}

fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().expect("8"))
}

fn b32(d: &[u8], o: usize) -> [u8; 32] {
    d[o..o + 32].try_into().expect("32")
}

fn b16(d: &[u8], o: usize) -> [u8; 16] {
    d[o..o + 16].try_into().expect("16")
}

/// Decodes the full layout (Section 8.1).
pub fn decode_full(d: &[u8]) -> Result<EscrowFull> {
    if d.len() != ESCROW_STATE_FULL_LEN {
        return Err(err!(Encoding, "full EscrowState is 400 bytes"));
    }
    if d[0] != 1 || d[1] != 3 {
        return Err(err!(Encoding, "full EscrowState kind/version mismatch ({}, {})", d[0], d[1]));
    }
    // Bytes 332..336 hold `integrator_id` (formerly reserved): never zero-checked.
    if d[6..8] != [0, 0] {
        return Err(err!(Encoding, "full EscrowState reserved bytes are not zero"));
    }
    let status = Status::from_u8(d[2])?;
    let flags = d[3];
    if flags & !(FLAG_STIPEND_DISBURSED) != 0 {
        // vault_settled implies the settled layout; the full layout never has it.
        return Err(err!(Encoding, "full EscrowState flags {flags:#04x} invalid"));
    }
    let f = EscrowFull {
        status,
        flags,
        state_bump: d[4],
        vault_bump: d[5],
        terms_hash: b32(d, 8),
        alice_refund_auth: Pubkey(b32(d, 40)),
        bob_claim_auth: Pubkey(b32(d, 72)),
        S_a: b32(d, 104),
        S_b: b32(d, 136),
        U_a: b32(d, 168),
        U_b: b32(d, 200),
        alice_salt: b16(d, 232),
        bob_salt: b16(d, 248),
        zeph_height_hint: u64_at(d, 264),
        payout_amount: u64_at(d, 272),
        deployer_fee: u64_at(d, 280),
        claim_stipend: u64_at(d, 288),
        open_ts: u64_at(d, 296) as i64,
        t0: u64_at(d, 304) as i64,
        t_ready_deadline: u64_at(d, 312) as i64,
        t2: u64_at(d, 320) as i64,
        claim_window: u32_at(d, 328),
        integrator_id: u32_at(d, 332),
        t_claim_deadline: u64_at(d, 336) as i64,
        revealed_scalar: b32(d, 344),
        settled_at: u64_at(d, 376) as i64,
        asset_chain_tag: AssetChainTag::from_bytes(b16(d, 384))?,
    };
    let revealed_zero = f.revealed_scalar == [0u8; 32];
    let ok = match status {
        Status::Unfunded | Status::Open => revealed_zero && f.t_claim_deadline == 0 && !f.stipend_disbursed(),
        Status::Ready => revealed_zero && f.t_claim_deadline != 0,
        Status::Claimed => !revealed_zero && f.t_claim_deadline != 0,
        Status::Refunded => !revealed_zero,
        Status::Punished | Status::Cancelled => revealed_zero,
    };
    if !ok || f.settled_at != 0 {
        return Err(err!(Encoding, "full EscrowState fields inconsistent with status {status:?}"));
    }
    Ok(f)
}

/// Decodes the settled layout (Section 8.2). `vault_settled` is checked with a
/// bitmask: bit 0 (`stipend_disbursed`) is preserved by the shrink (Gate 2 O-3).
pub fn decode_settled(d: &[u8]) -> Result<EscrowSettled> {
    if d.len() != ESCROW_STATE_SETTLED_LEN {
        return Err(err!(Encoding, "settled EscrowState is 220 bytes"));
    }
    if d[0] != 2 || d[1] != 3 {
        return Err(err!(Encoding, "settled EscrowState kind/version mismatch ({}, {})", d[0], d[1]));
    }
    if d[6..8] != [0, 0] {
        return Err(err!(Encoding, "settled EscrowState reserved bytes are not zero"));
    }
    let status = Status::from_u8(d[2])?;
    let flags = d[3];
    if flags & FLAG_VAULT_SETTLED == 0 || flags & !(FLAG_VAULT_SETTLED | FLAG_STIPEND_DISBURSED) != 0 {
        return Err(err!(Encoding, "settled EscrowState flags {flags:#04x} invalid"));
    }
    if !status.is_terminal() {
        return Err(err!(Encoding, "settled EscrowState with live status {status:?}"));
    }
    let s = EscrowSettled {
        status,
        flags,
        state_bump: d[4],
        vault_bump: d[5],
        settled_at: u64_at(d, 8) as i64,
        zeph_height_hint: u64_at(d, 16),
        alice_refund_auth: Pubkey(b32(d, 24)),
        bob_claim_auth: Pubkey(b32(d, 56)),
        recovery_salt: b16(d, 88),
        counterparty_u: b32(d, 104),
        revealed_scalar: b32(d, 136),
        asset_chain_tag: AssetChainTag::from_bytes(b16(d, 168))?,
        counterparty_s: b32(d, 184),
        integrator_id: u32_at(d, 216),
    };
    let zeroed = s.recovery_salt == [0u8; 16] && s.counterparty_u == [0u8; 32] && s.counterparty_s == [0u8; 32];
    let ok = match status {
        Status::Claimed | Status::Refunded => s.revealed_scalar != [0u8; 32] && s.counterparty_s != [0u8; 32],
        _ => zeroed && s.revealed_scalar == [0u8; 32],
    };
    if !ok || s.settled_at == 0 {
        return Err(err!(Encoding, "settled EscrowState fields inconsistent with status {status:?}"));
    }
    Ok(s)
}

/// `getProgramAccounts` filters of Section 8.2 / 11: `(dataSize, memcmp offset)`.
pub const GPA_FILTERS_ALICE: [(usize, usize); 2] = [(ESCROW_STATE_FULL_LEN, 40), (ESCROW_STATE_SETTLED_LEN, 24)];
pub const GPA_FILTERS_BOB: [(usize, usize); 2] = [(ESCROW_STATE_FULL_LEN, 72), (ESCROW_STATE_SETTLED_LEN, 56)];
