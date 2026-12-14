// SPDX-License-Identifier: MIT OR Apache-2.0
//! `EscrowStateFull` (448 bytes, `kind = 1`) and `EscrowStateSettled` (312
//! bytes, `kind = 2`) strict codecs (`ESCROW_SECP256K1.md` Section 5),
//! byte-identical to `parnote-escrow-secp256k1::layout`. The opaque
//! `integrator_id` (full offset 408, settled offset 296) is decoded as is:
//! every value is accepted; only the remaining reserved bytes are zero-checked.

use super::terms::SecpAssetTag;
use crate::{
    error::{Result, err},
    solana::pubkey::Pubkey,
};

pub const ESCROW_STATE_FULL_LEN: usize = 448;
pub const ESCROW_STATE_SETTLED_LEN: usize = 312;
pub const STATE_VERSION: u8 = 1;
pub const KIND_FULL: u8 = 1;
pub const KIND_SETTLED: u8 = 2;
pub const FLAG_STIPEND_DISBURSED: u8 = 0x01;
pub const FLAG_VAULT_SETTLED: u8 = 0x02;
pub const STATE_FLAGS_DEFINED: u8 = FLAG_STIPEND_DISBURSED | FLAG_VAULT_SETTLED;
/// `getProgramAccounts` `memcmp` discovery offsets (Section 5).
pub const FULL_ALICE_OFFSET: usize = 40;
pub const FULL_BOB_OFFSET: usize = 72;
pub const SETTLED_ALICE_OFFSET: usize = 24;
pub const SETTLED_BOB_OFFSET: usize = 56;
/// `integrator_id` offsets (`u32`, the first 4 formerly reserved bytes).
pub const FULL_INTEGRATOR_ID_OFFSET: usize = 408;
pub const SETTLED_INTEGRATOR_ID_OFFSET: usize = 296;
/// Remaining zero-checked reserved ranges after `integrator_id`.
pub const FULL_RESERVED_OFFSET: usize = 412;
pub const SETTLED_RESERVED_OFFSET: usize = 300;

/// `EscrowState.status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum Status {
    Open = 0,
    Ready = 1,
    Claimed = 2,
    Refunded = 3,
    Cancelled = 5,
    Unfunded = 7,
}

impl Status {
    pub fn from_u8(b: u8) -> Result<Self> {
        Ok(match b {
            0 => Status::Open,
            1 => Status::Ready,
            2 => Status::Claimed,
            3 => Status::Refunded,
            5 => Status::Cancelled,
            7 => Status::Unfunded,
            _ => return Err(err!(Encoding, "unknown secp256k1 escrow status {b}")),
        })
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Status::Claimed | Status::Refunded | Status::Cancelled)
    }

    pub fn is_live(&self) -> bool {
        matches!(self, Status::Open | Status::Ready)
    }
}

fn zero(b: &[u8]) -> bool {
    b.iter().all(|x| *x == 0)
}

/// The full layout (Section 5.1).
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowStateFull {
    pub status: Status,
    pub stipend_disbursed: bool,
    pub state_bump: u8,
    pub vault_bump: u8,
    pub terms_hash: [u8; 32],
    pub alice_refund_auth: Pubkey,
    pub bob_claim_auth: Pubkey,
    pub U_a: [u8; 33],
    pub U_b: [u8; 33],
    pub bob_refund_xonly: [u8; 32],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub revealed_secret: [u8; 32],
    pub payout_amount: u64,
    pub deployer_fee: u64,
    pub claim_stipend: u64,
    pub target_amount: u64,
    pub target_height_hint: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t_claim_deadline: i64,
    pub t_target_refund: i64,
    pub settled_at: i64,
    pub claim_window: u32,
    pub target_min_conf: u32,
    pub asset_chain_tag: SecpAssetTag,
    pub target_network_id: [u8; 32],
    /// Opaque `integrator_id` copied from the terms (offset 408, any value).
    pub integrator_id: u32,
}

impl EscrowStateFull {
    /// Strict decoding: length, version, kind, defined flags without
    /// `VAULT_SETTLED`, zero padding and reserved bytes, a known status and a
    /// valid tag. Anything else is not a full layout of this program.
    pub fn decode_strict(d: &[u8]) -> Result<Self> {
        if d.len() != ESCROW_STATE_FULL_LEN || d[0] != STATE_VERSION || d[1] != KIND_FULL {
            return Err(err!(Encoding, "not a 448-byte EscrowStateFull (version 1, kind 1)"));
        }
        let flags = d[3];
        if flags & !STATE_FLAGS_DEFINED != 0 || flags & FLAG_VAULT_SETTLED != 0 {
            return Err(err!(Encoding, "EscrowStateFull flags invalid"));
        }
        if !zero(&d[6..8]) || !zero(&d[202..208]) || !zero(&d[FULL_RESERVED_OFFSET..ESCROW_STATE_FULL_LEN]) {
            return Err(err!(Encoding, "EscrowStateFull padding or reserved bytes are non-zero"));
        }
        let u64_at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
        let i64_at = |o: usize| i64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
        let u32_at = |o: usize| u32::from_le_bytes(d[o..o + 4].try_into().expect("4"));
        Ok(EscrowStateFull {
            status: Status::from_u8(d[2])?,
            stipend_disbursed: flags & FLAG_STIPEND_DISBURSED != 0,
            state_bump: d[4],
            vault_bump: d[5],
            terms_hash: d[8..40].try_into().expect("32"),
            alice_refund_auth: Pubkey(d[40..72].try_into().expect("32")),
            bob_claim_auth: Pubkey(d[72..104].try_into().expect("32")),
            U_a: d[104..137].try_into().expect("33"),
            U_b: d[137..170].try_into().expect("33"),
            bob_refund_xonly: d[170..202].try_into().expect("32"),
            alice_salt: d[208..224].try_into().expect("16"),
            bob_salt: d[224..240].try_into().expect("16"),
            revealed_secret: d[240..272].try_into().expect("32"),
            payout_amount: u64_at(272),
            deployer_fee: u64_at(280),
            claim_stipend: u64_at(288),
            target_amount: u64_at(296),
            target_height_hint: u64_at(304),
            t0: i64_at(312),
            t_ready_deadline: i64_at(320),
            t_claim_deadline: i64_at(328),
            t_target_refund: i64_at(336),
            settled_at: i64_at(344),
            claim_window: u32_at(352),
            target_min_conf: u32_at(356),
            asset_chain_tag: SecpAssetTag::from_bytes(d[360..376].try_into().expect("16"))?,
            target_network_id: d[376..408].try_into().expect("32"),
            integrator_id: u32_at(FULL_INTEGRATOR_ID_OFFSET),
        })
    }

    pub fn encode(&self) -> [u8; ESCROW_STATE_FULL_LEN] {
        let mut d = [0u8; ESCROW_STATE_FULL_LEN];
        d[0] = STATE_VERSION;
        d[1] = KIND_FULL;
        d[2] = self.status as u8;
        d[3] = if self.stipend_disbursed { FLAG_STIPEND_DISBURSED } else { 0 };
        d[4] = self.state_bump;
        d[5] = self.vault_bump;
        d[8..40].copy_from_slice(&self.terms_hash);
        d[40..72].copy_from_slice(&self.alice_refund_auth.0);
        d[72..104].copy_from_slice(&self.bob_claim_auth.0);
        d[104..137].copy_from_slice(&self.U_a);
        d[137..170].copy_from_slice(&self.U_b);
        d[170..202].copy_from_slice(&self.bob_refund_xonly);
        d[208..224].copy_from_slice(&self.alice_salt);
        d[224..240].copy_from_slice(&self.bob_salt);
        d[240..272].copy_from_slice(&self.revealed_secret);
        d[272..280].copy_from_slice(&self.payout_amount.to_le_bytes());
        d[280..288].copy_from_slice(&self.deployer_fee.to_le_bytes());
        d[288..296].copy_from_slice(&self.claim_stipend.to_le_bytes());
        d[296..304].copy_from_slice(&self.target_amount.to_le_bytes());
        d[304..312].copy_from_slice(&self.target_height_hint.to_le_bytes());
        d[312..320].copy_from_slice(&self.t0.to_le_bytes());
        d[320..328].copy_from_slice(&self.t_ready_deadline.to_le_bytes());
        d[328..336].copy_from_slice(&self.t_claim_deadline.to_le_bytes());
        d[336..344].copy_from_slice(&self.t_target_refund.to_le_bytes());
        d[344..352].copy_from_slice(&self.settled_at.to_le_bytes());
        d[352..356].copy_from_slice(&self.claim_window.to_le_bytes());
        d[356..360].copy_from_slice(&self.target_min_conf.to_le_bytes());
        d[360..376].copy_from_slice(&self.asset_chain_tag.0);
        d[376..408].copy_from_slice(&self.target_network_id);
        d[408..412].copy_from_slice(&self.integrator_id.to_le_bytes());
        d
    }

    /// What the vault owes while unsettled (`SECP-D6`).
    pub fn winner_amount(&self) -> u64 {
        let stipend = if self.stipend_disbursed { 0 } else { self.claim_stipend };
        match self.status {
            Status::Claimed => self.payout_amount,
            Status::Refunded | Status::Cancelled => {
                self.payout_amount.saturating_add(self.deployer_fee).saturating_add(stipend)
            }
            _ => 0,
        }
    }
}

/// The settled layout (Section 5.2): the seed-only recovery record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowStateSettled {
    pub status: Status,
    pub stipend_disbursed: bool,
    pub settled_at: i64,
    pub target_height_hint: u64,
    pub alice_refund_auth: Pubkey,
    pub bob_claim_auth: Pubkey,
    pub terms_hash: [u8; 32],
    pub bob_refund_xonly: [u8; 32],
    pub t_target_refund: i64,
    /// `U_b` on `Claimed`, `U_a` on `Refunded` or `Cancelled`.
    pub counterparty_u: [u8; 33],
    /// `alice_salt` on `Claimed`, `bob_salt` on `Refunded` or `Cancelled`.
    pub recovery_salt: [u8; 16],
    /// `u_b` on `Claimed`, `u_a` or `[0; 32]` on `Refunded`, `[0; 32]` on `Cancelled`.
    pub revealed_secret: [u8; 32],
    pub asset_chain_tag: SecpAssetTag,
    pub target_network_id: [u8; 32],
    /// Opaque `integrator_id` kept from the full layout (offset 296, any value).
    pub integrator_id: u32,
}

impl EscrowStateSettled {
    /// Strict decoding: length, version, kind, `VAULT_SETTLED` set and no
    /// undefined flag, zero padding and reserved bytes, a terminal status and a
    /// valid tag.
    pub fn decode_strict(d: &[u8]) -> Result<Self> {
        if d.len() != ESCROW_STATE_SETTLED_LEN || d[0] != STATE_VERSION || d[1] != KIND_SETTLED {
            return Err(err!(Encoding, "not a 312-byte EscrowStateSettled (version 1, kind 2)"));
        }
        let flags = d[3];
        if flags & !STATE_FLAGS_DEFINED != 0 || flags & FLAG_VAULT_SETTLED == 0 {
            return Err(err!(Encoding, "EscrowStateSettled flags invalid"));
        }
        if !zero(&d[4..8]) || !zero(&d[193..200]) || !zero(&d[SETTLED_RESERVED_OFFSET..ESCROW_STATE_SETTLED_LEN]) {
            return Err(err!(Encoding, "EscrowStateSettled padding or reserved bytes are non-zero"));
        }
        let status = Status::from_u8(d[2])?;
        if !status.is_terminal() {
            return Err(err!(Encoding, "EscrowStateSettled status is not terminal"));
        }
        Ok(EscrowStateSettled {
            status,
            stipend_disbursed: flags & FLAG_STIPEND_DISBURSED != 0,
            settled_at: i64::from_le_bytes(d[8..16].try_into().expect("8")),
            target_height_hint: u64::from_le_bytes(d[16..24].try_into().expect("8")),
            alice_refund_auth: Pubkey(d[24..56].try_into().expect("32")),
            bob_claim_auth: Pubkey(d[56..88].try_into().expect("32")),
            terms_hash: d[88..120].try_into().expect("32"),
            bob_refund_xonly: d[120..152].try_into().expect("32"),
            t_target_refund: i64::from_le_bytes(d[152..160].try_into().expect("8")),
            counterparty_u: d[160..193].try_into().expect("33"),
            recovery_salt: d[200..216].try_into().expect("16"),
            revealed_secret: d[216..248].try_into().expect("32"),
            asset_chain_tag: SecpAssetTag::from_bytes(d[248..264].try_into().expect("16"))?,
            target_network_id: d[264..296].try_into().expect("32"),
            integrator_id: u32::from_le_bytes(
                d[SETTLED_INTEGRATOR_ID_OFFSET..SETTLED_RESERVED_OFFSET].try_into().expect("4"),
            ),
        })
    }

    pub fn encode(&self) -> [u8; ESCROW_STATE_SETTLED_LEN] {
        let mut d = [0u8; ESCROW_STATE_SETTLED_LEN];
        d[0] = STATE_VERSION;
        d[1] = KIND_SETTLED;
        d[2] = self.status as u8;
        d[3] = FLAG_VAULT_SETTLED | if self.stipend_disbursed { FLAG_STIPEND_DISBURSED } else { 0 };
        d[8..16].copy_from_slice(&self.settled_at.to_le_bytes());
        d[16..24].copy_from_slice(&self.target_height_hint.to_le_bytes());
        d[24..56].copy_from_slice(&self.alice_refund_auth.0);
        d[56..88].copy_from_slice(&self.bob_claim_auth.0);
        d[88..120].copy_from_slice(&self.terms_hash);
        d[120..152].copy_from_slice(&self.bob_refund_xonly);
        d[152..160].copy_from_slice(&self.t_target_refund.to_le_bytes());
        d[160..193].copy_from_slice(&self.counterparty_u);
        d[200..216].copy_from_slice(&self.recovery_salt);
        d[216..248].copy_from_slice(&self.revealed_secret);
        d[248..264].copy_from_slice(&self.asset_chain_tag.0);
        d[264..296].copy_from_slice(&self.target_network_id);
        d[296..300].copy_from_slice(&self.integrator_id.to_le_bytes());
        d
    }

    /// The settled record `settle_*` writes from a terminal full layout
    /// (Section 5.2, `SECP-D11`, `SECP-D12`).
    pub fn from_full(f: &EscrowStateFull, settled_at: i64) -> Result<Self> {
        let (counterparty_u, recovery_salt) = match f.status {
            Status::Claimed => (f.U_b, f.alice_salt),
            Status::Refunded | Status::Cancelled => (f.U_a, f.bob_salt),
            _ => return Err(err!(Refused, "only a terminal state settles")),
        };
        Ok(EscrowStateSettled {
            status: f.status,
            stipend_disbursed: f.stipend_disbursed,
            settled_at,
            target_height_hint: f.target_height_hint,
            alice_refund_auth: f.alice_refund_auth,
            bob_claim_auth: f.bob_claim_auth,
            terms_hash: f.terms_hash,
            bob_refund_xonly: f.bob_refund_xonly,
            t_target_refund: f.t_target_refund,
            counterparty_u,
            recovery_salt,
            revealed_secret: f.revealed_secret,
            asset_chain_tag: f.asset_chain_tag,
            target_network_id: f.target_network_id,
            integrator_id: f.integrator_id,
        })
    }
}

/// Either layout, dispatched strictly by length, version and kind.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EscrowStateSecp {
    Full(EscrowStateFull),
    Settled(EscrowStateSettled),
}

impl EscrowStateSecp {
    pub fn decode_strict(d: &[u8]) -> Result<Self> {
        match d.len() {
            ESCROW_STATE_FULL_LEN => Ok(EscrowStateSecp::Full(EscrowStateFull::decode_strict(d)?)),
            ESCROW_STATE_SETTLED_LEN => Ok(EscrowStateSecp::Settled(EscrowStateSettled::decode_strict(d)?)),
            n => Err(err!(Encoding, "{n} bytes is not a secp256k1 EscrowState layout")),
        }
    }

    pub fn status(&self) -> Status {
        match self {
            EscrowStateSecp::Full(f) => f.status,
            EscrowStateSecp::Settled(s) => s.status,
        }
    }

    pub fn alice_refund_auth(&self) -> &Pubkey {
        match self {
            EscrowStateSecp::Full(f) => &f.alice_refund_auth,
            EscrowStateSecp::Settled(s) => &s.alice_refund_auth,
        }
    }

    pub fn bob_claim_auth(&self) -> &Pubkey {
        match self {
            EscrowStateSecp::Full(f) => &f.bob_claim_auth,
            EscrowStateSecp::Settled(s) => &s.bob_claim_auth,
        }
    }

    pub fn vault_settled(&self) -> bool {
        matches!(self, EscrowStateSecp::Settled(_))
    }

    /// The opaque `integrator_id` stored in either layout.
    pub fn integrator_id(&self) -> u32 {
        match self {
            EscrowStateSecp::Full(f) => f.integrator_id,
            EscrowStateSecp::Settled(s) => s.integrator_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> EscrowStateFull {
        let mut ua = [2u8; 33];
        ua[1..].copy_from_slice(&[7; 32]);
        let mut ub = [3u8; 33];
        ub[1..].copy_from_slice(&[9; 32]);
        EscrowStateFull {
            status: Status::Claimed,
            stipend_disbursed: true,
            state_bump: 254,
            vault_bump: 253,
            terms_hash: [1; 32],
            alice_refund_auth: Pubkey([2; 32]),
            bob_claim_auth: Pubkey([3; 32]),
            U_a: ua,
            U_b: ub,
            bob_refund_xonly: [4; 32],
            alice_salt: [5; 16],
            bob_salt: [6; 16],
            revealed_secret: [8; 32],
            payout_amount: 1,
            deployer_fee: 2,
            claim_stipend: 3,
            target_amount: 4,
            target_height_hint: 5,
            t0: 6,
            t_ready_deadline: 7,
            t_claim_deadline: 8,
            t_target_refund: 9,
            settled_at: 0,
            claim_window: 10,
            target_min_conf: 11,
            asset_chain_tag: SecpAssetTag::new("bitcoin:tBTC").unwrap(),
            target_network_id: [12; 32],
            integrator_id: 0x8001_E240,
        }
    }

    #[test]
    fn full_and_settled_round_trip_and_strictness() {
        let f = full();
        let b = f.encode();
        assert_eq!(EscrowStateFull::decode_strict(&b).unwrap(), f);
        assert_eq!(u32::from_le_bytes(b[408..412].try_into().unwrap()), 0x8001_E240);
        for (at, v) in
            [(0usize, 2u8), (1, 2), (2, 4), (3, 0x02), (3, 0x04), (6, 1), (202, 1), (412, 1), (447, 1), (360, 0)]
        {
            let mut x = b;
            x[at] = v;
            assert!(EscrowStateFull::decode_strict(&x).is_err(), "byte {at} = {v}");
        }
        let s = EscrowStateSettled::from_full(&f, 77).unwrap();
        assert_eq!((s.counterparty_u, s.recovery_salt, s.revealed_secret), (f.U_b, f.alice_salt, f.revealed_secret));
        let sb = s.encode();
        assert_eq!(sb[3], FLAG_VAULT_SETTLED | FLAG_STIPEND_DISBURSED);
        assert_eq!(EscrowStateSettled::decode_strict(&sb).unwrap(), s);
        assert_eq!(EscrowStateSecp::decode_strict(&sb).unwrap().status(), Status::Claimed);
        assert_eq!(s.integrator_id, f.integrator_id);
        assert_eq!(u32::from_le_bytes(sb[296..300].try_into().unwrap()), 0x8001_E240);
        for (at, v) in [(1usize, 1u8), (2, 1), (3, 0x01), (4, 1), (193, 1), (300, 1), (311, 1)] {
            let mut x = sb;
            x[at] = v;
            assert!(EscrowStateSettled::decode_strict(&x).is_err(), "byte {at} = {v}");
        }
        let mut r = f.clone();
        r.status = Status::Refunded;
        let rs = EscrowStateSettled::from_full(&r, 1).unwrap();
        assert_eq!((rs.counterparty_u, rs.recovery_salt), (f.U_a, f.bob_salt));
        r.status = Status::Ready;
        assert!(EscrowStateSettled::from_full(&r, 1).is_err());
    }
}
