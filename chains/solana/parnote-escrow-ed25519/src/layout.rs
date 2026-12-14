// SPDX-License-Identifier: MIT OR Apache-2.0
//! `EscrowState` account layouts (`ESCROW_ED25519.md` Sections 8.1 and 8.2).
//!
//! | Layout | `kind` | Size | Discovery `memcmp` offsets |
//! | :--- | ---: | ---: | :--- |
//! | full | `1` | 400 B | `alice_refund_auth` at 40, `bob_claim_auth` at 72 |
//! | settled | `2` | 220 B | `alice_refund_auth` at 24, `bob_claim_auth` at 56 |
//!
//! Every offset is asserted at compile time to be gap-free and to sum to the
//! exact size; `tests/ref_parity.rs` also checks them against the reference
//! tables `FULL_LAYOUT` and `SETTLED_LAYOUT`. Decoding is strict: wrong size,
//! `kind`, `version`, status, undefined flag bits or non-zero reserved bytes
//! are rejected, so only layouts this program wrote are ever accepted.

use crate::{
    constants::{
        ESCROW_STATE_FULL_LEN, ESCROW_STATE_SETTLED_LEN, FLAG_STIPEND_DISBURSED, FLAG_VAULT_SETTLED, KIND_FULL,
        KIND_SETTLED, STATE_FLAGS_DEFINED, STATE_VERSION,
    },
    state::{EscrowState, SettledState, Status},
};

/// Byte offsets of the full layout (Section 8.1).
pub mod full {
    /// `kind` = 1.
    pub const KIND: usize = 0;
    /// `version` = 3.
    pub const VERSION: usize = 1;
    /// `status`.
    pub const STATUS: usize = 2;
    /// `flags`.
    pub const FLAGS: usize = 3;
    /// `state_bump`.
    pub const STATE_BUMP: usize = 4;
    /// `vault_bump`.
    pub const VAULT_BUMP: usize = 5;
    /// reserved, 2 bytes (zero).
    pub const RESERVED_0: usize = 6;
    /// `terms_hash[32]`.
    pub const TERMS_HASH: usize = 8;
    /// `alice_refund_auth[32]`.
    pub const ALICE_REFUND_AUTH: usize = 40;
    /// `bob_claim_auth[32]`.
    pub const BOB_CLAIM_AUTH: usize = 72;
    /// `S_a[32]`.
    pub const S_A: usize = 104;
    /// `S_b[32]`.
    pub const S_B: usize = 136;
    /// `U_a[32]`.
    pub const U_A: usize = 168;
    /// `U_b[32]`.
    pub const U_B: usize = 200;
    /// `alice_salt[16]`.
    pub const ALICE_SALT: usize = 232;
    /// `bob_salt[16]`.
    pub const BOB_SALT: usize = 248;
    /// `zeph_height_hint` (`u64`).
    pub const ZEPH_HEIGHT_HINT: usize = 264;
    /// `payout_amount` (`u64`).
    pub const PAYOUT_AMOUNT: usize = 272;
    /// `deployer_fee` (`u64`).
    pub const DEPLOYER_FEE: usize = 280;
    /// `claim_stipend` (`u64`).
    pub const CLAIM_STIPEND: usize = 288;
    /// `open_ts` (`i64`).
    pub const OPEN_TS: usize = 296;
    /// `t0` (`i64`).
    pub const T0: usize = 304;
    /// `t_ready_deadline` (`i64`).
    pub const T_READY_DEADLINE: usize = 312;
    /// `t2` (`i64`).
    pub const T2: usize = 320;
    /// `claim_window` (`u32`).
    pub const CLAIM_WINDOW: usize = 328;
    /// `integrator_id` (`u32`, copied from the terms; formerly reserved).
    pub const INTEGRATOR_ID: usize = 332;
    /// `t_claim_deadline` (`i64`).
    pub const T_CLAIM_DEADLINE: usize = 336;
    /// `revealed_scalar[32]`.
    pub const REVEALED_SCALAR: usize = 344;
    /// `settled_at` (`i64`).
    pub const SETTLED_AT: usize = 376;
    /// `asset_chain_tag[16]`.
    pub const ASSET_CHAIN_TAG: usize = 384;

    /// `(name, offset, size)` of every field, in order (names as in the reference model).
    pub const FIELDS: [(&str, usize, usize); 30] = [
        ("kind", KIND, 1),
        ("version", VERSION, 1),
        ("status", STATUS, 1),
        ("flags", FLAGS, 1),
        ("state_bump", STATE_BUMP, 1),
        ("vault_bump", VAULT_BUMP, 1),
        ("reserved_0", RESERVED_0, 2),
        ("terms_hash", TERMS_HASH, 32),
        ("alice_refund_auth", ALICE_REFUND_AUTH, 32),
        ("bob_claim_auth", BOB_CLAIM_AUTH, 32),
        ("S_a", S_A, 32),
        ("S_b", S_B, 32),
        ("U_a", U_A, 32),
        ("U_b", U_B, 32),
        ("alice_salt", ALICE_SALT, 16),
        ("bob_salt", BOB_SALT, 16),
        ("zeph_height_hint", ZEPH_HEIGHT_HINT, 8),
        ("payout_amount", PAYOUT_AMOUNT, 8),
        ("deployer_fee", DEPLOYER_FEE, 8),
        ("claim_stipend", CLAIM_STIPEND, 8),
        ("open_ts", OPEN_TS, 8),
        ("t0", T0, 8),
        ("t_ready_deadline", T_READY_DEADLINE, 8),
        ("t2", T2, 8),
        ("claim_window", CLAIM_WINDOW, 4),
        ("integrator_id", INTEGRATOR_ID, 4),
        ("t_claim_deadline", T_CLAIM_DEADLINE, 8),
        ("revealed_scalar", REVEALED_SCALAR, 32),
        ("settled_at", SETTLED_AT, 8),
        ("asset_chain_tag", ASSET_CHAIN_TAG, 16),
    ];
}

/// Byte offsets of the settled layout (Section 8.2).
pub mod settled {
    /// `kind` = 2.
    pub const KIND: usize = 0;
    /// `version` = 3.
    pub const VERSION: usize = 1;
    /// `status`.
    pub const STATUS: usize = 2;
    /// `flags` (bit 1 `vault_settled` set).
    pub const FLAGS: usize = 3;
    /// `state_bump`.
    pub const STATE_BUMP: usize = 4;
    /// `vault_bump`.
    pub const VAULT_BUMP: usize = 5;
    /// reserved, 2 bytes (zero).
    pub const RESERVED_0: usize = 6;
    /// `settled_at` (`i64`).
    pub const SETTLED_AT: usize = 8;
    /// `zeph_height_hint` (`u64`).
    pub const ZEPH_HEIGHT_HINT: usize = 16;
    /// `alice_refund_auth[32]`.
    pub const ALICE_REFUND_AUTH: usize = 24;
    /// `bob_claim_auth[32]`.
    pub const BOB_CLAIM_AUTH: usize = 56;
    /// `recovery_salt[16]`.
    pub const RECOVERY_SALT: usize = 88;
    /// `counterparty_U[32]`.
    pub const COUNTERPARTY_U: usize = 104;
    /// `revealed_scalar[32]`.
    pub const REVEALED_SCALAR: usize = 136;
    /// `asset_chain_tag[16]`.
    pub const ASSET_CHAIN_TAG: usize = 168;
    /// `counterparty_S[32]`.
    pub const COUNTERPARTY_S: usize = 184;
    /// `integrator_id` (`u32`, copied from the full layout).
    pub const INTEGRATOR_ID: usize = 216;

    /// `(name, offset, size)` of every field, in order (names as in the reference model).
    pub const FIELDS: [(&str, usize, usize); 17] = [
        ("kind", KIND, 1),
        ("version", VERSION, 1),
        ("status", STATUS, 1),
        ("flags", FLAGS, 1),
        ("state_bump", STATE_BUMP, 1),
        ("vault_bump", VAULT_BUMP, 1),
        ("reserved_0", RESERVED_0, 2),
        ("settled_at", SETTLED_AT, 8),
        ("zeph_height_hint", ZEPH_HEIGHT_HINT, 8),
        ("alice_refund_auth", ALICE_REFUND_AUTH, 32),
        ("bob_claim_auth", BOB_CLAIM_AUTH, 32),
        ("recovery_salt", RECOVERY_SALT, 16),
        ("counterparty_U", COUNTERPARTY_U, 32),
        ("revealed_scalar", REVEALED_SCALAR, 32),
        ("asset_chain_tag", ASSET_CHAIN_TAG, 16),
        ("counterparty_S", COUNTERPARTY_S, 32),
        ("integrator_id", INTEGRATOR_ID, 4),
    ];
}

const fn gap_free<const N: usize>(fields: &[(&str, usize, usize); N], total: usize) -> bool {
    let mut at = 0;
    let mut i = 0;
    while i < N {
        if fields[i].1 != at {
            return false;
        }
        at += fields[i].2;
        i += 1;
    }
    at == total
}

const _: () = {
    assert!(gap_free(&full::FIELDS, ESCROW_STATE_FULL_LEN));
    assert!(gap_free(&settled::FIELDS, ESCROW_STATE_SETTLED_LEN));
    // Discovery offsets (Sections 8.2 and 11).
    assert!(full::ALICE_REFUND_AUTH == 40 && full::BOB_CLAIM_AUTH == 72);
    assert!(settled::ALICE_REFUND_AUTH == 24 && settled::BOB_CLAIM_AUTH == 56);
    assert!(full::ASSET_CHAIN_TAG == 384 && settled::ASSET_CHAIN_TAG == 168 && settled::COUNTERPARTY_S == 184);
    assert!(full::INTEGRATOR_ID == 332 && settled::INTEGRATOR_ID == 216);
};

/// Which layout an `EscrowState` account holds (by its `kind` byte and size).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutKind {
    /// 400 B, `kind = 1`.
    Full,
    /// 220 B, `kind = 2`.
    Settled,
}

/// The layout of `data` by size and `kind`, or `None` for anything else.
pub fn layout_kind(data: &[u8]) -> Option<LayoutKind> {
    match (data.len(), data.first()) {
        (ESCROW_STATE_FULL_LEN, Some(&KIND_FULL)) => Some(LayoutKind::Full),
        (ESCROW_STATE_SETTLED_LEN, Some(&KIND_SETTLED)) => Some(LayoutKind::Settled),
        _ => None,
    }
}

#[inline]
fn get<const N: usize>(d: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&d[at..at + N]);
    out
}

#[inline]
fn put(d: &mut [u8], at: usize, v: &[u8]) {
    d[at..at + v.len()].copy_from_slice(v);
}

#[inline]
const fn flags_byte(stipend_disbursed: bool, vault_settled: bool) -> u8 {
    (if stipend_disbursed { FLAG_STIPEND_DISBURSED } else { 0 }) | (if vault_settled { FLAG_VAULT_SETTLED } else { 0 })
}

/// Decodes the full layout. Rejects (`None`) any size other than 400 bytes, a
/// wrong `kind` or `version`, an invalid status, undefined flag bits, a set
/// `vault_settled` bit (settlement always shrinks), and non-zero reserved bytes.
pub fn decode_full(d: &[u8]) -> Option<EscrowState> {
    use full::*;
    if d.len() != ESCROW_STATE_FULL_LEN || d[KIND] != KIND_FULL || d[VERSION] != STATE_VERSION {
        return None;
    }
    let status = Status::from_u8(d[STATUS])?;
    let flags = d[FLAGS];
    if flags & !STATE_FLAGS_DEFINED != 0 || flags & FLAG_VAULT_SETTLED != 0 {
        return None;
    }
    if d[RESERVED_0..TERMS_HASH].iter().any(|b| *b != 0) {
        return None;
    }
    Some(EscrowState {
        status,
        stipend_disbursed: flags & FLAG_STIPEND_DISBURSED != 0,
        vault_settled: false,
        state_bump: d[STATE_BUMP],
        vault_bump: d[VAULT_BUMP],
        terms_hash: get(d, TERMS_HASH),
        alice_refund_auth: get(d, ALICE_REFUND_AUTH),
        bob_claim_auth: get(d, BOB_CLAIM_AUTH),
        s_a: get(d, S_A),
        s_b: get(d, S_B),
        u_a: get(d, U_A),
        u_b: get(d, U_B),
        alice_salt: get(d, ALICE_SALT),
        bob_salt: get(d, BOB_SALT),
        zeph_height_hint: u64::from_le_bytes(get(d, ZEPH_HEIGHT_HINT)),
        payout_amount: u64::from_le_bytes(get(d, PAYOUT_AMOUNT)),
        deployer_fee: u64::from_le_bytes(get(d, DEPLOYER_FEE)),
        claim_stipend: u64::from_le_bytes(get(d, CLAIM_STIPEND)),
        open_ts: i64::from_le_bytes(get(d, OPEN_TS)),
        t0: i64::from_le_bytes(get(d, T0)),
        t_ready_deadline: i64::from_le_bytes(get(d, T_READY_DEADLINE)),
        t2: i64::from_le_bytes(get(d, T2)),
        claim_window: u32::from_le_bytes(get(d, CLAIM_WINDOW)),
        integrator_id: u32::from_le_bytes(get(d, INTEGRATOR_ID)),
        t_claim_deadline: i64::from_le_bytes(get(d, T_CLAIM_DEADLINE)),
        revealed_scalar: get(d, REVEALED_SCALAR),
        settled_at: i64::from_le_bytes(get(d, SETTLED_AT)),
        asset_chain_tag: get(d, ASSET_CHAIN_TAG),
    })
}

/// Encodes the full layout into exactly 400 bytes (reserved bytes zero).
/// Returns `false` (writing nothing) if `d` is not 400 bytes long.
pub fn encode_full(s: &EscrowState, d: &mut [u8]) -> bool {
    use full::*;
    if d.len() != ESCROW_STATE_FULL_LEN {
        return false;
    }
    d.fill(0);
    d[KIND] = KIND_FULL;
    d[VERSION] = STATE_VERSION;
    d[STATUS] = s.status as u8;
    d[FLAGS] = flags_byte(s.stipend_disbursed, s.vault_settled);
    d[STATE_BUMP] = s.state_bump;
    d[VAULT_BUMP] = s.vault_bump;
    put(d, TERMS_HASH, &s.terms_hash);
    put(d, ALICE_REFUND_AUTH, &s.alice_refund_auth);
    put(d, BOB_CLAIM_AUTH, &s.bob_claim_auth);
    put(d, S_A, &s.s_a);
    put(d, S_B, &s.s_b);
    put(d, U_A, &s.u_a);
    put(d, U_B, &s.u_b);
    put(d, ALICE_SALT, &s.alice_salt);
    put(d, BOB_SALT, &s.bob_salt);
    put(d, ZEPH_HEIGHT_HINT, &s.zeph_height_hint.to_le_bytes());
    put(d, PAYOUT_AMOUNT, &s.payout_amount.to_le_bytes());
    put(d, DEPLOYER_FEE, &s.deployer_fee.to_le_bytes());
    put(d, CLAIM_STIPEND, &s.claim_stipend.to_le_bytes());
    put(d, OPEN_TS, &s.open_ts.to_le_bytes());
    put(d, T0, &s.t0.to_le_bytes());
    put(d, T_READY_DEADLINE, &s.t_ready_deadline.to_le_bytes());
    put(d, T2, &s.t2.to_le_bytes());
    put(d, CLAIM_WINDOW, &s.claim_window.to_le_bytes());
    put(d, INTEGRATOR_ID, &s.integrator_id.to_le_bytes());
    put(d, T_CLAIM_DEADLINE, &s.t_claim_deadline.to_le_bytes());
    put(d, REVEALED_SCALAR, &s.revealed_scalar);
    put(d, SETTLED_AT, &s.settled_at.to_le_bytes());
    put(d, ASSET_CHAIN_TAG, &s.asset_chain_tag);
    true
}

/// Decodes the settled layout. Rejects (`None`) any size other than 220 bytes,
/// a wrong `kind` or `version`, a non-terminal status, undefined flag bits, a
/// clear `vault_settled` bit, and non-zero reserved bytes.
pub fn decode_settled(d: &[u8]) -> Option<SettledState> {
    use settled::*;
    if d.len() != ESCROW_STATE_SETTLED_LEN || d[KIND] != KIND_SETTLED || d[VERSION] != STATE_VERSION {
        return None;
    }
    let status = Status::from_u8(d[STATUS]).filter(|s| s.is_terminal())?;
    let flags = d[FLAGS];
    if flags & !STATE_FLAGS_DEFINED != 0 || flags & FLAG_VAULT_SETTLED == 0 {
        return None;
    }
    if d[RESERVED_0..SETTLED_AT].iter().any(|b| *b != 0) {
        return None;
    }
    Some(SettledState {
        status,
        stipend_disbursed: flags & FLAG_STIPEND_DISBURSED != 0,
        vault_settled: true,
        state_bump: d[STATE_BUMP],
        vault_bump: d[VAULT_BUMP],
        settled_at: i64::from_le_bytes(get(d, SETTLED_AT)),
        zeph_height_hint: u64::from_le_bytes(get(d, ZEPH_HEIGHT_HINT)),
        alice_refund_auth: get(d, ALICE_REFUND_AUTH),
        bob_claim_auth: get(d, BOB_CLAIM_AUTH),
        recovery_salt: get(d, RECOVERY_SALT),
        counterparty_u: get(d, COUNTERPARTY_U),
        revealed_scalar: get(d, REVEALED_SCALAR),
        asset_chain_tag: get(d, ASSET_CHAIN_TAG),
        counterparty_s: get(d, COUNTERPARTY_S),
        integrator_id: u32::from_le_bytes(get(d, INTEGRATOR_ID)),
    })
}

/// Encodes the settled layout into exactly 220 bytes (reserved bytes zero).
/// Returns `false` (writing nothing) if `d` is not 220 bytes long.
pub fn encode_settled(s: &SettledState, d: &mut [u8]) -> bool {
    use settled::*;
    if d.len() != ESCROW_STATE_SETTLED_LEN {
        return false;
    }
    d.fill(0);
    d[KIND] = KIND_SETTLED;
    d[VERSION] = STATE_VERSION;
    d[STATUS] = s.status as u8;
    d[FLAGS] = flags_byte(s.stipend_disbursed, s.vault_settled);
    d[STATE_BUMP] = s.state_bump;
    d[VAULT_BUMP] = s.vault_bump;
    put(d, SETTLED_AT, &s.settled_at.to_le_bytes());
    put(d, ZEPH_HEIGHT_HINT, &s.zeph_height_hint.to_le_bytes());
    put(d, ALICE_REFUND_AUTH, &s.alice_refund_auth);
    put(d, BOB_CLAIM_AUTH, &s.bob_claim_auth);
    put(d, RECOVERY_SALT, &s.recovery_salt);
    put(d, COUNTERPARTY_U, &s.counterparty_u);
    put(d, REVEALED_SCALAR, &s.revealed_scalar);
    put(d, ASSET_CHAIN_TAG, &s.asset_chain_tag);
    put(d, COUNTERPARTY_S, &s.counterparty_s);
    put(d, INTEGRATOR_ID, &s.integrator_id.to_le_bytes());
    true
}
