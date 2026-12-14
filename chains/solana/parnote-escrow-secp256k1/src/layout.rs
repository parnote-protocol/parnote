// SPDX-License-Identifier: MIT OR Apache-2.0
//! `EscrowState` account layouts (`ESCROW_SECP256K1.md` Sections 5.1 and 5.2).
//!
//! | Layout | `kind` | Size | Discovery `memcmp` offsets |
//! | :--- | ---: | ---: | :--- |
//! | full | `1` | 448 B | `alice_refund_auth` at 40, `bob_claim_auth` at 72 |
//! | settled | `2` | 312 B | `alice_refund_auth` at 24, `bob_claim_auth` at 56 |
//!
//! Offsets are asserted at compile time to be gap-free and to sum to the exact
//! size. Decoding is strict: wrong size, `version`, `kind`, status, undefined
//! or inconsistent flag bits, or a non-zero padding or reserved byte is
//! rejected, so only layouts this program wrote are ever accepted.

use crate::{
    constants::{
        ESCROW_STATE_FULL_LEN, ESCROW_STATE_SETTLED_LEN, FLAG_STIPEND_DISBURSED, FLAG_VAULT_SETTLED, KIND_FULL,
        KIND_SETTLED, STATE_FLAGS_DEFINED, STATE_VERSION,
    },
    state::{EscrowState, SettledState, Status},
};

/// Byte offsets of the full layout (Section 5.1).
pub mod full {
    pub const VERSION: usize = 0;
    pub const KIND: usize = 1;
    pub const STATUS: usize = 2;
    pub const FLAGS: usize = 3;
    pub const STATE_BUMP: usize = 4;
    pub const VAULT_BUMP: usize = 5;
    pub const PAD0: usize = 6;
    pub const TERMS_HASH: usize = 8;
    pub const ALICE_REFUND_AUTH: usize = 40;
    pub const BOB_CLAIM_AUTH: usize = 72;
    pub const U_A: usize = 104;
    pub const U_B: usize = 137;
    pub const BOB_REFUND_XONLY: usize = 170;
    pub const PAD1: usize = 202;
    pub const ALICE_SALT: usize = 208;
    pub const BOB_SALT: usize = 224;
    pub const REVEALED_SECRET: usize = 240;
    pub const PAYOUT_AMOUNT: usize = 272;
    pub const DEPLOYER_FEE: usize = 280;
    pub const CLAIM_STIPEND: usize = 288;
    pub const TARGET_AMOUNT: usize = 296;
    pub const TARGET_HEIGHT_HINT: usize = 304;
    pub const T0: usize = 312;
    pub const T_READY_DEADLINE: usize = 320;
    pub const T_CLAIM_DEADLINE: usize = 328;
    pub const T_TARGET_REFUND: usize = 336;
    pub const SETTLED_AT: usize = 344;
    pub const CLAIM_WINDOW: usize = 352;
    pub const TARGET_MIN_CONF: usize = 356;
    pub const ASSET_CHAIN_TAG: usize = 360;
    pub const TARGET_NETWORK_ID: usize = 376;
    /// `integrator_id` (`u32`, copied from the terms; the first 4 formerly reserved bytes).
    pub const INTEGRATOR_ID: usize = 408;
    pub const RESERVED: usize = 412;

    /// `(name, offset, size)` of every field, in order.
    pub const FIELDS: [(&str, usize, usize); 33] = [
        ("version", VERSION, 1),
        ("kind", KIND, 1),
        ("status", STATUS, 1),
        ("flags", FLAGS, 1),
        ("state_bump", STATE_BUMP, 1),
        ("vault_bump", VAULT_BUMP, 1),
        ("_pad0", PAD0, 2),
        ("terms_hash", TERMS_HASH, 32),
        ("alice_refund_auth", ALICE_REFUND_AUTH, 32),
        ("bob_claim_auth", BOB_CLAIM_AUTH, 32),
        ("U_a", U_A, 33),
        ("U_b", U_B, 33),
        ("bob_refund_xonly", BOB_REFUND_XONLY, 32),
        ("_pad1", PAD1, 6),
        ("alice_salt", ALICE_SALT, 16),
        ("bob_salt", BOB_SALT, 16),
        ("revealed_secret", REVEALED_SECRET, 32),
        ("payout_amount", PAYOUT_AMOUNT, 8),
        ("deployer_fee", DEPLOYER_FEE, 8),
        ("claim_stipend", CLAIM_STIPEND, 8),
        ("target_amount", TARGET_AMOUNT, 8),
        ("target_height_hint", TARGET_HEIGHT_HINT, 8),
        ("t0", T0, 8),
        ("t_ready_deadline", T_READY_DEADLINE, 8),
        ("t_claim_deadline", T_CLAIM_DEADLINE, 8),
        ("t_target_refund", T_TARGET_REFUND, 8),
        ("settled_at", SETTLED_AT, 8),
        ("claim_window", CLAIM_WINDOW, 4),
        ("target_min_conf", TARGET_MIN_CONF, 4),
        ("asset_chain_tag", ASSET_CHAIN_TAG, 16),
        ("target_network_id", TARGET_NETWORK_ID, 32),
        ("integrator_id", INTEGRATOR_ID, 4),
        ("_reserved", RESERVED, 36),
    ];
}

/// Byte offsets of the settled layout (Section 5.2).
pub mod settled {
    pub const VERSION: usize = 0;
    pub const KIND: usize = 1;
    pub const STATUS: usize = 2;
    pub const FLAGS: usize = 3;
    pub const PAD0: usize = 4;
    pub const SETTLED_AT: usize = 8;
    pub const TARGET_HEIGHT_HINT: usize = 16;
    pub const ALICE_REFUND_AUTH: usize = 24;
    pub const BOB_CLAIM_AUTH: usize = 56;
    pub const TERMS_HASH: usize = 88;
    pub const BOB_REFUND_XONLY: usize = 120;
    pub const T_TARGET_REFUND: usize = 152;
    pub const COUNTERPARTY_U: usize = 160;
    pub const PAD1: usize = 193;
    pub const RECOVERY_SALT: usize = 200;
    pub const REVEALED_SECRET: usize = 216;
    pub const ASSET_CHAIN_TAG: usize = 248;
    pub const TARGET_NETWORK_ID: usize = 264;
    /// `integrator_id` (`u32`, copied from the full layout; the first 4 formerly reserved bytes).
    pub const INTEGRATOR_ID: usize = 296;
    pub const RESERVED: usize = 300;

    /// `(name, offset, size)` of every field, in order.
    pub const FIELDS: [(&str, usize, usize); 20] = [
        ("version", VERSION, 1),
        ("kind", KIND, 1),
        ("status", STATUS, 1),
        ("flags", FLAGS, 1),
        ("_pad0", PAD0, 4),
        ("settled_at", SETTLED_AT, 8),
        ("target_height_hint", TARGET_HEIGHT_HINT, 8),
        ("alice_refund_auth", ALICE_REFUND_AUTH, 32),
        ("bob_claim_auth", BOB_CLAIM_AUTH, 32),
        ("terms_hash", TERMS_HASH, 32),
        ("bob_refund_xonly", BOB_REFUND_XONLY, 32),
        ("t_target_refund", T_TARGET_REFUND, 8),
        ("counterparty_U", COUNTERPARTY_U, 33),
        ("_pad1", PAD1, 7),
        ("recovery_salt", RECOVERY_SALT, 16),
        ("revealed_secret", REVEALED_SECRET, 32),
        ("asset_chain_tag", ASSET_CHAIN_TAG, 16),
        ("target_network_id", TARGET_NETWORK_ID, 32),
        ("integrator_id", INTEGRATOR_ID, 4),
        ("_reserved", RESERVED, 12),
    ];
}

const fn gap_free(f: &[(&str, usize, usize)], len: usize) -> bool {
    let mut at = 0;
    let mut i = 0;
    while i < f.len() {
        if f[i].1 != at {
            return false;
        }
        at += f[i].2;
        i += 1;
    }
    at == len
}

const _: () = {
    assert!(gap_free(&full::FIELDS, ESCROW_STATE_FULL_LEN));
    assert!(gap_free(&settled::FIELDS, ESCROW_STATE_SETTLED_LEN));
    // 8-byte alignment of the integer fields.
    assert!(full::PAYOUT_AMOUNT.is_multiple_of(8) && full::T0.is_multiple_of(8) && full::SETTLED_AT.is_multiple_of(8));
    assert!(settled::SETTLED_AT.is_multiple_of(8) && settled::T_TARGET_REFUND.is_multiple_of(8));
    assert!(full::INTEGRATOR_ID == 408 && settled::INTEGRATOR_ID == 296);
    assert!(full::INTEGRATOR_ID.is_multiple_of(4) && settled::INTEGRATOR_ID.is_multiple_of(4));
};

/// Which layout an account holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutKind {
    Full,
    Settled,
}

/// The layout of `d` by length, `version` and `kind`, or `None`.
pub fn layout_kind(d: &[u8]) -> Option<LayoutKind> {
    match (d.len(), d.first(), d.get(1)) {
        (ESCROW_STATE_FULL_LEN, Some(&STATE_VERSION), Some(&KIND_FULL)) => Some(LayoutKind::Full),
        (ESCROW_STATE_SETTLED_LEN, Some(&STATE_VERSION), Some(&KIND_SETTLED)) => Some(LayoutKind::Settled),
        _ => None,
    }
}

#[inline]
fn arr<const N: usize>(d: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&d[at..at + N]);
    out
}

#[inline]
fn zero(d: &[u8]) -> bool {
    d.iter().all(|&b| b == 0)
}

/// Strict decoding of the full layout.
pub fn decode_full(d: &[u8]) -> Option<EscrowState> {
    use full::*;
    if layout_kind(d) != Some(LayoutKind::Full) {
        return None;
    }
    let flags = d[FLAGS];
    // A stored full layout is never settled (settlement shrinks the account).
    if flags & !STATE_FLAGS_DEFINED != 0 || flags & FLAG_VAULT_SETTLED != 0 {
        return None;
    }
    if !zero(&d[PAD0..TERMS_HASH]) || !zero(&d[PAD1..ALICE_SALT]) || !zero(&d[RESERVED..]) {
        return None;
    }
    let i64_at = |o: usize| i64::from_le_bytes(arr(d, o));
    let u64_at = |o: usize| u64::from_le_bytes(arr(d, o));
    Some(EscrowState {
        status: Status::from_u8(d[STATUS])?,
        stipend_disbursed: flags & FLAG_STIPEND_DISBURSED != 0,
        vault_settled: false,
        state_bump: d[STATE_BUMP],
        vault_bump: d[VAULT_BUMP],
        terms_hash: arr(d, TERMS_HASH),
        alice_refund_auth: arr(d, ALICE_REFUND_AUTH),
        bob_claim_auth: arr(d, BOB_CLAIM_AUTH),
        u_a: arr(d, U_A),
        u_b: arr(d, U_B),
        bob_refund_xonly: arr(d, BOB_REFUND_XONLY),
        alice_salt: arr(d, ALICE_SALT),
        bob_salt: arr(d, BOB_SALT),
        revealed_secret: arr(d, REVEALED_SECRET),
        payout_amount: u64_at(PAYOUT_AMOUNT),
        deployer_fee: u64_at(DEPLOYER_FEE),
        claim_stipend: u64_at(CLAIM_STIPEND),
        target_amount: u64_at(TARGET_AMOUNT),
        target_height_hint: u64_at(TARGET_HEIGHT_HINT),
        t0: i64_at(T0),
        t_ready_deadline: i64_at(T_READY_DEADLINE),
        t_claim_deadline: i64_at(T_CLAIM_DEADLINE),
        t_target_refund: i64_at(T_TARGET_REFUND),
        settled_at: i64_at(SETTLED_AT),
        claim_window: u32::from_le_bytes(arr(d, CLAIM_WINDOW)),
        target_min_conf: u32::from_le_bytes(arr(d, TARGET_MIN_CONF)),
        asset_chain_tag: arr(d, ASSET_CHAIN_TAG),
        target_network_id: arr(d, TARGET_NETWORK_ID),
        integrator_id: u32::from_le_bytes(arr(d, INTEGRATOR_ID)),
    })
}

/// Encodes the full layout into `d` (exactly 448 bytes); `false` on a wrong length.
pub fn encode_full(s: &EscrowState, d: &mut [u8]) -> bool {
    use full::*;
    if d.len() != ESCROW_STATE_FULL_LEN {
        return false;
    }
    d.fill(0);
    d[VERSION] = STATE_VERSION;
    d[KIND] = KIND_FULL;
    d[STATUS] = s.status as u8;
    d[FLAGS] = if s.stipend_disbursed { FLAG_STIPEND_DISBURSED } else { 0 }
        | if s.vault_settled { FLAG_VAULT_SETTLED } else { 0 };
    d[STATE_BUMP] = s.state_bump;
    d[VAULT_BUMP] = s.vault_bump;
    d[TERMS_HASH..ALICE_REFUND_AUTH].copy_from_slice(&s.terms_hash);
    d[ALICE_REFUND_AUTH..BOB_CLAIM_AUTH].copy_from_slice(&s.alice_refund_auth);
    d[BOB_CLAIM_AUTH..U_A].copy_from_slice(&s.bob_claim_auth);
    d[U_A..U_B].copy_from_slice(&s.u_a);
    d[U_B..BOB_REFUND_XONLY].copy_from_slice(&s.u_b);
    d[BOB_REFUND_XONLY..PAD1].copy_from_slice(&s.bob_refund_xonly);
    d[ALICE_SALT..BOB_SALT].copy_from_slice(&s.alice_salt);
    d[BOB_SALT..REVEALED_SECRET].copy_from_slice(&s.bob_salt);
    d[REVEALED_SECRET..PAYOUT_AMOUNT].copy_from_slice(&s.revealed_secret);
    d[PAYOUT_AMOUNT..DEPLOYER_FEE].copy_from_slice(&s.payout_amount.to_le_bytes());
    d[DEPLOYER_FEE..CLAIM_STIPEND].copy_from_slice(&s.deployer_fee.to_le_bytes());
    d[CLAIM_STIPEND..TARGET_AMOUNT].copy_from_slice(&s.claim_stipend.to_le_bytes());
    d[TARGET_AMOUNT..TARGET_HEIGHT_HINT].copy_from_slice(&s.target_amount.to_le_bytes());
    d[TARGET_HEIGHT_HINT..T0].copy_from_slice(&s.target_height_hint.to_le_bytes());
    d[T0..T_READY_DEADLINE].copy_from_slice(&s.t0.to_le_bytes());
    d[T_READY_DEADLINE..T_CLAIM_DEADLINE].copy_from_slice(&s.t_ready_deadline.to_le_bytes());
    d[T_CLAIM_DEADLINE..T_TARGET_REFUND].copy_from_slice(&s.t_claim_deadline.to_le_bytes());
    d[T_TARGET_REFUND..SETTLED_AT].copy_from_slice(&s.t_target_refund.to_le_bytes());
    d[SETTLED_AT..CLAIM_WINDOW].copy_from_slice(&s.settled_at.to_le_bytes());
    d[CLAIM_WINDOW..TARGET_MIN_CONF].copy_from_slice(&s.claim_window.to_le_bytes());
    d[TARGET_MIN_CONF..ASSET_CHAIN_TAG].copy_from_slice(&s.target_min_conf.to_le_bytes());
    d[ASSET_CHAIN_TAG..TARGET_NETWORK_ID].copy_from_slice(&s.asset_chain_tag);
    d[TARGET_NETWORK_ID..INTEGRATOR_ID].copy_from_slice(&s.target_network_id);
    d[INTEGRATOR_ID..RESERVED].copy_from_slice(&s.integrator_id.to_le_bytes());
    true
}

/// Strict decoding of the settled layout.
pub fn decode_settled(d: &[u8]) -> Option<SettledState> {
    use settled::*;
    if layout_kind(d) != Some(LayoutKind::Settled) {
        return None;
    }
    let flags = d[FLAGS];
    if flags & !STATE_FLAGS_DEFINED != 0 || flags & FLAG_VAULT_SETTLED == 0 {
        return None;
    }
    if !zero(&d[PAD0..SETTLED_AT]) || !zero(&d[PAD1..RECOVERY_SALT]) || !zero(&d[RESERVED..]) {
        return None;
    }
    let status = Status::from_u8(d[STATUS])?;
    if !status.is_terminal() {
        return None;
    }
    Some(SettledState {
        status,
        stipend_disbursed: flags & FLAG_STIPEND_DISBURSED != 0,
        vault_settled: true,
        settled_at: i64::from_le_bytes(arr(d, SETTLED_AT)),
        target_height_hint: u64::from_le_bytes(arr(d, TARGET_HEIGHT_HINT)),
        alice_refund_auth: arr(d, ALICE_REFUND_AUTH),
        bob_claim_auth: arr(d, BOB_CLAIM_AUTH),
        terms_hash: arr(d, TERMS_HASH),
        bob_refund_xonly: arr(d, BOB_REFUND_XONLY),
        t_target_refund: i64::from_le_bytes(arr(d, T_TARGET_REFUND)),
        counterparty_u: arr(d, COUNTERPARTY_U),
        recovery_salt: arr(d, RECOVERY_SALT),
        revealed_secret: arr(d, REVEALED_SECRET),
        asset_chain_tag: arr(d, ASSET_CHAIN_TAG),
        target_network_id: arr(d, TARGET_NETWORK_ID),
        integrator_id: u32::from_le_bytes(arr(d, INTEGRATOR_ID)),
    })
}

/// Encodes the settled layout into `d` (exactly 312 bytes); `false` on a
/// wrong length or a non-terminal / unsettled state.
pub fn encode_settled(s: &SettledState, d: &mut [u8]) -> bool {
    use settled::*;
    if d.len() != ESCROW_STATE_SETTLED_LEN || !s.vault_settled || !s.status.is_terminal() {
        return false;
    }
    d.fill(0);
    d[VERSION] = STATE_VERSION;
    d[KIND] = KIND_SETTLED;
    d[STATUS] = s.status as u8;
    d[FLAGS] = FLAG_VAULT_SETTLED | if s.stipend_disbursed { FLAG_STIPEND_DISBURSED } else { 0 };
    d[SETTLED_AT..TARGET_HEIGHT_HINT].copy_from_slice(&s.settled_at.to_le_bytes());
    d[TARGET_HEIGHT_HINT..ALICE_REFUND_AUTH].copy_from_slice(&s.target_height_hint.to_le_bytes());
    d[ALICE_REFUND_AUTH..BOB_CLAIM_AUTH].copy_from_slice(&s.alice_refund_auth);
    d[BOB_CLAIM_AUTH..TERMS_HASH].copy_from_slice(&s.bob_claim_auth);
    d[TERMS_HASH..BOB_REFUND_XONLY].copy_from_slice(&s.terms_hash);
    d[BOB_REFUND_XONLY..T_TARGET_REFUND].copy_from_slice(&s.bob_refund_xonly);
    d[T_TARGET_REFUND..COUNTERPARTY_U].copy_from_slice(&s.t_target_refund.to_le_bytes());
    d[COUNTERPARTY_U..PAD1].copy_from_slice(&s.counterparty_u);
    d[RECOVERY_SALT..REVEALED_SECRET].copy_from_slice(&s.recovery_salt);
    d[REVEALED_SECRET..ASSET_CHAIN_TAG].copy_from_slice(&s.revealed_secret);
    d[ASSET_CHAIN_TAG..TARGET_NETWORK_ID].copy_from_slice(&s.asset_chain_tag);
    d[TARGET_NETWORK_ID..INTEGRATOR_ID].copy_from_slice(&s.target_network_id);
    d[INTEGRATOR_ID..RESERVED].copy_from_slice(&s.integrator_id.to_le_bytes());
    true
}
