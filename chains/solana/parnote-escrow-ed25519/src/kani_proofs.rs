// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 2.3 bounded `AWS Kani` proof harnesses for `parnote-escrow-ed25519`
//! (`ESCROW_ED25519.md` Section 13, obligations E-1 to E-6, E-9 to E-11).
//!
//! Compiled only under `cfg(kani)` (`cargo kani`); normal, `cargo test` and
//! `cargo-build-sbf` builds never see this module. The crate stays
//! `forbid(unsafe_code)`.
//!
//! # Method
//!
//! Every harness calls the production functions of [`crate::state`],
//! [`crate::curve`] and [`crate::layout`] on symbolic inputs.
//!
//! | Runtime piece | Model | Why it is sound |
//! | :--- | :--- | :--- |
//! | [`Ed25519Group`] (harnesses 7, 8, 9 rogue key) | `point_check`: the production byte rules plus an arbitrary subgroup verdict; `add`: an arbitrary (recorded) result; `neg`, `is_identity`, `scalar_canonical`: production; `mul_base`: two symbolic witness pairs, `wit_sa -> S_a` and `wit_sb -> S_b` (any canonical scalars in `1..2^252`, any stored keys), every other scalar `s < l` to its own bytes | every production verdict is reachable; the reveal check is exercised with the honest secret of each party and with every other scalar |
//! | `sol_curve_group_op` (harness 9, `SyscallCurve`) | `multiply_edwards` and `add_edwards` stubbed to return any result; `multiply_edwards` records its inputs and output | over-approximation: proves the byte-level rules of `point_check`, `claim` and `refund` hold whatever the syscalls return, and that a successful reveal is bound to the syscall's `s * G == S_x` |
//! | [`SettleLedger`] (harness 8) | a balance per account identity; aliased accounts share one balance; each move panics if its source and destination alias, conserves its two balances and is logged | the System `Transfer`s and the `settle_to_pool` deposit of Section 7.4 |
//! | `state::deployer_fee` (harness 8) | stubbed: any `u64` | settlement properties hold for every stored fee; the formula is covered by the host vectors (its 128-bit division is out of reach for CBMC, Phase 2.3 report) |
//!
//! Spec values (`1_200`, `86_400`, `85_440`, `216_000`, `2_592_000`, `200`, `l`, `p`) are
//! literals here, so a mutation of a production constant cannot silently
//! change an assertion.
//!
//! # Assumptions
//!
//! Every `kani::assume` in this module has the form `assume(r.is_ok())`
//! where `r` is the result of the production guard of an instruction that
//! must have succeeded on chain for the state to exist:
//!
//! | Site | Production guard | On-chain instruction |
//! | :--- | :--- | :--- |
//! | `open` | [`validate_open`] | `create_swap` (`0x09`), `open_swap_public` (`0x00`) |
//! | `fund` | [`EscrowState::fund_check`], [`EscrowState::fund_finish`] | `fund_swap_from_pool` (`0x0a`) |
//! | `ready` | [`EscrowState::set_ready`] | `set_ready` (`0x01`) |
//! | `terminal` | [`EscrowState::claim`], `refund`, `punish`, `cancel_mutual` | `0x02` to `0x05` |
//!
//! No assumption constrains a value that the program does not itself check.

use core::{
    cell::{Cell, RefCell},
    sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed},
};

use solana_curve25519::{edwards::PodEdwardsPoint, scalar::PodScalar};

use crate::{
    config::DEPLOYER_FEE_BPS,
    constants::{ESCROW_STATE_FULL_LEN, ESCROW_STATE_SETTLED_LEN},
    curve::{
        BASEPOINT, Ed25519Group, IDENTITY, L_LE, SyscallCurve, encoding_is_canonical, eq32, is_negative_zero, lt_le,
        negate_encoding, scalar_is_canonical, y_is_canonical,
    },
    error::EscrowError,
    layout::{LayoutKind, decode_full, decode_settled, encode_full, encode_settled, layout_kind},
    state::{
        EscrowState, FundRequest, OpenPlan, SettleChecks, SettleLedger, SettleRoute, SettledState, Status,
        deployer_fee, validate_open,
    },
    terms::SwapTerms,
};

// ---------------------------------------------------------------------------
// Independent specification values
// ---------------------------------------------------------------------------

/// `l` as four little-endian `u64` limbs (least significant first).
const SPEC_L: [u64; 4] = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0, 0x1000_0000_0000_0000];
/// `p = 2^255 - 19` as four little-endian `u64` limbs.
const SPEC_P: [u64; 4] = [0xffff_ffff_ffff_ffed, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff];

fn le_limbs(x: &[u8; 32]) -> [u64; 4] {
    core::array::from_fn(|i| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&x[8 * i..8 * i + 8]);
        u64::from_le_bytes(b)
    })
}

/// `a < b` on little-endian limbs, most significant limb first.
fn limbs_lt(a: &[u64; 4], b: &[u64; 4]) -> bool {
    if a[3] != b[3] {
        return a[3] < b[3];
    }
    if a[2] != b[2] {
        return a[2] < b[2];
    }
    if a[1] != b[1] {
        return a[1] < b[1];
    }
    a[0] < b[0]
}

/// `1 <= u256_le(s) <= l - 1`.
fn spec_scalar_ok(s: &[u8; 32]) -> bool {
    let v = le_limbs(s);
    v != [0; 4] && limbs_lt(&v, &SPEC_L)
}

/// `y` of an encoding: bit 7 of byte 31 cleared.
fn spec_y(p: &[u8; 32]) -> [u64; 4] {
    let mut v = le_limbs(p);
    v[3] &= 0x7fff_ffff_ffff_ffff;
    v
}

/// `y < p`.
fn spec_y_lt_p(p: &[u8; 32]) -> bool {
    limbs_lt(&spec_y(p), &SPEC_P)
}

/// `(y == 1 || y == p - 1) && (bytes[31] & 0x80 != 0)`.
fn spec_negative_zero(p: &[u8; 32]) -> bool {
    let y = spec_y(p);
    let p_minus_1 = [SPEC_P[0] - 1, SPEC_P[1], SPEC_P[2], SPEC_P[3]];
    (p[31] & 0x80 != 0) && (y == [1, 0, 0, 0] || y == p_minus_1)
}

/// The identity encoding `01 00 .. 00`.
fn spec_identity() -> [u8; 32] {
    let mut o = [0u8; 32];
    o[0] = 1;
    o
}

/// `-P` for a canonical encoding with `x != 0`: the sign bit flipped.
fn spec_neg(p: &[u8; 32]) -> [u8; 32] {
    let mut n = *p;
    n[31] ^= 0x80;
    n
}

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

/// Group model for the state machine harnesses.
struct ModelGroup {
    /// The result of the last `add` call (`None`: not called).
    last_add: Cell<Option<Option<[u8; 32]>>>,
    /// Alice's secret scalar `s_a` (symbolic, canonical by construction).
    wit_sa: [u8; 32],
    /// Bob's secret scalar `s_b` (symbolic, canonical by construction).
    wit_sb: [u8; 32],
    /// `s_a * G`: bound to the stored `S_a` by [`ModelGroup::bind`].
    pt_sa: Cell<[u8; 32]>,
    /// `s_b * G`: bound to the stored `S_b` by [`ModelGroup::bind`].
    pt_sb: Cell<[u8; 32]>,
}

/// Any scalar in `1..2^252` (every canonical scalar except the `2^252..l`
/// tail): symbolic bytes with the top four bits cleared, `0` mapped to `1`.
fn any_canonical_scalar() -> [u8; 32] {
    let mut s: [u8; 32] = kani::any();
    s[31] &= 0x0f;
    if s == [0u8; 32] {
        s[0] = 1;
    }
    s
}

impl ModelGroup {
    fn new() -> Self {
        ModelGroup {
            last_add: Cell::new(None),
            wit_sa: any_canonical_scalar(),
            wit_sb: any_canonical_scalar(),
            pt_sa: Cell::new([0u8; 32]),
            pt_sb: Cell::new([0u8; 32]),
        }
    }

    /// Binds the witnesses to the public keys of an opened swap: `wit_sa * G
    /// == S_a` and `wit_sb * G == S_b` (any keys that passed `validate_open`).
    fn bind(&self, st: &EscrowState) {
        self.pt_sa.set(st.s_a);
        self.pt_sb.set(st.s_b);
    }
}

impl Ed25519Group for ModelGroup {
    fn point_check(&self, p: &[u8; 32]) -> bool {
        // Production byte rules; the prime-order subgroup verdict is arbitrary.
        encoding_is_canonical(p) && !eq32(p, &IDENTITY) && kani::any()
    }
    fn add(&self, _a: &[u8; 32], _b: &[u8; 32]) -> Option<[u8; 32]> {
        let r = if kani::any() { Some(kani::any()) } else { None };
        self.last_add.set(Some(r));
        r
    }
    fn neg(&self, a: &[u8; 32]) -> [u8; 32] {
        negate_encoding(a)
    }
    fn is_identity(&self, a: &[u8; 32]) -> bool {
        eq32(a, &IDENTITY)
    }
    fn scalar_canonical(&self, s: &[u8; 32]) -> bool {
        scalar_is_canonical(s)
    }
    fn mul_base(&self, s: &[u8; 32]) -> Option<[u8; 32]> {
        // Deterministic: the two witness pairs, every other `s < l` to its own
        // bytes; the syscall rejects `s >= l`.
        if !lt_le(s, &L_LE) {
            None
        } else if *s == self.wit_sa {
            Some(self.pt_sa.get())
        } else if *s == self.wit_sb {
            Some(self.pt_sb.get())
        } else {
            Some(*s)
        }
    }
}

/// Stub of [`crate::state::deployer_fee`] for harness 8: any `u64`. The settlement
/// properties hold for every stored `deployer_fee`; the formula itself
/// (`floor(payout_amount * bps / 10_000)`) is covered by the `deployer_fee`
/// and `terms_hash` vectors of `tests/vectors.rs`. Stubbing removes a 128-bit
/// division that CBMC cannot reason about in reasonable time.
fn stub_deployer_fee(_payout_amount: u64, _bps: u16) -> u64 {
    kani::any()
}

/// Inputs and output of the last stubbed `multiply_edwards` call (harness 9).
/// Atomics give safe shared state under `forbid(unsafe_code)`.
static MUL_SCALAR: [AtomicU8; 32] = [const { AtomicU8::new(0) }; 32];
static MUL_POINT: [AtomicU8; 32] = [const { AtomicU8::new(0) }; 32];
static MUL_OUT: [AtomicU8; 32] = [const { AtomicU8::new(0) }; 32];
/// The last call returned `Some`.
static MUL_SOME: AtomicBool = AtomicBool::new(false);
/// `multiply_edwards` was called since the last [`mul_reset`].
static MUL_CALLED: AtomicBool = AtomicBool::new(false);

fn store32(dst: &[AtomicU8; 32], v: &[u8; 32]) {
    for (d, b) in dst.iter().zip(v.iter()) {
        d.store(*b, Relaxed);
    }
}

fn load32(src: &[AtomicU8; 32]) -> [u8; 32] {
    core::array::from_fn(|i| src[i].load(Relaxed))
}

fn mul_reset() {
    MUL_CALLED.store(false, Relaxed);
}

/// After a successful reveal of `s` against the stored key `big`: the last
/// syscall was `mul(s, G)`, it succeeded, and it returned exactly `big`.
fn assert_reveal_bound(s: &[u8; 32], big: &[u8; 32]) {
    assert!(MUL_CALLED.load(Relaxed) && MUL_SOME.load(Relaxed), "reveal accepted without a successful mul");
    assert!(load32(&MUL_SCALAR) == *s && load32(&MUL_POINT) == BASEPOINT, "reveal checked another product");
    assert!(load32(&MUL_OUT) == *big, "reveal accepted with s * G != S_x");
}

/// Stub of the `multiply_edwards` syscall wrapper: any result, recorded.
fn stub_multiply_edwards(s: &PodScalar, p: &PodEdwardsPoint) -> Option<PodEdwardsPoint> {
    let out = if kani::any() { Some(PodEdwardsPoint(kani::any())) } else { None };
    store32(&MUL_SCALAR, &s.0);
    store32(&MUL_POINT, &p.0);
    match &out {
        Some(q) => {
            store32(&MUL_OUT, &q.0);
            MUL_SOME.store(true, Relaxed);
        }
        None => MUL_SOME.store(false, Relaxed),
    }
    MUL_CALLED.store(true, Relaxed);
    out
}

/// Stub of the `add_edwards` syscall wrapper: any result.
fn stub_add_edwards(_a: &PodEdwardsPoint, _b: &PodEdwardsPoint) -> Option<PodEdwardsPoint> {
    if kani::any() { Some(PodEdwardsPoint(kani::any())) } else { None }
}

/// Fully symbolic `SwapTermsV3`.
fn any_terms() -> SwapTerms {
    SwapTerms {
        asset_chain_tag: kani::any(),
        alice_refund_auth: kani::any(),
        bob_claim_auth: kani::any(),
        s_a: kani::any(),
        s_b: kani::any(),
        u_a: kani::any(),
        u_b: kani::any(),
        alice_salt: kani::any(),
        bob_salt: kani::any(),
        zeph_height_hint: kani::any(),
        payout_amount: kani::any(),
        claim_stipend: kani::any(),
        target_amount: kani::any(),
        t0: kani::any(),
        t_ready_deadline: kani::any(),
        t2: kani::any(),
        claim_window: kani::any(),
        target_min_conf: kani::any(),
        integrator_id: kani::any(),
    }
}

/// `create_swap` / `open_swap_public` on symbolic terms at a symbolic time,
/// with a symbolic `DEPLOYER_FEE_BPS` and `rent_min_0`.
fn open(g: &ModelGroup, rent_min_0: u64) -> (EscrowState, OpenPlan, SwapTerms, i64) {
    let terms = any_terms();
    let open_ts: i64 = kani::any();
    let bps: u16 = kani::any();
    let plan = validate_open(g, &terms, open_ts, bps, rent_min_0);
    // Assumption `open`: the opening instruction succeeded.
    kani::assume(plan.is_ok());
    let Ok(plan) = plan else { unreachable!() };
    let st = EscrowState::new_unfunded(&terms, &kani::any(), kani::any(), kani::any(), open_ts, &plan);
    (st, plan, terms, open_ts)
}

/// `fund_swap_from_pool` as the processor runs it: `fund_check` before the
/// CPI, then `fund_finish` on the live vault balance after it
/// (`processor/fund.rs`, the only caller of `fund_finish`).
fn fund_ix(st: &mut EscrowState, now: i64, req: &FundRequest, vault_after_cpi: u64) -> Result<(), EscrowError> {
    st.fund_check(now, req)?;
    st.fund_finish(vault_after_cpi)
}

fn any_fund_request() -> FundRequest {
    FundRequest { pool_fee_recipient_is_escrow_pda: kani::any(), public_in: kani::any(), public_out: kani::any() }
}

/// O-1: `fund_finish` alone rejects every status but `Unfunded` with
/// `WrongStatus` and leaves the state unchanged.
fn assert_fund_finish_rejects(st: &EscrowState) {
    assert!(st.status != Status::Unfunded);
    let mut c = *st;
    let r = c.fund_finish(kani::any());
    assert!(r == Err(EscrowError::WrongStatus) && c == *st, "fund_finish outside Unfunded");
}

/// The window guard consequences of Section 5.1, with literal constants.
fn assert_window_guards(st: &EscrowState) {
    assert!(st.open_ts < st.t0 && st.t0 <= st.t_ready_deadline);
    assert!(st.claim_window as i64 >= 1_200);
    assert!(st.t_ready_deadline as i128 + st.claim_window as i128 + 86_400 <= st.t2 as i128);
}

/// Every transition from a terminal state rejects and leaves the state unchanged (E-2).
fn assert_absorbing(st: &EscrowState, g: &ModelGroup) {
    assert!(st.status.is_terminal());
    let now: i64 = kani::any();
    let slot: u64 = kani::any();
    let lrs: u64 = kani::any();
    let s: [u8; 32] = kani::any();
    let mut c = *st;
    assert!(c.set_ready(now, kani::any(), kani::any(), kani::any()).is_err() && c == *st);
    assert!(c.claim(g, now, &s).is_err() && c == *st);
    assert!(c.refund(g, now, &s).is_err() && c == *st);
    assert!(c.punish(now, slot, lrs).is_err() && c == *st);
    assert!(c.cancel_mutual().is_err() && c == *st);
    assert!(fund_ix(&mut c, now, &any_fund_request(), kani::any()).is_err() && c == *st);
    assert!(c.fund_unfunded_public_check(now) == Err(EscrowError::StateAlreadyExists));
    assert!(c.close_unfunded_check(now).is_err());
    assert_fund_finish_rejects(st);
}

// ---------------------------------------------------------------------------
// Harness 7: disjoint windows and monotonicity
// ---------------------------------------------------------------------------

/// E-1, E-2, E-3: for every `now: i64`, `slot: u64`, `last_restart_slot: u64`,
/// no swap edge in `Unfunded`, `fund` and `close_unfunded` exclusive, `claim`
/// unreachable in `Open`, `!(can_claim && can_refund)`,
/// `!(can_claim && can_punish)`; `can_refund` and `can_cancel` have no `t2`
/// upper bound (they intentionally overlap `can_punish` once `punish` is live);
/// the `Ready` refund window is `>= 86_400 s` and non-empty, the SDK refund
/// signing window `>= 85_440 s`, the claim window `>= 1_200 s`; every predicate
/// is monotone in time/slot; terminal states are absorbing and `revealed_scalar`
/// is write-once; a reveal is accepted only for a canonical scalar with
/// `s * G == S_x`, and `refund` only from its lower bound onward; `fund_finish`
/// alone never leaves a non-`Unfunded` status (O-1). Also proves the
/// division-free cases of `deployer_fee` (P1-3 companion of
/// `tests/deployer_fee_exhaustive.rs`).
#[kani::proof]
#[kani::unwind(34)]
fn kani_escrow_disjoint_windows_and_monotonicity() {
    // `deployer_fee` (unstubbed): zero payout or zero bps gives zero.
    let fee_payout: u64 = kani::any();
    let fee_bps: u16 = kani::any();
    if fee_payout == 0 || fee_bps == 0 {
        assert_eq!(deployer_fee(fee_payout, fee_bps), 0);
    }

    let g = ModelGroup::new();
    let rent: u64 = kani::any();
    let (mut st, _plan, _terms, _open_ts) = open(&g, rent);
    g.bind(&st);
    assert_window_guards(&st);
    let now: i64 = kani::any();
    let later: i64 = kani::any();
    let slot: u64 = kani::any();
    let later_slot: u64 = kani::any();
    let lrs: u64 = kani::any();

    // Unfunded.
    assert_eq!(st.status, Status::Unfunded);
    assert!(!st.can_set_ready(now) && !st.can_claim(now) && !st.can_refund(now));
    assert!(!st.can_punish(now, slot, lrs) && !st.can_cancel() && !st.can_settle());
    assert!(st.can_fund(now) != st.can_close_unfunded(now));
    let fp = st.fund_unfunded_public_check(now);
    assert_eq!(fp.is_ok(), now < st.t0);
    assert!(fp.is_ok() != st.can_close_unfunded(now));
    if now >= st.t0 {
        assert_eq!(fp, Err(EscrowError::WindowClosed));
    }
    if now <= later {
        assert!(!st.can_close_unfunded(now) || st.can_close_unfunded(later));
        assert!(!st.can_fund(later) || st.can_fund(now));
    }

    // Open (fund_swap_from_pool, open_swap_public over Unfunded, or fresh open_swap_public).
    let mut funded_via_public_over_unfunded = false;
    match kani::any::<u8>() % 3 {
        0 => {
            let r = fund_ix(&mut st, kani::any(), &any_fund_request(), kani::any());
            // Assumption `fund`: fund_swap_from_pool succeeded.
            kani::assume(r.is_ok());
        }
        1 => {
            let pub_now: i64 = kani::any();
            let r = st.fund_unfunded_public_check(pub_now);
            // Assumption `fund`: open_swap_public over Unfunded succeeded.
            kani::assume(r.is_ok());
            st.mark_open();
            funded_via_public_over_unfunded = true;
        }
        _ => {
            st.mark_open();
        }
    }
    assert_eq!(st.status, Status::Open);
    assert_eq!(st.fund_unfunded_public_check(now), Err(EscrowError::StateAlreadyExists));
    assert_fund_finish_rejects(&st);
    assert!(!st.can_claim(now));
    assert!(st.can_cancel());
    assert!(st.can_refund(st.t0) && !st.can_punish(st.t0, slot, lrs));
    if now <= later {
        assert!(!st.can_refund(now) || st.can_refund(later));
        assert!(!st.can_punish(now, slot, lrs) || st.can_punish(later, slot, lrs));
        assert!(!st.can_set_ready(later) || st.can_set_ready(now));
    }
    if slot <= later_slot {
        assert!(!st.can_punish(now, slot, lrs) || st.can_punish(now, later_slot, lrs));
    }

    if kani::any() {
        // Ready.
        let ready_ts: i64 = kani::any();
        let bob_bal: u64 = kani::any();
        let bob_rent_min: u64 = kani::any();
        let bob_unpayable: bool = kani::any();
        let r = st.set_ready(ready_ts, bob_bal, bob_rent_min, bob_unpayable);
        // Assumption `ready`: set_ready succeeded.
        kani::assume(r.is_ok());
        let Ok(stipend_paid) = r else { unreachable!() };
        let expect_disburse = st.claim_stipend > 0
            && !bob_unpayable
            && (bob_bal as u128 + st.claim_stipend as u128 >= bob_rent_min as u128);
        if bob_unpayable {
            assert_eq!(stipend_paid, 0, "stipend must not be disbursed to unpayable bob_claim_auth");
        }
        assert_eq!(st.stipend_disbursed, expect_disburse);
        assert_eq!(stipend_paid, if expect_disburse { st.claim_stipend } else { 0 });
        assert_eq!(st.status, Status::Ready);
        assert_fund_finish_rejects(&st);
        let tcd = st.t_claim_deadline;
        assert!(tcd as i128 - ready_ts as i128 >= 1_200);
        assert!(st.t2 as i128 - tcd as i128 >= 86_400);
        let (start, end) = st.sdk_refund_window_ready();
        assert!(end as i128 - start as i128 >= 85_440);
        assert!(st.can_refund(tcd) && !st.can_claim(tcd) && !st.can_punish(tcd, slot, lrs));
        assert!(st.can_claim(tcd - 1));
        assert!(st.can_cancel());
        assert!(!(st.can_claim(now) && st.can_refund(now)));
        assert!(!(st.can_claim(now) && st.can_punish(now, slot, lrs)));
        assert!(!st.can_set_ready(now));
        if now <= later {
            assert!(!st.can_claim(later) || st.can_claim(now));
            assert!(!st.can_refund(now) || st.can_refund(later));
            assert!(!st.can_punish(now, slot, lrs) || st.can_punish(later, slot, lrs));
        }
        if slot <= later_slot {
            assert!(!st.can_punish(now, slot, lrs) || st.can_punish(now, later_slot, lrs));
        }
    }

    // A terminal transition from Open or Ready.
    let t: i64 = kani::any();
    let t_slot: u64 = kani::any();
    let t_lrs: u64 = kani::any();
    let s: [u8; 32] = kani::any();
    let live = st;
    let r = match kani::any::<u8>() % 4 {
        0 => st.claim(&g, t, &s),
        1 => st.refund(&g, t, &s),
        2 => st.punish(t, t_slot, t_lrs),
        _ => st.cancel_mutual(),
    };
    // Assumption `terminal`: the transition succeeded.
    kani::assume(r.is_ok());
    match st.status {
        Status::Claimed => {
            assert_eq!(live.status, Status::Ready);
            assert!(t < live.t_claim_deadline);
            assert_eq!(st.revealed_scalar, s);
            // P1-1: canonical and bound to the stored S_b.
            assert!(spec_scalar_ok(&s) && g.mul_base(&s) == Some(live.s_b));
        }
        Status::Refunded => {
            assert_eq!(st.revealed_scalar, s);
            // P1-1: canonical, bound to the stored S_a, at or after the refund lower bound.
            assert!(spec_scalar_ok(&s) && g.mul_base(&s) == Some(live.s_a));
            assert!(
                (live.status == Status::Open && t >= live.t0)
                    || (live.status == Status::Ready && t >= live.t_claim_deadline)
            );
        }
        Status::Punished => {
            assert!(t >= live.t2);
            assert!(t_lrs == 0 || t_slot >= t_lrs.saturating_add(216_000));
            assert_eq!(st.revealed_scalar, live.revealed_scalar);
        }
        Status::Cancelled => {
            assert_eq!(st.revealed_scalar, live.revealed_scalar);
        }
        _ => panic!("non-terminal status after a terminal transition"),
    }
    assert_absorbing(&st, &g);
    kani::cover!(st.status == Status::Claimed, "claim reachable");
    kani::cover!(st.status == Status::Refunded && live.status == Status::Ready, "refund from Ready reachable");
    kani::cover!(
        st.status == Status::Refunded && live.status == Status::Ready && t >= live.t2,
        "refund from Ready at or after t2 reachable"
    );
    kani::cover!(st.status == Status::Punished && t_lrs > 0, "punish after post-restart grace delay reachable");
    kani::cover!(
        funded_via_public_over_unfunded && st.status == Status::Claimed,
        "front-run Unfunded state recovered via open_swap_public and claimed"
    );
}

// ---------------------------------------------------------------------------
// Harness 8: no deadlock, Unfunded lifecycle, settlement and zero-dust sweep
// ---------------------------------------------------------------------------

/// Account identities of the settlement model.
const N_ACC: usize = 7;
/// `escrow_vault_pda` (system-owned, zero data).
const A_VAULT: usize = 0;
/// `escrow_state_pda` (owned by this program).
const A_STATE: usize = 1;
/// The `parnote-pool` vault PDA (owned by `parnote-pool`).
const A_POOL_VAULT: usize = 2;
/// Identities `3..7` are wallets (system-owned or not, symbolically).
const FIRST_WALLET: usize = 3;

/// A lamport move `(from, to, amount)` between account identities.
type Move = (usize, usize, u64);

/// Settlement ledger over [`N_ACC`] identities. Each move holds both
/// balances mutably at once (aliased source and destination panic), conserves
/// the sum of its two balances (asserted) and is recorded, so the harness
/// checks the exact move list of Section 7.4; exact per-account conservation
/// under any aliasing follows from both.
struct SettleModel {
    bal: [RefCell<u64>; N_ACC],
    dest: usize,
    dfr: usize,
    dfr_unpayable: bool,
    fee_payer: usize,
    log: [Move; 3],
    moves: usize,
}

impl SettleModel {
    fn mv(&mut self, from: usize, to: usize, amount: u64) -> Result<(), EscrowError> {
        let mut src = self.bal[from].borrow_mut();
        let mut dst = self.bal[to].borrow_mut();
        let s = src.checked_sub(amount).ok_or(EscrowError::VaultBalanceMismatch)?;
        let d = dst.checked_add(amount).ok_or(EscrowError::Overflow)?;
        assert_eq!(s as u128 + d as u128, *src as u128 + *dst as u128);
        *src = s;
        *dst = d;
        assert!(self.moves < self.log.len());
        self.log[self.moves] = (from, to, amount);
        self.moves += 1;
        Ok(())
    }

    fn balances(&self) -> [u64; N_ACC] {
        core::array::from_fn(|i| *self.bal[i].borrow())
    }
}

impl SettleLedger for SettleModel {
    type Error = EscrowError;
    fn pay_winner(&mut self, amount: u64) -> Result<(), EscrowError> {
        self.mv(A_VAULT, self.dest, amount)
    }
    fn deployer_fee_recipient_lamports(&self) -> u64 {
        *self.bal[self.dfr].borrow()
    }
    fn deployer_fee_recipient_unpayable(&self) -> bool {
        self.dfr_unpayable
    }
    fn pay_deployer_fee(&mut self, amount: u64) -> Result<(), EscrowError> {
        assert!(!self.dfr_unpayable, "attempted transfer to unpayable deployer_fee_recipient");
        self.mv(A_VAULT, self.dfr, amount)
    }
    fn vault_lamports(&self) -> u64 {
        *self.bal[A_VAULT].borrow()
    }
    fn sweep_to_fee_payer(&mut self, amount: u64) -> Result<(), EscrowError> {
        self.mv(A_VAULT, self.fee_payer, amount)
    }
}

/// `payout_amount + deployer_fee + claim_stipend` fits in `u64` (checked by
/// `validate_open` at opening; the three amounts never change afterwards).
fn fits_u64(st: &EscrowState) -> bool {
    st.payout_amount as u128 + st.deployer_fee as u128 + st.claim_stipend as u128 <= u64::MAX as u128
}

/// Adds griefer dust to the vault model (a System `Transfer` that may fail).
fn add_dust(vault: u64) -> u64 {
    vault.checked_add(kani::any()).unwrap_or(vault)
}

/// E-4, E-7, E-9, E-10, ADR-003: the `Unfunded` lifecycle, an honest
/// non-`punish` exit before `t2`, `vault >= payout_amount >= rent_min_0` after
/// `set_ready`, the `deployer_fee` cap and success-only, rent-gated payment,
/// the settlement account rules, exact conservation under every permitted
/// settlement aliasing, `escrow_vault_pda == 0` after settlement for every
/// terminal state and every `griefer_dust`, no double settlement, and the
/// `close_settled_state` condition.
#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(crate::state::deployer_fee, stub_deployer_fee)]
fn kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep() {
    let g = ModelGroup::new();
    let rent: u64 = kani::any();
    let (mut st, plan, terms, open_ts) = open(&g, rent);
    g.bind(&st);

    // ADR-003: DEPLOYER_FEE_BPS in 0..=200 (this build and every build).
    assert!(DEPLOYER_FEE_BPS <= 200);
    let bad_bps: u16 = kani::any();
    if bad_bps > 200 {
        assert_eq!(validate_open(&g, &terms, open_ts, bad_bps, rent), Err(EscrowError::FeeBpsOutOfRange));
    }
    assert_eq!(st.deployer_fee, plan.deployer_fee);
    assert_eq!(
        plan.vault_required as u128,
        st.payout_amount as u128 + st.deployer_fee as u128 + st.claim_stipend as u128
    );
    assert!(st.payout_amount >= rent);
    assert!(st.claim_stipend == 0 || st.claim_stipend >= rent);

    // Unfunded: fund_swap_from_pool (now < t0) xor close_unfunded (now >= t0).
    let now_f: i64 = kani::any();
    let req = any_fund_request();
    let fc = st.fund_check(now_f, &req);
    assert_eq!(
        fc.is_ok(),
        now_f < st.t0 && !req.pool_fee_recipient_is_escrow_pda && req.public_in == 0 && req.public_out > 0
    );
    if req.pool_fee_recipient_is_escrow_pda {
        // Unconditional: even with `fee == 0` and otherwise valid fields.
        assert!(fc.is_err());
    }
    let cu = st.close_unfunded_check(now_f);
    assert_eq!(cu.is_ok(), now_f >= st.t0);
    assert!(!(fc.is_ok() && cu.is_ok()));
    let fp = st.fund_unfunded_public_check(now_f);
    assert_eq!(fp.is_ok(), now_f < st.t0);
    assert!(!(fp.is_ok() && cu.is_ok()));

    // Open, with the vault holding at least vault_required (plus any dust).
    let mut vault: u64 = kani::any();
    match kani::any::<u8>() % 3 {
        0 => {
            // fund_swap_from_pool: the live balance after the CPI.
            // Assumption `fund`: the instruction succeeded.
            let r = fund_ix(&mut st, now_f, &req, vault);
            kani::assume(r.is_ok());
        }
        1 => {
            // open_swap_public over pre-existing Unfunded state before t0.
            let r = st.fund_unfunded_public_check(now_f);
            kani::assume(r.is_ok());
            let Some(v) = vault.checked_add(plan.vault_required) else {
                return;
            };
            vault = v;
            st.mark_open();
        }
        _ => {
            // fresh open_swap_public: pre-existing dust plus exactly vault_required.
            let Some(v) = vault.checked_add(plan.vault_required) else {
                return;
            };
            vault = v;
            st.mark_open();
        }
    }
    assert!(vault >= st.vault_required());
    assert_fund_finish_rejects(&st);
    vault = add_dust(vault);

    // E-4 honest exits before t2 from Open: refund from t0, cancel any time.
    let honest = |st: &EscrowState, at: i64| {
        let slot: u64 = kani::any();
        let lrs: u64 = kani::any();
        assert!(at < st.t2 && st.can_refund(at) && !st.can_claim(at) && !st.can_punish(at, slot, lrs));
        let mut c = *st;
        // Alice holds her secret s_a (`g.wit_sa`, with s_a * G == S_a).
        assert!(c.refund(&g, at, &g.wit_sa).is_ok());
        assert_eq!(c.status, Status::Refunded);
        let mut c = *st;
        assert!(c.cancel_mutual().is_ok());
    };
    honest(&st, st.t0);

    let mut stipend_paid_on_ready: u64 = 0;
    if kani::any() {
        // set_ready: the stipend leaves the vault iff claim_stipend > 0, payable, and rent-sufficient.
        let ready_ts: i64 = kani::any();
        let bob: u64 = kani::any();
        let bob_rent_min: u64 = kani::any();
        let bob_unpayable: bool = kani::any();
        let stipend = st.set_ready(ready_ts, bob, bob_rent_min, bob_unpayable);
        // Assumption `ready`: set_ready succeeded.
        kani::assume(stipend.is_ok());
        let Ok(stipend) = stipend else { unreachable!() };
        let expect_disburse =
            st.claim_stipend > 0 && !bob_unpayable && (bob as u128 + st.claim_stipend as u128 >= bob_rent_min as u128);
        assert_eq!(st.stipend_disbursed, expect_disburse, "stipend_disbursed must match disburse predicate");
        assert_eq!(stipend, if expect_disburse { st.claim_stipend } else { 0 });
        stipend_paid_on_ready = stipend;
        // The stipend transfer never fails on the vault, never leaves Bob below rent.
        assert!(vault >= stipend);
        if stipend > 0 {
            assert!(!bob_unpayable);
            assert!(bob as u128 + stipend as u128 >= bob_rent_min as u128);
        }
        vault -= stipend;
        // E-4: vault >= payout_amount >= rent_min_0 after set_ready.
        assert!(vault as u128 >= st.payout_amount as u128 + st.deployer_fee as u128);
        assert!(vault >= st.payout_amount && st.payout_amount >= rent);
        assert!(vault >= st.vault_floor_owed());
        vault = add_dust(vault);
        honest(&st, st.t_claim_deadline);
    }
    assert!(vault >= st.vault_floor_owed());

    // Terminal.
    let t: i64 = kani::any();
    let t_slot: u64 = kani::any();
    let t_lrs: u64 = kani::any();
    let s: [u8; 32] = kani::any();
    let r = match kani::any::<u8>() % 4 {
        0 => st.claim(&g, t, &s),
        1 => st.refund(&g, t, &s),
        2 => st.punish(t, t_slot, t_lrs),
        _ => st.cancel_mutual(),
    };
    // Assumption `terminal`: the transition succeeded.
    kani::assume(r.is_ok());
    vault = add_dust(vault);

    // End of part 1 (lifecycle): the inductive invariant at every reachable
    // terminal state, for every griefer_dust history.
    assert!(st.status.is_terminal() && !st.vault_settled);
    assert!(fits_u64(&st));
    assert!(vault >= st.vault_floor_owed());
    assert!(st.status != Status::Claimed || st.stipend_disbursed == (stipend_paid_on_ready > 0));

    // Part 2 (settlement) starts from an arbitrary unsettled terminal state
    // with independent symbolic inputs; settlement liveness is asserted under
    // the part 1 invariant, every other property unconditionally.
    let mut st = any_full_state();
    st.status = match kani::any::<u8>() % 4 {
        0 => Status::Claimed,
        1 => Status::Refunded,
        2 => Status::Punished,
        _ => Status::Cancelled,
    };
    let vault: u64 = kani::any();
    let invariant = fits_u64(&st) && vault >= st.vault_floor_owed();

    // Settlement accounts (identities): destination, fee_payer and
    // DEPLOYER_FEE_RECIPIENT may each be any account, including the escrow
    // PDAs (the settle_check alias guards are what exclude them).
    let id = |n: usize| kani::any::<u8>() as usize % n;
    let dest_id = id(N_ACC);
    let fee_payer_id = id(N_ACC);
    let pool_fee_recipient_id = id(N_ACC);
    let dfr_id = id(N_ACC);
    let wallet_system_owned: [bool; N_ACC] = kani::any();
    let system_owned = |i: usize| i == A_VAULT || (i >= FIRST_WALLET && wallet_system_owned[i]);
    let to_pool: bool = kani::any();
    let route = if to_pool {
        SettleRoute::ToPool {
            has_adapter_data_hash: kani::any(),
            pool_fee_recipient_is_escrow_pda: pool_fee_recipient_id < 2,
            public_in: kani::any(),
            public_out: kani::any(),
        }
    } else {
        SettleRoute::Public { destination_is_escrow_pda: dest_id < 2, destination_system_owned: system_owned(dest_id) }
    };
    let dfr_writable: bool = kani::any();
    let dfr_unpayable: bool = kani::any();
    let dfr_rent_min: u64 = kani::any();
    let checks = SettleChecks {
        fee_payer_is_escrow_pda: fee_payer_id < 2,
        deployer_fee_recipient_is_escrow_pda: dfr_id < 2,
        deployer_fee_recipient_writable: dfr_writable,
        deployer_fee_recipient_unpayable: dfr_unpayable,
        route,
    };
    let sc = st.settle_check(&checks);
    // DEPLOYER_FEE_RECIPIENT writability matters iff Claimed && deployer_fee > 0 && !dfr_unpayable.
    let dfr_must_be_writable = st.status == Status::Claimed && st.deployer_fee > 0 && !dfr_unpayable;
    let flipped = st.settle_check(&SettleChecks { deployer_fee_recipient_writable: !dfr_writable, ..checks });
    if !dfr_must_be_writable {
        assert_eq!(sc, flipped, "dfr writability must not gate non-Claimed, zero-fee, or unpayable settlements");
    } else if !dfr_writable {
        assert!(sc.is_err(), "payable Claimed fee must reject read-only deployer_fee_recipient");
    }
    let Ok(win) = sc else {
        return;
    };
    // Winner amount per the payout table (Section 7.2).
    let expected = match st.status {
        Status::Claimed => st.payout_amount as u128,
        _ => {
            st.payout_amount as u128
                + st.deployer_fee as u128
                + if st.stipend_disbursed { 0 } else { st.claim_stipend as u128 }
        }
    };
    if fits_u64(&st) {
        assert_eq!(win as u128, expected);
    }
    assert!(fee_payer_id >= 2);
    assert!(dfr_id >= 2, "deployer_fee_recipient aliases an escrow PDA");
    let dest = match route {
        SettleRoute::Public { .. } => {
            assert!(dest_id >= 2 && system_owned(dest_id));
            dest_id
        }
        SettleRoute::ToPool { has_adapter_data_hash, public_in, public_out, .. } => {
            assert!(!has_adapter_data_hash && pool_fee_recipient_id >= 2);
            assert!(public_in == win && public_out == 0);
            A_POOL_VAULT
        }
    };

    // Flows on live balances under the permitted aliasing.
    let mut before: [u64; N_ACC] = kani::any();
    before[A_VAULT] = vault;
    let mut ledger = SettleModel {
        bal: before.map(RefCell::new),
        dest,
        dfr: dfr_id,
        dfr_unpayable,
        fee_payer: fee_payer_id,
        log: [(0, 0, 0); 3],
        moves: 0,
    };
    let out = st.settle_flows(&mut ledger, win, dfr_rent_min);
    // Liveness: settlement never fails while no credited balance can exceed
    // u64 (every account holds less than the total SOL supply, far below 2^64).
    let mut room = true;
    for (k, b) in before.iter().enumerate() {
        room &= k == A_VAULT || *b as u128 + vault as u128 <= u64::MAX as u128;
    }
    if room && invariant {
        assert!(out.is_ok());
    }
    let Ok(out) = out else {
        return;
    };
    let after = ledger.balances();
    // Zero-dust sweep: the vault is empty for every terminal state and dust.
    assert_eq!(after[A_VAULT], 0);
    // Success-only, payable, rent-gated deployer fee.
    let dfr_live = before[dfr_id] as u128 + if dfr_id == dest { win as u128 } else { 0 };
    let fee_due = st.status == Status::Claimed
        && st.deployer_fee > 0
        && !dfr_unpayable
        && dfr_live + st.deployer_fee as u128 >= dfr_rent_min as u128;
    assert_eq!(out.deployer_fee_paid, fee_due);
    let paid_fee = if fee_due { st.deployer_fee as u128 } else { 0 };
    assert_eq!(out.swept as u128, vault as u128 - win as u128 - paid_fee);
    // Exactly the moves of Section 7.4 steps 1 to 3, in this order: with
    // per-move conservation this is exact per-account conservation.
    let mut expected: [Move; 3] = [(A_VAULT, dest, win), (0, 0, 0), (0, 0, 0)];
    let mut n = 1;
    if fee_due {
        expected[n] = (A_VAULT, dfr_id, st.deployer_fee);
        n += 1;
    }
    if out.swept > 0 {
        expected[n] = (A_VAULT, fee_payer_id, out.swept);
        n += 1;
    }
    assert_eq!(ledger.moves, n);
    for (got, want) in ledger.log.iter().zip(expected.iter()) {
        assert!(got.0 == want.0 && got.1 == want.1 && got.2 == want.2);
    }

    // Mark settled: no double settlement; close_settled_state condition.
    let now_s: i64 = kani::any();
    st.mark_settled(now_s);
    assert!(!st.can_settle());
    assert_eq!(st.settle_check(&checks), Err(EscrowError::AlreadySettled));
    let mut full = [0u8; ESCROW_STATE_FULL_LEN];
    assert!(encode_full(&st, &mut full));
    assert_eq!(decode_full(&full), None);
    let ss = st.settled_state();
    assert!(ss.vault_settled && ss.settled_at == now_s);
    let probe = SettledState { vault_settled: kani::any(), settled_at: kani::any(), ..ss };
    let now_c: i64 = kani::any();
    let both: bool = kani::any();
    let close = probe.close_check(now_c, both);
    assert_eq!(close.is_ok(), probe.vault_settled && (both || now_c as i128 >= probe.settled_at as i128 + 2_592_000));
    if !probe.vault_settled {
        assert_eq!(close, Err(EscrowError::NotSettled));
    }
    kani::cover!(st.status == Status::Claimed && out.deployer_fee_paid, "Claimed pays a rent-payable fee");
    kani::cover!(
        st.status == Status::Claimed && st.deployer_fee > 0 && !dfr_unpayable && !out.deployer_fee_paid,
        "sub-rent fee swept"
    );
    kani::cover!(dest == fee_payer_id && dfr_id == dest && out.swept > 0, "destination = fee_payer = DFR");
    kani::cover!(
        st.status == Status::Claimed && st.deployer_fee > 0 && dfr_unpayable && !dfr_writable && !out.deployer_fee_paid,
        "Claimed settles with read-only unpayable deployer_fee_recipient"
    );
    kani::cover!(
        st.status == Status::Refunded && st.deployer_fee > 0 && !dfr_unpayable && !dfr_writable,
        "Refunded settles with read-only payable deployer_fee_recipient"
    );
    kani::cover!(
        st.status == Status::Claimed && st.claim_stipend > 0 && !st.stipend_disbursed && after[A_VAULT] == 0,
        "Claimed sweeps undisbursed stipend when bob_claim_auth was unpayable"
    );
}

// ---------------------------------------------------------------------------
// Harness 9: Ed25519 scalar and canonical point rules
// ---------------------------------------------------------------------------

/// E-5, E-6 (byte level): `1 <= s <= l - 1`; `y < p`; the algebraic `-0`
/// rule; `escrow_point_check` rejects every non-canonical encoding and the
/// identity whatever the curve syscalls return; `S_b != S_a`,
/// `S_b != -S_a` and `S_a + S_b != O` at opening; a reveal accepts only a
/// canonical scalar.
#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(solana_curve25519::edwards::multiply_edwards, stub_multiply_edwards)]
#[kani::stub(solana_curve25519::edwards::add_edwards, stub_add_edwards)]
fn kani_ed25519_scalar_and_canonical_point_checks() {
    // Scalars.
    let s: [u8; 32] = kani::any();
    assert_eq!(scalar_is_canonical(&s), spec_scalar_ok(&s));
    assert_eq!(SyscallCurve.scalar_canonical(&s), spec_scalar_ok(&s));

    // Encodings.
    let p: [u8; 32] = kani::any();
    assert_eq!(y_is_canonical(&p), spec_y_lt_p(&p));
    assert_eq!(is_negative_zero(&p), spec_negative_zero(&p));
    assert_eq!(encoding_is_canonical(&p), spec_y_lt_p(&p) && !spec_negative_zero(&p));
    let accepted = SyscallCurve.point_check(&p);
    if accepted {
        assert!(spec_y_lt_p(&p));
        assert!(!spec_negative_zero(&p));
        assert!(p != spec_identity());
    }
    kani::cover!(accepted, "a canonical non-identity point can pass");

    // Rogue-key rule at opening.
    let g = ModelGroup::new();
    let terms = any_terms();
    let r = validate_open(&g, &terms, kani::any(), kani::any(), kani::any());
    if r.is_ok() {
        assert!(terms.s_a != terms.s_b);
        assert!(terms.s_b != spec_neg(&terms.s_a));
        let sum = g.last_add.get();
        assert!(matches!(sum, Some(Some(q)) if q != spec_identity()));
        for k in [&terms.s_a, &terms.s_b, &terms.u_a, &terms.u_b] {
            assert!(spec_y_lt_p(k) && !spec_negative_zero(k) && *k != spec_identity());
        }
    }

    // Reveals on the production curve: `claim` (Ready) and `refund` (Open or
    // Ready) accept only canonical scalars, never `0`, and only when the
    // syscall's `s * G` equals the stored key.
    let base = EscrowState::new_unfunded(
        &terms,
        &kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        &OpenPlan { deployer_fee: kani::any(), vault_required: kani::any() },
    );
    // `integrator_id` is copied from the terms unchanged: no value is rejected or rewritten.
    assert_eq!(base.integrator_id, terms.integrator_id, "integrator_id copied from the terms");
    let mut st = base;
    st.status = Status::Ready;
    st.t_claim_deadline = kani::any();
    let reveal: [u8; 32] = kani::any();
    mul_reset();
    let c = st.claim(&SyscallCurve, kani::any(), &reveal);
    if c.is_ok() {
        assert!(spec_scalar_ok(&reveal));
        assert_eq!(st.revealed_scalar, reveal);
        assert_reveal_bound(&reveal, &base.s_b);
    }
    if reveal == [0u8; 32] {
        // `mul(0, G) == O` succeeds in the syscall: zero must be rejected in program code.
        assert!(c.is_err());
    }

    let mut st = base;
    st.status = if kani::any() { Status::Open } else { Status::Ready };
    st.t_claim_deadline = kani::any();
    let reveal: [u8; 32] = kani::any();
    mul_reset();
    let r = st.refund(&SyscallCurve, kani::any(), &reveal);
    if r.is_ok() {
        assert!(spec_scalar_ok(&reveal));
        assert_eq!(st.revealed_scalar, reveal);
        assert_reveal_bound(&reveal, &base.s_a);
    }
    if reveal == [0u8; 32] {
        assert!(r.is_err());
    }
    kani::cover!(r.is_ok() && st.status == Status::Refunded, "refund on the production curve");
}

// ---------------------------------------------------------------------------
// Harness 10: EscrowState layouts and the shrink
// ---------------------------------------------------------------------------

fn any_status() -> Status {
    match kani::any::<u8>() % 7 {
        0 => Status::Open,
        1 => Status::Ready,
        2 => Status::Claimed,
        3 => Status::Refunded,
        4 => Status::Punished,
        5 => Status::Cancelled,
        _ => Status::Unfunded,
    }
}

fn any_full_state() -> EscrowState {
    EscrowState {
        status: any_status(),
        stipend_disbursed: kani::any(),
        vault_settled: false,
        state_bump: kani::any(),
        vault_bump: kani::any(),
        terms_hash: kani::any(),
        alice_refund_auth: kani::any(),
        bob_claim_auth: kani::any(),
        s_a: kani::any(),
        s_b: kani::any(),
        u_a: kani::any(),
        u_b: kani::any(),
        alice_salt: kani::any(),
        bob_salt: kani::any(),
        zeph_height_hint: kani::any(),
        payout_amount: kani::any(),
        deployer_fee: kani::any(),
        claim_stipend: kani::any(),
        open_ts: kani::any(),
        t0: kani::any(),
        t_ready_deadline: kani::any(),
        t2: kani::any(),
        claim_window: kani::any(),
        integrator_id: kani::any(),
        t_claim_deadline: kani::any(),
        revealed_scalar: kani::any(),
        settled_at: kani::any(),
        asset_chain_tag: kani::any(),
    }
}

fn slice32(d: &[u8], at: usize) -> [u8; 32] {
    let mut o = [0u8; 32];
    o.copy_from_slice(&d[at..at + 32]);
    o
}

fn slice16(d: &[u8], at: usize) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&d[at..at + 16]);
    o
}

/// E-11: the `400 B` full and `220 B` settled layouts round-trip, decoding is
/// strict (every accepted byte string is the encoding of its decoded value),
/// the discovery `memcmp` offsets hold the authority keys, every
/// `integrator_id` is accepted and stored at offset 332 (full) and 216
/// (settled), and the shrink preserves `asset_chain_tag`, the revealed
/// scalar, `counterparty_S` and `integrator_id`.
#[kani::proof]
// `memcmp` of the 400-byte buffers loops once per byte.
#[kani::unwind(401)]
fn kani_escrow_state_layouts_and_shrink() {
    // Full layout round trip and offsets (Section 8.1).
    let st = any_full_state();
    let mut full = [0u8; 400];
    assert!(encode_full(&st, &mut full));
    assert_eq!(full.len(), ESCROW_STATE_FULL_LEN);
    assert_eq!(decode_full(&full), Some(st));
    assert_eq!(layout_kind(&full), Some(LayoutKind::Full));
    assert_eq!((full[0], full[1], full[2]), (1, 3, st.status as u8));
    assert_eq!(slice32(&full, 40), st.alice_refund_auth);
    assert_eq!(slice32(&full, 72), st.bob_claim_auth);
    assert_eq!(slice32(&full, 104), st.s_a);
    assert_eq!(slice32(&full, 136), st.s_b);
    assert_eq!(slice32(&full, 344), st.revealed_scalar);
    assert_eq!(slice16(&full, 384), st.asset_chain_tag);
    assert_eq!(u32::from_le_bytes(full[332..336].try_into().unwrap()), st.integrator_id);

    kani::cover!(st.integrator_id != 0, "a non-zero integrator_id round-trips");

    // `SwapTermsV3` (308 B): every byte string decodes, round-trips, and
    // carries `integrator_id` little-endian at offset 304.
    let tb: [u8; 308] = kani::any();
    let terms = SwapTerms::parse(&tb);
    assert_eq!(terms.encode(), tb);
    assert_eq!(terms.integrator_id, u32::from_le_bytes(tb[304..308].try_into().unwrap()));

    // Strict decoding of an arbitrary 400-byte account.
    let raw: [u8; 400] = kani::any();
    if let Some(d) = decode_full(&raw) {
        let mut re = [0u8; 400];
        assert!(encode_full(&d, &mut re));
        assert_eq!(re, raw);
        assert!(!d.vault_settled);
    }

    // The shrink (Section 8.2) of a settled terminal state.
    let mut t = st;
    t.status = match kani::any::<u8>() % 4 {
        0 => Status::Claimed,
        1 => Status::Refunded,
        2 => Status::Punished,
        _ => Status::Cancelled,
    };
    t.mark_settled(kani::any());
    let ss = t.settled_state();
    let mut settled = [0u8; 220];
    assert!(encode_settled(&ss, &mut settled));
    assert_eq!(settled.len(), ESCROW_STATE_SETTLED_LEN);
    assert_eq!(decode_settled(&settled), Some(ss));
    assert_eq!(layout_kind(&settled), Some(LayoutKind::Settled));
    assert_eq!((settled[0], settled[1], settled[2]), (2, 3, t.status as u8));
    assert!(settled[3] & 0x02 != 0);
    assert_eq!(settled[3] & 0x01 != 0, t.stipend_disbursed);
    assert_eq!(i64::from_le_bytes(settled[8..16].try_into().unwrap()), t.settled_at);
    assert_eq!((settled[4], settled[5]), (t.state_bump, t.vault_bump));
    assert_eq!(u64::from_le_bytes(settled[16..24].try_into().unwrap()), t.zeph_height_hint);
    assert_eq!(slice32(&settled, 24), t.alice_refund_auth);
    assert_eq!(slice32(&settled, 56), t.bob_claim_auth);
    assert_eq!(slice32(&settled, 136), t.revealed_scalar);
    assert_eq!(slice16(&settled, 168), t.asset_chain_tag);
    assert_eq!(u32::from_le_bytes(settled[216..220].try_into().unwrap()), st.integrator_id);
    assert_eq!(ss.integrator_id, st.integrator_id, "the shrink keeps integrator_id");
    let (salt, cu, cs) = match t.status {
        Status::Claimed => (t.alice_salt, t.u_b, t.s_b),
        Status::Refunded => (t.bob_salt, t.u_a, t.s_a),
        _ => ([0u8; 16], [0u8; 32], [0u8; 32]),
    };
    assert_eq!(slice16(&settled, 88), salt);
    assert_eq!(slice32(&settled, 104), cu);
    assert_eq!(slice32(&settled, 184), cs);

    // Strict decoding of an arbitrary 220-byte account.
    let raw_s: [u8; 220] = kani::any();
    if let Some(d) = decode_settled(&raw_s) {
        let mut re = [0u8; 220];
        assert!(encode_settled(&d, &mut re));
        assert_eq!(re, raw_s);
        assert!(d.vault_settled && d.status.is_terminal());
    }
    // A 400-byte buffer is never a settled layout and vice versa.
    assert_eq!(decode_settled(&full), None);
    assert_eq!(decode_full(&settled), None);
}

// ---------------------------------------------------------------------------
// Harness 11: post-restart anti-deadlock & safety
// ---------------------------------------------------------------------------

/// Post-restart anti-deadlock & safety: for all valid live states (`Open` or
/// `Ready`) with `now >= t2` and `last_restart_slot > 0 && slot < last_restart_slot.saturating_add(216_000)`:
/// - `punish` is blocked (`!can_punish`, returns `RestartGraceActive`),
/// - `claim` is blocked (`!can_claim`),
/// - `refund(s_a)` is enabled (`can_refund` holds and `refund` with `wit_sa` succeeds),
/// - `cancel_mutual` is enabled (`can_cancel` holds and `cancel_mutual` succeeds).
/// Eventual liveness: once `slot >= last_restart_slot + 216_000` (assuming
/// `last_restart_slot <= u64::MAX - 216_000`), `can_punish` holds and `punish`
/// succeeds. Also verifies `last_restart_slot == 0` bypasses the grace delay.
#[kani::proof]
#[kani::unwind(34)]
fn kani_escrow_post_restart_anti_deadlock_and_safety() {
    let g = ModelGroup::new();
    let rent: u64 = kani::any();
    let (mut st, _plan, _terms, _open_ts) = open(&g, rent);
    g.bind(&st);
    st.mark_open();

    if kani::any() {
        let ready_ts: i64 = kani::any();
        let r = st.set_ready(ready_ts, kani::any(), kani::any(), kani::any());
        kani::assume(r.is_ok());
    }
    assert!(st.status.is_live());

    let now: i64 = kani::any();
    kani::assume(now >= st.t2);

    // 1. Inside the post-restart grace window (unconditional over all last_restart_slot > 0).
    let lrs: u64 = kani::any();
    let slot: u64 = kani::any();
    if lrs > 0 && slot < lrs.saturating_add(216_000) {
        assert!(!st.can_punish(now, slot, lrs), "punish must be blocked during restart grace");
        assert!(!st.can_claim(now), "claim must never be enabled at now >= t2");
        assert!(st.can_refund(now), "refund must remain enabled during post-restart grace");
        assert!(st.can_cancel(), "cancel_mutual must remain enabled during post-restart grace");

        let mut c_punish = st;
        assert_eq!(c_punish.punish(now, slot, lrs), Err(EscrowError::RestartGraceActive));
        assert_eq!(c_punish, st);

        let mut c_refund = st;
        assert!(c_refund.refund(&g, now, &g.wit_sa).is_ok());
        assert_eq!(c_refund.status, Status::Refunded);

        let mut c_cancel = st;
        assert!(c_cancel.cancel_mutual().is_ok());
        assert_eq!(c_cancel.status, Status::Cancelled);
    }

    // 2. Fresh validator (`last_restart_slot == 0`) bypasses grace delay immediately.
    assert!(st.can_punish(now, slot, 0));
    let mut c_fresh = st;
    assert!(c_fresh.punish(now, slot, 0).is_ok());
    assert_eq!(c_fresh.status, Status::Punished);

    // 3. Eventual liveness after the 216_000-slot grace expires.
    let lrs_live: u64 = kani::any();
    kani::assume(lrs_live > 0 && lrs_live <= u64::MAX - 216_000);
    let slot_after = lrs_live + 216_000;
    assert!(st.can_punish(now, slot_after, lrs_live));
    let mut c_after = st;
    assert!(c_after.punish(now, slot_after, lrs_live).is_ok());
    assert_eq!(c_after.status, Status::Punished);

    kani::cover!(
        st.status == Status::Open && lrs > 0 && slot < lrs.saturating_add(216_000),
        "Open post-restart grace anti-deadlock covered"
    );
    kani::cover!(
        st.status == Status::Ready && lrs > 0 && slot < lrs.saturating_add(216_000),
        "Ready post-restart grace anti-deadlock covered"
    );
}
