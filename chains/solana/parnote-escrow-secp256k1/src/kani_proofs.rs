// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase E `AWS Kani` proof harnesses of `parnote-escrow-secp256k1` (`cargo kani` only).
//!
//! Every harness calls the contract's own pure functions (`state`, `layout`,
//! `curve`), never a parallel copy. No `k256` curve code is ever imported into
//! CBMC: `curve::mul_base_eq` is stubbed with a symbolic answer in the state
//! harness, and the scalar algebra is proven compositionally on its own.
//!
//! | Harness | Property |
//! | :--- | :--- |
//! | `kani_secp_disjoint_windows_and_monotonicity` | `claim` and `refund(u_a)` are never both open; every transition fires only inside its window and from its source status; terminal statuses are final; a failed transition changes nothing; the window guards equal the Section 4 formula |
//! | `kani_secp_settlement_zero_dust_and_fee` | settlement pays exactly `winner_amount`, the deployer fee only on `Claimed` (payable, rent-exempt after the credit), sweeps the vault to exactly `0`, conserves lamports, and the settled layout keeps the right counterparty key, salt and secret |
//! | `kani_secp_mul_mod_n_compositional` | the folding rounds never overflow their widths (`P_1 < 2^386`, `P_2 < 2^260`, `P_3 < 2^256 + 16c`), the conditional subtraction yields a value `< N`, and on the on-chain `G_x` path (`u < N`) the Round-3 257th-bit carry is always `0` (`KS-SECP-F1`); `mul_wide` by `G_x` respects the bound `hi(P_0) <= H0` |
//! | `kani_secp_layouts_shrink_and_low_s` | full (448 B) and settled (312 B) layouts round-trip for every symbolic state with `integrator_id` at offsets 408 and 296, and any structural byte (version, kind, status, flags, padding, reserved) set to any value is rejected or still canonical; every 316-byte `SwapTermsSecp256k1` round-trips with `integrator_id` at 312 and `create_swap` copies it unchanged; low-S normalization returns `call_s <= N / 2` with `v` and `call_s + sig_s == N` when flipped |

use crate::{
    constants::{ESCROW_STATE_FULL_LEN, ESCROW_STATE_SETTLED_LEN, SECRETLESS_REFUND_MARGIN_S},
    curve::{
        G_X_LIMBS, HALF_N_BE, N_BE, N_LIMBS, Secp256k1Group, be_from_limbs, fold_round1, fold_round2, fold_round3,
        ge_256, limbs_from_be, low_s, mul_wide, reduce_once, sub_256,
    },
    error::SecpEscrowError,
    layout,
    state::{EscrowState, OpenPlan, SettleChecks, SettleLedger, SettleRoute, SettledState, Status, window_guards},
    terms::SwapTerms,
};

/// Symbolic `mul_base_eq` (the curve algebra is proven separately).
fn stub_mul_base_eq<G: Secp256k1Group>(_g: &G, _u: &[u8; 32], _e: &[u8; 33]) -> bool {
    kani::any()
}

/// A group that is never called once `mul_base_eq` is stubbed.
struct NoCurve;
impl Secp256k1Group for NoCurve {
    fn recover_zero_hash(&self, _v: u8, _sig: &[u8; 64]) -> Option<[u8; 64]> {
        None
    }
}

fn any_status() -> Status {
    let s: u8 = kani::any();
    kani::assume(s <= 5);
    [Status::Open, Status::Ready, Status::Claimed, Status::Refunded, Status::Cancelled, Status::Unfunded][s as usize]
}

/// A full state with symbolic contents (the fields the transitions read are symbolic).
fn any_escrow() -> EscrowState {
    EscrowState {
        status: any_status(),
        stipend_disbursed: kani::any(),
        vault_settled: false,
        state_bump: kani::any(),
        vault_bump: kani::any(),
        terms_hash: kani::any(),
        alice_refund_auth: kani::any(),
        bob_claim_auth: kani::any(),
        u_a: kani::any(),
        u_b: kani::any(),
        bob_refund_xonly: kani::any(),
        alice_salt: kani::any(),
        bob_salt: kani::any(),
        revealed_secret: kani::any(),
        payout_amount: kani::any(),
        deployer_fee: kani::any(),
        claim_stipend: kani::any(),
        target_amount: kani::any(),
        target_height_hint: kani::any(),
        t0: kani::any(),
        t_ready_deadline: kani::any(),
        t_claim_deadline: kani::any(),
        t_target_refund: kani::any(),
        settled_at: 0,
        claim_window: kani::any(),
        target_min_conf: kani::any(),
        asset_chain_tag: kani::any(),
        target_network_id: kani::any(),
        integrator_id: kani::any(),
    }
}

#[kani::proof]
#[kani::stub(crate::curve::mul_base_eq, stub_mul_base_eq)]
fn kani_secp_disjoint_windows_and_monotonicity() {
    let before = any_escrow();
    let now: i64 = kani::any();
    // Disjoint windows for every state and time.
    assert!(!(before.can_claim(now) && before.can_refund_with_secret(now)), "claim and refund(u_a) overlap");
    let mut s = before;
    let op: u8 = kani::any();
    kani::assume(op < 5);
    let r: Result<(), SecpEscrowError> = match op {
        0 => {
            let u: [u8; 32] = kani::any();
            let r = s.claim(&NoCurve, now, &u);
            if r.is_ok() {
                assert!(before.status == Status::Ready && now < before.t_claim_deadline, "claim outside window");
                assert!(s.status == Status::Claimed && s.revealed_secret == u && s.settled_at == 0);
                kani::cover!(true, "claim succeeds");
            } else if before.status == Status::Ready && now < before.t_claim_deadline {
                // Liveness (no restart gate): inside the window only a bad or wrong
                // secret can reject a claim from Ready, for every cluster history.
                assert!(
                    r == Err(SecpEscrowError::BadScalar) || r == Err(SecpEscrowError::ScalarMismatch),
                    "in-window claim rejected for a non-secret reason"
                );
                kani::cover!(true, "in-window claim with a wrong secret rejected");
            }
            r
        }
        1 => {
            let u: [u8; 32] = kani::any();
            let r = s.refund(&NoCurve, now, Some(&u));
            if r.is_ok() {
                assert!(
                    (before.status == Status::Open && now >= before.t0)
                        || (before.status == Status::Ready && now >= before.t_claim_deadline)
                );
                assert!(s.status == Status::Refunded && s.revealed_secret == u);
                kani::cover!(before.status == Status::Ready, "refund(u_a) from Ready");
            }
            r
        }
        2 => {
            let r = s.refund(&NoCurve, now, None);
            if r.is_ok() {
                assert!(before.status.is_live());
                assert!(now >= before.t_target_refund.saturating_add(SECRETLESS_REFUND_MARGIN_S));
                assert!(s.status == Status::Refunded && s.revealed_secret == [0u8; 32]);
                kani::cover!(true, "secretless refund succeeds");
            }
            r
        }
        3 => {
            let bob_lamports: u64 = kani::any();
            let bob_rent: u64 = kani::any();
            let unpayable: bool = kani::any();
            let r = s.set_ready(now, bob_lamports, bob_rent, unpayable).map(|stipend| {
                assert!(stipend == 0 || stipend == before.claim_stipend);
                assert!((stipend > 0) == s.stipend_disbursed);
                assert!(!(unpayable && s.stipend_disbursed), "stipend to an unpayable bob_claim_auth");
            });
            if r.is_ok() {
                assert!(before.status == Status::Open && now < before.t_ready_deadline);
                assert!(s.status == Status::Ready && s.t_claim_deadline == now + before.claim_window as i64);
                kani::cover!(true, "set_ready succeeds");
            }
            r
        }
        _ => {
            let r = s.cancel_mutual();
            if r.is_ok() {
                assert!(before.status.is_live() && s.status == Status::Cancelled);
            }
            r
        }
    };
    if r.is_err() {
        assert!(s == before, "a failed transition changed the state");
    }
    if before.status.is_terminal() {
        assert!(r.is_err() && s.status == before.status, "terminal statuses are final");
    }
    // Window guards equal the Section 4 formula (checked, in i128; the spec's
    // literal 86,400 s gap, independent of the crate constant).
    let (open_ts, t0, trd, tref): (i64, i64, i64, i64) = (kani::any(), kani::any(), kani::any(), kani::any());
    let cw: u32 = kani::any();
    let spec = (open_ts as i128) < t0 as i128
        && (t0 as i128) < trd as i128
        && cw as i128 >= 1_200
        && (500_000_000..=u32::MAX as i128).contains(&(tref as i128))
        && tref as i128 >= trd as i128 + cw as i128 + 86_400
        && trd as i128 + cw as i128 + 86_400 <= i64::MAX as i128;
    assert!(window_guards(open_ts, t0, trd, cw, tref) == spec, "window guards");
}

struct Ledger {
    vault: u64,
    dfr: u64,
    winner: u64,
    fee_payer: u64,
    unpayable: bool,
}

impl SettleLedger for Ledger {
    type Error = SecpEscrowError;
    fn pay_winner(&mut self, a: u64) -> Result<(), SecpEscrowError> {
        assert!(self.vault >= a, "winner amount exceeds the vault");
        self.vault -= a;
        self.winner += a;
        Ok(())
    }
    fn deployer_fee_recipient_lamports(&self) -> u64 {
        self.dfr
    }
    fn deployer_fee_recipient_unpayable(&self) -> bool {
        self.unpayable
    }
    fn pay_deployer_fee(&mut self, a: u64) -> Result<(), SecpEscrowError> {
        assert!(self.vault >= a, "fee exceeds the vault");
        self.vault -= a;
        self.dfr += a;
        Ok(())
    }
    fn vault_lamports(&self) -> u64 {
        self.vault
    }
    fn sweep_to_fee_payer(&mut self, a: u64) -> Result<(), SecpEscrowError> {
        self.vault -= a;
        self.fee_payer += a;
        Ok(())
    }
}

#[kani::proof]
fn kani_secp_settlement_zero_dust_and_fee() {
    let mut e = any_escrow();
    kani::assume(e.status.is_terminal());
    // Amounts as fixed at opening (vault_required does not overflow).
    let (p, f, st) = (e.payout_amount as u128, e.deployer_fee as u128, e.claim_stipend as u128);
    kani::assume(p + f + st <= u64::MAX as u128 / 2);
    let to_pool: bool = kani::any();
    let checks = SettleChecks {
        fee_payer_is_escrow_pda: kani::any(),
        deployer_fee_recipient_is_escrow_pda: kani::any(),
        deployer_fee_recipient_writable: kani::any(),
        deployer_fee_recipient_unpayable: kani::any(),
        route: if to_pool {
            SettleRoute::ToPool {
                has_adapter_data_hash: kani::any(),
                pool_fee_recipient_is_escrow_pda: kani::any(),
                public_in: kani::any(),
                public_out: kani::any(),
            }
        } else {
            SettleRoute::Public { destination_is_escrow_pda: kani::any(), destination_system_owned: kani::any() }
        },
    };
    let r = e.settle_check(&checks);
    let Ok(win) = r else {
        kani::cover!(r == Err(SecpEscrowError::FeeRecipientNotWritable), "read-only payable fee recipient");
        return;
    };
    assert!(win == if e.status == Status::Claimed { e.payout_amount } else { e.vault_floor_owed() });
    assert!(!checks.fee_payer_is_escrow_pda);
    assert!(!checks.deployer_fee_recipient_is_escrow_pda, "deployer_fee_recipient aliases an escrow PDA");
    if let SettleRoute::ToPool { public_in, public_out, has_adapter_data_hash, .. } = checks.route {
        assert!(public_in == win && public_out == 0 && !has_adapter_data_hash);
    }
    // The vault holds at least what is owed while unsettled, plus any dust.
    let dust: u32 = kani::any();
    let vault0 = e.vault_floor_owed() + dust as u64;
    let dfr0: u64 = kani::any();
    kani::assume(dfr0 <= u64::MAX / 2);
    let rent_min: u64 = kani::any();
    let mut l = Ledger {
        vault: vault0,
        dfr: dfr0,
        winner: 0,
        fee_payer: 0,
        unpayable: checks.deployer_fee_recipient_unpayable,
    };
    let out = e.settle_flows(&mut l, win, rent_min).unwrap();
    assert!(l.vault == 0, "zero-dust settlement");
    assert!(l.winner as u128 + (l.dfr - dfr0) as u128 + l.fee_payer as u128 == vault0 as u128, "conservation");
    let paid = e.status == Status::Claimed
        && e.deployer_fee > 0
        && !checks.deployer_fee_recipient_unpayable
        && dfr0 as u128 + e.deployer_fee as u128 >= rent_min as u128;
    assert!(out.deployer_fee_paid == paid && l.dfr - dfr0 == if paid { e.deployer_fee } else { 0 });
    if e.status != Status::Claimed {
        assert!(l.dfr == dfr0, "deployer fee outside Claimed");
    }
    kani::cover!(paid, "deployer fee paid on Claimed");
    // The settled layout keeps the recovery fields of the right party.
    e.mark_settled(kani::any());
    let st = e.settled_state();
    assert!(st.vault_settled && st.status == e.status && st.revealed_secret == e.revealed_secret);
    assert!(st.terms_hash == e.terms_hash && st.t_target_refund == e.t_target_refund);
    assert!(st.bob_refund_xonly == e.bob_refund_xonly && st.target_network_id == e.target_network_id);
    assert!(st.integrator_id == e.integrator_id, "the shrink keeps integrator_id");
    if e.status == Status::Claimed {
        assert!(st.counterparty_u == e.u_b && st.recovery_salt == e.alice_salt);
    } else {
        assert!(st.counterparty_u == e.u_a && st.recovery_salt == e.bob_salt);
    }
}

/// `a <= b` for little-endian limbs.
fn le_limbs<const K: usize>(a: &[u64; K], b: &[u64; K]) -> bool {
    let mut i = K;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    true
}

/// `hi(P_0) = floor((N - 1) * G_x / 2^256)`: the largest high half on the `G_x` path.
const H0: [u64; 4] = [0xac51_6caa_ea23_52e6, 0x67e6_aecc_7a6d_cc82, 0x55a0_6295_ce87_0b06, 0x79be_667e_f9dc_bbac];
/// The largest `hi(P_1)` for `hi(P_0) <= H0` (128 bits).
const H1: [u64; 3] = [0xada1_14b0_2cd4_c4b1, 0x9ab5_4e0e_b360_5c56, 0];
/// `H1 * c - 1`: the largest `lo(P_2)` when `hi(P_2) = 1`, with `L2MAX + c < 2^256`.
const L2MAX: [u64; 4] = [0x757c_2065_4ab3_1e0e, 0x054e_9fb2_f153_903b, 0x3903_c2f2_6752_dd2a, 0xc499_34ac_7288_328c];

#[kani::proof]
fn kani_secp_mul_mod_n_compositional() {
    let part: u8 = kani::any();
    kani::assume(part < 8);
    match part {
        // ---- Generic widths (any operands) ----
        0 => {
            let p0: [u64; 8] = kani::any();
            let (p1, o1) = fold_round1(&p0);
            assert!(o1 == 0 && p1[6] <= 3, "P_1 < 2^386");
        }
        1 => {
            let p1: [u64; 7] = kani::any();
            kani::assume(p1[6] <= 3);
            let (p2, o2) = fold_round2(&p1);
            assert!(o2 == 0 && p2[4] <= 15, "P_2 < 2^260");
        }
        2 => {
            let p2: [u64; 5] = kani::any();
            kani::assume(p2[4] <= 15);
            let (lo, carry, o3) = fold_round3(&p2);
            assert!(o3 == 0 && carry <= 1);
            // P_3 < 2^256 + 16c: with the carry set, lo < 2^133.
            if carry == 1 {
                assert!(lo[3] == 0 && lo[2] < 32);
            }
            kani::cover!(carry == 1, "the 257th-bit carry is reachable for general operands");
        }
        3 => {
            let lo: [u64; 4] = kani::any();
            let carry: u64 = kani::any();
            kani::assume(carry <= 1);
            kani::assume(carry == 0 || (lo[3] == 0 && lo[2] < 32));
            let r = reduce_once(&lo, carry);
            assert!(!ge_256(&r, &N_LIMBS), "the reduced value is < N");
            if carry == 0 && !ge_256(&lo, &N_LIMBS) {
                assert!(r == lo);
            }
            if carry == 1 {
                // Bit 256 is kept: the result is lo + 2^256 - N = lo + c, never lo.
                assert!(r != lo);
            }
        }
        // ---- The on-chain G_x path (u < N): the Round-3 carry never fires ----
        4 => {
            let lo0: [u64; 4] = kani::any();
            let hi0: [u64; 4] = kani::any();
            kani::assume(le_limbs(&hi0, &H0));
            let p0 = [lo0[0], lo0[1], lo0[2], lo0[3], hi0[0], hi0[1], hi0[2], hi0[3]];
            let (p1, o1) = fold_round1(&p0);
            assert!(o1 == 0 && p1[6] == 0 && le_limbs(&[p1[4], p1[5], p1[6]], &H1), "hi(P_1) <= H1");
        }
        5 => {
            let p1: [u64; 7] = kani::any();
            kani::assume(le_limbs(&[p1[4], p1[5], p1[6]], &H1));
            let (p2, o2) = fold_round2(&p1);
            assert!(o2 == 0 && p2[4] <= 1);
            if p2[4] == 1 {
                assert!(le_limbs(&[p2[0], p2[1], p2[2], p2[3]], &L2MAX), "lo(P_2) <= H1 * c - 1");
            }
        }
        6 => {
            let p2: [u64; 5] = kani::any();
            kani::assume(p2[4] <= 1);
            kani::assume(p2[4] == 0 || le_limbs(&[p2[0], p2[1], p2[2], p2[3]], &L2MAX));
            let (_, carry, o3) = fold_round3(&p2);
            assert!(o3 == 0 && carry == 0, "KS-SECP-F1: no 257th-bit carry on the G_x path");
        }
        _ => {
            // mul_wide by the fixed G_x with u <= N - 1 keeps hi(P_0) <= H0.
            let u: [u64; 4] = kani::any();
            kani::assume(!ge_256(&u, &N_LIMBS));
            let p0 = mul_wide(&u, &G_X_LIMBS);
            assert!(le_limbs(&[p0[4], p0[5], p0[6], p0[7]], &H0), "hi(u * G_x) <= H0");
        }
    }
}

#[kani::proof]
fn kani_secp_layouts_shrink_and_low_s() {
    let part: u8 = kani::any();
    kani::assume(part < 4);
    match part {
        0 => {
            // Full layout: decode(encode(s)) == s for every symbolic state.
            let s = any_escrow();
            let mut d = [0u8; ESCROW_STATE_FULL_LEN];
            assert!(layout::encode_full(&s, &mut d));
            assert!(layout::decode_full(&d) == Some(s), "full round trip");
            assert!(d[408..412] == s.integrator_id.to_le_bytes(), "integrator_id at 408");
            // Canonicity: decoding reads only the structural bytes (version,
            // kind, status, flags, padding, reserved) and copies every data byte
            // verbatim, so any structural byte set to any value is either
            // rejected or still re-encodes to exactly the same bytes.
            let i: usize = kani::any();
            kani::assume(i < 8 || (202..208).contains(&i) || (408..ESCROW_STATE_FULL_LEN).contains(&i));
            let mut raw = d;
            raw[i] = kani::any();
            if let Some(t) = layout::decode_full(&raw) {
                let mut back = [0u8; ESCROW_STATE_FULL_LEN];
                assert!(layout::encode_full(&t, &mut back) && back == raw, "non-canonical full layout accepted");
                assert!(!t.vault_settled);
            }
            kani::cover!(i == 3 && raw[3] == 2, "VAULT_SETTLED set in a full layout");
        }
        1 => {
            let st: u8 = kani::any();
            kani::assume(st < 3);
            let s = SettledState {
                status: [Status::Claimed, Status::Refunded, Status::Cancelled][st as usize],
                stipend_disbursed: kani::any(),
                vault_settled: true,
                settled_at: kani::any(),
                target_height_hint: kani::any(),
                alice_refund_auth: kani::any(),
                bob_claim_auth: kani::any(),
                terms_hash: kani::any(),
                bob_refund_xonly: kani::any(),
                t_target_refund: kani::any(),
                counterparty_u: kani::any(),
                recovery_salt: kani::any(),
                revealed_secret: kani::any(),
                asset_chain_tag: kani::any(),
                target_network_id: kani::any(),
                integrator_id: kani::any(),
            };
            let mut d = [0u8; ESCROW_STATE_SETTLED_LEN];
            assert!(layout::encode_settled(&s, &mut d));
            assert!(layout::decode_settled(&d) == Some(s), "settled round trip");
            assert!(d[296..300] == s.integrator_id.to_le_bytes(), "integrator_id at 296");
            let i: usize = kani::any();
            kani::assume(i < 8 || (193..200).contains(&i) || (296..ESCROW_STATE_SETTLED_LEN).contains(&i));
            let mut raw = d;
            raw[i] = kani::any();
            if let Some(t) = layout::decode_settled(&raw) {
                let mut back = [0u8; ESCROW_STATE_SETTLED_LEN];
                assert!(layout::encode_settled(&t, &mut back) && back == raw, "non-canonical settled layout accepted");
                assert!(t.vault_settled && t.status.is_terminal());
            }
        }
        2 => {
            // `SwapTermsSecp256k1` (316 B): every byte string decodes and
            // round-trips; `integrator_id` is the trailing little-endian `u32`
            // and is copied unchanged into the state (no value is rejected).
            let tb: [u8; 316] = kani::any();
            let t = SwapTerms::parse(&tb);
            assert!(t.encode() == tb, "terms round trip");
            assert!(t.integrator_id.to_le_bytes() == tb[312..316], "integrator_id at 312");
            let plan = OpenPlan { deployer_fee: kani::any(), vault_required: kani::any() };
            let s = EscrowState::new_unfunded(&t, &kani::any(), kani::any(), kani::any(), &plan);
            assert!(s.integrator_id == t.integrator_id, "integrator_id copied from the terms");
            kani::cover!(t.integrator_id == u32::MAX, "u32::MAX integrator_id");
        }
        _ => {
            // Low-S normalization on every sig_s in 1..N.
            let sig_s: [u8; 32] = kani::any();
            let l = limbs_from_be(&sig_s);
            kani::assume(l != [0; 4] && !ge_256(&l, &N_LIMBS));
            let (call_s, v) = low_s(&sig_s);
            let half = limbs_from_be(&HALF_N_BE);
            let c = limbs_from_be(&call_s);
            assert!(le_limbs(&c, &half) && c != [0; 4], "call_s in 1..=N/2");
            assert!((v == 1) == !le_limbs(&l, &half), "v = 1 iff sig_s > N/2");
            if v == 0 {
                assert!(call_s == sig_s);
            } else {
                assert!(be_from_limbs(&sub_256(&N_LIMBS, &c)) == sig_s, "call_s + sig_s == N");
            }
            let _ = N_BE;
            kani::cover!(v == 1, "high sig_s flipped");
        }
    }
}
