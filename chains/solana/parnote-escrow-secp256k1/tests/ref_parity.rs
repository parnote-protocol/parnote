// SPDX-License-Identifier: MIT OR Apache-2.0
//! Seeded differential test: the pure functions of
//! `parnote_escrow_secp256k1::state` against the reference model
//! `spec/ref-state-machine-pex/src/escrow_secp256k1.rs`, with real secp256k1
//! keys (the crate side runs `mul_base_eq` over the host recover path). Every
//! step compares the result and the exact error code, every stored field, the
//! settled recovery record, and the full lamport ledger after settlement.

mod common;

use common::{point, red};
use parnote_escrow_secp256k1::{
    curve::{SyscallSecp, mul_base_eq},
    error::SecpEscrowError,
    state::{
        EscrowState, FundRequest, SettleChecks, SettleLedger, SettleRoute, SettledState, Status, state_rent_shortfall,
        validate_open,
    },
    terms::SwapTerms,
};
use parnote_spec_ref_state_machine_pex::escrow_secp256k1 as r;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The reference model's group, on the real curve.
struct Real;
impl r::SecpGroup for Real {
    fn mul_base_eq(&self, u: &[u8; 32], big: &[u8; 33]) -> bool {
        mul_base_eq(&SyscallSecp, u, big)
    }
}

const RENT0: u64 = 890_880;
const STATE_RENT: u64 = 4_008_960;
const T0: i64 = 1_800_000_000;

fn to_ref(t: &SwapTerms) -> r::Terms {
    r::Terms {
        asset_chain_tag: t.asset_chain_tag,
        alice_refund_auth: t.alice_refund_auth,
        bob_claim_auth: t.bob_claim_auth,
        u_a: t.u_a,
        u_b: t.u_b,
        bob_refund_xonly: t.bob_refund_xonly,
        pad: t.pad,
        alice_salt: t.alice_salt,
        bob_salt: t.bob_salt,
        target_height_hint: t.target_height_hint,
        payout_amount: t.payout_amount,
        claim_stipend: t.claim_stipend,
        target_amount: t.target_amount,
        t0: t.t0,
        t_ready_deadline: t.t_ready_deadline,
        t_target_refund: t.t_target_refund,
        claim_window: t.claim_window,
        target_min_conf: t.target_min_conf,
        target_network_id: t.target_network_id,
        integrator_id: t.integrator_id,
    }
}

/// Valid terms with an occasional single corruption.
fn terms(g: &mut Rng, u_a: &[u8; 32], u_b: &[u8; 32]) -> SwapTerms {
    let mut tag = [0u8; 16];
    tag[..12].copy_from_slice(b"litecoin:LTC");
    let cw = [1_200u32, 1_800, 3_600][g.below(3) as usize];
    let trd = T0 + 3_600;
    let mut t = SwapTerms {
        asset_chain_tag: tag,
        alice_refund_auth: [0xa1; 32],
        bob_claim_auth: [0xb0; 32],
        u_a: point(&red(u_a)).0,
        u_b: point(&red(u_b)).0,
        bob_refund_xonly: point(&red(&[0x33; 32])).0[1..].try_into().unwrap(),
        pad: [0; 6],
        alice_salt: [0xaa; 16],
        bob_salt: [0xbb; 16],
        target_height_hint: 2_900_000,
        payout_amount: [RENT0, 1_300_480, 2_000_000_000][g.below(3) as usize],
        claim_stipend: [0, RENT0, 3_000_000][g.below(3) as usize],
        target_amount: 50_000,
        t0: T0,
        t_ready_deadline: trd,
        t_target_refund: trd + cw as i64 + 86_400 + [0i64, 0, 1, 86_400][g.below(4) as usize],
        claim_window: cw,
        target_min_conf: 3,
        target_network_id: [0x4c; 32],
        // Opaque: zero, the extremes and arbitrary values are all valid.
        integrator_id: [0, 1, 0x0001_e240, u32::MAX][g.below(4) as usize],
    };
    match g.below(24) {
        0 => t.asset_chain_tag[3] = b' ',
        1 => t.u_a[0] = 0x04,
        2 => {
            t.u_b = {
                let mut x = t.u_a;
                x[0] ^= 1;
                x
            }
        }
        3 => t.bob_refund_xonly = t.u_b[1..].try_into().unwrap(),
        4 => t.pad[2] = 1,
        5 => t.target_network_id = [0; 32],
        6 => t.t_target_refund -= 1,
        7 => t.t_target_refund = u32::MAX as i64 + 1,
        8 => t.claim_window = 1_199,
        9 => t.t_ready_deadline = t.t0,
        10 => t.payout_amount = RENT0 - 1,
        11 => t.claim_stipend = RENT0 - 1,
        12 => t.payout_amount = u64::MAX,
        _ => {}
    }
    t
}

struct ModelLedger<'a> {
    l: &'a mut r::Ledger,
    dest: r::Acct,
    pool: Option<(u64, r::Acct)>,
    fee_payer: r::Acct,
    dfr_unpayable: bool,
}

impl SettleLedger for ModelLedger<'_> {
    type Error = SecpEscrowError;
    fn pay_winner(&mut self, a: u64) -> Result<(), SecpEscrowError> {
        match self.pool {
            None => assert!(self.l.transfer(r::Acct::Vault, self.dest, a)),
            Some((fee, rcpt)) => {
                assert!(self.l.transfer(r::Acct::Vault, r::Acct::PoolVault, a));
                assert!(self.l.transfer(r::Acct::PoolVault, rcpt, fee));
            }
        }
        Ok(())
    }
    fn deployer_fee_recipient_lamports(&self) -> u64 {
        self.l.get(r::Acct::DeployerFeeRecipient)
    }
    fn deployer_fee_recipient_unpayable(&self) -> bool {
        self.dfr_unpayable
    }
    fn pay_deployer_fee(&mut self, a: u64) -> Result<(), SecpEscrowError> {
        assert!(self.l.transfer(r::Acct::Vault, r::Acct::DeployerFeeRecipient, a));
        Ok(())
    }
    fn vault_lamports(&self) -> u64 {
        self.l.get(r::Acct::Vault)
    }
    fn sweep_to_fee_payer(&mut self, a: u64) -> Result<(), SecpEscrowError> {
        assert!(self.l.transfer(r::Acct::Vault, self.fee_payer, a));
        Ok(())
    }
}

enum Crate {
    None,
    Full(EscrowState),
    Settled(SettledState),
}

fn compare(m: &r::Escrow, c: &Crate) {
    match c {
        Crate::None => assert!(!m.exists),
        Crate::Full(s) => {
            assert!(m.exists && !m.settled);
            assert_eq!(m.status as u8, s.status as u8);
            assert_eq!(m.stipend_disbursed, s.stipend_disbursed);
            assert_eq!(m.deployer_fee, s.deployer_fee);
            assert_eq!(m.t_claim_deadline, s.t_claim_deadline);
            assert_eq!(m.revealed_secret, s.revealed_secret);
            assert_eq!(m.terms.integrator_id, s.integrator_id);
            assert_eq!(m.vault_required(), s.vault_required());
        }
        Crate::Settled(s) => {
            assert!(m.exists && m.settled);
            let rec = m.settled_record().unwrap();
            assert_eq!(rec.status as u8, s.status as u8);
            assert_eq!(rec.stipend_disbursed, s.stipend_disbursed);
            assert_eq!(rec.settled_at, s.settled_at);
            assert_eq!(rec.counterparty_u, s.counterparty_u);
            assert_eq!(rec.recovery_salt, s.recovery_salt);
            assert_eq!(rec.revealed_secret, s.revealed_secret);
            assert_eq!(rec.t_target_refund, s.t_target_refund);
            assert_eq!(rec.bob_refund_xonly, s.bob_refund_xonly);
            assert_eq!(rec.target_network_id, s.target_network_id);
            assert_eq!(rec.integrator_id, s.integrator_id);
        }
    }
}

#[test]
fn state_functions_match_the_reference_model() {
    let mut per_op = [0u64; 11];
    let mut steps = 0u64;
    for seed in 1..=3_000u64 {
        let mut g = Rng(seed.wrapping_mul(0xd1b5_4a32_d192_ed03) | 1);
        let mut ua = [0u8; 32];
        ua[0] = 0x11;
        ua[31] = seed as u8;
        let mut ub = [0u8; 32];
        ub[0] = 0x22;
        ub[30] = (seed >> 8) as u8;
        let t = terms(&mut g, &ua, &ub);
        let bps = [0u16, 5, 200][g.below(3) as usize];
        let mut ml = r::Ledger::default()
            .with(r::Acct::Payer, [100_000_000_000, 1_000_000][(g.below(16) == 0) as usize])
            .with(r::Acct::PoolVault, 1_000_000_000_000)
            .with(r::Acct::DeployerFeeRecipient, [0, RENT0][g.below(2) as usize])
            .with(r::Acct::State, [0, 1][g.below(2) as usize])
            .with(r::Acct::Vault, [0, 0, 777][g.below(3) as usize]);
        let mut m = r::Escrow::absent(to_ref(&t));
        let mut c = Crate::None;
        let mut now = T0 - 100;
        for _ in 0..24 {
            steps += 1;
            now += [0i64, 0, 1, 1, 10, 60, 60, 600, 1_799, 1_800, 3_600, 90_000, 2_592_000][g.below(13) as usize];
            let pick = |g: &mut Rng| {
                if g.below(6) == 0 {
                    r::Acct::ALL[g.below(11) as usize]
                } else {
                    [r::Acct::Wallet, r::Acct::FeePayer, r::Acct::Relayer, r::Acct::BobClaimAuth][g.below(4) as usize]
                }
            };
            let op = match &c {
                Crate::None => [0, 9][g.below(2) as usize],
                Crate::Full(s) if s.status == Status::Unfunded && g.below(2) == 0 => 1,
                Crate::Full(s) if s.status == Status::Open && g.below(2) == 0 => 3,
                Crate::Full(s) if s.status == Status::Ready && g.below(2) == 0 => [4, 5][g.below(2) as usize],
                Crate::Full(s) if s.status.is_terminal() && g.below(2) == 0 => 7,
                _ => g.below(11),
            };
            let (got, want): (Result<(), u32>, Result<(), u32>) = match op {
                0 | 9 => {
                    let public = op == 0;
                    let (payer_before, state_before) = (ml.get(r::Acct::Payer), ml.get(r::Acct::State));
                    let want = m.open(public, now, bps, RENT0, STATE_RENT, &mut ml).map_err(|e| e as u32);
                    // The processor's payer-funds check runs before any write.
                    let shortfall = state_rent_shortfall(STATE_RENT, state_before) as u128;
                    let funded = |vault_required: u64| {
                        let need = shortfall + if public { vault_required as u128 } else { 0 };
                        (payer_before as u128) >= need
                    };
                    let got = match &mut c {
                        Crate::Full(s) => {
                            if !public || s.status != Status::Unfunded {
                                Err(SecpEscrowError::StateAlreadyExists as u32)
                            } else {
                                match s.fund_unfunded_public_check(now) {
                                    Err(e) => Err(e as u32),
                                    Ok(needed) if !funded(needed) => Err(SecpEscrowError::PayerFunds as u32),
                                    Ok(_) => {
                                        s.mark_open();
                                        Ok(())
                                    }
                                }
                            }
                        }
                        Crate::Settled(_) => Err(SecpEscrowError::StateAlreadyExists as u32),
                        Crate::None => match validate_open(&t, now, bps, RENT0) {
                            Err(e) => Err(e as u32),
                            Ok(plan) if !funded(plan.vault_required) => Err(SecpEscrowError::PayerFunds as u32),
                            Ok(plan) => {
                                let mut s = EscrowState::new_unfunded(&t, &[7; 32], 255, 254, &plan);
                                if public {
                                    s.mark_open();
                                }
                                c = Crate::Full(s);
                                Ok(())
                            }
                        },
                    };
                    (got, want)
                }
                1 => {
                    let w = r::PoolWithdrawal {
                        accepted: g.below(8) != 0,
                        public_in: [0, 0, 0, 1][g.below(4) as usize],
                        public_out: m.vault_required() - [0, 0, 1][g.below(3) as usize].min(m.vault_required()),
                        pool_fee: 0,
                        pool_fee_recipient: pick(&mut g),
                    };
                    let vault_before = ml.get(r::Acct::Vault);
                    // The pool CPI fails if pool_vault cannot pay public_out + fee (for
                    // example the u64::MAX payout of corruption 12): mirror it here.
                    let pool_can_pay = ml.get(r::Acct::PoolVault) >= w.public_out.saturating_add(w.pool_fee);
                    let want = m.fund_swap_from_pool(now, w, &mut ml).map_err(|e| e as u32);
                    let got = match &mut c {
                        Crate::None => Err(SecpEscrowError::InvalidEscrowState as u32),
                        Crate::Settled(_) => Err(SecpEscrowError::WrongStatus as u32),
                        Crate::Full(s) => {
                            let req = FundRequest {
                                pool_fee_recipient_is_escrow_pda: w.pool_fee_recipient.is_escrow_pda(),
                                public_in: w.public_in,
                                public_out: w.public_out,
                            };
                            match s.fund_check(now, &req) {
                                Err(e) => Err(e as u32),
                                Ok(()) if !w.accepted || !pool_can_pay => {
                                    Err(SecpEscrowError::WithdrawalRejected as u32)
                                }
                                Ok(()) => s.fund_finish(vault_before + w.public_out).map_err(|e| e as u32),
                            }
                        }
                    };
                    (got, want)
                }
                2 => {
                    let want = m.close_unfunded(now, &mut ml).map_err(|e| e as u32);
                    let got = match &c {
                        Crate::None => Err(SecpEscrowError::InvalidEscrowState as u32),
                        Crate::Settled(_) => Err(SecpEscrowError::WrongStatus as u32),
                        Crate::Full(s) => s.close_unfunded_check(now).map_err(|e| e as u32),
                    };
                    if got.is_ok() {
                        c = Crate::None;
                    }
                    (got, want)
                }
                3 => {
                    let unpayable = g.below(6) == 0;
                    let bob_before = ml.get(r::Acct::BobClaimAuth);
                    let want = m.set_ready(now, unpayable, RENT0, &mut ml).map(|_| ()).map_err(|e| e as u32);
                    let got = match &mut c {
                        Crate::None => Err(SecpEscrowError::InvalidEscrowState as u32),
                        Crate::Settled(_) => Err(SecpEscrowError::WrongStatus as u32),
                        Crate::Full(s) => match s.set_ready(now, bob_before, RENT0, unpayable) {
                            Err(e) => Err(e as u32),
                            Ok(st) => {
                                assert_eq!(ml.get(r::Acct::BobClaimAuth) - bob_before, st);
                                Ok(())
                            }
                        },
                    };
                    (got, want)
                }
                4 => {
                    let u = [ub, ua, [0; 32], common::sbytes(&-red(&ub))]
                        [[0usize, 0, 0, 0, 0, 1, 2, 3][g.below(8) as usize]];
                    let want = m.claim(&Real, now, &u).map_err(|e| e as u32);
                    let got = match &mut c {
                        Crate::None => Err(SecpEscrowError::InvalidEscrowState as u32),
                        Crate::Settled(_) => Err(SecpEscrowError::WrongStatus as u32),
                        Crate::Full(s) => s.claim(&SyscallSecp, now, &u).map_err(|e| e as u32),
                    };
                    (got, want)
                }
                5 => {
                    let u = [ua, ub, [0xff; 32]][[0usize, 0, 1, 2][g.below(4) as usize]];
                    let secret = g.below(3) != 0;
                    let want = m.refund(&Real, now, secret.then_some(&u)).map_err(|e| e as u32);
                    let got = match &mut c {
                        Crate::None => Err(SecpEscrowError::InvalidEscrowState as u32),
                        Crate::Settled(_) => Err(SecpEscrowError::WrongStatus as u32),
                        Crate::Full(s) => s.refund(&SyscallSecp, now, secret.then_some(&u)).map_err(|e| e as u32),
                    };
                    (got, want)
                }
                6 => {
                    let want = m.cancel_mutual().map_err(|e| e as u32);
                    let got = match &mut c {
                        Crate::None => Err(SecpEscrowError::InvalidEscrowState as u32),
                        Crate::Settled(_) => Err(SecpEscrowError::WrongStatus as u32),
                        Crate::Full(s) => s.cancel_mutual().map_err(|e| e as u32),
                    };
                    (got, want)
                }
                7 | 8 => {
                    let public = g.below(2) == 0;
                    let dest = pick(&mut g);
                    let fee_payer = pick(&mut g);
                    let pool_rcpt = pick(&mut g);
                    let has_adapter = g.below(10) == 0;
                    let acc = r::SettleAccounts {
                        fee_payer,
                        deployer_fee_recipient_is_escrow_pda: g.below(12) == 0,
                        deployer_fee_recipient_writable: g.below(5) != 0,
                        deployer_fee_recipient_unpayable: g.below(6) == 0,
                    };
                    let win = m.winner_amount();
                    let public_in = win + [0, 0, 0, 1][g.below(4) as usize];
                    let how = if public {
                        r::Settlement::Public { destination: dest }
                    } else {
                        r::Settlement::ToPool {
                            deposit_accepted: true,
                            public_in,
                            public_out: 0,
                            pool_fee: 0,
                            pool_fee_recipient: pool_rcpt,
                            has_adapter_data_hash: has_adapter,
                        }
                    };
                    let mut crate_ledger = ml;
                    let want = m.settle(now, how, acc, RENT0, &mut ml).map_err(|e| e as u32);
                    let got = match &mut c {
                        Crate::None => Err(SecpEscrowError::InvalidEscrowState as u32),
                        Crate::Settled(_) => Err(SecpEscrowError::AlreadySettled as u32),
                        Crate::Full(s) => {
                            let checks = SettleChecks {
                                fee_payer_is_escrow_pda: fee_payer.is_escrow_pda(),
                                deployer_fee_recipient_is_escrow_pda: acc.deployer_fee_recipient_is_escrow_pda,
                                deployer_fee_recipient_writable: acc.deployer_fee_recipient_writable,
                                deployer_fee_recipient_unpayable: acc.deployer_fee_recipient_unpayable,
                                route: if public {
                                    SettleRoute::Public {
                                        destination_is_escrow_pda: dest.is_escrow_pda(),
                                        destination_system_owned: dest.is_system_owned(),
                                    }
                                } else {
                                    SettleRoute::ToPool {
                                        has_adapter_data_hash: has_adapter,
                                        pool_fee_recipient_is_escrow_pda: pool_rcpt.is_escrow_pda(),
                                        public_in,
                                        public_out: 0,
                                    }
                                },
                            };
                            match s.settle_check(&checks) {
                                Err(e) => Err(e as u32),
                                Ok(w) => {
                                    let mut led = ModelLedger {
                                        l: &mut crate_ledger,
                                        dest,
                                        pool: (!public).then_some((0, pool_rcpt)),
                                        fee_payer,
                                        dfr_unpayable: acc.deployer_fee_recipient_unpayable,
                                    };
                                    s.settle_flows(&mut led, w, RENT0).unwrap();
                                    assert_eq!(crate_ledger.get(r::Acct::Vault), 0);
                                    s.mark_settled(now);
                                    let settled = s.settled_state();
                                    c = Crate::Settled(settled);
                                    Ok(())
                                }
                            }
                        }
                    };
                    if got.is_ok() {
                        assert_eq!(crate_ledger, ml, "settlement ledgers (seed {seed})");
                    }
                    (got, want)
                }
                _ => {
                    let both = g.below(4) == 0;
                    let want = m.close_settled(now, both, &mut ml).map_err(|e| e as u32);
                    let got = match &c {
                        Crate::None => Err(SecpEscrowError::InvalidEscrowState as u32),
                        Crate::Full(_) => Err(SecpEscrowError::NotSettled as u32),
                        Crate::Settled(s) => s.close_check(now, both).map_err(|e| e as u32),
                    };
                    if got.is_ok() {
                        c = Crate::None;
                    }
                    (got, want)
                }
            };
            assert_eq!(got, want, "seed {seed} op {op}");
            if got.is_ok() {
                per_op[op as usize] += 1;
            }
            compare(&m, &c);
        }
    }
    println!("secp ref parity: {steps} steps, successes per op {per_op:?}");
    // 0 open_public, 1 fund, 2 close_unfunded, 3 set_ready, 4 claim, 5 refund, 6 cancel, 7/8 settle, 9 create, 10 close_settled.
    for op in [0usize, 1, 2, 3, 4, 5, 6, 9, 10] {
        assert!(per_op[op] >= 50, "op {op} succeeded only {} times", per_op[op]);
    }
    assert!(per_op[7] + per_op[8] >= 100);
}
