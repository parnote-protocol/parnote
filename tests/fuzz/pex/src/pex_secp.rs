// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 5 PEX stateful differential fuzzer for `parnote-escrow-secp256k1`.
//!
//! Each input is a configuration byte (fee build) followed by actions on the
//! fixture swap `S0`. Every action runs on the compiled SBPFv3 ELF in
//! `LiteSVM` (mainnet-parity runtime, live `sol_secp256k1_recover`, real
//! `parnote-pool` CPIs with the `fixtures/pex_proofs.json` proofs) and on
//! `spec/ref-state-machine-pex/src/escrow_secp256k1.rs` (whose `SecpGroup` is
//! `k256`). After every step the engine asserts the same success or the exact
//! same error code (pool-level rejections must fail on both sides), the decoded
//! full or settled `EscrowState` equals the model, and every lamport balance the
//! model determines is identical.

use std::{cell::RefCell, collections::BTreeSet};

use parnote_litesvm_tests::{
    consts::{FeeBuild, key, seed},
    hex32,
    pex::{self, SecpFullView, SecpSettledView, SecpSwap, compressed, pex_proof, scalar, secp_swap},
    pool,
    svm::{Env, Opts},
};
use parnote_spec_ref_state_machine_pex::escrow_secp256k1 as r;
use solana_address::Address;
use solana_instruction::Instruction;

const N_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

/// The model's curve: `k256` (independent of the on-chain recover syscall).
struct K256;
impl r::SecpGroup for K256 {
    fn mul_base_eq(&self, u: &[u8; 32], big: &[u8; 33]) -> bool {
        compressed(&scalar(u)) == *big
    }
}

#[derive(Clone, Debug)]
pub enum Act {
    Open { public: bool },
    Fund { proof: u8, fee_rcpt: u8 },
    SetReady { bob_writable: bool },
    Claim { secret: u8, raw: [u8; 2] },
    Refund { secret: u8 },
    Cancel,
    SettlePublic { dest: u8, dfr_w: bool },
    SettleToPool { proof: u8, fee_rcpt: u8, adapter_flag: bool, dfr_w: bool },
    CloseSettled { alice: bool, bob: bool },
    CloseUnfunded,
    Warp { edge: u8, delta: u8 },
    Donate { target: u8, amount: u8 },
}

impl Act {
    /// 0 open, 1 fund, 2 set_ready, 3 claim, 4 refund, 5 cancel, 6 settle_public,
    /// 7 settle_to_pool, 8 close_settled, 9 close_unfunded, 10 other.
    pub fn kind(&self) -> usize {
        match self {
            Act::Open { .. } => 0,
            Act::Fund { .. } => 1,
            Act::SetReady { .. } => 2,
            Act::Claim { .. } => 3,
            Act::Refund { .. } => 4,
            Act::Cancel => 5,
            Act::SettlePublic { .. } => 6,
            Act::SettleToPool { .. } => 7,
            Act::CloseSettled { .. } => 8,
            Act::CloseUnfunded => 9,
            _ => 10,
        }
    }
}

pub fn decode(data: &[u8]) -> (FeeBuild, Vec<Act>) {
    let build = FeeBuild::ALL[data.first().copied().unwrap_or(0) as usize % 3];
    let mut acts = Vec::new();
    let mut i = 1;
    let b = |i: &mut usize| {
        let v = data.get(*i).copied().unwrap_or(0);
        *i += 1;
        v
    };
    while i < data.len() && acts.len() < 48 {
        let op = b(&mut i) % 12;
        acts.push(match op {
            0 => Act::Open { public: b(&mut i) % 2 == 0 },
            1 => Act::Fund { proof: b(&mut i), fee_rcpt: b(&mut i) },
            2 => Act::SetReady { bob_writable: b(&mut i) % 4 != 0 },
            3 => Act::Claim { secret: b(&mut i), raw: [b(&mut i), b(&mut i)] },
            4 => Act::Refund { secret: b(&mut i) },
            5 => Act::Cancel,
            6 => Act::SettlePublic { dest: b(&mut i), dfr_w: b(&mut i) % 4 != 0 },
            7 => Act::SettleToPool {
                proof: b(&mut i),
                fee_rcpt: b(&mut i),
                adapter_flag: b(&mut i) % 10 == 0,
                dfr_w: b(&mut i) % 4 != 0,
            },
            8 => Act::CloseSettled { alice: b(&mut i) % 2 == 0, bob: b(&mut i) % 2 == 0 },
            9 => Act::CloseUnfunded,
            10 => Act::Warp { edge: b(&mut i), delta: b(&mut i) },
            _ => Act::Donate { target: b(&mut i), amount: b(&mut i) },
        });
    }
    (build, acts)
}

pub struct Engine {
    pub env: Env,
    pub build: FeeBuild,
    pub swap: SecpSwap,
    pub model: r::Escrow,
    pub ledger: r::Ledger,
    pub spent: BTreeSet<[u8; 32]>,
    pub state_rent: u64,
    pub steps: usize,
    pub kind: usize,
}

fn clone_env(e: &Env) -> Env {
    Env { svm: e.svm.clone(), build: e.build, rent0: e.rent0, cu_limit: e.cu_limit, verbose: false }
}

fn to_ref(s: &SecpSwap) -> r::Terms {
    let t = &s.terms;
    r::Terms {
        asset_chain_tag: t.tag,
        alice_refund_auth: t.alice.to_bytes(),
        bob_claim_auth: t.bob.to_bytes(),
        u_a: t.u_a,
        u_b: t.u_b,
        bob_refund_xonly: t.bob_refund_xonly,
        pad: [0; 6],
        alice_salt: t.alice_salt,
        bob_salt: t.bob_salt,
        target_height_hint: t.hint,
        payout_amount: t.payout,
        claim_stipend: t.stipend,
        target_amount: t.target,
        t0: t.t0,
        t_ready_deadline: t.t_ready_deadline,
        t_target_refund: t.t_target_refund,
        claim_window: t.claim_window,
        target_min_conf: t.conf,
        target_network_id: t.network_id,
        integrator_id: t.integrator,
    }
}

impl Engine {
    fn addr(&self, a: r::Acct) -> Address {
        let t = &self.swap.terms;
        match a {
            r::Acct::Vault => t.vault(),
            r::Acct::State => t.state(),
            r::Acct::Payer => key(seed::PAYER),
            r::Acct::AliceRefundAuth => t.alice,
            r::Acct::BobClaimAuth => t.bob,
            r::Acct::Wallet => key(seed::WALLET),
            r::Acct::PoolVault => pool::pool_vault(),
            r::Acct::DeployerFeeRecipient => self.build.deployer_fee_recipient(),
            r::Acct::FeePayer => key(seed::FEE_PAYER),
            r::Acct::Relayer => key(seed::RELAYER),
            r::Acct::Griefer => key(seed::GRIEFER),
        }
    }

    /// Balances the model fully determines (`Payer` and `FeePayer` also pay
    /// nullifier rent inside the pool, which the model does not track).
    fn compared(&self) -> Vec<r::Acct> {
        let mut v = vec![
            r::Acct::Vault,
            r::Acct::State,
            r::Acct::AliceRefundAuth,
            r::Acct::BobClaimAuth,
            r::Acct::Wallet,
            r::Acct::PoolVault,
            r::Acct::Relayer,
            r::Acct::Griefer,
        ];
        if self.build != FeeBuild::Bps0 {
            v.push(r::Acct::DeployerFeeRecipient);
        }
        v
    }

    pub fn new(build: FeeBuild) -> Engine {
        let mut env = pex::env_with(build, Opts::fuzz());
        let swap = secp_swap(0);
        let rent0 = env.rent0;
        // Rent-exempt actors: every credit keeps them rent-exempt.
        for a in [swap.terms.alice, swap.terms.bob, key(seed::WALLET)] {
            env.set_lamports(&a, rent0);
        }
        env.set_lamports(&key(seed::GRIEFER), 1_000_000_000_000);
        let state_rent = env.svm.minimum_balance_for_rent_exemption(pex::SECP_FULL_LEN);
        let mut e = Engine {
            env,
            build,
            model: r::Escrow::absent(to_ref(&swap)),
            swap,
            ledger: r::Ledger::default(),
            spent: BTreeSet::new(),
            state_rent,
            steps: 0,
            kind: 0,
        };
        for a in r::Acct::ALL {
            let addr = e.addr(a);
            *e.ledger.at(a) = e.env.lamports(&addr);
        }
        *e.ledger.at(r::Acct::Payer) = u64::MAX / 4;
        *e.ledger.at(r::Acct::FeePayer) = u64::MAX / 4;
        e.check("snapshot");
        e
    }

    fn check(&self, label: &str) {
        let d = self.env.data(&self.swap.terms.state());
        let m = &self.model;
        if !m.exists {
            assert!(d.is_empty(), "{label}: chain state exists, model has none");
        } else if !m.settled {
            let v = SecpFullView::parse(&d);
            assert_eq!(v.status, m.status as u8, "{label}: status");
            assert_eq!(v.flags & 1 != 0, m.stipend_disbursed, "{label}: stipend flag");
            assert_eq!(v.revealed_secret, m.revealed_secret, "{label}: revealed");
            assert_eq!(v.deployer_fee, m.deployer_fee, "{label}: deployer_fee");
            assert_eq!(v.t_claim_deadline, m.t_claim_deadline, "{label}: t_claim_deadline");
            assert_eq!(v.settled_at, 0);
        } else {
            let v = SecpSettledView::parse(&d);
            let rec = m.settled_record().expect("settled");
            assert_eq!(v.status, rec.status as u8, "{label}: settled status");
            assert_eq!(v.flags, 2 | u8::from(rec.stipend_disbursed), "{label}: settled flags");
            assert_eq!(v.settled_at, rec.settled_at, "{label}: settled_at");
            assert_eq!(v.counterparty_u, rec.counterparty_u, "{label}: counterparty_U");
            assert_eq!(v.recovery_salt, rec.recovery_salt, "{label}: recovery_salt");
            assert_eq!(v.revealed_secret, rec.revealed_secret, "{label}: revealed");
            assert_eq!(v.t_target_refund, rec.t_target_refund);
            assert_eq!(v.bob_refund_xonly, rec.bob_refund_xonly);
        }
        for a in self.compared() {
            assert_eq!(self.env.lamports(&self.addr(a)), self.ledger.get(a), "{label}: lamports of {a:?}");
        }
    }

    fn compare(&mut self, label: &str, ix: Instruction, want: Result<(), Option<u32>>) {
        let got = self.env.send(&[ix]);
        match (&got, want) {
            (Ok(_), Ok(())) => count_ok(self.kind),
            (Err(f), Err(Some(code))) => {
                assert_eq!(
                    f.custom().map(|c| c.1),
                    Some(code),
                    "{label}: DIVERGENCE expected {code:#x}, got {:?}",
                    f.err
                )
            }
            (Err(_), Err(None)) => {}
            (Ok(_), Err(w)) => panic!("{label}: DIVERGENCE the ELF succeeded, the model expected {w:?}"),
            (Err(f), Ok(())) => panic!(
                "{label}: DIVERGENCE the ELF failed with {:?}, the model succeeded\n{}",
                f.err,
                f.logs.join("\n")
            ),
        }
    }

    fn now(&self) -> i64 {
        self.env.now()
    }

    /// Runs a model transition on copies and commits iff it succeeded.
    fn apply<F>(&mut self, label: &str, ix: Instruction, f: F)
    where
        F: FnOnce(&mut r::Escrow, &mut r::Ledger) -> Result<(), Option<u32>>,
    {
        let (mut m, mut l) = (self.model, self.ledger);
        let want = f(&mut m, &mut l);
        self.compare(label, ix, want);
        if want.is_ok() {
            self.model = m;
            self.ledger = l;
        }
    }

    fn pool_fee_recipient(sel: u8) -> r::Acct {
        if sel.is_multiple_of(9) {
            return [r::Acct::Vault, r::Acct::State][sel as usize / 9 % 2];
        }
        [r::Acct::Relayer, r::Acct::Griefer, r::Acct::Wallet][sel as usize % 3]
    }

    pub fn step(&mut self, act: &Act) {
        self.steps += 1;
        self.kind = act.kind();
        let label = format!("step {} {act:?}", self.steps);
        let t = self.swap.terms.clone();
        let now = self.now();
        let bps = self.build.bps();
        let rent0 = self.env.rent0;
        let code = |e: r::SecpEscrowError| Some(e as u32);
        match *act {
            Act::Open { public } => {
                let ix = if public {
                    pex::secp_open_public(&key(seed::PAYER), &t)
                } else {
                    pex::secp_create(&key(seed::PAYER), &t)
                };
                let sr = self.state_rent;
                self.apply(&label, ix, |m, l| m.open(public, now, bps, rent0, sr, l).map_err(code));
            }
            Act::Fund { proof, fee_rcpt } => {
                let name = ["sfund0", "sfund0", "sfund1"][proof as usize % 3];
                let p = pex_proof(name);
                let rc = Self::pool_fee_recipient(fee_rcpt);
                let fresh = !self.spent.contains(p.nf0()) && !self.spent.contains(p.nf1());
                let w = r::PoolWithdrawal {
                    accepted: name == "sfund0" && fresh,
                    public_in: p.public_in,
                    public_out: p.public_out,
                    pool_fee: p.fee,
                    pool_fee_recipient: rc,
                };
                let ix = pex::secp_fund(&key(seed::PAYER), &t, p, &self.addr(rc));
                let ok = self.apply_fund(&label, ix, w, now);
                if ok {
                    self.spent.insert(*p.nf0());
                    self.spent.insert(*p.nf1());
                }
            }
            Act::SetReady { bob_writable } => {
                let ix = pex::secp_set_ready(&t, bob_writable);
                let stipend_needs_w = t.stipend > 0;
                self.apply(&label, ix, |m, l| {
                    // The processor's writability rule precedes the transition (bob payable here).
                    if m.exists && !m.settled && stipend_needs_w && !bob_writable {
                        return Err(Some(pex::serr::ACCOUNT_NOT_WRITABLE));
                    }
                    m.set_ready(now, false, rent0, l).map(|_| ()).map_err(code)
                });
            }
            Act::Claim { secret, raw } => {
                let mut rnd = [0x42u8; 32];
                rnd[30] = raw[0];
                rnd[31] = raw[1];
                let u = [self.swap.u_b, self.swap.u_b, self.swap.u_a, [0; 32], hex32(N_HEX), [0xff; 32], rnd]
                    [secret as usize % 7];
                self.apply(&label, pex::secp_claim(&t, &u), |m, _| m.claim(&K256, now, &u).map_err(code));
            }
            Act::Refund { secret } => {
                let ua = self.swap.u_a;
                let ub = self.swap.u_b;
                let pick = secret % 4;
                let u = match pick {
                    0 | 1 => Some(ua),
                    2 => Some(ub),
                    _ => None,
                };
                self.apply(&label, pex::secp_refund(&t, u.as_ref()), |m, _| {
                    m.refund(&K256, now, u.as_ref()).map_err(code)
                });
            }
            Act::Cancel => self.apply(&label, pex::secp_cancel(&t), |m, _| m.cancel_mutual().map_err(code)),
            Act::SettlePublic { dest, dfr_w } => {
                let d = [
                    r::Acct::BobClaimAuth,
                    r::Acct::AliceRefundAuth,
                    r::Acct::Wallet,
                    r::Acct::Vault,
                    r::Acct::State,
                    r::Acct::PoolVault,
                ][dest as usize % 6];
                let winner = self.winner_key();
                let (dfr, unpayable) = self.dfr();
                let ix = pex::secp_settle_public(&t, &winner, &self.addr(d), &dfr, dfr_w, &key(seed::FEE_PAYER));
                let acc = r::SettleAccounts {
                    fee_payer: r::Acct::FeePayer,
                    deployer_fee_recipient_is_escrow_pda: false,
                    deployer_fee_recipient_writable: dfr_w,
                    deployer_fee_recipient_unpayable: unpayable,
                };
                self.apply(&label, ix, |m, l| {
                    m.settle(now, r::Settlement::Public { destination: d }, acc, rent0, l).map_err(code)
                });
            }
            Act::SettleToPool { proof, fee_rcpt, adapter_flag, dfr_w } => {
                let name = ["ssettle0", "ssettle0_f5", "ssettle0_f200", "ssettle1"][proof as usize % 4];
                let p = pex_proof(name);
                let rc = Self::pool_fee_recipient(fee_rcpt);
                let fresh = !self.spent.contains(p.nf0()) && !self.spent.contains(p.nf1());
                let winner = self.winner_key();
                let (dfr, unpayable) = self.dfr();
                let mut ix =
                    pex::secp_settle_to_pool(&t, &winner, &dfr, dfr_w, &key(seed::FEE_PAYER), p, &self.addr(rc));
                if adapter_flag {
                    ix.data[315] |= 0x02;
                }
                let how = r::Settlement::ToPool {
                    deposit_accepted: name != "ssettle1" && fresh,
                    public_in: p.public_in,
                    public_out: p.public_out,
                    pool_fee: p.fee,
                    pool_fee_recipient: rc,
                    has_adapter_data_hash: adapter_flag,
                };
                let acc = r::SettleAccounts {
                    fee_payer: r::Acct::FeePayer,
                    deployer_fee_recipient_is_escrow_pda: false,
                    deployer_fee_recipient_writable: dfr_w,
                    deployer_fee_recipient_unpayable: unpayable,
                };
                let (mut m, mut l) = (self.model, self.ledger);
                let win = m.winner_amount();
                let res = m.settle(now, how, acc, rent0, &mut l);
                let want = match res {
                    Ok(()) => Ok(()),
                    // Arguments pass the escrow's checks: the pool rejected the proof.
                    Err(r::SecpEscrowError::DepositRejected) if p.public_in == win && p.public_out == 0 => Err(None),
                    Err(e) => Err(Some(e as u32)),
                };
                self.compare(&label, ix, want);
                if want.is_ok() {
                    self.model = m;
                    self.ledger = l;
                    self.spent.insert(*p.nf0());
                    self.spent.insert(*p.nf1());
                }
            }
            Act::CloseSettled { alice, bob } => {
                let ix = pex::secp_close_settled(&t, alice, bob);
                self.apply(&label, ix, |m, l| m.close_settled(now, alice && bob, l).map_err(code));
            }
            Act::CloseUnfunded => {
                self.apply(&label, pex::secp_close_unfunded(&t), |m, l| m.close_unfunded(now, l).map_err(code));
            }
            Act::Warp { edge, delta } => {
                let tcd = self.model.t_claim_deadline;
                let edges = [
                    t.t0,
                    t.t_ready_deadline,
                    tcd,
                    t.t_target_refund + pex::SECRETLESS_MARGIN_S,
                    self.model.settled_at + pex::RETENTION_S,
                    now + 1,
                ];
                let base = edges[edge as usize % edges.len()];
                let target = base + (delta as i64 % 5) - 2;
                if target > 0 {
                    self.env.warp(target);
                }
                // `edge & 0x80`: a cluster restart (non-zero `LastRestartSlot`).
                // The program has no restart gate, so the model ignores it and
                // every later `claim` must still match the reference exactly.
                if edge & 0x80 != 0 {
                    let slot = self.env.slot();
                    let lrs = [slot, slot.saturating_sub(1), 1, u64::MAX / 4][delta as usize % 4];
                    self.env.svm.set_sysvar(&solana_last_restart_slot::LastRestartSlot { last_restart_slot: lrs });
                }
            }
            Act::Donate { target, amount } => {
                let a = [r::Acct::Vault, r::Acct::State, r::Acct::Wallet, r::Acct::BobClaimAuth][target as usize % 4];
                let amt = if matches!(a, r::Acct::Vault | r::Acct::State) {
                    1 + amount as u64
                } else {
                    rent0 + amount as u64
                };
                let addr = self.addr(a);
                self.env.donate(&addr, amt);
                *self.ledger.at(a) += amt;
            }
        }
        self.check(&label);
    }

    /// `fund_swap_from_pool`; returns whether it succeeded.
    fn apply_fund(&mut self, label: &str, ix: Instruction, w: r::PoolWithdrawal, now: i64) -> bool {
        let (mut m, mut l) = (self.model, self.ledger);
        let res = m.fund_swap_from_pool(now, w, &mut l);
        let want = match res {
            Ok(()) => Ok(()),
            Err(r::SecpEscrowError::WithdrawalRejected) if w.public_in == 0 && w.public_out > 0 => Err(None),
            Err(e) => Err(Some(e as u32)),
        };
        self.compare(label, ix, want);
        if want.is_ok() {
            self.model = m;
            self.ledger = l;
        }
        want.is_ok()
    }

    /// The settlement signer: the winner of a terminal status, else Alice.
    fn winner_key(&self) -> Address {
        match self.model.status {
            r::Status::Claimed => self.swap.terms.bob,
            _ => self.swap.terms.alice,
        }
    }

    fn dfr(&self) -> (Address, bool) {
        let a = self.build.deployer_fee_recipient();
        let unpayable =
            self.env.account(&a).is_some_and(|x| x.executable || x.owner != parnote_litesvm_tests::consts::SYSTEM);
        (a, unpayable)
    }
}

thread_local! {
    static OK_COUNTS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

/// Successful transitions per action kind (the replay asserts every kind is reached).
pub fn ok_counts() -> Vec<u64> {
    OK_COUNTS.with(|c| c.borrow().clone())
}

fn count_ok(kind: usize) {
    OK_COUNTS.with(|c| {
        let mut c = c.borrow_mut();
        if c.len() <= kind {
            c.resize(kind + 1, 0);
        }
        c[kind] += 1;
    });
}

thread_local! {
    static SNAPSHOTS: RefCell<[Option<Engine>; 3]> = const { RefCell::new([None, None, None]) };
}

pub fn snapshot(build: FeeBuild) -> Engine {
    SNAPSHOTS.with(|s| {
        let mut s = s.borrow_mut();
        let i = match build {
            FeeBuild::Bps0 => 0,
            FeeBuild::Bps5 => 1,
            FeeBuild::Bps200 => 2,
        };
        if s[i].is_none() {
            s[i] = Some(Engine::new(build));
        }
        let e = s[i].as_ref().expect("snapshot");
        Engine {
            env: clone_env(&e.env),
            build: e.build,
            swap: e.swap.clone(),
            model: e.model,
            ledger: e.ledger,
            spent: e.spent.clone(),
            state_rent: e.state_rent,
            steps: 0,
            kind: 0,
        }
    })
}

/// Runs one fuzz input; panics on any divergence.
pub fn run(data: &[u8]) -> usize {
    let (build, acts) = decode(data);
    let mut e = snapshot(build);
    for a in &acts {
        e.step(a);
    }
    acts.len()
}
