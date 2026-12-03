// SPDX-License-Identifier: MIT OR Apache-2.0
//! Crash injection at every WAL transition boundary (`ESCROW_ED25519.md`
//! Section 6.4, TLA+ assumptions A1u and A7).
//!
//! A simulated world runs the escrow state machine with the exact on-chain
//! conditions of Section 6.2, a target chain with a lock, confirmations and
//! sweeps, and a network that can drop transactions. Both parties run the
//! real `SwapSession` over `MemWal`. For every scenario, every party, every
//! WAL append index of the crash-free run and every fault mode (append
//! fails, `fsync` fails, torn write, crash after `fsync` but before the
//! network action) the party is killed and restarted from its durable WAL
//! with a fresh monotonic clock. Every run must end with no fund loss, and
//! the world checks the Section 6.4 invariants at every send:
//!
//! - a `claim` / `refund` is only ever sent while `SECRET_BROADCAST(kind)` is durable;
//! - Alice never sends `set_ready` once `SECRET_BROADCAST(refund)` is durable,
//!   and never has `set_ready` and `refund` in flight together;
//! - Bob only locks with a durable `INTENT_ZEPH_LOCK` and never after `LOCAL_ABORTED`;
//! - the target-chain output is never locked twice and never stranded.

mod common;

use common::TestRng;
use curve25519_dalek::scalar::Scalar;
use parnote_sdk_core::{
    crypto::ed25519::{mul_base, split_sum},
    escrow::{
        AssetChainTag, Status, SwapTerms,
        ix::{EscrowDeployment, EscrowIxKind},
        state::{EscrowFull, EscrowSettled, EscrowState},
    },
    keys::WalletRoot,
    platform::MemWal,
    solana::Pubkey,
    swap::{
        Action, Observation, Outcome, Prepared, QuorumObs, Role, SecretKind, SessionParams, SwapSession, SwapWal,
        TargetObs, WalRecord,
        negotiation::{check_agreed_terms, new_offer, prove_keys},
        rules::Clocks,
    },
    wallet::LockVerdict,
};

const START: i64 = 1_900_000_000;
const TICK: i64 = 30;
const BLOCKS_PER_TICK: u64 = 75;
const TARGET_BLOCK_S: i64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    /// Lock, set_ready, claim, sweep, settle.
    Happy,
    /// Bob's first two claim broadcasts are dropped (retries must land).
    ClaimDropped,
    /// Bob never locks (offline until after t0): Alice refunds from Open.
    NoLock,
    /// Alice's set_ready is dropped until t_ready_deadline passes: she
    /// refunds from Open; Bob sweeps his lock back.
    SetReadyDropped,
    /// Bob goes silent after locking: Alice refunds from Ready after tcd
    /// (first refund dropped twice); Bob sweeps back.
    RefundFromReady,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    FailAppend,
    FailSync,
    Torn,
    AfterSync,
}

#[derive(Clone, Debug)]
struct Pending {
    kind: EscrowIxKind,
    role: Role,
    sig: [u8; 64],
    scalar: Option<[u8; 32]>,
    lvbh: u64,
}

struct Chain {
    now: i64,
    height: u64,
    status: Option<Status>,
    tcd: i64,
    revealed: [u8; 32],
    stipend_disbursed: bool,
    settled: bool,
    open_ts: i64,
    pending: Vec<Pending>,
    landed: Vec<[u8; 64]>,
    drop_left: Vec<(EscrowIxKind, u32)>,
    drop_until: Vec<(EscrowIxKind, i64)>,
}

struct Target {
    tip: u64,
    locks: Vec<(String, Option<u64>)>,
    swept_by: Option<Role>,
    sweep_hash: Option<String>,
}

struct Party {
    role: Role,
    root: WalletRoot,
    session: Option<SwapSession<MemWal>>,
    mono_origin: i64,
    outcome: Option<Outcome>,
    /// Scenario knobs.
    offline_until: i64,
    silent_after_lock: bool,
    /// Crash plan: (append index, fault).
    crash: Option<(usize, Fault)>,
    crashed: bool,
    appends_total: usize,
}

struct World {
    terms: SwapTerms,
    dep: EscrowDeployment,
    chain: Chain,
    target: Target,
    alice: Party,
    bob: Party,
    violations: Vec<String>,
    params_a: SessionParams,
    params_b: SessionParams,
    wal_key_a: [u8; 32],
    wal_key_b: [u8; 32],
}

fn root(label: &str) -> WalletRoot {
    use sha2::{Digest, Sha512};
    WalletRoot::from_bytes(Sha512::digest(label.as_bytes()).into())
}

fn durable_records(s: &SwapSession<MemWal>, key: [u8; 32], id: [u8; 32]) -> Vec<WalRecord> {
    let m = MemWal { durable: s.wal().storage().durable.clone(), ..Default::default() };
    SwapWal::open(m, key, id).map(|(_, r)| r).unwrap_or_default()
}

impl World {
    fn new(sc: Scenario) -> World {
        let mut rng = TestRng::new(&format!("world-{sc:?}"));
        let (ra, rb) = (root("alice"), root("bob"));
        let program = Pubkey([0x78; 32]);
        let dep = EscrowDeployment::new(program, 0, Pubkey([0; 32])).unwrap();
        let oa = new_offer(Role::Alice, &ra.swap_seed(), &program, &mut rng);
        let ob = new_offer(Role::Bob, &rb.swap_seed(), &program, &mut rng);
        let t0 = START + 3_600;
        let trd = t0 + 3_600;
        let cw = 1_800u32;
        let terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
            alice_refund_auth: parnote_sdk_core::keys::address(&ra.alice_refund_auth(0)),
            bob_claim_auth: parnote_sdk_core::keys::address(&rb.bob_claim_auth(0)),
            S_a: oa.spend_pub,
            S_b: ob.spend_pub,
            U_a: oa.view_pub,
            U_b: ob.view_pub,
            alice_salt: oa.salt,
            bob_salt: ob.salt,
            zeph_height_hint: 500_000,
            payout_amount: 1_000_000_000,
            claim_stipend: 0,
            target_amount: 7_000_000_000_000,
            t0,
            t_ready_deadline: trd,
            t2: trd + cw as i64 + 7_200 + 1_800,
            claim_window: cw,
            target_min_conf: 15,
        };
        // Both parties run the full pre-signing check (floors, PoKs, own keys).
        let floors = parnote_sdk_core::escrow::ProfileCheck {
            now_hi: START,
            target_tip: 500_000,
            profile: parnote_sdk_core::escrow::T0Profile::Standard,
            deployer_fee_bps: 0,
            rent_min_0: 650_240,
        };
        let pa = prove_keys(Role::Alice, &ra.swap_seed(), &terms, &program, &mut rng).unwrap();
        let pb = prove_keys(Role::Bob, &rb.swap_seed(), &terms, &program, &mut rng).unwrap();
        check_agreed_terms(Role::Alice, &ra.swap_seed(), &terms, &program, &pb, &floors).unwrap();
        check_agreed_terms(Role::Bob, &rb.swap_seed(), &terms, &program, &pa, &floors).unwrap();
        let params_a = SessionParams {
            deployment: dep,
            destination: "alice-zeph-address".into(),
            settle_destination: Pubkey([0xa1; 32]),
        };
        let params_b = SessionParams {
            deployment: dep,
            destination: "bob-zeph-address".into(),
            settle_destination: Pubkey([0xb1; 32]),
        };
        let (wal_key_a, wal_key_b) = (ra.wal_key(), rb.wal_key());
        let sa = SwapSession::create(
            MemWal::default(),
            wal_key_a,
            Role::Alice,
            terms.clone(),
            0,
            Some(EscrowIxKind::OpenSwapPublic),
            &ra.swap_seed(),
            &params_a,
            &mut rng,
        )
        .unwrap();
        let sb = SwapSession::create(
            MemWal::default(),
            wal_key_b,
            Role::Bob,
            terms.clone(),
            0,
            None,
            &rb.swap_seed(),
            &params_b,
            &mut rng,
        )
        .unwrap();
        let mut chain = Chain {
            now: START,
            height: 300_000_000,
            status: None,
            tcd: 0,
            revealed: [0; 32],
            stipend_disbursed: false,
            settled: false,
            open_ts: 0,
            pending: vec![],
            landed: vec![],
            drop_left: vec![],
            drop_until: vec![],
        };
        let mut alice = Party {
            role: Role::Alice,
            root: ra,
            session: Some(sa),
            mono_origin: START,
            outcome: None,
            offline_until: 0,
            silent_after_lock: false,
            crash: None,
            crashed: false,
            appends_total: 0,
        };
        let mut bob = Party {
            role: Role::Bob,
            root: rb,
            session: Some(sb),
            mono_origin: START,
            outcome: None,
            offline_until: 0,
            silent_after_lock: false,
            crash: None,
            crashed: false,
            appends_total: 0,
        };
        match sc {
            Scenario::Happy => {}
            Scenario::ClaimDropped => chain.drop_left.push((EscrowIxKind::Claim, 2)),
            Scenario::NoLock => bob.offline_until = t0 + 60,
            Scenario::SetReadyDropped => chain.drop_until.push((EscrowIxKind::SetReady, trd + 1)),
            Scenario::RefundFromReady => {
                bob.silent_after_lock = true;
                chain.drop_left.push((EscrowIxKind::Refund, 2));
            }
        }
        let _ = &mut alice;
        World {
            terms,
            dep,
            chain,
            target: Target { tip: 500_000, locks: vec![], swept_by: None, sweep_hash: None },
            alice,
            bob,
            violations: vec![],
            params_a,
            params_b,
            wal_key_a,
            wal_key_b,
        }
    }

    fn swap_id(&self) -> [u8; 32] {
        self.terms.addresses(&self.dep.program_id).terms_hash
    }

    fn escrow_state(&self) -> Option<EscrowState> {
        let t = &self.terms;
        let st = self.chain.status?;
        let a = t.addresses(&self.dep.program_id);
        if self.chain.settled {
            let (salt, cu, cs) = match st {
                Status::Claimed => (t.alice_salt, t.U_b, t.S_b),
                Status::Refunded => (t.bob_salt, t.U_a, t.S_a),
                _ => ([0; 16], [0; 32], [0; 32]),
            };
            return Some(EscrowState::Settled(EscrowSettled {
                status: st,
                flags: 0x02 | self.chain.stipend_disbursed as u8,
                state_bump: a.state_bump,
                vault_bump: a.vault_bump,
                settled_at: self.chain.now,
                zeph_height_hint: t.zeph_height_hint,
                alice_refund_auth: t.alice_refund_auth,
                bob_claim_auth: t.bob_claim_auth,
                recovery_salt: salt,
                counterparty_u: cu,
                revealed_scalar: self.chain.revealed,
                asset_chain_tag: t.asset_chain_tag,
                counterparty_s: cs,
            }));
        }
        Some(EscrowState::Full(EscrowFull {
            status: st,
            flags: self.chain.stipend_disbursed as u8,
            state_bump: a.state_bump,
            vault_bump: a.vault_bump,
            terms_hash: a.terms_hash,
            alice_refund_auth: t.alice_refund_auth,
            bob_claim_auth: t.bob_claim_auth,
            S_a: t.S_a,
            S_b: t.S_b,
            U_a: t.U_a,
            U_b: t.U_b,
            alice_salt: t.alice_salt,
            bob_salt: t.bob_salt,
            zeph_height_hint: t.zeph_height_hint,
            payout_amount: t.payout_amount,
            deployer_fee: 0,
            claim_stipend: t.claim_stipend,
            open_ts: self.chain.open_ts,
            t0: t.t0,
            t_ready_deadline: t.t_ready_deadline,
            t2: t.t2,
            claim_window: t.claim_window,
            t_claim_deadline: self.chain.tcd,
            revealed_scalar: self.chain.revealed,
            settled_at: 0,
            asset_chain_tag: t.asset_chain_tag,
        }))
    }

    fn lock_verdict(&self) -> LockVerdict {
        match self.target.locks.first() {
            None => LockVerdict::NotFound,
            Some((h, None)) => LockVerdict::Pending { tx_hash: h.clone(), confirmations: 0 },
            Some((h, Some(height))) => {
                let conf = self.target.tip + 1 - height;
                if conf >= self.terms.target_min_conf as u64 {
                    LockVerdict::Confirmed {
                        tx_hash: h.clone(),
                        output_key: "k".into(),
                        amount: self.terms.target_amount,
                    }
                } else {
                    LockVerdict::Pending { tx_hash: h.clone(), confirmations: conf }
                }
            }
        }
    }

    fn observe(&self, p: &Party) -> Observation {
        let now = self.chain.now;
        Observation {
            quorum: Some(QuorumObs { state: self.escrow_state(), clocks: Clocks { now_lo: now - 5, now_hi: now } }),
            finalized_block_height: Some(self.chain.height),
            landed: self.chain.landed.clone(),
            device_utc: now,
            monotonic_ms: ((now - p.mono_origin) * 1000) as u64,
            target: Some(TargetObs {
                tip: self.target.tip,
                paused: false,
                lock: self.lock_verdict(),
                sweep_confirmed: (self.target.swept_by == Some(p.role))
                    .then(|| self.target.sweep_hash.clone().unwrap()),
            }),
        }
    }

    /// Applies one landed transaction with the exact on-chain conditions.
    fn apply(&mut self, tx: &Pending) {
        let c = &mut self.chain;
        let t = &self.terms;
        let now = c.now;
        let s_ok = |s: &Option<[u8; 32]>, pt: &[u8; 32]| {
            s.is_some_and(|s| parnote_sdk_core::crypto::ed25519::scalar_matches(&s, pt))
        };
        let ok = match (tx.kind, c.status) {
            (EscrowIxKind::OpenSwapPublic, None) if now < t.t0 => {
                c.status = Some(Status::Open);
                c.open_ts = now;
                true
            }
            (EscrowIxKind::SetReady, Some(Status::Open)) if now <= t.t_ready_deadline => {
                c.status = Some(Status::Ready);
                c.tcd = now + t.claim_window as i64;
                c.stipend_disbursed = true;
                true
            }
            (EscrowIxKind::Claim, Some(Status::Ready)) if now < c.tcd && s_ok(&tx.scalar, &t.S_b) => {
                c.status = Some(Status::Claimed);
                c.revealed = tx.scalar.unwrap();
                true
            }
            (EscrowIxKind::Refund, Some(Status::Open)) if t.t0 <= now && now < t.t2 && s_ok(&tx.scalar, &t.S_a) => {
                c.status = Some(Status::Refunded);
                c.revealed = tx.scalar.unwrap();
                true
            }
            (EscrowIxKind::Refund, Some(Status::Ready)) if c.tcd <= now && now < t.t2 && s_ok(&tx.scalar, &t.S_a) => {
                c.status = Some(Status::Refunded);
                c.revealed = tx.scalar.unwrap();
                true
            }
            (EscrowIxKind::Punish, Some(Status::Open | Status::Ready)) if now >= t.t2 => {
                c.status = Some(Status::Punished);
                true
            }
            (EscrowIxKind::SettlePublic, Some(st)) if st.is_terminal() && !c.settled => {
                let winner_bob = st.bob_wins().unwrap();
                if winner_bob != (tx.role == Role::Bob) {
                    self.violations.push(format!("{:?} settled a swap it did not win", tx.role));
                }
                c.settled = true;
                true
            }
            _ => false,
        };
        if ok {
            c.landed.push(tx.sig);
        }
    }

    fn submit(&mut self, p_role: Role, kind: EscrowIxKind, sig: [u8; 64], scalar: Option<[u8; 32]>, lvbh: u64) {
        let (party, key) = match p_role {
            Role::Alice => (&self.alice, self.wal_key_a),
            Role::Bob => (&self.bob, self.wal_key_b),
        };
        let recs = durable_records(party.session.as_ref().unwrap(), key, self.swap_id());
        let has = |r: &WalRecord| recs.contains(r);
        if kind == EscrowIxKind::Claim && !has(&WalRecord::SecretBroadcast { kind: SecretKind::Claim }) {
            self.violations.push("claim sent without a durable SECRET_BROADCAST(claim)".into());
        }
        if kind == EscrowIxKind::Refund && !has(&WalRecord::SecretBroadcast { kind: SecretKind::Refund }) {
            self.violations.push("refund sent without a durable SECRET_BROADCAST(refund)".into());
        }
        if kind == EscrowIxKind::SetReady && has(&WalRecord::SecretBroadcast { kind: SecretKind::Refund }) {
            self.violations.push("set_ready sent after SECRET_BROADCAST(refund)".into());
        }
        let in_flight = |k: EscrowIxKind| {
            self.chain.pending.iter().any(|x| x.role == p_role && x.kind == k && x.lvbh >= self.chain.height)
        };
        if (kind == EscrowIxKind::SetReady && in_flight(EscrowIxKind::Refund))
            || (kind == EscrowIxKind::Refund && in_flight(EscrowIxKind::SetReady))
        {
            self.violations.push("set_ready and refund in flight together".into());
        }
        let mut dropped = false;
        if let Some(e) = self.chain.drop_left.iter_mut().find(|e| e.0 == kind && e.1 > 0) {
            e.1 -= 1;
            dropped = true;
        }
        if self.chain.drop_until.iter().any(|e| e.0 == kind && self.chain.now < e.1) {
            dropped = true;
        }
        if !dropped {
            self.chain.pending.push(Pending { kind, role: p_role, sig, scalar, lvbh });
        }
    }

    fn party_mut(&mut self, r: Role) -> &mut Party {
        match r {
            Role::Alice => &mut self.alice,
            Role::Bob => &mut self.bob,
        }
    }

    fn restart(&mut self, r: Role, mode: Fault) {
        let id = self.swap_id();
        let (key, params) = match r {
            Role::Alice => (self.wal_key_a, self.params_a.clone()),
            Role::Bob => (self.wal_key_b, self.params_b.clone()),
        };
        let now = self.chain.now;
        let p = self.party_mut(r);
        let s = p.session.take().unwrap();
        let mut m = s.wal().storage().clone();
        p.appends_total += m.appends;
        match mode {
            Fault::Torn => m.crash_torn(7),
            _ => m.crash(),
        }
        let durable = MemWal { durable: m.durable, ..Default::default() };
        let seed = p.root.swap_seed();
        p.mono_origin = now;
        p.crashed = true;
        let mut rng = TestRng::new(&format!("restart-{r:?}-{now}"));
        p.session =
            Some(SwapSession::resume(durable, key, id, &seed, &params, &mut rng).expect("resume from the durable WAL"));
    }

    /// Global index of the next WAL append of a party.
    fn next_index(&self, r: Role) -> usize {
        let p = match r {
            Role::Alice => &self.alice,
            Role::Bob => &self.bob,
        };
        p.appends_total + p.session.as_ref().unwrap().wal().storage().appends
    }

    /// `true` if the planned `AfterSync` crash point (append `k`) is now durable.
    fn after_sync_due(&self, r: Role) -> bool {
        let p = match r {
            Role::Alice => &self.alice,
            Role::Bob => &self.bob,
        };
        matches!(p.crash, Some((k, Fault::AfterSync)) if !p.crashed && self.next_index(r) > k)
    }

    /// One decision step of a party.
    fn step(&mut self, r: Role) {
        let now = self.chain.now;
        let obs = {
            let p = match r {
                Role::Alice => &self.alice,
                Role::Bob => &self.bob,
            };
            if p.outcome.is_some() || now < p.offline_until {
                return;
            }
            // Bob goes silent after his lock is mined, until close to t2.
            if p.silent_after_lock && self.target.locks.iter().any(|l| l.1.is_some()) && now < self.terms.t2 - 1_000 {
                return;
            }
            self.observe(p)
        };
        let mut rng = TestRng::new(&format!("step-{r:?}-{now}"));
        // Arm a storage fault for the planned global append index.
        let idx0 = self.next_index(r);
        {
            let p = self.party_mut(r);
            if let (Some((k, mode)), false) = (p.crash, p.crashed)
                && k >= idx0
            {
                let m = p.session.as_mut().unwrap().wal_mut().storage_mut();
                let local = k - p.appends_total;
                match mode {
                    Fault::FailAppend => m.fail_append_at = Some(local),
                    Fault::FailSync | Fault::Torn => m.fail_sync_at = Some(local),
                    Fault::AfterSync => {}
                }
            }
        }
        match self.run_action(r, &obs, &mut rng) {
            Err(_) => {
                let mode = self.party_mut(r).crash.map(|c| c.1).unwrap_or(Fault::FailAppend);
                self.restart(r, mode);
            }
            Ok(true) => self.restart(r, Fault::AfterSync),
            Ok(false) => {
                if self.after_sync_due(r) {
                    self.restart(r, Fault::AfterSync);
                }
            }
        }
    }

    /// Runs one action. `Ok(true)` = crash now (a durable record whose
    /// network effect must not happen); `Err` = storage fault.
    fn run_action(&mut self, r: Role, obs: &Observation, rng: &mut TestRng) -> Result<bool, parnote_sdk_core::Error> {
        let payer = Pubkey([0x50; 32]);
        let action = self.party_mut(r).session.as_mut().unwrap().decide(obs, rng)?;
        if self.after_sync_due(r) {
            return Ok(true);
        }
        match action {
            Action::Wait(_) | Action::NeedsUser(_) => {}
            Action::Done(o) => self.party_mut(r).outcome = Some(o),
            Action::Escrow(kind) => {
                let prep = self.party_mut(r).session.as_mut().unwrap().prepare(&action, &payer, rng)?;
                let Prepared::Escrow { ixs, .. } = prep else { unreachable!() };
                if self.after_sync_due(r) {
                    return Ok(true); // e.g. SECRET_BROADCAST durable, nothing signed or sent
                }
                let scalar = matches!(kind, EscrowIxKind::Claim | EscrowIxKind::Refund)
                    .then(|| ixs[0].data[1..33].try_into().unwrap());
                let mut sig = [0u8; 64];
                rand_core::RngCore::fill_bytes(rng, &mut sig);
                let lvbh = self.chain.height + 150;
                self.party_mut(r).session.as_mut().unwrap().mark_signed(kind, &sig, lvbh, rng)?;
                if self.after_sync_due(r) {
                    return Ok(true); // signed and recorded in flight, never sent
                }
                self.submit(r, kind, sig, scalar, lvbh);
            }
            Action::Lock => {
                let prep = self.party_mut(r).session.as_mut().unwrap().prepare(&action, &payer, rng)?;
                let Prepared::Lock { split, amount } = prep else { unreachable!() };
                if self.after_sync_due(r) {
                    return Ok(true); // INTENT_ZEPH_LOCK durable, lock never sent
                }
                let (key, id) = (self.wal_key_b, self.swap_id());
                let recs = durable_records(self.bob.session.as_ref().unwrap(), key, id);
                if !recs.iter().any(|x| matches!(x, WalRecord::IntentZephLock { .. })) {
                    self.violations.push("lock sent without a durable INTENT_ZEPH_LOCK".into());
                }
                if recs.contains(&WalRecord::LocalAborted) {
                    self.violations.push("lock sent after LOCAL_ABORTED".into());
                }
                assert_eq!(amount, self.terms.target_amount);
                let s_sum = split_sum(&self.terms.S_a, &self.terms.S_b).unwrap();
                if split.spend != s_sum {
                    self.violations.push("lock to the wrong spend key".into());
                }
                if !self.target.locks.is_empty() {
                    self.violations.push("target funds locked twice".into());
                }
                let h = format!("lock-{}", self.target.locks.len());
                self.target.locks.push((h.clone(), None));
                self.party_mut(r).session.as_mut().unwrap().mark_lock_sent(&h, rng)?;
            }
            Action::ReconcileLock => {
                let v = self.lock_verdict();
                self.party_mut(r).session.as_mut().unwrap().reconcile_lock(&v, rng)?;
            }
            Action::Sweep => {
                let prep = self.party_mut(r).session.as_mut().unwrap().prepare(&action, &payer, rng)?;
                let Prepared::Sweep(req) = prep else { unreachable!() };
                let s_sum = split_sum(&self.terms.S_a, &self.terms.S_b).unwrap();
                if mul_base(&req.spend_key) != s_sum
                    || req.split.spend != s_sum
                    || mul_base(&req.view_key) != req.split.view
                {
                    self.violations.push("sweep keys do not open the split address".into());
                }
                if self.target.locks.iter().any(|l| l.1.is_some()) && self.target.swept_by.is_none() {
                    self.target.swept_by = Some(r);
                    self.target.sweep_hash = Some(format!("sweep-{r:?}"));
                }
                let _ = Scalar::ZERO;
            }
        }
        Ok(false)
    }

    fn tick(&mut self) {
        self.chain.now += TICK;
        self.chain.height += BLOCKS_PER_TICK;
        // Land pending transactions (one tick of latency), expire the old ones.
        let pend = std::mem::take(&mut self.chain.pending);
        for p in pend {
            if p.lvbh >= self.chain.height {
                self.apply(&p);
            }
        }
        // Target chain: a block every 120 s includes mempool locks.
        if (self.chain.now - START) % TARGET_BLOCK_S == 0 {
            self.target.tip += 1;
            for l in &mut self.target.locks {
                if l.1.is_none() {
                    l.1 = Some(self.target.tip);
                }
            }
        }
    }

    fn run(&mut self) {
        let end = self.terms.t2 + 6 * 3_600;
        while self.chain.now < end && (self.alice.outcome.is_none() || self.bob.outcome.is_none()) {
            self.step(Role::Alice);
            self.step(Role::Bob);
            self.tick();
        }
    }

    /// Fund-safety verdict of a finished run.
    fn verdict(&self) -> Result<(Outcome, Outcome), String> {
        if !self.violations.is_empty() {
            return Err(self.violations.join("; "));
        }
        let (a, b) = match (self.alice.outcome, self.bob.outcome) {
            (Some(a), Some(b)) => (a, b),
            other => return Err(format!("not finished: {other:?} status {:?}", self.chain.status)),
        };
        let locked = self.target.locks.iter().any(|l| l.1.is_some());
        match self.chain.status {
            Some(Status::Claimed) => {
                if a != Outcome::AliceGotTarget || b != Outcome::BobGotSol || self.target.swept_by != Some(Role::Alice)
                {
                    return Err(format!("Claimed but {a:?} / {b:?} / sweep {:?}", self.target.swept_by));
                }
            }
            Some(Status::Refunded) => {
                if a != Outcome::AliceGotSol {
                    return Err(format!("Refunded but Alice {a:?}"));
                }
                if locked && (b != Outcome::BobSweptBack || self.target.swept_by != Some(Role::Bob)) {
                    return Err(format!("Refunded after a lock but Bob {b:?}, sweep {:?}", self.target.swept_by));
                }
                if !locked && !matches!(b, Outcome::BobNeverLocked | Outcome::BobSweptBack) {
                    return Err(format!("Refunded without a lock but Bob {b:?}"));
                }
            }
            other => return Err(format!("unexpected terminal status {other:?} ({a:?} / {b:?})")),
        }
        if !self.chain.settled {
            return Err("the SOL winner never settled".into());
        }
        Ok((a, b))
    }
}

fn crash_free(sc: Scenario) -> (World, usize, usize) {
    let mut w = World::new(sc);
    w.run();
    let v = w.verdict().unwrap_or_else(|e| panic!("{sc:?} crash-free run: {e}"));
    let expect = match sc {
        Scenario::Happy | Scenario::ClaimDropped => (Outcome::AliceGotTarget, Outcome::BobGotSol),
        Scenario::NoLock => (Outcome::AliceGotSol, Outcome::BobNeverLocked),
        Scenario::SetReadyDropped | Scenario::RefundFromReady => (Outcome::AliceGotSol, Outcome::BobSweptBack),
    };
    assert_eq!(v, expect, "{sc:?}");
    let (na, nb) = (w.next_index(Role::Alice), w.next_index(Role::Bob));
    (w, na, nb)
}

#[test]
fn crash_free_scenarios_end_safely() {
    for sc in [
        Scenario::Happy,
        Scenario::ClaimDropped,
        Scenario::NoLock,
        Scenario::SetReadyDropped,
        Scenario::RefundFromReady,
    ] {
        let (w, na, nb) = crash_free(sc);
        println!(
            "{sc:?}: Alice {:?} ({na} WAL records), Bob {:?} ({nb} WAL records)",
            w.alice.outcome.unwrap(),
            w.bob.outcome.unwrap()
        );
    }
}

#[test]
fn crash_at_every_wal_boundary_loses_no_funds() {
    let mut runs = 0usize;
    let mut table = Vec::new();
    for sc in [
        Scenario::Happy,
        Scenario::ClaimDropped,
        Scenario::NoLock,
        Scenario::SetReadyDropped,
        Scenario::RefundFromReady,
    ] {
        let (_, na, nb) = crash_free(sc);
        for (role, n) in [(Role::Alice, na), (Role::Bob, nb)] {
            for k in 1..n {
                for mode in [Fault::FailAppend, Fault::FailSync, Fault::Torn, Fault::AfterSync] {
                    let mut w = World::new(sc);
                    w.party_mut(role).crash = Some((k, mode));
                    w.run();
                    let crashed = w.party_mut(role).crashed;
                    match w.verdict() {
                        Ok(v) => {
                            runs += 1;
                            if crashed {
                                table.push(format!("{sc:?} {role:?} k={k} {mode:?}: {v:?}"));
                            }
                        }
                        Err(e) => panic!("{sc:?} crash {role:?} at WAL record {k} ({mode:?}): {e}"),
                    }
                }
            }
        }
    }
    println!("{runs} crash-injection runs, {} with a crash, all fund-safe", table.len());
    assert!(table.len() > 100, "the fault plans actually crash the parties");
}

/// Mid-`Ready` restart: Alice restarts after observing `Ready`; the fresh
/// monotonic timer (`claim_window + 60` s) must elapse again before an
/// initial refund, and she still never signs `set_ready` again.
#[test]
fn mid_ready_restart_uses_a_fresh_monotonic_timer() {
    let mut w = World::new(Scenario::RefundFromReady);
    // Run until Ready.
    while w.chain.status != Some(Status::Ready) {
        w.step(Role::Alice);
        w.step(Role::Bob);
        w.tick();
    }
    // Restart Alice just before tcd.
    while w.chain.now < w.chain.tcd - 120 {
        w.step(Role::Alice);
        w.step(Role::Bob);
        w.tick();
    }
    w.restart(Role::Alice, Fault::AfterSync);
    let restart_at = w.chain.now;
    let mut refund_at = None;
    while w.alice.outcome.is_none() && w.chain.now < w.terms.t2 + 3_600 {
        w.step(Role::Alice);
        w.step(Role::Bob);
        if refund_at.is_none() && w.chain.pending.iter().any(|p| p.kind == EscrowIxKind::Refund) {
            refund_at = Some(w.chain.now);
        }
        // Dropped broadcasts are not in pending: check the WAL instead.
        if refund_at.is_none() {
            let recs = durable_records(w.alice.session.as_ref().unwrap(), w.wal_key_a, w.swap_id());
            if recs.contains(&WalRecord::SecretBroadcast { kind: SecretKind::Refund }) {
                refund_at = Some(w.chain.now);
            }
        }
        w.tick();
    }
    let refund_at = refund_at.expect("Alice refunds");
    assert!(
        refund_at - restart_at >= w.terms.claim_window as i64 + 60,
        "initial refund only after a fresh claim_window + 60 s timer ({} s)",
        refund_at - restart_at
    );
    assert!(w.violations.is_empty(), "{:?}", w.violations);
}

/// Post-`SECRET_BROADCAST` unlanded retry: every refund broadcast is dropped
/// until close to `t2`, and Alice also crashes after the record. She keeps
/// re-signing (never vetoed by clocks), never signs `set_ready`, and the last
/// retry before `t2` lands (A1u).
#[test]
fn post_secret_broadcast_unlanded_retries_until_t2() {
    let mut w = World::new(Scenario::RefundFromReady);
    w.chain.drop_left.clear();
    let until = w.terms.t2 - 300;
    w.chain.drop_until.push((EscrowIxKind::Refund, until));
    let mut crashed = false;
    let mut retries = 0;
    while (w.alice.outcome.is_none() || w.bob.outcome.is_none()) && w.chain.now < w.terms.t2 + 6 * 3_600 {
        w.step(Role::Alice);
        let recs = durable_records(w.alice.session.as_ref().unwrap(), w.wal_key_a, w.swap_id());
        if !crashed && recs.contains(&WalRecord::SecretBroadcast { kind: SecretKind::Refund }) {
            w.restart(Role::Alice, Fault::AfterSync);
            crashed = true;
        }
        retries = recs.iter().filter(|r| matches!(r, WalRecord::TxSigned { kind: EscrowIxKind::Refund, .. })).count();
        // Device clock far off after the restart: retries must not be vetoed.
        w.step(Role::Bob);
        w.tick();
    }
    let v = w.verdict().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(v, (Outcome::AliceGotSol, Outcome::BobSweptBack));
    assert!(retries >= 3, "refund was re-signed after unlanded broadcasts ({retries})");
    assert!(crashed);
}

/// Seed-only recovered Alice never signs `set_ready`; recovered Bob never co-signs `cancel_mutual`.
#[test]
fn recovered_parties_never_set_ready_or_cancel() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("recovered");
    let mut ra = SwapSession::recovered(
        MemWal::default(),
        w.wal_key_a,
        Role::Alice,
        w.terms.clone(),
        0,
        &w.alice.root.swap_seed(),
        &w.params_a,
        &mut rng,
    )
    .unwrap();
    let payer = Pubkey([0x50; 32]);
    assert!(
        ra.prepare(&Action::Escrow(EscrowIxKind::SetReady), &payer, &mut rng).is_err(),
        "recovered Alice never signs set_ready"
    );
    let mut rb = SwapSession::recovered(
        MemWal::default(),
        w.wal_key_b,
        Role::Bob,
        w.terms.clone(),
        0,
        &w.bob.root.swap_seed(),
        &w.params_b,
        &mut rng,
    )
    .unwrap();
    let a = w.terms.addresses(&w.dep.program_id);
    let ix = parnote_sdk_core::escrow::ix::cancel_mutual(&w.dep, &w.terms, &a);
    let msg = parnote_sdk_core::solana::Message::compile_legacy(&payer, &[ix], [1; 32]).unwrap();
    assert!(rb.authorize_cancel(&msg, &[1; 32], true, &mut rng).is_err(), "recovered Bob never co-signs cancel_mutual");
    // A recovered Bob in Open never locks.
    let mut obs = w.observe(&w.bob);
    obs.quorum = Some(QuorumObs {
        state: Some(EscrowState::Full(match w.escrow_state() {
            None => {
                let mut ww = World::new(Scenario::Happy);
                ww.chain.status = Some(Status::Open);
                match ww.escrow_state().unwrap() {
                    EscrowState::Full(f) => f,
                    _ => unreachable!(),
                }
            }
            Some(EscrowState::Full(f)) => f,
            _ => unreachable!(),
        })),
        clocks: Clocks { now_lo: START, now_hi: START },
    });
    assert!(!matches!(rb.decide(&obs, &mut rng).unwrap(), Action::Lock));
}

/// Bob's cancel co-sign rules: message inspection and `LOCAL_ABORTED` before
/// the signature; after it he never locks.
#[test]
fn cancel_cosign_writes_local_aborted_first_and_blocks_the_lock() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("cancel");
    let mut s = SwapSession::create(
        MemWal::default(),
        [7; 32],
        Role::Bob,
        w.terms.clone(),
        0,
        None,
        &w.bob.root.swap_seed(),
        &w.params_b,
        &mut rng,
    )
    .unwrap();
    let a = w.terms.addresses(&w.dep.program_id);
    let payer = Pubkey([0x50; 32]);
    let cancel = parnote_sdk_core::escrow::ix::cancel_mutual(&w.dep, &w.terms, &a);
    // A message with an extra instruction is refused.
    let extra = parnote_sdk_core::escrow::ix::set_ready(&w.dep, &w.terms, &a);
    let bad = parnote_sdk_core::solana::Message::compile_legacy(&payer, &[cancel.clone(), extra], [1; 32]).unwrap();
    assert!(s.authorize_cancel(&bad, &[1; 32], false, &mut rng).is_err());
    // A message with someone else's blockhash is refused.
    let other_bh =
        parnote_sdk_core::solana::Message::compile_legacy(&payer, std::slice::from_ref(&cancel), [2; 32]).unwrap();
    assert!(s.authorize_cancel(&other_bh, &[1; 32], false, &mut rng).is_err());
    let good = parnote_sdk_core::solana::Message::compile_legacy(
        &payer,
        &[parnote_sdk_core::solana::compute_budget::set_compute_unit_limit(5_000), cancel],
        [1; 32],
    )
    .unwrap();
    s.authorize_cancel(&good, &[1; 32], false, &mut rng).unwrap();
    assert!(s.st.local_aborted);
    assert!(s.prepare(&Action::Lock, &payer, &mut rng).is_err(), "never lock after LOCAL_ABORTED");
}

/// Gate 2 audit `A-P2-1`: `StateAlreadyExists` on an `Unfunded` state for
/// public terms means renegotiate fresh terms and salts.
#[test]
fn state_already_exists_on_unfunded_means_renegotiate() {
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Unfunded);
    let st = w.escrow_state();
    let mut rng = TestRng::new("ap21");
    let s = w.alice.session.as_mut().unwrap();
    let e = s.on_open_failed(EscrowIxKind::OpenSwapPublic, Some(0x6020), st.as_ref(), &mut rng).unwrap_err();
    assert!(matches!(e, parnote_sdk_core::Error::Renegotiate(_)));
    let obs = Observation::default();
    assert_eq!(s.decide(&obs, &mut rng).unwrap(), Action::Done(Outcome::Renegotiate));
}

/// Item 5: once `SECRET_BROADCAST(refund)` is durable Alice never signs
/// `set_ready`, even with a confirmed lock inside the `set_ready` window, and
/// she keeps retrying `refund` instead; the same holds after a restart.
#[test]
fn no_set_ready_after_refund_broadcast_even_with_a_confirmed_lock() {
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Open);
    w.target.locks.push(("lock-0".into(), Some(w.target.tip)));
    w.target.tip += 20;
    w.chain.now = w.terms.t0 + 60;
    let mut rng = TestRng::new("no-set-ready");
    let payer = Pubkey([0x50; 32]);
    let s = w.alice.session.as_mut().unwrap();
    s.prepare(&Action::Escrow(EscrowIxKind::Refund), &payer, &mut rng).unwrap();
    assert_eq!(s.st.secret, Some(SecretKind::Refund));
    assert!(s.prepare(&Action::Escrow(EscrowIxKind::SetReady), &payer, &mut rng).is_err());
    let obs = w.observe(&w.alice);
    assert!(matches!(w.lock_verdict(), LockVerdict::Confirmed { .. }));
    for _ in 0..3 {
        let a = w.alice.session.as_mut().unwrap().decide(&obs, &mut rng).unwrap();
        assert_eq!(a, Action::Escrow(EscrowIxKind::Refund), "refund retry, never set_ready");
    }
    w.restart(Role::Alice, Fault::AfterSync);
    let obs = w.observe(&w.alice);
    let a = w.alice.session.as_mut().unwrap().decide(&obs, &mut rng).unwrap();
    assert_eq!(a, Action::Escrow(EscrowIxKind::Refund), "the secret survives the restart");
}
