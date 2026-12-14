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
//! - Bob only locks with a durable `INTENT_TARGET_LOCK` and never after `LOCAL_ABORTED`;
//! - the target-chain output is never locked twice and never stranded.
//!
//! Every escrow transaction is a real signed transaction, so the engine's
//! `Rebroadcast` of the identical bytes is exercised too.

mod common;

use common::TestRng;
use curve25519_dalek::scalar::Scalar;
use parnote_sdk_core::{
    crypto::ed25519::{mul_base, split_sum},
    escrow::{
        AssetChainTag, Status, SwapTerms, T0Profile,
        ix::{EscrowDeployment, EscrowIxKind},
        state::{EscrowFull, EscrowSettled, EscrowState},
    },
    keys::WalletRoot,
    platform::MemWal,
    solana::{Message, Pubkey, Transaction},
    swap::{
        Action, LockReconcile, Observation, Outcome, OwnOutgoing, Prepared, QuorumHeight, QuorumObs, Role, SecretKind,
        SessionParams, SwapSession, SwapWal, TargetObs, WalRecord,
        engine::CosignRequest,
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
    /// Bob's lock propagates slowly (visible to views 10 minutes after the
    /// send) and Bob crashes right after sending it, before the sent record.
    LockPropagationCrash,
    /// As above, and Bob stays offline until after `set_ready`: he must adopt
    /// the confirmed lock in `Ready` and claim (never a permanent lockout).
    LockPropagationCrashReady,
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
    /// Lock propagation: views see a lock only from this time on.
    visible_at: Vec<i64>,
    propagation_s: i64,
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
    /// Crash right after the lock is sent, before the sent record.
    crash_after_lock_send: bool,
    /// After that crash, stay offline for this long.
    offline_after_crash_s: i64,
    /// Device wall-clock skew relative to chain time (seconds).
    device_skew_s: i64,
    /// Use two-phase lock (`TargetLockBuilt` -> `Action::RelayLock`).
    two_phase_lock: bool,
}

/// (kind, role, revealed scalar, lastValidBlockHeight) of a signed transaction.
type SentTx = (EscrowIxKind, Role, Option<[u8; 32]>, u64);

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
    /// Signed transactions by signature: (kind, role, scalar, lvbh).
    sent: std::collections::BTreeMap<[u8; 64], SentTx>,
}

fn root(label: &str) -> WalletRoot {
    use sha2::{Digest, Sha512};
    WalletRoot::from_bytes(Sha512::digest(label.as_bytes()).into())
}

fn durable_records(s: &SwapSession<MemWal>, key: [u8; 32], id: [u8; 32]) -> Vec<WalRecord> {
    let m = MemWal { durable: s.wal().storage().durable.clone(), ..Default::default() };
    SwapWal::<MemWal, WalRecord>::open(m, key, id).map(|(_, r)| r).unwrap_or_default()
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
            t2: trd + cw as i64 + 86_400 + 1_800,
            claim_window: cw,
            target_min_conf: 15,
            integrator_id: 0,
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
            t0_profile: T0Profile::Standard,
        };
        let params_b = SessionParams {
            deployment: dep,
            destination: "bob-zeph-address".into(),
            settle_destination: Pubkey([0xb1; 32]),
            t0_profile: T0Profile::Standard,
        };
        let (wal_key_a, wal_key_b) = (*ra.wal_key(), *rb.wal_key());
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
            crash_after_lock_send: false,
            offline_after_crash_s: 0,
            device_skew_s: 0,
            two_phase_lock: false,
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
            crash_after_lock_send: false,
            offline_after_crash_s: 0,
            device_skew_s: 0,
            two_phase_lock: false,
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
            Scenario::LockPropagationCrash => bob.crash_after_lock_send = true,
            Scenario::LockPropagationCrashReady => {
                bob.crash_after_lock_send = true;
                bob.offline_after_crash_s = 3_000;
            }
        }
        let propagation_s =
            if matches!(sc, Scenario::LockPropagationCrash | Scenario::LockPropagationCrashReady) { 600 } else { 0 };
        let _ = &mut alice;
        World {
            terms,
            dep,
            chain,
            target: Target {
                tip: 500_000,
                locks: vec![],
                visible_at: vec![],
                propagation_s,
                swept_by: None,
                sweep_hash: None,
            },
            alice,
            bob,
            violations: vec![],
            params_a,
            params_b,
            wal_key_a,
            wal_key_b,
            sent: Default::default(),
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
                integrator_id: t.integrator_id,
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
            integrator_id: t.integrator_id,
        }))
    }

    fn lock_verdict(&self) -> LockVerdict {
        let visible = self.target.visible_at.first().is_some_and(|t| self.chain.now >= *t);
        match self.target.locks.first().filter(|_| visible) {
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
            quorum: Some(QuorumObs {
                state: self.escrow_state(),
                clocks: Clocks { now_lo: now - 5, now_hi: now },
                min_slot: self.chain.height,
            }),
            quorum_height: Some(QuorumHeight {
                min_block_height: self.chain.height,
                max_block_height: self.chain.height,
                max_slot: self.chain.height,
            }),
            landed: self.chain.landed.clone(),
            device_utc: now + p.device_skew_s,
            monotonic_ms: ((now - p.mono_origin) * 1000) as u64,
            target: Some(TargetObs {
                tip: self.target.tip,
                paused: false,
                lock: self.lock_verdict(),
                sweep_confirmed: (self.target.swept_by == Some(p.role))
                    .then(|| self.target.sweep_hash.clone().unwrap()),
            }),
            // The quorum view carries `LastRestartSlot` atomically (no restart).
            last_restart_slot: Some(0),
            ..Default::default()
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
            _ => (&self.bob, self.wal_key_b),
        };
        let recs = durable_records(party.session.as_ref().unwrap(), key, self.swap_id());
        let has = |want: SecretKind| {
            recs.iter().any(|r| matches!(r, WalRecord::SecretBroadcast { kind, .. } if *kind == want))
        };
        if kind == EscrowIxKind::Claim && !has(SecretKind::Claim) {
            self.violations.push("claim sent without a durable SECRET_BROADCAST(claim)".into());
        }
        if kind == EscrowIxKind::Claim
            && !recs
                .iter()
                .any(|r| matches!(r, WalRecord::SecretBroadcast { kind: SecretKind::Claim, t_claim_deadline: Some(_) }))
        {
            self.violations.push("SECRET_BROADCAST(claim) without a persisted t_claim_deadline".into());
        }
        if kind == EscrowIxKind::Refund && !has(SecretKind::Refund) {
            self.violations.push("refund sent without a durable SECRET_BROADCAST(refund)".into());
        }
        if kind == EscrowIxKind::SetReady && has(SecretKind::Refund) {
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
            _ => &mut self.bob,
        }
    }

    fn restart(&mut self, r: Role, mode: Fault) {
        let id = self.swap_id();
        let (key, params) = match r {
            Role::Alice => (self.wal_key_a, self.params_a.clone()),
            _ => (self.wal_key_b, self.params_b.clone()),
        };
        let now = self.chain.now;
        let p = self.party_mut(r);
        if p.offline_after_crash_s > 0 && p.crash_after_lock_send && !p.crashed {
            p.offline_until = now + p.offline_after_crash_s;
        }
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
            _ => &self.bob,
        };
        p.appends_total + p.session.as_ref().unwrap().wal().storage().appends
    }

    /// `true` if the planned `AfterSync` crash point (append `k`) is now durable.
    fn after_sync_due(&self, r: Role) -> bool {
        let p = match r {
            Role::Alice => &self.alice,
            _ => &self.bob,
        };
        matches!(p.crash, Some((k, Fault::AfterSync)) if !p.crashed && self.next_index(r) > k)
    }

    /// One decision step of a party.
    fn step(&mut self, r: Role) {
        let now = self.chain.now;
        let obs = {
            let p = match r {
                Role::Alice => &self.alice,
                _ => &self.bob,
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
            Action::Rebroadcast { txs, .. } => {
                for wire in txs {
                    let d = parnote_sdk_core::solana::message::decode_transaction(&wire).unwrap();
                    let sig = d.signatures[0];
                    let (kind, role, scalar, lvbh) = *self.sent.get(&sig).expect("rebroadcast of a signed tx");
                    assert_eq!(role, r);
                    if lvbh >= self.chain.height && !self.chain.pending.iter().any(|p| p.sig == sig) {
                        self.submit(r, kind, sig, scalar, lvbh);
                    }
                }
            }
            Action::Escrow(kind) => {
                let auth = {
                    let p = self.party_mut(r);
                    match r {
                        Role::Alice => p.root.alice_refund_auth(0),
                        _ => p.root.bob_claim_auth(0),
                    }
                };
                let payer = parnote_sdk_core::keys::address(&auth);
                let prep = self.party_mut(r).session.as_mut().unwrap().prepare(&action, &payer, rng)?;
                let Prepared::Escrow { ixs, .. } = prep else { unreachable!() };
                if self.after_sync_due(r) {
                    return Ok(true); // e.g. SECRET_BROADCAST durable, nothing signed or sent
                }
                let scalar = matches!(kind, EscrowIxKind::Claim | EscrowIxKind::Refund)
                    .then(|| ixs[0].data[1..33].try_into().unwrap());
                let mut bh = [0u8; 32];
                rand_core::RngCore::fill_bytes(rng, &mut bh);
                let mut tx = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, bh).unwrap());
                tx.sign(&[&auth]).unwrap();
                let (sig, wire) = (tx.signature(), tx.serialize());
                let lvbh = self.chain.height + 150;
                self.party_mut(r).session.as_mut().unwrap().mark_signed(kind, &sig, lvbh, &wire, rng)?;
                self.sent.insert(sig, (kind, r, scalar, lvbh));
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
                if !recs.iter().any(|x| matches!(x, WalRecord::IntentTargetLock { .. })) {
                    self.violations.push("lock sent without a durable INTENT_TARGET_LOCK".into());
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
                if self.party_mut(r).two_phase_lock {
                    self.party_mut(r).session.as_mut().unwrap().mark_lock_built(&h, b"tx-meta-bytes", rng)?;
                    return Ok(false);
                }
                self.target.locks.push((h.clone(), None));
                self.target.visible_at.push(self.chain.now + self.target.propagation_s);
                if self.party_mut(r).crash_after_lock_send && !self.party_mut(r).crashed {
                    return Ok(true); // the lock is out, the sent record is not
                }
                self.party_mut(r).session.as_mut().unwrap().mark_lock_sent(&h, rng)?;
            }
            Action::RelayLock => {
                let prep = self.party_mut(r).session.as_mut().unwrap().prepare(&action, &payer, rng)?;
                let Prepared::RelayLock { tx_hash, tx_metadata } = prep else { unreachable!() };
                assert!(!tx_metadata.is_empty(), "two-phase relay carries tx_metadata");
                if !self.target.locks.iter().any(|(h, _)| h == &tx_hash) {
                    if !self.target.locks.is_empty() {
                        self.violations.push("target funds locked twice".into());
                    }
                    self.target.locks.push((tx_hash.clone(), None));
                    self.target.visible_at.push(self.chain.now + self.target.propagation_s);
                }
                if self.party_mut(r).crash_after_lock_send && !self.party_mut(r).crashed {
                    return Ok(true);
                }
                self.party_mut(r).session.as_mut().unwrap().mark_lock_sent(&tx_hash, rng)?;
            }
            Action::ReconcileLock => {
                // Worst case: the sending wallet cannot report its own history.
                let rec = LockReconcile {
                    view: self.lock_verdict(),
                    own_outgoing: OwnOutgoing::Unknown,
                    tip: self.target.tip,
                };
                self.party_mut(r).session.as_mut().unwrap().reconcile_lock(&rec, rng)?;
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
            other => unreachable!("{other:?}"),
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
        Scenario::Happy
        | Scenario::ClaimDropped
        | Scenario::LockPropagationCrash
        | Scenario::LockPropagationCrashReady => (Outcome::AliceGotTarget, Outcome::BobGotSol),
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
        Scenario::LockPropagationCrash,
        Scenario::LockPropagationCrashReady,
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
        Scenario::LockPropagationCrash,
        Scenario::LockPropagationCrashReady,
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
            if recs.iter().any(|r| matches!(r, WalRecord::SecretBroadcast { kind: SecretKind::Refund, .. })) {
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
    while (w.alice.outcome.is_none() || w.bob.outcome.is_none()) && w.chain.now < w.terms.t2 + 6 * 3_600 {
        w.step(Role::Alice);
        if !crashed && w.alice.session.as_ref().unwrap().wal_state().secret == Some(SecretKind::Refund) {
            w.restart(Role::Alice, Fault::AfterSync);
            // R2-N-I-01: actually skew Alice's device clock far off after restart; retries must not be vetoed.
            w.alice.device_skew_s = 10_000;
            crashed = true;
        }
        w.step(Role::Bob);
        w.tick();
    }
    let recs = durable_records(w.alice.session.as_ref().unwrap(), w.wal_key_a, w.swap_id());
    let retries = recs.iter().filter(|r| matches!(r, WalRecord::TxSigned { kind: EscrowIxKind::Refund, .. })).count();
    let v = w.verdict().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(v, (Outcome::AliceGotSol, Outcome::BobSweptBack));
    assert!(retries >= 3, "refund was re-signed after unlanded broadcasts ({retries})");
    assert!(crashed);
}

fn cosign<'a>(msg: &'a Message, bh: &'a [u8; 32], c: &'a Clocks) -> CosignRequest<'a> {
    CosignRequest { msg, own_blockhash: bh, clocks: c, device_utc: c.now_hi, max_fee_lamports: 10_000 }
}

fn open_full(w: &World) -> EscrowFull {
    let mut ww = World::new(Scenario::Happy);
    ww.terms = w.terms.clone();
    ww.chain.status = Some(Status::Open);
    match ww.escrow_state().unwrap() {
        EscrowState::Full(f) => f,
        _ => unreachable!(),
    }
}

fn obs_at(w: &World, p: &Party, state: Option<EscrowState>, now: i64, mono: u64) -> Observation {
    let mut o = w.observe(p);
    o.quorum = Some(QuorumObs { state, clocks: Clocks { now_lo: now - 5, now_hi: now }, min_slot: w.chain.height });
    o.device_utc = now;
    o.monotonic_ms = mono;
    o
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
    let msg = Message::compile_legacy(&payer, &[ix], [1; 32]).unwrap();
    let c = Clocks { now_lo: START, now_hi: START };
    assert!(rb.authorize_cancel(&cosign(&msg, &[1; 32], &c), true, &mut rng).is_err(), "recovered Bob never co-signs");
    // A recovered Bob in Open never locks.
    let obs = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
    assert!(!matches!(rb.decide(&obs, &mut rng).unwrap(), Action::Lock));
}

/// F-P1-02: the recovered-party rules survive a restart (`resume`).
#[test]
fn resume_after_recovery_keeps_the_recovered_rules() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("resume-recovered");
    let rb = SwapSession::recovered(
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
    let durable = MemWal { durable: rb.wal().storage().durable.clone(), ..Default::default() };
    let mut rb =
        SwapSession::resume(durable, w.wal_key_b, w.swap_id(), &w.bob.root.swap_seed(), &w.params_b, &mut rng).unwrap();
    assert!(rb.is_recovered(), "resume restores the recovered flag");
    let obs = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
    assert!(!matches!(rb.decide(&obs, &mut rng).unwrap(), Action::Lock), "a resumed recovered Bob never locks");
    let a = w.terms.addresses(&w.dep.program_id);
    let msg = Message::compile_legacy(
        &Pubkey([0x50; 32]),
        &[parnote_sdk_core::escrow::ix::cancel_mutual(&w.dep, &w.terms, &a)],
        [1; 32],
    )
    .unwrap();
    let c = Clocks { now_lo: START, now_hi: START };
    assert!(rb.authorize_cancel(&cosign(&msg, &[1; 32], &c), true, &mut rng).is_err());
}

/// F-P1-07: a recovered Alice rebuilt from the on-chain state alone (no
/// `target_amount`) is driven to `refund(s_a)` by the engine.
#[test]
fn recovered_alice_from_state_drives_refund() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("alice-from-state");
    let full = open_full(&w);
    let a = w.terms.addresses(&w.dep.program_id);
    let mut s = SwapSession::recovered_from_state(
        MemWal::default(),
        w.wal_key_a,
        Role::Alice,
        &full,
        &a.state,
        0,
        &w.alice.root.swap_seed(),
        &w.params_a,
        &mut rng,
    )
    .unwrap();
    assert!(s.has_partial_terms() && s.is_recovered());
    // After t_ready_deadline with no lock visible, the refund is allowed.
    let now = w.terms.t_ready_deadline + 60;
    let mut obs = obs_at(&w, &w.alice, Some(EscrowState::Full(full.clone())), now, 0);
    obs.target.as_mut().unwrap().lock = LockVerdict::NotFound;
    let act = s.decide(&obs, &mut rng).unwrap();
    assert_eq!(act, Action::Escrow(EscrowIxKind::Refund));
    let Prepared::Escrow { ixs, cu_limit, .. } = s.prepare(&act, &Pubkey([0x50; 32]), &mut rng).unwrap() else {
        unreachable!()
    };
    assert_eq!(ixs[0].data[0], 0x03, "refund(s_a)");
    assert!(cu_limit.is_some(), "fixed compute limit for the secret transaction");
    assert!(s.prepare(&Action::Escrow(EscrowIxKind::SetReady), &Pubkey([0x50; 32]), &mut rng).is_err());
    // The session survives a restart with the on-chain terms_hash.
    let durable = MemWal { durable: s.wal().storage().durable.clone(), ..Default::default() };
    let s2 = SwapSession::resume(durable, w.wal_key_a, a.terms_hash, &w.alice.root.swap_seed(), &w.params_a, &mut rng)
        .unwrap();
    assert!(s2.has_partial_terms() && s2.is_recovered());
    assert_eq!(s2.wal_state().secret, Some(SecretKind::Refund));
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
    let c = Clocks { now_lo: START, now_hi: START };
    let cancel = parnote_sdk_core::escrow::ix::cancel_mutual(&w.dep, &w.terms, &a);
    // A message with an extra instruction is refused.
    let extra = parnote_sdk_core::escrow::ix::set_ready(&w.dep, &w.terms, &a);
    let bad = Message::compile_legacy(&payer, &[cancel.clone(), extra], [1; 32]).unwrap();
    assert!(s.authorize_cancel(&cosign(&bad, &[1; 32], &c), false, &mut rng).is_err());
    // A message with someone else's blockhash is refused.
    let other_bh = Message::compile_legacy(&payer, std::slice::from_ref(&cancel), [2; 32]).unwrap();
    assert!(s.authorize_cancel(&cosign(&other_bh, &[1; 32], &c), false, &mut rng).is_err());
    // An RPC clock spread > 120 s vetoes the co-sign, whereas pure local device
    // clock skew MUST NOT block cancel_mutual (defensive exit).
    let good = Message::compile_legacy(
        &payer,
        &[parnote_sdk_core::solana::compute_budget::set_compute_unit_limit(5_000), cancel],
        [1; 32],
    )
    .unwrap();
    let bad_spread = Clocks { now_lo: START, now_hi: START + 500 };
    assert!(s.authorize_cancel(&cosign(&good, &[1; 32], &bad_spread), false, &mut rng).is_err(), "RPC spread veto");
    let skewed_device = CosignRequest { device_utc: START + 500, ..cosign(&good, &[1; 32], &c) };
    s.authorize_cancel(&skewed_device, false, &mut rng).unwrap();
    assert!(s.wal_state().local_aborted);
    let obs = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
    assert!(!matches!(s.decide(&obs, &mut rng).unwrap(), Action::Lock), "never lock after LOCAL_ABORTED");
    assert!(s.prepare(&Action::Lock, &payer, &mut rng).is_err());
}

/// C-P0-3: a counterparty request that makes the co-signer the fee payer or
/// carries an oversized priority fee is refused; malformed headers never panic.
#[test]
fn cosign_inspector_refuses_fee_payer_drain_and_malformed_headers() {
    use parnote_sdk_core::solana::compute_budget::{set_compute_unit_limit, set_compute_unit_price};
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("cosign-drain");
    let mut bob = SwapSession::create(
        MemWal::default(),
        [8; 32],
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
    let c = Clocks { now_lo: START, now_hi: START };
    let cancel = parnote_sdk_core::escrow::ix::cancel_mutual(&w.dep, &w.terms, &a);
    // Bob's own auth key as the fee payer, with a 25 SOL priority fee.
    let drain = Message::compile_legacy(
        &w.terms.bob_claim_auth,
        &[set_compute_unit_limit(1_400_000), set_compute_unit_price(17_857_142_857_142), cancel.clone()],
        [1; 32],
    )
    .unwrap();
    assert!(bob.authorize_cancel(&cosign(&drain, &[1; 32], &c), false, &mut rng).is_err(), "co-signer as fee payer");
    // Alice pays, but the priority fee exceeds the ceiling.
    let pricey = Message::compile_legacy(
        &w.terms.alice_refund_auth,
        &[set_compute_unit_limit(50_000), set_compute_unit_price(10_000_000), cancel.clone()],
        [1; 32],
    )
    .unwrap();
    assert!(bob.authorize_cancel(&cosign(&pricey, &[1; 32], &c), false, &mut rng).is_err(), "fee above ceiling");
    // Two SetComputeUnitPrice instructions.
    let twice = Message::compile_legacy(
        &w.terms.alice_refund_auth,
        &[set_compute_unit_price(1), set_compute_unit_price(1), cancel.clone()],
        [1; 32],
    )
    .unwrap();
    assert!(bob.authorize_cancel(&cosign(&twice, &[1; 32], &c), false, &mut rng).is_err());
    // An extra unreferenced static key.
    let mut extra_key =
        Message::compile_legacy(&w.terms.alice_refund_auth, std::slice::from_ref(&cancel), [1; 32]).unwrap();
    extra_key.static_keys.push(Pubkey([0x66; 32]));
    assert!(bob.authorize_cancel(&cosign(&extra_key, &[1; 32], &c), false, &mut rng).is_err());
    // Malformed headers: never a panic.
    for (nrs, nro, nru) in [(0u8, 0u8, 0u8), (1, 2, 0), (1, 1, 0), (9, 0, 0), (1, 0, 200)] {
        let mut m =
            Message::compile_legacy(&w.terms.alice_refund_auth, std::slice::from_ref(&cancel), [1; 32]).unwrap();
        m.header.num_required_signatures = nrs;
        m.header.num_readonly_signed = nro;
        m.header.num_readonly_unsigned = nru;
        let _ = m.account_keys();
        let _ = m.signers();
        assert!(bob.authorize_cancel(&cosign(&m, &[1; 32], &c), false, &mut rng).is_err());
        assert!(Message::decode(&m.serialize()).is_err(), "decoder validates the header");
    }
    // The well-formed request initiated (and paid) by Alice passes.
    let ok = Message::compile_legacy(
        &w.terms.alice_refund_auth,
        &[set_compute_unit_limit(5_000), set_compute_unit_price(1_000), cancel],
        [1; 32],
    )
    .unwrap();
    let decoded = Message::decode(&ok.serialize()).unwrap();
    bob.authorize_cancel(&cosign(&decoded, &[1; 32], &c), false, &mut rng).unwrap();
}

/// C-P1-2 / F-P2-06: `authorize_close` needs a terminal record, and a Bob
/// with an unreconciled intent (or recovered) never co-signs before his sweep.
#[test]
fn authorize_close_guards_recovered_and_intent_only_bob() {
    let mut w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("close");
    let c = Clocks { now_lo: START, now_hi: START };
    let a = w.terms.addresses(&w.dep.program_id);
    let close = parnote_sdk_core::escrow::ix::close_settled_state(
        &w.dep,
        &a.state,
        &w.terms.alice_refund_auth,
        &w.terms.bob_claim_auth,
        true,
    );
    let msg = Message::compile_legacy(&w.terms.alice_refund_auth, &[close], [1; 32]).unwrap();
    // A recovered Bob: no terminal yet -> refused.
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
    assert!(rb.authorize_close(&cosign(&msg, &[1; 32], &c), true, &mut rng).is_err(), "no terminal record");
    // Refunded and settled: the recovered Bob still has to sweep first.
    w.chain.status = Some(Status::Refunded);
    w.chain.revealed = {
        let sc = parnote_sdk_core::crypto::ed25519::SwapScalars::derive(
            parnote_sdk_core::crypto::ed25519::SwapRole::Alice,
            &w.alice.root.swap_seed().0,
            &w.dep.program_id.0,
            &w.terms.alice_salt,
        )
        .unwrap();
        sc.s.to_bytes()
    };
    w.chain.settled = true;
    let obs = obs_at(&w, &w.bob, w.escrow_state(), START, 0);
    let _ = rb.decide(&obs, &mut rng).unwrap();
    assert!(rb.wal_state().terminal.is_some());
    assert!(
        rb.authorize_close(&cosign(&msg, &[1; 32], &c), true, &mut rng).is_err(),
        "recovered Bob never co-signs the early close before his own sweep"
    );
    rb.mark_sweep_confirmed("sweep-bob", &mut rng).unwrap();
    rb.authorize_close(&cosign(&msg, &[1; 32], &c), true, &mut rng).unwrap();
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
    w.chain.now = w.terms.t0 + 60;
    let mut rng = TestRng::new("no-set-ready");
    let payer = Pubkey([0x50; 32]);
    // No lock visible at t0 + 60: the engine decides the refund.
    let mut obs = w.observe(&w.alice);
    obs.target.as_mut().unwrap().lock = LockVerdict::NotFound;
    let s = w.alice.session.as_mut().unwrap();
    assert_eq!(s.decide(&obs, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Refund));
    s.prepare(&Action::Escrow(EscrowIxKind::Refund), &payer, &mut rng).unwrap();
    assert_eq!(s.wal_state().secret, Some(SecretKind::Refund));
    assert!(s.prepare(&Action::Escrow(EscrowIxKind::SetReady), &payer, &mut rng).is_err());
    // Now a confirmed lock appears inside the set_ready window.
    w.target.locks.push(("lock-0".into(), Some(w.target.tip)));
    w.target.visible_at.push(0);
    w.target.tip += 20;
    assert!(matches!(w.lock_verdict(), LockVerdict::Confirmed { .. }));
    let mut seen_refund = false;
    let base = w.observe(&w.alice).monotonic_ms;
    for i in 0..6u64 {
        let mut obs = w.observe(&w.alice);
        obs.monotonic_ms = base + 30_000 * (i + 1);
        let a = w.alice.session.as_mut().unwrap().decide(&obs, &mut rng).unwrap();
        assert_ne!(a, Action::Escrow(EscrowIxKind::SetReady), "never set_ready after SECRET_BROADCAST(refund)");
        seen_refund |= a == Action::Escrow(EscrowIxKind::Refund);
    }
    assert!(seen_refund, "refund re-signed on the cadence");
    w.restart(Role::Alice, Fault::AfterSync);
    let obs = w.observe(&w.alice);
    let a = w.alice.session.as_mut().unwrap().decide(&obs, &mut rng).unwrap();
    assert_eq!(a, Action::Escrow(EscrowIxKind::Refund), "the secret survives the restart");
}

/// F-P0-01 / C-P2-2: after `SECRET_BROADCAST(claim)` a lying or silent
/// endpoint cannot freeze retries: the engine re-signs every 25 s while the
/// earlier attempt is still "in flight" (overlap), rebroadcasts the identical
/// bytes in between, needs no quorum and no plausible single-RPC height, and
/// escalates the priority fee.
#[test]
fn secret_retries_overlap_and_never_wait_on_in_flight() {
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Ready);
    w.chain.tcd = START + 1_800;
    let mut rng = TestRng::new("overlap");
    let auth = w.bob.root.bob_claim_auth(0);
    let payer = parnote_sdk_core::keys::address(&auth);
    // Bob locked (so he may claim).
    {
        let mut o = w.observe(&w.bob);
        o.quorum.as_mut().unwrap().state = Some(EscrowState::Full(open_full(&w)));
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Lock);
        s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
        s.mark_lock_sent("lock-0", &mut rng).unwrap();
    }
    let mut signs = 0;
    let mut rebroadcasts = 0;
    let mut fees_healthy = Vec::new();
    let mut fees_outage = Vec::new();
    for i in 0..12u64 {
        let outage = i % 2 == 1;
        if !outage {
            w.chain.height += 20;
        }
        let mut o = w.observe(&w.bob);
        o.monotonic_ms = i * 10_000;
        // A lying endpoint: no quorum at all half of the time.
        if outage {
            o.quorum = None;
            o.quorum_height = None;
        }
        let s = w.bob.session.as_mut().unwrap();
        match s.decide(&o, &mut rng).unwrap() {
            Action::Escrow(EscrowIxKind::Claim) => {
                let Prepared::Escrow { ixs, fee_policy, .. } =
                    s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).unwrap()
                else {
                    unreachable!()
                };
                if outage {
                    fees_outage.push(fee_policy.max_total_lamports);
                } else {
                    fees_healthy.push(fee_policy.max_total_lamports);
                }
                let mut bh = [0u8; 32];
                rand_core::RngCore::fill_bytes(&mut rng, &mut bh);
                let mut tx = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, bh).unwrap());
                tx.sign(&[&auth]).unwrap();
                s.mark_signed(EscrowIxKind::Claim, &tx.signature(), w.chain.height + 150, &tx.serialize(), &mut rng)
                    .unwrap();
                signs += 1;
            }
            Action::Rebroadcast { kind: EscrowIxKind::Claim, txs } => {
                assert!(!txs.is_empty());
                rebroadcasts += 1;
            }
            other => panic!("unexpected {other:?} at step {i}"),
        }
    }
    assert!(signs >= 4, "overlapping re-signs on the cadence ({signs})");
    assert!(rebroadcasts >= 4, "identical bytes rebroadcast between re-signs ({rebroadcasts})");
    assert!(w.bob.session.as_ref().unwrap().wal_state().in_flight.len() >= 4, "attempts overlap in flight");
    assert!(
        fees_healthy.windows(2).all(|f| f[1] > f[0]) && !fees_healthy.is_empty(),
        "healthy-quorum retries strictly escalate: {fees_healthy:?}"
    );
    assert!(
        !fees_outage.is_empty() && fees_outage.iter().all(|f| *f >= *fees_healthy.last().unwrap()),
        "quorum-outage retries escalate to max urgency: {fees_outage:?}"
    );
}

/// C-P0-2 / F-P1-01: a torn read (height past `lastValidBlockHeight` but the
/// escrow view older than the height read) never expires `set_ready`, and a
/// missing target view never lets Alice refund before `t_ready_deadline`.
#[test]
fn torn_quorum_read_and_missing_target_view_fail_closed() {
    let mut w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("torn");
    let auth = w.alice.root.alice_refund_auth(0);
    let payer = parnote_sdk_core::keys::address(&auth);
    // Alice opens through the normal pipeline.
    w.step(Role::Alice);
    w.tick();
    assert_eq!(w.chain.status, Some(Status::Open));
    w.target.locks.push(("lock-0".into(), Some(w.target.tip)));
    w.target.visible_at.push(0);
    w.target.tip += 30;
    let mut lvbh = 0;
    for i in 0..8u64 {
        let mut o = w.observe(&w.alice);
        o.monotonic_ms = i * 1_000;
        let s = w.alice.session.as_mut().unwrap();
        if let Action::Escrow(EscrowIxKind::SetReady) = s.decide(&o, &mut rng).unwrap() {
            s.prepare(&Action::Escrow(EscrowIxKind::SetReady), &payer, &mut rng).unwrap();
            lvbh = w.chain.height + 150;
            assert!(
                s.mark_signed(EscrowIxKind::SetReady, &[2; 64], w.chain.height + 10_000, &[], &mut rng).is_err(),
                "an inflated lastValidBlockHeight is refused"
            );
            s.mark_signed(EscrowIxKind::SetReady, &[2; 64], lvbh, &[], &mut rng).unwrap();
            break;
        }
        w.target.tip += 1;
    }
    assert!(lvbh > 0, "set_ready was signed");
    // Past t_ready_deadline, the height is past lvbh, but the state read is torn (older slot).
    w.chain.now = w.terms.t_ready_deadline + 120;
    w.chain.height = lvbh + 10;
    let mut o = w.observe(&w.alice);
    o.quorum.as_mut().unwrap().min_slot = lvbh - 50;
    o.target.as_mut().unwrap().lock = LockVerdict::NotFound;
    let a = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
    assert!(!matches!(a, Action::Escrow(EscrowIxKind::Refund)), "torn read never expires set_ready: {a:?}");
    assert!(w.alice.session.as_ref().unwrap().wal_state().in_flight.iter().any(|f| f.kind == EscrowIxKind::SetReady));
    // An ordered read (state slot >= height slot) expires it.
    let mut o = w.observe(&w.alice);
    o.target.as_mut().unwrap().lock = LockVerdict::NotFound;
    let a = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
    assert_eq!(a, Action::Escrow(EscrowIxKind::Refund));

    // Missing target view before t_ready_deadline: never refund.
    let mut w = World::new(Scenario::Happy);
    w.step(Role::Alice);
    w.tick();
    w.chain.now = w.terms.t0 + 120;
    let mut o = w.observe(&w.alice);
    o.target = None;
    let a = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
    assert!(matches!(a, Action::Wait(_)), "missing target view fails closed: {a:?}");
    let mut o = w.observe(&w.alice);
    o.target.as_mut().unwrap().lock = LockVerdict::NotFound;
    let a = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
    assert_eq!(a, Action::Escrow(EscrowIxKind::Refund), "an observed absence allows the refund");
}

/// F-P1-05 / C-P1-3: chain-ahead reconciliation. A WAL restored from a backup
/// that lacks `set_ready` while the chain is `Ready` switches Alice to the
/// recovered rules (durably).
#[test]
fn chain_ahead_of_wal_switches_to_recovered_rules() {
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Ready);
    w.chain.tcd = START + 10_000;
    let mut rng = TestRng::new("ahead");
    let o = w.observe(&w.alice);
    let (key, id) = (w.wal_key_a, w.swap_id());
    let s = w.alice.session.as_mut().unwrap();
    let _ = s.decide(&o, &mut rng).unwrap();
    assert!(s.is_recovered(), "chain ahead of the WAL");
    assert!(matches!(durable_records(s, key, id).last(), Some(WalRecord::Recovered { .. })));
}

/// C-P2-3: the revealed scalar is durable, and in-flight `settle_to_pool`
/// blocks a conflicting `settle_public`.
#[test]
fn revealed_scalar_survives_restart_and_settle_to_pool_in_flight_blocks() {
    let mut w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("revealed");
    w.chain.status = Some(Status::Claimed);
    let sc = parnote_sdk_core::crypto::ed25519::SwapScalars::derive(
        parnote_sdk_core::crypto::ed25519::SwapRole::Bob,
        &w.bob.root.swap_seed().0,
        &w.dep.program_id.0,
        &w.terms.bob_salt,
    )
    .unwrap();
    w.chain.revealed = sc.s.to_bytes();
    let o = w.observe(&w.alice);
    let _ = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
    assert_eq!(w.alice.session.as_ref().unwrap().revealed(), Some(sc.s.to_bytes()));
    w.restart(Role::Alice, Fault::AfterSync);
    assert_eq!(w.alice.session.as_ref().unwrap().revealed(), Some(sc.s.to_bytes()), "durable across restarts");
    // Bob won: settle_to_pool in flight blocks settle_public.
    let o = w.observe(&w.bob);
    let h = w.chain.height;
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::SettlePublic));
    s.mark_signed(EscrowIxKind::SettleToPool, &[3; 64], h + 150, &[], &mut rng).unwrap();
    let a = s.decide(&o, &mut rng).unwrap();
    assert_eq!(a, Action::Wait("settlement in flight"));
}

/// F-P2-07: `NeedsUser` holds on every tick while the rule holds until the
/// WAL-persisted confirmation, and `prepare` only accepts the action the last
/// `decide` returned.
#[test]
fn needs_user_holds_until_confirmed_and_prepare_needs_a_decision() {
    let mut w = World::new(Scenario::RefundFromReady);
    let mut rng = TestRng::new("sticky");
    // Run the real pipeline until Ready (Alice signed set_ready, Bob is silent).
    while w.chain.status != Some(Status::Ready) {
        w.step(Role::Alice);
        w.step(Role::Bob);
        w.tick();
    }
    // A fresh process near t2: the fresh timer cannot finish before t2 - 900.
    w.restart(Role::Alice, Fault::AfterSync);
    w.chain.tcd = w.terms.t2 - 3_000;
    w.chain.now = w.terms.t2 - 1_500;
    let payer = Pubkey([0x50; 32]);
    for i in 0..3u64 {
        let mut o = w.observe(&w.alice);
        o.monotonic_ms = i;
        assert!(matches!(w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap(), Action::NeedsUser(_)));
    }
    let s = w.alice.session.as_mut().unwrap();
    assert!(s.prepare(&Action::Escrow(EscrowIxKind::Refund), &payer, &mut rng).is_err(), "no decision token");
    s.confirm_user(parnote_sdk_core::swap::UserConfirmation::RefundFromReadyWithoutFullTimer, &mut rng).unwrap();
    let o = w.observe(&w.alice);
    let a = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
    assert_eq!(a, Action::Escrow(EscrowIxKind::Refund));
    let s = w.alice.session.as_mut().unwrap();
    s.prepare(&a, &payer, &mut rng).unwrap();
    assert!(s.prepare(&a, &payer, &mut rng).is_err(), "the decision token is single use");
}

/// P3-2: the item 2 timer rule is recomputed live (never latched), and an
/// unknown `LastRestartSlot` returns `Wait` instead of `NeedsUser`, so a
/// headless daemon that later observes post-restart grace still refunds
/// automatically past `t2 - 900` without any user decision.
#[test]
fn needs_user_waits_for_last_restart_slot_and_is_never_latched() {
    let mut w = World::new(Scenario::RefundFromReady);
    let mut rng = TestRng::new("live-needs-user");
    while w.chain.status != Some(Status::Ready) {
        w.step(Role::Alice);
        w.step(Role::Bob);
        w.tick();
    }
    w.restart(Role::Alice, Fault::AfterSync);
    w.chain.tcd = w.terms.t2 - 3_000;
    w.chain.now = w.terms.t2 - 1_500;
    const SLOT: u64 = 50_000_000;
    let lrs = SLOT - 1_000;
    let mk = |w: &World, now: i64, mono: u64, slot: u64, lrs: Option<u64>| {
        let mut o = w.observe(&w.alice);
        let q = o.quorum.as_mut().unwrap();
        q.clocks = Clocks { now_lo: now - 5, now_hi: now };
        q.min_slot = slot;
        o.device_utc = now;
        o.monotonic_ms = mono;
        o.last_restart_slot = lrs;
        o
    };
    let now = w.chain.now;
    // (a) Unknown LastRestartSlot: wait for it rather than asking the user.
    let o = mk(&w, now, 0, SLOT, None);
    let s = w.alice.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Wait("waiting for LastRestartSlot observation"));
    // (b) No restart (Some(0)): the fresh timer cannot finish before t2 - 900 -> NeedsUser.
    let o = mk(&w, now + 1, 1_000, SLOT, Some(0));
    let s = w.alice.session.as_mut().unwrap();
    assert!(matches!(s.decide(&o, &mut rng).unwrap(), Action::NeedsUser(_)));
    // (c) A restart observed on the next tick opens grace with slot headroom: NeedsUser is
    //     not latched; the full timer runs and the refund is automatic past t2 - 900.
    let o = mk(&w, now + 2, 2_000, SLOT, Some(lrs));
    let s = w.alice.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Wait("waiting for claim or the refund window"));
    let timer_ms = (w.terms.claim_window as u64 + 60) * 1_000;
    let late = w.terms.t2 + 600;
    let o = mk(&w, late, timer_ms, SLOT + 5_000, Some(lrs));
    let s = w.alice.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Refund));
    assert!(s.wal_state().user_confirmed.is_empty(), "no user decision was needed");
}

/// P1-3: `claim(s_b)` from `Ready` is an active-swap exit for Bob: local
/// wall-clock skew above `SDK_CLOCK_SKEW_MAX` never blocks it (only the RPC
/// clock spread does), while new risk entry (`open_swap_public`,
/// `fund_swap_from_pool`) still requires sane clocks and `close_unfunded`
/// stays skew-exempt.
#[test]
fn skew_blocks_only_risk_entry_never_bob_claim() {
    use parnote_sdk_core::consts::SDK_CLOCK_SKEW_MAX;
    // Bob claim with a device clock 500 s behind the quorum.
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Ready);
    w.chain.tcd = START + 7_200;
    let mut rng = TestRng::new("skew-split");
    let auth = w.bob.root.bob_claim_auth(0);
    let payer = parnote_sdk_core::keys::address(&auth);
    {
        let mut o = w.observe(&w.bob);
        o.quorum.as_mut().unwrap().state = Some(EscrowState::Full(open_full(&w)));
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Lock);
        s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
        s.mark_lock_sent("lock-0", &mut rng).unwrap();
    }
    let mut o = w.observe(&w.bob);
    o.quorum.as_mut().unwrap().clocks = Clocks { now_lo: START - 5, now_hi: START };
    o.device_utc = START - 4 * SDK_CLOCK_SKEW_MAX;
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim), "skew never blocks claim");
    // An RPC clock spread above 30 s still vetoes the initial claim.
    o.quorum.as_mut().unwrap().clocks = Clocks { now_lo: START - 100, now_hi: START };
    let s = w.bob.session.as_mut().unwrap();
    assert!(matches!(s.decide(&o, &mut rng).unwrap(), Action::Wait(_)));

    // Alice opening (absent state): risk entry needs sane clocks.
    let w = World::new(Scenario::Happy);
    let mut sa = SwapSession::create(
        MemWal::default(),
        w.wal_key_a,
        Role::Alice,
        w.terms.clone(),
        0,
        Some(EscrowIxKind::OpenSwapPublic),
        &w.alice.root.swap_seed(),
        &w.params_a,
        &mut rng,
    )
    .unwrap();
    let now = w.terms.t0 - 3_000;
    let mut o = obs_at(&w, &w.alice, None, now, 0);
    o.device_utc = now + SDK_CLOCK_SKEW_MAX + 1;
    assert_eq!(sa.decide(&o, &mut rng).unwrap(), Action::Wait("clock veto on opening"));
    o.device_utc = now - 5 + SDK_CLOCK_SKEW_MAX;
    assert_eq!(sa.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::OpenSwapPublic));

    // Unfunded state: funding is risk entry, close_unfunded is not.
    let mut unf = open_full(&w);
    unf.status = Status::Unfunded;
    let mut o = obs_at(&w, &w.alice, Some(EscrowState::Full(unf.clone())), now, 1);
    o.device_utc = now - SDK_CLOCK_SKEW_MAX - 1;
    assert_eq!(sa.decide(&o, &mut rng).unwrap(), Action::Wait("clock veto on funding"));
    o.device_utc = now;
    assert_eq!(sa.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::OpenSwapPublic));
    let mut o = obs_at(&w, &w.alice, Some(EscrowState::Full(unf)), w.terms.t0 + 5, 2);
    o.device_utc = w.terms.t0 + 10 * SDK_CLOCK_SKEW_MAX;
    assert_eq!(sa.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::CloseUnfunded));
}

/// F-P2-07 item 4: the stored `MakerBobForSolTaker` profile (3,600 s) is
/// enforced again when Bob locks.
#[test]
fn maker_bob_profile_floor_is_enforced_at_lock_time() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("profile");
    let mut p = w.params_b.clone();
    p.t0_profile = T0Profile::MakerBobForSolTaker;
    let mut s = SwapSession::create(
        MemWal::default(),
        [9; 32],
        Role::Bob,
        w.terms.clone(),
        0,
        None,
        &w.bob.root.swap_seed(),
        &p,
        &mut rng,
    )
    .unwrap();
    // t0 - now = 2,000 s: fine for 900 s, too close for 3,600 s.
    let now = w.terms.t0 - 2_000;
    let mut o = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), now, 0);
    o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
    assert!(!matches!(s.decide(&o, &mut rng).unwrap(), Action::Lock));
    let durable = MemWal { durable: s.wal().storage().durable.clone(), ..Default::default() };
    let s2 =
        SwapSession::resume(durable, [9; 32], w.swap_id(), &w.bob.root.swap_seed(), &w.params_b, &mut rng).unwrap();
    assert_eq!(s2.t0_profile(), T0Profile::MakerBobForSolTaker, "the profile is durable");
}

/// R2-F-P1-02: after `SECRET_BROADCAST` at `H_0`, a prolonged quorum outage
/// (> 100 blocks) MUST NOT cause `mark_signed` to refuse honest re-signs at
/// `H_0 + 100 + 150`, while non-secret instructions (`SetReady`) still fail
/// closed with `NotYet` when quorum height is absent.
#[test]
fn secret_resigns_succeed_after_prolonged_quorum_outage() {
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Ready);
    w.chain.tcd = START + 1_800;
    let mut rng = TestRng::new("r2-outage");
    let auth = w.bob.root.bob_claim_auth(0);
    let payer = parnote_sdk_core::keys::address(&auth);
    // Bob locks so he can claim.
    {
        let mut o = w.observe(&w.bob);
        o.quorum.as_mut().unwrap().state = Some(EscrowState::Full(open_full(&w)));
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Lock);
        s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
        s.mark_lock_sent("lock-0", &mut rng).unwrap();
    }
    let h0 = w.chain.height;
    // Attempt 1 at H_0 with healthy quorum: records SECRET_BROADCAST(Claim).
    {
        let o = w.observe(&w.bob);
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
        let Prepared::Escrow { ixs, .. } = s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).unwrap()
        else {
            unreachable!()
        };
        let mut tx = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, [1; 32]).unwrap());
        tx.sign(&[&auth]).unwrap();
        s.mark_signed(EscrowIxKind::Claim, &tx.signature(), h0 + 150, &tx.serialize(), &mut rng).unwrap();
    }
    // Quorum drops completely for > 100 blocks (chain height advances by +100).
    w.chain.height = h0 + 100;
    let mut o_outage = w.observe(&w.bob);
    o_outage.quorum = None;
    o_outage.quorum_height = None;
    o_outage.monotonic_ms = 30_000; // past SECRET_RESIGN_INTERVAL_MS (25s)
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.decide(&o_outage, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
    let Prepared::Escrow { ixs, fee_policy, .. } =
        s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).unwrap()
    else {
        unreachable!()
    };
    // R2-N-P2-02: clearing last_clocks on outage maps secs_left -> None -> max urgency (percentile 95)!
    assert_eq!(fee_policy.percentile, 95, "quorum outage escalates priority fee to maximum urgency");
    let mut tx2 = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, [2; 32]).unwrap());
    tx2.sign(&[&auth]).unwrap();
    // H_0 + 100 + 150 = H_0 + 250 > H_0 + 214 (would have been vetoed by stale H_0!).
    s.mark_signed(EscrowIxKind::Claim, &tx2.signature(), h0 + 100 + 150, &tx2.serialize(), &mut rng)
        .expect("secret re-sign during >100-block quorum outage must succeed");
    // Meanwhile a non-secret instruction (`SetReady`) fails closed with NotYet when quorum_height is None!
    let mut o_a = w.observe(&w.alice);
    o_a.quorum = None;
    o_a.quorum_height = None;
    let sa = w.alice.session.as_mut().unwrap();
    let _ = sa.decide(&o_a, &mut rng).unwrap();
    assert!(
        matches!(
            sa.mark_signed(EscrowIxKind::SetReady, &[9; 64], h0 + 250, &[], &mut rng),
            Err(parnote_sdk_core::Error::NotYet(_))
        ),
        "non-secret instruction fails closed when quorum_height is absent"
    );
}

/// Clock-halt hardened claim cutoffs (Section 6.4 items 3 and 5): the initial
/// `claim(s_b)` needs both clocks before `tcd - 600` (`SDK_CLAIM_CUTOFF`); once
/// `SECRET_BROADCAST(claim)` is durable, fresh re-signs continue until either
/// clock reaches `tcd - 120` (`SDK_CLAIM_RETRY_CUTOFF`) and identical signed
/// bytes are rebroadcast until either clock reaches `tcd`, so an already-public
/// `s_b` is never abandoned early.
#[test]
fn claim_resign_cutoff_never_signs_inside_final_window() {
    use parnote_sdk_core::consts::{SDK_CLAIM_CUTOFF, SDK_CLAIM_RETRY_CUTOFF, SDK_CLOCK_SKEW_MAX};
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Ready);
    let tcd = START + 1_800;
    w.chain.tcd = tcd;
    let mut rng = TestRng::new("razzer-r2-p1");
    let auth = w.bob.root.bob_claim_auth(0);
    let payer = parnote_sdk_core::keys::address(&auth);
    {
        let mut o = w.observe(&w.bob);
        o.quorum.as_mut().unwrap().state = Some(EscrowState::Full(open_full(&w)));
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Lock);
        s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
        s.mark_lock_sent("lock-0", &mut rng).unwrap();
    }
    let at = |w: &mut World, now: i64, mono: u64| {
        w.chain.height += 20;
        let mut o = w.observe(&w.bob);
        o.quorum.as_mut().unwrap().clocks = Clocks { now_lo: now - 5, now_hi: now };
        o.device_utc = now;
        o.monotonic_ms = mono;
        o
    };
    let outage = |w: &World, device_utc: i64, mono: u64| {
        let mut o = w.observe(&w.bob);
        o.quorum = None;
        o.quorum_height = None;
        o.device_utc = device_utc;
        o.monotonic_ms = mono;
        o
    };
    let mut bh = 0u8;
    let mut sign = |s: &mut SwapSession<MemWal>, rng: &mut TestRng, height: u64| {
        let Prepared::Escrow { ixs, .. } = s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, rng).unwrap() else {
            unreachable!()
        };
        bh += 1;
        let mut tx = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, [bh; 32]).unwrap());
        tx.sign(&[&auth]).unwrap();
        s.mark_signed(EscrowIxKind::Claim, &tx.signature(), height + 150, &tx.serialize(), rng).unwrap();
    };
    // Initial claim (records SECRET_BROADCAST(claim) with the observed tcd).
    let o = at(&mut w, START, 0);
    let h = w.chain.height;
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
    sign(s, &mut rng, h);
    assert_eq!(s.wal_state().secret_t_claim_deadline, Some(tcd));
    // (a) Re-signs continue inside the old 600 s band (the 30 s cadence elapsed each time).
    for (i, now) in
        [tcd - SDK_CLAIM_CUTOFF - 1, tcd - SDK_CLAIM_CUTOFF, tcd - SDK_CLAIM_RETRY_CUTOFF - 1].into_iter().enumerate()
    {
        let o = at(&mut w, now, 30_000 * (i as u64 + 1));
        let h = w.chain.height;
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(
            s.decide(&o, &mut rng).unwrap(),
            Action::Escrow(EscrowIxKind::Claim),
            "re-sign at tcd - {}",
            tcd - now
        );
        sign(s, &mut rng, h);
    }
    // (b) Inside [tcd - 120, tcd): no fresh signing, only identical bytes are rebroadcast.
    for (i, now) in [tcd - SDK_CLAIM_RETRY_CUTOFF, tcd - 60, tcd - 1].into_iter().enumerate() {
        let o = at(&mut w, now, 120_000 + 30_000 * i as u64);
        let s = w.bob.session.as_mut().unwrap();
        assert!(
            matches!(s.decide(&o, &mut rng).unwrap(), Action::Rebroadcast { kind: EscrowIxKind::Claim, .. }),
            "only rebroadcast at tcd - {}",
            tcd - now
        );
        assert!(s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).is_err());
    }
    // (c) At tcd on either clock every send stops.
    let o = at(&mut w, tcd, 210_000);
    let s = w.bob.session.as_mut().unwrap();
    assert!(matches!(s.decide(&o, &mut rng).unwrap(), Action::Wait(_)), "quorum clock at tcd stops claim sends");
    let mut o = at(&mut w, tcd - 300, 215_000);
    o.device_utc = tcd;
    let s = w.bob.session.as_mut().unwrap();
    assert!(matches!(s.decide(&o, &mut rng).unwrap(), Action::Wait(_)), "local wall clock at tcd stops claim sends");
    // A lagged RPC clock never extends re-signs past the local wall clock's tcd - 120.
    let mut o = at(&mut w, tcd - 900, 220_000);
    o.device_utc = tcd - SDK_CLAIM_RETRY_CUTOFF;
    let s = w.bob.session.as_mut().unwrap();
    assert!(matches!(s.decide(&o, &mut rng).unwrap(), Action::Rebroadcast { kind: EscrowIxKind::Claim, .. }));
    // (d) Quorum outage: a fresh re-sign needs device_utc < tcd - 120 - 120; inside
    //     [tcd - 240, tcd) only pre-cutoff bytes are rebroadcast; at >= tcd all sends stop.
    let o = outage(&w, tcd - SDK_CLAIM_RETRY_CUTOFF - SDK_CLOCK_SKEW_MAX, 230_000);
    let s = w.bob.session.as_mut().unwrap();
    assert!(matches!(s.decide(&o, &mut rng).unwrap(), Action::Rebroadcast { kind: EscrowIxKind::Claim, .. }));
    let o = outage(&w, tcd, 232_000);
    let s = w.bob.session.as_mut().unwrap();
    assert!(matches!(s.decide(&o, &mut rng).unwrap(), Action::Wait(_)));
    let o = outage(&w, tcd - SDK_CLAIM_RETRY_CUTOFF - SDK_CLOCK_SKEW_MAX - 1, 235_000);
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
    assert_eq!(s.wal_state().ever_signed.iter().filter(|k| **k == EscrowIxKind::Claim).count(), 4);
    assert!(s.wal_state().in_flight.iter().any(|f| f.kind == EscrowIxKind::Claim));
}

/// `SDK_CLAIM_SLOT_STALL_MS` without a quorum view: a single reachable
/// safety-route endpoint that still reports slot progress keeps `claim`
/// retries alive during a one-operator outage; the stall veto fires only when
/// every source shows zero slot movement for `> 30 s`.
#[test]
fn claim_retry_survives_single_operator_outage_with_safety_slot_progress() {
    use parnote_sdk_core::consts::SDK_CLAIM_SLOT_STALL_MS;
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Ready);
    let tcd = START + 7_200;
    w.chain.tcd = tcd;
    let mut rng = TestRng::new("safety-slot");
    let auth = w.bob.root.bob_claim_auth(0);
    let payer = parnote_sdk_core::keys::address(&auth);
    {
        let mut o = w.observe(&w.bob);
        o.quorum.as_mut().unwrap().state = Some(EscrowState::Full(open_full(&w)));
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Lock);
        s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
        s.mark_lock_sent("lock-0", &mut rng).unwrap();
    }
    let mut o = w.observe(&w.bob);
    o.quorum.as_mut().unwrap().clocks = Clocks { now_lo: START - 5, now_hi: START };
    o.device_utc = START;
    o.monotonic_ms = 0;
    let h = w.chain.height;
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
    let Prepared::Escrow { ixs, .. } = s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).unwrap()
    else {
        unreachable!()
    };
    let mut tx = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, [7; 32]).unwrap());
    tx.sign(&[&auth]).unwrap();
    s.mark_signed(EscrowIxKind::Claim, &tx.signature(), h + 150, &tx.serialize(), &mut rng).unwrap();
    let base_slot = w.chain.height;
    let outage = |mono: u64, safety_slot: Option<u64>| Observation {
        device_utc: START + (mono / 1000) as i64,
        monotonic_ms: mono,
        safety_slot,
        last_restart_slot: None,
        ..Default::default()
    };
    // 31 s into a one-operator outage, a safety endpoint still reports new slots: retries continue.
    let mut slot = base_slot;
    for mono in (5_000..=SDK_CLAIM_SLOT_STALL_MS + 31_000).step_by(5_000) {
        slot += 12;
        let a = s.decide(&outage(mono, Some(slot)), &mut rng).unwrap();
        assert!(
            matches!(a, Action::Escrow(EscrowIxKind::Claim) | Action::Rebroadcast { kind: EscrowIxKind::Claim, .. }),
            "retry must continue at {mono} ms, got {a:?}"
        );
        if a == Action::Escrow(EscrowIxKind::Claim) {
            let Prepared::Escrow { ixs, .. } = s.prepare(&a, &payer, &mut rng).unwrap() else { unreachable!() };
            let mut tx = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, [mono as u8; 32]).unwrap());
            tx.sign(&[&auth]).unwrap();
            s.mark_signed(EscrowIxKind::Claim, &tx.signature(), h + 150, &tx.serialize(), &mut rng).unwrap();
        }
    }
    // Every source frozen (the same slot repeated) for > 30 s: the stall veto fires.
    let frozen_since = SDK_CLAIM_SLOT_STALL_MS + 31_000;
    let a = s.decide(&outage(frozen_since + 10_000, Some(slot)), &mut rng).unwrap();
    assert!(!matches!(a, Action::Wait(_)), "10 s without progress is not a stall");
    let a = s.decide(&outage(frozen_since + SDK_CLAIM_SLOT_STALL_MS + 1, Some(slot)), &mut rng).unwrap();
    assert_eq!(a, Action::Wait("claim resend aborted: Solana slot progression stalled > 30s"));
    // Progress resumes on the safety route: retries resume.
    let a = s.decide(&outage(frozen_since + SDK_CLAIM_SLOT_STALL_MS + 2_000, Some(slot + 1)), &mut rng).unwrap();
    assert!(!matches!(a, Action::Wait(_)), "progress resumed");
}

/// `t_claim_deadline` is persisted with `SECRET_BROADCAST(claim)` and restored
/// on resume, so already-signed `claim` bytes are rebroadcast (and re-signs
/// gated on the right deadline) right after a restart, before any quorum view.
#[test]
fn claim_tcd_persists_in_wal_and_restores_on_resume() {
    use parnote_sdk_core::consts::{SDK_CLAIM_RETRY_CUTOFF, SDK_CLOCK_SKEW_MAX};
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Ready);
    let tcd = START + 7_200;
    w.chain.tcd = tcd;
    let mut rng = TestRng::new("tcd-wal");
    let auth = w.bob.root.bob_claim_auth(0);
    let payer = parnote_sdk_core::keys::address(&auth);
    {
        let mut o = w.observe(&w.bob);
        o.quorum.as_mut().unwrap().state = Some(EscrowState::Full(open_full(&w)));
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Lock);
        s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
        s.mark_lock_sent("lock-0", &mut rng).unwrap();
    }
    let mut o = w.observe(&w.bob);
    o.quorum.as_mut().unwrap().clocks = Clocks { now_lo: START - 5, now_hi: START };
    o.device_utc = START;
    let h = w.chain.height;
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
    let Prepared::Escrow { ixs, .. } = s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).unwrap()
    else {
        unreachable!()
    };
    let mut tx = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, [7; 32]).unwrap());
    tx.sign(&[&auth]).unwrap();
    s.mark_signed(EscrowIxKind::Claim, &tx.signature(), h + 150, &tx.serialize(), &mut rng).unwrap();
    let (key_b, id) = (w.wal_key_b, w.swap_id());
    let recs = durable_records(w.bob.session.as_ref().unwrap(), key_b, id);
    assert!(recs.contains(&WalRecord::SecretBroadcast { kind: SecretKind::Claim, t_claim_deadline: Some(tcd) }));
    // Restart with the WAL intact; the first observation has no quorum view.
    w.restart(Role::Bob, Fault::AfterSync);
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.wal_state().secret_t_claim_deadline, Some(tcd));
    let outage = |device_utc: i64, mono: u64| Observation { device_utc, monotonic_ms: mono, ..Default::default() };
    // Before tcd - 240 on the device clock: a fresh re-sign (the persisted deadline gates it).
    let a = s.decide(&outage(tcd - SDK_CLAIM_RETRY_CUTOFF - SDK_CLOCK_SKEW_MAX - 1, 0), &mut rng).unwrap();
    assert_eq!(a, Action::Escrow(EscrowIxKind::Claim));
    // Inside [tcd - 240, tcd): identical bytes only.
    let a = s.decide(&outage(tcd - 60, 1_000), &mut rng).unwrap();
    assert!(matches!(a, Action::Rebroadcast { kind: EscrowIxKind::Claim, ref txs } if txs == &vec![tx.serialize()]));
    // At tcd: nothing.
    let a = s.decide(&outage(tcd, 2_000), &mut rng).unwrap();
    assert!(matches!(a, Action::Wait(_)));
}

/// Back-compatibility: a `SECRET_BROADCAST(claim)` record written before the
/// `t_claim_deadline` field existed decodes with `None`, records without the
/// field keep their exact earlier encoding, and a legacy session resumed with
/// an unknown deadline still rebroadcasts its identical signed bytes (never a
/// fresh re-sign) instead of blocking until a quorum view.
#[test]
fn legacy_secret_broadcast_without_tcd_still_rebroadcasts() {
    let legacy: WalRecord = serde_json::from_str(r#"{"SecretBroadcast":{"kind":"Claim"}}"#).unwrap();
    assert_eq!(legacy, WalRecord::SecretBroadcast { kind: SecretKind::Claim, t_claim_deadline: None });
    assert_eq!(
        serde_json::to_string(&WalRecord::SecretBroadcast { kind: SecretKind::Refund, t_claim_deadline: None })
            .unwrap(),
        r#"{"SecretBroadcast":{"kind":"Refund"}}"#
    );
    let with: WalRecord =
        serde_json::from_str(r#"{"SecretBroadcast":{"kind":"Claim","t_claim_deadline":1234}}"#).unwrap();
    assert_eq!(with, WalRecord::SecretBroadcast { kind: SecretKind::Claim, t_claim_deadline: Some(1234) });

    // A legacy-shaped session state: the claim secret is broadcast, the deadline is unknown.
    let mut w = World::new(Scenario::Happy);
    w.chain.status = Some(Status::Ready);
    w.chain.tcd = START + 7_200;
    let mut rng = TestRng::new("legacy-tcd");
    let auth = w.bob.root.bob_claim_auth(0);
    let payer = parnote_sdk_core::keys::address(&auth);
    {
        let mut o = w.observe(&w.bob);
        o.quorum.as_mut().unwrap().state = Some(EscrowState::Full(open_full(&w)));
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Lock);
        s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
        s.mark_lock_sent("lock-0", &mut rng).unwrap();
    }
    let mut o = w.observe(&w.bob);
    o.quorum.as_mut().unwrap().clocks = Clocks { now_lo: START - 5, now_hi: START };
    o.device_utc = START;
    let h = w.chain.height;
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
    let Prepared::Escrow { ixs, .. } = s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).unwrap()
    else {
        unreachable!()
    };
    let mut tx = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, [7; 32]).unwrap());
    tx.sign(&[&auth]).unwrap();
    s.mark_signed(EscrowIxKind::Claim, &tx.signature(), h + 150, &tx.serialize(), &mut rng).unwrap();
    // Rewrite the durable WAL as a pre-field WAL (no persisted deadline) and resume from it.
    let (key_b, id) = (w.wal_key_b, w.swap_id());
    let recs = durable_records(w.bob.session.as_ref().unwrap(), key_b, id);
    let mut legacy_wal =
        SwapWal::<MemWal, WalRecord>::create(MemWal::default(), w.wal_key_b, w.swap_id(), &mut rng).unwrap();
    for r in &recs {
        let r = match r {
            WalRecord::SecretBroadcast { kind, .. } => {
                WalRecord::SecretBroadcast { kind: *kind, t_claim_deadline: None }
            }
            other => other.clone(),
        };
        legacy_wal.append(&r, &mut rng).unwrap();
    }
    let storage = MemWal { durable: legacy_wal.storage().durable.clone(), ..Default::default() };
    let mut s =
        SwapSession::resume(storage, w.wal_key_b, w.swap_id(), &w.bob.root.swap_seed(), &w.params_b, &mut rng).unwrap();
    assert_eq!(s.wal_state().secret, Some(SecretKind::Claim));
    assert_eq!(s.wal_state().secret_t_claim_deadline, None);
    let a = s.decide(&Observation { device_utc: START + 10, monotonic_ms: 0, ..Default::default() }, &mut rng).unwrap();
    assert!(matches!(a, Action::Rebroadcast { kind: EscrowIxKind::Claim, ref txs } if txs == &vec![tx.serialize()]));
    assert!(s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).is_err(), "never a fresh re-sign");
}

/// R2-N-P2-03: two-phase `Action::RelayLock` works end-to-end in `World`, is
/// strictly forbidden in `Ready`, and obeys every lock-time guard in `Open`
/// (falling back to `ReconcileLock` when any guard fails).
#[test]
fn two_phase_relay_lock_and_guard_refusals() {
    // 1. Happy path with two-phase lock in World.
    let mut w = World::new(Scenario::Happy);
    w.bob.two_phase_lock = true;
    w.run();
    assert_eq!(w.verdict().unwrap(), (Outcome::AliceGotTarget, Outcome::BobGotSol));

    // 2. Guard refusals for persisted `TargetLockBuilt`:
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("relay-guards");
    let payer = w.terms.bob_claim_auth;
    let mk_built_bob = |rng: &mut TestRng| {
        let mut s = SwapSession::create(
            MemWal::default(),
            w.wal_key_b,
            Role::Bob,
            w.terms.clone(),
            0,
            None,
            &w.bob.root.swap_seed(),
            &w.params_b,
            rng,
        )
        .unwrap();
        let mut o = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        assert_eq!(s.decide(&o, rng).unwrap(), Action::Lock);
        s.prepare(&Action::Lock, &payer, rng).unwrap();
        s.mark_lock_built("lock-meta-hash", b"metadata-bytes", rng).unwrap();
        s
    };

    // (a) In `Open` with all guards satisfied -> RelayLock.
    let mut s = mk_built_bob(&mut rng);
    let mut o_ok = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
    o_ok.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
    assert_eq!(s.decide(&o_ok, &mut rng).unwrap(), Action::RelayLock);

    // (b) Past t0 - 300 -> ReconcileLock (never RelayLock!).
    let mut o_late = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), w.terms.t0 - 200, 0);
    o_late.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
    assert_eq!(s.decide(&o_late, &mut rng).unwrap(), Action::ReconcileLock);

    // (c) Target chain paused -> ReconcileLock.
    let mut o_paused = o_ok.clone();
    o_paused.target.as_mut().unwrap().paused = true;
    assert_eq!(s.decide(&o_paused, &mut rng).unwrap(), Action::ReconcileLock);

    // (d) Clock veto -> ReconcileLock.
    let mut o_skew = o_ok.clone();
    o_skew.device_utc += 10_000;
    assert_eq!(s.decide(&o_skew, &mut rng).unwrap(), Action::ReconcileLock);

    // (e) In `Ready` -> ReconcileLock (NEVER RelayLock!).
    let mut ready_full = open_full(&w);
    ready_full.status = Status::Ready;
    ready_full.t_claim_deadline = START + 1_800;
    let mut o_ready = obs_at(&w, &w.bob, Some(EscrowState::Full(ready_full)), START + 60, 0);
    o_ready.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
    assert_eq!(s.decide(&o_ready, &mut rng).unwrap(), Action::ReconcileLock);

    // (f) After `LOCAL_ABORTED` (`authorize_cancel`) -> ReconcileLock (never RelayLock).
    let cancel_ix =
        parnote_sdk_core::escrow::ix::cancel_mutual(&w.dep, &w.terms, &w.terms.addresses(&w.dep.program_id));
    let cancel_msg = Message::compile_legacy(&w.terms.alice_refund_auth, &[cancel_ix], [7; 32]).unwrap();
    let cl = Clocks { now_lo: START - 5, now_hi: START };
    s.authorize_cancel(&cosign(&cancel_msg, &[7; 32], &cl), true, &mut rng).unwrap();
    assert_eq!(s.decide(&o_ok, &mut rng).unwrap(), Action::ReconcileLock);
}

/// R2-C-P1-1 / R2-C-P2-2:
/// - In `Refunded`, unreconciled Bob does NOT error on `LockVerdict::Rejected`
///   and proceeds cleanly to `Action::Sweep`.
/// - Seed-recovered Bob who never locked reconciles to `LockAbsent` -> `Done(Outcome::BobNeverLocked)`.
/// - Unilateral Alice `Status::Ready` does NOT mark intact Bob `recovered`, whereas
///   `Status::Cancelled` without `LOCAL_ABORTED` DOES mark Bob `recovered`.
#[test]
fn refunded_dust_sweep_and_bob_recovery_state_transitions() {
    let mut w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("r2-bob");
    let payer = w.terms.bob_claim_auth;
    let alice_sc = parnote_sdk_core::crypto::ed25519::SwapScalars::derive(
        parnote_sdk_core::crypto::ed25519::SwapRole::Alice,
        &w.alice.root.swap_seed().0,
        &w.dep.program_id.0,
        &w.terms.alice_salt,
    )
    .unwrap();

    // 1. Unreconciled Bob in Refunded with LockVerdict::Rejected proceeds cleanly to Sweep (no Refused loop!).
    {
        let mut o = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        {
            let s = w.bob.session.as_mut().unwrap();
            assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Lock);
            s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
        }
        // Crash before mark_lock_sent; Alice refunds and settles.
        let mut ref_full = open_full(&w);
        ref_full.status = Status::Refunded;
        ref_full.flags = 0x02;
        ref_full.revealed_scalar = alice_sc.s.to_bytes();
        let mut o_ref = obs_at(&w, &w.bob, Some(EscrowState::Full(ref_full)), w.terms.t0 + 2_000, 10_000);
        o_ref.target.as_mut().unwrap().lock = LockVerdict::Rejected { reasons: vec!["dust".into()] };
        let tip = w.target.tip;
        let s = w.bob.session.as_mut().unwrap();
        // Reconcile directly with Rejected does not error in Refunded.
        let a = s.decide(&o_ref, &mut rng).unwrap();
        assert!(
            matches!(a, Action::Wait("sweep jitter") | Action::Sweep),
            "proceeds to sweep instead of looping: {a:?}"
        );
        s.reconcile_lock(
            &LockReconcile {
                view: LockVerdict::Rejected { reasons: vec!["dust".into()] },
                own_outgoing: OwnOutgoing::Unknown,
                tip,
            },
            &mut rng,
        )
        .expect("reconcile_lock never hard-errors on Rejected in Refunded");
        o_ref.device_utc += 3_600; // past sweep jitter
        assert_eq!(s.decide(&o_ref, &mut rng).unwrap(), Action::Sweep);
    }

    // 2. Seed-recovered Bob who never locked reaches ReconcileLock -> LockAbsent -> Done(BobNeverLocked).
    let mut rb = SwapSession::recovered(
        MemWal::default(),
        [0x55; 32],
        Role::Bob,
        w.terms.clone(),
        0,
        &w.bob.root.swap_seed(),
        &w.params_b,
        &mut rng,
    )
    .unwrap();
    let mut ref_full = open_full(&w);
    ref_full.status = Status::Refunded;
    ref_full.flags = 0x02;
    ref_full.revealed_scalar = alice_sc.s.to_bytes();
    let mut o_ref = obs_at(&w, &w.bob, Some(EscrowState::Full(ref_full)), w.terms.t0 + 100, 0);
    o_ref.target.as_mut().unwrap().lock = LockVerdict::NotFound;
    assert_eq!(rb.decide(&o_ref, &mut rng).unwrap(), Action::ReconcileLock);
    rb.reconcile_lock(
        &LockReconcile { view: LockVerdict::NotFound, own_outgoing: OwnOutgoing::Unknown, tip: 500_000 },
        &mut rng,
    )
    .unwrap();
    rb.reconcile_lock(
        &LockReconcile {
            view: LockVerdict::NotFound,
            own_outgoing: OwnOutgoing::Unknown,
            tip: 500_000 + parnote_sdk_core::swap::engine::LOCK_ABSENT_MIN_BLOCKS,
        },
        &mut rng,
    )
    .unwrap();
    assert_eq!(rb.decide(&o_ref, &mut rng).unwrap(), Action::Done(Outcome::BobNeverLocked));

    // 3. Unilateral Alice `Status::Ready` does NOT mark intact Bob `recovered`; `Status::Cancelled` without LOCAL_ABORTED DOES.
    let mut intact_bob = SwapSession::create(
        MemWal::default(),
        [0x66; 32],
        Role::Bob,
        w.terms.clone(),
        0,
        None,
        &w.bob.root.swap_seed(),
        &w.params_b,
        &mut rng,
    )
    .unwrap();
    let mut ready_full = open_full(&w);
    ready_full.status = Status::Ready;
    ready_full.t_claim_deadline = START + 1_800;
    let o_ready = obs_at(&w, &w.bob, Some(EscrowState::Full(ready_full)), START + 60, 0);
    let _ = intact_bob.decide(&o_ready, &mut rng).unwrap();
    assert!(!intact_bob.is_recovered(), "unilateral Alice Ready never marks intact Bob recovered");

    let mut canc_full = open_full(&w);
    canc_full.status = Status::Cancelled;
    let o_canc = obs_at(&w, &w.bob, Some(EscrowState::Full(canc_full)), START + 120, 0);
    let _ = intact_bob.decide(&o_canc, &mut rng).unwrap();
    assert!(intact_bob.is_recovered(), "Cancelled without LOCAL_ABORTED marks Bob recovered");
}

/// R2-C-P2-1 & R2-C-I-1:
/// - `secs_left(Claim)` uses the observed on-chain `EscrowFull.t_claim_deadline`
///   rather than `t_ready_deadline + claim_window`, escalating fees when Alice
///   calls `set_ready` early.
/// - `decide_absent` uses `self.t0_profile.floor_s()` (3,600 s for
///   `MakerBobForSolTaker` rather than hardcoded 900 s).
#[test]
fn claim_fee_uses_observed_t_claim_deadline_and_absent_uses_t0_profile() {
    let mut w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("r2-claim-fee");
    let payer = w.terms.bob_claim_auth;
    // Alice called set_ready early: real t_claim_deadline is START + 1_800,
    // while t_ready_deadline + claim_window is START + 9_000 (2 hours later!).
    let mut o_open = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
    o_open.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
    {
        let s = w.bob.session.as_mut().unwrap();
        assert_eq!(s.decide(&o_open, &mut rng).unwrap(), Action::Lock);
        s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
        s.mark_lock_sent("lock-0", &mut rng).unwrap();
    }

    let mut ready_full = open_full(&w);
    ready_full.status = Status::Ready;
    ready_full.t_claim_deadline = START + 1_800;
    // Now is 700 s before the real `t_claim_deadline` (outside the 600 s initial-claim
    // cutoff and inside the 900 s fee-escalation band, yet still 7,900 s before
    // `t_ready_deadline + claim_window`!).
    let o_urgent = obs_at(&w, &w.bob, Some(EscrowState::Full(ready_full)), START + 1_100, 10_000);
    let s = w.bob.session.as_mut().unwrap();
    assert_eq!(s.decide(&o_urgent, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
    let Prepared::Escrow { fee_policy, escalated, .. } =
        s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).unwrap()
    else {
        unreachable!()
    };
    assert!(escalated, "R3-F-I-02: Claim must mark escalated = true");
    assert_eq!(fee_policy.percentile, 95, "must escalate against real t_claim_deadline (700s left)");
    assert!(
        fee_policy.max_total_lamports
            > parnote_sdk_core::solana::compute_budget::PriorityFeePolicy::default().max_total_lamports
    );

    // R2-C-I-1: Alice with `MakerBobForSolTaker` profile (3,600 s floor) refuses to open when only 2,000 s remain before t0.
    let mut p_cons = w.params_a.clone();
    p_cons.t0_profile = T0Profile::MakerBobForSolTaker;
    let mut sa = SwapSession::create(
        MemWal::default(),
        [0x77; 32],
        Role::Alice,
        w.terms.clone(),
        0,
        Some(EscrowIxKind::OpenSwapPublic),
        &w.alice.root.swap_seed(),
        &p_cons,
        &mut rng,
    )
    .unwrap();
    let o_abs = obs_at(&w, &w.alice, None, w.terms.t0 - 2_000, 0);
    assert_eq!(sa.decide(&o_abs, &mut rng).unwrap(), Action::Done(Outcome::NeverOpened));
}

/// R3-F-P2-02 (C3): A Bob whose WAL was rolled back to before `INTENT_TARGET_LOCK`
/// (only `Negotiated` present) treats a `Pending` or `Confirmed` target-chain lock
/// at `(S, V)` as chain-ahead evidence:
/// - In `Open`: records `Recovered` and adopts the lock instead of double-locking.
/// - In `Ready`: records `Recovered` and claims (`Action::Escrow(Claim)`) on `Confirmed`.
/// - In `Refunded`: sweeps (`Action::Sweep`) instead of returning `Done(BobNeverLocked)`.
#[test]
fn rolled_back_bob_treats_target_lock_as_chain_ahead_across_open_ready_refunded() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("r3-p2-02-bob-rollback");
    let alice_sc = parnote_sdk_core::crypto::ed25519::SwapScalars::derive(
        parnote_sdk_core::crypto::ed25519::SwapRole::Alice,
        &w.alice.root.swap_seed().0,
        &w.params_a.deployment.program_id.0,
        &w.terms.alice_salt,
    )
    .unwrap();

    let fresh_bob = |seed: u8, rng: &mut TestRng| {
        SwapSession::create(
            MemWal::default(),
            [seed; 32],
            Role::Bob,
            w.terms.clone(),
            0,
            None,
            &w.bob.root.swap_seed(),
            &w.params_b,
            rng,
        )
        .unwrap()
    };

    // 1. Carbon S2 M-01: Open + Pending (mempool/unconfirmed) target lock MUST NOT
    //    mark Bob recovered or adopt `lock_tx`; only a `Confirmed` lock triggers
    //    chain-ahead recovery and prevents double-locking.
    let mut bob_open = fresh_bob(0x81, &mut rng);
    let mut o_open = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
    o_open.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
    o_open.target.as_mut().unwrap().lock = LockVerdict::Pending { tx_hash: "tx-bob-mempool".into(), confirmations: 0 };
    // O-F9: never adopt the Pending output, but never double-lock over it either.
    assert_eq!(
        bob_open.decide(&o_open, &mut rng).unwrap(),
        Action::Wait("unconfirmed target-chain lock without local intent")
    );
    assert!(!bob_open.is_recovered(), "unconfirmed Pending lock must not mark Bob recovered");
    assert_eq!(bob_open.wal_state().lock_tx, None, "unconfirmed Pending lock must not be adopted as lock_tx");

    o_open.target.as_mut().unwrap().lock = LockVerdict::Confirmed {
        tx_hash: "tx-bob-lock-1".into(),
        output_key: "out-key-1".into(),
        amount: w.terms.target_amount,
    };
    assert_eq!(bob_open.decide(&o_open, &mut rng).unwrap(), Action::Wait("waiting for Ready"));
    assert!(bob_open.is_recovered(), "Open with confirmed target lock must mark Bob recovered");
    assert_eq!(bob_open.wal_state().lock_tx.as_deref(), Some("tx-bob-lock-1"));

    // 2. Ready + Confirmed target lock -> records Recovered and claims (reproduces Fable PoC).
    let mut bob_ready = fresh_bob(0x82, &mut rng);
    let mut ready_full = open_full(&w);
    ready_full.status = Status::Ready;
    ready_full.t_claim_deadline = START + 1_800;
    let mut o_ready = obs_at(&w, &w.bob, Some(EscrowState::Full(ready_full)), START + 60, 0);
    o_ready.target.as_mut().unwrap().lock = LockVerdict::Confirmed {
        tx_hash: "tx-bob-lock-2".into(),
        output_key: "out-key-2".into(),
        amount: w.terms.target_amount,
    };
    assert_eq!(bob_ready.decide(&o_ready, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
    assert!(bob_ready.is_recovered(), "Ready with confirmed target lock must mark Bob recovered");
    assert_eq!(bob_ready.wal_state().lock_tx.as_deref(), Some("tx-bob-lock-2"));

    // 3. Refunded + Confirmed target lock -> sweeps instead of Done(BobNeverLocked) (Fable PoC).
    let mut bob_ref = fresh_bob(0x83, &mut rng);
    let mut ref_full = open_full(&w);
    ref_full.status = Status::Refunded;
    ref_full.flags = 0x02;
    ref_full.revealed_scalar = alice_sc.s.to_bytes();
    let mut o_ref = obs_at(&w, &w.bob, Some(EscrowState::Full(ref_full.clone())), START + 20_000, 0);
    o_ref.target.as_mut().unwrap().lock = LockVerdict::Confirmed {
        tx_hash: "tx-bob-lock-3".into(),
        output_key: "out-key-3".into(),
        amount: w.terms.target_amount,
    };
    let first = bob_ref.decide(&o_ref, &mut rng).unwrap();
    assert_eq!(first, Action::Wait("sweep jitter"), "must plan sweep rather than Done(BobNeverLocked)");
    assert!(bob_ref.is_recovered());
    let nb = bob_ref.wal_state().sweep_not_before.unwrap();
    // A planned sweep within the jitter range is kept as is.
    let o_same = {
        let mut o = obs_at(&w, &w.bob, Some(EscrowState::Full(ref_full.clone())), START + 20_010, 200);
        o.target.as_mut().unwrap().lock = o_ref.target.as_ref().unwrap().lock.clone();
        o
    };
    assert_eq!(bob_ref.decide(&o_same, &mut rng).unwrap(), Action::Wait("sweep jitter"));
    assert_eq!(bob_ref.wal_state().sweep_not_before, Some(nb));
    // P2-5: a backward device-clock jump of 10 days never parks the sweep: it is
    // re-planned (durably) from the current device clock within the jitter range.
    let jumped = START + 20_000 - 864_000;
    let mut o_jump = o_same.clone();
    o_jump.device_utc = jumped;
    o_jump.monotonic_ms = 300;
    assert_eq!(bob_ref.decide(&o_jump, &mut rng).unwrap(), Action::Wait("sweep jitter"));
    let nb2 = bob_ref.wal_state().sweep_not_before.unwrap();
    assert!(
        (jumped + parnote_sdk_core::consts::SWEEP_JITTER_MIN_S..=jumped + parnote_sdk_core::consts::SWEEP_JITTER_MAX_S)
            .contains(&nb2),
        "re-planned sweep {nb2} must sit in the jitter range of the jumped clock {jumped}"
    );
    let mut o_late = o_jump.clone();
    o_late.device_utc = nb2;
    o_late.monotonic_ms = 400;
    assert_eq!(bob_ref.decide(&o_late, &mut rng).unwrap(), Action::Sweep);
    let _ = bob_ref.decide(&o_ref, &mut rng).unwrap();
    let nb = bob_ref.wal_state().sweep_not_before.unwrap();
    let mut o_sweep = obs_at(&w, &w.bob, Some(EscrowState::Full(ref_full)), nb + 1, 1_000);
    o_sweep.target.as_mut().unwrap().lock = LockVerdict::Confirmed {
        tx_hash: "tx-bob-lock-3".into(),
        output_key: "out-key-3".into(),
        amount: w.terms.target_amount,
    };
    assert_eq!(bob_ref.decide(&o_sweep, &mut rng).unwrap(), Action::Sweep);
}

/// P32-F-P2-03 & R2-P32-C-P2-1: if Alice first observes `Ready` early enough
/// that `first == true` leaves `needs_user = false`, and OS sleep later causes
/// `monotonic_ms` to lag behind cluster `now_hi` so the remaining unelapsed
/// timer `(claim_window + 60) * 1000 - elapsed` can no longer finish before
/// `t2 - 900`, the subsequent `Ready` tick MUST transition to `NeedsUser`.
#[test]
fn lagged_monotonic_timer_on_subsequent_ready_tick_triggers_needs_user() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("p32-sleep-lag-needs-user");
    let mut alice = SwapSession::create(
        MemWal::default(),
        w.wal_key_a,
        Role::Alice,
        w.terms.clone(),
        0,
        Some(EscrowIxKind::OpenSwapPublic),
        &w.alice.root.swap_seed(),
        &w.params_a,
        &mut rng,
    )
    .unwrap();

    let mut ready_full = open_full(&w);
    ready_full.status = Status::Ready;
    ready_full.t_claim_deadline = START + w.terms.claim_window as i64;

    // Tick 1 (first Ready observation): plenty of time before t2 - 900 -> Wait, needs_user = false.
    let o1 = obs_at(&w, &w.alice, Some(EscrowState::Full(ready_full.clone())), START, 10_000);
    assert_eq!(alice.decide(&o1, &mut rng).unwrap(), Action::Wait("waiting for claim or the refund window"));

    // Simulate long device suspend: cluster `now_hi` advances to `t2 - 1_500`
    // (only 600 s left before `t2 - 900`), while monotonic_ms only advanced by
    // 60 s (leaving 1_800 s > 600 s unelapsed on the 1_860 s timer).
    let o2 = obs_at(&w, &w.alice, Some(EscrowState::Full(ready_full)), w.terms.t2 - 1_500, 70_000);
    assert!(
        matches!(alice.decide(&o2, &mut rng).unwrap(), Action::NeedsUser(_)),
        "lagged monotonic timer on subsequent Ready tick must transition to NeedsUser"
    );
}

/// P32-F-I-01: for Bob in `Refunded` with no WAL lock evidence and
/// `obs.target.is_none()`, return `Action::Wait` rather than immediately
/// declaring `Done(BobNeverLocked)`.
#[test]
fn bob_refunded_without_wal_evidence_waits_when_target_view_missing() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("p32-f-i-01-bob-wait");
    let mut bob = SwapSession::create(
        MemWal::default(),
        w.wal_key_b,
        Role::Bob,
        w.terms.clone(),
        0,
        None,
        &w.bob.root.swap_seed(),
        &w.params_b,
        &mut rng,
    )
    .unwrap();
    let mut ref_full = open_full(&w);
    ref_full.status = Status::Refunded;
    ref_full.flags = 0x02;
    let mut obs = obs_at(&w, &w.bob, Some(EscrowState::Full(ref_full)), START + 20_000, 0);
    obs.target = None;
    assert!(
        matches!(bob.decide(&obs, &mut rng).unwrap(), Action::Wait(_)),
        "Bob in Refunded without target view must Wait instead of Done(BobNeverLocked)"
    );
}

/// Phase 3.5: a browser cannot prove its WAL head against rollback, so a
/// resumed browser session adopts the recovered-party rules durably
/// (`ESCROW_ED25519.md` Section 6.4 item 5): Alice no longer signs
/// `set_ready`, the flag survives a restart, and adopting twice is a no-op.
#[test]
fn unproven_wal_head_adopts_recovered_rules_durably() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("unproven-head");
    let s = SwapSession::create(
        MemWal::default(),
        w.wal_key_a,
        Role::Alice,
        w.terms.clone(),
        0,
        Some(EscrowIxKind::OpenSwapPublic),
        &w.alice.root.swap_seed(),
        &w.params_a,
        &mut rng,
    )
    .unwrap();
    let id = w.terms.addresses(&w.dep.program_id).terms_hash;
    let durable = MemWal { durable: s.wal().storage().durable.clone(), ..Default::default() };
    let mut resumed =
        SwapSession::resume(durable, w.wal_key_a, id, &w.alice.root.swap_seed(), &w.params_a, &mut rng).unwrap();
    assert!(!resumed.is_recovered(), "an intact WAL alone is not recovered");
    resumed.adopt_recovered_rules("browser WAL head is unproven", &mut rng).unwrap();
    assert!(resumed.is_recovered());
    let payer = Pubkey([0x50; 32]);
    assert!(resumed.prepare(&Action::Escrow(EscrowIxKind::SetReady), &payer, &mut rng).is_err());
    let n = resumed.wal().storage().durable.len();
    resumed.adopt_recovered_rules("again", &mut rng).unwrap();
    assert_eq!(resumed.wal().storage().durable.len(), n, "idempotent: no second record");
    let durable = MemWal { durable: resumed.wal().storage().durable.clone(), ..Default::default() };
    let again =
        SwapSession::resume(durable, w.wal_key_a, id, &w.alice.root.swap_seed(), &w.params_a, &mut rng).unwrap();
    assert!(again.is_recovered(), "the recovered rules survive a restart");
}

/// Phase 3.5b audit R1 `P1-01`: a `LockVerdict::Rejected` output at `(S, V)`
/// takes precedence over `OwnOutgoing::Found`, so a rejected output is never
/// promoted into `lock_tx`. `NotFound` + `Found` still records the lock.
#[test]
fn rejected_lock_verdict_is_never_promoted_by_own_outgoing() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("p35b-r1-p1-01");
    // Seed-recovered Bob (no intent record) is the reconciliation path that
    // adopts an own outgoing transfer.
    let mut bob = SwapSession::recovered(
        MemWal::default(),
        [0x77; 32],
        Role::Bob,
        w.terms.clone(),
        0,
        &w.bob.root.swap_seed(),
        &w.params_b,
        &mut rng,
    )
    .unwrap();
    let err = bob
        .reconcile_lock(
            &LockReconcile {
                view: LockVerdict::Rejected { reasons: vec!["wire asset_type is not exactly \"ZSD\"".into()] },
                own_outgoing: OwnOutgoing::Found { tx_hash: "wrong_asset_tx".into() },
                tip: 500_000,
            },
            &mut rng,
        )
        .expect_err("a rejected output is never reconciled as our lock");
    assert!(format!("{err}").contains("unexpected output"), "{err}");
    assert_eq!(bob.wal_state().lock_tx, None, "Rejected + Found never sets lock_tx");

    bob.reconcile_lock(
        &LockReconcile {
            view: LockVerdict::NotFound,
            own_outgoing: OwnOutgoing::Found { tx_hash: "own_tx".into() },
            tip: 500_001,
        },
        &mut rng,
    )
    .unwrap();
    assert_eq!(bob.wal_state().lock_tx.as_deref(), Some("own_tx"), "NotFound + Found records the lock");
}

/// Carbon S2 H-02, M-02, L-01 & Track 1 T1.5:
/// - `check_profile_floors` and `SwapSession::create` refuse `target_amount == 0` / `target_min_conf == 0`.
/// - `intent_without_sent` refuses to adopt a mismatched `tx_hash` when `lock_built` is persisted.
/// - `SwapSession::resume` refuses mismatched `target_destination` / `settle_destination`.
/// - `decide_unfunded` recovers a front-run `Status::Unfunded` state for `OpenSwapPublic`.
/// - `set_ready_ex` and `settle_public_ex` mark unpayable accounts read-only.
#[test]
fn track2_sdk_core_protocol_and_track1_alignment_guards() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("track2-sdk-core-guards");

    // 1. Carbon S2 H-02: target_amount == 0 or target_min_conf == 0 refused.
    let mut zero_amt = w.terms.clone();
    zero_amt.target_amount = 0;
    assert!(
        SwapSession::create(
            MemWal::default(),
            [0x11; 32],
            Role::Alice,
            zero_amt.clone(),
            0,
            Some(EscrowIxKind::OpenSwapPublic),
            &w.alice.root.swap_seed(),
            &w.params_a,
            &mut rng,
        )
        .is_err()
    );
    let mut zero_conf = w.terms.clone();
    zero_conf.target_min_conf = 0;
    assert!(
        SwapSession::create(
            MemWal::default(),
            [0x12; 32],
            Role::Alice,
            zero_conf.clone(),
            0,
            Some(EscrowIxKind::OpenSwapPublic),
            &w.alice.root.swap_seed(),
            &w.params_a,
            &mut rng,
        )
        .is_err()
    );
    let check_ctx = parnote_sdk_core::escrow::ProfileCheck {
        now_hi: START,
        target_tip: w.terms.zeph_height_hint,
        profile: T0Profile::Standard,
        deployer_fee_bps: w.params_a.deployment.deployer_fee_bps,
        rent_min_0: 890_880,
    };
    assert!(parnote_sdk_core::escrow::check_profile_floors(&zero_amt, &check_ctx).is_err());
    assert!(parnote_sdk_core::escrow::check_profile_floors(&zero_conf, &check_ctx).is_err());

    // 2. Carbon S2 M-02: intent_without_sent must NOT adopt a mismatched tx_hash when lock_built exists.
    let mut bob = SwapSession::create(
        MemWal::default(),
        [0x13; 32],
        Role::Bob,
        w.terms.clone(),
        0,
        None,
        &w.bob.root.swap_seed(),
        &w.params_b,
        &mut rng,
    )
    .unwrap();
    let mut o_bob = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
    o_bob.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
    o_bob.target.as_mut().unwrap().lock = LockVerdict::NotFound;
    assert_eq!(bob.decide(&o_bob, &mut rng).unwrap(), Action::Lock);
    let _ = bob.prepare(&Action::Lock, &bob.auth(), &mut rng).unwrap();
    bob.mark_lock_built("real-built-tx-hash", b"meta-bytes", &mut rng).unwrap();
    o_bob.target.as_mut().unwrap().lock =
        LockVerdict::Pending { tx_hash: "dust-unrelated-tx".into(), confirmations: 1 };
    assert_eq!(bob.decide(&o_bob, &mut rng).unwrap(), Action::RelayLock);
    assert_eq!(bob.wal_state().lock_tx, None, "mismatched tx hash must not be adopted");

    // 3. Carbon S2 L-01: resume refuses tampered target_destination or settle_destination.
    let durable = bob.wal().storage().clone();
    let mut bad_dest_params = w.params_b.clone();
    bad_dest_params.destination = "ATTACKER_DEST".into();
    assert!(
        SwapSession::resume(
            durable.clone(),
            [0x13; 32],
            w.swap_id(),
            &w.bob.root.swap_seed(),
            &bad_dest_params,
            &mut rng
        )
        .is_err()
    );
    let mut bad_settle_params = w.params_b.clone();
    bad_settle_params.settle_destination = Pubkey([0xEE; 32]);
    assert!(
        SwapSession::resume(durable, [0x13; 32], w.swap_id(), &w.bob.root.swap_seed(), &bad_settle_params, &mut rng)
            .is_err()
    );

    // 4. Track 1 T1.5: decide_unfunded recovers front-run Status::Unfunded via OpenSwapPublic,
    //    and set_ready_ex / settle_public_ex mark unpayable accounts read-only.
    let mut alice = SwapSession::create(
        MemWal::default(),
        [0x14; 32],
        Role::Alice,
        w.terms.clone(),
        0,
        Some(EscrowIxKind::OpenSwapPublic),
        &w.alice.root.swap_seed(),
        &w.params_a,
        &mut rng,
    )
    .unwrap();
    let mut unfunded_full = open_full(&w);
    unfunded_full.status = Status::Unfunded;
    let o_unfunded = obs_at(&w, &w.alice, Some(EscrowState::Full(unfunded_full)), START, 0);
    assert_eq!(
        alice.decide(&o_unfunded, &mut rng).unwrap(),
        Action::Escrow(EscrowIxKind::OpenSwapPublic),
        "Alice must recover front-run Unfunded state via OpenSwapPublic before cutoff"
    );

    let sr_unp = parnote_sdk_core::escrow::ix::set_ready_ex(&w.params_a.deployment, &w.terms, alice.addresses(), true);
    assert!(!sr_unp.accounts[3].is_writable, "unpayable bob_claim_auth must be read-only in set_ready_ex");

    let sp_ref = parnote_sdk_core::escrow::ix::settle_public_ex(
        &w.params_a.deployment,
        &alice.addresses().state,
        &alice.addresses().vault,
        &alice.auth(),
        &w.params_a.settle_destination,
        &alice.auth(),
        Status::Refunded,
        w.terms.payout_amount,
        false,
    )
    .unwrap();
    assert!(!sp_ref.accounts[4].is_writable, "Refunded settlement must mark deployer_fee_recipient read-only");

    let sp_claimed_unp = parnote_sdk_core::escrow::ix::settle_public_ex(
        &w.params_a.deployment,
        &alice.addresses().state,
        &alice.addresses().vault,
        &alice.auth(),
        &w.params_a.settle_destination,
        &alice.auth(),
        Status::Claimed,
        w.terms.payout_amount,
        true,
    )
    .unwrap();
    assert!(
        !sp_claimed_unp.accounts[4].is_writable,
        "Claimed settlement with unpayable deployer_fee_recipient must mark it read-only"
    );
}

/// O-F9 regression (storage rollback): Bob locks, then the WAL storage is rolled
/// back to a snapshot taken before `INTENT_TARGET_LOCK`. While the target chain
/// shows the resulting lock only as `Pending`, the resumed session must neither
/// adopt it nor lock again: it returns `Wait` on every tick, never `Lock`. Once
/// the lock confirms it is adopted as chain-ahead evidence.
#[test]
fn o_f9_rolled_back_bob_waits_on_pending_lock_without_intent_never_double_locks() {
    let w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("o-f9-bob-pending-rollback");
    let mut bob = SwapSession::create(
        MemWal::default(),
        [0x91; 32],
        Role::Bob,
        w.terms.clone(),
        0,
        None,
        &w.bob.root.swap_seed(),
        &w.params_b,
        &mut rng,
    )
    .unwrap();
    let mut o = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
    o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
    o.target.as_mut().unwrap().lock = LockVerdict::NotFound;

    // Snapshot the durable storage before any lock intent is recorded.
    let pre_intent = bob.wal().storage().clone();
    assert_eq!(bob.decide(&o, &mut rng).unwrap(), Action::Lock);
    let _ = bob.prepare(&Action::Lock, &bob.auth(), &mut rng).unwrap();
    bob.mark_lock_built("tx-bob-real-lock", b"meta", &mut rng).unwrap();
    assert!(bob.wal_state().intent_lock);
    drop(bob);

    // Storage rollback: resume from the pre-intent snapshot.
    let mut rolled =
        SwapSession::resume(pre_intent, [0x91; 32], w.swap_id(), &w.bob.root.swap_seed(), &w.params_b, &mut rng)
            .unwrap();
    assert!(!rolled.wal_state().intent_lock, "rollback must drop the local lock intent");

    // The broadcast lock is visible but unconfirmed: Wait on every tick, never Lock.
    for (i, conf) in [0u64, 1, 2, 5].into_iter().enumerate() {
        o.monotonic_ms = 1_000 * (i as u64 + 1);
        o.target.as_mut().unwrap().lock =
            LockVerdict::Pending { tx_hash: "tx-bob-real-lock".into(), confirmations: conf };
        let a = rolled.decide(&o, &mut rng).unwrap();
        assert_ne!(a, Action::Lock, "must never double-lock over a Pending output");
        assert_eq!(a, Action::Wait("unconfirmed target-chain lock without local intent"));
        assert_eq!(rolled.wal_state().lock_tx, None, "a Pending output must never be adopted");
        assert!(!rolled.is_recovered(), "a Pending output must never mark Bob recovered");
    }

    // Once it confirms, it is adopted as chain-ahead evidence (still no second lock).
    o.target.as_mut().unwrap().lock = LockVerdict::Confirmed {
        tx_hash: "tx-bob-real-lock".into(),
        output_key: "out-key-real".into(),
        amount: w.terms.target_amount,
    };
    assert_eq!(rolled.decide(&o, &mut rng).unwrap(), Action::Wait("waiting for Ready"));
    assert!(rolled.is_recovered());
    assert_eq!(rolled.wal_state().lock_tx.as_deref(), Some("tx-bob-real-lock"));
}

/// v2.3 clock-halt hardening:
/// 1. `claim` resend aborts when Solana slot stalls for > 30 s.
/// 2. `SDK_CLOCK_SKEW_MAX > 120 s` blocks new risk entry (`set_ready`, `lock`)
///    but NEVER blocks `refund`, `Claimed` sweeping, or `claim` polling.
/// 3. Post-restart `LastRestartSlot` extends Alice's auto-refund window past
///    `t2` and delays Bob's `punish` until `last_restart_slot + 216_000`.
#[test]
fn v23_clock_halt_slot_stall_skew_split_and_post_restart_grace() {
    use parnote_sdk_core::consts::{RESTART_PUNISH_GRACE_SLOTS, SDK_CLAIM_SLOT_STALL_MS};
    let mut w = World::new(Scenario::Happy);
    let mut rng = TestRng::new("v23-clock-halt");

    // 1. Local clock skew (> 120 s) blocks new risk entry: Bob Lock and Alice SetReady.
    {
        let mut o = obs_at(&w, &w.bob, Some(EscrowState::Full(open_full(&w))), START, 0);
        o.target.as_mut().unwrap().tip = w.terms.zeph_height_hint;
        o.device_utc = START + 500;
        let a = w.bob.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
        assert!(matches!(a, Action::Wait(_)), "skewed device clock must block Bob Lock, got {a:?}");
    }
    {
        let mut o = obs_at(&w, &w.alice, Some(EscrowState::Full(open_full(&w))), w.terms.t0 + 1, 0);
        o.target.as_mut().unwrap().lock = LockVerdict::Confirmed {
            tx_hash: "tx-lock".into(),
            output_key: "out-key".into(),
            amount: w.terms.target_amount,
        };
        o.device_utc = w.terms.t0 + 500;
        let a = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
        assert!(matches!(a, Action::Wait(_)), "skewed device clock must block Alice SetReady, got {a:?}");
    }

    // 2. Local clock skew (> 120 s) NEVER blocks defensive exits: Alice Refund and Claimed Sweep!
    {
        let mut ready = open_full(&w);
        ready.status = Status::Ready;
        let tcd = w.terms.t0 + w.terms.claim_window as i64;
        ready.t_claim_deadline = tcd;
        // Start Alice's local Ready monotonic timer, then advance past claim_window + 120 s.
        let o_start = obs_at(&w, &w.alice, Some(EscrowState::Full(ready.clone())), w.terms.t0 + 10, 0);
        let _ = w.alice.session.as_mut().unwrap().decide(&o_start, &mut rng).unwrap();
        let ready_mono = (w.terms.claim_window as u64 + 200) * 1_000;
        let mut o = obs_at(&w, &w.alice, Some(EscrowState::Full(ready)), tcd + 70, ready_mono);
        o.device_utc = tcd + 1_500;
        let a = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
        assert_eq!(a, Action::Escrow(EscrowIxKind::Refund), "skewed device clock must NOT block Alice Refund");
    }
    {
        let mut claimed = open_full(&w);
        claimed.status = Status::Claimed;
        let sb_priv = parnote_sdk_core::crypto::ed25519::SwapScalars::derive(
            parnote_sdk_core::crypto::ed25519::SwapRole::Bob,
            &w.bob.root.swap_seed().0,
            &w.dep.program_id.0,
            &w.terms.bob_salt,
        )
        .unwrap()
        .s
        .to_bytes();
        claimed.revealed_scalar = sb_priv;
        let mut o = obs_at(&w, &w.alice, Some(EscrowState::Full(claimed)), w.terms.t0 + 20, 2_000);
        o.target.as_mut().unwrap().lock = LockVerdict::Confirmed {
            tx_hash: "tx-lock".into(),
            output_key: "out-key".into(),
            amount: w.terms.target_amount,
        };
        o.device_utc = w.terms.t0 + 5_000;
        let _ = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
        o.device_utc += 10_000;
        let a = w.alice.session.as_mut().unwrap().decide(&o, &mut rng).unwrap();
        assert_eq!(a, Action::Sweep, "skewed device clock must NOT block Alice Claimed Sweep");
    }

    // 3. Slot stall (> 30 s) aborts Bob's claim resend loop cleanly!
    {
        let mut w2 = World::new(Scenario::Happy);
        w2.chain.status = Some(Status::Ready);
        w2.chain.tcd = START + 1_800;
        let auth = w2.bob.root.bob_claim_auth(0);
        let payer = parnote_sdk_core::keys::address(&auth);
        let mut o0 = w2.observe(&w2.bob);
        o0.quorum.as_mut().unwrap().state = Some(EscrowState::Full(open_full(&w2)));
        o0.target.as_mut().unwrap().tip = w2.terms.zeph_height_hint;
        {
            let s = w2.bob.session.as_mut().unwrap();
            assert_eq!(s.decide(&o0, &mut rng).unwrap(), Action::Lock);
            s.prepare(&Action::Lock, &payer, &mut rng).unwrap();
            s.mark_lock_sent("lock-0", &mut rng).unwrap();
        }

        // First claim at mono=0 records height progress.
        let mut o1 = w2.observe(&w2.bob);
        o1.monotonic_ms = 0;
        {
            let s = w2.bob.session.as_mut().unwrap();
            assert_eq!(s.decide(&o1, &mut rng).unwrap(), Action::Escrow(EscrowIxKind::Claim));
            let Prepared::Escrow { ixs, .. } =
                s.prepare(&Action::Escrow(EscrowIxKind::Claim), &payer, &mut rng).unwrap()
            else {
                unreachable!()
            };
            let mut tx = Transaction::unsigned(Message::compile_legacy(&payer, &ixs, [9; 32]).unwrap());
            tx.sign(&[&auth]).unwrap();
            s.mark_signed(EscrowIxKind::Claim, &tx.signature(), w2.chain.height + 150, &tx.serialize(), &mut rng)
                .unwrap();
        }

        // Same height after > 30 s monotonic -> slot stall aborts claim resend!
        let mut o2 = w2.observe(&w2.bob);
        o2.monotonic_ms = SDK_CLAIM_SLOT_STALL_MS + 1;
        assert!(
            matches!(w2.bob.session.as_mut().unwrap().decide(&o2, &mut rng).unwrap(), Action::Wait(_)),
            "slot stall > 30 s must abort claim resend loop"
        );
    }

    // 4. Post-restart grace: Alice refunds past t2 while grace active; Bob waits to punish until grace elapses.
    {
        let mut w3 = World::new(Scenario::Happy);
        let mut ready = open_full(&w3);
        ready.status = Status::Ready;
        ready.t_claim_deadline = w3.terms.t0 + w3.terms.claim_window as i64;
        let restart_slot = 500_000u64;
        let qh = |s: u64| Some(QuorumHeight { min_block_height: s, max_block_height: s, max_slot: s });
        // Prime Alice's Ready monotonic timer before the post-restart clock jump.
        let mut oa0 = obs_at(&w3, &w3.alice, Some(EscrowState::Full(ready.clone())), w3.terms.t0 + 10, 0);
        oa0.quorum.as_mut().unwrap().min_slot = restart_slot;
        oa0.quorum_height = qh(restart_slot);
        let _ = w3.alice.session.as_mut().unwrap().decide(&oa0, &mut rng).unwrap();
        let ready_mono = (w3.terms.claim_window as u64 + 200) * 1_000;
        let mut oa = obs_at(&w3, &w3.alice, Some(EscrowState::Full(ready.clone())), w3.terms.t2 + 10_000, ready_mono);
        oa.quorum.as_mut().unwrap().min_slot = restart_slot + 1_000;
        oa.quorum_height = qh(restart_slot + 1_000);
        oa.last_restart_slot = Some(restart_slot);
        assert_eq!(
            w3.alice.session.as_mut().unwrap().decide(&oa, &mut rng).unwrap(),
            Action::Escrow(EscrowIxKind::Refund),
            "Alice must auto-refund past t2 during post-restart punish grace"
        );

        let mut ob = obs_at(&w3, &w3.bob, Some(EscrowState::Full(ready.clone())), w3.terms.t2 + 10_000, 1_000);
        ob.quorum.as_mut().unwrap().min_slot = restart_slot + RESTART_PUNISH_GRACE_SLOTS - 1;
        ob.quorum_height = qh(restart_slot + RESTART_PUNISH_GRACE_SLOTS - 1);
        ob.last_restart_slot = Some(restart_slot);
        assert!(
            matches!(w3.bob.session.as_mut().unwrap().decide(&ob, &mut rng).unwrap(), Action::Wait(_)),
            "Bob must wait to punish while post-restart grace is active"
        );

        ob.quorum.as_mut().unwrap().min_slot = restart_slot + RESTART_PUNISH_GRACE_SLOTS;
        ob.quorum_height = qh(restart_slot + RESTART_PUNISH_GRACE_SLOTS);
        assert_eq!(
            w3.bob.session.as_mut().unwrap().decide(&ob, &mut rng).unwrap(),
            Action::Escrow(EscrowIxKind::Punish),
            "Bob may punish once post-restart grace elapses"
        );
    }
}
