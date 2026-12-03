// SPDX-License-Identifier: MIT OR Apache-2.0
//! The swap engine: a sans-I/O decision function over the WAL-backed swap
//! state, implementing `ESCROW_ED25519.md` Section 6.4.
//!
//! The driver loop is: observe (quorum view, finalized block height,
//! target-chain facts) -> [`SwapSession::decide`] -> [`SwapSession::prepare`]
//! (WAL writes happen here: `SECRET_BROADCAST`, `INTENT_ZEPH_LOCK`,
//! `LOCAL_ABORTED`) -> sign -> [`SwapSession::mark_signed`] (the in-flight
//! record) -> send. A secret-carrying instruction can only be obtained from
//! [`SwapSession::prepare`], which appends and `fsync`s `SECRET_BROADCAST`
//! before returning it.

use alloc::{string::String, vec::Vec};

use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};

use crate::{
    consts::*,
    crypto::ed25519::{SwapRole, SwapScalars, split_sum, view_key},
    error::{Result, err},
    escrow::{
        Status, SwapAddresses, SwapTerms,
        ix::{self as eix, EscrowDeployment, EscrowIxKind},
        state::EscrowState,
    },
    hex,
    keys::SwapSeed,
    platform::WalStorage,
    solana::{message::Instruction, pubkey::Pubkey},
    swap::{
        rules::{self, Clocks},
        wal::{Role, SecretKind, SwapWal, WalRecord},
    },
    wallet::{LockCheckRequest, LockVerdict, SplitAddress, SweepRequest},
};

/// The `>= 2`-operator `"finalized"` escrow view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumObs {
    /// `None` if the account does not exist.
    pub state: Option<EscrowState>,
    pub clocks: Clocks,
}

/// Target-chain facts for this swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetObs {
    pub tip: u64,
    pub paused: bool,
    /// `check_lock_output` verdict for the swap's split address.
    pub lock: LockVerdict,
    /// This party's sweep transaction is confirmed.
    pub sweep_confirmed: Option<String>,
}

/// One observation of the world.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Observation {
    /// `None` when fewer than two operators agree (or their clocks spread too far).
    pub quorum: Option<QuorumObs>,
    /// `"finalized"` block height from any reachable RPC.
    pub finalized_block_height: Option<u64>,
    /// Signatures seen in finalized blocks.
    pub landed: Vec<[u8; 64]>,
    pub device_utc: i64,
    pub monotonic_ms: u64,
    pub target: Option<TargetObs>,
}

/// Final outcome for this party.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Alice swept the target-chain output after `Claimed`.
    AliceGotTarget,
    /// Alice recovered her `SOL` (`Refunded` / `Cancelled`, settled).
    AliceGotSol,
    /// Bob received the `SOL` (`Claimed` / `Punished`, settled).
    BobGotSol,
    /// Bob swept his lock back after `Refunded`.
    BobSweptBack,
    /// Bob never locked; nothing at stake on the target chain.
    BobNeverLocked,
    /// The swap never opened or was never funded.
    NeverOpened,
    /// Alice was offline past `t2` and Bob punished (by design).
    AlicePunished,
    /// These terms are dead (Gate 2 `A-P2-1`): renegotiate fresh terms and salts.
    Renegotiate,
}

/// What the driver should do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Wait(&'static str),
    /// The user must confirm (item 2 timer rule).
    NeedsUser(&'static str),
    Escrow(EscrowIxKind),
    /// Bob: send the target-chain lock (after `INTENT_ZEPH_LOCK`).
    Lock,
    /// Bob: an intent exists without a sent record; look for an existing lock first.
    ReconcileLock,
    /// Sweep the target-chain output.
    Sweep,
    Done(Outcome),
}

/// What [`SwapSession::prepare`] returns.
#[derive(Debug)]
pub enum Prepared {
    /// Escrow instruction(s) to sign with `signer` (the party's auth key).
    Escrow {
        kind: EscrowIxKind,
        ixs: Vec<Instruction>,
    },
    /// Lock parameters.
    Lock {
        split: SplitAddress,
        amount: u64,
    },
    Sweep(SweepRequest),
}

/// A transaction in flight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlight {
    pub kind: EscrowIxKind,
    pub sig: [u8; 64],
    pub last_valid_block_height: u64,
}

/// State folded from the WAL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalState {
    pub intent_lock: bool,
    pub lock_tx: Option<String>,
    pub secret: Option<SecretKind>,
    pub ever_signed: Vec<EscrowIxKind>,
    pub in_flight: Vec<InFlight>,
    pub local_aborted: bool,
    pub terminal: Option<Status>,
    pub sweep_not_before: Option<i64>,
    pub sweep_tx: Option<String>,
    pub close_cosigned: bool,
    pub abandoned: bool,
    pub lock_absent: bool,
}

impl WalState {
    fn apply(&mut self, r: &WalRecord) -> Result<()> {
        match r {
            WalRecord::Negotiated { .. } => {}
            WalRecord::IntentZephLock { .. } => self.intent_lock = true,
            WalRecord::ZephLockSent { tx_hash } => self.lock_tx = Some(tx_hash.clone()),
            WalRecord::LockAbsent => self.lock_absent = true,
            WalRecord::SecretBroadcast { kind } => {
                if self.secret.is_some_and(|k| k != *kind) {
                    return Err(err!(Wal, "two different secrets broadcast"));
                }
                self.secret = Some(*kind);
            }
            WalRecord::TxSigned { kind, sig_hex, last_valid_block_height } => {
                self.ever_signed.push(*kind);
                self.in_flight.push(InFlight {
                    kind: *kind,
                    sig: hex::decode_n(sig_hex)?,
                    last_valid_block_height: *last_valid_block_height,
                });
            }
            WalRecord::TxResolved { sig_hex, .. } => {
                let s: [u8; 64] = hex::decode_n(sig_hex)?;
                self.in_flight.retain(|f| f.sig != s);
            }
            WalRecord::LocalAborted => self.local_aborted = true,
            WalRecord::TerminalObserved { status } => self.terminal = Some(Status::from_u8(*status)?),
            WalRecord::SweepPlanned { not_before_utc } => self.sweep_not_before = Some(*not_before_utc),
            WalRecord::SweepConfirmed { tx_hash } => self.sweep_tx = Some(tx_hash.clone()),
            WalRecord::CloseCosigned => self.close_cosigned = true,
            WalRecord::Abandoned { .. } => self.abandoned = true,
        }
        Ok(())
    }
}

/// One swap of this device.
#[derive(Debug)]
pub struct SwapSession<W: WalStorage> {
    wal: SwapWal<W>,
    pub st: WalState,
    pub role: Role,
    pub terms: SwapTerms,
    pub addrs: SwapAddresses,
    pub deployment: EscrowDeployment,
    pub key_index: u32,
    /// Shielded opening (`CreateSwap` then `FundSwapFromPool`) or public (`OpenSwapPublic`); Alice only.
    pub opening: Option<EscrowIxKind>,
    scalars: SwapScalars,
    /// Restored by seed-only recovery: no WAL history (item 5, last bullet).
    pub recovered: bool,
    /// Local monotonic timer of the first `Ready` observation in this process.
    ready_timer_ms: Option<u64>,
    /// Target-chain height at which Alice may sign `set_ready` (+1..4 block jitter).
    ready_after_tip: Option<u64>,
    jitter_blocks: u64,
    /// The counterparty scalar revealed on chain (captured from the quorum view).
    revealed: Option<[u8; 32]>,
    /// This process checked the target chain after an interrupted lock and found none.
    lock_checked_absent: bool,
    pub destination: String,
    pub settle_destination: Pubkey,
}

fn swap_role(r: Role) -> SwapRole {
    match r {
        Role::Alice => SwapRole::Alice,
        Role::Bob => SwapRole::Bob,
    }
}

/// Uniform draw in `lo..=hi` from a CSPRNG.
pub fn uniform<R: RngCore + CryptoRng>(rng: &mut R, lo: u64, hi: u64) -> u64 {
    lo + rng.next_u64() % (hi - lo + 1)
}

/// Parameters shared by `create` and `resume`.
#[derive(Clone, Debug)]
pub struct SessionParams {
    pub deployment: EscrowDeployment,
    /// Target-chain receive address for sweeps.
    pub destination: String,
    /// Solana destination for `settle_public`.
    pub settle_destination: Pubkey,
}

impl<W: WalStorage> SwapSession<W> {
    fn derive_scalars(role: Role, seed: &SwapSeed, terms: &SwapTerms, program: &Pubkey) -> Result<SwapScalars> {
        let salt = match role {
            Role::Alice => &terms.alice_salt,
            Role::Bob => &terms.bob_salt,
        };
        let sc = SwapScalars::derive(swap_role(role), &seed.0, &program.0, salt)
            .ok_or_else(|| err!(Crypto, "zero swap scalar (draw a new salt)"))?;
        let (own_s, own_u) = match role {
            Role::Alice => (&terms.S_a, &terms.U_a),
            Role::Bob => (&terms.S_b, &terms.U_b),
        };
        if sc.spend_pub() != *own_s || sc.view_pub() != *own_u {
            return Err(err!(Refused, "terms do not carry this party's keys"));
        }
        Ok(sc)
    }

    /// Starts a new swap: writes `Negotiated` (terms were checked by
    /// [`crate::swap::negotiation`] before this call).
    #[allow(clippy::too_many_arguments)]
    pub fn create<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        role: Role,
        terms: SwapTerms,
        key_index: u32,
        opening: Option<EscrowIxKind>,
        seed: &SwapSeed,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        let addrs = terms.addresses(&p.deployment.program_id);
        let scalars = Self::derive_scalars(role, seed, &terms, &p.deployment.program_id)?;
        let (mut wal, existing) = SwapWal::open(storage, wal_key, addrs.terms_hash)?;
        if !existing.is_empty() {
            return Err(err!(Wal, "a WAL already exists for these terms"));
        }
        if role == Role::Alice
            && !matches!(opening, Some(EscrowIxKind::OpenSwapPublic) | Some(EscrowIxKind::CreateSwap))
        {
            return Err(err!(Config, "Alice opens with OpenSwapPublic or CreateSwap"));
        }
        wal.append(
            &WalRecord::Negotiated { role, terms_hex: hex::encode(&terms.to_bytes()), key_index, opening },
            rng,
        )?;
        Ok(Self::assemble(wal, WalState::default(), role, terms, addrs, key_index, opening, scalars, false, p, rng))
    }

    /// Resumes from the WAL after a restart. Monotonic timers start fresh.
    pub fn resume<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        swap_id: [u8; 32],
        seed: &SwapSeed,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        let (wal, recs) = SwapWal::open(storage, wal_key, swap_id)?;
        let Some(WalRecord::Negotiated { role, terms_hex, key_index, opening }) = recs.first().cloned() else {
            return Err(err!(Wal, "WAL does not start with Negotiated"));
        };
        let terms = SwapTerms::from_bytes(&hex::decode(&terms_hex)?)?;
        let addrs = terms.addresses(&p.deployment.program_id);
        if addrs.terms_hash != swap_id {
            return Err(err!(Wal, "WAL terms do not hash to the swap id"));
        }
        let scalars = Self::derive_scalars(role, seed, &terms, &p.deployment.program_id)?;
        let mut st = WalState::default();
        for r in &recs[1..] {
            st.apply(r)?;
        }
        Ok(Self::assemble(wal, st, role, terms, addrs, key_index, opening, scalars, false, p, rng))
    }

    /// A party restored by seed-only recovery (no WAL history). A fresh WAL
    /// is started for the rest of the swap; the recovered-party rules apply
    /// for the whole life of this session.
    #[allow(clippy::too_many_arguments)]
    pub fn recovered<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        role: Role,
        terms: SwapTerms,
        key_index: u32,
        seed: &SwapSeed,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        let addrs = terms.addresses(&p.deployment.program_id);
        let scalars = Self::derive_scalars(role, seed, &terms, &p.deployment.program_id)?;
        let (mut wal, existing) = SwapWal::open(storage, wal_key, addrs.terms_hash)?;
        if existing.is_empty() {
            wal.append(
                &WalRecord::Negotiated { role, terms_hex: hex::encode(&terms.to_bytes()), key_index, opening: None },
                rng,
            )?;
        }
        let mut st = WalState::default();
        for r in existing.iter().skip(1) {
            st.apply(r)?;
        }
        Ok(Self::assemble(wal, st, role, terms, addrs, key_index, None, scalars, true, p, rng))
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble<R: RngCore + CryptoRng>(
        wal: SwapWal<W>,
        st: WalState,
        role: Role,
        terms: SwapTerms,
        addrs: SwapAddresses,
        key_index: u32,
        opening: Option<EscrowIxKind>,
        scalars: SwapScalars,
        recovered: bool,
        p: &SessionParams,
        rng: &mut R,
    ) -> Self {
        SwapSession {
            wal,
            st,
            role,
            terms,
            addrs,
            deployment: p.deployment,
            key_index,
            opening,
            scalars,
            recovered,
            ready_timer_ms: None,
            ready_after_tip: None,
            jitter_blocks: uniform(rng, SET_READY_JITTER_MIN_BLOCKS, SET_READY_JITTER_MAX_BLOCKS),
            revealed: None,
            lock_checked_absent: false,
            destination: p.destination.clone(),
            settle_destination: p.settle_destination,
        }
    }

    pub fn wal(&self) -> &SwapWal<W> {
        &self.wal
    }

    pub fn wal_mut(&mut self) -> &mut SwapWal<W> {
        &mut self.wal
    }

    fn record<R: RngCore + CryptoRng>(&mut self, r: WalRecord, rng: &mut R) -> Result<()> {
        self.wal.append(&r, rng)?;
        self.st.apply(&r)
    }

    /// The auth key this party signs escrow transactions with.
    pub fn auth(&self) -> Pubkey {
        match self.role {
            Role::Alice => self.terms.alice_refund_auth,
            Role::Bob => self.terms.bob_claim_auth,
        }
    }

    /// `v`, `S = S_a + S_b` and the split address of this swap.
    pub fn split(&self) -> Result<(Scalar, SplitAddress)> {
        let (cp_u, ua, ub) = match self.role {
            Role::Alice => (&self.terms.U_b, &self.terms.U_a, &self.terms.U_b),
            Role::Bob => (&self.terms.U_a, &self.terms.U_a, &self.terms.U_b),
        };
        let v = view_key(&self.scalars.u, cp_u, ua, ub)?;
        let s = split_sum(&self.terms.S_a, &self.terms.S_b)?;
        Ok((v, SplitAddress::new(s, &v)?))
    }

    /// The lock-check request for this swap (both roles).
    pub fn lock_check_request(&self, bound: Option<(String, String)>) -> Result<LockCheckRequest> {
        let (v, split) = self.split()?;
        Ok(LockCheckRequest {
            split,
            view_key: v,
            asset_type: asset_wire_tag(&self.terms)?,
            target_amount: self.terms.target_amount,
            target_min_conf: self.terms.target_min_conf,
            zeph_height_hint: self.terms.zeph_height_hint,
            bound,
        })
    }

    fn in_flight_of(&self, kind: EscrowIxKind) -> bool {
        self.st.in_flight.iter().any(|f| f.kind == kind)
    }

    fn other_kind_in_flight(&self, kind: EscrowIxKind) -> bool {
        self.st.in_flight.iter().any(|f| f.kind != kind)
    }

    /// Resolves in-flight transactions from an observation (item 5: only a
    /// finalized landing or an expired `lastValidBlockHeight` ends it).
    fn resolve_in_flight<R: RngCore + CryptoRng>(&mut self, obs: &Observation, rng: &mut R) -> Result<()> {
        let resolved: Vec<(String, bool)> = self
            .st
            .in_flight
            .iter()
            .filter_map(|f| {
                let landed = obs.landed.contains(&f.sig);
                (!rules::still_in_flight(obs.finalized_block_height, f.last_valid_block_height, landed))
                    .then(|| (hex::encode(&f.sig), landed))
            })
            .collect();
        for (sig_hex, landed) in resolved {
            self.record(WalRecord::TxResolved { sig_hex, landed }, rng)?;
        }
        Ok(())
    }

    /// The decision function.
    pub fn decide<R: RngCore + CryptoRng>(&mut self, obs: &Observation, rng: &mut R) -> Result<Action> {
        self.resolve_in_flight(obs, rng)?;
        if self.st.abandoned {
            return Ok(Action::Done(Outcome::Renegotiate));
        }
        let q = obs.quorum.as_ref();
        if let Some(s) = q.and_then(|q| q.state.as_ref())
            && s.status().is_terminal()
            && self.st.terminal.is_none()
        {
            self.record(WalRecord::TerminalObserved { status: s.status() as u8 }, rng)?;
        }
        if let Some(t) = self.st.terminal {
            return self.decide_terminal(t, obs, rng);
        }
        let Some(q) = q else {
            // No agreed view: only secret retries may continue (item 5).
            return Ok(self.retry_without_quorum(obs));
        };
        match &q.state {
            None => Ok(self.decide_absent(q, obs)),
            Some(EscrowState::Settled(_)) => Ok(Action::Wait("settled layout without terminal record")),
            Some(EscrowState::Full(f)) => {
                if f.terms_hash != self.addrs.terms_hash {
                    return Err(err!(Refused, "on-chain state does not match the agreed terms"));
                }
                match f.status {
                    Status::Unfunded => Ok(self.decide_unfunded(q)),
                    Status::Open => self.decide_open(q, obs, rng),
                    Status::Ready => self.decide_ready(q, f.t_claim_deadline, obs),
                    _ => Ok(Action::Wait("terminal")),
                }
            }
        }
    }

    fn retry_without_quorum(&self, obs: &Observation) -> Action {
        let _ = obs;
        match self.st.secret {
            Some(SecretKind::Refund) if !self.in_flight_of(EscrowIxKind::Refund) => {
                Action::Escrow(EscrowIxKind::Refund)
            }
            Some(SecretKind::Claim) if !self.in_flight_of(EscrowIxKind::Claim) => Action::Escrow(EscrowIxKind::Claim),
            _ => Action::Wait("no >= 2-operator finalized view"),
        }
    }

    fn decide_absent(&self, q: &QuorumObs, _obs: &Observation) -> Action {
        let c = &q.clocks;
        match self.role {
            Role::Alice => {
                let first = self.opening.unwrap_or(EscrowIxKind::OpenSwapPublic);
                if self.recovered || self.st.ever_signed.contains(&first) && self.in_flight_of(first) {
                    return Action::Wait("opening in flight");
                }
                if c.now_hi.saturating_add(SDK_T0_FLOOR) > self.terms.t0 {
                    return Action::Done(Outcome::NeverOpened);
                }
                Action::Escrow(first)
            }
            Role::Bob => {
                if c.now_lo >= self.terms.t0 {
                    Action::Done(Outcome::NeverOpened)
                } else {
                    Action::Wait("waiting for Alice to open")
                }
            }
        }
    }

    fn decide_unfunded(&self, q: &QuorumObs) -> Action {
        let c = &q.clocks;
        match self.role {
            Role::Alice => {
                if c.now_lo >= self.terms.t0 {
                    return Action::Escrow(EscrowIxKind::CloseUnfunded);
                }
                if self.recovered || self.opening != Some(EscrowIxKind::CreateSwap) {
                    return Action::Wait("unfunded state not ours to fund");
                }
                if self.in_flight_of(EscrowIxKind::FundSwapFromPool) || self.in_flight_of(EscrowIxKind::CreateSwap) {
                    return Action::Wait("funding in flight");
                }
                if c.now_hi > self.terms.t0.saturating_sub(SDK_LOCK_CUTOFF) {
                    // Bob would not lock any more (item 11); let it lapse and close at t0.
                    return Action::Wait("too late to fund; close after t0");
                }
                Action::Escrow(EscrowIxKind::FundSwapFromPool)
            }
            Role::Bob => {
                if c.now_lo >= self.terms.t0 {
                    Action::Done(Outcome::NeverOpened)
                } else {
                    Action::Wait("never lock on Unfunded")
                }
            }
        }
    }

    fn lock_visible(obs: &Observation) -> bool {
        matches!(
            obs.target.as_ref().map(|t| &t.lock),
            Some(LockVerdict::Pending { .. }) | Some(LockVerdict::Confirmed { .. })
        )
    }

    fn decide_open<R: RngCore + CryptoRng>(&mut self, q: &QuorumObs, obs: &Observation, rng: &mut R) -> Result<Action> {
        let c = q.clocks;
        let sane = rules::clock_sane(&c, obs.device_utc);
        match self.role {
            Role::Alice => {
                if self.st.secret == Some(SecretKind::Refund) {
                    return Ok(self.refund_retry(Some(c.now_lo)));
                }
                if self.in_flight_of(EscrowIxKind::SetReady) {
                    return Ok(Action::Wait("set_ready in flight"));
                }
                let confirmed = matches!(obs.target.as_ref().map(|t| &t.lock), Some(LockVerdict::Confirmed { .. }));
                if confirmed && !self.recovered && rules::set_ready_window_open(&c, self.terms.t_ready_deadline) {
                    let tip = obs.target.as_ref().map(|t| t.tip).unwrap_or(0);
                    let target = *self.ready_after_tip.get_or_insert(tip + self.jitter_blocks);
                    if obs.target.as_ref().is_some_and(|t| t.paused) {
                        return Ok(Action::Wait("target chain paused"));
                    }
                    if tip < target {
                        return Ok(Action::Wait("set_ready block jitter"));
                    }
                    if !sane {
                        return Ok(Action::Wait("clock veto on set_ready"));
                    }
                    if self.other_kind_in_flight(EscrowIxKind::SetReady) {
                        return Ok(Action::Wait("another escrow transaction in flight"));
                    }
                    return Ok(Action::Escrow(EscrowIxKind::SetReady));
                }
                let visible = Self::lock_visible(obs);
                if rules::initial_refund_from_open_allowed(
                    &c,
                    self.terms.t0,
                    self.terms.t_ready_deadline,
                    self.terms.t2,
                    visible,
                ) {
                    if !sane {
                        return Ok(Action::Wait("clock veto on initial refund"));
                    }
                    if self.other_kind_in_flight(EscrowIxKind::Refund) {
                        return Ok(Action::Wait("another escrow transaction in flight"));
                    }
                    return Ok(Action::Escrow(EscrowIxKind::Refund));
                }
                Ok(Action::Wait("waiting for the lock or the refund window"))
            }
            Role::Bob => {
                if c.now_lo >= self.terms.t2 {
                    return Ok(self.punish_or_wait());
                }
                if self.st.lock_tx.is_some() || self.st.local_aborted || self.recovered {
                    return Ok(Action::Wait("waiting for Ready"));
                }
                // Items 6 and 10 at lock time: `now_hi <= t0 - 300`, `t0 >= now_hi + 900`
                // and `tip - 30 <= zeph_height_hint <= tip`.
                let floor_ok = self.terms.t0 >= c.now_hi.saturating_add(SDK_T0_FLOOR);
                let hint_ok = obs.target.as_ref().is_some_and(|t| {
                    !t.paused
                        && t.tip.saturating_sub(SDK_HINT_MAX_AGE) <= self.terms.zeph_height_hint
                        && self.terms.zeph_height_hint <= t.tip
                });
                let can_lock = rules::lock_allowed(&c, self.terms.t0) && floor_ok && hint_ok && sane;
                let _ = rng;
                if self.st.intent_lock && !self.lock_checked_absent {
                    // Crash between INTENT_ZEPH_LOCK and the sent record: look first.
                    return Ok(Action::ReconcileLock);
                }
                if can_lock {
                    return Ok(Action::Lock);
                }
                Ok(Action::Wait("lock window closed; waiting for refund or t2"))
            }
        }
    }

    fn decide_ready(&mut self, q: &QuorumObs, tcd: i64, obs: &Observation) -> Result<Action> {
        let c = q.clocks;
        let sane = rules::clock_sane(&c, obs.device_utc);
        match self.role {
            Role::Alice => {
                if self.st.secret == Some(SecretKind::Refund) {
                    return Ok(self.refund_retry(Some(c.now_lo)));
                }
                let first = self.ready_timer_ms.is_none();
                let start = *self.ready_timer_ms.get_or_insert(obs.monotonic_ms);
                let elapsed = obs.monotonic_ms.saturating_sub(start);
                if first && rules::fresh_timer_needs_user(&c, self.terms.claim_window, self.terms.t2) {
                    return Ok(Action::NeedsUser("the fresh refund timer cannot finish before t2 - 900"));
                }
                if rules::initial_refund_from_ready_allowed(&c, tcd, self.terms.t2, self.terms.claim_window, elapsed) {
                    if !sane {
                        return Ok(Action::Wait("clock veto on initial refund"));
                    }
                    if self.other_kind_in_flight(EscrowIxKind::Refund) {
                        return Ok(Action::Wait("set_ready still in flight"));
                    }
                    return Ok(Action::Escrow(EscrowIxKind::Refund));
                }
                Ok(Action::Wait("waiting for claim or the refund window"))
            }
            Role::Bob => {
                if self.st.secret == Some(SecretKind::Claim) {
                    if rules::claim_retry_allowed(Some(c.now_lo), tcd) {
                        return Ok(if self.in_flight_of(EscrowIxKind::Claim) {
                            Action::Wait("claim in flight")
                        } else {
                            Action::Escrow(EscrowIxKind::Claim)
                        });
                    }
                    return Ok(self.punish_or_wait_at(c.now_lo));
                }
                if c.now_lo >= self.terms.t2 {
                    return Ok(self.punish_or_wait());
                }
                if self.st.intent_lock && self.st.lock_tx.is_none() && !self.lock_checked_absent {
                    return Ok(Action::ReconcileLock);
                }
                if rules::initial_claim_allowed(&c, tcd) && sane && !self.other_kind_in_flight(EscrowIxKind::Claim) {
                    if !self.recovered && self.st.lock_tx.is_none() {
                        return Ok(Action::Wait("Bob claims only after his own lock was sent"));
                    }
                    if self.recovered
                        && !matches!(obs.target.as_ref().map(|t| &t.lock), Some(LockVerdict::Confirmed { .. }))
                    {
                        return Ok(Action::Wait("recovered Bob claims only after check_lock_output on his lock"));
                    }
                    return Ok(Action::Escrow(EscrowIxKind::Claim));
                }
                Ok(Action::Wait("claim window closed; waiting for refund or t2"))
            }
        }
    }

    fn refund_retry(&self, now_lo: Option<i64>) -> Action {
        if !rules::refund_retry_allowed(now_lo, self.terms.t2) {
            return Action::Wait("refund window over");
        }
        if self.in_flight_of(EscrowIxKind::Refund) {
            Action::Wait("refund in flight")
        } else {
            Action::Escrow(EscrowIxKind::Refund)
        }
    }

    fn punish_or_wait(&self) -> Action {
        if self.in_flight_of(EscrowIxKind::Punish) {
            Action::Wait("punish in flight")
        } else {
            Action::Escrow(EscrowIxKind::Punish)
        }
    }

    fn punish_or_wait_at(&self, now_lo: i64) -> Action {
        if now_lo >= self.terms.t2 { self.punish_or_wait() } else { Action::Wait("waiting for refund or t2") }
    }

    fn decide_terminal<R: RngCore + CryptoRng>(&mut self, t: Status, obs: &Observation, rng: &mut R) -> Result<Action> {
        let state = obs.quorum.as_ref().and_then(|q| q.state.as_ref());
        if let Some(s) = state {
            let r = s.revealed_scalar();
            if r != [0u8; 32] {
                self.revealed = Some(r);
            }
        }
        let settled = state.map(|s| s.vault_settled());
        let state_gone = obs.quorum.as_ref().is_some_and(|q| q.state.is_none());
        let winner_bob = t.bob_wins().expect("terminal");
        let i_win = winner_bob == (self.role == Role::Bob);
        if i_win && !state_gone {
            match settled {
                Some(false) => {
                    let kind = EscrowIxKind::SettlePublic;
                    return Ok(if self.in_flight_of(kind) {
                        Action::Wait("settlement in flight")
                    } else {
                        Action::Escrow(kind)
                    });
                }
                None => return Ok(Action::Wait("no finalized view of the settlement")),
                Some(true) => {}
            }
        }
        let sweeper = matches!((self.role, t), (Role::Alice, Status::Claimed) | (Role::Bob, Status::Refunded));
        if sweeper && self.role == Role::Bob && self.st.intent_lock && self.st.lock_tx.is_none() && !self.st.lock_absent
        {
            return Ok(Action::ReconcileLock);
        }
        let has_target =
            self.role == Role::Alice || self.st.lock_tx.is_some() || (self.recovered && !self.st.lock_absent);
        if sweeper && has_target {
            if self.revealed.is_none() {
                return Ok(Action::Wait("revealed scalar not yet observed"));
            }
            if let Some(h) = obs.target.as_ref().and_then(|t| t.sweep_confirmed.clone()) {
                if self.st.sweep_tx.is_none() {
                    self.record(WalRecord::SweepConfirmed { tx_hash: h }, rng)?;
                }
            } else if self.st.sweep_tx.is_none() {
                let nb = match self.st.sweep_not_before {
                    Some(nb) => nb,
                    None => {
                        let j = uniform(rng, SWEEP_JITTER_MIN_S as u64, SWEEP_JITTER_MAX_S as u64) as i64;
                        let nb = obs.device_utc + j;
                        self.record(WalRecord::SweepPlanned { not_before_utc: nb }, rng)?;
                        nb
                    }
                };
                return Ok(if obs.device_utc >= nb { Action::Sweep } else { Action::Wait("sweep jitter") });
            }
        }
        let outcome = match (self.role, t) {
            (Role::Alice, Status::Claimed) => Outcome::AliceGotTarget,
            (Role::Alice, Status::Refunded | Status::Cancelled) => Outcome::AliceGotSol,
            (Role::Alice, Status::Punished) => Outcome::AlicePunished,
            (Role::Bob, Status::Claimed | Status::Punished) => Outcome::BobGotSol,
            (Role::Bob, Status::Refunded) if has_target => Outcome::BobSweptBack,
            (Role::Bob, _) => Outcome::BobNeverLocked,
            _ => Outcome::NeverOpened,
        };
        Ok(Action::Done(outcome))
    }

    /// Performs the WAL writes an action requires and returns what to sign or send.
    pub fn prepare<R: RngCore + CryptoRng>(
        &mut self,
        action: &Action,
        payer: &Pubkey,
        rng: &mut R,
    ) -> Result<Prepared> {
        let d = self.deployment;
        let (t, a) = (self.terms.clone(), self.addrs);
        match action {
            Action::Escrow(kind) => {
                let ixs = match kind {
                    EscrowIxKind::OpenSwapPublic => alloc::vec![eix::open_swap_public(&d, payer, &t, &a)],
                    EscrowIxKind::CreateSwap => alloc::vec![eix::create_swap(&d, payer, &t, &a)],
                    EscrowIxKind::FundSwapFromPool => {
                        return Err(err!(Config, "fund_swap_from_pool needs a proof: use pool flow builders"));
                    }
                    EscrowIxKind::CloseUnfunded => alloc::vec![eix::close_unfunded(&d, &t, &a)],
                    EscrowIxKind::SetReady => {
                        if self.role != Role::Alice || self.recovered || self.st.secret == Some(SecretKind::Refund) {
                            return Err(err!(
                                Refused,
                                "set_ready is forbidden after SECRET_BROADCAST(refund) or recovery"
                            ));
                        }
                        if self.in_flight_of(EscrowIxKind::Refund) {
                            return Err(err!(Refused, "never set_ready and refund in flight together"));
                        }
                        alloc::vec![eix::set_ready(&d, &t, &a)]
                    }
                    EscrowIxKind::Claim => {
                        if self.role != Role::Bob {
                            return Err(err!(Refused, "only Bob claims"));
                        }
                        if self.st.secret != Some(SecretKind::Claim) {
                            self.record(WalRecord::SecretBroadcast { kind: SecretKind::Claim }, rng)?;
                        }
                        alloc::vec![eix::claim(&d, &t, &a, &self.scalars.s.to_bytes())]
                    }
                    EscrowIxKind::Refund => {
                        if self.role != Role::Alice {
                            return Err(err!(Refused, "only Alice refunds"));
                        }
                        if self.in_flight_of(EscrowIxKind::SetReady) {
                            return Err(err!(Refused, "never set_ready and refund in flight together"));
                        }
                        if self.st.secret != Some(SecretKind::Refund) {
                            self.record(WalRecord::SecretBroadcast { kind: SecretKind::Refund }, rng)?;
                        }
                        alloc::vec![eix::refund(&d, &t, &a, &self.scalars.s.to_bytes())]
                    }
                    EscrowIxKind::Punish => alloc::vec![eix::punish(&d, &t, &a)],
                    EscrowIxKind::SettlePublic => {
                        alloc::vec![eix::settle_public(
                            &d,
                            &a.state,
                            &a.vault,
                            &self.auth(),
                            &self.settle_destination,
                            payer
                        )?]
                    }
                    other => return Err(err!(Refused, "{other:?} is user-initiated (co-sign flows)")),
                };
                Ok(Prepared::Escrow { kind: *kind, ixs })
            }
            Action::Lock => {
                if self.role != Role::Bob || self.st.local_aborted || self.recovered {
                    return Err(err!(Refused, "lock forbidden (role, LOCAL_ABORTED or recovered)"));
                }
                let (_, split) = self.split()?;
                if !self.st.intent_lock {
                    self.record(
                        WalRecord::IntentZephLock { address: split.address.clone(), amount: t.target_amount },
                        rng,
                    )?;
                }
                Ok(Prepared::Lock { split, amount: t.target_amount })
            }
            Action::Sweep => {
                let r = self.revealed.ok_or_else(|| err!(NotYet, "revealed scalar not yet observed"))?;
                Ok(Prepared::Sweep(self.sweep_request(&r)?))
            }
            _ => Err(err!(Refused, "nothing to prepare for {action:?}")),
        }
    }

    /// The sweep request once the counterparty's scalar is public on chain.
    pub fn sweep_request(&self, revealed: &[u8; 32]) -> Result<SweepRequest> {
        let (cp_s, own_s) = match self.role {
            Role::Alice => (&self.terms.S_b, &self.terms.S_a),
            Role::Bob => (&self.terms.S_a, &self.terms.S_b),
        };
        if !crate::crypto::ed25519::scalar_matches(revealed, cp_s) {
            return Err(err!(Crypto, "revealed scalar does not match the counterparty spend key"));
        }
        let _ = own_s;
        let spend = self.scalars.s + Scalar::from_bytes_mod_order(*revealed);
        let (v, split) = self.split()?;
        split.check(&v, Some(&spend))?;
        Ok(SweepRequest {
            split,
            spend_key: spend,
            view_key: v,
            asset_type: asset_wire_tag(&self.terms)?,
            restore_height: self.terms.zeph_height_hint.saturating_sub(SDK_HINT_RESCAN_MARGIN),
            destination: self.destination.clone(),
        })
    }

    /// Records a signed transaction (in flight) before it is sent.
    pub fn mark_signed<R: RngCore + CryptoRng>(
        &mut self,
        kind: EscrowIxKind,
        sig: &[u8; 64],
        last_valid_block_height: u64,
        rng: &mut R,
    ) -> Result<()> {
        if kind.carries_secret() {
            let need = if kind == EscrowIxKind::Claim { SecretKind::Claim } else { SecretKind::Refund };
            if self.st.secret != Some(need) {
                return Err(err!(Refused, "secret transaction signed without a durable SECRET_BROADCAST"));
            }
        }
        self.record(WalRecord::TxSigned { kind, sig_hex: hex::encode(sig), last_valid_block_height }, rng)
    }

    /// Records the lock transaction hash returned by the wallet.
    pub fn mark_lock_sent<R: RngCore + CryptoRng>(&mut self, tx_hash: &str, rng: &mut R) -> Result<()> {
        if !self.st.intent_lock {
            return Err(err!(Refused, "lock sent without INTENT_ZEPH_LOCK"));
        }
        self.record(WalRecord::ZephLockSent { tx_hash: tx_hash.into() }, rng)
    }

    /// Reconciliation after a crash between `INTENT_ZEPH_LOCK` and the sent
    /// record: a found lock is adopted; `NotFound` (and no mempool entry)
    /// clears the way to send again.
    pub fn reconcile_lock<R: RngCore + CryptoRng>(&mut self, v: &LockVerdict, rng: &mut R) -> Result<bool> {
        match v {
            LockVerdict::Pending { tx_hash, .. } | LockVerdict::Confirmed { tx_hash, .. } => {
                self.mark_lock_sent(tx_hash, rng)?;
                Ok(false)
            }
            LockVerdict::NotFound => {
                self.lock_checked_absent = true;
                if self.st.terminal.is_some() {
                    self.record(WalRecord::LockAbsent, rng)?;
                    return Ok(false);
                }
                Ok(true)
            }
            LockVerdict::Rejected { .. } => Err(err!(Refused, "an unexpected output pays the split address")),
        }
    }

    /// Maps an opening failure. `StateAlreadyExists` (`0x6020`) on
    /// `open_swap_public` while the state is `Unfunded` means someone ran
    /// `create_swap` on the public terms first: the terms are dead and must be
    /// renegotiated with fresh salts (Gate 2 audit `A-P2-1`). For the shielded
    /// path an existing `Unfunded` state with the same `terms_hash` is ours.
    pub fn on_open_failed<R: RngCore + CryptoRng>(
        &mut self,
        kind: EscrowIxKind,
        custom_code: Option<u32>,
        observed: Option<&EscrowState>,
        rng: &mut R,
    ) -> Result<()> {
        const STATE_ALREADY_EXISTS: u32 = 0x6020;
        let unfunded = matches!(observed, Some(EscrowState::Full(f)) if f.status == Status::Unfunded && f.terms_hash == self.addrs.terms_hash);
        match (kind, custom_code) {
            (EscrowIxKind::OpenSwapPublic, Some(STATE_ALREADY_EXISTS)) if unfunded => {
                self.record(WalRecord::Abandoned { reason: "StateAlreadyExists on Unfunded (A-P2-1)".into() }, rng)?;
                Err(err!(
                    Renegotiate,
                    "an Unfunded state already exists for these public terms: renegotiate fresh terms and salts"
                ))
            }
            (EscrowIxKind::CreateSwap, Some(STATE_ALREADY_EXISTS)) if unfunded => {
                self.opening = Some(EscrowIxKind::CreateSwap);
                Ok(())
            }
            _ => Err(err!(Rpc, "{kind:?} failed (code {custom_code:?})")),
        }
    }

    /// Bob co-signs `cancel_mutual` (item 7). `LOCAL_ABORTED` is durable
    /// before this returns `Ok`, and Bob never locks afterwards.
    pub fn authorize_cancel<R: RngCore + CryptoRng>(
        &mut self,
        msg: &crate::solana::message::Message,
        own_blockhash: &[u8; 32],
        lock_provably_dead: bool,
        rng: &mut R,
    ) -> Result<()> {
        rules::inspect_cosign_message(
            msg,
            EscrowIxKind::CancelMutual,
            &self.deployment.program_id,
            &self.addrs.state,
            own_blockhash,
        )?;
        if self.role == Role::Bob {
            if self.recovered {
                return Err(err!(Refused, "a recovered Bob never co-signs cancel_mutual"));
            }
            if self.st.secret == Some(SecretKind::Claim) {
                return Err(err!(Refused, "Bob broadcast claim(s_b): never co-sign cancel_mutual"));
            }
            if (self.st.intent_lock || self.st.lock_tx.is_some()) && !lock_provably_dead {
                return Err(err!(Refused, "a lock exists or can still appear"));
            }
            if !self.st.local_aborted {
                self.record(WalRecord::LocalAborted, rng)?;
            }
        }
        Ok(())
    }

    /// Early `close_settled_state` co-sign (item 12).
    pub fn authorize_close<R: RngCore + CryptoRng>(
        &mut self,
        msg: &crate::solana::message::Message,
        own_blockhash: &[u8; 32],
        quorum_settled: bool,
        rng: &mut R,
    ) -> Result<()> {
        if !quorum_settled {
            return Err(err!(Refused, "vault_settled not confirmed at finalized on >= 2 RPCs"));
        }
        let sweeper = matches!(
            (self.role, self.st.terminal),
            (Role::Alice, Some(Status::Claimed)) | (Role::Bob, Some(Status::Refunded))
        );
        let has_target = !(self.role == Role::Bob && self.st.lock_tx.is_none());
        if sweeper && has_target && self.st.sweep_tx.is_none() {
            return Err(err!(Refused, "never co-sign the early close before the own sweep confirms"));
        }
        rules::inspect_cosign_message(
            msg,
            EscrowIxKind::CloseSettledState,
            &self.deployment.program_id,
            &self.addrs.state,
            own_blockhash,
        )?;
        if !self.st.close_cosigned {
            self.record(WalRecord::CloseCosigned, rng)?;
        }
        Ok(())
    }
}

/// The wire asset tag of a swap (`zephyr:ZPH` -> `"ZPH"`).
pub fn asset_wire_tag(t: &SwapTerms) -> Result<String> {
    match t.asset_chain_tag.as_str() {
        "zephyr:ZPH" => Ok("ZPH".into()),
        other => Err(err!(Refused, "asset {other} is not enabled")),
    }
}
