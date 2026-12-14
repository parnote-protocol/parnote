// SPDX-License-Identifier: MIT OR Apache-2.0
//! The swap engine: a sans-I/O decision function over the WAL-backed swap
//! state, implementing `ESCROW_ED25519.md` Section 6.4.
//!
//! The driver loop is: observe (the `>= 2`-operator quorum height, then the
//! quorum escrow view at a context slot at or after the height read, landed
//! signatures, target-chain facts) -> [`SwapSession::decide`] ->
//! [`SwapSession::prepare`] (WAL writes happen here: `SECRET_BROADCAST`,
//! `INTENT_TARGET_LOCK`) -> sign -> [`SwapSession::mark_signed`] (the in-flight
//! record, with the signed wire bytes) -> send to every reachable endpoint.
//!
//! - `prepare` only accepts the action the immediately preceding `decide`
//!   returned (a single-use decision token): every Section 6.4 timing check
//!   lives in `decide`, and a caller cannot obtain a secret-carrying
//!   instruction outside it.
//! - Once `SECRET_BROADCAST(kind)` is durable, same-kind retries are never
//!   gated on the in-flight state or on a single endpoint's view: `decide`
//!   returns [`Action::Rebroadcast`] (the identical signed bytes, to every
//!   endpoint) between re-signs, and a fresh fee-escalated re-sign every
//!   [`SECRET_RESIGN_INTERVAL_MS`] on the monotonic clock, until a quorum
//!   terminal view or the deadline (`tcd` / `t2`). Fresh re-signs stop at
//!   `deadline - 120` s ([`rules::secret_resign_allowed`]) so a failed late
//!   landing can never publish the secret after the deadline; only identical
//!   bytes signed before that cutoff are rebroadcast in the last `120` s.
//! - A transaction of a different kind blocks (the `set_ready` / `refund`
//!   exclusion) until it landed or expired, where expiry needs the quorum
//!   height above its `lastValidBlockHeight` and an escrow view at a context
//!   slot at or after that height read (causal barrier).

use alloc::{string::String, vec::Vec};

use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    adapters::escrow_ed25519::enabled_asset,
    consts::*,
    crypto::ed25519::{SwapRole, SwapScalars, scalar_matches, split_sum, view_key},
    error::{Result, err},
    escrow::{
        Status, SwapAddresses, SwapTerms, T0Profile,
        ix::{self as eix, EscrowDeployment, EscrowIxKind},
        state::{EscrowFull, EscrowState},
    },
    hex,
    keys::SwapSeed,
    pins::VerifiedPins,
    platform::WalStorage,
    rpc::quorum::{base64_decode, base64_encode},
    solana::{
        compute_budget::{
            DEADLINE_IX_CU_LIMIT, DEADLINE_IX_WITH_MEMO_CU_LIMIT, PriorityFeePolicy, SET_READY_CU_LIMIT,
            SET_READY_WITH_MEMO_CU_LIMIT, claim_memo_fee_policy,
        },
        message::{DecodedTransaction, Instruction, Message, decode_transaction},
        pubkey::{Pubkey, well_known},
    },
    swap::{
        oracle_memo::{OracleMemo, OracleMemoConfig},
        rules::{self, Clocks, CosignContext},
        wal::{Role, SecretKind, SwapWal, UserConfirmation, WalRecord, ZeroizedString},
    },
    wallet::{LockCheckRequest, LockVerdict, SplitAddress, SweepRequest},
};

pub use crate::wallet::OwnOutgoing;

/// Re-sign cadence of a secret-carrying transaction once
/// `SECRET_BROADCAST(kind)` is durable (monotonic clock).
pub const SECRET_RESIGN_INTERVAL_MS: u64 = 25_000;
/// Target-chain blocks a lock must stay absent (view wallet and chain) before
/// a terminal swap records `LockAbsent` without the sending wallet's history.
pub const LOCK_ABSENT_MIN_BLOCKS: u64 = 20;
/// Consecutive target-chain observation anomaly cycles (unavailable view or
/// daemon divergence) before escalating to `Action::NeedsUser` (`Fable S2 L-6`).
pub const MAX_TARGET_ANOMALY_CYCLES: u32 = 20;

/// The `>= 2`-operator `"finalized"` escrow view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumObs {
    /// `None` if the account does not exist.
    pub state: Option<EscrowState>,
    pub clocks: Clocks,
    /// Lowest context slot over the agreeing legs.
    pub min_slot: u64,
}

/// The `>= 2`-operator `"finalized"` block height (largest agreeing subset of
/// distinct-operator, distinct-host legs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuorumHeight {
    /// Lowest block height over the agreeing legs (used for expiry).
    pub min_block_height: u64,
    /// Highest block height over the agreeing legs (bounds `lastValidBlockHeight`).
    pub max_block_height: u64,
    /// Highest context slot over the agreeing legs (the causal barrier).
    pub max_slot: u64,
}

/// Target-chain facts for this swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetObs {
    pub tip: u64,
    pub paused: bool,
    /// `check_lock_output` verdict for the swap's split address.
    pub lock: LockVerdict,
    /// This party's sweep transaction has a confirmed receipt.
    pub sweep_confirmed: Option<String>,
}

/// One observation of the world.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Observation {
    /// `None` when fewer than two operators agree (or their clocks spread too far).
    pub quorum: Option<QuorumObs>,
    /// The quorum finalized block height, read **before** `quorum`.
    pub quorum_height: Option<QuorumHeight>,
    /// Signatures `>= 2` distinct operators report in finalized blocks.
    pub landed: Vec<[u8; 64]>,
    pub device_utc: i64,
    pub monotonic_ms: u64,
    /// `None` when the target-chain view is unavailable (fails closed).
    pub target: Option<TargetObs>,
    /// `true` iff `bob_claim_auth` is executable or owned by `SYSVAR_OWNER`
    /// (Track 1 `ESCROW_ED25519.md` Section 5.4 / 6.5).
    pub bob_claim_auth_unpayable: bool,
    /// `true` iff `deployer_fee_recipient` is executable or not System-owned (`BOND-D7`).
    pub deployer_fee_recipient_unpayable: bool,
    /// Quorum-verified `LastRestartSlot::last_restart_slot`, read in the same
    /// `getMultipleAccounts` call as the escrow view (`None` if unavailable;
    /// `punish` then fails closed).
    pub last_restart_slot: Option<u64>,
    /// Highest Solana slot reported by any single reachable safety-route
    /// endpoint this tick (for example `getSlot` at `"processed"`), read when
    /// the quorum view is unavailable. Liveness evidence only: it feeds the
    /// `SDK_CLAIM_SLOT_STALL_MS` stall detector, never a timing decision.
    pub safety_slot: Option<u64>,
}

/// Final outcome for this party.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
pub enum Action {
    Wait(&'static str),
    /// The user must confirm (item 2 timer rule). Recomputed on every
    /// `Ready` tick (never latched) until [`SwapSession::confirm_user`]
    /// records the answer; never returned while `LastRestartSlot` is unknown.
    NeedsUser(&'static str),
    Escrow(EscrowIxKind),
    /// Resend these identical signed transactions to every reachable
    /// endpoint (quorum endpoints first). Never gated on the in-flight state.
    Rebroadcast {
        kind: EscrowIxKind,
        txs: Vec<Vec<u8>>,
    },
    /// Bob: build (two-phase) or send the target-chain lock (after `INTENT_TARGET_LOCK`).
    Lock,
    /// Bob: relay the persisted, already signed lock transaction.
    RelayLock,
    /// Bob: an intent exists without a sent record; look for the lock on the
    /// target chain and in the sending wallet's own history.
    ReconcileLock,
    /// Sweep the target-chain output.
    Sweep,
    Done(Outcome),
}

/// What [`SwapSession::prepare`] returns.
#[derive(Debug)]
#[non_exhaustive]
pub enum Prepared {
    /// Escrow instruction(s) to sign with the party's auth key.
    Escrow {
        kind: EscrowIxKind,
        ixs: Vec<Instruction>,
        /// A fixed compute limit for deadline-bound instructions (no simulation).
        cu_limit: Option<u32>,
        /// Priority-fee bounds (deadline-aware for secret and punish retries).
        fee_policy: PriorityFeePolicy,
        /// `true` for deadline-bound / urgent transactions (`Claim`, `Refund`,
        /// `Punish`) that MUST be priced via `Router::bounded_unit_price_urgent`
        /// on `Route::Safety` (`R3-F-I-02`).
        escalated: bool,
    },
    /// Lock parameters.
    Lock {
        split: SplitAddress,
        amount: u64,
    },
    /// Relay this persisted lock transaction (`tx_metadata` for `wallet-rpc` `relay_tx`).
    RelayLock {
        tx_hash: String,
        tx_metadata: Zeroizing<Vec<u8>>,
    },
    Sweep(SweepRequest),
}

/// Inputs of [`SwapSession::reconcile_lock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockReconcile {
    pub view: LockVerdict,
    pub own_outgoing: OwnOutgoing,
    /// Target-chain tip at the time of the check.
    pub tip: u64,
}

/// A transaction in flight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlight {
    pub kind: EscrowIxKind,
    pub sig: [u8; 64],
    pub last_valid_block_height: u64,
    pub wire: Vec<u8>,
}

/// State folded from the WAL.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct WalState {
    pub recovered: bool,
    pub intent_lock: bool,
    pub lock_built: Option<(String, Zeroizing<Vec<u8>>)>,
    pub lock_tx: Option<String>,
    pub secret: Option<SecretKind>,
    /// `t_claim_deadline` persisted with `SECRET_BROADCAST(claim)`.
    pub secret_t_claim_deadline: Option<i64>,
    pub ever_signed: Vec<EscrowIxKind>,
    pub in_flight: Vec<InFlight>,
    pub local_aborted: bool,
    pub terminal: Option<Status>,
    pub revealed: Option<[u8; 32]>,
    pub user_confirmed: Vec<UserConfirmation>,
    pub sweep_not_before: Option<i64>,
    pub sweep_sent: Vec<String>,
    pub sweep_tx: Option<String>,
    pub close_cosigned: bool,
    pub abandoned: bool,
    pub lock_absent: bool,
}

impl core::fmt::Debug for WalState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WalState")
            .field("recovered", &self.recovered)
            .field("intent_lock", &self.intent_lock)
            .field("lock_built", &self.lock_built.as_ref().map(|(h, m)| (h, m.len())))
            .field("lock_tx", &self.lock_tx)
            .field("secret", &self.secret)
            .field("secret_t_claim_deadline", &self.secret_t_claim_deadline)
            .field("ever_signed", &self.ever_signed)
            .field("in_flight_len", &self.in_flight.len())
            .field("local_aborted", &self.local_aborted)
            .field("terminal", &self.terminal)
            .field("revealed_present", &self.revealed.is_some())
            .field("user_confirmed", &self.user_confirmed)
            .field("sweep_not_before", &self.sweep_not_before)
            .field("sweep_sent", &self.sweep_sent)
            .field("sweep_tx", &self.sweep_tx)
            .field("close_cosigned", &self.close_cosigned)
            .field("abandoned", &self.abandoned)
            .field("lock_absent", &self.lock_absent)
            .finish()
    }
}

impl WalState {
    fn apply(&mut self, r: &WalRecord) -> Result<()> {
        match r {
            WalRecord::Negotiated { recovered, .. } => self.recovered |= *recovered,
            WalRecord::Recovered { .. } => self.recovered = true,
            WalRecord::IntentTargetLock { .. } => self.intent_lock = true,
            WalRecord::TargetLockBuilt { tx_hash, tx_metadata_b64 } => {
                self.lock_built = Some((tx_hash.clone(), Zeroizing::new(base64_decode(tx_metadata_b64.as_str())?)))
            }
            WalRecord::TargetLockSent { tx_hash } => self.lock_tx = Some(tx_hash.clone()),
            WalRecord::LockAbsent => self.lock_absent = true,
            WalRecord::SecretBroadcast { kind, t_claim_deadline } => {
                if self.secret.is_some_and(|k| k != *kind) {
                    return Err(err!(Wal, "two different secrets broadcast"));
                }
                self.secret = Some(*kind);
                if t_claim_deadline.is_some() {
                    self.secret_t_claim_deadline = *t_claim_deadline;
                }
            }
            WalRecord::TxSigned { kind, sig_hex, last_valid_block_height, wire_hex } => {
                self.ever_signed.push(*kind);
                self.in_flight.push(InFlight {
                    kind: *kind,
                    sig: hex::decode_n(sig_hex)?,
                    last_valid_block_height: *last_valid_block_height,
                    wire: hex::decode(wire_hex)?,
                });
            }
            WalRecord::TxResolved { sig_hex, .. } => {
                let s: [u8; 64] = hex::decode_n(sig_hex)?;
                self.in_flight.retain(|f| f.sig != s);
            }
            WalRecord::LocalAborted => self.local_aborted = true,
            WalRecord::TerminalObserved { status, revealed_hex } => {
                self.terminal = Some(Status::from_u8(*status)?);
                if let Some(h) = revealed_hex {
                    self.revealed = Some(hex::decode_n(h)?);
                }
            }
            WalRecord::RevealedObserved { revealed_hex } => self.revealed = Some(hex::decode_n(revealed_hex)?),
            WalRecord::UserConfirmed { what } => self.user_confirmed.push(*what),
            WalRecord::SweepPlanned { not_before_utc } => self.sweep_not_before = Some(*not_before_utc),
            WalRecord::SweepSent { tx_hashes } => self.sweep_sent = tx_hashes.clone(),
            WalRecord::SweepConfirmed { tx_hash } => self.sweep_tx = Some(tx_hash.clone()),
            WalRecord::CloseCosigned => self.close_cosigned = true,
            WalRecord::Abandoned { .. } => self.abandoned = true,
        }
        Ok(())
    }
}

/// One swap of this device. Fields are private; read them through the
/// accessors so the FFI surface stays stable as the engine evolves.
pub struct SwapSession<W: WalStorage> {
    wal: SwapWal<W>,
    st: WalState,
    role: Role,
    terms: SwapTerms,
    /// `true` when `terms` came from the on-chain state alone (the target
    /// amount and confirmation depth are unknown).
    partial_terms: bool,
    addrs: SwapAddresses,
    deployment: EscrowDeployment,
    key_index: u32,
    /// Shielded opening (`CreateSwap` then `FundSwapFromPool`) or public (`OpenSwapPublic`); Alice only.
    opening: Option<EscrowIxKind>,
    t0_profile: T0Profile,
    scalars: SwapScalars,
    /// Local monotonic timer of the first `Ready` observation in this process.
    ready_timer_ms: Option<u64>,
    /// The fresh-timer rule holds on the latest `Ready` tick (recomputed live
    /// every tick, never latched, so a later `LastRestartSlot` observation
    /// that opens post-restart grace can still lead to an automatic refund).
    needs_user: bool,
    /// Target-chain height at which Alice may sign `set_ready` (+1..4 block jitter).
    ready_after_tip: Option<u64>,
    jitter_blocks: u64,
    /// Target-chain tip at the first absent reconciliation in this process.
    absent_since_tip: Option<u64>,
    /// The action of the last `decide` and its monotonic time (single use).
    pending: Option<(Action, u64)>,
    /// Monotonic time of the last secret-carrying `prepare` in this process.
    last_secret_prepare_ms: Option<u64>,
    last_height: Option<QuorumHeight>,
    last_clocks: Option<Clocks>,
    /// Observed on-chain `EscrowFull.t_claim_deadline` from `Status::Ready`,
    /// seeded on resume from the one persisted with `SECRET_BROADCAST(claim)`.
    last_t_claim_deadline: Option<i64>,
    /// `ADR-005`: bilaterally negotiated memo flag (persisted in WAL before signing).
    include_oracle_memo: bool,
    /// `ADR-005`: exact canonical `PNQ1:...` memo string (persisted in WAL).
    oracle_memo: Option<String>,
    /// Last observed `bob_claim_auth_unpayable` flag from `Observation`.
    last_bob_claim_auth_unpayable: bool,
    /// Last observed `deployer_fee_recipient_unpayable` flag from `Observation`.
    last_deployer_fee_recipient_unpayable: bool,
    /// Consecutive `decide` cycles observing target-chain unavailability / anomaly
    /// while waiting on a lock (`Fable S2 L-6`).
    target_anomaly_cycles: u32,
    /// Last observed Solana slot progression `(slot, monotonic_ms)` for 30 s stall detection.
    last_slot_progress: Option<(u64, u64)>,
    destination: String,
    settle_destination: Pubkey,
}

impl<W: WalStorage> Drop for SwapSession<W> {
    fn drop(&mut self) {
        if let Some((_, ref mut meta)) = self.st.lock_built {
            meta.zeroize();
        }
    }
}

impl<W: WalStorage + core::fmt::Debug> core::fmt::Debug for SwapSession<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SwapSession")
            .field("role", &self.role)
            .field("state", &hex::encode(&self.addrs.state.0))
            .field("st", &self.st)
            .field("recovered", &self.st.recovered)
            .field("scalars", &"<redacted>")
            .field("wal", &self.wal)
            .finish_non_exhaustive()
    }
}

fn swap_role(r: Role) -> SwapRole {
    match r {
        Role::Alice => SwapRole::Alice,
        Role::Bob => SwapRole::Bob,
    }
}

/// Uniform draw in `lo..=hi` from a CSPRNG (`lo` when the range is empty).
pub fn uniform<R: RngCore + CryptoRng>(rng: &mut R, lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    match (hi - lo).checked_add(1) {
        Some(span) => lo + rng.next_u64() % span,
        None => rng.next_u64(),
    }
}

/// Parameters shared by every constructor.
#[derive(Clone, Debug)]
pub struct SessionParams {
    pub deployment: EscrowDeployment,
    /// Target-chain receive address for sweeps.
    pub destination: String,
    /// Solana destination for `settle_public`.
    pub settle_destination: Pubkey,
    /// The item 10 `t0` profile of this swap (re-checked when Bob locks).
    pub t0_profile: T0Profile,
}

impl SessionParams {
    /// Builds [`SessionParams`] from a verified on-chain [`VerifiedPins`] witness.
    pub fn from_verified(
        pins: &VerifiedPins,
        destination: String,
        settle_destination: Pubkey,
        t0_profile: T0Profile,
    ) -> Result<Self> {
        Ok(SessionParams {
            deployment: EscrowDeployment::from_verified(pins)?,
            destination,
            settle_destination,
            t0_profile,
        })
    }
}

/// A co-sign request from the counterparty, with this party's own checks.
#[derive(Clone, Copy, Debug)]
pub struct CosignRequest<'a> {
    pub msg: &'a Message,
    /// The blockhash this party fetched itself.
    pub own_blockhash: &'a [u8; 32],
    /// The `>= 2`-operator clocks (item 2 vetoes (b) and (c)).
    pub clocks: &'a Clocks,
    pub device_utc: i64,
    /// Ceiling on the priority fee the message may carry.
    pub max_fee_lamports: u64,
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

    #[allow(clippy::too_many_arguments)]
    fn negotiated(
        role: Role,
        terms: &SwapTerms,
        key_index: u32,
        opening: Option<EscrowIxKind>,
        t0_profile: T0Profile,
        recovered: bool,
        terms_hash: Option<[u8; 32]>,
        memo_cfg: &OracleMemoConfig,
        target_destination: Option<String>,
        settle_destination: Option<String>,
    ) -> WalRecord {
        WalRecord::Negotiated {
            role,
            terms_hex: hex::encode(&terms.to_bytes()),
            key_index,
            opening,
            t0_profile,
            recovered,
            terms_hash_hex: terms_hash.map(|h| hex::encode(&h)),
            include_oracle_memo: memo_cfg.include_oracle_memo,
            oracle_memo: memo_cfg.memo.clone(),
            target_destination,
            settle_destination,
        }
    }

    fn check_verified_pins(pins: &VerifiedPins, p: &SessionParams) -> Result<()> {
        let verified = pins.escrow_deployment()?;
        if p.deployment != verified {
            return Err(err!(Refused, "SessionParams deployment does not match VerifiedPins"));
        }
        Ok(())
    }

    /// Starts a new swap using a verified on-chain [`VerifiedPins`] witness
    /// (preferred production and FFI constructor).
    #[allow(clippy::too_many_arguments)]
    pub fn create_verified<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        role: Role,
        terms: SwapTerms,
        key_index: u32,
        opening: Option<EscrowIxKind>,
        seed: &SwapSeed,
        pins: &VerifiedPins,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        Self::create_verified_with_memo(
            storage,
            wal_key,
            role,
            terms,
            key_index,
            opening,
            seed,
            pins,
            p,
            &OracleMemoConfig::disabled(),
            rng,
        )
    }

    /// Starts a new swap with a bilaterally negotiated `ADR-005`
    /// [`OracleMemoConfig`] using a verified on-chain [`VerifiedPins`] witness.
    #[allow(clippy::too_many_arguments)]
    pub fn create_verified_with_memo<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        role: Role,
        terms: SwapTerms,
        key_index: u32,
        opening: Option<EscrowIxKind>,
        seed: &SwapSeed,
        pins: &VerifiedPins,
        p: &SessionParams,
        memo_cfg: &OracleMemoConfig,
        rng: &mut R,
    ) -> Result<Self> {
        Self::check_verified_pins(pins, p)?;
        Self::create_with_memo(storage, wal_key, role, terms, key_index, opening, seed, p, memo_cfg, rng)
    }

    /// Resumes from the WAL using a verified on-chain [`VerifiedPins`] witness.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_verified<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        swap_id: [u8; 32],
        seed: &SwapSeed,
        pins: &VerifiedPins,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        Self::check_verified_pins(pins, p)?;
        Self::resume(storage, wal_key, swap_id, seed, p, rng)
    }

    /// Restores by seed-only recovery (full terms) using a verified on-chain [`VerifiedPins`] witness.
    #[allow(clippy::too_many_arguments)]
    pub fn recovered_verified<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        role: Role,
        terms: SwapTerms,
        key_index: u32,
        seed: &SwapSeed,
        pins: &VerifiedPins,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        Self::check_verified_pins(pins, p)?;
        Self::recovered(storage, wal_key, role, terms, key_index, seed, p, rng)
    }

    /// Restores from the on-chain 400-byte state using a verified on-chain [`VerifiedPins`] witness.
    #[allow(clippy::too_many_arguments)]
    pub fn recovered_from_state_verified<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        role: Role,
        full: &EscrowFull,
        state_address: &Pubkey,
        key_index: u32,
        seed: &SwapSeed,
        pins: &VerifiedPins,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        Self::check_verified_pins(pins, p)?;
        Self::recovered_from_state(storage, wal_key, role, full, state_address, key_index, seed, p, rng)
    }

    /// Starts a new swap: writes `Negotiated` (terms were checked by
    /// [`crate::swap::negotiation`] before this call). Production callers
    /// should prefer [`SwapSession::create_verified`].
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
        Self::create_with_memo(
            storage,
            wal_key,
            role,
            terms,
            key_index,
            opening,
            seed,
            p,
            &OracleMemoConfig::disabled(),
            rng,
        )
    }

    /// Starts a new swap with an explicit bilaterally negotiated `ADR-005`
    /// [`OracleMemoConfig`], validating the memo against `terms`, `state_pda`,
    /// and `deployer_fee_bps` and persisting it in `WalRecord::Negotiated`
    /// BEFORE any transaction signature is produced.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_memo<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        role: Role,
        terms: SwapTerms,
        key_index: u32,
        opening: Option<EscrowIxKind>,
        seed: &SwapSeed,
        p: &SessionParams,
        memo_cfg: &OracleMemoConfig,
        rng: &mut R,
    ) -> Result<Self> {
        if terms.target_amount == 0 {
            return Err(err!(Refused, "target_amount must be non-zero"));
        }
        if terms.target_min_conf == 0 {
            return Err(err!(Refused, "target_min_conf must be non-zero"));
        }
        let addrs = terms.addresses(&p.deployment.program_id);
        let validated_memo = OracleMemoConfig::from_negotiated(
            memo_cfg.include_oracle_memo,
            memo_cfg.memo.as_deref(),
            &terms,
            &addrs.state,
            p.deployment.deployer_fee_bps,
        )?;
        let scalars = Self::derive_scalars(role, seed, &terms, &p.deployment.program_id)?;
        if role == Role::Alice
            && !matches!(opening, Some(EscrowIxKind::OpenSwapPublic) | Some(EscrowIxKind::CreateSwap))
        {
            return Err(err!(Config, "Alice opens with OpenSwapPublic or CreateSwap"));
        }
        let mut wal = SwapWal::create(storage, wal_key, addrs.terms_hash, rng)?;
        wal.append(
            &Self::negotiated(
                role,
                &terms,
                key_index,
                opening,
                p.t0_profile,
                false,
                None,
                &validated_memo,
                Some(p.destination.clone()),
                Some(p.settle_destination.to_base58()),
            ),
            rng,
        )?;
        Ok(Self::assemble(
            wal,
            WalState::default(),
            role,
            terms,
            false,
            addrs,
            key_index,
            opening,
            scalars,
            validated_memo,
            p,
            rng,
        ))
    }

    /// Resumes from the WAL after a restart. Monotonic timers start fresh;
    /// the recovered-party rules, the `t0` profile, the persisted `ADR-005`
    /// memo config, and every durable record are restored.
    pub fn resume<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        swap_id: [u8; 32],
        seed: &SwapSeed,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        let (wal, recs): (SwapWal<W>, Vec<WalRecord>) = SwapWal::open(storage, wal_key, swap_id)?;
        let first = recs.first().cloned().ok_or_else(|| err!(Wal, "empty WAL"))?;
        let WalRecord::Negotiated {
            role,
            terms_hex,
            key_index,
            opening,
            t0_profile,
            terms_hash_hex,
            include_oracle_memo,
            oracle_memo,
            target_destination,
            settle_destination,
            ..
        } = first.clone()
        else {
            return Err(err!(Wal, "WAL does not start with Negotiated"));
        };
        if let Some(ref td) = target_destination
            && td != &p.destination
        {
            return Err(err!(Wal, "resume target_destination does not match WAL Negotiated record"));
        }
        if let Some(ref sd) = settle_destination
            && sd != &p.settle_destination.to_base58()
        {
            return Err(err!(Wal, "resume settle_destination does not match WAL Negotiated record"));
        }
        let terms = SwapTerms::from_bytes(&hex::decode(&terms_hex)?)?;
        let (addrs, partial) = match &terms_hash_hex {
            Some(h) => (SwapAddresses::from_terms_hash(hex::decode_n(h)?, &p.deployment.program_id), true),
            None => (terms.addresses(&p.deployment.program_id), false),
        };
        if addrs.terms_hash != swap_id {
            return Err(err!(Wal, "WAL terms do not hash to the swap id"));
        }
        let validated_memo = if partial {
            OracleMemoConfig::disabled()
        } else {
            match OracleMemoConfig::from_negotiated(
                include_oracle_memo,
                oracle_memo.as_deref(),
                &terms,
                &addrs.state,
                p.deployment.deployer_fee_bps,
            ) {
                Ok(cfg) => cfg,
                Err(_e) => {
                    #[cfg(feature = "native")]
                    std::eprintln!(
                        "parnote-sdk-core: warning: stored oracle memo failed revalidation on resume ({_e}); degrading to memo-off"
                    );
                    OracleMemoConfig::disabled()
                }
            }
        };
        let scalars = Self::derive_scalars(role, seed, &terms, &p.deployment.program_id)?;
        let mut st = WalState::default();
        st.apply(&first)?;
        for r in &recs[1..] {
            st.apply(r)?;
        }
        let mut params = p.clone();
        params.t0_profile = t0_profile;
        Ok(Self::assemble(
            wal,
            st,
            role,
            terms,
            partial,
            addrs,
            key_index,
            opening,
            scalars,
            validated_memo,
            &params,
            rng,
        ))
    }

    /// A party restored by seed-only recovery with complete terms (no WAL
    /// history). A fresh WAL is started whose first record carries the
    /// `recovered` flag, so the recovered-party rules survive every restart.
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
        Self::open_recovered(storage, wal_key, role, terms, false, addrs, key_index, seed, p, rng)
    }

    /// A party restored from the on-chain 400-byte state alone (`ESCROW_ED25519.md`
    /// Section 11 step 4). The layout lacks `target_amount` and
    /// `target_min_conf`; the engine uses the on-chain `terms_hash` and PDAs
    /// directly and drives the Solana-side transitions (`refund`, `claim`
    /// after `check_lock_output`, `settle`, `sweep`) without them. Lock checks
    /// use the most conservative values (any output to the split address
    /// counts as a visible lock).
    #[allow(clippy::too_many_arguments)]
    pub fn recovered_from_state<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        role: Role,
        full: &EscrowFull,
        state_address: &Pubkey,
        key_index: u32,
        seed: &SwapSeed,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        let addrs = SwapAddresses::from_terms_hash(full.terms_hash, &p.deployment.program_id);
        if addrs.state != *state_address {
            return Err(err!(Refused, "state address is not the PDA of the on-chain terms_hash"));
        }
        let terms = SwapTerms {
            asset_chain_tag: full.asset_chain_tag,
            alice_refund_auth: full.alice_refund_auth,
            bob_claim_auth: full.bob_claim_auth,
            S_a: full.S_a,
            S_b: full.S_b,
            U_a: full.U_a,
            U_b: full.U_b,
            alice_salt: full.alice_salt,
            bob_salt: full.bob_salt,
            zeph_height_hint: full.zeph_height_hint,
            payout_amount: full.payout_amount,
            claim_stipend: full.claim_stipend,
            target_amount: 0,
            t0: full.t0,
            t_ready_deadline: full.t_ready_deadline,
            t2: full.t2,
            claim_window: full.claim_window,
            target_min_conf: 0,
            integrator_id: full.integrator_id,
        };
        Self::open_recovered(storage, wal_key, role, terms, true, addrs, key_index, seed, p, rng)
    }

    #[allow(clippy::too_many_arguments)]
    fn open_recovered<R: RngCore + CryptoRng>(
        storage: W,
        wal_key: [u8; 32],
        role: Role,
        terms: SwapTerms,
        partial: bool,
        addrs: SwapAddresses,
        key_index: u32,
        seed: &SwapSeed,
        p: &SessionParams,
        rng: &mut R,
    ) -> Result<Self> {
        let scalars = Self::derive_scalars(role, seed, &terms, &p.deployment.program_id)?;
        let (mut wal, existing) = SwapWal::open(storage, wal_key, addrs.terms_hash)?;
        let mut st = WalState::default();
        if existing.is_empty() {
            let rec = Self::negotiated(
                role,
                &terms,
                key_index,
                None,
                p.t0_profile,
                true,
                partial.then_some(addrs.terms_hash),
                &OracleMemoConfig::disabled(),
                Some(p.destination.clone()),
                Some(p.settle_destination.to_base58()),
            );
            wal.append(&rec, rng)?;
            st.apply(&rec)?;
        } else {
            for r in &existing {
                st.apply(r)?;
            }
            if !st.recovered {
                let rec = WalRecord::Recovered { reason: "seed-only recovery over an existing WAL".into() };
                wal.append(&rec, rng)?;
                st.apply(&rec)?;
            }
        }
        Ok(Self::assemble(
            wal,
            st,
            role,
            terms,
            partial,
            addrs,
            key_index,
            None,
            scalars,
            OracleMemoConfig::disabled(),
            p,
            rng,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble<R: RngCore + CryptoRng>(
        wal: SwapWal<W>,
        st: WalState,
        role: Role,
        terms: SwapTerms,
        partial_terms: bool,
        addrs: SwapAddresses,
        key_index: u32,
        opening: Option<EscrowIxKind>,
        scalars: SwapScalars,
        memo_cfg: OracleMemoConfig,
        p: &SessionParams,
        rng: &mut R,
    ) -> Self {
        let last_t_claim_deadline = st.secret_t_claim_deadline;
        SwapSession {
            wal,
            st,
            role,
            terms,
            partial_terms,
            addrs,
            deployment: p.deployment,
            key_index,
            opening,
            t0_profile: p.t0_profile,
            scalars,
            ready_timer_ms: None,
            needs_user: false,
            ready_after_tip: None,
            jitter_blocks: uniform(rng, SET_READY_JITTER_MIN_BLOCKS, SET_READY_JITTER_MAX_BLOCKS),
            absent_since_tip: None,
            pending: None,
            last_secret_prepare_ms: None,
            last_height: None,
            last_clocks: None,
            last_t_claim_deadline,
            include_oracle_memo: memo_cfg.include_oracle_memo,
            oracle_memo: memo_cfg.memo,
            last_bob_claim_auth_unpayable: false,
            last_deployer_fee_recipient_unpayable: false,
            target_anomaly_cycles: 0,
            last_slot_progress: None,
            destination: p.destination.clone(),
            settle_destination: p.settle_destination,
        }
    }

    // ---- accessors -------------------------------------------------------

    pub fn wal(&self) -> &SwapWal<W> {
        &self.wal
    }

    pub fn wal_mut(&mut self) -> &mut SwapWal<W> {
        &mut self.wal
    }

    /// The state folded from the durable WAL.
    pub fn wal_state(&self) -> &WalState {
        &self.st
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn terms(&self) -> &SwapTerms {
        &self.terms
    }

    /// `true` when the terms were rebuilt from the on-chain state alone.
    pub fn has_partial_terms(&self) -> bool {
        self.partial_terms
    }

    pub fn addresses(&self) -> &SwapAddresses {
        &self.addrs
    }

    pub fn deployment(&self) -> &EscrowDeployment {
        &self.deployment
    }

    pub fn key_index(&self) -> u32 {
        self.key_index
    }

    pub fn opening(&self) -> Option<EscrowIxKind> {
        self.opening
    }

    pub fn t0_profile(&self) -> T0Profile {
        self.t0_profile
    }

    /// `ADR-005`: `true` iff both parties opted into attaching the `PNQ1` memo.
    pub fn include_oracle_memo(&self) -> bool {
        self.include_oracle_memo
    }

    /// `ADR-005`: exact canonical `PNQ1:...` memo string persisted in WAL.
    pub fn oracle_memo(&self) -> Option<&str> {
        self.oracle_memo.as_deref()
    }

    /// Re-validates the persisted `PNQ1` memo before attaching it to `set_ready`
    /// or `claim`. Per `M1-P2-03`, any post-negotiation revalidation error
    /// degrades cleanly to memo-off so swap liveness never depends on oracle
    /// memo parsing.
    fn validated_memo_instruction_or_degrade(&self) -> Option<Instruction> {
        if !self.include_oracle_memo {
            return None;
        }
        let Some(raw) = self.oracle_memo.as_deref() else {
            #[cfg(feature = "native")]
            std::eprintln!(
                "parnote-sdk-core: warning: include_oracle_memo is true without stored memo; degrading to memo-off"
            );
            return None;
        };
        let parsed = match OracleMemo::parse(raw.as_bytes()) {
            Ok(p) => p,
            Err(_e) => {
                #[cfg(feature = "native")]
                std::eprintln!(
                    "parnote-sdk-core: warning: stored oracle memo failed parse ({_e}); degrading to memo-off"
                );
                return None;
            }
        };
        if let Err(_e) = parsed.validate_against_terms(&self.terms, &self.addrs.state, self.deployment.deployer_fee_bps)
        {
            #[cfg(feature = "native")]
            std::eprintln!(
                "parnote-sdk-core: warning: stored oracle memo failed terms revalidation ({_e}); degrading to memo-off"
            );
            return None;
        }
        Some(parsed.to_instruction())
    }

    fn validate_signed_wire_programs(&self, kind: EscrowIxKind, tx: &DecodedTransaction) -> Result<()> {
        let cb = well_known::compute_budget();
        let memo_prog = well_known::spl_memo_v2();
        let escrow_prog = self.deployment.program_id;
        let memo_allowed = matches!(kind, EscrowIxKind::SetReady | EscrowIxKind::Claim);
        if !memo_allowed && tx.static_keys.contains(&memo_prog) {
            return Err(err!(Refused, "SPL Memo v2 is strictly forbidden on {kind:?}"));
        }
        for ix in &tx.instructions {
            let prog = tx
                .static_keys
                .get(ix.program_id_index as usize)
                .ok_or_else(|| err!(Refused, "invalid program_id_index in signed transaction"))?;
            if *prog == memo_prog {
                if !memo_allowed {
                    return Err(err!(Refused, "SPL Memo v2 is strictly forbidden on {kind:?}"));
                }
                continue;
            }
            if *prog != cb && *prog != escrow_prog {
                return Err(err!(Refused, "unexpected auxiliary instruction for program {prog} on {kind:?}"));
            }
        }
        Ok(())
    }

    /// The recovered-party rules apply (durable).
    pub fn is_recovered(&self) -> bool {
        self.st.recovered
    }

    /// Durably switches this session to the recovered-party rules of
    /// Section 6.4 item 5 (idempotent). For embedders whose WAL head cannot be
    /// proven against rollback, such as a browser, where the head commitment
    /// and the log share one origin, quota and eviction policy: a restored
    /// older copy of the log is then indistinguishable from the live one, so
    /// the party must act as if its secret may already be public.
    pub fn adopt_recovered_rules<R: RngCore + CryptoRng>(&mut self, reason: &str, rng: &mut R) -> Result<()> {
        if self.st.recovered {
            return Ok(());
        }
        self.record(WalRecord::Recovered { reason: reason.into() }, rng)
    }

    pub fn destination(&self) -> &str {
        &self.destination
    }

    pub fn settle_destination(&self) -> &Pubkey {
        &self.settle_destination
    }

    /// The counterparty scalar revealed on chain (durable).
    pub fn revealed(&self) -> Option<[u8; 32]> {
        self.st.revealed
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

    fn cp_spend(&self) -> &[u8; 32] {
        match self.role {
            Role::Alice => &self.terms.S_b,
            Role::Bob => &self.terms.S_a,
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
        let asset = enabled_asset(self.terms.asset_chain_tag.as_str())?;
        Ok((v, SplitAddress::for_prefix(asset.address_prefix, s, &v)?))
    }

    /// The lock-check request for this swap (both roles). With partial terms
    /// the amount and depth are unknown: any output counts (`target_amount = 1`,
    /// `target_min_conf = 1`), the conservative choice for item 9. For full terms
    /// (`partial_terms == false`), zero values are refused (`Carbon S2 H-02`).
    pub fn lock_check_request(&self, bound: Option<(String, String)>) -> Result<LockCheckRequest> {
        let (target_amount, target_min_conf) = if self.partial_terms {
            (self.terms.target_amount.max(1), self.terms.target_min_conf.max(1))
        } else {
            if self.terms.target_amount == 0 {
                return Err(err!(Refused, "full swap terms have target_amount == 0"));
            }
            if self.terms.target_min_conf == 0 {
                return Err(err!(Refused, "full swap terms have target_min_conf == 0"));
            }
            (self.terms.target_amount, self.terms.target_min_conf)
        };
        let (v, split) = self.split()?;
        Ok(LockCheckRequest {
            split,
            view_key: v,
            asset_type: asset_wire_tag(&self.terms)?,
            target_amount,
            target_min_conf,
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

    /// The unified "this party may have target-chain funds at stake" rule
    /// (Section 6.4 item 12(b)), shared by `decide_terminal` and `authorize_close`.
    fn has_target(&self) -> bool {
        self.role == Role::Alice
            || self.st.lock_tx.is_some()
            || ((self.st.recovered || self.st.intent_lock) && !self.st.lock_absent)
    }

    /// Resolves in-flight transactions (item 5: only a quorum-reported landing
    /// or a causally ordered expiry ends it).
    fn resolve_in_flight<R: RngCore + CryptoRng>(&mut self, obs: &Observation, rng: &mut R) -> Result<()> {
        let (h, hs) = match obs.quorum_height {
            Some(h) => (Some(h.min_block_height), Some(h.max_slot)),
            None => (None, None),
        };
        let ss = obs.quorum.as_ref().map(|q| q.min_slot);
        let resolved: Vec<(String, bool)> = self
            .st
            .in_flight
            .iter()
            .filter_map(|f| {
                let landed = obs.landed.contains(&f.sig);
                (!rules::still_in_flight(h, hs, ss, f.last_valid_block_height, landed))
                    .then(|| (hex::encode(&f.sig), landed))
            })
            .collect();
        for (sig_hex, landed) in resolved {
            self.record(WalRecord::TxResolved { sig_hex, landed }, rng)?;
        }
        Ok(())
    }

    /// The decision function. The returned action is the only one the next
    /// [`SwapSession::prepare`] accepts.
    pub fn decide<R: RngCore + CryptoRng>(&mut self, obs: &Observation, rng: &mut R) -> Result<Action> {
        self.pending = None;
        // Never carry a stale quorum height or stale clocks across quorum outages:
        // non-secret signing fails closed when height is None, and deadline-aware
        // fee escalation treats clocks == None as maximum urgency.
        self.last_height = obs.quorum_height;
        self.last_clocks = obs.quorum.as_ref().map(|q| q.clocks);
        self.last_bob_claim_auth_unpayable = obs.bob_claim_auth_unpayable;
        self.last_deployer_fee_recipient_unpayable = obs.deployer_fee_recipient_unpayable;
        // Slot progress from every source this tick: the quorum view, the
        // quorum height read, or a single reachable safety-route endpoint, so
        // the outage of one RPC operator (no quorum) never reads as a stall
        // while the cluster is still producing slots.
        let observed_slot =
            [obs.quorum.as_ref().map(|q| q.min_slot), obs.quorum_height.map(|h| h.max_slot), obs.safety_slot]
                .into_iter()
                .flatten()
                .filter(|&s| s > 0)
                .max();
        if let Some(slot) = observed_slot {
            match self.last_slot_progress {
                Some((prev_slot, _)) if slot > prev_slot => {
                    self.last_slot_progress = Some((slot, obs.monotonic_ms));
                }
                None => {
                    self.last_slot_progress = Some((slot, obs.monotonic_ms));
                }
                _ => {}
            }
        }
        self.resolve_in_flight(obs, rng)?;
        let a = self.decide_inner(obs, rng)?;
        if matches!(a, Action::Escrow(_) | Action::Lock | Action::RelayLock | Action::Sweep) {
            self.pending = Some((a.clone(), obs.monotonic_ms));
        }
        Ok(a)
    }

    fn decide_inner<R: RngCore + CryptoRng>(&mut self, obs: &Observation, rng: &mut R) -> Result<Action> {
        if self.st.abandoned {
            return Ok(Action::Done(Outcome::Renegotiate));
        }
        let q = obs.quorum.as_ref();
        if let Some(s) = q.and_then(|q| q.state.as_ref()) {
            if let EscrowState::Full(f) = s {
                if f.terms_hash != self.addrs.terms_hash {
                    return Err(err!(Refused, "on-chain state does not match the agreed terms"));
                }
                if f.status == Status::Ready {
                    self.last_t_claim_deadline = Some(f.t_claim_deadline);
                }
            }
            self.check_chain_ahead(s, rng)?;
            let r = s.revealed_scalar();
            let revealed = (r != [0u8; 32] && scalar_matches(&r, self.cp_spend())).then_some(r);
            if s.status().is_terminal() && self.st.terminal.is_none() {
                self.record(
                    WalRecord::TerminalObserved {
                        status: s.status() as u8,
                        revealed_hex: revealed.map(|r| hex::encode(&r)),
                    },
                    rng,
                )?;
            } else if let Some(r) = revealed
                && self.st.revealed.is_none()
            {
                self.record(WalRecord::RevealedObserved { revealed_hex: hex::encode(&r) }, rng)?;
            }
        }
        self.check_bob_target_ahead(obs, rng)?;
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
            Some(EscrowState::Full(f)) => match f.status {
                Status::Unfunded => Ok(self.decide_unfunded(q, obs)),
                Status::Open => self.decide_open(q, obs, rng),
                Status::Ready => self.decide_ready(q, f.t_claim_deadline, obs, rng),
                _ => Ok(Action::Wait("terminal")),
            },
        }
    }

    /// Chain-ahead reconciliation: an on-chain state this WAL cannot explain
    /// (a restored backup, a truncated or lost log) switches this party to the
    /// recovered-party rules, durably.
    fn check_chain_ahead<R: RngCore + CryptoRng>(&mut self, s: &EscrowState, rng: &mut R) -> Result<()> {
        if self.st.recovered {
            return Ok(());
        }
        let status = s.status();
        let signed = |k: EscrowIxKind| self.st.ever_signed.contains(&k);
        let reason = match self.role {
            Role::Alice => {
                let opened = signed(EscrowIxKind::OpenSwapPublic)
                    || signed(EscrowIxKind::FundSwapFromPool)
                    || signed(EscrowIxKind::CreateSwap);
                if matches!(status, Status::Open | Status::Ready) && !opened {
                    Some("the chain shows an opened swap this WAL never signed")
                } else if status == Status::Ready && !signed(EscrowIxKind::SetReady) {
                    Some("the chain is Ready but this WAL never signed set_ready")
                } else if status == Status::Refunded && self.st.secret != Some(SecretKind::Refund) {
                    Some("the chain is Refunded without SECRET_BROADCAST(refund) in this WAL")
                } else {
                    None
                }
            }
            Role::Bob => {
                // Note: `Status::Ready` is signed unilaterally by Alice and MUST NOT
                // mark an intact Bob WAL as recovered. Only Bob-signed transitions count.
                if status == Status::Claimed && self.st.secret != Some(SecretKind::Claim) {
                    Some("the chain is Claimed without SECRET_BROADCAST(claim) in this WAL")
                } else if status == Status::Punished && !signed(EscrowIxKind::Punish) {
                    Some("the chain is Punished but this WAL never signed punish")
                } else if status == Status::Cancelled && !self.st.local_aborted {
                    Some("the chain is Cancelled without LOCAL_ABORTED in this WAL")
                } else {
                    None
                }
            }
        };
        if let Some(reason) = reason {
            self.record(WalRecord::Recovered { reason: reason.into() }, rng)?;
        }
        Ok(())
    }

    /// `R3-F-P2-02` / `Carbon S2 M-01`: A `Confirmed` target-chain lock at
    /// `(S, V)` with no local `intent_lock` or `lock_tx` is chain-ahead
    /// evidence for Bob (e.g. a rolled-back WAL). Never adopt unconfirmed
    /// `Pending` / mempool outputs here, which an attacker could RBF away;
    /// `decide_open` instead returns `Wait` while such an output is visible
    /// so a rolled-back Bob never double-locks (`O-F9`).
    fn check_bob_target_ahead<R: RngCore + CryptoRng>(&mut self, obs: &Observation, rng: &mut R) -> Result<()> {
        if self.role == Role::Bob
            && !self.st.intent_lock
            && self.st.lock_tx.is_none()
            && let Some(tx_hash) = Self::observed_confirmed_lock(obs)
        {
            if !self.st.recovered {
                self.record(
                    WalRecord::Recovered {
                        reason: "confirmed target-chain lock observed at split address without local intent".into(),
                    },
                    rng,
                )?;
            }
            self.record(WalRecord::TargetLockSent { tx_hash }, rng)?;
        }
        Ok(())
    }

    /// The post-`SECRET_BROADCAST` step: a fresh re-sign on the cadence,
    /// otherwise a rebroadcast of the identical signed bytes.
    /// One item 5 retry step. `resign_ok` is the re-sign cutoff
    /// ([`rules::claim_retry_allowed`] / [`rules::refund_retry_allowed`]): past
    /// it no fresh blockhash is ever signed and only identical bytes signed
    /// before the cutoff are rebroadcast (`Razzer R2 P1`).
    fn secret_step(&self, kind: EscrowIxKind, mono: u64, resign_ok: bool) -> Action {
        if resign_ok && self.last_secret_prepare_ms.is_none_or(|t| mono.saturating_sub(t) >= SECRET_RESIGN_INTERVAL_MS)
        {
            return Action::Escrow(kind);
        }
        let txs: Vec<Vec<u8>> =
            self.st.in_flight.iter().filter(|f| f.kind == kind && !f.wire.is_empty()).map(|f| f.wire.clone()).collect();
        match (txs.is_empty(), resign_ok) {
            (false, _) => Action::Rebroadcast { kind, txs },
            (true, true) => Action::Wait("secret retry cadence"),
            (true, false) => Action::Wait("secret re-sign cutoff reached; nothing left to rebroadcast"),
        }
    }

    fn slot_stalled(&self, monotonic_ms: u64) -> bool {
        self.last_slot_progress
            .is_some_and(|(_, since_ms)| monotonic_ms.saturating_sub(since_ms) > SDK_CLAIM_SLOT_STALL_MS)
    }

    /// Item 5 without a quorum view. Only secret retries continue.
    ///
    /// For `claim` the stall veto applies only when every source of slot
    /// progress (quorum view, quorum height, any single reachable safety-route
    /// endpoint) has shown zero movement for `> SDK_CLAIM_SLOT_STALL_MS`, so a
    /// one-operator outage never aborts retries. The wall-clock checks are
    /// folded into the re-sign boolean: identical already-signed bytes are
    /// still rebroadcast while `local_wall_utc < tcd`, and also when `tcd` is
    /// unknown (a legacy WAL resumed before any `Ready` view), since every
    /// such byte string was signed before the re-sign cutoff.
    fn retry_without_quorum(&self, obs: &Observation) -> Action {
        match self.st.secret {
            Some(SecretKind::Refund) => self.refund_retry(None, None, obs),
            Some(SecretKind::Claim) => {
                if self.slot_stalled(obs.monotonic_ms) {
                    return Action::Wait("claim resend aborted: Solana slot progression stalled > 30s");
                }
                let tcd = self.last_t_claim_deadline;
                if tcd.is_some_and(|tcd| !rules::claim_rebroadcast_allowed(None, obs.device_utc, tcd)) {
                    return Action::Wait("claim resend aborted: local_wall_utc >= t_claim_deadline");
                }
                let ok = rules::claim_retry_allowed(None, obs.device_utc, tcd);
                self.secret_step(EscrowIxKind::Claim, obs.monotonic_ms, ok)
            }
            None => Action::Wait("no >= 2-operator finalized view"),
        }
    }

    fn decide_absent(&self, q: &QuorumObs, obs: &Observation) -> Action {
        let c = &q.clocks;
        match self.role {
            Role::Alice => {
                let first = self.opening.unwrap_or(EscrowIxKind::OpenSwapPublic);
                if self.st.recovered || self.st.ever_signed.contains(&first) && self.in_flight_of(first) {
                    return Action::Wait("opening in flight");
                }
                if c.now_hi.saturating_add(self.t0_profile.floor_s()) > self.terms.t0 {
                    return Action::Done(Outcome::NeverOpened);
                }
                // New risk entry (`open_swap_public` / `create_swap`): the full
                // `SDK_CLOCK_SKEW_MAX` local-vs-RPC check applies.
                if !rules::clock_sane(c, obs.device_utc) {
                    return Action::Wait("clock veto on opening");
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

    fn decide_unfunded(&self, q: &QuorumObs, obs: &Observation) -> Action {
        let c = &q.clocks;
        // New risk entry (`fund_swap_from_pool`, `open_swap_public`) needs the
        // full `SDK_CLOCK_SKEW_MAX` check; `close_unfunded` is an exit and is
        // skew-exempt.
        let sane = rules::clock_sane(c, obs.device_utc);
        match self.role {
            Role::Alice => {
                if c.now_lo >= self.terms.t0 {
                    return Action::Escrow(EscrowIxKind::CloseUnfunded);
                }
                if self.st.recovered {
                    return Action::Wait("unfunded state not ours to fund");
                }
                match self.opening {
                    Some(EscrowIxKind::CreateSwap) => {
                        if self.in_flight_of(EscrowIxKind::FundSwapFromPool)
                            || self.in_flight_of(EscrowIxKind::CreateSwap)
                        {
                            return Action::Wait("funding in flight");
                        }
                        if c.now_hi > self.terms.t0.saturating_sub(SDK_LOCK_CUTOFF) {
                            // Bob would not lock any more (item 11); let it lapse and close at t0.
                            return Action::Wait("too late to fund; close after t0");
                        }
                        if !sane {
                            return Action::Wait("clock veto on funding");
                        }
                        Action::Escrow(EscrowIxKind::FundSwapFromPool)
                    }
                    Some(EscrowIxKind::OpenSwapPublic) => {
                        // Track 1 T1.5 / Section 6.2: an attacker front-running Alice's
                        // `open_swap_public` with `create_swap(terms)` leaves `Status::Unfunded`.
                        // Alice recovers directly by submitting `open_swap_public` while `now < t0`.
                        if self.in_flight_of(EscrowIxKind::OpenSwapPublic) {
                            return Action::Wait("opening in flight");
                        }
                        if c.now_hi > self.terms.t0.saturating_sub(SDK_LOCK_CUTOFF) {
                            return Action::Wait("too late to fund; close after t0");
                        }
                        if !sane {
                            return Action::Wait("clock veto on funding");
                        }
                        Action::Escrow(EscrowIxKind::OpenSwapPublic)
                    }
                    _ => Action::Wait("unfunded state not ours to fund"),
                }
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

    /// Item 9 input. A missing target-chain view counts as "a lock may be
    /// visible": waiting until `t_ready_deadline` costs nothing, refunding a
    /// swap whose lock exists costs both assets.
    fn lock_maybe_visible(obs: &Observation) -> bool {
        match obs.target.as_ref() {
            None => true,
            Some(t) => matches!(t.lock, LockVerdict::Pending { .. } | LockVerdict::Confirmed { .. }),
        }
    }

    /// A lock for this swap seen on the target chain.
    fn observed_lock(obs: &Observation) -> Option<String> {
        match obs.target.as_ref().map(|t| &t.lock) {
            Some(LockVerdict::Pending { tx_hash, .. }) | Some(LockVerdict::Confirmed { tx_hash, .. }) => {
                Some(tx_hash.clone())
            }
            _ => None,
        }
    }

    /// `O-F9`: Bob without `intent_lock` / `lock_tx` observes a `Pending`
    /// (unconfirmed or mempool) target-chain lock at `(S, V)`.
    fn pending_lock_without_intent(&self, obs: &Observation) -> bool {
        self.role == Role::Bob
            && !self.st.intent_lock
            && self.st.lock_tx.is_none()
            && matches!(obs.target.as_ref().map(|t| &t.lock), Some(LockVerdict::Pending { .. }))
    }

    /// A confirmed lock for this swap seen on the target chain (`Carbon S2 M-01`).
    fn observed_confirmed_lock(obs: &Observation) -> Option<String> {
        match obs.target.as_ref().map(|t| &t.lock) {
            Some(LockVerdict::Confirmed { tx_hash, .. }) => Some(tx_hash.clone()),
            _ => None,
        }
    }

    /// Bob with `INTENT_TARGET_LOCK` but no sent record: adopt a lock that is
    /// visible (verifying `built_tx_hash == observed_hash` when a built lock
    /// exists, `Carbon S2 M-02`), relay the persisted `tx_metadata` ONLY when
    /// `allow_relay` is `true` (all lock-time guards hold in `Open`), or
    /// reconcile. Never a second lock.
    fn intent_without_sent<R: RngCore + CryptoRng>(
        &mut self,
        obs: &Observation,
        allow_relay: bool,
        rng: &mut R,
    ) -> Result<Option<Action>> {
        if !self.st.intent_lock || self.st.lock_tx.is_some() {
            return Ok(None);
        }
        if let Some(h) = Self::observed_lock(obs) {
            let hash_matches = self.st.lock_built.as_ref().is_none_or(|(built_hash, _)| *built_hash == h);
            if hash_matches {
                self.record(WalRecord::TargetLockSent { tx_hash: h }, rng)?;
                return Ok(None);
            }
        }
        if allow_relay && self.st.lock_built.is_some() {
            return Ok(Some(Action::RelayLock));
        }
        Ok(Some(Action::ReconcileLock))
    }

    fn decide_open<R: RngCore + CryptoRng>(&mut self, q: &QuorumObs, obs: &Observation, rng: &mut R) -> Result<Action> {
        let c = q.clocks;
        let sane = rules::clock_sane(&c, obs.device_utc);
        let spread_ok = rules::rpc_clock_spread_ok(&c);
        match self.role {
            Role::Alice => {
                if self.st.secret == Some(SecretKind::Refund) {
                    return Ok(self.refund_retry(Some(&c), Some(q.min_slot), obs));
                }
                if self.in_flight_of(EscrowIxKind::SetReady) {
                    return Ok(Action::Wait("set_ready in flight"));
                }
                let confirmed = matches!(obs.target.as_ref().map(|t| &t.lock), Some(LockVerdict::Confirmed { .. }));
                if confirmed
                    && !self.st.recovered
                    && !self.partial_terms
                    && rules::set_ready_window_open(&c, self.terms.t_ready_deadline)
                {
                    let tip = obs.target.as_ref().map(|t| t.tip).unwrap_or(0);
                    let target = *self.ready_after_tip.get_or_insert(tip.saturating_add(self.jitter_blocks));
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
                let visible = Self::lock_maybe_visible(obs);
                if rules::initial_refund_from_open_allowed_with_restart(
                    &c,
                    self.terms.t0,
                    self.terms.t_ready_deadline,
                    self.terms.t2,
                    visible,
                    Some(q.min_slot),
                    obs.last_restart_slot,
                ) {
                    // Active-swap recovery/exit: NEVER block refund on local wall-clock skew (> 120s).
                    if !spread_ok {
                        return Ok(Action::Wait("rpc clock spread veto on initial refund"));
                    }
                    if self.other_kind_in_flight(EscrowIxKind::Refund) {
                        return Ok(Action::Wait("another escrow transaction in flight"));
                    }
                    return Ok(Action::Escrow(EscrowIxKind::Refund));
                }
                if obs.target.is_none() && c.now_lo <= self.terms.t_ready_deadline {
                    self.target_anomaly_cycles = self.target_anomaly_cycles.saturating_add(1);
                    if self.target_anomaly_cycles >= MAX_TARGET_ANOMALY_CYCLES && c.now_lo >= self.terms.t0 {
                        return Ok(Action::NeedsUser(
                            "persistent target-chain view unavailability or daemon divergence before t_ready_deadline",
                        ));
                    }
                    return Ok(Action::Wait("target chain view unavailable before t_ready_deadline"));
                }
                self.target_anomaly_cycles = 0;
                Ok(Action::Wait("waiting for the lock or the refund window"))
            }
            Role::Bob => {
                if rules::punish_enabled(c.now_lo, self.terms.t2, q.min_slot, obs.last_restart_slot) {
                    return Ok(self.punish_or_wait());
                }
                // Items 6 and 10 at lock time (shared by both `Action::Lock` and `Action::RelayLock`):
                // `now_hi <= t0 - 300`, stored profile floor `t0 >= now_hi + floor`,
                // `tip - 30 <= zeph_height_hint <= tip`, `!paused`, sane clocks,
                // not locally aborted / recovered / partial terms.
                let floor_ok = self.terms.t0 >= c.now_hi.saturating_add(self.t0_profile.floor_s());
                let hint_ok = obs.target.as_ref().is_some_and(|t| {
                    !t.paused
                        && t.tip.saturating_sub(SDK_HINT_MAX_AGE) <= self.terms.zeph_height_hint
                        && self.terms.zeph_height_hint <= t.tip
                });
                let can_lock_now = !self.st.local_aborted
                    && !self.st.recovered
                    && !self.partial_terms
                    && rules::lock_allowed(&c, self.terms.t0)
                    && floor_ok
                    && hint_ok
                    && sane;
                if let Some(a) = self.intent_without_sent(obs, can_lock_now, rng)? {
                    return Ok(a);
                }
                if self.st.lock_tx.is_some() || self.st.local_aborted || self.st.recovered || self.st.intent_lock {
                    return Ok(Action::Wait("waiting for Ready"));
                }
                // `O-F9`: an unconfirmed lock at `(S, V)` with no local intent may be
                // our own lock from a rolled-back WAL. Never adopt it (see
                // `check_bob_target_ahead`), but never lock a second time either:
                // wait until it confirms (chain-ahead adoption) or disappears.
                if self.pending_lock_without_intent(obs) {
                    return Ok(Action::Wait("unconfirmed target-chain lock without local intent"));
                }
                if can_lock_now {
                    return Ok(Action::Lock);
                }
                Ok(Action::Wait("lock window closed; waiting for refund or t2"))
            }
        }
    }

    fn decide_ready<R: RngCore + CryptoRng>(
        &mut self,
        q: &QuorumObs,
        tcd: i64,
        obs: &Observation,
        rng: &mut R,
    ) -> Result<Action> {
        let c = q.clocks;
        // `claim(s_b)` from `Ready` is an active-swap exit for Bob (his target
        // asset is already locked), not new risk entry: only the RPC clock
        // spread check applies, never the local-vs-RPC `SDK_CLOCK_SKEW_MAX`.
        let spread_ok = rules::rpc_clock_spread_ok(&c);
        match self.role {
            Role::Alice => {
                if self.st.secret == Some(SecretKind::Refund) {
                    return Ok(self.refund_retry(Some(&c), Some(q.min_slot), obs));
                }
                let start = *self.ready_timer_ms.get_or_insert(obs.monotonic_ms);
                let elapsed = obs.monotonic_ms.saturating_sub(start);
                let would_need_user = rules::remaining_timer_needs_user_with_restart(
                    &c,
                    self.terms.claim_window,
                    self.terms.t2,
                    elapsed,
                    Some(q.min_slot),
                    obs.last_restart_slot,
                );
                let confirmed = self.st.user_confirmed.contains(&UserConfirmation::RefundFromReadyWithoutFullTimer);
                // Without a `LastRestartSlot` observation the post-restart grace
                // cannot be ruled in or out: wait for one instead of asking the
                // user (a headless daemon must never be parked on a transient gap).
                if would_need_user && !confirmed && obs.last_restart_slot.is_none() {
                    return Ok(Action::Wait("waiting for LastRestartSlot observation"));
                }
                // Recomputed live every tick, never latched.
                self.needs_user = would_need_user;
                if self.needs_user && !confirmed {
                    return Ok(Action::NeedsUser("the fresh refund timer cannot finish before t2 - 900"));
                }
                let window = if self.needs_user {
                    rules::refund_from_ready_window_with_restart(
                        &c,
                        tcd,
                        self.terms.t2,
                        Some(q.min_slot),
                        obs.last_restart_slot,
                    )
                } else {
                    rules::initial_refund_from_ready_allowed_with_restart(
                        &c,
                        tcd,
                        self.terms.t2,
                        self.terms.claim_window,
                        elapsed,
                        Some(q.min_slot),
                        obs.last_restart_slot,
                    )
                };
                if window {
                    // Active-swap recovery/exit: NEVER block refund on local wall-clock skew (> 120s).
                    if !spread_ok {
                        return Ok(Action::Wait("rpc clock spread veto on initial refund"));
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
                    if self.slot_stalled(obs.monotonic_ms) {
                        return Ok(Action::Wait("claim resend aborted: Solana slot progression stalled > 30s"));
                    }
                    // Item 5: identical bytes until `tcd` (both clocks); fresh
                    // re-signs until `tcd - SDK_CLAIM_RETRY_CUTOFF` (both clocks).
                    if rules::claim_rebroadcast_allowed(Some(c.now_lo), obs.device_utc, tcd) {
                        let ok = rules::claim_retry_allowed(Some(c.now_hi), obs.device_utc, Some(tcd));
                        return Ok(self.secret_step(EscrowIxKind::Claim, obs.monotonic_ms, ok));
                    }
                    return Ok(self.punish_or_wait_at(c.now_lo, q.min_slot, obs.last_restart_slot));
                }
                if rules::punish_enabled(c.now_lo, self.terms.t2, q.min_slot, obs.last_restart_slot) {
                    return Ok(self.punish_or_wait());
                }
                // In `Ready`, never actively relay an unrelayed lock; only reconcile.
                if let Some(a) = self.intent_without_sent(obs, false, rng)? {
                    return Ok(a);
                }
                if rules::initial_claim_allowed(&c, tcd)
                    && rules::claim_wall_clock_ok(obs.device_utc, tcd)
                    && !self.slot_stalled(obs.monotonic_ms)
                    && spread_ok
                    && !self.other_kind_in_flight(EscrowIxKind::Claim)
                {
                    if !self.st.recovered && self.st.lock_tx.is_none() {
                        return Ok(Action::Wait("Bob claims only after his own lock was sent"));
                    }
                    if self.st.recovered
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

    fn refund_retry(&self, clocks: Option<&Clocks>, current_slot: Option<u64>, obs: &Observation) -> Action {
        if !rules::refund_rebroadcast_allowed_with_restart(
            clocks.map(|c| c.now_lo),
            self.terms.t2,
            current_slot,
            obs.last_restart_slot,
        ) {
            return Action::Wait("refund window over");
        }
        let ok = rules::refund_retry_allowed_with_restart(
            clocks.map(|c| c.now_hi),
            obs.device_utc,
            self.terms.t2,
            current_slot,
            obs.last_restart_slot,
        );
        self.secret_step(EscrowIxKind::Refund, obs.monotonic_ms, ok)
    }

    fn punish_or_wait(&self) -> Action {
        if self.in_flight_of(EscrowIxKind::Punish) {
            Action::Wait("punish in flight")
        } else {
            Action::Escrow(EscrowIxKind::Punish)
        }
    }

    fn punish_or_wait_at(&self, now_lo: i64, current_slot: u64, last_restart_slot: Option<u64>) -> Action {
        if rules::punish_enabled(now_lo, self.terms.t2, current_slot, last_restart_slot) {
            self.punish_or_wait()
        } else {
            Action::Wait("waiting for refund or t2")
        }
    }

    fn decide_terminal<R: RngCore + CryptoRng>(&mut self, t: Status, obs: &Observation, rng: &mut R) -> Result<Action> {
        let state = obs.quorum.as_ref().and_then(|q| q.state.as_ref());
        let settled = state.map(|s| s.vault_settled());
        let state_gone = obs.quorum.as_ref().is_some_and(|q| q.state.is_none());
        let winner_bob = t.bob_wins().ok_or_else(|| err!(Refused, "terminal status without a winner"))?;
        let i_win = winner_bob == (self.role == Role::Bob);
        if i_win && !state_gone {
            match settled {
                Some(false) => {
                    if self.in_flight_of(EscrowIxKind::SettlePublic) || self.in_flight_of(EscrowIxKind::SettleToPool) {
                        return Ok(Action::Wait("settlement in flight"));
                    }
                    return Ok(Action::Escrow(EscrowIxKind::SettlePublic));
                }
                None => return Ok(Action::Wait("no finalized view of the settlement")),
                Some(true) => {}
            }
        }
        let sweeper = matches!((self.role, t), (Role::Alice, Status::Claimed) | (Role::Bob, Status::Refunded));
        if sweeper
            && self.role == Role::Bob
            && (self.st.recovered || self.st.intent_lock)
            && self.st.lock_tx.is_none()
            && !self.st.lock_absent
        {
            if let Some(h) = Self::observed_lock(obs) {
                self.record(WalRecord::TargetLockSent { tx_hash: h }, rng)?;
            } else if t == Status::Refunded
                && matches!(obs.target.as_ref().map(|x| &x.lock), Some(LockVerdict::Rejected { .. }))
            {
                // In `Refunded`, Bob holds `s_a + s_b`; any balance on `(S, V)`
                // (even alongside dust/rejected lock verdicts) is his to sweep.
            } else {
                return Ok(Action::ReconcileLock);
            }
        }
        let has_target = self.has_target();
        // P32-F-I-01: for Bob in `Refunded` with no WAL lock evidence, do not
        // declare `Done(BobNeverLocked)` while the target-chain view is unavailable;
        // wait for a target-chain view so a rolled-back Bob can still discover and
        // sweep his lock.
        if self.role == Role::Bob && t == Status::Refunded && !has_target && obs.target.is_none() {
            return Ok(Action::Wait("target chain view unavailable; cannot confirm Bob never locked"));
        }
        if sweeper && has_target {
            if self.st.revealed.is_none() {
                return Ok(Action::Wait("revealed scalar not yet observed"));
            }
            if let Some(h) = obs.target.as_ref().and_then(|t| t.sweep_confirmed.clone()) {
                if self.st.sweep_tx.is_none() {
                    self.record(WalRecord::SweepConfirmed { tx_hash: h }, rng)?;
                }
            } else if self.st.sweep_tx.is_none() {
                if !self.st.sweep_sent.is_empty() {
                    return Ok(Action::Wait("sweep sent; waiting for a confirmed receipt"));
                }
                // A planned `not_before` more than `SWEEP_JITTER_MAX_S` ahead of
                // the device clock can only come from a backward device-clock
                // jump: re-plan from the current clock (durably) instead of
                // parking the sweep until the clock catches up.
                let nb = match self.st.sweep_not_before {
                    Some(nb) if nb <= obs.device_utc.saturating_add(SWEEP_JITTER_MAX_S) => nb,
                    _ => {
                        let j = uniform(rng, SWEEP_JITTER_MIN_S as u64, SWEEP_JITTER_MAX_S as u64) as i64;
                        let nb = obs.device_utc.saturating_add(j);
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

    fn secs_left(&self, kind: EscrowIxKind) -> Option<i64> {
        let c = self.last_clocks?;
        let deadline = match kind {
            EscrowIxKind::Refund => self.terms.t2,
            EscrowIxKind::Claim => self
                .last_t_claim_deadline
                .unwrap_or_else(|| self.terms.t_ready_deadline.saturating_add(self.terms.claim_window as i64)),
            _ => return Some(i64::MAX),
        };
        Some(deadline.saturating_sub(c.now_hi))
    }

    /// Performs the WAL writes an action requires and returns what to sign or
    /// send. Accepts only the action the immediately preceding
    /// [`SwapSession::decide`] returned, once.
    pub fn prepare<R: RngCore + CryptoRng>(
        &mut self,
        action: &Action,
        payer: &Pubkey,
        rng: &mut R,
    ) -> Result<Prepared> {
        let mono = match self.pending.take() {
            Some((a, mono)) if a == *action => mono,
            _ => return Err(err!(Refused, "prepare accepts only the action the last decide returned, once")),
        };
        let d = self.deployment;
        let (t, a) = (self.terms.clone(), self.addrs);
        let default = PriorityFeePolicy::default();
        match action {
            Action::Escrow(kind) => {
                let attempt = self.st.ever_signed.iter().filter(|k| *k == kind).count() as u32;
                let urgent = PriorityFeePolicy::deadline_aware(t.payout_amount, self.secs_left(*kind), attempt);
                let (ixs, cu_limit, fee_policy, escalated) = match kind {
                    EscrowIxKind::OpenSwapPublic => {
                        (alloc::vec![eix::open_swap_public(&d, payer, &t, &a)], None, default, false)
                    }
                    EscrowIxKind::CreateSwap => {
                        (alloc::vec![eix::create_swap(&d, payer, &t, &a)], None, default, false)
                    }
                    EscrowIxKind::FundSwapFromPool | EscrowIxKind::SettleToPool => {
                        return Err(err!(Config, "{kind:?} needs a proof: use the pool flow builders"));
                    }
                    EscrowIxKind::CloseUnfunded => (alloc::vec![eix::close_unfunded(&d, &t, &a)], None, default, false),
                    EscrowIxKind::SetReady => {
                        if self.role != Role::Alice
                            || self.st.recovered
                            || self.partial_terms
                            || self.st.secret == Some(SecretKind::Refund)
                        {
                            return Err(err!(
                                Refused,
                                "set_ready is forbidden after SECRET_BROADCAST(refund) or recovery"
                            ));
                        }
                        if self.in_flight_of(EscrowIxKind::Refund) {
                            return Err(err!(Refused, "never set_ready and refund in flight together"));
                        }
                        let (want_memo, escalate_set_ready) = rules::set_ready_memo_and_escalation(
                            self.last_clocks.as_ref(),
                            t.t_ready_deadline,
                            attempt,
                        );
                        let sr_ix = eix::set_ready_ex(&d, &t, &a, self.last_bob_claim_auth_unpayable);
                        let memo_ix = if self.include_oracle_memo && want_memo {
                            self.validated_memo_instruction_or_degrade()
                        } else {
                            None
                        };
                        if let Some(m) = memo_ix {
                            (alloc::vec![sr_ix, m], Some(SET_READY_WITH_MEMO_CU_LIMIT), default, false)
                        } else if escalate_set_ready {
                            let secs_left = self.last_clocks.map(|c| t.t_ready_deadline.saturating_sub(c.now_hi));
                            let sr_urgent = PriorityFeePolicy::deadline_aware(t.payout_amount, secs_left, attempt);
                            (alloc::vec![sr_ix], Some(SET_READY_CU_LIMIT), sr_urgent, true)
                        } else {
                            (alloc::vec![sr_ix], Some(SET_READY_CU_LIMIT), default, false)
                        }
                    }
                    EscrowIxKind::Claim => {
                        if self.role != Role::Bob {
                            return Err(err!(Refused, "only Bob claims"));
                        }
                        let secret_already_broadcast = self.st.secret == Some(SecretKind::Claim);
                        let attach_memo = self.include_oracle_memo
                            && rules::claim_memo_allowed(
                                self.last_clocks.as_ref(),
                                self.last_t_claim_deadline,
                                attempt,
                                secret_already_broadcast,
                            );
                        let memo_ix = if attach_memo { self.validated_memo_instruction_or_degrade() } else { None };
                        // M1-P2-02: scale the total priority fee cap so memo-bearing
                        // claim NEVER bids less per CU than the memo-less variant;
                        // omit the memo if scaling exceeds the payout-relative cap.
                        let scaled_memo_policy = memo_ix.as_ref().and_then(|_| {
                            claim_memo_fee_policy(
                                &urgent,
                                t.payout_amount,
                                DEADLINE_IX_CU_LIMIT,
                                DEADLINE_IX_WITH_MEMO_CU_LIMIT,
                                None,
                            )
                        });
                        if !secret_already_broadcast {
                            self.record(
                                WalRecord::SecretBroadcast {
                                    kind: SecretKind::Claim,
                                    t_claim_deadline: self.last_t_claim_deadline,
                                },
                                rng,
                            )?;
                        }
                        self.last_secret_prepare_ms = Some(mono);
                        let claim_ix = eix::claim(&d, &t, &a, &self.scalars.s.to_bytes());
                        if let (Some(m), Some(memo_policy)) = (memo_ix, scaled_memo_policy) {
                            (alloc::vec![claim_ix, m], Some(DEADLINE_IX_WITH_MEMO_CU_LIMIT), memo_policy, true)
                        } else {
                            (alloc::vec![claim_ix], Some(DEADLINE_IX_CU_LIMIT), urgent, true)
                        }
                    }
                    EscrowIxKind::Refund => {
                        if self.role != Role::Alice {
                            return Err(err!(Refused, "only Alice refunds"));
                        }
                        if self.in_flight_of(EscrowIxKind::SetReady) {
                            return Err(err!(Refused, "never set_ready and refund in flight together"));
                        }
                        if self.st.secret != Some(SecretKind::Refund) {
                            self.record(
                                WalRecord::SecretBroadcast { kind: SecretKind::Refund, t_claim_deadline: None },
                                rng,
                            )?;
                        }
                        self.last_secret_prepare_ms = Some(mono);
                        (
                            alloc::vec![eix::refund(&d, &t, &a, &self.scalars.s.to_bytes())],
                            Some(DEADLINE_IX_CU_LIMIT),
                            urgent,
                            true,
                        )
                    }
                    EscrowIxKind::Punish => {
                        (alloc::vec![eix::punish(&d, &t, &a)], Some(DEADLINE_IX_CU_LIMIT), urgent, true)
                    }
                    EscrowIxKind::SettlePublic => (
                        alloc::vec![eix::settle_public_ex(
                            &d,
                            &a.state,
                            &a.vault,
                            &self.auth(),
                            &self.settle_destination,
                            payer,
                            self.st.terminal.unwrap_or(Status::Claimed),
                            t.payout_amount,
                            self.last_deployer_fee_recipient_unpayable,
                        )?],
                        None,
                        default,
                        false,
                    ),
                    other => return Err(err!(Refused, "{other:?} is user-initiated (co-sign flows)")),
                };
                Ok(Prepared::Escrow { kind: *kind, ixs, cu_limit, fee_policy, escalated })
            }
            Action::Lock => {
                if self.role != Role::Bob
                    || self.st.local_aborted
                    || self.st.recovered
                    || self.partial_terms
                    || self.st.intent_lock
                {
                    return Err(err!(Refused, "lock forbidden (role, LOCAL_ABORTED, recovered or an existing intent)"));
                }
                let (_, split) = self.split()?;
                self.record(
                    WalRecord::IntentTargetLock { address: split.address.clone(), amount: t.target_amount },
                    rng,
                )?;
                Ok(Prepared::Lock { split, amount: t.target_amount })
            }
            Action::RelayLock => {
                if self.role != Role::Bob || self.st.local_aborted || self.st.recovered || self.partial_terms {
                    return Err(err!(
                        Refused,
                        "relay_lock forbidden (role, LOCAL_ABORTED, recovered or partial terms)"
                    ));
                }
                let (tx_hash, tx_metadata) =
                    self.st.lock_built.clone().ok_or_else(|| err!(Refused, "no persisted lock transaction"))?;
                Ok(Prepared::RelayLock { tx_hash, tx_metadata })
            }
            Action::Sweep => {
                let r = self.st.revealed.ok_or_else(|| err!(NotYet, "revealed scalar not yet observed"))?;
                Ok(Prepared::Sweep(self.sweep_request(&r)?))
            }
            _ => Err(err!(Refused, "nothing to prepare for {action:?}")),
        }
    }

    /// The sweep request once the counterparty's scalar is public on chain.
    pub fn sweep_request(&self, revealed: &[u8; 32]) -> Result<SweepRequest> {
        if !scalar_matches(revealed, self.cp_spend()) {
            return Err(err!(Crypto, "revealed scalar does not match the counterparty spend key"));
        }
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
    ///
    /// - A secret-carrying transaction needs a durable `SECRET_BROADCAST`.
    /// - `wire` (the signed transaction) must decode and carry `sig` as its
    ///   first signature; it is kept for rebroadcast. An empty `wire` disables
    ///   rebroadcast for this attempt.
    /// - `last_valid_block_height` must be plausible against the last quorum
    ///   height (`<= max_height + 150 + slack`); a non-secret transaction
    ///   needs a quorum height at all, so an inflated value can never keep it
    ///   "in flight" forever.
    pub fn mark_signed<R: RngCore + CryptoRng>(
        &mut self,
        kind: EscrowIxKind,
        sig: &[u8; 64],
        last_valid_block_height: u64,
        wire: &[u8],
        rng: &mut R,
    ) -> Result<()> {
        if kind.carries_secret() {
            let need = if kind == EscrowIxKind::Claim { SecretKind::Claim } else { SecretKind::Refund };
            if self.st.secret != Some(need) {
                return Err(err!(Refused, "secret transaction signed without a durable SECRET_BROADCAST"));
            }
        }
        if !wire.is_empty() {
            let tx = decode_transaction(wire)?;
            if tx.signatures.first() != Some(sig) {
                return Err(err!(Refused, "signed wire bytes do not carry this signature"));
            }
            self.validate_signed_wire_programs(kind, &tx)?;
        }
        // Secret-carrying transactions (post-SECRET_BROADCAST retries) are never
        // vetoed by quorum-height staleness or outages (ESCROW_ED25519.md Section 6.4 item 5).
        if !kind.carries_secret() {
            match self.last_height {
                Some(h) if !rules::lvbh_plausible(last_valid_block_height, h.max_block_height) => {
                    return Err(err!(
                        Refused,
                        "lastValidBlockHeight {last_valid_block_height} is implausible against the quorum height {}",
                        h.max_block_height
                    ));
                }
                None => {
                    return Err(err!(NotYet, "no quorum block height to bound lastValidBlockHeight"));
                }
                Some(_) => {}
            }
        }
        self.record(
            WalRecord::TxSigned {
                kind,
                sig_hex: hex::encode(sig),
                last_valid_block_height,
                wire_hex: hex::encode(wire),
            },
            rng,
        )
    }

    /// Two-phase lock, phase 1: the signed, not yet relayed `tx_metadata`
    /// is durable (base64-encoded in the WAL) before it is relayed.
    pub fn mark_lock_built<R: RngCore + CryptoRng>(
        &mut self,
        tx_hash: &str,
        tx_metadata: &[u8],
        rng: &mut R,
    ) -> Result<()> {
        if !self.st.intent_lock || self.st.lock_tx.is_some() {
            return Err(err!(Refused, "lock built without INTENT_TARGET_LOCK or after the lock was sent"));
        }
        if let Some((h, _)) = &self.st.lock_built {
            if h == tx_hash {
                return Ok(());
            }
            return Err(err!(Refused, "a different lock transaction is already persisted"));
        }
        self.record(
            WalRecord::TargetLockBuilt {
                tx_hash: tx_hash.into(),
                tx_metadata_b64: ZeroizedString::from(base64_encode(tx_metadata)),
            },
            rng,
        )
    }

    /// Records the lock transaction hash (relayed, or sent in one step).
    pub fn mark_lock_sent<R: RngCore + CryptoRng>(&mut self, tx_hash: &str, rng: &mut R) -> Result<()> {
        if !self.st.intent_lock && !self.st.recovered {
            return Err(err!(Refused, "lock sent without INTENT_TARGET_LOCK"));
        }
        if let Some((h, _)) = &self.st.lock_built
            && h != tx_hash
        {
            return Err(err!(Refused, "sent lock differs from the persisted lock transaction"));
        }
        if self.st.lock_tx.as_deref() == Some(tx_hash) {
            return Ok(());
        }
        self.record(WalRecord::TargetLockSent { tx_hash: tx_hash.into() }, rng)
    }

    /// Reconciliation of `INTENT_TARGET_LOCK` (or seed-recovered Bob) without a
    /// sent record. A lock seen on the target chain or in the sending wallet's
    /// own history is adopted. Absence never re-enables a new lock: a live swap
    /// waits for the lock to appear or for expiry; a terminal swap records
    /// `LockAbsent` only when the sending wallet confirms that no transfer
    /// exists (for non-recovered sessions without a built lock), or after the
    /// absence persisted for [`LOCK_ABSENT_MIN_BLOCKS`] target blocks.
    pub fn reconcile_lock<R: RngCore + CryptoRng>(&mut self, r: &LockReconcile, rng: &mut R) -> Result<()> {
        match (&r.view, &r.own_outgoing) {
            (LockVerdict::Pending { tx_hash, .. } | LockVerdict::Confirmed { tx_hash, .. }, _) => {
                self.mark_lock_sent(tx_hash, rng)
            }
            // A rejected output at `(S, V)` takes precedence over any own
            // outgoing transfer to the split address: a rejected lock must
            // never be promoted into `lock_tx` (Phase 3.5b audit R1 `P1-01`).
            (LockVerdict::Rejected { .. }, _) => {
                if self.st.terminal == Some(Status::Refunded) {
                    // In `Refunded`, Bob holds `s_a + s_b`; never trap reconciliation
                    // on a rejected/dust verdict; proceed cleanly to `Action::Sweep`.
                    Ok(())
                } else {
                    Err(err!(Refused, "an unexpected output pays the split address"))
                }
            }
            (LockVerdict::NotFound, OwnOutgoing::Found { tx_hash }) => self.mark_lock_sent(tx_hash, rng),
            (LockVerdict::NotFound, own) => {
                let since = *self.absent_since_tip.get_or_insert(r.tip);
                let persisted = r.tip >= since.saturating_add(LOCK_ABSENT_MIN_BLOCKS);
                let confirmed_none =
                    *own == OwnOutgoing::NotFound && self.st.lock_built.is_none() && !self.st.recovered;
                if self.st.terminal.is_some() && (confirmed_none || persisted) && !self.st.lock_absent {
                    self.record(WalRecord::LockAbsent, rng)?;
                }
                Ok(())
            }
        }
    }

    /// Records the user's answer to an [`Action::NeedsUser`] request.
    pub fn confirm_user<R: RngCore + CryptoRng>(&mut self, what: UserConfirmation, rng: &mut R) -> Result<()> {
        if self.st.user_confirmed.contains(&what) {
            return Ok(());
        }
        self.record(WalRecord::UserConfirmed { what }, rng)
    }

    /// Records a broadcast sweep (before its confirmation), so a later
    /// failure never re-issues a sweep of an already spent output.
    pub fn mark_sweep_sent<R: RngCore + CryptoRng>(&mut self, tx_hashes: &[String], rng: &mut R) -> Result<()> {
        if tx_hashes.is_empty() {
            return Err(err!(Refused, "a sweep without transaction hashes"));
        }
        self.record(WalRecord::SweepSent { tx_hashes: tx_hashes.to_vec() }, rng)
    }

    /// Records the confirmed sweep receipt at the destination.
    pub fn mark_sweep_confirmed<R: RngCore + CryptoRng>(&mut self, tx_hash: &str, rng: &mut R) -> Result<()> {
        if self.st.sweep_tx.is_some() {
            return Ok(());
        }
        self.record(WalRecord::SweepConfirmed { tx_hash: tx_hash.into() }, rng)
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

    fn cosign_context<'a>(&'a self, kind: EscrowIxKind, req: &CosignRequest<'a>, own: &'a Pubkey) -> CosignContext<'a> {
        CosignContext {
            kind,
            escrow_program: &self.deployment.program_id,
            state: &self.addrs.state,
            alice_refund_auth: &self.terms.alice_refund_auth,
            bob_claim_auth: &self.terms.bob_claim_auth,
            own_auth: own,
            own_blockhash: req.own_blockhash,
            max_fee_lamports: req.max_fee_lamports,
        }
    }

    /// Co-signs a counterparty-initiated `cancel_mutual` (item 7). The clock
    /// vetoes of item 2 apply. For Bob, `LOCAL_ABORTED` is durable before this
    /// returns `Ok`, and Bob never locks afterwards.
    pub fn authorize_cancel<R: RngCore + CryptoRng>(
        &mut self,
        req: &CosignRequest<'_>,
        lock_provably_dead: bool,
        rng: &mut R,
    ) -> Result<()> {
        // Active-swap recovery/exit: NEVER block cancel_mutual on local wall-clock skew (> 120s).
        if !rules::rpc_clock_spread_ok(req.clocks) {
            return Err(err!(Refused, "clock veto on cancel_mutual"));
        }
        let own = self.auth();
        rules::inspect_cosign_message(req.msg, &self.cosign_context(EscrowIxKind::CancelMutual, req, &own))?;
        if self.role == Role::Bob {
            if self.st.recovered {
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

    /// Verifies the Section 6.4 item 12 preconditions for an early co-signed
    /// `close_settled_state` (shared by both the initiator in
    /// `build_close_settled_state(true)` and the co-signer in
    /// [`Self::authorize_close`], `P32-F-I-05`).
    pub fn check_early_close_preconditions(
        &self,
        quorum_settled: bool,
        clocks: &Clocks,
        device_utc: i64,
    ) -> Result<()> {
        if !quorum_settled {
            return Err(err!(Refused, "vault_settled not confirmed at finalized on >= 2 RPCs"));
        }
        let Some(terminal) = self.st.terminal else {
            return Err(err!(Refused, "no terminal state recorded: never sign the early close"));
        };
        if !rules::clock_sane(clocks, device_utc) {
            return Err(err!(Refused, "clock veto on the early close"));
        }
        let sweeper = matches!((self.role, terminal), (Role::Alice, Status::Claimed) | (Role::Bob, Status::Refunded));
        if sweeper && self.has_target() && self.st.sweep_tx.is_none() {
            return Err(err!(Refused, "never sign the early close before the own sweep confirms"));
        }
        Ok(())
    }

    /// Early `close_settled_state` co-sign (item 12): only after a recorded
    /// terminal state, a quorum-confirmed settlement, sane clocks and, for the
    /// sweeping party, a confirmed own sweep.
    pub fn authorize_close<R: RngCore + CryptoRng>(
        &mut self,
        req: &CosignRequest<'_>,
        quorum_settled: bool,
        rng: &mut R,
    ) -> Result<()> {
        self.check_early_close_preconditions(quorum_settled, req.clocks, req.device_utc)?;
        let own = self.auth();
        rules::inspect_cosign_message(req.msg, &self.cosign_context(EscrowIxKind::CloseSettledState, req, &own))?;
        if !self.st.close_cosigned {
            self.record(WalRecord::CloseCosigned, rng)?;
        }
        Ok(())
    }
}

/// The wire asset tag of a swap (`zephyr:ZPH` -> `"ZPH"`), from the adapter's
/// single asset table.
pub fn asset_wire_tag(t: &SwapTerms) -> Result<String> {
    Ok(enabled_asset(t.asset_chain_tag.as_str())?.wire_asset.into())
}
