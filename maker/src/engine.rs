// SPDX-License-Identifier: AGPL-3.0-or-later
//! Headless maker coordinator built directly over audited `parnote-sdk-core`
//! and `parnote-ffi-common` components (`CommonClient`, `CommonSwapSession`,
//! `KeyAllocatorManager`, `CheckedTermsToken`, `SharedFfiClock`, `RouterActor`,
//! cooperative-slice tail sync).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    net::IpAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

use ed25519_dalek::SigningKey;
use parnote_ffi_common::{
    callbacks::{
        HostFeePayerCallback, HostWalHeadStore, HostWalletCallback, HostWalletTwoPhaseCallback,
    },
    client::CommonClient,
    error::CommonError,
    session::CommonSwapSession,
    types::{
        CommonCosignRequest, CommonCosignResult, CommonCreateSwapParams, CommonOpeningKind,
        CommonPartyOffer, CommonPartyPoks, CommonRecoverSwapParams, CommonResumeSwapParams,
        CommonRole, CommonStepResult, CommonSwapAction, CommonSwapOutcome, CommonSwapTerms,
        CommonT0Profile, CommonUserConfirmation,
    },
};
use parnote_sdk_core::{
    consts::{
        MIN_REFUND_WINDOW, POLICY_T2_MAKER_ALICE_S, POLICY_T2_TAKER_ALICE_S, READY_DEADLINE_MIN_S,
        READY_DEADLINE_SECS_PER_CONF, SDK_HINT_MAX_AGE, SDK_T0_FLOOR, SDK_T0_FLOOR_MAKER_BOB,
    },
    escrow::{
        SwapTerms, deployer_fee,
        ix::{self as eix, EscrowDeployment},
    },
    keys::{WalletRoot, address},
    platform::native::OsRng,
    solana::{
        build::{TxParams, unsigned},
        message::verify_strict,
        pubkey::Pubkey,
    },
    swap::oracle_memo::{OracleMemo, OracleMemoConfig, asset_memo_info},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    assets::SplitAssetRegistry,
    config::{MakerConfig, ZPH_ASSET},
    error::{HttpErrorCode, MakerError, OperatorAlert, Result},
    jcs::{reject_floats, to_jcs_string},
    lease::SingleWriterLease,
    pow::{PeerOrigin, PowChallenge, PowGate, PowSolution},
    pricing::{
        AssetQuoteStatus, FeedUpdate, PendingRegimeShift, ReferenceFeed, SignedQuoteEcho,
        SwapDirection, apply_reference_feed_sample, build_signed_announcement,
        build_signed_indicative_quote, check_quote_tolerance, price_swap, require_served_asset,
        reserve_ratio_gate, sign_quote, verify_signed_quote,
    },
    retention::RetentionSchedule,
    risk::{
        DEFAULT_STATE_RENT_BUFFER_LAMPORTS, GLOBAL_SIGUSR1_KILL_SWITCH, GriefingAccount,
        InventorySnapshot, RiskController,
    },
    sponsor::{
        AtomicBundleSubmitter, Groth16ProofVerifier, NullifierSpentChecker, SponsorChainContext,
        SponsorController, SponsorRequest, SponsorSubmission, UnavailableSponsorSubmitter,
        cosign_and_build_atomic_bundle,
    },
    step_log::{StepDiag, StepRecord, push_wallet_error},
};

/// Maximum buffered step decision lines between two `drain_step_log` calls.
const MAX_STEP_LOG_LINES: usize = 256;

const COSIGN_AUTH_DOMAIN: &[u8] = b"parnote-cosign-auth-v1";
const MAX_COMPLETED_TOMBSTONES: usize = 4_096;
/// A cached announcement is re-signed once fewer than this many seconds of its
/// 3,600 s validity remain. 900 s keeps every served announcement valid past a
/// directory registry TTL of 360 s plus its 120 s probe interval, so the
/// maker never drops out of the Devnet registry before its re-sign (`G3-F14`).
pub const ANNOUNCEMENT_RENEW_MARGIN_S: i64 = 900;

/// Oldest `zeph_height_hint` accepted at `/swap/init`, in target blocks below
/// the maker's tip. Half of the SDK's `SDK_HINT_MAX_AGE` (30), which
/// `decide_open` re-checks against the live tip when the swap opens: 15
/// blocks of headroom for the confirm and the opening transaction (Phase 3.5b
/// audit R1 `P1-03`).
pub const INIT_HINT_MAX_AGE: u64 = 15;
const _: () = assert!(INIT_HINT_MAX_AGE < SDK_HINT_MAX_AGE);
/// Average Zephyr block time (120 s) used to track post-claim sub-60-conf maturation.
const TARGET_BLOCK_TIME_S: i64 = 120;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuoteResponse {
    pub quote_id: String,
    pub direction: String,
    pub asset: String,
    pub maker_key: String,
    pub escrow_program_id: String,
    pub deployer_fee_bps: u16,
    pub deployer_fee_lamports: String,
    pub bid_e8: String,
    pub ask_e8: String,
    pub price_e8: String,
    pub payout_amount: String,
    pub target_amount: String,
    pub claim_stipend_lamports: String,
    pub target_min_conf: u32,
    pub t0_offset_s: i64,
    pub claim_window_s: u32,
    pub t2_offset_s: i64,
    pub expires_at: i64,
    pub include_oracle_memo_default: bool,
    pub pow_challenge: PowChallenge,
    /// Maker-signed quote echo (`M2-P1-07`) bound to `(price, amounts, expiry)`.
    pub signed_quote: SignedQuoteEcho,
    /// `"OK"` or `"RESERVE_RATIO_WIDENED"` (Phase 3.5b reserve-ratio policy).
    #[serde(default = "default_asset_status")]
    pub asset_status: String,
    /// Last observed Zephyr reserve ratio of the asset's feed, in bps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve_ratio_bps: Option<String>,
}

fn default_asset_status() -> String {
    "OK".into()
}

/// Reference feed state of one served asset (Phase 3.5b): the accepted
/// price, the pending regime-shift candidate (`W-20`), and the last reserve
/// ratio the feed reported.
#[derive(Clone, Copy, Debug, Default)]
pub struct AssetFeedState {
    pub feed: Option<ReferenceFeed>,
    pub shift: Option<PendingRegimeShift>,
    pub reserve_ratio_bps: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwapInitOffer {
    pub spend_pub_hex: String,
    pub view_pub_hex: String,
    pub salt_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwapInitRequest {
    pub quote_id: Option<String>,
    /// Optional maker-signed quote echoed from `GET /quote` (`M2-P1-07`).
    #[serde(default)]
    pub signed_quote: Option<SignedQuoteEcho>,
    pub direction: String,
    pub asset: String,
    pub payout_amount: String,
    pub target_amount: String,
    pub opening: Option<String>,
    pub taker_auth_pubkey: String,
    pub taker_offer: SwapInitOffer,
    pub zeph_height_hint: Option<u64>,
    #[serde(default = "default_true")]
    pub include_oracle_memo: bool,
    pub pow: Option<PowSolution>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwapInitResponse {
    pub swap_id_hex: String,
    pub state_pda: String,
    pub terms_hex: String,
    pub maker_poks: SwapPoksWire,
    pub bid_e8: String,
    pub ask_e8: String,
    pub include_oracle_memo: bool,
    pub oracle_memo: Option<String>,
    pub session_token: String,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwapPoksWire {
    pub spend_pok_hex: String,
    pub view_pok_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwapConfirmRequest {
    pub swap_id_hex: String,
    pub session_token: String,
    pub taker_poks: SwapPoksWire,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpCosignRequest {
    pub swap_id_hex: String,
    pub session_token: String,
    pub kind: String,
    pub message_hex: String,
    pub max_fee_lamports: u64,
    #[serde(default)]
    pub conflicting_self_spend_confirmations: Option<u64>,
    /// Counterparty wall-clock timestamp (UTC seconds, `+-60s` replay window, `Carbon S3 M-4`).
    pub timestamp_secs: i64,
    /// Strictly monotonic per-swap cosign sequence number (`Carbon S3 M-4`).
    pub cosign_seq: u64,
    /// Strict Ed25519 signature by counterparty's `alice_refund_auth`/`bob_claim_auth`
    /// over `b"parnote-cosign-auth-v1" || swap_id[32] || SHA256(message_bytes) || timestamp_secs_le[8] || cosign_seq_le[8]`.
    pub counterparty_auth_sig_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpSponsorRequest {
    pub swap_id_hex: String,
    pub session_token: String,
    pub create_swap_wire_hex: String,
    pub fund_swap_wire_hex: String,
    #[serde(default)]
    pub tip_tx_wire_hex: Option<String>,
    pub pow: Option<PowSolution>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeResponse {
    pub probe: bool,
    pub status: String,
    pub maker_key: String,
    pub escrow_program_id: String,
    pub deployer_fee_bps: u16,
    pub include_oracle_memo_default: bool,
}

/// Persisted atomic swap metadata stored OUTSIDE the prunable WAL so boot
/// recovery resumes EVERY non-terminal swap deterministically (`M2-P1-02`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwapSidecar {
    pub swap_id_hex: String,
    pub role: String,
    pub direction: SwapDirection,
    pub key_index: u32,
    pub payout_lamports: u64,
    pub target_amount: u64,
    pub target_min_conf: u32,
    pub identity: String,
    pub t0_profile: String,
    pub state_pda: String,
    pub session_token: String,
    pub alice_refund_auth: String,
    pub bob_claim_auth: String,
    pub terms_hex: String,
    pub created_at_utc: i64,
    pub terminal: bool,
    /// Pinned `zephyr-wallet-rpc` worker ID persisted before lock send (`Fable S3 M7`).
    #[serde(default)]
    pub wallet_worker_id: Option<usize>,
    /// Opening mode (`"open_swap_public"` or `"create_swap"`), used by `/swap/sponsor` (`Fable S3 M6`).
    #[serde(default)]
    pub opening: Option<String>,
}

impl SwapSidecar {
    fn common_role(&self) -> CommonRole {
        if self.role == "alice" {
            CommonRole::Alice
        } else {
            CommonRole::Bob
        }
    }

    fn common_t0_profile(&self) -> CommonT0Profile {
        if self.t0_profile == "maker_bob" {
            CommonT0Profile::MakerBobForSolTaker
        } else {
            CommonT0Profile::Standard
        }
    }
}

fn role_to_str(r: CommonRole) -> &'static str {
    match r {
        CommonRole::Alice => "alice",
        CommonRole::Bob => "bob",
    }
}

fn profile_to_str(p: CommonT0Profile) -> &'static str {
    match p {
        CommonT0Profile::Standard => "standard",
        CommonT0Profile::MakerBobForSolTaker => "maker_bob",
    }
}

/// Persisted announcement state so `announcement_seq` increments ONLY on real
/// content change or near expiry (`M2-P2-06`).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedAnnouncement {
    sequence: u64,
    content_hash_hex: String,
    wire_hex: String,
    expires_at: i64,
}

#[derive(Clone, Debug)]
struct PendingNegotiation {
    swap_id_hex: String,
    maker_role: CommonRole,
    key_index: u32,
    t0_profile: CommonT0Profile,
    opening: Option<CommonOpeningKind>,
    terms: CommonSwapTerms,
    state_pda: String,
    include_oracle_memo: bool,
    oracle_memo: Option<String>,
    direction: SwapDirection,
    payout_lamports: u64,
    target_amount: u64,
    target_min_conf: u32,
    signed_quote_verified: bool,
    session_token: String,
    identity: String,
    expires_at_utc: i64,
}

/// `ActiveSwapEntry::lock_seen_epoch` sentinel: target lock not yet seen sent.
const LOCK_SEEN_UNSET: u64 = u64::MAX;

/// Per-swap active state guarded by its own session `Mutex` so blocking
/// `session.step(...)` network/wallet calls NEVER hold the global `MakerState`
/// mutex (`M2-P1-10`).
struct ActiveSwapEntry {
    session: Mutex<CommonSwapSession>,
    sidecar: SwapSidecar,
    wal_path: PathBuf,
    head_path: PathBuf,
    /// Captured target-chain split address so `WalletRpcPool::unpin_split` is invoked
    /// automatically when this swap leaves `active` (`R2-M2-P1-01`).
    split_address: Arc<Mutex<Option<String>>>,
    halted_for_rollback: AtomicBool,
    recovered_mode: AtomicBool,
    needs_manual_confirmation: AtomicBool,
    /// Step decision log de-duplication (`G3-F19`).
    diag: Mutex<StepDiag>,
    /// The swap's `asset_chain_tag` and wire asset, derived from the
    /// WAL-authenticated session terms, never from the unauthenticated
    /// sidecar (Phase 3.5b audit R1 `P1-06`).
    asset_chain_tag: Option<String>,
    wire_asset: Option<String>,
    /// Target-balance refresh epoch of `asset_chain_tag` when the maker first
    /// saw this swap's target lock recorded as sent (audit R1 `P1-04`), or
    /// [`LOCK_SEEN_UNSET`] before that. An atomic, never a `Mutex`, so no
    /// per-entry lock is ever taken under the global `MakerState` mutex
    /// (audit R2 `R2-P1-01` AB-BA deadlock).
    lock_seen_epoch: AtomicU64,
    /// SOL balance refresh epoch when the maker first saw this `ZphToSol` swap's
    /// SOL escrow lock reflected on-chain (`Carbon S3 H-3`), lock-free `AtomicU64`
    /// preserving the `R2-P1-01` zero-nested-lock invariant.
    sol_lock_seen_epoch: AtomicU64,
    /// Single-flight guard for `POST /swap/cosign` (`Carbon S3 M-4`).
    cosign_in_flight: AtomicBool,
    /// Last accepted monotonic `cosign_seq` (`Carbon S3 M-4`).
    last_cosign_seq: AtomicU64,
    /// Nearest deadline hint (`t_ready_deadline` / `t0`) for priority stepping (`Carbon S3 H-6`).
    t_deadline_hint: i64,
    /// Persisted wallet worker ID (`u64::MAX` when unset, `Fable S3 M7`).
    wallet_worker_id: AtomicU64,
    /// The swap's split address from the WAL-authenticated terms, captured at
    /// construction so a persisted worker pin can be restored without taking
    /// the per-swap session lock (audit `O-F1`).
    split_address_hint: Option<String>,
}

impl ActiveSwapEntry {
    /// Builds an entry, deriving the asset from the WAL-authenticated session
    /// and repopulating the sidecar's `terms_hex` and `target_amount` from it
    /// (a sidecar synthesized for a sidecarless WAL recovery has neither).
    fn new(
        session: CommonSwapSession,
        mut sidecar: SwapSidecar,
        wal_path: PathBuf,
        head_path: PathBuf,
        recovered_mode: bool,
    ) -> Self {
        let asset_chain_tag = session.asset_chain_tag().ok();
        let wire_asset = session.wire_asset().ok();
        let split_address_hint = session.split_address().ok();
        if let Ok(terms_hex) = session.terms_hex() {
            sidecar.terms_hex = terms_hex;
        }
        if let Ok(amount) = session.target_amount() {
            sidecar.target_amount = amount;
        }
        let t_deadline_hint = hex::decode(&sidecar.terms_hex)
            .ok()
            .and_then(|b| SwapTerms::from_bytes(&b).ok())
            .map(|t| t.t_ready_deadline.min(t.t0))
            .unwrap_or(i64::MAX);
        let init_worker = sidecar
            .wallet_worker_id
            .map(|id| id as u64)
            .unwrap_or(u64::MAX);
        ActiveSwapEntry {
            session: Mutex::new(session),
            sidecar,
            wal_path,
            head_path,
            split_address: Arc::new(Mutex::new(None)),
            halted_for_rollback: AtomicBool::new(false),
            recovered_mode: AtomicBool::new(recovered_mode),
            needs_manual_confirmation: AtomicBool::new(false),
            diag: Mutex::new(StepDiag::default()),
            asset_chain_tag,
            wire_asset,
            lock_seen_epoch: AtomicU64::new(LOCK_SEEN_UNSET),
            sol_lock_seen_epoch: AtomicU64::new(LOCK_SEEN_UNSET),
            cosign_in_flight: AtomicBool::new(false),
            last_cosign_seq: AtomicU64::new(0),
            t_deadline_hint,
            wallet_worker_id: AtomicU64::new(init_worker),
            split_address_hint,
        }
    }

    /// The persisted wallet worker ID, if any.
    fn persisted_worker_id(&self) -> Option<usize> {
        match self.wallet_worker_id.load(Ordering::Acquire) {
            u64::MAX => None,
            id => Some(id as usize),
        }
    }

    /// `true` while this maker-Bob (`SolToZph`) swap's target lock may still
    /// be missing from the latest target balance snapshot: not yet seen as
    /// sent, or seen fewer than two balance refreshes ago (the refresh in
    /// flight at the send may predate it).
    fn target_lock_unreflected(&self, balance_epochs: &BTreeMap<String, u64>) -> bool {
        let Some(asset) = &self.asset_chain_tag else {
            return true;
        };
        let current = balance_epochs.get(asset).copied().unwrap_or(0);
        match self.lock_seen_epoch.load(Ordering::Acquire) {
            LOCK_SEEN_UNSET => true,
            seen => current < seen.saturating_add(2),
        }
    }

    /// `true` while this maker-Alice (`ZphToSol`) swap's SOL lock outflow may
    /// still be unreflected in the latest polled SOL balance (`Carbon S3 H-3`).
    fn sol_lock_unreflected(&self, current_sol_epoch: u64) -> bool {
        match self.sol_lock_seen_epoch.load(Ordering::Acquire) {
            LOCK_SEEN_UNSET => true,
            seen => current_sol_epoch < seen.saturating_add(2),
        }
    }
}

/// Transparent callback wrapper capturing the swap's `split.address` for clean
/// `WalletRpcPool::unpin_split` when the swap leaves `active`.
/// It also records every failing wallet call of the step for the step
/// decision log (`G3-F19`: a failing `check_lock_output` leaves the engine
/// without a target view, so Bob waits instead of locking).
///
/// Phase 3.5b: it also binds the split address to the swap's exact wire asset
/// in the [`SplitAssetRegistry`] before forwarding any call that names the
/// split (so the live worker sends with that asset's `Wallet2`), and refuses a
/// lock check or sweep whose `asset_type` is not the swap's asset (`Neg-2`).
struct SplitCaptureWallet {
    inner: Arc<dyn HostWalletCallback>,
    two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
    captured: Arc<Mutex<Option<String>>>,
    errors: Arc<Mutex<Vec<String>>>,
    /// Exact wire asset of this swap (`None`: the terms did not decode).
    wire_asset: Option<String>,
    registry: Arc<SplitAssetRegistry>,
    /// Wallet-worker pin hook (audit `O-F1`); `None` when no pool is wired.
    pin: Option<SplitPinHook>,
}

/// Pins the swap's split address to one `zephyr-wallet-rpc` worker and
/// `fsync`s that worker ID into the swap sidecar BEFORE any state-changing or
/// reconciling wallet call names the split (audit `O-F1`, `Fable S3 M7`), so a
/// restarted multi-worker maker always reconciles on the wallet that may
/// already hold the lock and never double-locks from another one.
///
/// It runs under the per-swap session lock and therefore NEVER takes the
/// global `MakerState` mutex (`R2-P1-01`): the sidecar is written from the
/// entry's own immutable copy and the data directory captured at step start.
struct SplitPinHook {
    pre_pin: SplitPrePinCallback,
    entry: Arc<ActiveSwapEntry>,
    data_dir: PathBuf,
}

impl SplitPinHook {
    fn pin(&self, split_address: &str) -> parnote_ffi_common::error::CommonResult<usize> {
        let persisted = self.entry.persisted_worker_id();
        let worker = (self.pre_pin)(split_address, persisted)?;
        if let Some(want) = persisted {
            if worker != want {
                // Fail closed: the wallet that may hold this swap's lock is
                // not available; locking or reconciling on another worker
                // could double-lock.
                return Err(CommonError::Wallet {
                    message: format!(
                        "split is pinned to wallet worker {worker}, but the sidecar persists worker {want}; refusing"
                    ),
                });
            }
            return Ok(worker);
        }
        MakerDaemon::persist_worker_id_unlocked(&self.data_dir, &self.entry, worker).map_err(
            |e| CommonError::Wallet {
                message: format!("persist wallet_worker_id before the lock: {e}"),
            },
        )?;
        Ok(worker)
    }
}

impl SplitCaptureWallet {
    /// Audit `O-F1`: pin + persist before the wallet call (no-op without a pool).
    fn pin_split(
        &self,
        method: &str,
        split_address: &str,
    ) -> parnote_ffi_common::error::CommonResult<()> {
        match &self.pin {
            Some(h) => self.note(method, h.pin(split_address).map(|_| ())),
            None => Ok(()),
        }
    }

    fn record(&self, addr: &str) {
        if let Ok(mut g) = self.captured.lock()
            && g.is_none()
        {
            *g = Some(addr.to_string());
        }
        if let Some(w) = &self.wire_asset
            && let Err(e) = self.registry.bind(addr, w)
        {
            let mut g = self.errors.lock().unwrap_or_else(|p| p.into_inner());
            push_wallet_error(&mut g, "split_asset_binding", &e);
        }
    }

    /// `Neg-2` at the maker boundary: the asset of a lock check or sweep must
    /// be exactly this swap's wire asset.
    fn require_swap_asset(
        &self,
        method: &str,
        asset_type: &str,
    ) -> parnote_ffi_common::error::CommonResult<()> {
        match &self.wire_asset {
            Some(w) if w == asset_type => Ok(()),
            other => {
                let e = CommonError::Wallet {
                    message: format!(
                        "{method}: asset_type {asset_type:?} is not this swap's wire asset {other:?}"
                    ),
                };
                let mut g = self.errors.lock().unwrap_or_else(|p| p.into_inner());
                push_wallet_error(&mut g, method, &e.to_string());
                Err(e)
            }
        }
    }

    fn note<T>(
        &self,
        method: &str,
        r: parnote_ffi_common::error::CommonResult<T>,
    ) -> parnote_ffi_common::error::CommonResult<T> {
        if let Err(ref e) = r {
            let mut g = self.errors.lock().unwrap_or_else(|p| p.into_inner());
            push_wallet_error(&mut g, method, &e.to_string());
        }
        r
    }
}

impl HostWalletCallback for SplitCaptureWallet {
    fn get_chain_tip(&self) -> parnote_ffi_common::error::CommonResult<u64> {
        self.note("get_chain_tip", self.inner.get_chain_tip())
    }
    fn is_chain_paused(&self) -> parnote_ffi_common::error::CommonResult<bool> {
        self.note("is_chain_paused", self.inner.is_chain_paused())
    }
    fn get_receive_address(&self) -> parnote_ffi_common::error::CommonResult<String> {
        self.inner.get_receive_address()
    }
    fn estimate_fee(&self, amount: u64) -> parnote_ffi_common::error::CommonResult<u64> {
        self.note("estimate_fee", self.inner.estimate_fee(amount))
    }
    fn send_to_split_address(
        &self,
        split: parnote_ffi_common::types::CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> parnote_ffi_common::error::CommonResult<parnote_ffi_common::types::CommonLockReceipt> {
        self.record(&split.address);
        self.require_swap_asset("send_to_split_address", &asset_type)?;
        self.pin_split("send_to_split_address", &split.address)?;
        self.note(
            "send_to_split_address",
            self.inner.send_to_split_address(split, asset_type, amount),
        )
    }
    fn check_lock_output(
        &self,
        req: parnote_ffi_common::types::CommonLockCheckRequest,
    ) -> parnote_ffi_common::error::CommonResult<parnote_ffi_common::types::CommonLockVerdict> {
        self.record(&req.split.address);
        self.require_swap_asset("check_lock_output", &req.asset_type)?;
        self.note("check_lock_output", self.inner.check_lock_output(req))
    }
    fn sweep_split_output(
        &self,
        req: parnote_ffi_common::types::CommonSweepRequest,
    ) -> parnote_ffi_common::error::CommonResult<parnote_ffi_common::types::CommonSweepReceipt>
    {
        self.record(&req.split.address);
        self.require_swap_asset("sweep_split_output", &req.asset_type)?;
        self.note("sweep_split_output", self.inner.sweep_split_output(req))
    }
}

impl HostWalletTwoPhaseCallback for SplitCaptureWallet {
    fn build_split_lock(
        &self,
        split: parnote_ffi_common::types::CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> parnote_ffi_common::error::CommonResult<Option<parnote_ffi_common::types::CommonBuiltLock>>
    {
        self.record(&split.address);
        let tp = self.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
            message: "two_phase required".into(),
        })?;
        self.require_swap_asset("build_split_lock", &asset_type)?;
        self.pin_split("build_split_lock", &split.address)?;
        self.note(
            "build_split_lock",
            tp.build_split_lock(split, asset_type, amount),
        )
    }
    fn relay_lock(
        &self,
        built: parnote_ffi_common::types::CommonBuiltLock,
    ) -> parnote_ffi_common::error::CommonResult<parnote_ffi_common::types::CommonLockReceipt> {
        let tp = self.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
            message: "two_phase required".into(),
        })?;
        self.note("relay_lock", tp.relay_lock(built))
    }
    fn own_outgoing_to_split(
        &self,
        split: parnote_ffi_common::types::CommonSplitAddress,
        asset_type: String,
    ) -> parnote_ffi_common::error::CommonResult<parnote_ffi_common::types::CommonOwnOutgoing> {
        self.record(&split.address);
        let tp = self.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
            message: "two_phase required".into(),
        })?;
        self.require_swap_asset("own_outgoing_to_split", &asset_type)?;
        self.pin_split("own_outgoing_to_split", &split.address)?;
        self.note(
            "own_outgoing_to_split",
            tp.own_outgoing_to_split(split, asset_type),
        )
    }
    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> parnote_ffi_common::error::CommonResult<Option<String>> {
        let tp = self.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
            message: "two_phase required".into(),
        })?;
        self.note("sweep_confirmed", tp.sweep_confirmed(tx_hashes, min_conf))
    }
    fn incoming_amounts_for_split(
        &self,
        split: parnote_ffi_common::types::CommonSplitAddress,
        view_key_hex: String,
        restore_height: u64,
    ) -> parnote_ffi_common::error::CommonResult<Vec<u64>> {
        self.record(&split.address);
        let tp = self.two_phase.as_ref().ok_or_else(|| CommonError::Wallet {
            message: "two_phase required".into(),
        })?;
        self.note(
            "incoming_amounts_for_split",
            tp.incoming_amounts_for_split(split, view_key_hex, restore_height),
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Sub60ClaimExposure {
    payout_lamports: u64,
    matures_at_utc: i64,
}

/// Persisted risk state surviving daemon restarts (`Fable S3 L3`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedRiskState {
    #[serde(default)]
    griefing: BTreeMap<String, GriefingAccount>,
    #[serde(default)]
    recent_sub_60_claims: BTreeMap<String, Sub60ClaimExposure>,
}

/// Queued retention persistence retry when disk-full occurs at terminal settlement (`Fable S3 L6`).
#[derive(Clone, Debug)]
struct PendingRetentionRetry {
    swap_id_hex: String,
    state_pda: String,
    maker_is_alice: bool,
    key_index: u32,
    alice_refund_auth: String,
    bob_claim_auth: String,
    settled_at_utc: i64,
}

/// Retry tracking for failed boot sidecar resumes or runtime WAL reopens (`R2-M2-P2-02`).
#[derive(Clone, Debug)]
struct PendingRecoveryEntry {
    sidecar: SwapSidecar,
    next_retry_utc: i64,
    attempts: u32,
    last_error: String,
}

/// Recovery retries after which a still-failing swap is reported as degraded
/// (`Carbon S3 H-5`). Retrying NEVER stops at this threshold (audit `O-F8`):
/// a live swap must not stay parked until a restart after a long outage.
const MAX_RECOVERY_RETRIES: u32 = 20;

/// Upper bound of the pending-recovery retry backoff (audit `O-F8`).
const MAX_RECOVERY_BACKOFF_S: i64 = 60;

/// Maximum concurrent in-flight `/swap/sponsor` verifications/submissions (`Fable S3 M2`).
const MAX_CONCURRENT_SPONSORS: usize = 4;

/// The exact wire asset (`ZPH`, `ZSD`, `ZRS`, `ZYS`) of a persisted swap,
/// decoded from its `SwapTermsV3` bytes; `None` when the terms do not decode
/// or name an asset the SDK does not enable (the worker then refuses sends).
#[cfg(test)]
fn swap_wire_asset(terms_hex: &str) -> Option<String> {
    let bytes = hex::decode(terms_hex).ok()?;
    let terms = SwapTerms::from_bytes(&bytes).ok()?;
    parnote_sdk_core::adapters::escrow_ed25519::enabled_asset(terms.asset_chain_tag.as_str())
        .ok()
        .map(|a| a.wire_asset.to_string())
}

/// Builds the exact signing payload for `POST /swap/cosign` counterparty
/// authentication (`Carbon S3 M-4`: `b"parnote-cosign-auth-v1" || swap_id[32] || SHA256(message_bytes) || timestamp_secs_le[8] || cosign_seq_le[8]`).
pub fn cosign_auth_preimage(
    swap_id: &[u8; 32],
    message_bytes: &[u8],
    timestamp_secs: i64,
    cosign_seq: u64,
) -> Vec<u8> {
    let msg_hash: [u8; 32] = Sha256::digest(message_bytes).into();
    let mut out = Vec::with_capacity(COSIGN_AUTH_DOMAIN.len() + 32 + 32 + 8 + 8);
    out.extend_from_slice(COSIGN_AUTH_DOMAIN);
    out.extend_from_slice(swap_id);
    out.extend_from_slice(&msg_hash);
    out.extend_from_slice(&timestamp_secs.to_le_bytes());
    out.extend_from_slice(&cosign_seq.to_le_bytes());
    out
}

fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        let mut db = fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(parent)
            .map_err(|e| MakerError::Io(format!("create dir {}: {e}", parent.display())))?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| MakerError::Io(format!("open {}: {e}", tmp.display())))?;
        f.write_all(bytes)
            .map_err(|e| MakerError::Io(format!("write {}: {e}", tmp.display())))?;
        f.sync_all()
            .map_err(|e| MakerError::Io(format!("fsync {}: {e}", tmp.display())))?;
    }
    fs::rename(&tmp, path)
        .map_err(|e| MakerError::Io(format!("rename {}: {e}", path.display())))?;
    if let Some(parent) = path.parent() {
        let dir_f = File::open(parent)
            .map_err(|e| MakerError::Io(format!("open parent {}: {e}", parent.display())))?;
        dir_f
            .sync_all()
            .map_err(|e| MakerError::Io(format!("fsync parent {}: {e}", parent.display())))?;
    }
    Ok(())
}

/// Callback invoked whenever a swap leaves `active` so the wallet pool can unpin
/// any split address slot bound to it (`R2-M2-P1-01`).
pub type SplitUnpinCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Pins a split address to a wallet worker, honoring a persisted preferred
/// worker ID, and returns the pinned worker ID (wired to
/// `WalletRpcPool::pre_pin_split`, audit `O-F1`).
pub type SplitPrePinCallback = Arc<
    dyn Fn(&str, Option<usize>) -> parnote_ffi_common::error::CommonResult<usize> + Send + Sync,
>;

/// Core headless maker state guarded behind a `Mutex` inside [`MakerDaemon`].
pub struct MakerState {
    pub cfg: MakerConfig,
    pub client: Arc<CommonClient>,
    pub maker_sk: SigningKey,
    solana_main_sk: SigningKey,
    pub target_destination: String,
    pub settle_destination: String,
    pub head_store: Option<Arc<dyn HostWalHeadStore>>,
    pub fee_payer_cb: Option<Arc<dyn HostFeePayerCallback>>,
    pub pow_gate: PowGate,
    pub risk: RiskController,
    pub retention: RetentionSchedule,
    pub sponsor: SponsorController,
    sponsor_submitter: Arc<dyn AtomicBundleSubmitter>,
    sponsor_ctx_provider: Option<Arc<dyn Fn() -> Result<SponsorChainContext> + Send + Sync>>,
    on_split_unpin: Option<SplitUnpinCallback>,
    on_split_pre_pin: Option<SplitPrePinCallback>,
    /// Reference feed per served asset (`asset_chain_tag` -> state).
    pub feeds: BTreeMap<String, AssetFeedState>,
    /// Split address -> wire asset bindings read by the wallet workers.
    split_assets: Arc<SplitAssetRegistry>,
    pub inventory: InventorySnapshot,
    /// Completed target balance refreshes per `asset_chain_tag` (audit R1
    /// `P1-04`).
    target_balance_epoch: BTreeMap<String, u64>,
    /// Last successful target balance refresh timestamp per `asset_chain_tag` (`Fable S3 M3`).
    last_target_balance_ok_utc: BTreeMap<String, i64>,
    /// Completed SOL balance refreshes (`Carbon S3 H-3`).
    sol_balance_epoch: u64,
    pub announcement_seq: u64,
    cached_announcement: Option<PersistedAnnouncement>,
    pending: BTreeMap<String, PendingNegotiation>,
    active: BTreeMap<String, Arc<ActiveSwapEntry>>,
    pending_recovery: BTreeMap<String, PendingRecoveryEntry>,
    completed_tombstones: BTreeMap<String, CommonSwapOutcome>,
    recent_sub_60_claims: BTreeMap<String, Sub60ClaimExposure>,
    /// Deferred retention records awaiting retry after a disk error (`Fable S3 L6`).
    pending_retention_retries: Vec<PendingRetentionRetry>,
    /// Step decision lines waiting for `drain_step_log` (`G3-F19`).
    step_log: Vec<String>,
    _data_lease: SingleWriterLease,
    _head_lease: SingleWriterLease,
}

/// Thread-safe handle to the headless maker daemon.
pub struct MakerDaemon {
    inner: Mutex<MakerState>,
    kill_switch: Arc<AtomicBool>,
    /// Lock-free immutable config snapshot for hot-path HTTP checks & quote signing (`Fable S3 L2`).
    immutable_cfg: Arc<MakerConfig>,
    /// Lock-free CORS allowlist snapshot (`Fable S3 L2`).
    cors_origins: Arc<Vec<String>>,
    /// Lock-free Ed25519 signing key for quote signing outside `MakerState` (`Fable S3 L2`).
    maker_sk_arc: Arc<SigningKey>,
    /// Bounded in-flight `/swap/sponsor` counter (`MAX_CONCURRENT_SPONSORS = 4`, `Fable S3 M2`).
    sponsor_inflight: Arc<AtomicUsize>,
}

impl MakerDaemon {
    #[allow(
        clippy::too_many_arguments,
        clippy::result_large_err,
        clippy::type_complexity
    )]
    pub fn new(
        cfg: MakerConfig,
        root: &WalletRoot,
        client: Arc<CommonClient>,
        target_destination: String,
        settle_destination: String,
        head_store: Option<Arc<dyn HostWalHeadStore>>,
        fee_payer_cb: Option<Arc<dyn HostFeePayerCallback>>,
        kill_switch: Arc<AtomicBool>,
    ) -> Result<Self> {
        cfg.validate()?;
        let (data_lease, head_lease) =
            SingleWriterLease::acquire_pair(&cfg.data_dir, &cfg.head_dir)?;
        let mut db = fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(cfg.data_dir.join("wals"))
            .map_err(|e| MakerError::Io(format!("create wals dir: {e}")))?;
        db.create(cfg.data_dir.join("swaps"))
            .map_err(|e| MakerError::Io(format!("create swaps dir: {e}")))?;
        db.create(&cfg.head_dir)
            .map_err(|e| MakerError::Io(format!("create head dir: {e}")))?;

        let mut retention = RetentionSchedule::open(&cfg.data_dir.join("retention"))?;
        let maker_sk = root.maker_key();
        let solana_main_sk = root.solana_main_account();
        let maker_fee_payer = address(&solana_main_sk);
        let maker_pk_bytes = maker_sk.verifying_key().to_bytes();
        let pow_gate = PowGate::new(maker_pk_bytes, cfg.pow_bits, cfg.pow_challenge_ttl_s);
        let mut risk = RiskController::new(Arc::clone(&kill_switch));
        if let Some((backup, reason)) = retention.take_corrupt_recovery_notice() {
            risk.push_alert(OperatorAlert::HousekeepingCorrupt {
                file: "retention_schedule.json".into(),
                backup,
                reason,
            });
        }

        let escrow_prog = Pubkey::from_base58(&cfg.escrow_program_id)?;
        let fee_rec = if cfg.deployer_fee_bps == 0 {
            parnote_sdk_core::solana::pubkey::well_known::SYSTEM_PROGRAM
        } else if let Some(ref rec) = cfg.deployer_fee_recipient {
            Pubkey::from_base58(rec)?
        } else {
            Pubkey::from_base58(&settle_destination)?
        };
        let deployment = EscrowDeployment::new(escrow_prog, cfg.deployer_fee_bps, fee_rec)?;
        let self_fee_recipient = Pubkey::from_base58(&settle_destination)?;
        let mut sponsor = SponsorController::new(
            maker_fee_payer,
            self_fee_recipient,
            deployment,
            cfg.sponsor_max_global_rent_lamports,
            cfg.sponsor_max_per_requester_rent_lamports,
            None,
        );
        let jito_tip_pk = match &cfg.jito_tip_pubkey {
            Some(s) => Some(Pubkey::from_base58(s)?),
            None => None,
        };
        sponsor.set_jito_tip_config(jito_tip_pk, cfg.jito_tip_lamports);
        sponsor.enable_persistence(&cfg.data_dir.join("sponsor"))?;
        if let Some((backup, reason)) = sponsor.take_corrupt_recovery_notice() {
            risk.push_alert(OperatorAlert::HousekeepingCorrupt {
                file: "sponsor_leases.json".into(),
                backup,
                reason,
            });
        }

        // Load persisted risk state (griefing + recent sub-60-conf exposure, `Fable S3 L3`).
        let risk_path = cfg.data_dir.join("risk_state.json");
        let now_boot = client.shared_clock().checked_device_utc().unwrap_or(0);
        let mut loaded_sub_60: BTreeMap<String, Sub60ClaimExposure> = BTreeMap::new();
        if risk_path.exists()
            && let Ok(raw) = fs::read_to_string(&risk_path)
            && let Ok(persisted) = serde_json::from_str::<PersistedRiskState>(&raw)
        {
            risk.import_griefing(persisted.griefing, now_boot);
            loaded_sub_60 = persisted.recent_sub_60_claims;
        }

        // Load persisted announcement state (`M2-P2-06`).
        let ann_path = cfg.data_dir.join("announcement_state.json");
        let cached_announcement: Option<PersistedAnnouncement> = if ann_path.exists() {
            fs::read_to_string(&ann_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
        } else {
            None
        };
        let announcement_seq = cached_announcement
            .as_ref()
            .map(|a| a.sequence)
            .unwrap_or(0);

        let feeds: BTreeMap<String, AssetFeedState> = cfg
            .effective_assets()
            .into_iter()
            .map(|a| (a.chain_tag, AssetFeedState::default()))
            .collect();
        let immutable_cfg = Arc::new(cfg.clone());
        let cors_origins = Arc::new(cfg.effective_cors_origins());
        let maker_sk_arc = Arc::new(maker_sk.clone());
        let mut state = MakerState {
            cfg,
            client,
            maker_sk,
            solana_main_sk,
            target_destination,
            settle_destination,
            head_store,
            fee_payer_cb,
            pow_gate,
            risk,
            retention,
            sponsor,
            sponsor_submitter: Arc::new(UnavailableSponsorSubmitter),
            sponsor_ctx_provider: None,
            on_split_unpin: None,
            on_split_pre_pin: None,
            feeds,
            split_assets: Arc::new(SplitAssetRegistry::new()),
            inventory: InventorySnapshot::default(),
            target_balance_epoch: BTreeMap::new(),
            last_target_balance_ok_utc: BTreeMap::new(),
            sol_balance_epoch: 0,
            announcement_seq,
            cached_announcement,
            pending: BTreeMap::new(),
            active: BTreeMap::new(),
            pending_recovery: BTreeMap::new(),
            completed_tombstones: BTreeMap::new(),
            recent_sub_60_claims: loaded_sub_60,
            pending_retention_retries: Vec::new(),
            step_log: Vec::new(),
            _data_lease: data_lease,
            _head_lease: head_lease,
        };

        // M2-P1-02: Boot-time recovery of ALL non-terminal persisted swap sidecars
        // BEFORE binding HTTP or accepting any new swaps!
        Self::boot_recover_sidecars_locked(&mut state);
        // Fable S3 L1: Cross-check `wals/*.wal` against `swaps/*.json` to alert on orphan WALs.
        Self::boot_check_orphan_wals_locked(&mut state);

        Ok(MakerDaemon {
            inner: Mutex::new(state),
            kill_switch,
            immutable_cfg,
            cors_origins,
            maker_sk_arc,
            sponsor_inflight: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn persist_risk_state_locked(g: &MakerState) {
        let state = PersistedRiskState {
            griefing: g.risk.export_griefing(),
            recent_sub_60_claims: g.recent_sub_60_claims.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&state) {
            let _ = atomic_write_0600(&g.cfg.data_dir.join("risk_state.json"), &bytes);
        }
    }

    /// Cross-checks `<data_dir>/wals/*.wal` against `<data_dir>/swaps/*.json` at boot
    /// so any orphan WAL left by a mid-confirm crash is surfaced immediately (`Fable S3 L1`).
    fn boot_check_orphan_wals_locked(state: &mut MakerState) {
        let wals_dir = state.cfg.data_dir.join("wals");
        let Ok(entries) = fs::read_dir(&wals_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().is_none_or(|e| e != "wal") {
                continue;
            }
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if stem.ends_with(".recovered") {
                continue;
            }
            let sidecar_p = Self::sidecar_path(&state.cfg.data_dir, stem);
            if !sidecar_p.exists() && !state.active.contains_key(stem) {
                state.risk.push_alert(OperatorAlert::RecoveryRetryQueued {
                    swap_id_hex: stem.to_string(),
                    attempts: 1,
                    reason: "orphan WAL found without matching swap sidecar at boot".into(),
                });
            }
        }
    }

    fn sidecar_path(data_dir: &Path, swap_id_hex: &str) -> PathBuf {
        data_dir.join("swaps").join(format!("{swap_id_hex}.json"))
    }

    fn persist_sidecar(data_dir: &Path, sidecar: &SwapSidecar) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(sidecar)
            .map_err(|e| MakerError::Io(format!("serialize swap sidecar: {e}")))?;
        atomic_write_0600(&Self::sidecar_path(data_dir, &sidecar.swap_id_hex), &bytes)
    }

    /// Scans `<data_dir>/swaps/*.json` at boot and resumes every non-terminal swap
    /// (falling back to recovered-party mode via `CommonClient::recover_swap_session`
    /// if a WAL/head rollback is detected).
    fn boot_recover_sidecars_locked(state: &mut MakerState) {
        let swaps_dir = state.cfg.data_dir.join("swaps");
        let Ok(entries) = fs::read_dir(&swaps_dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        paths.sort();

        for path in paths {
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(sidecar) = serde_json::from_str::<SwapSidecar>(&raw) else {
                continue;
            };
            if sidecar.terminal {
                state
                    .completed_tombstones
                    .insert(sidecar.swap_id_hex.clone(), CommonSwapOutcome::Unknown);
                continue;
            }
            let swap_id = sidecar.swap_id_hex.clone();
            let now = state
                .client
                .shared_clock()
                .checked_device_utc()
                .unwrap_or(sidecar.created_at_utc);
            if let Err(e) = Self::resume_or_recover_sidecar_locked(state, sidecar.clone(), now)
                && !state.active.contains_key(&swap_id)
            {
                // R2-M2-P2-02: Never drop failed boot resumes; queue for
                // supervised exponential-backoff retry and alert CRITICAL!
                let reason = e.to_string();
                state.risk.push_alert(OperatorAlert::RecoveryRetryQueued {
                    swap_id_hex: swap_id.clone(),
                    attempts: 1,
                    reason: reason.clone(),
                });
                state.pending_recovery.insert(
                    swap_id,
                    PendingRecoveryEntry {
                        sidecar,
                        next_retry_utc: now.saturating_add(5),
                        attempts: 1,
                        last_error: reason,
                    },
                );
            }
        }
    }

    /// Standalone recovery builder that performs all WAL/RPC I/O completely
    /// OUTSIDE `MakerState`'s mutex (`Carbon S3 H-5`), returning either the
    /// resumed/recovered `ActiveSwapEntry` or an error plus optional WAL rollback alert.
    #[allow(
        clippy::too_many_arguments,
        clippy::result_large_err,
        clippy::type_complexity
    )]
    fn build_replacement_entry_unlocked(
        client: &CommonClient,
        data_dir: &Path,
        head_dir: &Path,
        target_destination: &str,
        settle_destination: &str,
        head_store: Option<Arc<dyn HostWalHeadStore>>,
        fee_payer_cb: Option<Arc<dyn HostFeePayerCallback>>,
        sidecar: SwapSidecar,
    ) -> std::result::Result<
        (Arc<ActiveSwapEntry>, bool, Option<OperatorAlert>),
        (MakerError, Option<OperatorAlert>),
    > {
        let swap_id_hex = sidecar.swap_id_hex.clone();
        let wal_path = data_dir.join("wals").join(format!("{swap_id_hex}.wal"));
        let head_path = head_dir.join(format!("{swap_id_hex}.head"));
        let head_path_opt = if head_store.is_some() {
            None
        } else {
            Some(head_path.to_string_lossy().into_owned())
        };
        let params = CommonResumeSwapParams {
            swap_id_hex: swap_id_hex.clone(),
            target_destination: target_destination.to_string(),
            settle_destination: settle_destination.to_string(),
            t0_profile: sidecar.common_t0_profile(),
            wal_path: wal_path.to_string_lossy().into_owned(),
            head_path: head_path_opt,
            settle_shielded: false,
            forbid_main_account_linkage: Some(false),
        };
        match client.resume_swap_session(params, head_store, fee_payer_cb.clone()) {
            Ok(session) => Ok((
                Arc::new(ActiveSwapEntry::new(
                    session, sidecar, wal_path, head_path, false,
                )),
                false,
                None,
            )),
            Err(CommonError::Wal { message }) => {
                let alert = OperatorAlert::WalRollback {
                    swap_id_hex: swap_id_hex.clone(),
                    reason: message.clone(),
                };
                let recovered_wal = data_dir
                    .join("wals")
                    .join(format!("{swap_id_hex}.recovered.wal"));
                let recovered_head = head_dir.join(format!("{swap_id_hex}.recovered.head"));
                let scan_gap = sidecar.key_index.saturating_add(1).max(1);
                if let Ok(found_list) =
                    client.scan_seed_only_recovery(target_destination.to_string(), Some(scan_gap))
                    && let Some(found) = found_list.into_iter().find(|f| {
                        f.state_address == sidecar.state_pda && f.role == sidecar.common_role()
                    })
                {
                    let rec_params = CommonRecoverSwapParams {
                        found,
                        candidate_amounts: vec![sidecar.target_amount],
                        max_conf: sidecar.target_min_conf.max(200),
                        t0_profile: sidecar.common_t0_profile(),
                        target_destination: target_destination.to_string(),
                        settle_destination: settle_destination.to_string(),
                        wal_path: Some(recovered_wal.to_string_lossy().into_owned()),
                        head_path: Some(recovered_head.to_string_lossy().into_owned()),
                        settle_shielded: false,
                        forbid_main_account_linkage: Some(false),
                    };
                    if let Ok(rec_sess) =
                        client.recover_swap_session(rec_params, None, None, None, fee_payer_cb)
                    {
                        return Ok((
                            Arc::new(ActiveSwapEntry::new(
                                rec_sess,
                                sidecar,
                                recovered_wal,
                                recovered_head,
                                true,
                            )),
                            true,
                            Some(alert),
                        ));
                    }
                }
                Err((
                    MakerError::WalRollback {
                        swap_id_hex,
                        reason: message,
                    },
                    Some(alert),
                ))
            }
            Err(e) => Err((MakerError::from(e), None)),
        }
    }

    fn build_replacement_entry_locked(
        state: &mut MakerState,
        sidecar: SwapSidecar,
    ) -> std::result::Result<(Arc<ActiveSwapEntry>, bool), MakerError> {
        match Self::build_replacement_entry_unlocked(
            &state.client,
            &state.cfg.data_dir,
            &state.cfg.head_dir,
            &state.target_destination,
            &state.settle_destination,
            state.head_store.clone(),
            state.fee_payer_cb.clone(),
            sidecar,
        ) {
            Ok((entry, is_rec, alert)) => {
                if let Some(a) = alert {
                    state.risk.push_alert(a);
                }
                Ok((entry, is_rec))
            }
            Err((err, alert)) => {
                if let Some(a) = alert {
                    state.risk.push_alert(a);
                }
                Err(err)
            }
        }
    }

    fn resume_or_recover_sidecar_locked(
        state: &mut MakerState,
        sidecar: SwapSidecar,
        now_utc: i64,
    ) -> Result<bool> {
        let swap_id_hex = sidecar.swap_id_hex.clone();
        let token = sidecar.session_token.clone();
        match Self::build_replacement_entry_locked(state, sidecar) {
            Ok((entry, is_recovered)) => {
                // R2-M2-P2-04: Re-register & pin persisted session_token across restarts!
                state
                    .pow_gate
                    .register_active_session_token(&token, now_utc);
                state.active.insert(swap_id_hex.clone(), entry);
                state.pending_recovery.remove(&swap_id_hex);
                if is_recovered {
                    Err(MakerError::WalRollback {
                        swap_id_hex,
                        reason: "recovered into seed-only mode after WAL rollback".into(),
                    })
                } else {
                    Ok(false)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Retries any swaps in `pending_recovery` whose exponential backoff elapsed
    /// (`R2-M2-P2-02`, `Carbon S3 H-5`) COMPLETELY OUTSIDE `MakerState`'s mutex
    /// so `scan_seed_only_recovery` RPC calls never stall HTTP or active swaps.
    pub fn retry_pending_recoveries(&self, now_utc: i64) -> usize {
        // 1. Snapshot due entries and client handles under Level 1, then drop Level 1!
        let (
            due_entries,
            client,
            data_dir,
            head_dir,
            target_dest,
            settle_dest,
            head_store,
            fee_payer_cb,
        ) = {
            let mut g = self.lock_state();
            // Also retry any deferred retention writes (`Fable S3 L6`).
            if !g.pending_retention_retries.is_empty() {
                let queued = std::mem::take(&mut g.pending_retention_retries);
                let mut still_failed = Vec::new();
                for r in queued {
                    if g.retention
                        .record_settled_full(
                            r.swap_id_hex.clone(),
                            r.state_pda.clone(),
                            r.maker_is_alice,
                            r.key_index,
                            r.alice_refund_auth.clone(),
                            r.bob_claim_auth.clone(),
                            r.settled_at_utc,
                        )
                        .is_err()
                    {
                        still_failed.push(r);
                    }
                }
                g.pending_retention_retries = still_failed;
            }
            let due_ids: Vec<String> = g
                .pending_recovery
                .iter()
                .filter(|(_, p)| now_utc >= p.next_retry_utc)
                .map(|(k, _)| k.clone())
                .collect();
            let mut due = Vec::with_capacity(due_ids.len());
            for id in due_ids {
                if let Some(entry) = g.pending_recovery.remove(&id) {
                    due.push((id, entry));
                }
            }
            (
                due,
                Arc::clone(&g.client),
                g.cfg.data_dir.clone(),
                g.cfg.head_dir.clone(),
                g.target_destination.clone(),
                g.settle_destination.clone(),
                g.head_store.clone(),
                g.fee_payer_cb.clone(),
            )
        };
        if due_entries.is_empty() {
            return 0;
        }

        // 2. Run blocking WAL/RPC recovery completely OUTSIDE Level 1 (`Carbon S3 H-5`).
        let mut outcomes = Vec::with_capacity(due_entries.len());
        for (id, entry) in due_entries {
            let res = Self::build_replacement_entry_unlocked(
                &client,
                &data_dir,
                &head_dir,
                &target_dest,
                &settle_dest,
                head_store.clone(),
                fee_payer_cb.clone(),
                entry.sidecar.clone(),
            );
            outcomes.push((id, entry, res));
        }

        // 3. Re-acquire Level 1 briefly to commit results.
        let mut g = self.lock_state();
        let mut recovered = 0usize;
        let mut restore_pins: Vec<(String, usize)> = Vec::new();
        for (id, mut entry, res) in outcomes {
            match res {
                Ok((active_entry, _is_recovered, alert)) => {
                    if let Some(a) = alert {
                        g.risk.push_alert(a);
                    }
                    g.pow_gate
                        .register_active_session_token(&entry.sidecar.session_token, now_utc);
                    // Audit `O-F1`: restore the persisted wallet-worker pin
                    // (outside the lock, below) before this swap is stepped.
                    restore_pins
                        .extend(Self::persisted_pins_locked(std::iter::once(&active_entry)));
                    g.active.insert(id, active_entry);
                    recovered += 1;
                }
                Err((e, alert)) => {
                    if let Some(a) = alert {
                        g.risk.push_alert(a);
                    }
                    entry.attempts = entry.attempts.saturating_add(1);
                    let backoff = (5i64 << entry.attempts.min(4)).min(MAX_RECOVERY_BACKOFF_S);
                    entry.next_retry_utc = now_utc.saturating_add(backoff);
                    entry.last_error = if entry.attempts >= MAX_RECOVERY_RETRIES {
                        // Audit `O-F8`: alert loudly but keep retrying every
                        // `MAX_RECOVERY_BACKOFF_S` seconds.
                        eprintln!(
                            "warning: swap {id} recovery still failing after {} attempts (degraded, retrying every {MAX_RECOVERY_BACKOFF_S}s): {e}",
                            entry.attempts
                        );
                        format!(
                            "degraded_recovery (threshold {MAX_RECOVERY_RETRIES} passed, still retrying): {e}"
                        )
                    } else {
                        e.to_string()
                    };
                    g.risk.push_alert(OperatorAlert::RecoveryRetryQueued {
                        swap_id_hex: id.clone(),
                        attempts: entry.attempts,
                        reason: entry.last_error.clone(),
                    });
                    g.pending_recovery.insert(id, entry);
                }
            }
        }
        let pre_pin = g.on_split_pre_pin.clone();
        drop(g);
        if let Some(cb) = pre_pin {
            Self::restore_pins_unlocked(&cb, &restore_pins);
        }
        recovered
    }

    pub fn pending_recovery_count(&self) -> usize {
        self.lock_state().pending_recovery.len()
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, MakerState> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn kill_switch_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.kill_switch)
    }

    /// Returns `true` iff new quotes/inits/confirms are paused by kill switch
    /// (including `SIGUSR1`), auto-pause, chain pause, or dual-daemon divergence.
    pub fn is_paused(&self) -> bool {
        if self.kill_switch.load(Ordering::SeqCst)
            || GLOBAL_SIGUSR1_KILL_SWITCH.load(Ordering::SeqCst)
        {
            return true;
        }
        let g = self.lock_state();
        g.risk.is_intake_paused()
    }

    pub fn trust_cloudflare_headers(&self) -> bool {
        self.immutable_cfg.trust_cloudflare_headers
    }

    /// Lock-free trusted proxy check (`Fable S3 H1`, `Fable S3 L2`).
    pub fn is_trusted_proxy_peer(&self, peer_ip: IpAddr) -> bool {
        self.immutable_cfg.is_trusted_proxy_peer(peer_ip)
    }

    /// `W-3` / `Fable S3 L2`: lock-free check whether a browser `Origin` is on the exact CORS allowlist.
    pub fn cors_origin_allowed(&self, origin: &str) -> bool {
        let origin = origin.trim();
        !origin.is_empty() && self.cors_origins.iter().any(|o| o == origin)
    }

    pub fn engage_kill_switch(&self, reason: &str) {
        self.kill_switch.store(true, Ordering::SeqCst);
        let mut g = self.lock_state();
        g.risk.engage_kill_switch(reason);
    }

    /// Engages the self-clearing automatic intake pause (`R2-M2-P2-05`), as the
    /// live fee-reserve monitor does when the SOL balance falls below the
    /// open-swap reserve. Halts quotes, inits, confirms and sponsorship
    /// (`R3-M2-P2-01`); open swaps keep stepping.
    pub fn engage_auto_pause(&self, reason: &str) {
        self.lock_state().risk.engage_auto_pause(reason);
    }

    /// Clears operator kill switch and automatic intake pause (`R2-M2-P2-05`).
    pub fn resume_from_admin(&self) {
        self.kill_switch.store(false, Ordering::SeqCst);
        let mut g = self.lock_state();
        g.risk.clear_kill_switch();
    }

    pub fn set_sponsor_verifier(&self, verifier: Arc<dyn Groth16ProofVerifier>) {
        self.lock_state().sponsor.set_verifier(verifier);
    }

    pub fn set_sponsor_nullifier_checker(&self, checker: NullifierSpentChecker) {
        self.lock_state().sponsor.set_nullifier_checker(checker);
    }

    pub fn set_sponsor_jito_tip_config(&self, tip_pubkey: Option<Pubkey>, tip_lamports: u64) {
        self.lock_state()
            .sponsor
            .set_jito_tip_config(tip_pubkey, tip_lamports);
    }

    pub fn set_sponsor_submitter(&self, submitter: Arc<dyn AtomicBundleSubmitter>) {
        self.lock_state().sponsor_submitter = submitter;
    }

    pub fn set_sponsor_context_provider(
        &self,
        provider: Arc<dyn Fn() -> Result<SponsorChainContext> + Send + Sync>,
    ) {
        self.lock_state().sponsor_ctx_provider = Some(provider);
    }

    /// Registers a hook invoked with a swap's `split_address` whenever that swap
    /// leaves `active` (wired to `WalletRpcPool::unpin_split`, `R2-M2-P1-01`).
    pub fn set_on_split_unpin(&self, cb: Arc<dyn Fn(&str) + Send + Sync>) {
        self.lock_state().on_split_unpin = Some(cb);
    }

    /// Registers the wallet-worker pin hook (wired to
    /// `WalletRpcPool::pre_pin_split`, audit `O-F1`) and immediately restores
    /// the persisted pin of every resumed swap, so no resumed swap is stepped
    /// before its split is bound to the worker recorded in its sidecar.
    pub fn set_split_pre_pin(&self, cb: SplitPrePinCallback) {
        let targets = {
            let mut g = self.lock_state();
            g.on_split_pre_pin = Some(Arc::clone(&cb));
            Self::persisted_pins_locked(g.active.values())
        };
        Self::restore_pins_unlocked(&cb, &targets);
    }

    /// `(split_address, worker_id)` of every entry with a persisted worker.
    /// Reads only immutable fields and atomics (no per-entry lock).
    fn persisted_pins_locked<'a>(
        entries: impl Iterator<Item = &'a Arc<ActiveSwapEntry>>,
    ) -> Vec<(String, usize)> {
        entries
            .filter_map(|e| Some((e.split_address_hint.clone()?, e.persisted_worker_id()?)))
            .collect()
    }

    /// Calls the pin hook outside every maker lock. A failure is not fatal
    /// here: the step-time pin refuses any wallet call on a mismatched worker.
    fn restore_pins_unlocked(cb: &SplitPrePinCallback, targets: &[(String, usize)]) {
        for (addr, want) in targets {
            match cb(addr, Some(*want)) {
                Ok(got) if got == *want => {}
                Ok(got) => eprintln!(
                    "warning: split {addr} restored onto wallet worker {got}, sidecar persists {want}"
                ),
                Err(e) => {
                    eprintln!("warning: restoring the wallet worker pin of {addr} failed: {e}")
                }
            }
        }
    }

    /// Updates reference price feed with strict bounds and single-sample jump
    /// sanity checks (`M2-P2-09`). A move larger than the jump cap is accepted
    /// only after `FEED_REGIME_CONFIRM_SAMPLES` consecutive consistent samples
    /// (`W-20`), so a genuine regime shift cannot latch `PRICE_STALE`.
    pub fn update_reference_feed(
        &self,
        mid_price_e8: u64,
        updated_at_utc: i64,
    ) -> Result<FeedUpdate> {
        self.update_asset_reference_feed(ZPH_ASSET, mid_price_e8, updated_at_utc)
    }

    /// [`Self::update_reference_feed`] for one served asset (Phase 3.5b):
    /// each asset has its own feed, jump guard and regime-shift candidate, so
    /// a move or an outage of one asset never touches another asset's quotes.
    pub fn update_asset_reference_feed(
        &self,
        asset: &str,
        mid_price_e8: u64,
        updated_at_utc: i64,
    ) -> Result<FeedUpdate> {
        let mut g = self.lock_state();
        Self::apply_feed_sample_locked(&mut g, asset, mid_price_e8, updated_at_utc)
    }

    fn apply_feed_sample_locked(
        g: &mut MakerState,
        asset: &str,
        mid_price_e8: u64,
        updated_at_utc: i64,
    ) -> Result<FeedUpdate> {
        require_served_asset(&g.cfg, asset)?;
        let mut st = g.feeds.get(asset).copied().unwrap_or_default();
        let step = apply_reference_feed_sample(
            &g.cfg,
            asset,
            st.feed,
            st.shift.take(),
            mid_price_e8,
            updated_at_utc,
        );
        st.shift = step.pending;
        let res = step.result.map(|(feed, update)| {
            st.feed = Some(feed);
            update
        });
        g.feeds.insert(asset.to_string(), st);
        res
    }

    /// Applies one fetched feed document of `asset` under a single lock: the
    /// price sample first, then its reserve ratio only if the sample was
    /// accepted, so a rejected (stale, out-of-band or jumping) document can
    /// never move the reserve-ratio gate. A document that explicitly reports
    /// no ratio (`None`) clears it either way, which fails closed for covered
    /// assets (audit R1 Carbon `P2-02`). `sample_utc` is the document's own
    /// data time (see `pricing::feed_sample_utc`).
    pub fn apply_asset_feed_doc(
        &self,
        asset: &str,
        mid_price_e8: u64,
        reserve_ratio_bps: Option<u64>,
        sample_utc: i64,
    ) -> Result<FeedUpdate> {
        let mut g = self.lock_state();
        let res = Self::apply_feed_sample_locked(&mut g, asset, mid_price_e8, sample_utc);
        if res.is_ok() || reserve_ratio_bps.is_none() {
            g.feeds
                .entry(asset.to_string())
                .or_default()
                .reserve_ratio_bps = reserve_ratio_bps;
        }
        res
    }

    /// Records the Zephyr reserve ratio (bps) the feed of `asset` reported
    /// (`None`: the feed did not report one).
    pub fn set_asset_reserve_ratio(
        &self,
        asset: &str,
        reserve_ratio_bps: Option<u64>,
    ) -> Result<()> {
        let mut g = self.lock_state();
        require_served_asset(&g.cfg, asset)?;
        g.feeds
            .entry(asset.to_string())
            .or_default()
            .reserve_ratio_bps = reserve_ratio_bps;
        Ok(())
    }

    /// The `split address -> wire asset` registry the live wallet workers
    /// read to pick the per-asset `Wallet2` (Phase 3.5b).
    pub fn split_asset_registry(&self) -> Arc<SplitAssetRegistry> {
        Arc::clone(&self.lock_state().split_assets)
    }

    /// Shares an externally created registry with the engine (the live
    /// daemon builds its wallet workers first). Call before stepping swaps.
    pub fn set_split_asset_registry(&self, registry: Arc<SplitAssetRegistry>) {
        self.lock_state().split_assets = registry;
    }

    /// The assets this maker serves (`asset_chain_tag`, configured order).
    pub fn served_assets(&self) -> Vec<String> {
        self.lock_state()
            .cfg
            .effective_assets()
            .into_iter()
            .map(|a| a.chain_tag)
            .collect()
    }

    pub fn update_inventory(&self, sol_available_lamports: u64, zph_available_atomic: u64) {
        let mut g = self.lock_state();
        g.inventory.sol_available_lamports = sol_available_lamports;
        g.sol_balance_epoch = g.sol_balance_epoch.saturating_add(1);
        g.inventory
            .target_available_atomic
            .insert(ZPH_ASSET.into(), zph_available_atomic);
        Self::bump_target_balance_epoch(&mut g, ZPH_ASSET);
        g.inventory.sol_balance_observed = true;
        let inv = g.inventory.clone();
        if g.risk.auto_paused && g.risk.live_fee_reserve_healthy(&g.cfg, &inv) {
            g.risk.clear_auto_pause();
        }
    }

    /// Updates live SOL balance independently and self-clears reserve auto-pause on recovery.
    pub fn update_sol_inventory(&self, sol_available_lamports: u64) {
        let mut g = self.lock_state();
        g.inventory.sol_available_lamports = sol_available_lamports;
        g.sol_balance_epoch = g.sol_balance_epoch.saturating_add(1);
        g.inventory.sol_balance_observed = true;
        let inv = g.inventory.clone();
        if g.risk.auto_paused && g.risk.live_fee_reserve_healthy(&g.cfg, &inv) {
            g.risk.clear_auto_pause();
        }
    }

    /// Updates live unlocked ZPH balance independently (`R2-M2-P1-01`).
    pub fn update_zph_inventory(&self, zph_available_atomic: u64) {
        self.update_target_inventory(ZPH_ASSET, zph_available_atomic);
    }

    /// Updates the live unlocked balance of one served target asset
    /// (Phase 3.5b). Unserved assets are ignored.
    pub fn update_target_inventory(&self, asset: &str, available_atomic: u64) {
        let mut g = self.lock_state();
        if g.cfg.serves_asset(asset) {
            g.inventory
                .target_available_atomic
                .insert(asset.to_string(), available_atomic);
            Self::bump_target_balance_epoch(&mut g, asset);
        }
    }

    /// Updates the live unlocked balance of `asset` and records the poll timestamp
    /// for staleness enforcement (`Fable S3 M3`).
    pub fn update_target_inventory_at(&self, asset: &str, available_atomic: u64, now_utc: i64) {
        let mut g = self.lock_state();
        if g.cfg.serves_asset(asset) {
            g.inventory
                .target_available_atomic
                .insert(asset.to_string(), available_atomic);
            g.last_target_balance_ok_utc
                .insert(asset.to_string(), now_utc);
            Self::bump_target_balance_epoch(&mut g, asset);
        }
    }

    fn bump_target_balance_epoch(g: &mut MakerState, asset: &str) {
        let e = g.target_balance_epoch.entry(asset.to_string()).or_default();
        *e = e.saturating_add(1);
    }

    pub fn set_chain_paused(&self, paused: bool) {
        self.lock_state().risk.set_chain_paused(paused);
    }

    pub fn record_dual_daemon_divergence(&self, reason: &str) {
        self.lock_state().risk.record_dual_daemon_divergence(reason);
    }

    /// Clears the dual-daemon divergence intake pause once both daemons agree again.
    pub fn clear_dual_daemon_divergence(&self) {
        self.lock_state().risk.clear_dual_daemon_divergence();
    }

    pub fn alerts(&self) -> Vec<OperatorAlert> {
        self.lock_state().risk.alerts.clone()
    }

    pub fn drain_alerts(&self) -> Vec<OperatorAlert> {
        self.lock_state().risk.drain_alerts()
    }

    /// Drains the structured step decision lines (`G3-F19`): one line per
    /// swap whenever its decision or failing wallet calls change, and once a
    /// minute while they stay the same. Lines carry no secrets.
    pub fn drain_step_log(&self) -> Vec<String> {
        std::mem::take(&mut self.lock_state().step_log)
    }

    pub fn pending_count(&self) -> usize {
        self.lock_state().pending.len()
    }

    pub fn active_count(&self) -> usize {
        self.lock_state().active.len()
    }

    pub fn active_swap_ids(&self) -> Vec<String> {
        self.lock_state().active.keys().cloned().collect()
    }

    pub fn is_swap_recovered(&self, swap_id_hex: &str) -> bool {
        self.lock_state()
            .active
            .get(swap_id_hex)
            .is_some_and(|e| e.recovered_mode.load(Ordering::SeqCst))
    }

    pub fn maker_pubkey_b58(&self) -> String {
        let g = self.lock_state();
        bs58::encode(g.maker_sk.verifying_key().to_bytes()).into_string()
    }

    /// Live SOL outflow still reserved for open `ZphToSol` swaps whose escrow
    /// funding is not yet reflected in the polled SOL balance (`Carbon S3
    /// H-3`, audit `O-F3`).
    pub fn sol_reserved_lamports(&self, now_utc: i64) -> u64 {
        let mut g = self.lock_state();
        Self::compute_live_inventory_locked(&mut g, now_utc, None).sol_reserved_lamports
    }

    pub fn status_snapshot(&self, now_utc: i64) -> Value {
        let mut g = self.lock_state();
        let inv = Self::compute_live_inventory_locked(&mut g, now_utc, None);
        json!({
            "paused": g.risk.is_intake_paused(),
            "kill_switched": g.risk.is_kill_switched(),
            "auto_paused": g.risk.auto_paused,
            "auto_pause_reason": g.risk.auto_pause_reason,
            "chain_paused": g.risk.chain_paused,
            "dual_daemon_diverged": g.risk.dual_daemon_diverged,
            "active_swaps": g.active.len(),
            "pending_swaps": g.pending.len(),
            "pending_recoveries": g.pending_recovery.len(),
            "open_swaps_reserved": inv.open_swaps,
            "sol_balance_observed": inv.sol_balance_observed,
            "zph_balance_observed": inv.target_available_atomic.contains_key(ZPH_ASSET),
            "assets": Self::asset_status_locked(&g, &inv, now_utc),
            "locked_sol_zph_to_sol_lamports": inv.locked_sol_zph_to_sol_lamports.to_string(),
            "sub_60_conf_exposure_lamports": inv.sub_60_conf_exposure_lamports.to_string(),
            "fee_reserve_healthy": !inv.sol_balance_observed || g.risk.live_fee_reserve_healthy(&g.cfg, &inv),
            "announcement_seq": g.announcement_seq,
            "alerts_count": g.risk.alerts.len(),
        })
    }

    /// Per-asset operator view (Phase 3.5b): observed balance, pending
    /// reservations, feed age, reserve ratio and quote status. No secrets.
    fn asset_status_locked(g: &MakerState, inv: &InventorySnapshot, now_utc: i64) -> Value {
        let mut out = serde_json::Map::new();
        for a in g.cfg.effective_assets() {
            let st = g.feeds.get(&a.chain_tag).copied().unwrap_or_default();
            let quote_status = match reserve_ratio_gate(&g.cfg, &a.chain_tag, st.reserve_ratio_bps)
            {
                Ok(q) => q.status.to_string(),
                Err(e) => e.to_string(),
            };
            out.insert(
                a.chain_tag.clone(),
                json!({
                    "balance_observed": inv.target_available_atomic.contains_key(&a.chain_tag),
                    "available_atomic": inv.target_available_atomic.get(&a.chain_tag).map(u64::to_string),
                    "reserved_atomic": inv.target_reserved_atomic.get(&a.chain_tag).copied().unwrap_or(0).to_string(),
                    "hot_floor_atomic": a.hot_floor_atomic.unwrap_or(0).to_string(),
                    "feed_configured": a.reference_feed_url.is_some(),
                    "feed_age_s": st.feed.map(|f| now_utc.saturating_sub(f.updated_at_utc)),
                    "reserve_ratio_bps": st.reserve_ratio_bps,
                    "quote_status": quote_status,
                }),
            );
        }
        Value::Object(out)
    }

    fn zph_to_sol_outflow_lamports(cfg: &MakerConfig, payout_lamports: u64) -> u64 {
        let df = deployer_fee(payout_lamports, cfg.deployer_fee_bps).unwrap_or(0);
        payout_lamports
            .saturating_add(df)
            .saturating_add(cfg.claim_stipend_lamports)
            .saturating_add(DEFAULT_STATE_RENT_BUFFER_LAMPORTS)
    }

    fn sidecar_asset_tag(sidecar: &SwapSidecar) -> String {
        hex::decode(&sidecar.terms_hex)
            .ok()
            .and_then(|b| SwapTerms::from_bytes(&b).ok())
            .map(|t| t.asset_chain_tag.as_str().to_string())
            .unwrap_or_else(|| ZPH_ASSET.to_string())
    }

    /// Computes live inventory snapshot across deduplicated active + pending +
    /// pending_recovery swaps + sponsor rent + recent `< 60`-conf ZphToSol claims
    /// (`M2-P1-06`, `M2-P2-02`, `Carbon S3 H-3`, `Carbon S3 M-2`, `SVC-D-06`).
    fn compute_live_inventory_locked(
        g: &mut MakerState,
        now_utc: i64,
        exclude_pending_id: Option<&str>,
    ) -> InventorySnapshot {
        g.recent_sub_60_claims
            .retain(|_, e| now_utc < e.matures_at_utc);

        let mut counted_ids: BTreeSet<String> = BTreeSet::new();
        let mut open_swaps: u32 = 0;
        let mut locked_sol: u64 = 0;
        let mut sol_reserved: u64 = g.sponsor.outstanding_global_rent;
        let mut sub_60_exp: u64 = 0;

        let mut target_reserved: BTreeMap<String, u64> = BTreeMap::new();
        for (id, entry) in &g.active {
            counted_ids.insert(id.clone());
            open_swaps = open_swaps.saturating_add(1);
            // Audit R1 `P1-04`: a maker-Bob swap keeps its target amount
            // reserved after `pending -> active` until its lock is reflected
            // in the target balance snapshot, so a second swap can never
            // spend the same inventory below `hot_floor_atomic`.
            if entry.sidecar.direction == SwapDirection::SolToZph
                && entry.target_lock_unreflected(&g.target_balance_epoch)
                && let Some(asset) = &entry.asset_chain_tag
            {
                let r = target_reserved.entry(asset.clone()).or_default();
                *r = r.saturating_add(entry.sidecar.target_amount);
            }
            if entry.sidecar.direction == SwapDirection::ZphToSol {
                locked_sol = locked_sol.saturating_add(entry.sidecar.payout_lamports);
                // Carbon S3 H-3: keep ZphToSol SOL outflow reserved until reflected in SOL poll.
                if entry.sol_lock_unreflected(g.sol_balance_epoch) {
                    sol_reserved = sol_reserved.saturating_add(Self::zph_to_sol_outflow_lamports(
                        &g.cfg,
                        entry.sidecar.payout_lamports,
                    ));
                }
                if entry.sidecar.target_min_conf < 60 {
                    sub_60_exp = sub_60_exp.saturating_add(entry.sidecar.payout_lamports);
                }
            }
        }
        // Carbon S3 M-2: include `pending_recovery` swaps in open_swaps, target_reserved,
        // sol_reserved, locked_sol, and sub_60_conf_exposure!
        for (id, rec) in &g.pending_recovery {
            if counted_ids.contains(id) {
                continue;
            }
            counted_ids.insert(id.clone());
            open_swaps = open_swaps.saturating_add(1);
            if rec.sidecar.direction == SwapDirection::SolToZph {
                let asset = Self::sidecar_asset_tag(&rec.sidecar);
                let r = target_reserved.entry(asset).or_default();
                *r = r.saturating_add(rec.sidecar.target_amount);
            }
            if rec.sidecar.direction == SwapDirection::ZphToSol {
                locked_sol = locked_sol.saturating_add(rec.sidecar.payout_lamports);
                sol_reserved = sol_reserved.saturating_add(Self::zph_to_sol_outflow_lamports(
                    &g.cfg,
                    rec.sidecar.payout_lamports,
                ));
                if rec.sidecar.target_min_conf < 60 {
                    sub_60_exp = sub_60_exp.saturating_add(rec.sidecar.payout_lamports);
                }
            }
        }
        for (id, pend) in &g.pending {
            if exclude_pending_id == Some(id.as_str()) || counted_ids.contains(id) {
                continue;
            }
            counted_ids.insert(id.clone());
            open_swaps = open_swaps.saturating_add(1);
            if pend.direction == SwapDirection::SolToZph {
                let r = target_reserved
                    .entry(pend.terms.asset_chain_tag.clone())
                    .or_default();
                *r = r.saturating_add(pend.target_amount);
            }
            if pend.direction == SwapDirection::ZphToSol {
                locked_sol = locked_sol.saturating_add(pend.payout_lamports);
                sol_reserved = sol_reserved.saturating_add(Self::zph_to_sol_outflow_lamports(
                    &g.cfg,
                    pend.payout_lamports,
                ));
                if pend.target_min_conf < 60 {
                    sub_60_exp = sub_60_exp.saturating_add(pend.payout_lamports);
                }
            }
        }
        locked_sol =
            locked_sol.saturating_add(g.risk.mempool_watched_locked_sol_excluding(&counted_ids));
        for (id, claim_exp) in &g.recent_sub_60_claims {
            if !counted_ids.contains(id) {
                sub_60_exp = sub_60_exp.saturating_add(claim_exp.payout_lamports);
            }
        }

        let inv = InventorySnapshot {
            sol_available_lamports: g.inventory.sol_available_lamports,
            sol_reserved_lamports: sol_reserved,
            sol_balance_observed: g.inventory.sol_balance_observed,
            target_available_atomic: g.inventory.target_available_atomic.clone(),
            target_reserved_atomic: target_reserved,
            sub_60_conf_exposure_lamports: sub_60_exp,
            locked_sol_zph_to_sol_lamports: locked_sol,
            open_swaps,
        };
        g.inventory = inv.clone();
        inv
    }

    /// `GET /announcement`: serves cached signed `MakerAnnouncementV1` bytes and
    /// persists/increments `announcement_seq` ONLY when announcement content changes
    /// or cached expiry approaches (`M2-P2-06`).
    pub fn handle_announcement(&self, now_utc: i64) -> Result<(Value, Vec<u8>)> {
        let mut g = self.lock_state();
        let served: Vec<String> = g
            .cfg
            .effective_assets()
            .into_iter()
            .map(|a| a.chain_tag)
            .collect();
        let content_sig = json!({
            "announced_endpoints": g.cfg.announced_endpoints,
            "assets": served,
            "conf_tiers": g.cfg.conf_tiers,
            "deployer_fee_bps": g.cfg.deployer_fee_bps,
            "escrow_program_id": g.cfg.escrow_program_id,
            "exposure_cap_lamports": g.cfg.exposure_cap_lamports,
            "max_payout_lamports": g.cfg.max_payout_lamports,
            "min_payout_lamports": g.cfg.min_payout_lamports,
            "pow_bits": g.cfg.pow_bits,
        });
        let content_hash_hex = hex::encode(Sha256::digest(to_jcs_string(&content_sig)?.as_bytes()));

        if let Some(cached) = &g.cached_announcement
            && cached.content_hash_hex == content_hash_hex
            && now_utc.saturating_add(ANNOUNCEMENT_RENEW_MARGIN_S) < cached.expires_at
            && let Ok(wire) = hex::decode(&cached.wire_hex)
        {
            let body = json!({
                "announcement_hex": cached.wire_hex,
                "escrow_program_id": g.cfg.escrow_program_id,
                "expires_at": cached.expires_at,
                "maker_key": bs58::encode(g.maker_sk.verifying_key().to_bytes()).into_string(),
                "sequence": cached.sequence,
            });
            return Ok((body, wire));
        }

        let seq = g.announcement_seq.saturating_add(1).max(1);
        let (ann, wire) = build_signed_announcement(&g.cfg, &g.maker_sk, seq, now_utc, 3_600)?;
        let wire_hex = hex::encode(&wire);
        let persisted = PersistedAnnouncement {
            sequence: seq,
            content_hash_hex,
            wire_hex: wire_hex.clone(),
            expires_at: ann.expires_at,
        };
        let bytes = serde_json::to_vec_pretty(&persisted)
            .map_err(|e| MakerError::Io(format!("serialize announcement state: {e}")))?;
        atomic_write_0600(&g.cfg.data_dir.join("announcement_state.json"), &bytes)?;
        g.announcement_seq = seq;
        g.cached_announcement = Some(persisted);

        let body = json!({
            "announcement_hex": wire_hex,
            "escrow_program_id": g.cfg.escrow_program_id,
            "expires_at": ann.expires_at,
            "maker_key": ann.maker_key.to_base58(),
            "sequence": ann.sequence,
        });
        Ok((body, wire))
    }

    /// `GET /quote/indicative`: signed integer-scaled JSON for one served
    /// asset (`zephyr:ZPH` when `asset` is absent). Ed25519 signing runs outside
    /// `MakerState` mutex (`Fable S3 L2`).
    pub fn handle_indicative_quote(&self, asset: Option<&str>, now_utc: i64) -> Result<Value> {
        let asset = asset.unwrap_or(ZPH_ASSET);
        require_served_asset(&self.immutable_cfg, asset)?;
        let (feed, status) = {
            let g = self.lock_state();
            if g.risk.is_intake_paused() {
                return Err(MakerError::http(
                    HttpErrorCode::Paused,
                    "maker quotes paused",
                ));
            }
            let st = g.feeds.get(asset).copied().unwrap_or_default();
            let status = reserve_ratio_gate(&g.cfg, asset, st.reserve_ratio_bps)?;
            (st.feed, status)
        };
        build_signed_indicative_quote(
            &self.immutable_cfg,
            &self.maker_sk_arc,
            asset,
            feed,
            status,
            now_utc,
        )
    }

    /// Feed and reserve-ratio status of a served asset, or the error a quote
    /// for it must return.
    fn asset_pricing_locked(
        g: &MakerState,
        asset: &str,
    ) -> Result<(Option<ReferenceFeed>, AssetQuoteStatus)> {
        require_served_asset(&g.cfg, asset)?;
        let st = g.feeds.get(asset).copied().unwrap_or_default();
        let status = reserve_ratio_gate(&g.cfg, asset, st.reserve_ratio_bps)?;
        Ok((st.feed, status))
    }

    /// `GET /quote`: stateless maker-signed quote + stateless HMAC PoW challenge
    /// (zero key allocation, zero server challenge storage).
    pub fn handle_quote(
        &self,
        direction_str: &str,
        asset: &str,
        payout_amount: Option<u64>,
        target_amount: Option<u64>,
        now_utc: i64,
    ) -> Result<QuoteResponse> {
        self.handle_quote_for_origin(
            direction_str,
            asset,
            payout_amount,
            target_amount,
            now_utc,
            false,
        )
    }

    /// `GET /quote` with adaptive PoW scaling (`Carbon S3 M-1`), Tor PoW floor
    /// (`Fable S3 H1`), balance staleness enforcement (`Fable S3 M3`), and
    /// Ed25519 quote signing strictly outside `MakerState`'s mutex (`Fable S3 L2`).
    pub fn handle_quote_for_origin(
        &self,
        direction_str: &str,
        asset: &str,
        payout_amount: Option<u64>,
        target_amount: Option<u64>,
        now_utc: i64,
        is_tor: bool,
    ) -> Result<QuoteResponse> {
        let direction = SwapDirection::parse(direction_str)?;
        let (snapped, status, challenge, min_conf, t0_offset, cw, t2_offset) = {
            let mut g = self.lock_state();
            if g.risk.is_intake_paused() {
                return Err(MakerError::http(
                    HttpErrorCode::Paused,
                    "maker quotes paused",
                ));
            }
            let (feed, status) = Self::asset_pricing_locked(&g, asset)?;
            // R2-M2-P1-01 & Fable S3 M3: Fail closed on SolToZph quotes until a real unlocked
            // balance of THIS asset is observed and fresh within `max_balance_staleness_secs`.
            if direction == SwapDirection::SolToZph {
                if !g.inventory.target_available_atomic.contains_key(asset) {
                    return Err(MakerError::http(
                        HttpErrorCode::CapacityExhausted,
                        format!("unlocked {asset} balance not yet observed"),
                    ));
                }
                if let Some(&last_ok) = g.last_target_balance_ok_utc.get(asset)
                    && now_utc.saturating_sub(last_ok) > g.cfg.max_balance_staleness_secs
                {
                    return Err(MakerError::http(
                        HttpErrorCode::Paused,
                        format!("{asset} wallet balance poll stale; quoting halted"),
                    ));
                }
            }
            let snapped = price_swap(
                &g.cfg,
                feed,
                now_utc,
                asset,
                direction,
                payout_amount,
                target_amount,
                status.extra_half_spread_bps,
            )?;
            let min_conf = g.cfg.confirmations_for(snapped.payout_amount);
            let t0_offset = match direction {
                SwapDirection::SolToZph => SDK_T0_FLOOR_MAKER_BOB,
                SwapDirection::ZphToSol => SDK_T0_FLOOR,
            };
            let ready_span =
                (min_conf as i64 * READY_DEADLINE_SECS_PER_CONF).max(READY_DEADLINE_MIN_S);
            // Direction-aware claim window (`ESCROW_ED25519.md` Section 5.1):
            // 2 h when the maker is Alice (`ZphToSol`), 30 min when the taker is Alice.
            let cw = parnote_sdk_core::swap::rules::policy_claim_window(
                direction == SwapDirection::ZphToSol,
            );
            let min_t2_offset = t0_offset + ready_span + cw as i64 + MIN_REFUND_WINDOW;
            let policy_t2_offset = match direction {
                SwapDirection::ZphToSol => POLICY_T2_MAKER_ALICE_S,
                SwapDirection::SolToZph => POLICY_T2_TAKER_ALICE_S,
            };
            let t2_offset = policy_t2_offset.max(min_t2_offset);

            // Adaptive PoW difficulty (`Carbon S3 M-1`, `NA-03`) + Tor base floor (`Fable S3 H1`).
            let pend_pct = g.pending.len().saturating_mul(100)
                / (g.cfg.max_pending_negotiations.max(1) as usize);
            let open_pct =
                g.active.len().saturating_mul(100) / (g.cfg.max_open_swaps.max(1) as usize);
            let util_pct = pend_pct.max(open_pct);
            let load_extra: u8 = if util_pct >= 75 {
                4
            } else if util_pct >= 50 {
                2
            } else {
                0
            };
            let tor_extra: u8 = if is_tor { g.cfg.pow_bits_tor } else { 0 };
            let challenge = g.pow_gate.issue_challenge_with_extra_bits(
                now_utc,
                load_extra.saturating_add(tor_extra),
                &mut OsRng,
            );
            (
                snapped, status, challenge, min_conf, t0_offset, cw, t2_offset,
            )
        };

        // Fable S3 L2: Ed25519 signing runs outside `MakerState`'s mutex!
        let quote_id = challenge.nonce_hex.clone();
        let signed_quote = sign_quote(
            &self.immutable_cfg,
            &self.maker_sk_arc,
            &quote_id,
            direction,
            asset,
            &snapped,
            challenge.expires_at,
        )?;

        Ok(QuoteResponse {
            quote_id,
            direction: direction_str.into(),
            asset: asset.into(),
            maker_key: bs58::encode(self.maker_sk_arc.verifying_key().to_bytes()).into_string(),
            escrow_program_id: self.immutable_cfg.escrow_program_id.clone(),
            deployer_fee_bps: self.immutable_cfg.deployer_fee_bps,
            deployer_fee_lamports: snapped.deployer_fee_lamports.to_string(),
            bid_e8: snapped.bid_e8.to_string(),
            ask_e8: snapped.ask_e8.to_string(),
            price_e8: snapped.price_e8.to_string(),
            payout_amount: snapped.payout_amount.to_string(),
            target_amount: snapped.target_amount.to_string(),
            claim_stipend_lamports: self.immutable_cfg.claim_stipend_lamports.to_string(),
            target_min_conf: min_conf,
            t0_offset_s: t0_offset,
            claim_window_s: cw,
            t2_offset_s: t2_offset,
            expires_at: challenge.expires_at,
            include_oracle_memo_default: self.immutable_cfg.include_oracle_memo,
            pow_challenge: challenge,
            signed_quote,
            asset_status: status.status.to_string(),
            reserve_ratio_bps: status.reserve_ratio_bps.map(|r| r.to_string()),
        })
    }

    /// `POST /swap/init?probe=1`: zero-allocation dry-run probe!
    pub fn handle_init_probe(&self) -> Result<ProbeResponse> {
        let g = self.lock_state();
        if g.risk.is_intake_paused() {
            return Err(MakerError::http(HttpErrorCode::Paused, "maker paused"));
        }
        Ok(ProbeResponse {
            probe: true,
            status: "ready".into(),
            maker_key: bs58::encode(g.maker_sk.verifying_key().to_bytes()).into_string(),
            escrow_program_id: g.cfg.escrow_program_id.clone(),
            deployer_fee_bps: g.cfg.deployer_fee_bps,
            include_oracle_memo_default: g.cfg.include_oracle_memo,
        })
    }

    /// Recycles expired pending negotiations (`30-60 s` TTL) and releases their
    /// swap key indices back into `KeyAllocatorManager` (`MK-09`).
    pub fn recycle_expired_negotiations(&self, now_utc: i64) -> usize {
        let mut g = self.lock_state();
        Self::recycle_expired_locked(&mut g, now_utc)
    }

    fn recycle_expired_locked(g: &mut MakerState, now_utc: i64) -> usize {
        let expired_ids: Vec<String> = g
            .pending
            .iter()
            .filter(|(_, p)| now_utc > p.expires_at_utc)
            .map(|(k, _)| k.clone())
            .collect();
        let count = expired_ids.len();
        for id in expired_ids {
            if let Some(p) = g.pending.remove(&id) {
                let _ = g.client.mark_swap_key_abandoned(p.maker_role, p.key_index);
                g.risk.charge_griefing(&p.identity, 1, now_utc);
            }
        }
        if count > 0 {
            Self::persist_risk_state_locked(g);
        }
        count
    }

    /// `POST /swap/init`: verifies PoW challenge (single-use), strict opening
    /// string, optional maker-signed quote, one-sided quote tolerance, live
    /// reserved inventory + risk caps, `max_pending_negotiations < gap_limit`,
    /// bilateral `ADR-005` memo opt-in, reserves a swap key index, and returns
    /// terms + maker PoKs.
    pub fn handle_swap_init(
        &self,
        raw_body: &Value,
        now_utc: i64,
        target_tip: u64,
        cf_connecting_ip_https: Option<&str>,
    ) -> Result<SwapInitResponse> {
        let origin = PeerOrigin::from_optional_client_ip(cf_connecting_ip_https)?;
        self.handle_swap_init_from(raw_body, now_utc, target_tip, &origin)
    }

    /// [`Self::handle_swap_init`] for the typed [`PeerOrigin`] the HTTP layer
    /// derives from the listener and socket peer (audit `O-F2`). A clearnet
    /// bucket is honored whatever `trust_cloudflare_headers` says (the HTTP
    /// layer only reads `CF-Connecting-IP` from trusted proxies); a Tor or
    /// local origin keeps the per-swap identity on `taker_auth_pubkey`.
    pub fn handle_swap_init_from(
        &self,
        raw_body: &Value,
        now_utc: i64,
        target_tip: u64,
        origin: &PeerOrigin,
    ) -> Result<SwapInitResponse> {
        reject_floats(raw_body)?;
        let req: SwapInitRequest = serde_json::from_value(raw_body.clone()).map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("invalid swap/init JSON: {e}"),
            )
        })?;

        let direction = SwapDirection::parse(&req.direction)?;
        {
            let g = self.lock_state();
            require_served_asset(&g.cfg, &req.asset)?;
        }
        // M2-P2-12: strictly reject unknown opening strings!
        let parsed_opening: Option<CommonOpeningKind> = match req.opening.as_deref() {
            None | Some("open_swap_public") => Some(CommonOpeningKind::OpenSwapPublic),
            Some("create_swap") => Some(CommonOpeningKind::CreateSwapShielded),
            Some(other) => {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    format!(
                        "unsupported opening {other:?}; expected 'open_swap_public' or 'create_swap'"
                    ),
                ));
            }
        };

        let payout_amount: u64 = req.payout_amount.parse().map_err(|_| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                "invalid payout_amount integer string",
            )
        })?;
        let target_amount: u64 = req.target_amount.parse().map_err(|_| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                "invalid target_amount integer string",
            )
        })?;

        // The taker reads the target tip itself and may be a block ahead of the
        // maker's cached tip; a hint above the maker's tip then fails the
        // confirm-time `check_agreed_terms` (`hint <= tip`) with an opaque
        // `400`, which looked like a transient failure in the Gate 3 drills.
        // A lower hint only widens the rescan, so clamp it to the maker's tip.
        // Refuse at init a hint older than `INIT_HINT_MAX_AGE`, which leaves
        // headroom before the `SDK_HINT_MAX_AGE` cutoff that confirm and
        // `decide_open` re-check against the live tip (audit R1 `P1-03`).
        let hint = req
            .zeph_height_hint
            .map_or(target_tip, |h| h.min(target_tip));
        if hint < target_tip.saturating_sub(INIT_HINT_MAX_AGE) {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!(
                    "zeph_height_hint {hint} is more than {INIT_HINT_MAX_AGE} blocks below the maker's target tip {target_tip}; resend /swap/init with a fresh target-chain tip"
                ),
            ));
        }

        // Compute canonical request_hash over body WITHOUT `pow.solution_hex`
        let mut stripped = raw_body.clone();
        if let Some(obj) = stripped.as_object_mut()
            && let Some(pow_obj) = obj.get_mut("pow").and_then(Value::as_object_mut)
        {
            pow_obj.remove("solution_hex");
        }
        let req_jcs = to_jcs_string(&stripped)?;
        let request_hash: [u8; 32] = Sha256::digest(req_jcs.as_bytes()).into();

        let pow_sol = req
            .pow
            .as_ref()
            .ok_or_else(|| MakerError::http(HttpErrorCode::PowInvalid, "missing pow solution"))?;

        let mut g = self.lock_state();
        Self::recycle_expired_locked(&mut g, now_utc);

        let effective_cf_ip = origin.clearnet_bucket().map(str::to_string);

        // 1. Verify & consume single-use PoW challenge BEFORE allocating any key index!
        let session_token =
            g.pow_gate
                .verify_and_consume_origin(pow_sol, &request_hash, now_utc, origin)?;

        // 2. Enforce max_pending_negotiations < gap_limit AND per-bucket pending cap (`Carbon S3 M-1`).
        if g.pending.len() >= g.cfg.max_pending_negotiations as usize {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                format!(
                    "max_pending_negotiations ({}) reached",
                    g.cfg.max_pending_negotiations
                ),
            ));
        }
        let identity = effective_cf_ip
            .clone()
            .unwrap_or_else(|| req.taker_auth_pubkey.clone());
        let pending_for_bucket = g
            .pending
            .values()
            .filter(|p| p.identity == identity)
            .count();
        if pending_for_bucket >= g.cfg.max_pending_per_bucket {
            return Err(MakerError::rate_limited(
                "per-bucket pending negotiation limit reached",
                15,
            ));
        }

        // 3. Enforce min/max payout, optional signed quote bound to PoW nonce (`Fable S3 L7`),
        //    and one-sided tolerance (`M2-P1-07`)
        if payout_amount < g.cfg.min_payout_lamports || payout_amount > g.cfg.max_payout_lamports {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "payout_amount out of bounds",
            ));
        }
        let maker_pk = Pubkey(g.maker_sk.verifying_key().to_bytes());
        let signed_quote_verified = if let Some(ref echo) = req.signed_quote {
            // Fable S3 L7: cryptographically bind echoed quote_id to the consumed PoW nonce!
            if !echo.quote_id.eq_ignore_ascii_case(&pow_sol.nonce_hex) {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "signed_quote.quote_id does not match pow.nonce_hex",
                ));
            }
            verify_signed_quote(
                &g.cfg,
                &maker_pk,
                echo,
                direction,
                &req.asset,
                payout_amount,
                target_amount,
                now_utc,
            )?;
            true
        } else {
            false
        };
        if direction == SwapDirection::SolToZph
            && let Some(&last_ok) = g.last_target_balance_ok_utc.get(&req.asset)
            && now_utc.saturating_sub(last_ok) > g.cfg.max_balance_staleness_secs
        {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                format!("{} wallet balance poll stale; intake halted", req.asset),
            ));
        }
        let (feed, status) = Self::asset_pricing_locked(&g, &req.asset)?;
        let (bid_e8, ask_e8) = check_quote_tolerance(
            &g.cfg,
            feed,
            now_utc,
            &req.asset,
            direction,
            payout_amount,
            target_amount,
            signed_quote_verified,
            status.extra_half_spread_bps,
        )?;

        // 4. Refresh live inventory across pending + active + pending_recovery + recent sub-60-conf claims
        let inv = Self::compute_live_inventory_locked(&mut g, now_utc, None);
        let state = &mut *g;
        state.risk.check_new_swap(
            &state.cfg,
            &inv,
            &req.asset,
            direction,
            payout_amount,
            target_amount,
            &identity,
            now_utc,
        )?;

        // 5. Determine maker role, profile, and clock-safe `t0` (`M2-P2-07`)
        let (maker_role, t0_profile, opening) = match direction {
            SwapDirection::SolToZph => {
                (CommonRole::Bob, CommonT0Profile::MakerBobForSolTaker, None)
            }
            SwapDirection::ZphToSol => {
                (CommonRole::Alice, CommonT0Profile::Standard, parsed_opening)
            }
        };

        let min_conf = g.cfg.confirmations_for(payout_amount);
        let floor = match maker_role {
            CommonRole::Bob => SDK_T0_FLOOR_MAKER_BOB,
            CommonRole::Alice => SDK_T0_FLOOR,
        };
        let clock_hi = g
            .client
            .shared_clock()
            .checked_device_utc()
            .map(|c| c.max(now_utc))
            .unwrap_or(now_utc);
        // M2-P2-07: t0 = clocks.now_hi + floor + negotiation_ttl_s + 120, plus
        // `maker_bob_lock_margin_s` when the maker is Bob (`G3-F19`): Bob may
        // lock only while `t0 >= now_hi + floor`, so without the margin the
        // lock window closes `negotiation_ttl_s + 120` s after negotiation.
        let lock_margin = match maker_role {
            CommonRole::Bob => g.cfg.maker_bob_lock_margin_s,
            CommonRole::Alice => 0,
        };
        let t0 = clock_hi
            .saturating_add(floor)
            .saturating_add(g.cfg.negotiation_ttl_s)
            .saturating_add(120)
            .saturating_add(lock_margin);
        let ready_span =
            (min_conf as i64 * READY_DEADLINE_SECS_PER_CONF).max(READY_DEADLINE_MIN_S) + 60;
        let t_ready_deadline = t0.saturating_add(ready_span);
        // Direction-aware claim window, identical to the quoted one.
        let claim_window =
            parnote_sdk_core::swap::rules::policy_claim_window(maker_role == CommonRole::Alice);
        let min_t2 = t_ready_deadline
            .saturating_add(claim_window as i64)
            .saturating_add(MIN_REFUND_WINDOW)
            .saturating_add(60);
        let policy_t2 = clock_hi.saturating_add(match maker_role {
            CommonRole::Alice => POLICY_T2_MAKER_ALICE_S,
            CommonRole::Bob => POLICY_T2_TAKER_ALICE_S,
        });
        let t2 = policy_t2.max(min_t2);

        // 6. Allocate key index via audited KeyAllocatorManager (recycled on expiry/abandonment)
        let key_index = g.client.allocate_swap_key_index(maker_role)?;
        let maker_offer: CommonPartyOffer = match g.client.new_swap_offer(maker_role) {
            Ok(o) => o,
            Err(e) => {
                let _ = g.client.mark_swap_key_abandoned(maker_role, key_index);
                return Err(MakerError::from(e));
            }
        };
        let maker_auth = g.client.wallet_swap_auth_address(maker_role, key_index);

        let (alice_auth, bob_auth, s_a, s_b, u_a, u_b, a_salt, b_salt) = match maker_role {
            CommonRole::Alice => (
                maker_auth,
                req.taker_auth_pubkey.clone(),
                maker_offer.spend_pub_hex,
                req.taker_offer.spend_pub_hex,
                maker_offer.view_pub_hex,
                req.taker_offer.view_pub_hex,
                maker_offer.salt_hex,
                req.taker_offer.salt_hex,
            ),
            CommonRole::Bob => (
                req.taker_auth_pubkey.clone(),
                maker_auth,
                req.taker_offer.spend_pub_hex,
                maker_offer.spend_pub_hex,
                req.taker_offer.view_pub_hex,
                maker_offer.view_pub_hex,
                req.taker_offer.salt_hex,
                maker_offer.salt_hex,
            ),
        };

        let ffi_terms = CommonSwapTerms {
            asset_chain_tag: req.asset.clone(),
            alice_refund_auth: alice_auth,
            bob_claim_auth: bob_auth,
            s_a_hex: s_a,
            s_b_hex: s_b,
            u_a_hex: u_a,
            u_b_hex: u_b,
            alice_salt_hex: a_salt,
            bob_salt_hex: b_salt,
            zeph_height_hint: hint,
            payout_amount,
            claim_stipend: g.cfg.claim_stipend_lamports,
            target_amount,
            t0,
            t_ready_deadline,
            t2,
            claim_window,
            target_min_conf: min_conf,
            // `MAKER_API.md` negotiates no integrator: the maker opens with none.
            integrator_id: 0,
        };

        let core_terms: SwapTerms = match ffi_terms.to_core() {
            Ok(t) => t,
            Err(e) => {
                let _ = g.client.mark_swap_key_abandoned(maker_role, key_index);
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    e.to_string(),
                ));
            }
        };
        let escrow_prog = Pubkey::from_base58(&g.cfg.escrow_program_id)?;
        let addrs = core_terms.addresses(&escrow_prog);
        let swap_id_hex = hex::encode(addrs.terms_hash);
        let state_pda_b58 = addrs.state.to_base58();

        // 7. Bilateral ADR-005 memo negotiation (ONLY when BOTH opt in)
        let both_opt_in = g.cfg.include_oracle_memo && req.include_oracle_memo;
        let memo_candidate = if both_opt_in {
            let (memo_asset, _) = asset_memo_info(&req.asset)?;
            let m = OracleMemo::new(memo_asset, addrs.state, bid_e8, ask_e8)?;
            Some(m.encode())
        } else {
            None
        };
        let memo_cfg = match OracleMemoConfig::negotiate(
            g.cfg.include_oracle_memo,
            req.include_oracle_memo,
            memo_candidate.as_deref(),
            &core_terms,
            &addrs.state,
            g.cfg.deployer_fee_bps,
        ) {
            Ok(c) => c,
            Err(e) => {
                let _ = g.client.mark_swap_key_abandoned(maker_role, key_index);
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    e.to_string(),
                ));
            }
        };

        let maker_poks = match g.client.prove_swap_keys(maker_role, ffi_terms.clone()) {
            Ok(p) => p,
            Err(e) => {
                let _ = g.client.mark_swap_key_abandoned(maker_role, key_index);
                return Err(MakerError::from(e));
            }
        };

        let expires_at = now_utc.saturating_add(g.cfg.negotiation_ttl_s);
        g.pending.insert(
            swap_id_hex.clone(),
            PendingNegotiation {
                swap_id_hex: swap_id_hex.clone(),
                maker_role,
                key_index,
                t0_profile,
                opening,
                terms: ffi_terms,
                state_pda: state_pda_b58.clone(),
                include_oracle_memo: memo_cfg.include_oracle_memo,
                oracle_memo: memo_cfg.memo.clone(),
                direction,
                payout_lamports: payout_amount,
                target_amount,
                target_min_conf: min_conf,
                signed_quote_verified,
                session_token: session_token.clone(),
                identity,
                expires_at_utc: expires_at,
            },
        );

        Ok(SwapInitResponse {
            swap_id_hex,
            state_pda: state_pda_b58,
            terms_hex: hex::encode(core_terms.to_bytes()),
            maker_poks: SwapPoksWire {
                spend_pok_hex: maker_poks.spend_pok_hex,
                view_pok_hex: maker_poks.view_pok_hex,
            },
            bid_e8: bid_e8.to_string(),
            ask_e8: ask_e8.to_string(),
            include_oracle_memo: memo_cfg.include_oracle_memo,
            oracle_memo: memo_cfg.memo,
            session_token,
            expires_at,
        })
    }

    /// `POST /swap/confirm`: atomically re-runs pause/risk/price checks
    /// (`M2-P2-02`), verifies taker PoKs via `CommonClient::check_agreed_terms`,
    /// persists the atomic swap sidecar BEFORE `open_swap_session` returns
    /// (`M2-P1-02`), creates durable WAL + head, and promotes the swap into
    /// active automation.
    ///
    /// `target_tip` is the maker's live target-chain tip at confirm, not the
    /// tip frozen at init (Phase 3.5b audit R1 `P1-03`).
    pub fn handle_swap_confirm(
        &self,
        req: SwapConfirmRequest,
        now_utc: i64,
        target_tip: u64,
    ) -> Result<()> {
        let mut g = self.lock_state();
        g.pow_gate
            .check_session_token(&req.session_token, now_utc)?;

        let pending = g.pending.remove(&req.swap_id_hex).ok_or_else(|| {
            MakerError::http(HttpErrorCode::NotFound, "unknown or expired pending swap")
        })?;
        if pending.session_token != req.session_token {
            g.pending.insert(req.swap_id_hex.clone(), pending);
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "session_token mismatch",
            ));
        }
        if now_utc > pending.expires_at_utc {
            let _ = g
                .client
                .mark_swap_key_abandoned(pending.maker_role, pending.key_index);
            return Err(MakerError::http(
                HttpErrorCode::Conflict,
                "pending negotiation expired",
            ));
        }

        // M2-P2-02: Atomically re-check pause, risk caps, and one-sided price at confirm!
        let inv = Self::compute_live_inventory_locked(&mut g, now_utc, Some(&pending.swap_id_hex));
        let recheck_res = (|| -> Result<()> {
            let state = &mut *g;
            let asset = pending.terms.asset_chain_tag.clone();
            state.risk.check_new_swap(
                &state.cfg,
                &inv,
                &asset,
                pending.direction,
                pending.payout_lamports,
                pending.target_amount,
                &pending.identity,
                now_utc,
            )?;
            let (feed, status) = Self::asset_pricing_locked(state, &asset)?;
            let _ = check_quote_tolerance(
                &state.cfg,
                feed,
                now_utc,
                &asset,
                pending.direction,
                pending.payout_lamports,
                pending.target_amount,
                pending.signed_quote_verified,
                status.extra_half_spread_bps,
            )?;
            Ok(())
        })();
        if let Err(e) = recheck_res {
            let _ = g
                .client
                .mark_swap_key_abandoned(pending.maker_role, pending.key_index);
            return Err(e);
        }

        let cp_poks = CommonPartyPoks {
            spend_pok_hex: req.taker_poks.spend_pok_hex,
            view_pok_hex: req.taker_poks.view_pok_hex,
        };
        let token = match g.client.check_agreed_terms(
            pending.maker_role,
            pending.terms.clone(),
            cp_poks,
            pending.t0_profile,
            target_tip,
        ) {
            Ok(tok) => tok,
            Err(e) => {
                let _ = g
                    .client
                    .mark_swap_key_abandoned(pending.maker_role, pending.key_index);
                // Carbon S3 M-1: charge +1 griefing strike on invalid DLEQ/Schnorr PoK in /swap/confirm.
                g.risk.charge_griefing(&pending.identity, 1, now_utc);
                Self::persist_risk_state_locked(&g);
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    e.to_string(),
                ));
            }
        };

        let terms_hex = pending
            .terms
            .to_core()
            .map(|t| hex::encode(t.to_bytes()))
            .unwrap_or_default();
        let opening_str = pending.opening.map(|o| match o {
            CommonOpeningKind::OpenSwapPublic => "open_swap_public".to_string(),
            CommonOpeningKind::CreateSwapShielded => "create_swap".to_string(),
        });
        let sidecar = SwapSidecar {
            swap_id_hex: pending.swap_id_hex.clone(),
            role: role_to_str(pending.maker_role).into(),
            direction: pending.direction,
            key_index: pending.key_index,
            payout_lamports: pending.payout_lamports,
            target_amount: pending.target_amount,
            target_min_conf: pending.target_min_conf,
            identity: pending.identity.clone(),
            t0_profile: profile_to_str(pending.t0_profile).into(),
            state_pda: pending.state_pda.clone(),
            session_token: pending.session_token.clone(),
            alice_refund_auth: pending.terms.alice_refund_auth.clone(),
            bob_claim_auth: pending.terms.bob_claim_auth.clone(),
            terms_hex,
            created_at_utc: now_utc,
            terminal: false,
            wallet_worker_id: None,
            opening: opening_str,
        };
        // M2-P1-02: Persist atomic swap sidecar BEFORE `open_swap_session` returns!
        if let Err(e) = Self::persist_sidecar(&g.cfg.data_dir, &sidecar) {
            let _ = g
                .client
                .mark_swap_key_abandoned(pending.maker_role, pending.key_index);
            return Err(e);
        }

        let wal_path = g
            .cfg
            .data_dir
            .join("wals")
            .join(format!("{}.wal", pending.swap_id_hex));
        let head_path = g.cfg.head_dir.join(format!("{}.head", pending.swap_id_hex));
        let head_path_opt = if g.head_store.is_some() {
            None
        } else {
            Some(head_path.to_string_lossy().into_owned())
        };
        let create_params = CommonCreateSwapParams {
            role: pending.maker_role,
            terms: pending.terms,
            key_index: pending.key_index,
            opening: pending.opening,
            t0_profile: pending.t0_profile,
            target_destination: g.target_destination.clone(),
            settle_destination: g.settle_destination.clone(),
            wal_path: Some(wal_path.to_string_lossy().into_owned()),
            head_path: head_path_opt,
            settle_shielded: false,
            forbid_main_account_linkage: Some(false),
            checked_terms_token: token,
            include_oracle_memo: pending.include_oracle_memo,
            oracle_memo: pending.oracle_memo,
        };

        let session = match g.client.open_swap_session(
            create_params,
            g.head_store.clone(),
            g.fee_payer_cb.clone(),
        ) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(Self::sidecar_path(&g.cfg.data_dir, &pending.swap_id_hex));
                let _ = g
                    .client
                    .mark_swap_key_abandoned(pending.maker_role, pending.key_index);
                return Err(MakerError::from(e));
            }
        };

        g.pow_gate
            .register_active_session_token(&sidecar.session_token, now_utc);
        g.risk.record_swap_accepted(
            pending.direction,
            pending.payout_lamports,
            &pending.identity,
            now_utc,
        );
        g.active.insert(
            pending.swap_id_hex.clone(),
            Arc::new(ActiveSwapEntry::new(
                session, sidecar, wal_path, head_path, false,
            )),
        );
        Ok(())
    }

    /// Resumes an active swap from disk WAL + separated head store/path after a
    /// crash or restart (`NEW-1`, `MK-01`, `MK-02`, `MK-04`, `M2-P1-04`).
    ///
    /// On typed `CommonError::Wal` rollback detection, emits `CRITICAL WalRollback`
    /// and attempts `CommonClient::recover_swap_session` keeping the swap in
    /// `active` in recovered-party mode so `refund`/`claim` retry/sweep continue.
    #[allow(
        clippy::too_many_arguments,
        clippy::result_large_err,
        clippy::type_complexity
    )]
    pub fn resume_swap_from_wal(
        &self,
        swap_id_hex: String,
        direction: SwapDirection,
        payout_lamports: u64,
        identity: String,
        t0_profile: CommonT0Profile,
    ) -> Result<()> {
        let mut g = self.lock_state();
        let existing_sidecar = g
            .active
            .remove(&swap_id_hex)
            .map(|e| e.sidecar.clone())
            .or_else(|| {
                fs::read_to_string(Self::sidecar_path(&g.cfg.data_dir, &swap_id_hex))
                    .ok()
                    .and_then(|s| serde_json::from_str::<SwapSidecar>(&s).ok())
            });
        let sidecar = existing_sidecar.unwrap_or_else(|| SwapSidecar {
            swap_id_hex: swap_id_hex.clone(),
            role: match direction {
                SwapDirection::SolToZph => "bob".into(),
                SwapDirection::ZphToSol => "alice".into(),
            },
            direction,
            key_index: 0,
            payout_lamports,
            target_amount: 0,
            target_min_conf: g.cfg.confirmations_for(payout_lamports),
            identity,
            t0_profile: profile_to_str(t0_profile).into(),
            state_pda: String::new(),
            session_token: String::new(),
            alice_refund_auth: String::new(),
            bob_claim_auth: String::new(),
            terms_hex: String::new(),
            created_at_utc: 0,
            terminal: false,
            wallet_worker_id: None,
            opening: None,
        });
        let now = g
            .client
            .shared_clock()
            .checked_device_utc()
            .unwrap_or(sidecar.created_at_utc);
        Self::resume_or_recover_sidecar_locked(&mut g, sidecar, now).map(|_| ())
    }

    /// Resolves a `NEW-1` `NeedsUser` halt via authenticated operator admin command
    /// (`M2-P1-03`), invoking `CommonSwapSession::confirm_user`.
    pub fn confirm_swap_user(
        &self,
        swap_id_hex: &str,
        confirmation: CommonUserConfirmation,
    ) -> Result<()> {
        let entry = {
            let g = self.lock_state();
            g.active
                .get(swap_id_hex)
                .cloned()
                .ok_or_else(|| MakerError::http(HttpErrorCode::NotFound, "active swap not found"))?
        };
        let sess = entry.session.lock().unwrap_or_else(|p| p.into_inner());
        sess.confirm_user(confirmation)?;
        entry
            .needs_manual_confirmation
            .store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Drives one tick of an active swap OUTSIDE the global `MakerState` mutex
    /// (`M2-P1-10`). Continues running even when the operator kill switch is active.
    pub fn step_active_swap(
        &self,
        swap_id_hex: &str,
        wallet: Arc<dyn HostWalletCallback>,
        two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
        now_utc: i64,
    ) -> Result<CommonStepResult> {
        // 1. Briefly acquire global mutex to grab per-swap Arc handle (zero I/O under global lock).
        let entry = {
            let mut g = self.lock_state();
            // Continuous fee-reserve telemetry check (`M2-P2-11`, `R2-M2-P2-05`):
            // Only evaluate after live SOL balance has been observed, and use self-clearing
            // automatic intake pause instead of permanently latching the operator kill switch!
            let inv = Self::compute_live_inventory_locked(&mut g, now_utc, None);
            if inv.sol_balance_observed {
                if !g.risk.live_fee_reserve_healthy(&g.cfg, &inv) {
                    g.risk.engage_auto_pause(
                        "live SOL balance fell below required open-swap fee reserve",
                    );
                } else if g.risk.auto_paused {
                    g.risk.clear_auto_pause();
                }
            }
            if let Some(&done_outcome) = g.completed_tombstones.get(swap_id_hex) {
                return Ok(CommonStepResult {
                    action: CommonSwapAction::Done {
                        outcome: done_outcome,
                    },
                    tx_signature_b58: None,
                    lock_tx_hash: None,
                    sweep_tx_hashes: Vec::new(),
                    recovered_full_terms: false,
                });
            }
            let entry = g.active.get(swap_id_hex).cloned().ok_or_else(|| {
                MakerError::http(HttpErrorCode::NotFound, "active swap not found")
            })?;
            let pin = g.on_split_pre_pin.as_ref().map(|cb| SplitPinHook {
                pre_pin: Arc::clone(cb),
                entry: Arc::clone(&entry),
                data_dir: g.cfg.data_dir.clone(),
            });
            (entry, pin)
        };
        let (entry, pin) = entry;
        if entry.halted_for_rollback.load(Ordering::SeqCst) {
            return Err(MakerError::WalRollback {
                swap_id_hex: swap_id_hex.into(),
                reason: "automatic signing halted due to WAL rollback".into(),
            });
        }

        // 2. Run blocking RPC + wallet step strictly under the PER-SWAP mutex!
        let step_errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let step_started = std::time::Instant::now();
        let registry = self.split_asset_registry();
        // Audit R1 `P1-06`: the wire asset comes from the WAL-authenticated
        // session, never from the unauthenticated sidecar `terms_hex`.
        let wire_asset = entry.wire_asset.clone();
        let (step_res, lock_sent_now, escrow_funded_on_chain) = {
            let has_tp = two_phase.is_some();
            let wrapped = Arc::new(SplitCaptureWallet {
                inner: wallet,
                two_phase,
                captured: Arc::clone(&entry.split_address),
                errors: Arc::clone(&step_errors),
                wire_asset,
                registry,
                pin,
            });
            let tp_arg: Option<Arc<dyn HostWalletTwoPhaseCallback>> =
                if has_tp { Some(wrapped.clone()) } else { None };
            let sess = entry.session.lock().unwrap_or_else(|p| p.into_inner());
            let r = sess.step(wrapped, tp_arg);
            (
                r,
                sess.target_lock_sent().unwrap_or(false),
                sess.escrow_funded_on_chain().unwrap_or(false),
            )
        };
        // Audit R2 `R2-P1-01`: read the epoch under `MakerState`, drop the
        // guard, then latch it with a lock-free first-writer-wins CAS. No
        // per-entry lock is ever held across the global mutex (or vice versa).
        if lock_sent_now && entry.lock_seen_epoch.load(Ordering::Acquire) == LOCK_SEEN_UNSET {
            let epoch = {
                let g = self.lock_state();
                entry
                    .asset_chain_tag
                    .as_ref()
                    .and_then(|a| g.target_balance_epoch.get(a).copied())
                    .unwrap_or(0)
            };
            let _ = entry.lock_seen_epoch.compare_exchange(
                LOCK_SEEN_UNSET,
                epoch.min(LOCK_SEEN_UNSET - 1),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        // Carbon S3 H-3 / audit `O-F3`: latch `sol_lock_seen_epoch` lock-free
        // once a `ZphToSol` swap's SOL escrow is observed funded ON CHAIN
        // (quorum `Open`/`Ready`/settled, or a settled WAL terminal), never on
        // a bare broadcast that may be dropped. After a restart the first
        // step re-observes the funded escrow and latches again. The epoch is
        // read under `MakerState`, the guard dropped, then a first-writer-wins
        // CAS runs, preserving `R2-P1-01`.
        if entry.sidecar.direction == SwapDirection::ZphToSol
            && escrow_funded_on_chain
            && entry.sol_lock_seen_epoch.load(Ordering::Acquire) == LOCK_SEEN_UNSET
        {
            let sol_epoch = self.lock_state().sol_balance_epoch;
            let _ = entry.sol_lock_seen_epoch.compare_exchange(
                LOCK_SEEN_UNSET,
                sol_epoch.min(LOCK_SEEN_UNSET - 1),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        let step_ms = step_started.elapsed().as_millis();

        // 3. Process result & typed errors under global mutex briefly.
        let res = match step_res {
            Ok(r) => r,
            Err(CommonError::Wal { message }) => {
                // M2-P1-04 & R2-M2-P2-02: Typed WAL / fsync error during step() ->
                // engage kill switch immediately, emit CRITICAL FsyncFailure, and construct
                // replacement session BEFORE mutating `g.active`! If replacement fails, keep
                // swap tracked (halted + queued in pending_recovery) and return `FatalFsync`
                // so a supervisor restarts the daemon cleanly!
                let mut g = self.lock_state();
                g.risk.engage_kill_switch(format!(
                    "fatal WAL/fsync failure on swap {swap_id_hex}: {message}"
                ));
                g.risk.push_alert(OperatorAlert::FsyncFailure {
                    swap_id_hex: swap_id_hex.into(),
                    reason: message.clone(),
                });
                let sidecar = entry.sidecar.clone();
                match Self::build_replacement_entry_locked(&mut g, sidecar.clone()) {
                    Ok((replacement, _is_recovered)) => {
                        g.pow_gate
                            .register_active_session_token(&sidecar.session_token, now_utc);
                        g.active.insert(swap_id_hex.to_string(), replacement);
                        return Err(MakerError::Io(format!("wal/fsync failure: {message}")));
                    }
                    Err(reopen_err) => {
                        // NEVER drop active swap when replacement failed; keep it halted
                        // in `active` and queued in `pending_recovery`!
                        entry.halted_for_rollback.store(true, Ordering::SeqCst);
                        let err_str = reopen_err.to_string();
                        g.risk.push_alert(OperatorAlert::RecoveryRetryQueued {
                            swap_id_hex: swap_id_hex.to_string(),
                            attempts: 1,
                            reason: err_str.clone(),
                        });
                        g.pending_recovery.insert(
                            swap_id_hex.to_string(),
                            PendingRecoveryEntry {
                                sidecar,
                                next_retry_utc: now_utc.saturating_add(5),
                                attempts: 1,
                                last_error: err_str,
                            },
                        );
                        return Err(MakerError::FatalFsync {
                            swap_id_hex: swap_id_hex.into(),
                            reason: message,
                        });
                    }
                }
            }
            Err(e) => return Err(MakerError::from(e)),
        };

        let mut g = self.lock_state();
        // G3-F19: structured decision log (why the maker waits, locks, signs or is done).
        {
            let errs = step_errors
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let mut diag = entry.diag.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(line) = diag.observe(&StepRecord {
                swap_id_hex,
                role: entry.sidecar.role.as_str(),
                action: &res.action,
                wallet_errors: &errs,
                step_ms,
                now_utc,
            }) && g.step_log.len() < MAX_STEP_LOG_LINES
            {
                g.step_log.push(line);
            }
        }
        if let CommonSwapAction::NeedsUser { ref reason } = res.action {
            entry
                .needs_manual_confirmation
                .store(true, Ordering::SeqCst);
            g.risk
                .push_alert(OperatorAlert::ManualConfirmationRequired {
                    swap_id_hex: swap_id_hex.into(),
                    reason: reason.clone(),
                });
        }

        if let CommonSwapAction::Done { outcome } = res.action {
            // M2-P1-06 & Fable S3 L6: Remove completed swap from `active`, unpin
            // split/session, update griefing/risk/sponsor state BEFORE fallible
            // retention disk I/O so a disk-full error can NEVER leave a completed
            // swap stuck in `g.active` or double-executed!
            let state_pda = {
                let sess = entry.session.lock().unwrap_or_else(|p| p.into_inner());
                sess.state_address()
            };
            g.active.remove(swap_id_hex);
            g.pow_gate.unpin_session_token(&entry.sidecar.session_token);
            if let Ok(mut sa) = entry.split_address.lock()
                && let Some(addr) = sa.take()
            {
                g.split_assets.unbind(&addr);
                if let Some(ref unpin) = g.on_split_unpin {
                    unpin(&addr);
                }
            }
            if g.completed_tombstones.len() >= MAX_COMPLETED_TOMBSTONES
                && let Some(first) = g.completed_tombstones.keys().next().cloned()
            {
                g.completed_tombstones.remove(&first);
            }
            g.completed_tombstones
                .insert(swap_id_hex.to_string(), outcome);

            let mut term_sidecar = entry.sidecar.clone();
            term_sidecar.terminal = true;
            let ww = entry.wallet_worker_id.load(Ordering::Acquire);
            if ww != u64::MAX {
                term_sidecar.wallet_worker_id = Some(ww as usize);
            }
            let _ = Self::persist_sidecar(&g.cfg.data_dir, &term_sidecar);

            // M2-P2-05 & Razzor SVC-D-04 / NA-03: Charge griefing strikes on
            // `NeverOpened` (+1) and `BobNeverLocked` (+3) attributed to the peer bucket!
            if outcome == CommonSwapOutcome::NeverOpened {
                g.risk.charge_griefing(&entry.sidecar.identity, 1, now_utc);
            } else if outcome == CommonSwapOutcome::BobNeverLocked {
                g.risk.charge_griefing(&entry.sidecar.identity, 3, now_utc);
            }

            // M2-P1-06: Track recently claimed < 60-conf ZphToSol swaps in reorg exposure until 60 confs.
            if entry.sidecar.direction == SwapDirection::ZphToSol
                && entry.sidecar.target_min_conf < 60
                && outcome == CommonSwapOutcome::AliceGotTarget
            {
                let remaining_confs = 60u32.saturating_sub(entry.sidecar.target_min_conf) as i64;
                g.recent_sub_60_claims.insert(
                    swap_id_hex.to_string(),
                    Sub60ClaimExposure {
                        payout_lamports: entry.sidecar.payout_lamports,
                        matures_at_utc: now_utc
                            .saturating_add(remaining_confs * TARGET_BLOCK_TIME_S),
                    },
                );
            }

            g.risk.clear_mempool_watch(swap_id_hex);
            let _ = g.sponsor.release_swap_lease(swap_id_hex);
            if entry.sidecar.direction == SwapDirection::SolToZph {
                g.risk.release_sol_to_zph_identity(
                    &entry.sidecar.identity,
                    entry.sidecar.payout_lamports,
                );
            }
            Self::persist_risk_state_locked(&g);

            // Record retention ONCE ONLY for settled on-chain states (NEVER NeverOpened/BobNeverLocked/Renegotiate!).
            // Fable S3 L6: on disk error, queue for retry and emit alert instead of aborting cleanup!
            let is_settled_on_chain = matches!(
                outcome,
                CommonSwapOutcome::AliceGotTarget
                    | CommonSwapOutcome::AliceGotSol
                    | CommonSwapOutcome::BobGotSol
                    | CommonSwapOutcome::BobSweptBack
                    | CommonSwapOutcome::AlicePunished
            );
            if is_settled_on_chain {
                let maker_is_alice = entry.sidecar.direction == SwapDirection::ZphToSol;
                if let Err(e) = g.retention.record_settled_full(
                    swap_id_hex.to_string(),
                    state_pda.clone(),
                    maker_is_alice,
                    entry.sidecar.key_index,
                    entry.sidecar.alice_refund_auth.clone(),
                    entry.sidecar.bob_claim_auth.clone(),
                    now_utc,
                ) {
                    eprintln!(
                        "warning: retention record_settled_full failed for {swap_id_hex} (queued for retry): {e}"
                    );
                    g.risk.push_alert(OperatorAlert::FsyncFailure {
                        swap_id_hex: swap_id_hex.to_string(),
                        reason: format!("retention persistence deferred: {e}"),
                    });
                    g.pending_retention_retries.push(PendingRetentionRetry {
                        swap_id_hex: swap_id_hex.to_string(),
                        state_pda,
                        maker_is_alice,
                        key_index: entry.sidecar.key_index,
                        alice_refund_auth: entry.sidecar.alice_refund_auth.clone(),
                        bob_claim_auth: entry.sidecar.bob_claim_auth.clone(),
                        settled_at_utc: now_utc,
                    });
                }
            }
        }
        Ok(res)
    }

    /// Persists the pre-selected `wallet_worker_id` into the swap's sidecar
    /// (`fsync`ed) BEFORE lock transfer so crash recovery always reconciles on
    /// the exact same worker (`Fable S3 M7`).
    pub fn persist_wallet_worker_id(&self, swap_id_hex: &str, worker_id: usize) -> Result<()> {
        let (data_dir, entry) = {
            let g = self.lock_state();
            let entry = g.active.get(swap_id_hex).cloned().ok_or_else(|| {
                MakerError::http(HttpErrorCode::NotFound, "active swap not found")
            })?;
            (g.cfg.data_dir.clone(), entry)
        };
        Self::persist_worker_id_unlocked(&data_dir, &entry, worker_id)
    }

    /// Writes (atomic + `fsync`) the sidecar with `wallet_worker_id`, then
    /// publishes the ID on the entry. Takes no maker lock, so it is safe under
    /// the per-swap session lock (audit `O-F1`, `R2-P1-01`).
    fn persist_worker_id_unlocked(
        data_dir: &Path,
        entry: &ActiveSwapEntry,
        worker_id: usize,
    ) -> Result<()> {
        let mut sidecar = entry.sidecar.clone();
        sidecar.wallet_worker_id = Some(worker_id);
        Self::persist_sidecar(data_dir, &sidecar)?;
        entry
            .wallet_worker_id
            .store(worker_id as u64, Ordering::Release);
        Ok(())
    }

    /// Returns active swap IDs sorted by nearest deadline (`t_ready_deadline` / `t0`)
    /// first (`Carbon S3 H-6`).
    pub fn active_swap_ids_prioritized(&self) -> Vec<String> {
        let g = self.lock_state();
        let mut pairs: Vec<(i64, String)> = g
            .active
            .iter()
            .map(|(id, e)| (e.t_deadline_hint, id.clone()))
            .collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        pairs.into_iter().map(|(_, id)| id).collect()
    }

    /// Steps all active swaps concurrently across a bounded worker pool
    /// (`min(active_count, max_workers.clamp(1, 8))`), prioritized by nearest
    /// deadline so a stalled RPC on one swap never causes another swap to miss
    /// its claim/refund deadline (`Carbon S3 H-6`, `NA-02` / `AV-MK-17`).
    pub fn step_all_active_swaps_concurrent(
        &self,
        wallet: Arc<dyn HostWalletCallback>,
        two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
        now_utc: i64,
        max_workers: usize,
    ) -> Vec<(String, Result<CommonStepResult>)> {
        let ids = self.active_swap_ids_prioritized();
        if ids.is_empty() {
            return Vec::new();
        }
        let workers = ids.len().min(max_workers.clamp(1, 8));
        if workers <= 1 {
            return ids
                .into_iter()
                .map(|id| {
                    let r =
                        self.step_active_swap(&id, Arc::clone(&wallet), two_phase.clone(), now_utc);
                    (id, r)
                })
                .collect();
        }
        let queue = Mutex::new(std::collections::VecDeque::from(ids));
        let results: Mutex<Vec<(String, Result<CommonStepResult>)>> = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let q = &queue;
                let res_sink = &results;
                let w = Arc::clone(&wallet);
                let tp = two_phase.clone();
                scope.spawn(move || {
                    loop {
                        let next_id = {
                            let mut g = q.lock().unwrap_or_else(|p| p.into_inner());
                            g.pop_front()
                        };
                        let Some(swap_id) = next_id else {
                            break;
                        };
                        let r =
                            self.step_active_swap(&swap_id, Arc::clone(&w), tp.clone(), now_utc);
                        res_sink
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .push((swap_id, r));
                    }
                });
            }
        });
        results.into_inner().unwrap_or_else(|p| p.into_inner())
    }

    /// Executes due post-30-day unilateral Alice `close_settled_state` closes
    /// and marks closed entries in `RetentionSchedule` (`M2-P1-06`, `M2-P2-10`).
    pub fn execute_due_retention_closes(
        &self,
        now_utc: i64,
        fallback_blockhash: Option<[u8; 32]>,
    ) -> Vec<Result<String>> {
        let (
            due,
            deployment,
            fee_payer_sk,
            client,
            cfg_data_dir,
            cfg_head_dir,
            head_store,
            fee_payer_cb,
            target_dest,
            settle_dest,
        ) = {
            let g = self.lock_state();
            (
                g.retention.due_for_alice_autoclose(now_utc),
                g.sponsor.deployment,
                g.solana_main_sk.clone(),
                Arc::clone(&g.client),
                g.cfg.data_dir.clone(),
                g.cfg.head_dir.clone(),
                g.head_store.clone(),
                g.fee_payer_cb.clone(),
                g.target_destination.clone(),
                g.settle_destination.clone(),
            )
        };
        let mut results = Vec::new();
        for entry in due {
            // Respect daily non-urgent fee budget for retention closes (`M2-P2-11`).
            {
                let mut g = self.lock_state();
                let cfg_clone = g.cfg.clone();
                if !g.risk.approve_fee_spend(&cfg_clone, 5_000, false, now_utc) {
                    results.push(Err(MakerError::http(
                        HttpErrorCode::Paused,
                        "daily non-urgent fee budget exhausted for retention close",
                    )));
                    continue;
                }
            }
            let close_res: Result<String> = (|| {
                let wal_path = cfg_data_dir
                    .join("wals")
                    .join(format!("{}.wal", entry.swap_id_hex));
                let head_path = cfg_head_dir.join(format!("{}.head", entry.swap_id_hex));
                if wal_path.exists() {
                    let head_path_opt = if head_store.is_some() {
                        None
                    } else {
                        Some(head_path.to_string_lossy().into_owned())
                    };
                    if let Ok(sess) = client.resume_swap_session(
                        CommonResumeSwapParams {
                            swap_id_hex: entry.swap_id_hex.clone(),
                            target_destination: target_dest.clone(),
                            settle_destination: settle_dest.clone(),
                            t0_profile: CommonT0Profile::Standard,
                            wal_path: wal_path.to_string_lossy().into_owned(),
                            head_path: head_path_opt,
                            settle_shielded: false,
                            forbid_main_account_linkage: Some(false),
                        },
                        head_store.clone(),
                        fee_payer_cb.clone(),
                    ) {
                        let signed = sess.build_close_settled_state(false)?;
                        let _ = client.broadcast_transaction(signed.wire_bytes)?;
                        return Ok(signed.signature_b58);
                    }
                }
                // Fallback when WAL was pruned after 30 days: build unilateral
                // permissionless close_settled_state directly from RetentionEntry!
                let bh = fallback_blockhash.ok_or_else(|| {
                    MakerError::Io(
                        "WAL pruned and no recent blockhash supplied for retention close".into(),
                    )
                })?;
                let state_pk = Pubkey::from_base58(&entry.state_pda)?;
                let alice_pk = Pubkey::from_base58(&entry.alice_refund_auth)?;
                let bob_pk = Pubkey::from_base58(&entry.bob_claim_auth)?;
                let ix =
                    eix::close_settled_state(&deployment, &state_pk, &alice_pk, &bob_pk, false);
                let payer = address(&fee_payer_sk);
                let mut tx = unsigned(
                    &[ix],
                    &TxParams {
                        fee_payer: payer,
                        recent_blockhash: bh,
                        cu_limit: 50_000,
                        unit_price: 0,
                        tables: Vec::new(),
                    },
                )?;
                tx.sign(&[&fee_payer_sk])?;
                let sig_b58 = bs58::encode(tx.signature()).into_string();
                let _ = client.broadcast_transaction(tx.serialize())?;
                Ok(sig_b58)
            })();
            if close_res.is_ok() {
                // Carbon S3 L-2: confirm on-chain closure (`state_pda` balance == 0)
                // before marking closed in `RetentionSchedule`, so dropped/unlanded
                // close transactions remain scheduled for retry.
                let confirmed_closed =
                    match client.public_sol_balance(Some(entry.state_pda.clone())) {
                        Ok(0) => true,
                        Ok(_) => false,
                        Err(_) => false,
                    };
                if confirmed_closed {
                    let mut g = self.lock_state();
                    let _ = g.retention.mark_closed(&entry.swap_id_hex);
                }
            }
            results.push(close_res);
        }
        results
    }

    /// Co-signs a counterparty `cancel_mutual` or early `close_settled_state`
    /// (`spec/MAKER_API.md` Section 7.1), delegating strictly to
    /// `CommonSwapSession::{authorize_cancel, authorize_close}` (which refuses
    /// any message containing SPL Memo v2).
    pub fn handle_cosign(
        &self,
        swap_id_hex: &str,
        kind: &str,
        req: CommonCosignRequest,
    ) -> Result<CommonCosignResult> {
        let entry = {
            let g = self.lock_state();
            g.active
                .get(swap_id_hex)
                .cloned()
                .ok_or_else(|| MakerError::http(HttpErrorCode::NotFound, "active swap not found"))?
        };
        if entry.halted_for_rollback.load(Ordering::SeqCst) {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "swap halted for WAL rollback",
            ));
        }
        let sess = entry.session.lock().unwrap_or_else(|p| p.into_inner());
        match kind {
            "cancel_mutual" => sess
                .authorize_cancel(req)
                .map_err(|e| MakerError::http(HttpErrorCode::InvalidRequest, e.to_string())),
            "close_settled_state" => sess
                .authorize_close(req)
                .map_err(|e| MakerError::http(HttpErrorCode::InvalidRequest, e.to_string())),
            other => Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("unsupported cosign kind {other:?}"),
            )),
        }
    }

    /// Authenticated HTTP `POST /swap/cosign` handler requiring session token,
    /// `+-60 s` timestamp window + monotonic `cosign_seq`, strict Ed25519
    /// counterparty auth signature, and non-blocking `try_lock` (`M2-P2-01`, `Carbon S3 M-4`).
    pub fn handle_cosign_http(
        &self,
        req: HttpCosignRequest,
        now_utc: i64,
    ) -> Result<CommonCosignResult> {
        // Carbon S3 M-4: reject stale/replayed timestamps BEFORE touching locks!
        if now_utc.abs_diff(req.timestamp_secs) > 60 {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "cosign timestamp outside +-60s replay window",
            ));
        }
        let entry = {
            let mut g = self.lock_state();
            g.pow_gate
                .check_session_token(&req.session_token, now_utc)?;
            g.active
                .get(&req.swap_id_hex)
                .cloned()
                .ok_or_else(|| MakerError::http(HttpErrorCode::NotFound, "active swap not found"))?
        };
        if entry.sidecar.session_token != req.session_token {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "session_token does not match swap",
            ));
        }
        if entry.halted_for_rollback.load(Ordering::SeqCst) {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "swap halted for WAL rollback",
            ));
        }
        let prev_seq = entry.last_cosign_seq.load(Ordering::Acquire);
        if req.cosign_seq == 0 || req.cosign_seq <= prev_seq {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "cosign_seq must be strictly monotonic",
            ));
        }
        let message_bytes = hex::decode(&req.message_hex).map_err(|_| {
            MakerError::http(HttpErrorCode::InvalidRequest, "malformed message_hex")
        })?;
        let swap_id: [u8; 32] = hex::decode(&req.swap_id_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| {
                MakerError::http(HttpErrorCode::InvalidRequest, "malformed swap_id_hex")
            })?;
        let sig_bytes: [u8; 64] = hex::decode(&req.counterparty_auth_sig_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| {
                MakerError::http(
                    HttpErrorCode::PowInvalid,
                    "malformed counterparty_auth_sig_hex",
                )
            })?;
        let counterparty_auth = match entry.sidecar.common_role() {
            CommonRole::Alice => Pubkey::from_base58(&entry.sidecar.bob_claim_auth)?,
            CommonRole::Bob => Pubkey::from_base58(&entry.sidecar.alice_refund_auth)?,
        };
        let preimage =
            cosign_auth_preimage(&swap_id, &message_bytes, req.timestamp_secs, req.cosign_seq);
        if !verify_strict(&counterparty_auth, &preimage, &sig_bytes) {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "counterparty auth signature verification failed",
            ));
        }

        // Carbon S3 M-4: single-flight guard + non-blocking `try_lock()` so a
        // mid-flight `step()` NEVER stalls HTTP worker threads!
        if entry
            .cosign_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(MakerError::busy_retry(
                "cosign already in flight for swap; retry shortly",
                1,
            ));
        }
        struct InFlightReset<'a>(&'a AtomicBool);
        impl Drop for InFlightReset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _reset = InFlightReset(&entry.cosign_in_flight);

        let Ok(sess) = entry.session.try_lock() else {
            return Err(MakerError::busy_retry(
                "swap session busy stepping; retry cosign",
                1,
            ));
        };
        // Advance the monotonic sequence via CAS only AFTER authentication AND
        // the session `try_lock()` succeed (audit `O-F11`), so a busy-retry
        // never burns the taker's `cosign_seq`.
        loop {
            let cur = entry.last_cosign_seq.load(Ordering::Acquire);
            if req.cosign_seq <= cur {
                return Err(MakerError::http(
                    HttpErrorCode::PowInvalid,
                    "replayed cosign_seq",
                ));
            }
            if entry
                .last_cosign_seq
                .compare_exchange(cur, req.cosign_seq, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }

        let cosign_req = CommonCosignRequest {
            message_bytes,
            max_fee_lamports: req.max_fee_lamports,
            conflicting_self_spend_confirmations: req.conflicting_self_spend_confirmations,
        };
        match req.kind.as_str() {
            "cancel_mutual" => sess
                .authorize_cancel(cosign_req)
                .map_err(|e| MakerError::http(HttpErrorCode::InvalidRequest, e.to_string())),
            "close_settled_state" => sess
                .authorize_close(cosign_req)
                .map_err(|e| MakerError::http(HttpErrorCode::InvalidRequest, e.to_string())),
            other => Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("unsupported cosign kind {other:?}"),
            )),
        }
    }

    /// Executes `NEW-3` wire-decoded + cryptographic Groth16 verification,
    /// co-signing with `solana_main_sk` (`maker_fee_payer`), internal pinned Jito
    /// `tip_tx` construction, and atomic submission COMPLETELY OUTSIDE the global
    /// `MakerState` mutex (`R2-M2-P1-02`, `R2-M2-P2-03`, `SVC-D-05`).
    ///
    /// Kept internal (`pub(crate)`) so no public caller can bypass confirmed
    /// active-swap binding (`Fable S3 M6`, `SVC-D-05`).
    #[allow(dead_code)]
    pub(crate) fn handle_sponsor(
        &self,
        req: &SponsorRequest,
        ctx: &SponsorChainContext,
        submitter: &dyn AtomicBundleSubmitter,
        now_utc: i64,
    ) -> Result<SponsorSubmission> {
        self.handle_sponsor_with_expected_swap(req, ctx, submitter, now_utc, None, None)
    }

    fn handle_sponsor_with_expected_swap(
        &self,
        req: &SponsorRequest,
        ctx: &SponsorChainContext,
        submitter: &dyn AtomicBundleSubmitter,
        now_utc: i64,
        expected_swap_id_hex: Option<&str>,
        expected_terms_hex: Option<&str>,
    ) -> Result<SponsorSubmission> {
        // 1. Briefly lock global state to snapshot detached verifier + signing key (zero crypto/IO under lock!)
        let (detached, fee_payer_sk) = {
            let mut g = self.lock_state();
            // R3-M2-P2-01: every intake pause (kill switch, low-reserve auto pause,
            // chain pause, dual-daemon divergence) also halts rent/tip sponsorship.
            if g.risk.is_intake_paused() {
                return Err(MakerError::http(
                    HttpErrorCode::Paused,
                    "maker intake paused; sponsorship unavailable",
                ));
            }
            g.sponsor.prune_expired_leases(now_utc);
            (
                g.sponsor.detached_verifier_for(&req.requester_id),
                g.solana_main_sk.clone(),
            )
        };

        // 2. OUTSIDE global mutex: verify wire txs + Groth16 proof + assert swap_id_hex + terms + co-sign!
        let verified = detached.verify_request(req, ctx)?;
        if let Some(expected) = expected_swap_id_hex
            && verified.swap_id_hex != expected
        {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!(
                    "decoded create_swap_wire swap_id '{}' does not match requested swap_id_hex '{expected}'",
                    verified.swap_id_hex
                ),
            ));
        }
        if let Some(expected_terms) = expected_terms_hex
            && !expected_terms.is_empty()
            && hex::encode(verified.terms.to_bytes()) != expected_terms
        {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "decoded create_swap_wire terms do not match confirmed active swap",
            ));
        }
        let (signed_tx1, signed_tx2, signed_tip) = cosign_and_build_atomic_bundle(
            &fee_payer_sk,
            req,
            detached.jito_tip_pubkey,
            detached.jito_tip_lamports,
        )?;

        // 3. Briefly lock global state to check SOL reserve floor (`SVC-D-06`) and
        //    reserve rent + nullifier lease atomically before blocking submission!
        {
            let mut g = self.lock_state();
            let inv = Self::compute_live_inventory_locked(&mut g, now_utc, None);
            if inv.sol_balance_observed {
                let needed_fee = g.risk.required_fee_reserve_lamports(&g.cfg, inv.open_swaps);
                let free_sol = inv
                    .sol_available_lamports
                    .saturating_sub(inv.sol_reserved_lamports);
                let min_after_sponsor = needed_fee
                    .saturating_add(g.cfg.min_sol_reserve_lamports)
                    .saturating_add(verified.rent_advance_lamports)
                    .saturating_add(verified.tip_lamports);
                if free_sol < min_after_sponsor {
                    return Err(MakerError::http(
                        HttpErrorCode::CapacityExhausted,
                        "insufficient free SOL above active-swap reserve floor for sponsorship",
                    ));
                }
            }
            g.sponsor.reserve_lease_with_nullifiers(
                verified.swap_id_hex.clone(),
                req.requester_id.clone(),
                verified.rent_advance_lamports,
                Some((verified.fund_args.nf_0, verified.fund_args.nf_1)),
                now_utc,
            )?;
        }

        // 4. OUTSIDE global mutex: blocking atomic bundle submission! Release lease on failure.
        match submitter.submit_atomic(&signed_tx1, &signed_tx2, signed_tip.as_deref()) {
            Ok(sub) => Ok(sub),
            Err(e) => {
                let mut g = self.lock_state();
                let _ = g.sponsor.release_swap_lease(&verified.swap_id_hex);
                Err(e)
            }
        }
    }

    /// HTTP `POST /swap/sponsor` handler gated by PoW + session token bound to a
    /// **confirmed active `SolToZph` swap** (`Fable S3 M6`), peer-bucket
    /// requester binding (`SVC-D-01`), bounded concurrency (`Fable S3 M2`), and
    /// `swap_id_hex` + terms equality (`R2-M2-P1-02`).
    pub fn handle_sponsor_http(
        &self,
        raw_body: &Value,
        now_utc: i64,
        cf_connecting_ip_https: Option<&str>,
    ) -> Result<SponsorSubmission> {
        let origin = PeerOrigin::from_optional_client_ip(cf_connecting_ip_https)?;
        self.handle_sponsor_http_from(raw_body, now_utc, &origin)
    }

    /// [`Self::handle_sponsor_http`] for a typed [`PeerOrigin`] (audit `O-F2`).
    pub fn handle_sponsor_http_from(
        &self,
        raw_body: &Value,
        now_utc: i64,
        origin: &PeerOrigin,
    ) -> Result<SponsorSubmission> {
        // Bounded concurrent sponsor semaphore (`MAX_CONCURRENT_SPONSORS = 4`, `Fable S3 M2`).
        let prev = self.sponsor_inflight.fetch_add(1, Ordering::AcqRel);
        struct SponsorPermit<'a>(&'a AtomicUsize);
        impl Drop for SponsorPermit<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Release);
            }
        }
        let _permit = SponsorPermit(&self.sponsor_inflight);
        if prev >= MAX_CONCURRENT_SPONSORS {
            return Err(MakerError::busy_retry(
                "sponsorship concurrency limit reached; retry shortly",
                1,
            ));
        }

        reject_floats(raw_body)?;
        let req: HttpSponsorRequest = serde_json::from_value(raw_body.clone()).map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("invalid sponsor JSON: {e}"),
            )
        })?;
        let pow_sol = req
            .pow
            .as_ref()
            .ok_or_else(|| MakerError::http(HttpErrorCode::PowInvalid, "missing pow solution"))?;
        let mut stripped = raw_body.clone();
        if let Some(obj) = stripped.as_object_mut()
            && let Some(pow_obj) = obj.get_mut("pow").and_then(Value::as_object_mut)
        {
            pow_obj.remove("solution_hex");
        }
        let req_jcs = to_jcs_string(&stripped)?;
        let request_hash: [u8; 32] = Sha256::digest(req_jcs.as_bytes()).into();

        let create_wire = hex::decode(&req.create_swap_wire_hex).map_err(|_| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                "malformed create_swap_wire_hex",
            )
        })?;
        let fund_wire = hex::decode(&req.fund_swap_wire_hex).map_err(|_| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                "malformed fund_swap_wire_hex",
            )
        })?;
        let tip_wire = match &req.tip_tx_wire_hex {
            Some(h) => Some(hex::decode(h).map_err(|_| {
                MakerError::http(HttpErrorCode::InvalidRequest, "malformed tip_tx_wire_hex")
            })?),
            None => None,
        };

        let (ctx_provider, submitter, requester_id, expected_terms_hex) = {
            let mut g = self.lock_state();
            // R3-M2-P2-01: same intake-pause gate as `handle_sponsor_with_expected_swap`.
            if g.risk.is_intake_paused() {
                return Err(MakerError::http(
                    HttpErrorCode::Paused,
                    "maker intake paused; sponsorship unavailable",
                ));
            }
            let effective_cf_ip = origin.clearnet_bucket().map(str::to_string);
            g.pow_gate
                .check_session_token(&req.session_token, now_utc)?;

            // Fable S3 M6: Require a CONFIRMED active `SolToZph` swap in `g.active`
            // (NEVER an unconfirmed `pending` quote!) that does not already hold a sponsor lease.
            let (confirmed_identity, expected_terms_hex) = {
                let active = g.active.get(&req.swap_id_hex).ok_or_else(|| {
                    MakerError::http(
                        HttpErrorCode::NotFound,
                        "sponsorship requires a confirmed active swap",
                    )
                })?;
                if active.sidecar.direction != SwapDirection::SolToZph {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "sponsorship is only available for SolToZph swaps",
                    ));
                }
                if active.sidecar.session_token != req.session_token {
                    return Err(MakerError::http(
                        HttpErrorCode::PowInvalid,
                        "session_token does not match swap_id_hex",
                    ));
                }
                (
                    active.sidecar.identity.clone(),
                    active.sidecar.terms_hex.clone(),
                )
            };
            g.sponsor.prune_expired_leases(now_utc);
            if g.sponsor.has_active_lease(&req.swap_id_hex) {
                return Err(MakerError::http(
                    HttpErrorCode::Conflict,
                    "swap already has an active sponsor lease",
                ));
            }

            let _ =
                g.pow_gate
                    .verify_and_consume_origin(pow_sol, &request_hash, now_utc, origin)?;
            let ctx_provider = g.sponsor_ctx_provider.clone().ok_or_else(|| {
                MakerError::http(
                    HttpErrorCode::SponsorUnavailable,
                    "sponsorship chain context provider not configured",
                )
            })?;
            let submitter = Arc::clone(&g.sponsor_submitter);
            // SVC-D-01: bind per-requester accounting strictly to the confirmed swap's
            // canonical peer bucket / identity (not rotatable caller tokens).
            let requester_id = effective_cf_ip.unwrap_or(confirmed_identity);
            (ctx_provider, submitter, requester_id, expected_terms_hex)
        };

        let ctx = ctx_provider()?;
        let wire_req = SponsorRequest {
            requester_id,
            create_swap_wire: create_wire,
            fund_swap_wire: fund_wire,
            tip_tx_wire: tip_wire,
        };
        self.handle_sponsor_with_expected_swap(
            &wire_req,
            &ctx,
            submitter.as_ref(),
            now_utc,
            Some(&req.swap_id_hex),
            Some(&expected_terms_hex),
        )
    }

    pub fn prune_expired_sponsor_leases(&self, now_utc: i64) -> usize {
        self.lock_state().sponsor.prune_expired_leases(now_utc)
    }

    /// Runs one cooperative-slice background wallet sync via `CommonClient::sync_wallet`.
    pub fn cooperative_wallet_sync(&self, max_signatures_per_slice: Option<u32>) -> Result<u64> {
        let client = Arc::clone(&self.lock_state().client);
        let summary = client.sync_wallet(None, vec![0], max_signatures_per_slice)?;
        Ok(summary.records_applied)
    }

    /// Item 9 `15m` mempool watchdog check for an active swap.
    pub fn observe_mempool_stall(
        &self,
        swap_id_hex: &str,
        now_utc: i64,
        double_spend_seen: bool,
    ) -> Result<bool> {
        let mut g = self.lock_state();
        let (identity, payout) = g
            .active
            .get(swap_id_hex)
            .map(|s| (s.sidecar.identity.clone(), s.sidecar.payout_lamports))
            .ok_or_else(|| MakerError::http(HttpErrorCode::NotFound, "active swap not found"))?;
        Ok(g.risk
            .observe_mempool_lock(swap_id_hex, &identity, payout, now_utc, double_spend_seen))
    }

    /// Inspects `RetentionSchedule` for Alice auto-closes due at `now_utc`.
    pub fn due_retention_closes(&self, now_utc: i64) -> Vec<crate::retention::RetentionEntry> {
        self.lock_state().retention.due_for_alice_autoclose(now_utc)
    }

    pub fn retention_len(&self) -> usize {
        self.lock_state().retention.len()
    }

    pub fn swap_wal_paths(&self, swap_id_hex: &str) -> Option<(PathBuf, PathBuf)> {
        self.lock_state()
            .active
            .get(swap_id_hex)
            .map(|s| (s.wal_path.clone(), s.head_path.clone()))
    }

    /// The wire asset of an active swap (from its WAL-authenticated session)
    /// and its in-memory sidecar `terms_hex` (audit R1 `P1-06`).
    pub fn active_swap_wire_asset(&self, swap_id_hex: &str) -> Option<(Option<String>, String)> {
        let g = self.lock_state();
        let entry = g.active.get(swap_id_hex)?;
        Some((entry.wire_asset.clone(), entry.sidecar.terms_hex.clone()))
    }

    pub fn active_swap_oracle_memo(&self, swap_id_hex: &str) -> Option<(bool, Option<String>)> {
        let entry = self.lock_state().active.get(swap_id_hex).cloned()?;
        let sess = entry.session.lock().unwrap_or_else(|p| p.into_inner());
        Some((sess.include_oracle_memo(), sess.oracle_memo()))
    }
}

#[cfg(test)]
mod split_capture_tests {
    use parnote_ffi_common::{
        error::CommonResult,
        types::{
            CommonLockCheckRequest, CommonLockReceipt, CommonLockVerdict, CommonSplitAddress,
            CommonSweepReceipt, CommonSweepRequest,
        },
    };

    use super::*;

    /// Inner wallet that records which calls reached it.
    #[derive(Default)]
    struct Recorder(Mutex<Vec<String>>);

    impl HostWalletCallback for Recorder {
        fn get_chain_tip(&self) -> CommonResult<u64> {
            Ok(1)
        }
        fn is_chain_paused(&self) -> CommonResult<bool> {
            Ok(false)
        }
        fn get_receive_address(&self) -> CommonResult<String> {
            Ok("Z".into())
        }
        fn estimate_fee(&self, _: u64) -> CommonResult<u64> {
            Ok(1)
        }
        fn send_to_split_address(
            &self,
            _: CommonSplitAddress,
            _: String,
            _: u64,
        ) -> CommonResult<CommonLockReceipt> {
            self.0.lock().unwrap().push("send".into());
            Ok(CommonLockReceipt {
                tx_hash: "h".into(),
                fee: 1,
            })
        }
        fn check_lock_output(
            &self,
            req: CommonLockCheckRequest,
        ) -> CommonResult<CommonLockVerdict> {
            self.0
                .lock()
                .unwrap()
                .push(format!("check:{}", req.asset_type));
            Ok(CommonLockVerdict::NotFound)
        }
        fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
            self.0
                .lock()
                .unwrap()
                .push(format!("sweep:{}", req.asset_type));
            Ok(CommonSweepReceipt {
                tx_hashes: vec![],
                amount: 0,
                fee: 0,
                remaining_balance: Some(0),
            })
        }
    }

    fn split(addr: &str) -> CommonSplitAddress {
        CommonSplitAddress {
            prefix: 1,
            spend_hex: "00".repeat(32),
            view_hex: "00".repeat(32),
            address: addr.into(),
        }
    }

    fn lock_req(addr: &str, asset: &str) -> CommonLockCheckRequest {
        CommonLockCheckRequest {
            split: split(addr),
            view_key_hex: "00".repeat(32),
            asset_type: asset.into(),
            target_amount: 1,
            target_min_conf: 1,
            zeph_height_hint: 1,
            bound_tx_hash: None,
            bound_output_key: None,
        }
    }

    fn wrapper(
        inner: Arc<Recorder>,
        wire: Option<&str>,
        reg: Arc<SplitAssetRegistry>,
    ) -> SplitCaptureWallet {
        SplitCaptureWallet {
            inner,
            two_phase: None,
            captured: Arc::new(Mutex::new(None)),
            errors: Arc::new(Mutex::new(Vec::new())),
            wire_asset: wire.map(String::from),
            registry: reg,
            pin: None,
        }
    }

    /// Phase 3.5b `Neg-2` at the maker boundary: for each of the 4 swap assets,
    /// a lock check or sweep naming any of the 3 other assets never reaches
    /// the wallet, and the split is bound to the swap's own asset.
    #[test]
    fn neg2_split_capture_refuses_foreign_asset_and_binds_split() {
        let assets = ["ZPH", "ZSD", "ZRS", "ZYS"];
        let mut refused = 0;
        for swap in assets {
            let inner = Arc::new(Recorder::default());
            let reg = Arc::new(SplitAssetRegistry::new());
            let w = wrapper(Arc::clone(&inner), Some(swap), Arc::clone(&reg));
            for asked in assets {
                let r = w.check_lock_output(lock_req("ZEPHYRsplit", asked));
                let s = w.sweep_split_output(CommonSweepRequest {
                    split: split("ZEPHYRsplit"),
                    spend_key_hex: "00".repeat(32),
                    view_key_hex: "00".repeat(32),
                    asset_type: asked.into(),
                    restore_height: 1,
                    destination: "d".into(),
                });
                if asked == swap {
                    assert!(r.is_ok() && s.is_ok(), "{swap}");
                } else {
                    assert!(r.is_err() && s.is_err(), "{swap} <- {asked}");
                    refused += 1;
                }
            }
            assert_eq!(
                *inner.0.lock().unwrap(),
                vec![format!("check:{swap}"), format!("sweep:{swap}")]
            );
            assert_eq!(reg.get("ZEPHYRsplit").as_deref(), Some(swap));
            // Phase 3.5b audit R1 `P1-02`: a lock send must name the swap's
            // wire asset; any other asset is refused before the inner wallet.
            for asked in assets.iter().filter(|a| **a != swap) {
                assert!(
                    w.send_to_split_address(split("ZEPHYRsplit"), (*asked).into(), 5)
                        .is_err()
                );
            }
            w.send_to_split_address(split("ZEPHYRsplit"), swap.into(), 5)
                .unwrap();
            assert_eq!(reg.get("ZEPHYRsplit").as_deref(), Some(swap));
            assert_eq!(
                inner.0.lock().unwrap().last().map(String::as_str),
                Some("send")
            );
        }
        assert_eq!(refused, 12);
    }

    /// Terms that do not decode leave no binding (so the live worker refuses
    /// to send) and fail every lock check closed.
    #[test]
    fn undecodable_terms_never_bind_or_check() {
        assert_eq!(swap_wire_asset(""), None);
        assert_eq!(swap_wire_asset("zz"), None);
        let inner = Arc::new(Recorder::default());
        let reg = Arc::new(SplitAssetRegistry::new());
        let w = wrapper(Arc::clone(&inner), None, Arc::clone(&reg));
        assert!(w.check_lock_output(lock_req("ZEPHYRx", "ZPH")).is_err());
        assert!(
            w.send_to_split_address(split("ZEPHYRx"), "ZPH".into(), 5)
                .is_err()
        );
        assert!(reg.is_empty());
        assert!(
            inner.0.lock().unwrap().is_empty(),
            "no send reaches the wallet"
        );
    }
}
