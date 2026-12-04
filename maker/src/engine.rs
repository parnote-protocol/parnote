// SPDX-License-Identifier: AGPL-3.0-or-later
//! Headless maker coordinator built directly over audited `parnote-sdk-core`
//! and `parnote-ffi-common` components (`CommonClient`, `CommonSwapSession`,
//! `KeyAllocatorManager`, `CheckedTermsToken`, `SharedFfiClock`, `RouterActor`,
//! cooperative-slice tail sync).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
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
        MIN_REFUND_WINDOW, READY_DEADLINE_MIN_S, READY_DEADLINE_SECS_PER_CONF,
        SDK_CLAIM_WINDOW_FLOOR, SDK_T0_FLOOR, SDK_T0_FLOOR_MAKER_BOB,
    },
    escrow::{
        SwapTerms,
        ix::{self as eix, EscrowDeployment},
    },
    keys::{WalletRoot, address},
    platform::native::OsRng,
    solana::{
        build::{TxParams, unsigned},
        message::verify_strict,
        pubkey::Pubkey,
    },
    swap::oracle_memo::{OracleMemo, OracleMemoConfig},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    config::MakerConfig,
    error::{HttpErrorCode, MakerError, OperatorAlert, Result},
    jcs::{reject_floats, to_jcs_string},
    lease::SingleWriterLease,
    pow::{PowChallenge, PowGate, PowSolution},
    pricing::{
        ReferenceFeed, SignedQuoteEcho, SwapDirection, build_signed_announcement,
        build_signed_indicative_quote, check_quote_tolerance, price_swap, sign_quote,
        validate_reference_feed_update, verify_signed_quote,
    },
    retention::RetentionSchedule,
    risk::{GLOBAL_SIGUSR1_KILL_SWITCH, InventorySnapshot, RiskController},
    sponsor::{
        AtomicBundleSubmitter, Groth16ProofVerifier, SponsorChainContext, SponsorController,
        SponsorRequest, SponsorSubmission, UnavailableSponsorSubmitter,
    },
};

const COSIGN_AUTH_DOMAIN: &[u8] = b"parnote-cosign-auth-v1";
const MAX_COMPLETED_TOMBSTONES: usize = 4_096;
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
    /// Strict Ed25519 signature by counterparty's `alice_refund_auth`/`bob_claim_auth`
    /// over `b"parnote-cosign-auth-v1" || swap_id[32] || SHA256(message_bytes)`.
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
    target_tip: u64,
}

/// Per-swap active state guarded by its own session `Mutex` so blocking
/// `session.step(...)` network/wallet calls NEVER hold the global `MakerState`
/// mutex (`M2-P1-10`).
struct ActiveSwapEntry {
    session: Mutex<CommonSwapSession>,
    sidecar: SwapSidecar,
    wal_path: PathBuf,
    head_path: PathBuf,
    halted_for_rollback: AtomicBool,
    recovered_mode: AtomicBool,
    needs_manual_confirmation: AtomicBool,
}

#[derive(Clone, Debug)]
struct Sub60ClaimExposure {
    payout_lamports: u64,
    matures_at_utc: i64,
}

/// Builds the exact signing payload for `POST /swap/cosign` counterparty
/// authentication (`b"parnote-cosign-auth-v1" || swap_id[32] || SHA256(message_bytes)`).
pub fn cosign_auth_preimage(swap_id: &[u8; 32], message_bytes: &[u8]) -> Vec<u8> {
    let msg_hash: [u8; 32] = Sha256::digest(message_bytes).into();
    let mut out = Vec::with_capacity(COSIGN_AUTH_DOMAIN.len() + 32 + 32);
    out.extend_from_slice(COSIGN_AUTH_DOMAIN);
    out.extend_from_slice(swap_id);
    out.extend_from_slice(&msg_hash);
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
    pub feed: Option<ReferenceFeed>,
    pub inventory: InventorySnapshot,
    pub announcement_seq: u64,
    cached_announcement: Option<PersistedAnnouncement>,
    pending: BTreeMap<String, PendingNegotiation>,
    active: BTreeMap<String, Arc<ActiveSwapEntry>>,
    completed_tombstones: BTreeMap<String, CommonSwapOutcome>,
    recent_sub_60_claims: BTreeMap<String, Sub60ClaimExposure>,
    _data_lease: SingleWriterLease,
    _head_lease: SingleWriterLease,
}

/// Thread-safe handle to the headless maker daemon.
pub struct MakerDaemon {
    inner: Mutex<MakerState>,
    kill_switch: Arc<AtomicBool>,
}

impl MakerDaemon {
    #[allow(clippy::too_many_arguments)]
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

        let retention = RetentionSchedule::open(&cfg.data_dir.join("retention"))?;
        let maker_sk = root.maker_key();
        let solana_main_sk = root.solana_main_account();
        let maker_fee_payer = address(&solana_main_sk);
        let maker_pk_bytes = maker_sk.verifying_key().to_bytes();
        let pow_gate = PowGate::new(maker_pk_bytes, cfg.pow_bits, cfg.pow_challenge_ttl_s);
        let risk = RiskController::new(Arc::clone(&kill_switch));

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
        sponsor.enable_persistence(&cfg.data_dir.join("sponsor"))?;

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
            feed: None,
            inventory: InventorySnapshot::default(),
            announcement_seq,
            cached_announcement,
            pending: BTreeMap::new(),
            active: BTreeMap::new(),
            completed_tombstones: BTreeMap::new(),
            recent_sub_60_claims: BTreeMap::new(),
            _data_lease: data_lease,
            _head_lease: head_lease,
        };

        // M2-P1-02: Boot-time recovery of ALL non-terminal persisted swap sidecars
        // BEFORE binding HTTP or accepting any new swaps!
        Self::boot_recover_sidecars_locked(&mut state);

        Ok(MakerDaemon {
            inner: Mutex::new(state),
            kill_switch,
        })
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
            let _ = Self::resume_or_recover_sidecar_locked(state, sidecar);
        }
    }

    fn resume_or_recover_sidecar_locked(
        state: &mut MakerState,
        sidecar: SwapSidecar,
    ) -> Result<bool> {
        let swap_id_hex = sidecar.swap_id_hex.clone();
        let wal_path = state
            .cfg
            .data_dir
            .join("wals")
            .join(format!("{swap_id_hex}.wal"));
        let head_path = state.cfg.head_dir.join(format!("{swap_id_hex}.head"));
        let head_path_opt = if state.head_store.is_some() {
            None
        } else {
            Some(head_path.to_string_lossy().into_owned())
        };
        let params = CommonResumeSwapParams {
            swap_id_hex: swap_id_hex.clone(),
            target_destination: state.target_destination.clone(),
            settle_destination: state.settle_destination.clone(),
            t0_profile: sidecar.common_t0_profile(),
            wal_path: wal_path.to_string_lossy().into_owned(),
            head_path: head_path_opt.clone(),
            settle_shielded: false,
            forbid_main_account_linkage: Some(false),
        };
        match state.client.resume_swap_session(
            params,
            state.head_store.clone(),
            state.fee_payer_cb.clone(),
        ) {
            Ok(session) => {
                state.active.insert(
                    swap_id_hex,
                    Arc::new(ActiveSwapEntry {
                        session: Mutex::new(session),
                        sidecar,
                        wal_path,
                        head_path,
                        halted_for_rollback: AtomicBool::new(false),
                        recovered_mode: AtomicBool::new(false),
                        needs_manual_confirmation: AtomicBool::new(false),
                    }),
                );
                Ok(false)
            }
            Err(CommonError::Wal { message }) => {
                // M2-P1-04: Typed CommonError::Wal rollback detection -> emit
                // CRITICAL WalRollback AND attempt CommonClient::recover_swap_session
                // keeping the swap in `active` in recovered-party mode!
                state.risk.push_alert(OperatorAlert::WalRollback {
                    swap_id_hex: swap_id_hex.clone(),
                    reason: message.clone(),
                });
                let recovered_wal = state
                    .cfg
                    .data_dir
                    .join("wals")
                    .join(format!("{swap_id_hex}.recovered.wal"));
                let recovered_head = state
                    .cfg
                    .head_dir
                    .join(format!("{swap_id_hex}.recovered.head"));
                let scan_gap = sidecar.key_index.saturating_add(1).max(1);
                if let Ok(found_list) = state
                    .client
                    .scan_seed_only_recovery(state.target_destination.clone(), Some(scan_gap))
                    && let Some(found) = found_list.into_iter().find(|f| {
                        f.state_address == sidecar.state_pda && f.role == sidecar.common_role()
                    })
                {
                    let rec_params = CommonRecoverSwapParams {
                        found,
                        candidate_amounts: vec![sidecar.target_amount],
                        max_conf: sidecar.target_min_conf.max(200),
                        t0_profile: sidecar.common_t0_profile(),
                        target_destination: state.target_destination.clone(),
                        settle_destination: state.settle_destination.clone(),
                        wal_path: Some(recovered_wal.to_string_lossy().into_owned()),
                        head_path: Some(recovered_head.to_string_lossy().into_owned()),
                        settle_shielded: false,
                        forbid_main_account_linkage: Some(false),
                    };
                    if let Ok(rec_sess) = state.client.recover_swap_session(
                        rec_params,
                        None,
                        None,
                        None,
                        state.fee_payer_cb.clone(),
                    ) {
                        state.active.insert(
                            swap_id_hex.clone(),
                            Arc::new(ActiveSwapEntry {
                                session: Mutex::new(rec_sess),
                                sidecar,
                                wal_path: recovered_wal,
                                head_path: recovered_head,
                                halted_for_rollback: AtomicBool::new(false),
                                recovered_mode: AtomicBool::new(true),
                                needs_manual_confirmation: AtomicBool::new(false),
                            }),
                        );
                    }
                }
                Err(MakerError::WalRollback {
                    swap_id_hex,
                    reason: message,
                })
            }
            Err(e) => Err(MakerError::from(e)),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, MakerState> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn kill_switch_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.kill_switch)
    }

    /// Returns `true` iff new quotes/inits/confirms are paused by kill switch
    /// (including `SIGUSR1`), chain pause, or dual-daemon divergence.
    pub fn is_paused(&self) -> bool {
        if self.kill_switch.load(Ordering::SeqCst)
            || GLOBAL_SIGUSR1_KILL_SWITCH.load(Ordering::SeqCst)
        {
            return true;
        }
        let g = self.lock_state();
        g.risk.is_kill_switched() || g.risk.chain_paused || g.risk.dual_daemon_diverged
    }

    pub fn trust_cloudflare_headers(&self) -> bool {
        self.lock_state().cfg.trust_cloudflare_headers
    }

    pub fn engage_kill_switch(&self, reason: &str) {
        self.kill_switch.store(true, Ordering::SeqCst);
        let mut g = self.lock_state();
        g.risk.engage_kill_switch(reason);
    }

    pub fn set_sponsor_verifier(&self, verifier: Arc<dyn Groth16ProofVerifier>) {
        self.lock_state().sponsor.set_verifier(verifier);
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

    /// Updates reference price feed with strict bounds and single-sample jump
    /// sanity checks (`M2-P2-09`).
    pub fn update_reference_feed(&self, mid_price_e8: u64, updated_at_utc: i64) -> Result<()> {
        let mut g = self.lock_state();
        let validated =
            validate_reference_feed_update(&g.cfg, g.feed, mid_price_e8, updated_at_utc)?;
        g.feed = Some(validated);
        Ok(())
    }

    pub fn update_inventory(&self, sol_available_lamports: u64, zph_available_atomic: u64) {
        let mut g = self.lock_state();
        g.inventory.sol_available_lamports = sol_available_lamports;
        g.inventory.zph_available_atomic = zph_available_atomic;
    }

    pub fn set_chain_paused(&self, paused: bool) {
        self.lock_state().risk.set_chain_paused(paused);
    }

    pub fn record_dual_daemon_divergence(&self, reason: &str) {
        self.lock_state().risk.record_dual_daemon_divergence(reason);
    }

    pub fn alerts(&self) -> Vec<OperatorAlert> {
        self.lock_state().risk.alerts.clone()
    }

    pub fn drain_alerts(&self) -> Vec<OperatorAlert> {
        self.lock_state().risk.drain_alerts()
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

    pub fn status_snapshot(&self, now_utc: i64) -> Value {
        let mut g = self.lock_state();
        let inv = Self::compute_live_inventory_locked(&mut g, now_utc, None);
        json!({
            "paused": g.risk.is_kill_switched() || g.risk.chain_paused || g.risk.dual_daemon_diverged,
            "kill_switched": g.risk.is_kill_switched(),
            "chain_paused": g.risk.chain_paused,
            "dual_daemon_diverged": g.risk.dual_daemon_diverged,
            "active_swaps": g.active.len(),
            "pending_swaps": g.pending.len(),
            "open_swaps_reserved": inv.open_swaps,
            "locked_sol_zph_to_sol_lamports": inv.locked_sol_zph_to_sol_lamports.to_string(),
            "sub_60_conf_exposure_lamports": inv.sub_60_conf_exposure_lamports.to_string(),
            "fee_reserve_healthy": g.risk.live_fee_reserve_healthy(&g.cfg, &inv),
            "announcement_seq": g.announcement_seq,
            "alerts_count": g.risk.alerts.len(),
        })
    }

    /// Computes live inventory snapshot across deduplicated active + pending swaps
    /// + recent `< 60`-conf ZphToSol claims (`M2-P1-06`, `M2-P2-02`).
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
        let mut sub_60_exp: u64 = 0;

        for (id, entry) in &g.active {
            counted_ids.insert(id.clone());
            open_swaps = open_swaps.saturating_add(1);
            if entry.sidecar.direction == SwapDirection::ZphToSol {
                locked_sol = locked_sol.saturating_add(entry.sidecar.payout_lamports);
                if entry.sidecar.target_min_conf < 60 {
                    sub_60_exp = sub_60_exp.saturating_add(entry.sidecar.payout_lamports);
                }
            }
        }
        for (id, pend) in &g.pending {
            if exclude_pending_id == Some(id.as_str()) || counted_ids.contains(id) {
                continue;
            }
            counted_ids.insert(id.clone());
            open_swaps = open_swaps.saturating_add(1);
            if pend.direction == SwapDirection::ZphToSol {
                locked_sol = locked_sol.saturating_add(pend.payout_lamports);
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
            zph_available_atomic: g.inventory.zph_available_atomic,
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
        let content_sig = json!({
            "announced_endpoints": g.cfg.announced_endpoints,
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
            && now_utc.saturating_add(300) < cached.expires_at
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

    /// `GET /quote/indicative`: `SOL/ZPH` ONLY, signed integer-scaled JSON.
    pub fn handle_indicative_quote(&self, asset: Option<&str>, now_utc: i64) -> Result<Value> {
        if let Some(a) = asset
            && a != "zephyr:ZPH"
        {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "GET /quote/indicative supports SOL/ZPH (zephyr:ZPH) only",
            ));
        }
        let g = self.lock_state();
        if g.risk.is_kill_switched() || g.risk.chain_paused || g.risk.dual_daemon_diverged {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "maker quotes paused",
            ));
        }
        build_signed_indicative_quote(&g.cfg, &g.maker_sk, g.feed, now_utc)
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
        let direction = SwapDirection::parse(direction_str)?;
        let mut g = self.lock_state();
        if g.risk.is_kill_switched() || g.risk.chain_paused || g.risk.dual_daemon_diverged {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "maker quotes paused",
            ));
        }
        let snapped = price_swap(
            &g.cfg,
            g.feed,
            now_utc,
            asset,
            direction,
            payout_amount,
            target_amount,
        )?;
        let min_conf = g.cfg.confirmations_for(snapped.payout_amount);
        let t0_offset = match direction {
            SwapDirection::SolToZph => SDK_T0_FLOOR_MAKER_BOB,
            SwapDirection::ZphToSol => SDK_T0_FLOOR,
        };
        let ready_span = (min_conf as i64 * READY_DEADLINE_SECS_PER_CONF).max(READY_DEADLINE_MIN_S);
        let cw = SDK_CLAIM_WINDOW_FLOOR;
        let t2_offset = t0_offset + ready_span + cw as i64 + MIN_REFUND_WINDOW;

        let challenge = g.pow_gate.issue_challenge(now_utc, &mut OsRng);
        let quote_id = challenge.nonce_hex.clone();
        let signed_quote = sign_quote(
            &g.cfg,
            &g.maker_sk,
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
            maker_key: bs58::encode(g.maker_sk.verifying_key().to_bytes()).into_string(),
            escrow_program_id: g.cfg.escrow_program_id.clone(),
            deployer_fee_bps: g.cfg.deployer_fee_bps,
            deployer_fee_lamports: snapped.deployer_fee_lamports.to_string(),
            bid_e8: snapped.bid_e8.to_string(),
            ask_e8: snapped.ask_e8.to_string(),
            price_e8: snapped.price_e8.to_string(),
            payout_amount: snapped.payout_amount.to_string(),
            target_amount: snapped.target_amount.to_string(),
            claim_stipend_lamports: g.cfg.claim_stipend_lamports.to_string(),
            target_min_conf: min_conf,
            t0_offset_s: t0_offset,
            claim_window_s: cw,
            t2_offset_s: t2_offset,
            expires_at: challenge.expires_at,
            include_oracle_memo_default: g.cfg.include_oracle_memo,
            pow_challenge: challenge,
            signed_quote,
        })
    }

    /// `POST /swap/init?probe=1`: zero-allocation dry-run probe!
    pub fn handle_init_probe(&self) -> Result<ProbeResponse> {
        let g = self.lock_state();
        if g.risk.is_kill_switched() || g.risk.chain_paused || g.risk.dual_daemon_diverged {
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
        reject_floats(raw_body)?;
        let req: SwapInitRequest = serde_json::from_value(raw_body.clone()).map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("invalid swap/init JSON: {e}"),
            )
        })?;

        let direction = SwapDirection::parse(&req.direction)?;
        if req.asset != "zephyr:ZPH" {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "only zephyr:ZPH is supported",
            ));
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

        let effective_cf_ip = if g.cfg.trust_cloudflare_headers {
            cf_connecting_ip_https
        } else {
            None
        };

        // 1. Verify & consume single-use PoW challenge BEFORE allocating any key index!
        let session_token =
            g.pow_gate
                .verify_and_consume(pow_sol, &request_hash, now_utc, effective_cf_ip)?;

        // 2. Enforce max_pending_negotiations < gap_limit
        if g.pending.len() >= g.cfg.max_pending_negotiations as usize {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                format!(
                    "max_pending_negotiations ({}) reached",
                    g.cfg.max_pending_negotiations
                ),
            ));
        }

        // 3. Enforce min/max payout, optional signed quote, and one-sided tolerance (`M2-P1-07`)
        if payout_amount < g.cfg.min_payout_lamports || payout_amount > g.cfg.max_payout_lamports {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "payout_amount out of bounds",
            ));
        }
        let maker_pk = Pubkey(g.maker_sk.verifying_key().to_bytes());
        let signed_quote_verified = if let Some(ref echo) = req.signed_quote {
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
        let (bid_e8, ask_e8) = check_quote_tolerance(
            &g.cfg,
            g.feed,
            now_utc,
            direction,
            payout_amount,
            target_amount,
            signed_quote_verified,
        )?;

        // 4. Refresh live inventory across pending + active + recent sub-60-conf claims
        let inv = Self::compute_live_inventory_locked(&mut g, now_utc, None);
        let identity = effective_cf_ip
            .unwrap_or(&req.taker_auth_pubkey)
            .to_string();
        let state = &mut *g;
        state.risk.check_new_swap(
            &state.cfg,
            &inv,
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
        // M2-P2-07: t0 = clocks.now_hi + floor + negotiation_ttl_s + 120
        let t0 = clock_hi
            .saturating_add(floor)
            .saturating_add(g.cfg.negotiation_ttl_s)
            .saturating_add(120);
        let ready_span =
            (min_conf as i64 * READY_DEADLINE_SECS_PER_CONF).max(READY_DEADLINE_MIN_S) + 60;
        let t_ready_deadline = t0.saturating_add(ready_span);
        let claim_window = SDK_CLAIM_WINDOW_FLOOR;
        let t2 = t_ready_deadline
            .saturating_add(claim_window as i64)
            .saturating_add(MIN_REFUND_WINDOW)
            .saturating_add(60);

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

        let hint = req.zeph_height_hint.unwrap_or(target_tip);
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
            let m = OracleMemo::new("ZPH", addrs.state, bid_e8, ask_e8)?;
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
                target_tip,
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
    pub fn handle_swap_confirm(&self, req: SwapConfirmRequest, now_utc: i64) -> Result<()> {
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
            state.risk.check_new_swap(
                &state.cfg,
                &inv,
                pending.direction,
                pending.payout_lamports,
                pending.target_amount,
                &pending.identity,
                now_utc,
            )?;
            let _ = check_quote_tolerance(
                &state.cfg,
                state.feed,
                now_utc,
                pending.direction,
                pending.payout_lamports,
                pending.target_amount,
                pending.signed_quote_verified,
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
            pending.target_tip,
        ) {
            Ok(tok) => tok,
            Err(e) => {
                let _ = g
                    .client
                    .mark_swap_key_abandoned(pending.maker_role, pending.key_index);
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

        g.risk.record_swap_accepted(
            pending.direction,
            pending.payout_lamports,
            &pending.identity,
            now_utc,
        );
        g.active.insert(
            pending.swap_id_hex.clone(),
            Arc::new(ActiveSwapEntry {
                session: Mutex::new(session),
                sidecar,
                wal_path,
                head_path,
                halted_for_rollback: AtomicBool::new(false),
                recovered_mode: AtomicBool::new(false),
                needs_manual_confirmation: AtomicBool::new(false),
            }),
        );
        Ok(())
    }

    /// Resumes an active swap from disk WAL + separated head store/path after a
    /// crash or restart (`NEW-1`, `MK-01`, `MK-02`, `MK-04`, `M2-P1-04`).
    ///
    /// On typed `CommonError::Wal` rollback detection, emits `CRITICAL WalRollback`
    /// and attempts `CommonClient::recover_swap_session` keeping the swap in
    /// `active` in recovered-party mode so `refund`/`claim` retry/sweep continue.
    #[allow(clippy::too_many_arguments)]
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
        });
        Self::resume_or_recover_sidecar_locked(&mut g, sidecar).map(|_| ())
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
            // Continuous fee-reserve telemetry check (`M2-P2-11`).
            let inv = Self::compute_live_inventory_locked(&mut g, now_utc, None);
            if !g.risk.live_fee_reserve_healthy(&g.cfg, &inv) && !g.risk.is_kill_switched() {
                g.risk.engage_kill_switch(
                    "live SOL balance fell below required open-swap fee reserve",
                );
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
            g.active
                .get(swap_id_hex)
                .cloned()
                .ok_or_else(|| MakerError::http(HttpErrorCode::NotFound, "active swap not found"))?
        };
        if entry.halted_for_rollback.load(Ordering::SeqCst) {
            return Err(MakerError::WalRollback {
                swap_id_hex: swap_id_hex.into(),
                reason: "automatic signing halted due to WAL rollback".into(),
            });
        }

        // 2. Run blocking RPC + wallet step strictly under the PER-SWAP mutex!
        let step_res = {
            let sess = entry.session.lock().unwrap_or_else(|p| p.into_inner());
            sess.step(wallet, two_phase)
        };

        // 3. Process result & typed errors under global mutex briefly.
        let res = match step_res {
            Ok(r) => r,
            Err(CommonError::Wal { message }) => {
                // M2-P1-04: Typed WAL / fsync error during step() -> engage kill
                // switch immediately, emit CRITICAL FsyncFailure, and reopen from
                // disk WAL so a poisoned handle never stalls an open swap!
                let mut g = self.lock_state();
                g.risk.engage_kill_switch(format!(
                    "fatal WAL/fsync failure on swap {swap_id_hex}: {message}"
                ));
                g.risk.push_alert(OperatorAlert::FsyncFailure {
                    swap_id_hex: swap_id_hex.into(),
                    reason: message.clone(),
                });
                let sidecar = entry.sidecar.clone();
                g.active.remove(swap_id_hex);
                drop(entry);
                let _ = Self::resume_or_recover_sidecar_locked(&mut g, sidecar);
                return Err(MakerError::Io(format!("wal/fsync failure: {message}")));
            }
            Err(e) => return Err(MakerError::from(e)),
        };

        let mut g = self.lock_state();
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
            // M2-P1-06: Remove completed swap from `active` immediately + bounded tombstone.
            let state_pda = {
                let sess = entry.session.lock().unwrap_or_else(|p| p.into_inner());
                sess.state_address()
            };
            g.active.remove(swap_id_hex);
            if g.completed_tombstones.len() >= MAX_COMPLETED_TOMBSTONES
                && let Some(first) = g.completed_tombstones.keys().next().cloned()
            {
                g.completed_tombstones.remove(&first);
            }
            g.completed_tombstones
                .insert(swap_id_hex.to_string(), outcome);

            let mut term_sidecar = entry.sidecar.clone();
            term_sidecar.terminal = true;
            let _ = Self::persist_sidecar(&g.cfg.data_dir, &term_sidecar);

            // Record retention ONCE ONLY for settled on-chain states (NEVER NeverOpened/BobNeverLocked/Renegotiate!).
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
                let _ = g.retention.record_settled_full(
                    swap_id_hex.to_string(),
                    state_pda,
                    maker_is_alice,
                    entry.sidecar.key_index,
                    entry.sidecar.alice_refund_auth.clone(),
                    entry.sidecar.bob_claim_auth.clone(),
                    now_utc,
                )?;
            }

            // M2-P2-05: Charge griefing strike on NeverOpened!
            if outcome == CommonSwapOutcome::NeverOpened {
                g.risk.charge_griefing(&entry.sidecar.identity, 1, now_utc);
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
        }
        Ok(res)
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
                let mut g = self.lock_state();
                let _ = g.retention.mark_closed(&entry.swap_id_hex);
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

    /// Authenticated HTTP `POST /swap/cosign` handler requiring session token AND
    /// strict Ed25519 counterparty auth signature (`M2-P2-01`).
    pub fn handle_cosign_http(
        &self,
        req: HttpCosignRequest,
        now_utc: i64,
    ) -> Result<CommonCosignResult> {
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
        let preimage = cosign_auth_preimage(&swap_id, &message_bytes);
        if !verify_strict(&counterparty_auth, &preimage, &sig_bytes) {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "counterparty auth signature verification failed",
            ));
        }
        self.handle_cosign(
            &req.swap_id_hex,
            &req.kind,
            CommonCosignRequest {
                message_bytes,
                max_fee_lamports: req.max_fee_lamports,
                conflicting_self_spend_confirmations: req.conflicting_self_spend_confirmations,
            },
        )
    }

    /// Executes `NEW-3` wire-decoded + cryptographic Groth16 atomic sponsorship.
    pub fn handle_sponsor(
        &self,
        req: &SponsorRequest,
        ctx: &SponsorChainContext,
        submitter: &dyn AtomicBundleSubmitter,
        now_utc: i64,
    ) -> Result<SponsorSubmission> {
        let mut g = self.lock_state();
        if g.risk.is_kill_switched() {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "maker kill switch active",
            ));
        }
        g.sponsor.verify_and_submit(req, ctx, submitter, now_utc)
    }

    /// HTTP `POST /swap/sponsor` handler gated by PoW + session token (`M2-P2-01`).
    pub fn handle_sponsor_http(
        &self,
        raw_body: &Value,
        now_utc: i64,
        cf_connecting_ip_https: Option<&str>,
    ) -> Result<SponsorSubmission> {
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

        let mut g = self.lock_state();
        if g.risk.is_kill_switched() {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "maker kill switch active",
            ));
        }
        let effective_cf_ip = if g.cfg.trust_cloudflare_headers {
            cf_connecting_ip_https
        } else {
            None
        };
        g.pow_gate
            .check_session_token(&req.session_token, now_utc)?;
        let _ = g
            .pow_gate
            .verify_and_consume(pow_sol, &request_hash, now_utc, effective_cf_ip)?;
        let ctx_provider = g.sponsor_ctx_provider.clone().ok_or_else(|| {
            MakerError::http(
                HttpErrorCode::SponsorUnavailable,
                "sponsorship chain context provider not configured",
            )
        })?;
        let submitter = Arc::clone(&g.sponsor_submitter);
        let requester_id = effective_cf_ip.unwrap_or(&req.session_token).to_string();
        drop(g);

        let ctx = ctx_provider()?;
        let wire_req = SponsorRequest {
            requester_id,
            create_swap_wire: create_wire,
            fund_swap_wire: fund_wire,
            tip_tx_wire: tip_wire,
        };
        self.handle_sponsor(&wire_req, &ctx, submitter.as_ref(), now_utc)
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

    pub fn active_swap_oracle_memo(&self, swap_id_hex: &str) -> Option<(bool, Option<String>)> {
        let entry = self.lock_state().active.get(swap_id_hex).cloned()?;
        let sess = entry.session.lock().unwrap_or_else(|p| p.into_inner());
        Some((sess.include_oracle_memo(), sess.oracle_memo()))
    }
}
