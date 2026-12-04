// SPDX-License-Identifier: AGPL-3.0-or-later
//! Headless maker coordinator built directly over audited `parnote-sdk-core`
//! and `parnote-ffi-common` components (`CommonClient`, `CommonSwapSession`,
//! `KeyAllocatorManager`, `CheckedTermsToken`, `SharedFfiClock`, `RouterActor`,
//! cooperative-slice tail sync).

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, atomic::AtomicBool},
};

use ed25519_dalek::SigningKey;
use parnote_ffi_common::{
    callbacks::{
        HostFeePayerCallback, HostWalHeadStore, HostWalletCallback, HostWalletTwoPhaseCallback,
    },
    client::CommonClient,
    session::CommonSwapSession,
    types::{
        CommonCosignRequest, CommonCosignResult, CommonCreateSwapParams, CommonOpeningKind,
        CommonPartyOffer, CommonPartyPoks, CommonResumeSwapParams, CommonRole, CommonStepResult,
        CommonSwapAction, CommonSwapTerms, CommonT0Profile,
    },
};
use parnote_sdk_core::{
    consts::{
        MIN_REFUND_WINDOW, READY_DEADLINE_MIN_S, READY_DEADLINE_SECS_PER_CONF,
        SDK_CLAIM_WINDOW_FLOOR, SDK_T0_FLOOR, SDK_T0_FLOOR_MAKER_BOB,
    },
    escrow::{SwapTerms, ix::EscrowDeployment},
    keys::WalletRoot,
    platform::native::OsRng,
    solana::pubkey::Pubkey,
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
        ReferenceFeed, SwapDirection, build_signed_announcement, build_signed_indicative_quote,
        check_quote_tolerance, price_swap,
    },
    retention::RetentionSchedule,
    risk::{InventorySnapshot, RiskController},
    sponsor::{
        AtomicBundleSubmitter, SponsorChainContext, SponsorController, SponsorRequest,
        SponsorSubmission,
    },
};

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
pub struct ProbeResponse {
    pub probe: bool,
    pub status: String,
    pub maker_key: String,
    pub escrow_program_id: String,
    pub deployer_fee_bps: u16,
    pub include_oracle_memo_default: bool,
}

#[derive(Clone, Debug)]
struct PendingNegotiation {
    swap_id_hex: String,
    maker_role: CommonRole,
    key_index: u32,
    t0_profile: CommonT0Profile,
    opening: Option<CommonOpeningKind>,
    terms: CommonSwapTerms,
    include_oracle_memo: bool,
    oracle_memo: Option<String>,
    direction: SwapDirection,
    payout_lamports: u64,
    session_token: String,
    identity: String,
    expires_at_utc: i64,
    target_tip: u64,
}

struct ActiveSwap {
    session: CommonSwapSession,
    direction: SwapDirection,
    payout_lamports: u64,
    identity: String,
    wal_path: PathBuf,
    head_path: PathBuf,
    halted_for_rollback: bool,
    needs_manual_confirmation: bool,
}

/// Core headless maker state guarded behind a `Mutex` inside [`MakerDaemon`].
pub struct MakerState {
    pub cfg: MakerConfig,
    pub client: Arc<CommonClient>,
    pub maker_sk: SigningKey,
    pub target_destination: String,
    pub settle_destination: String,
    pub head_store: Option<Arc<dyn HostWalHeadStore>>,
    pub fee_payer_cb: Option<Arc<dyn HostFeePayerCallback>>,
    pub pow_gate: PowGate,
    pub risk: RiskController,
    pub retention: RetentionSchedule,
    pub sponsor: SponsorController,
    pub feed: Option<ReferenceFeed>,
    pub inventory: InventorySnapshot,
    pub announcement_seq: u64,
    pending: BTreeMap<String, PendingNegotiation>,
    active: BTreeMap<String, ActiveSwap>,
    _lease: SingleWriterLease,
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
        let lease = SingleWriterLease::acquire(&cfg.data_dir)?;
        std::fs::create_dir_all(cfg.data_dir.join("wals"))
            .map_err(|e| MakerError::Io(format!("create wals dir: {e}")))?;
        std::fs::create_dir_all(&cfg.head_dir)
            .map_err(|e| MakerError::Io(format!("create head dir: {e}")))?;
        let retention = RetentionSchedule::open(&cfg.data_dir.join("retention"))?;

        let maker_sk = root.maker_key();
        let maker_pk_bytes = maker_sk.verifying_key().to_bytes();
        let pow_gate = PowGate::new(maker_pk_bytes, cfg.pow_bits, cfg.pow_challenge_ttl_s);
        let risk = RiskController::new(Arc::clone(&kill_switch));

        let escrow_prog = Pubkey::from_base58(&cfg.escrow_program_id)?;
        let fee_rec = if cfg.deployer_fee_bps == 0 {
            parnote_sdk_core::solana::pubkey::well_known::SYSTEM_PROGRAM
        } else {
            Pubkey::from_base58(&settle_destination)?
        };
        let deployment = EscrowDeployment::new(escrow_prog, cfg.deployer_fee_bps, fee_rec)?;
        let self_fee_recipient = Pubkey::from_base58(&settle_destination)?;
        let sponsor = SponsorController::new(
            self_fee_recipient,
            deployment,
            cfg.sponsor_max_global_rent_lamports,
            cfg.sponsor_max_per_requester_rent_lamports,
        );

        let state = MakerState {
            cfg,
            client,
            maker_sk,
            target_destination,
            settle_destination,
            head_store,
            fee_payer_cb,
            pow_gate,
            risk,
            retention,
            sponsor,
            feed: None,
            inventory: InventorySnapshot::default(),
            announcement_seq: 1,
            pending: BTreeMap::new(),
            active: BTreeMap::new(),
            _lease: lease,
        };
        Ok(MakerDaemon {
            inner: Mutex::new(state),
            kill_switch,
        })
    }

    pub fn kill_switch_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.kill_switch)
    }

    pub fn engage_kill_switch(&self, reason: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.risk.engage_kill_switch(reason);
        } else {
            self.kill_switch
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    pub fn update_reference_feed(&self, mid_price_e8: u64, updated_at_utc: i64) {
        if let Ok(mut g) = self.inner.lock() {
            g.feed = Some(ReferenceFeed {
                mid_price_e8,
                updated_at_utc,
            });
        }
    }

    pub fn update_inventory(&self, sol_available_lamports: u64, zph_available_atomic: u64) {
        if let Ok(mut g) = self.inner.lock() {
            g.inventory.sol_available_lamports = sol_available_lamports;
            g.inventory.zph_available_atomic = zph_available_atomic;
        }
    }

    pub fn set_chain_paused(&self, paused: bool) {
        if let Ok(mut g) = self.inner.lock() {
            g.risk.set_chain_paused(paused);
        }
    }

    pub fn record_dual_daemon_divergence(&self, reason: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.risk.record_dual_daemon_divergence(reason);
        }
    }

    pub fn alerts(&self) -> Vec<OperatorAlert> {
        self.inner
            .lock()
            .map(|g| g.risk.alerts.clone())
            .unwrap_or_default()
    }

    pub fn pending_count(&self) -> usize {
        self.inner.lock().map(|g| g.pending.len()).unwrap_or(0)
    }

    pub fn active_count(&self) -> usize {
        self.inner.lock().map(|g| g.active.len()).unwrap_or(0)
    }

    pub fn maker_pubkey_b58(&self) -> String {
        let g = self.inner.lock().unwrap();
        bs58::encode(g.maker_sk.verifying_key().to_bytes()).into_string()
    }

    /// `GET /announcement`: returns JSON wrapper + canonical `MakerAnnouncementV1` bytes.
    pub fn handle_announcement(&self, now_utc: i64) -> Result<(Value, Vec<u8>)> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
        let seq = g.announcement_seq;
        g.announcement_seq = g.announcement_seq.saturating_add(1);
        let (ann, wire) = build_signed_announcement(&g.cfg, &g.maker_sk, seq, now_utc, 3_600)?;
        let body = json!({
            "announcement_hex": hex::encode(&wire),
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
        let g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
        if g.risk.is_kill_switched() || g.risk.chain_paused || g.risk.dual_daemon_diverged {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "maker quotes paused",
            ));
        }
        build_signed_indicative_quote(&g.cfg, &g.maker_sk, g.feed, now_utc)
    }

    /// `GET /quote`: stateless quote + single-use PoW challenge (zero key allocation).
    pub fn handle_quote(
        &self,
        direction_str: &str,
        asset: &str,
        payout_amount: Option<u64>,
        target_amount: Option<u64>,
        now_utc: i64,
    ) -> Result<QuoteResponse> {
        let direction = SwapDirection::parse(direction_str)?;
        let mut g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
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
        })
    }

    /// `POST /swap/init?probe=1`: zero-allocation dry-run probe!
    pub fn handle_init_probe(&self) -> Result<ProbeResponse> {
        let g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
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
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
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

    /// `POST /swap/init`: verifies PoW challenge (single-use), risk caps,
    /// quote tolerance, `max_pending_negotiations < gap_limit`, bilateral
    /// `ADR-005` memo opt-in, reserves a swap key index, and returns terms +
    /// maker PoKs.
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

        // Compute canonical request_hash over body WITHOUT `pow.solution_hex` (bound to PoW challenge)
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

        let mut g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
        Self::recycle_expired_locked(&mut g, now_utc);

        // 1. Verify & consume single-use PoW challenge BEFORE allocating any key index!
        let session_token = g.pow_gate.verify_and_consume(
            pow_sol,
            &request_hash,
            now_utc,
            cf_connecting_ip_https,
        )?;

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

        // 3. Enforce min/max payout and quote tolerance (`503 PRICE_STALE` if stale or drifted)
        if payout_amount < g.cfg.min_payout_lamports || payout_amount > g.cfg.max_payout_lamports {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "payout_amount out of bounds",
            ));
        }
        let (bid_e8, ask_e8) = check_quote_tolerance(
            &g.cfg,
            g.feed,
            now_utc,
            direction,
            payout_amount,
            target_amount,
        )?;

        // 4. Refresh live inventory open-swap stats and run risk/kill-switch/exposure checks
        g.inventory.open_swaps = g.active.len() as u32;
        g.inventory.locked_sol_zph_to_sol_lamports = g
            .active
            .values()
            .filter(|s| s.direction == SwapDirection::ZphToSol)
            .fold(0u64, |acc, s| acc.saturating_add(s.payout_lamports))
            .saturating_add(g.risk.mempool_watched_locked_sol());
        let identity = cf_connecting_ip_https
            .unwrap_or(&req.taker_auth_pubkey)
            .to_string();
        let state = &mut *g;
        state.risk.check_new_swap(
            &state.cfg,
            &state.inventory,
            direction,
            payout_amount,
            target_amount,
            &identity,
            now_utc,
        )?;

        // 5. Determine maker role, profile, conformant timelock floors (NEVER fix up non-conformant terms)
        let (maker_role, t0_profile, opening) = match direction {
            SwapDirection::SolToZph => {
                (CommonRole::Bob, CommonT0Profile::MakerBobForSolTaker, None)
            }
            SwapDirection::ZphToSol => {
                let op = match req.opening.as_deref() {
                    Some("create_swap") => Some(CommonOpeningKind::CreateSwapShielded),
                    _ => Some(CommonOpeningKind::OpenSwapPublic),
                };
                (CommonRole::Alice, CommonT0Profile::Standard, op)
            }
        };

        let min_conf = g.cfg.confirmations_for(payout_amount);
        let t0_offset = match maker_role {
            CommonRole::Bob => SDK_T0_FLOOR_MAKER_BOB + 60,
            CommonRole::Alice => SDK_T0_FLOOR + 60,
        };
        let t0 = now_utc.saturating_add(t0_offset);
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
                include_oracle_memo: memo_cfg.include_oracle_memo,
                oracle_memo: memo_cfg.memo.clone(),
                direction,
                payout_lamports: payout_amount,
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

    /// `POST /swap/confirm`: verifies taker PoKs via `CommonClient::check_agreed_terms`
    /// (minting `CommonCheckedTermsToken`), creates durable WAL + head, and
    /// promotes the swap into active automation.
    pub fn handle_swap_confirm(&self, req: SwapConfirmRequest, now_utc: i64) -> Result<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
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
            ActiveSwap {
                session,
                direction: pending.direction,
                payout_lamports: pending.payout_lamports,
                identity: pending.identity,
                wal_path,
                head_path,
                halted_for_rollback: false,
                needs_manual_confirmation: false,
            },
        );
        Ok(())
    }

    /// Resumes an active swap from disk WAL + separated head store/path after a
    /// crash or restart (`NEW-1`, `MK-01`, `MK-02`, `MK-04`).
    ///
    /// On `Wal` rollback detection (`WalHeadStore` / `.head` mismatch),
    /// immediately halts automatic signing for the affected swap and emits
    /// `OperatorAlert::WalRollback` (`CRITICAL wal_rollback`).
    #[allow(clippy::too_many_arguments)]
    pub fn resume_swap_from_wal(
        &self,
        swap_id_hex: String,
        direction: SwapDirection,
        payout_lamports: u64,
        identity: String,
        t0_profile: CommonT0Profile,
    ) -> Result<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
        // Release any prior in-memory session holding the OS WAL flock before
        // reopening from disk (simulates a clean process restart).
        g.active.remove(&swap_id_hex);
        let wal_path = g
            .cfg
            .data_dir
            .join("wals")
            .join(format!("{swap_id_hex}.wal"));
        let head_path = g.cfg.head_dir.join(format!("{swap_id_hex}.head"));
        let head_path_opt = if g.head_store.is_some() {
            None
        } else {
            Some(head_path.to_string_lossy().into_owned())
        };
        let params = CommonResumeSwapParams {
            swap_id_hex: swap_id_hex.clone(),
            target_destination: g.target_destination.clone(),
            settle_destination: g.settle_destination.clone(),
            t0_profile,
            wal_path: wal_path.to_string_lossy().into_owned(),
            head_path: head_path_opt,
            settle_shielded: false,
            forbid_main_account_linkage: Some(false),
        };
        match g
            .client
            .resume_swap_session(params, g.head_store.clone(), g.fee_payer_cb.clone())
        {
            Ok(session) => {
                g.active.insert(
                    swap_id_hex,
                    ActiveSwap {
                        session,
                        direction,
                        payout_lamports,
                        identity,
                        wal_path,
                        head_path,
                        halted_for_rollback: false,
                        needs_manual_confirmation: false,
                    },
                );
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.to_lowercase().contains("wal")
                    || msg.to_lowercase().contains("rollback")
                    || msg.to_lowercase().contains("head")
                {
                    g.risk.alerts.push(OperatorAlert::WalRollback {
                        swap_id_hex: swap_id_hex.clone(),
                        reason: msg.clone(),
                    });
                    return Err(MakerError::WalRollback {
                        swap_id_hex,
                        reason: msg,
                    });
                }
                Err(MakerError::from(e))
            }
        }
    }

    /// Drives one tick of an active swap. Continues running even when the
    /// operator kill switch is active (`claim`/`refund`/`settle`/`sweep` NEVER
    /// pause on kill switch!). Halts immediately on `NeedsUser` (`NEW-1`
    /// `CRITICAL manual_confirmation_required`) or WAL rollback.
    pub fn step_active_swap(
        &self,
        swap_id_hex: &str,
        wallet: Arc<dyn HostWalletCallback>,
        two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
        now_utc: i64,
    ) -> Result<CommonStepResult> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
        let state = &mut *g;
        let swap = state
            .active
            .get_mut(swap_id_hex)
            .ok_or_else(|| MakerError::http(HttpErrorCode::NotFound, "active swap not found"))?;
        if swap.halted_for_rollback {
            return Err(MakerError::WalRollback {
                swap_id_hex: swap_id_hex.into(),
                reason: "automatic signing halted due to WAL rollback".into(),
            });
        }
        let res = match swap.session.step(wallet, two_phase) {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                if msg.to_lowercase().contains("fsync") || msg.to_lowercase().contains("no space") {
                    state.risk.alerts.push(OperatorAlert::FsyncFailure {
                        swap_id_hex: swap_id_hex.into(),
                        reason: msg.clone(),
                    });
                }
                return Err(MakerError::from(e));
            }
        };

        if let CommonSwapAction::NeedsUser { ref reason } = res.action {
            swap.needs_manual_confirmation = true;
            let r_owned = reason.clone();
            state
                .risk
                .alerts
                .push(OperatorAlert::ManualConfirmationRequired {
                    swap_id_hex: swap_id_hex.into(),
                    reason: r_owned,
                });
        }

        if let CommonSwapAction::Done { .. } = res.action {
            let state_pda = swap.session.state_address();
            let maker_is_alice = swap.direction == SwapDirection::ZphToSol;
            let identity = swap.identity.clone();
            let payout = swap.payout_lamports;
            let dir = swap.direction;
            state.retention.record_settled(
                swap_id_hex.to_string(),
                state_pda,
                maker_is_alice,
                now_utc,
            )?;
            state.risk.clear_mempool_watch(swap_id_hex);
            if dir == SwapDirection::SolToZph {
                state.risk.release_sol_to_zph_identity(&identity, payout);
            }
        }
        Ok(res)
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
        let g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
        let swap = g
            .active
            .get(swap_id_hex)
            .ok_or_else(|| MakerError::http(HttpErrorCode::NotFound, "active swap not found"))?;
        if swap.halted_for_rollback {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "swap halted for WAL rollback",
            ));
        }
        match kind {
            "cancel_mutual" => swap
                .session
                .authorize_cancel(req)
                .map_err(|e| MakerError::http(HttpErrorCode::InvalidRequest, e.to_string())),
            "close_settled_state" => swap
                .session
                .authorize_close(req)
                .map_err(|e| MakerError::http(HttpErrorCode::InvalidRequest, e.to_string())),
            other => Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("unsupported cosign kind {other:?}"),
            )),
        }
    }

    /// Executes `NEW-3` atomic sponsorship verification & submission.
    pub fn handle_sponsor(
        &self,
        req: &SponsorRequest,
        ctx: &SponsorChainContext,
        create_swap_wire: &[u8],
        fund_swap_wire: &[u8],
        tip_tx_wire: Option<&[u8]>,
        submitter: &dyn AtomicBundleSubmitter,
    ) -> Result<SponsorSubmission> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
        if g.risk.is_kill_switched() {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "maker kill switch active",
            ));
        }
        g.sponsor.verify_and_submit(
            req,
            ctx,
            create_swap_wire,
            fund_swap_wire,
            tip_tx_wire,
            submitter,
        )
    }

    /// Runs one cooperative-slice background wallet sync via `CommonClient::sync_wallet`.
    pub fn cooperative_wallet_sync(&self, max_signatures_per_slice: Option<u32>) -> Result<u64> {
        let client = {
            let g = self
                .inner
                .lock()
                .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
            Arc::clone(&g.client)
        };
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
        let mut g = self
            .inner
            .lock()
            .map_err(|_| MakerError::Io("maker mutex poisoned".into()))?;
        let (identity, payout) = g
            .active
            .get(swap_id_hex)
            .map(|s| (s.identity.clone(), s.payout_lamports))
            .ok_or_else(|| MakerError::http(HttpErrorCode::NotFound, "active swap not found"))?;
        Ok(g.risk
            .observe_mempool_lock(swap_id_hex, &identity, payout, now_utc, double_spend_seen))
    }

    /// Inspects `RetentionSchedule` for Alice auto-closes due at `now_utc`.
    pub fn due_retention_closes(&self, now_utc: i64) -> Vec<crate::retention::RetentionEntry> {
        self.inner
            .lock()
            .map(|g| g.retention.due_for_alice_autoclose(now_utc))
            .unwrap_or_default()
    }

    pub fn swap_wal_paths(&self, swap_id_hex: &str) -> Option<(PathBuf, PathBuf)> {
        self.inner.lock().ok().and_then(|g| {
            g.active
                .get(swap_id_hex)
                .map(|s| (s.wal_path.clone(), s.head_path.clone()))
        })
    }

    pub fn active_swap_oracle_memo(&self, swap_id_hex: &str) -> Option<(bool, Option<String>)> {
        self.inner.lock().ok().and_then(|g| {
            g.active
                .get(swap_id_hex)
                .map(|s| (s.session.include_oracle_memo(), s.session.oracle_memo()))
        })
    }
}
