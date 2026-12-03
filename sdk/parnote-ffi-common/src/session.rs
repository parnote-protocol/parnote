// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared `CommonSwapSession`: thread-safe swap session driver over
//! `parnote_sdk_core::swap::engine::SwapSession<FfiWalStorage>`.
//!
//! Remediates:
//! - `P32-C-P0-1`: uses one persistent `Arc<SharedFfiClock>` cloned from `CommonClient`.
//! - `P32-C-P0-2`: selects `auth_sk` (`bob_claim_auth` / `alice_refund_auth`) as
//!   `fee_payer` whenever funded (`>= rent_floor + 5_000 + fee_policy.max_total_lamports`),
//!   pre-checks fee-payer funding BEFORE writing `SECRET_BROADCAST` on initial
//!   `Claim`/`Refund`, enforces `forbid_main_account_linkage` + optional
//!   `HostFeePayerCallback` for shielded swaps, and routes every
//!   `Prepared::Escrow { escalated: true, .. }` through `bounded_unit_price_urgent` (`R3-F-I-02`).
//! - `P32-C-P1-3`: supports `settle_shielded` latching `SettleToPool`, decision-token
//!   gating on `submit_fund_swap_from_pool` / `submit_settle_to_pool` / `mark_signed_external`,
//!   `check_credit` on `pool_fee_recipient`, and `CU_TRANSACT_PATH_LIMIT` fallback /
//!   `CU_MAX_REQUEST` cap.
//! - `P32-C-P2-3`: caches immutable fields (`swap_id_hex`, `state_address`,
//!   `vault_address`, `deployer_fee_bps`) outside `Mutex<SessionInner>` so host
//!   callbacks can safely inspect them without deadlocking.

use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer, SigningKey};
use parnote_sdk_core::{
    consts::{CU_MAX_REQUEST, CU_TRANSACT_PATH_LIMIT},
    escrow::{
        ix::{self as eix, EscrowDeployment, EscrowIxKind},
        state::EscrowState,
    },
    hex,
    keys::WalletRoot,
    pins::VerifiedPins,
    platform::{Clock, block_on, native::OsRng},
    pool::{PoolAccounts, TransactArgs},
    rpc::Route,
    solana::{
        build::{TxParams, unsigned},
        compute_budget::{PriorityFeePolicy, default_limit},
        message::Message,
        pubkey::Pubkey,
        rent::check_credit,
    },
    swap::{
        engine::{
            Action, CosignRequest, LockReconcile, Observation, Prepared, QuorumHeight, QuorumObs, SwapSession,
            TargetObs,
        },
        rules::{Clocks, lock_provably_dead},
        wal::Role,
    },
    wallet::{BuiltLock, CryptoNoteChainWallet, LockVerdict, SWEEP_MIN_CONF},
};

use crate::{
    callbacks::{CommonWalletBridge, HostFeePayerCallback, HostWalletCallback, HostWalletTwoPhaseCallback},
    clock::SharedFfiClock,
    error::{CommonError, CommonResult},
    router_actor::RouterActor,
    types::{
        CommonCosignRequest, CommonCosignResult, CommonEscrowIxKind, CommonLockVerdict, CommonOwnOutgoing,
        CommonSignedTransaction, CommonStepResult, CommonSwapAction, CommonUserConfirmation, parse_hex_n, parse_pubkey,
    },
    wal_storage::FfiWalStorage,
};

const BASE_SIGNATURE_FEE_LAMPORTS: u64 = 5_000;

enum SelectedFeePayer {
    AuthKey(SigningKey),
    MainAccount(SigningKey),
    External { pubkey: Pubkey, cb: Arc<dyn HostFeePayerCallback> },
}

impl SelectedFeePayer {
    fn pubkey(&self) -> Pubkey {
        match self {
            SelectedFeePayer::AuthKey(sk) | SelectedFeePayer::MainAccount(sk) => parnote_sdk_core::keys::address(sk),
            SelectedFeePayer::External { pubkey, .. } => *pubkey,
        }
    }
}

pub struct SessionInner {
    pub session: SwapSession<FfiWalStorage>,
    pub root: WalletRoot,
    pub verified_pins: VerifiedPins,
    pub router: Arc<RouterActor>,
    pub clock: Arc<SharedFfiClock>,
    pub recovered_full_terms: bool,
    pub bound_lock: Option<(String, String)>,
    pub settle_shielded: bool,
    pub forbid_main_account_linkage: bool,
    pub fee_payer_cb: Option<Arc<dyn HostFeePayerCallback>>,
    pub pending_pool_action: Option<EscrowIxKind>,
    pub pending_external_action: Option<EscrowIxKind>,
}

/// Thread-safe shared swap session used by both `parnote-ffi-uniffi` and
/// `parnote-ffi-frb`.
pub struct CommonSwapSession {
    // P32-C-P2-3: immutable fields cached outside the mutex so host callbacks
    // can safely read them without re-entrancy deadlocks.
    swap_id_hex: String,
    state_address: String,
    vault_address: String,
    deployer_fee_bps: u16,
    inner: Mutex<SessionInner>,
}

impl CommonSwapSession {
    pub fn new(inner: SessionInner) -> Self {
        let swap_id_hex = hex::encode(&inner.session.addresses().terms_hash);
        let state_address = inner.session.addresses().state.to_base58();
        let vault_address = inner.session.addresses().vault.to_base58();
        let deployer_fee_bps = inner.session.deployment().deployer_fee_bps;
        CommonSwapSession { swap_id_hex, state_address, vault_address, deployer_fee_bps, inner: Mutex::new(inner) }
    }

    fn auth_signing_key(inner: &SessionInner) -> SigningKey {
        let idx = inner.session.key_index();
        match inner.session.role() {
            Role::Alice => inner.root.alice_refund_auth(idx),
            Role::Bob => inner.root.bob_claim_auth(idx),
            _ => inner.root.bob_claim_auth(idx),
        }
    }

    fn auth_can_pay(kind: EscrowIxKind) -> bool {
        matches!(
            kind,
            EscrowIxKind::Claim
                | EscrowIxKind::Punish
                | EscrowIxKind::SettlePublic
                | EscrowIxKind::SettleToPool
                | EscrowIxKind::SetReady
                | EscrowIxKind::Refund
                | EscrowIxKind::CloseSettledState
        )
    }

    fn estimate_secs_left(inner: &SessionInner, kind: EscrowIxKind, obs: &Observation) -> Option<i64> {
        let q = obs.quorum.as_ref()?;
        let now_hi = q.clocks.now_hi;
        match kind {
            EscrowIxKind::Claim => {
                if let Some(EscrowState::Full(f)) = q.state.as_ref() {
                    if f.t_claim_deadline > 0 { Some(f.t_claim_deadline.saturating_sub(now_hi)) } else { None }
                } else {
                    None
                }
            }
            EscrowIxKind::Refund => Some(inner.session.terms().t2.saturating_sub(now_hi)),
            EscrowIxKind::Punish => None,
            _ => None,
        }
    }

    /// Selects the fee payer for `kind` (`P32-C-P0-2`), enforcing:
    /// 1. Prefer `auth_sk` for `Claim`/`Punish`/`SettlePublic`/`SettleToPool`/
    ///    `SetReady`/`Refund`/`CloseSettledState` whenever
    ///    `auth_balance >= rent_floor + 5_000 + fee_policy.max_total_lamports`.
    /// 2. Otherwise use `fee_payer_cb` if provided.
    /// 3. Otherwise fall back to `solana_main_account` ONLY if
    ///    `!forbid_main_account_linkage`.
    /// 4. When `require_funded` is `true` (e.g. initial `Claim`/`Refund` before
    ///    writing `SECRET_BROADCAST`), refuse if the selected payer cannot cover
    ///    `rent_floor + 5_000 + fee_policy.max_total_lamports`.
    ///
    /// Also returns an optional fee cap override when a post-`SECRET_BROADCAST`
    /// zero-SOL-main retry uses a partially-funded `auth_sk`.
    fn select_fee_payer(
        inner: &SessionInner,
        kind: EscrowIxKind,
        fee_policy: &PriorityFeePolicy,
        require_funded: bool,
    ) -> CommonResult<(SelectedFeePayer, PriorityFeePolicy)> {
        let auth_sk = Self::auth_signing_key(inner);
        let auth_pk = parnote_sdk_core::keys::address(&auth_sk);
        let check_auth = Self::auth_can_pay(kind);
        let ext_info: Option<(Pubkey, Arc<dyn HostFeePayerCallback>)> = match &inner.fee_payer_cb {
            Some(cb) => Some((parse_pubkey(&cb.fee_payer_pubkey()?)?, Arc::clone(cb))),
            None => None,
        };
        let main_sk = inner.root.solana_main_account();
        let main_pk = parnote_sdk_core::keys::address(&main_sk);
        let forbid_main = inner.forbid_main_account_linkage;
        let ext_pk_opt = ext_info.as_ref().map(|(pk, _)| *pk);

        let (rent_lamports, auth_bal, ext_bal, main_bal) = inner.router.exec(move |router, _, _| {
            let rent = block_on(router.rent_floor()).map_err(CommonError::from)?.lamports();
            let ab = if check_auth {
                if require_funded {
                    block_on(router.balance(&auth_pk)).map_err(CommonError::from)?
                } else {
                    block_on(router.balance(&auth_pk)).unwrap_or(0)
                }
            } else {
                0
            };
            let eb = match ext_pk_opt {
                Some(epk) => {
                    if require_funded {
                        block_on(router.balance(&epk)).map_err(CommonError::from)?
                    } else {
                        block_on(router.balance(&epk)).unwrap_or(0)
                    }
                }
                None => 0,
            };
            let mb = if !forbid_main && ext_pk_opt.is_none() {
                if require_funded {
                    block_on(router.balance(&main_pk)).map_err(CommonError::from)?
                } else {
                    block_on(router.balance(&main_pk)).unwrap_or(0)
                }
            } else {
                0
            };
            Ok((rent, ab, eb, mb))
        })?;

        let min_keep_and_base = rent_lamports.saturating_add(BASE_SIGNATURE_FEE_LAMPORTS);
        let needed = min_keep_and_base.saturating_add(fee_policy.max_total_lamports);

        if check_auth && auth_bal >= needed {
            return Ok((SelectedFeePayer::AuthKey(auth_sk), *fee_policy));
        }

        if let Some((ext_pk, cb)) = ext_info {
            if require_funded && ext_bal < needed {
                return Err(CommonError::Refused {
                    message: format!(
                        "external fee payer {ext_pk} balance ({ext_bal}) below required {needed} lamports for {kind:?}"
                    ),
                });
            }
            return Ok((SelectedFeePayer::External { pubkey: ext_pk, cb }, *fee_policy));
        }

        if forbid_main {
            // If retrying after SECRET_BROADCAST and auth_sk still has rent+base, cap priority fee and retry via auth_sk.
            if !require_funded && check_auth && auth_bal >= min_keep_and_base {
                let mut capped = *fee_policy;
                capped.max_total_lamports = capped.max_total_lamports.min(auth_bal.saturating_sub(min_keep_and_base));
                return Ok((SelectedFeePayer::AuthKey(auth_sk), capped));
            }
            return Err(CommonError::Refused {
                message: format!(
                    "shielded swap forbids solana_main_account fee-payer linkage for {kind:?}; fund swap authority (balance {auth_bal} < {needed}) or supply HostFeePayerCallback"
                ),
            });
        }

        if require_funded && main_bal < needed {
            return Err(CommonError::Refused {
                message: format!(
                    "underfunded fee payer for {kind:?}: auth balance ({auth_bal}) and main account balance ({main_bal}) are both below required {needed} lamports; refusing before SECRET_BROADCAST"
                ),
            });
        }

        // Post-SECRET_BROADCAST zero-SOL-main retry fallback: if main account has
        // less than rent+base while auth_sk can still pay base fee, stay on auth_sk
        // with capped priority fee rather than failing on an empty main account.
        if !require_funded && check_auth && main_bal < min_keep_and_base && auth_bal >= min_keep_and_base {
            let mut capped = *fee_policy;
            capped.max_total_lamports = capped.max_total_lamports.min(auth_bal.saturating_sub(min_keep_and_base));
            return Ok((SelectedFeePayer::AuthKey(auth_sk), capped));
        }

        Ok((SelectedFeePayer::MainAccount(main_sk), *fee_policy))
    }

    fn sign_transaction(
        tx: &mut parnote_sdk_core::solana::message::Transaction,
        payer: &SelectedFeePayer,
        auth_sk: &SigningKey,
        partial_allowed: bool,
    ) -> CommonResult<()> {
        let req_count = tx.message.header.num_required_signatures as usize;
        let req_keys = tx.message.static_keys[..req_count].to_vec();
        let msg_bytes = tx.message.serialize();
        let auth_pk = parnote_sdk_core::keys::address(auth_sk);

        let mut local_signers: Vec<&SigningKey> = Vec::new();
        match payer {
            SelectedFeePayer::AuthKey(sk) | SelectedFeePayer::MainAccount(sk) => {
                local_signers.push(sk);
                if parnote_sdk_core::keys::address(sk) != auth_pk {
                    local_signers.push(auth_sk);
                }
            }
            SelectedFeePayer::External { pubkey, cb } => {
                local_signers.push(auth_sk);
                if req_keys.contains(pubkey) {
                    let sig_vec = cb.sign_fee_payer(msg_bytes.clone())?;
                    let sig: [u8; 64] = sig_vec.try_into().map_err(|_| CommonError::Encoding {
                        message: "external fee-payer signature must be 64 bytes".into(),
                    })?;
                    tx.attach_signature(pubkey, sig).map_err(CommonError::from)?;
                }
            }
        }

        if partial_allowed || matches!(payer, SelectedFeePayer::External { .. }) {
            for sk in local_signers {
                let pk = parnote_sdk_core::keys::address(sk);
                if req_keys.contains(&pk) {
                    let sig = sk.sign(&msg_bytes).to_bytes();
                    tx.attach_signature(&pk, sig).map_err(CommonError::from)?;
                }
            }
            if !partial_allowed {
                for (i, sig) in tx.signatures.iter().enumerate() {
                    if *sig == [0u8; 64] {
                        return Err(CommonError::Refused {
                            message: format!("missing required signature at index {i}"),
                        });
                    }
                }
            }
            Ok(())
        } else {
            let needed: Vec<&SigningKey> = req_keys
                .iter()
                .filter_map(|pk| local_signers.iter().copied().find(|sk| parnote_sdk_core::keys::address(sk) == *pk))
                .collect();
            tx.sign(&needed).map_err(CommonError::from)
        }
    }

    fn observe_world(inner: &mut SessionInner, wallet: &CommonWalletBridge) -> CommonResult<Observation> {
        let state_addr = inner.session.addresses().state;
        let escrow_prog = inner.session.deployment().program_id;
        let in_flight_sigs: Vec<[u8; 64]> = inner.session.wal_state().in_flight.iter().map(|f| f.sig).collect();
        // P32-C-P0-1: use the persistent shared clock (never construct a fresh SystemClock).
        let device_utc = inner.clock.device_utc();
        let monotonic_ms = inner.clock.monotonic_ms();

        let (quorum_height, quorum_obs, landed) = inner.router.exec(move |router, _, _| {
            let (qh, qobs) = match block_on(router.observe_escrow(&state_addr, &escrow_prog)) {
                Ok((h, v)) => {
                    let qh = QuorumHeight {
                        min_block_height: h.min_block_height,
                        max_block_height: h.max_block_height,
                        max_slot: h.max_slot,
                    };
                    let state = match v.data.as_deref() {
                        Some(bytes) => Some(EscrowState::decode(bytes).map_err(CommonError::from)?),
                        None => None,
                    };
                    let qobs = QuorumObs {
                        state,
                        clocks: Clocks { now_lo: v.now_lo, now_hi: v.now_hi },
                        min_slot: v.min_slot,
                    };
                    (Some(qh), Some(qobs))
                }
                Err(_) => (None, None),
            };
            let landed = if in_flight_sigs.is_empty() {
                Vec::new()
            } else {
                block_on(router.quorum_landed(&in_flight_sigs)).unwrap_or_default()
            };
            Ok((qh, qobs, landed))
        })?;

        let bound = inner.bound_lock.clone();
        let sweep_sent = inner.session.wal_state().sweep_sent.clone();
        let lock_req = inner.session.lock_check_request(bound).ok();
        let target = block_on(async {
            let tip = wallet.get_chain_tip().await.ok()?;
            let paused = wallet.is_chain_paused().await.ok()?;
            let lock = match &lock_req {
                Some(req) => wallet.check_lock_output(req).await.ok()?,
                None => LockVerdict::NotFound,
            };
            let sweep_confirmed = if sweep_sent.is_empty() {
                None
            } else {
                wallet.sweep_confirmed(&sweep_sent, SWEEP_MIN_CONF).await.ok().flatten()
            };
            Some(TargetObs { tip, paused, lock, sweep_confirmed })
        });
        if let Some(TargetObs { lock: LockVerdict::Confirmed { ref tx_hash, ref output_key, .. }, .. }) = target {
            inner.bound_lock = Some((tx_hash.clone(), output_key.clone()));
        }

        Ok(Observation { quorum: quorum_obs, quorum_height, landed, device_utc, monotonic_ms, target })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_sign_and_send_escrow(
        inner: &mut SessionInner,
        kind: EscrowIxKind,
        ixs: Vec<parnote_sdk_core::solana::message::Instruction>,
        cu_limit: Option<u32>,
        fee_policy: PriorityFeePolicy,
        escalated: bool,
        payer: &SelectedFeePayer,
        fallback_cu: u32,
    ) -> CommonResult<String> {
        if let Some(cu) = cu_limit
            && (cu == 0 || cu > CU_MAX_REQUEST)
        {
            return Err(CommonError::Refused { message: format!("cu_limit {cu} must be in 1..={CU_MAX_REQUEST}") });
        }
        let payer_pk = payer.pubkey();
        let auth_sk = Self::auth_signing_key(inner);
        let urgent = escalated || kind.carries_secret() || kind == EscrowIxKind::Punish;
        let is_retry = inner.session.wal_state().ever_signed.contains(&kind);
        let state_addr = inner.session.addresses().state;
        let prefer_private = kind == EscrowIxKind::OpenSwapPublic;

        let ixs_for_rpc = ixs.clone();
        let (bh, resolved_cu, unit_price) = inner.router.exec(move |router, _, _| {
            let bh = block_on(router.finalized_blockhash()).map_err(CommonError::from)?;
            let cu = match cu_limit {
                Some(fixed) => fixed,
                None => {
                    let sim_cu = fallback_cu.clamp(200_000, CU_MAX_REQUEST);
                    let sim_p = TxParams {
                        fee_payer: payer_pk,
                        recent_blockhash: bh.blockhash,
                        cu_limit: sim_cu,
                        unit_price: 0,
                        tables: Vec::new(),
                    };
                    let sim_tx = parnote_sdk_core::solana::build::for_simulation(&ixs_for_rpc, &sim_p)
                        .map_err(CommonError::from)?;
                    match block_on(router.simulate(&sim_tx)) {
                        Ok(sim) if sim.err.is_none() && sim.units_consumed > 0 => {
                            default_limit(sim.units_consumed).unwrap_or(fallback_cu)
                        }
                        _ => fallback_cu,
                    }
                }
            };
            let price = if urgent {
                block_on(router.bounded_unit_price_urgent(&[state_addr], cu, &fee_policy, is_retry))
                    .unwrap_or_else(|_| if is_retry { fee_policy.cap_price(cu) } else { 0 })
            } else {
                block_on(router.bounded_unit_price(&[state_addr], cu, &fee_policy)).unwrap_or(0)
            };
            Ok((bh, cu, price))
        })?;

        let tx_params = TxParams {
            fee_payer: payer_pk,
            recent_blockhash: bh.blockhash,
            cu_limit: resolved_cu,
            unit_price,
            tables: Vec::new(),
        };
        let mut tx = unsigned(&ixs, &tx_params).map_err(CommonError::from)?;
        Self::sign_transaction(&mut tx, payer, &auth_sk, false)?;

        let wire = tx.serialize();
        let sig = tx.signature();
        let sig_b58 = bs58::encode(sig).into_string();

        // Persist TxSigned BEFORE broadcast (crash-safety invariant).
        inner
            .session
            .mark_signed(kind, &sig, bh.last_valid_block_height, &wire, &mut OsRng)
            .map_err(CommonError::from)?;

        inner.router.exec(move |router, _, _| {
            if prefer_private {
                let _ = block_on(router.send_private_first(&tx));
            } else {
                let _ = block_on(router.broadcast_all(&wire));
            }
            Ok(())
        })?;
        Ok(sig_b58)
    }

    pub fn swap_id_hex(&self) -> String {
        self.swap_id_hex.clone()
    }

    pub fn state_address(&self) -> String {
        self.state_address.clone()
    }

    pub fn vault_address(&self) -> String {
        self.vault_address.clone()
    }

    pub fn deployer_fee_bps(&self) -> u16 {
        self.deployer_fee_bps
    }

    pub fn is_recovered(&self) -> CommonResult<bool> {
        let inner = self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        Ok(inner.session.is_recovered())
    }

    pub fn has_full_terms(&self) -> CommonResult<bool> {
        let inner = self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        Ok(!inner.session.has_partial_terms())
    }

    pub fn step(
        &self,
        wallet: Arc<dyn HostWalletCallback>,
        two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
    ) -> CommonResult<CommonStepResult> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        let bridge = CommonWalletBridge { core: wallet, two_phase };
        let obs = Self::observe_world(&mut inner, &bridge)?;
        let action = inner.session.decide(&obs, &mut OsRng).map_err(CommonError::from)?;
        let mut ffi_action = CommonSwapAction::from(&action);
        let recovered_full_terms = inner.recovered_full_terms;

        let mut tx_signature_b58 = None;
        let mut lock_tx_hash = None;
        let mut sweep_tx_hashes = Vec::new();

        match &action {
            Action::Wait(_) | Action::NeedsUser(_) | Action::Done(_) => {}
            Action::Rebroadcast { txs, .. } => {
                let txs_owned = txs.clone();
                inner.router.exec(move |router, _, _| {
                    for wire in txs_owned {
                        let _ = block_on(router.broadcast_all(&wire));
                    }
                    Ok(())
                })?;
            }
            Action::Escrow(EscrowIxKind::FundSwapFromPool | EscrowIxKind::SettleToPool) => {
                if let Action::Escrow(k) = &action {
                    inner.pending_pool_action = Some(*k);
                }
            }
            Action::Escrow(EscrowIxKind::SettlePublic) if inner.settle_shielded => {
                // P32-C-P1-3: never broadcast SettlePublic when settle_shielded is set;
                // latch SettleToPool so the host submits a proved settle_to_pool tx.
                inner.pending_pool_action = Some(EscrowIxKind::SettleToPool);
                ffi_action = CommonSwapAction::Escrow { kind: CommonEscrowIxKind::SettleToPool };
            }
            Action::Escrow(kind) => {
                inner.pending_pool_action = None;
                let is_initial_secret = kind.carries_secret() && inner.session.wal_state().secret.is_none();
                let attempt = inner.session.wal_state().ever_signed.iter().filter(|k| *k == kind).count() as u32;
                let preview_policy = if kind.carries_secret() || *kind == EscrowIxKind::Punish {
                    let secs_left = Self::estimate_secs_left(&inner, *kind, &obs);
                    PriorityFeePolicy::deadline_aware(inner.session.terms().payout_amount, secs_left, attempt)
                } else {
                    PriorityFeePolicy::default()
                };
                // P32-C-P0-2: select and verify fee payer BEFORE `prepare()` so
                // an underfunded initial Claim/Refund fails closed before writing
                // `SECRET_BROADCAST`.
                let (payer, effective_policy) =
                    Self::select_fee_payer(&inner, *kind, &preview_policy, is_initial_secret)?;
                let payer_pk = payer.pubkey();
                let prepared = inner.session.prepare(&action, &payer_pk, &mut OsRng).map_err(CommonError::from)?;
                if let Prepared::Escrow { kind: pk, ixs, cu_limit, fee_policy, escalated } = prepared {
                    debug_assert_eq!(pk, *kind);
                    let mut final_policy = fee_policy;
                    final_policy.max_total_lamports =
                        final_policy.max_total_lamports.min(effective_policy.max_total_lamports);
                    let sig = Self::build_sign_and_send_escrow(
                        &mut inner,
                        pk,
                        ixs,
                        cu_limit,
                        final_policy,
                        escalated,
                        &payer,
                        100_000,
                    )?;
                    tx_signature_b58 = Some(sig);
                }
            }
            Action::Lock => {
                let dummy_payer = inner.session.auth();
                let prepared = inner.session.prepare(&action, &dummy_payer, &mut OsRng).map_err(CommonError::from)?;
                if let Prepared::Lock { split, amount } = prepared {
                    if let Some(built) = block_on(bridge.build_split_lock(&split, amount)).map_err(CommonError::from)? {
                        inner
                            .session
                            .mark_lock_built(&built.tx_hash, &built.tx_metadata, &mut OsRng)
                            .map_err(CommonError::from)?;
                        let rec = block_on(bridge.relay_lock(&built)).map_err(CommonError::from)?;
                        inner.session.mark_lock_sent(&rec.tx_hash, &mut OsRng).map_err(CommonError::from)?;
                        lock_tx_hash = Some(rec.tx_hash);
                    } else {
                        let rec = block_on(bridge.send_to_split_address(&split, amount)).map_err(CommonError::from)?;
                        inner.session.mark_lock_sent(&rec.tx_hash, &mut OsRng).map_err(CommonError::from)?;
                        lock_tx_hash = Some(rec.tx_hash);
                    }
                }
            }
            Action::RelayLock => {
                let dummy_payer = inner.session.auth();
                let prepared = inner.session.prepare(&action, &dummy_payer, &mut OsRng).map_err(CommonError::from)?;
                if let Prepared::RelayLock { tx_hash, tx_metadata } = prepared {
                    let built = BuiltLock { tx_hash, tx_metadata: tx_metadata.to_vec(), fee: 0 };
                    let rec = block_on(bridge.relay_lock(&built)).map_err(CommonError::from)?;
                    inner.session.mark_lock_sent(&rec.tx_hash, &mut OsRng).map_err(CommonError::from)?;
                    lock_tx_hash = Some(rec.tx_hash);
                }
            }
            Action::ReconcileLock => {
                let (_, split) = inner.session.split().map_err(CommonError::from)?;
                let own_outgoing = block_on(bridge.own_outgoing_to_split(&split)).map_err(CommonError::from)?;
                let (view, tip) = match obs.target {
                    Some(t) => (t.lock, t.tip),
                    None => (LockVerdict::NotFound, 0),
                };
                inner
                    .session
                    .reconcile_lock(&LockReconcile { view, own_outgoing, tip }, &mut OsRng)
                    .map_err(CommonError::from)?;
            }
            Action::Sweep => {
                let dummy_payer = inner.session.auth();
                let prepared = inner.session.prepare(&action, &dummy_payer, &mut OsRng).map_err(CommonError::from)?;
                if let Prepared::Sweep(req) = prepared {
                    let rec = block_on(bridge.sweep_split_output(&req)).map_err(CommonError::from)?;
                    inner.session.mark_sweep_sent(&rec.tx_hashes, &mut OsRng).map_err(CommonError::from)?;
                    sweep_tx_hashes = rec.tx_hashes;
                }
            }
            _ => {}
        }

        Ok(CommonStepResult {
            action: ffi_action,
            tx_signature_b58,
            lock_tx_hash,
            sweep_tx_hashes,
            recovered_full_terms,
        })
    }

    pub fn submit_fund_swap_from_pool(
        &self,
        root_history_pubkey: String,
        pool_fee_recipient_pubkey: String,
        transact_args_bytes: Vec<u8>,
        cu_limit: Option<u32>,
    ) -> CommonResult<CommonSignedTransaction> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        if inner.pending_pool_action != Some(EscrowIxKind::FundSwapFromPool) {
            return Err(CommonError::Refused {
                message: "submit_fund_swap_from_pool requires a latched FundSwapFromPool decision from step()".into(),
            });
        }
        if let Some(cu) = cu_limit
            && (cu == 0 || cu > CU_MAX_REQUEST)
        {
            return Err(CommonError::Refused { message: format!("cu_limit {cu} must be in 1..={CU_MAX_REQUEST}") });
        }
        let root_history = parse_pubkey(&root_history_pubkey)?;
        let pool_fee_recipient = parse_pubkey(&pool_fee_recipient_pubkey)?;
        let pool = PoolAccounts::from_verified(&inner.verified_pins, root_history);
        let deployment = EscrowDeployment::from_verified(&inner.verified_pins).map_err(CommonError::from)?;
        let args = TransactArgs::decode(&transact_args_bytes).map_err(CommonError::from)?;
        if args.fee > 0 {
            let fee_amt = args.fee;
            inner.router.exec(move |router, _, _| {
                let rent = block_on(router.rent_floor()).map_err(CommonError::from)?;
                let bal = block_on(router.balance(&pool_fee_recipient)).map_err(CommonError::from)?;
                check_credit("pool_fee_recipient", bal, fee_amt, &rent).map_err(CommonError::from)
            })?;
        }
        let (payer, policy) =
            Self::select_fee_payer(&inner, EscrowIxKind::FundSwapFromPool, &PriorityFeePolicy::default(), false)?;
        let payer_pk = payer.pubkey();
        let addrs = *inner.session.addresses();
        let ix = eix::fund_swap_from_pool(&deployment, &pool, &payer_pk, &addrs, &args, &pool_fee_recipient)
            .map_err(CommonError::from)?;
        let sig_b58 = Self::build_sign_and_send_escrow(
            &mut inner,
            EscrowIxKind::FundSwapFromPool,
            vec![ix],
            cu_limit,
            policy,
            false,
            &payer,
            CU_TRANSACT_PATH_LIMIT,
        )?;
        inner.pending_pool_action = None;
        let wire = inner.session.wal_state().in_flight.last().map(|f| f.wire.clone()).unwrap_or_default();
        Ok(CommonSignedTransaction { wire_bytes: wire, signature_b58: sig_b58 })
    }

    pub fn submit_settle_to_pool(
        &self,
        root_history_pubkey: String,
        pool_fee_recipient_pubkey: String,
        transact_args_bytes: Vec<u8>,
        cu_limit: Option<u32>,
    ) -> CommonResult<CommonSignedTransaction> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        if inner.pending_pool_action != Some(EscrowIxKind::SettleToPool) {
            return Err(CommonError::Refused {
                message: "submit_settle_to_pool requires a latched SettleToPool decision from step()".into(),
            });
        }
        if let Some(cu) = cu_limit
            && (cu == 0 || cu > CU_MAX_REQUEST)
        {
            return Err(CommonError::Refused { message: format!("cu_limit {cu} must be in 1..={CU_MAX_REQUEST}") });
        }
        let root_history = parse_pubkey(&root_history_pubkey)?;
        let pool_fee_recipient = parse_pubkey(&pool_fee_recipient_pubkey)?;
        let pool = PoolAccounts::from_verified(&inner.verified_pins, root_history);
        let deployment = EscrowDeployment::from_verified(&inner.verified_pins).map_err(CommonError::from)?;
        let args = TransactArgs::decode(&transact_args_bytes).map_err(CommonError::from)?;
        if args.fee > 0 {
            let fee_amt = args.fee;
            inner.router.exec(move |router, _, _| {
                let rent = block_on(router.rent_floor()).map_err(CommonError::from)?;
                let bal = block_on(router.balance(&pool_fee_recipient)).map_err(CommonError::from)?;
                check_credit("pool_fee_recipient", bal, fee_amt, &rent).map_err(CommonError::from)
            })?;
        }
        let (payer, policy) =
            Self::select_fee_payer(&inner, EscrowIxKind::SettleToPool, &PriorityFeePolicy::default(), false)?;
        let payer_pk = payer.pubkey();
        let winner = inner.session.auth();
        let addrs = *inner.session.addresses();
        let ix = eix::settle_to_pool(
            &deployment,
            &pool,
            &addrs.state,
            &addrs.vault,
            &winner,
            &payer_pk,
            &args,
            &pool_fee_recipient,
        )
        .map_err(CommonError::from)?;
        let sig_b58 = Self::build_sign_and_send_escrow(
            &mut inner,
            EscrowIxKind::SettleToPool,
            vec![ix],
            cu_limit,
            policy,
            false,
            &payer,
            CU_TRANSACT_PATH_LIMIT,
        )?;
        inner.pending_pool_action = None;
        let wire = inner.session.wal_state().in_flight.last().map(|f| f.wire.clone()).unwrap_or_default();
        Ok(CommonSignedTransaction { wire_bytes: wire, signature_b58: sig_b58 })
    }

    pub fn build_close_settled_state(&self, cosigned: bool) -> CommonResult<CommonSignedTransaction> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        let deployment = EscrowDeployment::from_verified(&inner.verified_pins).map_err(CommonError::from)?;
        let terms = inner.session.terms();
        let addrs = inner.session.addresses();
        let ix = eix::close_settled_state(
            &deployment,
            &addrs.state,
            &terms.alice_refund_auth,
            &terms.bob_claim_auth,
            cosigned,
        );
        let (payer, _) =
            Self::select_fee_payer(&inner, EscrowIxKind::CloseSettledState, &PriorityFeePolicy::default(), false)?;
        let payer_pk = payer.pubkey();
        let auth_sk = Self::auth_signing_key(&inner);
        let bh = inner.router.exec(|router, _, _| block_on(router.finalized_blockhash()).map_err(CommonError::from))?;
        let tx_params = TxParams {
            fee_payer: payer_pk,
            recent_blockhash: bh.blockhash,
            cu_limit: 50_000,
            unit_price: 0,
            tables: Vec::new(),
        };
        let mut tx = unsigned(&[ix], &tx_params).map_err(CommonError::from)?;
        Self::sign_transaction(&mut tx, &payer, &auth_sk, cosigned)?;
        inner.pending_external_action = Some(EscrowIxKind::CloseSettledState);
        let sig_b58 = bs58::encode(tx.signature()).into_string();
        Ok(CommonSignedTransaction { wire_bytes: tx.serialize(), signature_b58: sig_b58 })
    }

    pub fn authorize_cancel(&self, req: CommonCosignRequest) -> CommonResult<CommonCosignResult> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        let msg = Message::decode(&req.message_bytes).map_err(CommonError::from)?;
        let own_bh = parse_pubkey(&req.own_blockhash_b58)?.0;
        let clocks = Clocks { now_lo: req.now_lo, now_hi: req.now_hi };
        let device_utc = inner.clock.device_utc();
        let dead = lock_provably_dead(req.conflicting_self_spend_confirmations, inner.session.terms().target_min_conf);
        let creq = CosignRequest {
            msg: &msg,
            own_blockhash: &own_bh,
            clocks: &clocks,
            device_utc,
            max_fee_lamports: req.max_fee_lamports,
        };
        inner.session.authorize_cancel(&creq, dead, &mut OsRng).map_err(CommonError::from)?;
        inner.pending_external_action = Some(EscrowIxKind::CancelMutual);
        let auth_sk = Self::auth_signing_key(&inner);
        let sig = auth_sk.sign(&msg.serialize()).to_bytes();
        Ok(CommonCosignResult {
            signature_bytes: sig.to_vec(),
            signer_pubkey: parnote_sdk_core::keys::address(&auth_sk).to_base58(),
        })
    }

    pub fn authorize_close(&self, req: CommonCosignRequest) -> CommonResult<CommonCosignResult> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        let msg = Message::decode(&req.message_bytes).map_err(CommonError::from)?;
        let own_bh = parse_pubkey(&req.own_blockhash_b58)?.0;
        let clocks = Clocks { now_lo: req.now_lo, now_hi: req.now_hi };
        let device_utc = inner.clock.device_utc();

        let state_addr = inner.session.addresses().state;
        let escrow_prog = inner.session.deployment().program_id;
        let quorum_settled = inner.router.exec(move |router, _, _| {
            let view =
                block_on(router.finalized_view_at(&state_addr, &escrow_prog, None)).map_err(CommonError::from)?;
            let state = view.data.as_deref().and_then(|d| EscrowState::decode(d).ok());
            Ok(matches!(state, Some(EscrowState::Settled(_))))
        })?;

        let creq = CosignRequest {
            msg: &msg,
            own_blockhash: &own_bh,
            clocks: &clocks,
            device_utc,
            max_fee_lamports: req.max_fee_lamports,
        };
        inner.session.authorize_close(&creq, quorum_settled, &mut OsRng).map_err(CommonError::from)?;
        inner.pending_external_action = Some(EscrowIxKind::CloseSettledState);
        let auth_sk = Self::auth_signing_key(&inner);
        let sig = auth_sk.sign(&msg.serialize()).to_bytes();
        Ok(CommonCosignResult {
            signature_bytes: sig.to_vec(),
            signer_pubkey: parnote_sdk_core::keys::address(&auth_sk).to_base58(),
        })
    }

    pub fn confirm_user(&self, confirmation: CommonUserConfirmation) -> CommonResult<()> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        inner.session.confirm_user(confirmation.into(), &mut OsRng).map_err(CommonError::from)
    }

    pub fn reconcile_lock(
        &self,
        view: CommonLockVerdict,
        own_outgoing: CommonOwnOutgoing,
        tip: u64,
    ) -> CommonResult<()> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        inner
            .session
            .reconcile_lock(&LockReconcile { view: view.into(), own_outgoing: own_outgoing.into(), tip }, &mut OsRng)
            .map_err(CommonError::from)
    }

    pub fn mark_sweep_confirmed(&self, tx_hash: String) -> CommonResult<()> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        inner.session.mark_sweep_confirmed(&tx_hash, &mut OsRng).map_err(CommonError::from)
    }

    pub fn on_open_failed(&self, kind: CommonEscrowIxKind, custom_code: Option<u32>) -> CommonResult<()> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        let core_kind = EscrowIxKind::try_from(kind)?;
        let state_addr = inner.session.addresses().state;
        let escrow_prog = inner.session.deployment().program_id;
        let observed = inner.router.exec(move |router, _, _| {
            let view =
                block_on(router.finalized_view_at(&state_addr, &escrow_prog, None)).map_err(CommonError::from)?;
            let state = match view.data.as_deref() {
                Some(bytes) => Some(EscrowState::decode(bytes).map_err(CommonError::from)?),
                None => None,
            };
            Ok(state)
        })?;
        inner.session.on_open_failed(core_kind, custom_code, observed.as_ref(), &mut OsRng).map_err(CommonError::from)
    }

    pub fn mark_signed_external(
        &self,
        kind: CommonEscrowIxKind,
        sig_hex: String,
        last_valid_block_height: u64,
        wire: Vec<u8>,
    ) -> CommonResult<()> {
        let mut inner =
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        let core_kind = EscrowIxKind::try_from(kind)?;
        if wire.is_empty() {
            return Err(CommonError::Refused {
                message: "mark_signed_external requires non-empty signed transaction wire bytes".into(),
            });
        }
        let matches_pool = inner.pending_pool_action == Some(core_kind);
        let matches_ext = inner.pending_external_action == Some(core_kind);
        if !matches_pool && !matches_ext {
            return Err(CommonError::Refused {
                message: format!(
                    "mark_signed_external({core_kind:?}) refused without a matching prepared/latched decision token"
                ),
            });
        }
        let sig: [u8; 64] = parse_hex_n(&sig_hex)?;
        inner
            .session
            .mark_signed(core_kind, &sig, last_valid_block_height, &wire, &mut OsRng)
            .map_err(CommonError::from)?;
        if matches_pool {
            inner.pending_pool_action = None;
        }
        if matches_ext {
            inner.pending_external_action = None;
        }
        Ok(())
    }

    pub fn broadcast_raw(&self, wire: Vec<u8>) -> CommonResult<Vec<String>> {
        let inner = self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?;
        inner.router.exec(move |router, _, _| {
            let b = block_on(router.broadcast_all(&wire)).map_err(CommonError::from)?;
            let _ = Route::Safety;
            Ok(b.acks)
        })
    }
}
