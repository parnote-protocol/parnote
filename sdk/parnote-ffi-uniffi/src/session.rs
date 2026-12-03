// SPDX-License-Identifier: MIT OR Apache-2.0
//! `ParnoteSwapSession`: thread-safe UniFFI wrapper around
//! `parnote_sdk_core::swap::engine::SwapSession<FfiWalStorage>`.
//!
//! All state transitions, timing/clock vetoes, WAL durability, and co-sign
//! inspections live exclusively inside `parnote-sdk-core`. Every session is
//! constructed exclusively via `SwapSession::{create_verified, resume_verified,
//! recovered_verified, recovered_from_state_verified}` using a `VerifiedPins`
//! witness.

use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use parnote_sdk_core::{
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
    callbacks::{
        CryptoNoteChainWalletCallback, CryptoNoteChainWalletTwoPhaseCallback, FfiClock, FfiWalStorage, FfiWalletBridge,
        MonotonicClockCallback,
    },
    error::{FfiResult, ParnoteError, guard_ffi},
    router_actor::RouterActor,
    types::{
        FfiCosignRequest, FfiCosignResult, FfiEscrowIxKind, FfiLockVerdict, FfiOwnOutgoing, FfiSignedTransaction,
        FfiStepResult, FfiSwapAction, FfiUserConfirmation, parse_hex_n, parse_pubkey,
    },
};

pub(crate) struct SessionInner {
    pub(crate) session: SwapSession<FfiWalStorage>,
    pub(crate) root: WalletRoot,
    pub(crate) verified_pins: VerifiedPins,
    pub(crate) router: Arc<RouterActor>,
    pub(crate) clock_cb: Option<Arc<dyn MonotonicClockCallback>>,
    pub(crate) recovered_full_terms: bool,
    pub(crate) bound_lock: Option<(String, String)>,
}

/// A live or recovered atomic swap session backed by an encrypted WAL and
/// gated by `VerifiedPins`.
#[derive(uniffi::Object)]
pub struct ParnoteSwapSession {
    inner: Mutex<SessionInner>,
}

impl ParnoteSwapSession {
    pub(crate) fn new(inner: SessionInner) -> Self {
        ParnoteSwapSession { inner: Mutex::new(inner) }
    }

    fn auth_signing_key(inner: &SessionInner) -> SigningKey {
        let idx = inner.session.key_index();
        match inner.session.role() {
            Role::Alice => inner.root.alice_refund_auth(idx),
            Role::Bob => inner.root.bob_claim_auth(idx),
            _ => inner.root.bob_claim_auth(idx),
        }
    }

    fn observe_world(inner: &mut SessionInner, wallet: &FfiWalletBridge) -> FfiResult<Observation> {
        let state_addr = inner.session.addresses().state;
        let escrow_prog = inner.session.deployment().program_id;
        let in_flight_sigs: Vec<[u8; 64]> = inner.session.wal_state().in_flight.iter().map(|f| f.sig).collect();
        let clock = FfiClock::new(inner.clock_cb.clone());
        let device_utc = clock.device_utc();
        let monotonic_ms = clock.monotonic_ms();

        // Causal barrier: fetch quorum height FIRST, then quorum escrow state
        // at minContextSlot >= height.max_slot via `Router::observe_escrow`,
        // then landed signatures.
        let (quorum_height, quorum_obs, landed) = inner.router.exec(move |router, _, _| {
            let (qh, qobs) = match block_on(router.observe_escrow(&state_addr, &escrow_prog)) {
                Ok((h, v)) => {
                    let qh = QuorumHeight {
                        min_block_height: h.min_block_height,
                        max_block_height: h.max_block_height,
                        max_slot: h.max_slot,
                    };
                    let state = match v.data.as_deref() {
                        Some(bytes) => Some(EscrowState::decode(bytes).map_err(ParnoteError::from)?),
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

        // Target-chain observation (fail-closed: None if any target check fails).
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

    fn build_sign_and_send_escrow(
        inner: &mut SessionInner,
        kind: EscrowIxKind,
        ixs: Vec<parnote_sdk_core::solana::message::Instruction>,
        cu_limit: Option<u32>,
        fee_policy: PriorityFeePolicy,
    ) -> FfiResult<String> {
        let payer_sk = inner.root.solana_main_account();
        let payer_pk = parnote_sdk_core::keys::address(&payer_sk);
        let auth_sk = Self::auth_signing_key(inner);
        let auth_pk = parnote_sdk_core::keys::address(&auth_sk);
        let urgent = kind.carries_secret() || kind == EscrowIxKind::Punish;
        let is_retry = inner.session.wal_state().ever_signed.contains(&kind);
        let state_addr = inner.session.addresses().state;
        let prefer_private = kind == EscrowIxKind::OpenSwapPublic;

        // Fetch finalized blockhash, simulate CU if not fixed, and sample priority fee.
        let ixs_for_rpc = ixs.clone();
        let (bh, resolved_cu, unit_price) = inner.router.exec(move |router, _, _| {
            let bh = block_on(router.finalized_blockhash()).map_err(ParnoteError::from)?;
            let cu = match cu_limit {
                Some(fixed) => fixed,
                None => {
                    let sim_p = TxParams {
                        fee_payer: payer_pk,
                        recent_blockhash: bh.blockhash,
                        cu_limit: 200_000,
                        unit_price: 0,
                        tables: Vec::new(),
                    };
                    let sim_tx = parnote_sdk_core::solana::build::for_simulation(&ixs_for_rpc, &sim_p)
                        .map_err(ParnoteError::from)?;
                    match block_on(router.simulate(&sim_tx)) {
                        Ok(sim) if sim.err.is_none() && sim.units_consumed > 0 => {
                            default_limit(sim.units_consumed).unwrap_or(100_000)
                        }
                        _ => 100_000,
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
        let mut tx = unsigned(&ixs, &tx_params).map_err(ParnoteError::from)?;
        if auth_pk == payer_pk {
            tx.sign(&[&payer_sk]).map_err(ParnoteError::from)?;
        } else {
            // Sign with every required signer present in the compiled header.
            let signers: Vec<&SigningKey> = vec![&payer_sk, &auth_sk];
            let req_count = tx.message.header.num_required_signatures as usize;
            let needed: Vec<&SigningKey> = tx.message.static_keys[..req_count]
                .iter()
                .filter_map(|pk| signers.iter().copied().find(|sk| parnote_sdk_core::keys::address(sk) == *pk))
                .collect();
            tx.sign(&needed).map_err(ParnoteError::from)?;
        }
        let wire = tx.serialize();
        let sig = tx.signature();
        let sig_b58 = bs58::encode(sig).into_string();

        // Persist TxSigned BEFORE broadcast (crash-safety invariant).
        inner
            .session
            .mark_signed(kind, &sig, bh.last_valid_block_height, &wire, &mut OsRng)
            .map_err(ParnoteError::from)?;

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
}

#[uniffi::export]
impl ParnoteSwapSession {
    /// Hex-encoded 32-byte `terms_hash` (swap ID).
    pub fn swap_id_hex(&self) -> FfiResult<String> {
        guard_ffi(|| {
            let inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            Ok(hex::encode(&inner.session.addresses().terms_hash))
        })
    }

    /// Base58 `escrow_state` PDA address.
    pub fn state_address(&self) -> FfiResult<String> {
        guard_ffi(|| {
            let inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            Ok(inner.session.addresses().state.to_base58())
        })
    }

    /// Base58 `escrow_vault` PDA address.
    pub fn vault_address(&self) -> FfiResult<String> {
        guard_ffi(|| {
            let inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            Ok(inner.session.addresses().vault.to_base58())
        })
    }

    /// True if this session is running under the conservative recovered-party rules.
    pub fn is_recovered(&self) -> FfiResult<bool> {
        guard_ffi(|| {
            let inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            Ok(inner.session.is_recovered())
        })
    }

    /// True if Bob's `R3-C-I-1` recovery reconstructed full `SwapTerms` against `terms_hash`.
    pub fn has_full_terms(&self) -> FfiResult<bool> {
        guard_ffi(|| {
            let inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            Ok(!inner.session.has_partial_terms())
        })
    }

    /// Compile-time `DEPLOYER_FEE_BPS` from the verified escrow deployment.
    pub fn deployer_fee_bps(&self) -> FfiResult<u16> {
        guard_ffi(|| {
            let inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            Ok(inner.session.deployment().deployer_fee_bps)
        })
    }

    /// Runs one complete crash-safe swap driver tick:
    /// 1. Quorum height -> causal-barrier quorum state read -> landed sigs ->
    ///    target-chain observation via the foreign `CryptoNoteChainWalletCallback`.
    /// 2. `SwapSession::decide` -> `SwapSession::prepare` (WAL writes durable
    ///    before any network/wallet side effect).
    /// 3. Executes the prepared action (`Escrow`, `Rebroadcast`, `Lock`,
    ///    `RelayLock`, `ReconcileLock`, `Sweep`, or returns `Wait`/`NeedsUser`/`Done`).
    ///
    /// Note: For shielded `FundSwapFromPool` / `SettleToPool` transitions that
    /// carry a Groth16 proof, `step` returns `FfiSwapAction::Escrow { kind:
    /// FundSwapFromPool | SettleToPool }` so the caller submits the proved
    /// instruction built by `build_fund_swap_from_pool` / `build_settle_to_pool`.
    pub fn step(
        &self,
        wallet: Arc<dyn CryptoNoteChainWalletCallback>,
        two_phase: Option<Arc<dyn CryptoNoteChainWalletTwoPhaseCallback>>,
    ) -> FfiResult<FfiStepResult> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            let bridge = FfiWalletBridge { core: wallet, two_phase };
            let obs = Self::observe_world(&mut inner, &bridge)?;
            let action = inner.session.decide(&obs, &mut OsRng).map_err(ParnoteError::from)?;
            let ffi_action = FfiSwapAction::from(&action);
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
                    // Caller supplies the Groth16-proved `TransactArgs` via
                    // `submit_fund_swap_from_pool` / `submit_settle_to_pool`.
                }
                Action::Escrow(kind) => {
                    let payer_pk = parnote_sdk_core::keys::address(&inner.root.solana_main_account());
                    let prepared = inner.session.prepare(&action, &payer_pk, &mut OsRng).map_err(ParnoteError::from)?;
                    if let Prepared::Escrow { kind: pk, ixs, cu_limit, fee_policy } = prepared {
                        debug_assert_eq!(pk, *kind);
                        let sig = Self::build_sign_and_send_escrow(&mut inner, pk, ixs, cu_limit, fee_policy)?;
                        tx_signature_b58 = Some(sig);
                    }
                }
                Action::Lock => {
                    let payer_pk = parnote_sdk_core::keys::address(&inner.root.solana_main_account());
                    let prepared = inner.session.prepare(&action, &payer_pk, &mut OsRng).map_err(ParnoteError::from)?;
                    if let Prepared::Lock { split, amount } = prepared {
                        if let Some(built) =
                            block_on(bridge.build_split_lock(&split, amount)).map_err(ParnoteError::from)?
                        {
                            inner
                                .session
                                .mark_lock_built(&built.tx_hash, &built.tx_metadata, &mut OsRng)
                                .map_err(ParnoteError::from)?;
                            let rec = block_on(bridge.relay_lock(&built)).map_err(ParnoteError::from)?;
                            inner.session.mark_lock_sent(&rec.tx_hash, &mut OsRng).map_err(ParnoteError::from)?;
                            lock_tx_hash = Some(rec.tx_hash);
                        } else {
                            let rec =
                                block_on(bridge.send_to_split_address(&split, amount)).map_err(ParnoteError::from)?;
                            inner.session.mark_lock_sent(&rec.tx_hash, &mut OsRng).map_err(ParnoteError::from)?;
                            lock_tx_hash = Some(rec.tx_hash);
                        }
                    }
                }
                Action::RelayLock => {
                    let payer_pk = parnote_sdk_core::keys::address(&inner.root.solana_main_account());
                    let prepared = inner.session.prepare(&action, &payer_pk, &mut OsRng).map_err(ParnoteError::from)?;
                    if let Prepared::RelayLock { tx_hash, tx_metadata } = prepared {
                        let built = BuiltLock { tx_hash, tx_metadata, fee: 0 };
                        let rec = block_on(bridge.relay_lock(&built)).map_err(ParnoteError::from)?;
                        inner.session.mark_lock_sent(&rec.tx_hash, &mut OsRng).map_err(ParnoteError::from)?;
                        lock_tx_hash = Some(rec.tx_hash);
                    }
                }
                Action::ReconcileLock => {
                    let (_, split) = inner.session.split().map_err(ParnoteError::from)?;
                    let own_outgoing = block_on(bridge.own_outgoing_to_split(&split)).map_err(ParnoteError::from)?;
                    let (view, tip) = match obs.target {
                        Some(t) => (t.lock, t.tip),
                        None => (LockVerdict::NotFound, 0),
                    };
                    inner
                        .session
                        .reconcile_lock(&LockReconcile { view, own_outgoing, tip }, &mut OsRng)
                        .map_err(ParnoteError::from)?;
                }
                Action::Sweep => {
                    let payer_pk = parnote_sdk_core::keys::address(&inner.root.solana_main_account());
                    let prepared = inner.session.prepare(&action, &payer_pk, &mut OsRng).map_err(ParnoteError::from)?;
                    if let Prepared::Sweep(req) = prepared {
                        let rec = block_on(bridge.sweep_split_output(&req)).map_err(ParnoteError::from)?;
                        inner.session.mark_sweep_sent(&rec.tx_hashes, &mut OsRng).map_err(ParnoteError::from)?;
                        sweep_tx_hashes = rec.tx_hashes;
                    }
                }
                _ => {}
            }

            Ok(FfiStepResult {
                action: ffi_action,
                tx_signature_b58,
                lock_tx_hash,
                sweep_tx_hashes,
                recovered_full_terms,
            })
        })
    }

    /// Submits a shielded `fund_swap_from_pool` transaction (after `create_swap`
    /// landed in `Unfunded` status) using `PoolAccounts::from_verified` and
    /// `EscrowDeployment::from_verified`, recording `TxSigned` in the WAL before
    /// broadcast.
    pub fn submit_fund_swap_from_pool(
        &self,
        root_history_pubkey: String,
        pool_fee_recipient_pubkey: String,
        transact_args_bytes: Vec<u8>,
        cu_limit: Option<u32>,
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            let root_history = parse_pubkey(&root_history_pubkey)?;
            let pool_fee_recipient = parse_pubkey(&pool_fee_recipient_pubkey)?;
            let pool = PoolAccounts::from_verified(&inner.verified_pins, root_history);
            let deployment = EscrowDeployment::from_verified(&inner.verified_pins).map_err(ParnoteError::from)?;
            let args = TransactArgs::decode(&transact_args_bytes).map_err(ParnoteError::from)?;
            let payer_sk = inner.root.solana_main_account();
            let payer_pk = parnote_sdk_core::keys::address(&payer_sk);
            let addrs = *inner.session.addresses();
            let ix = eix::fund_swap_from_pool(&deployment, &pool, &payer_pk, &addrs, &args, &pool_fee_recipient)
                .map_err(ParnoteError::from)?;
            let sig_b58 = Self::build_sign_and_send_escrow(
                &mut inner,
                EscrowIxKind::FundSwapFromPool,
                vec![ix],
                cu_limit,
                PriorityFeePolicy::default(),
            )?;
            let wire = inner.session.wal_state().in_flight.last().map(|f| f.wire.clone()).unwrap_or_default();
            Ok(FfiSignedTransaction { wire_bytes: wire, signature_b58: sig_b58 })
        })
    }

    /// Submits a shielded `settle_to_pool` transaction using
    /// `PoolAccounts::from_verified` and `EscrowDeployment::from_verified`,
    /// recording `TxSigned` in the WAL before broadcast.
    pub fn submit_settle_to_pool(
        &self,
        root_history_pubkey: String,
        pool_fee_recipient_pubkey: String,
        transact_args_bytes: Vec<u8>,
        cu_limit: Option<u32>,
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            let root_history = parse_pubkey(&root_history_pubkey)?;
            let pool_fee_recipient = parse_pubkey(&pool_fee_recipient_pubkey)?;
            let pool = PoolAccounts::from_verified(&inner.verified_pins, root_history);
            let deployment = EscrowDeployment::from_verified(&inner.verified_pins).map_err(ParnoteError::from)?;
            let args = TransactArgs::decode(&transact_args_bytes).map_err(ParnoteError::from)?;
            let payer_pk = parnote_sdk_core::keys::address(&inner.root.solana_main_account());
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
            .map_err(ParnoteError::from)?;
            let sig_b58 = Self::build_sign_and_send_escrow(
                &mut inner,
                EscrowIxKind::SettleToPool,
                vec![ix],
                cu_limit,
                PriorityFeePolicy::default(),
            )?;
            let wire = inner.session.wal_state().in_flight.last().map(|f| f.wire.clone()).unwrap_or_default();
            Ok(FfiSignedTransaction { wire_bytes: wire, signature_b58: sig_b58 })
        })
    }

    /// Builds and optionally co-signs a `close_settled_state` transaction
    /// (`cosigned == true` for early mutual close, `false` after retention).
    pub fn build_close_settled_state(&self, cosigned: bool) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            let inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            let deployment = EscrowDeployment::from_verified(&inner.verified_pins).map_err(ParnoteError::from)?;
            let terms = inner.session.terms();
            let addrs = inner.session.addresses();
            let ix = eix::close_settled_state(
                &deployment,
                &addrs.state,
                &terms.alice_refund_auth,
                &terms.bob_claim_auth,
                cosigned,
            );
            let payer_sk = inner.root.solana_main_account();
            let payer_pk = parnote_sdk_core::keys::address(&payer_sk);
            let auth_sk = Self::auth_signing_key(&inner);
            let bh =
                inner.router.exec(|router, _, _| block_on(router.finalized_blockhash()).map_err(ParnoteError::from))?;
            let tx_params = TxParams {
                fee_payer: payer_pk,
                recent_blockhash: bh.blockhash,
                cu_limit: 50_000,
                unit_price: 0,
                tables: Vec::new(),
            };
            let mut tx = unsigned(&[ix], &tx_params).map_err(ParnoteError::from)?;
            if cosigned {
                // Partially sign with our own keys; counterparty inspects via `authorize_close`.
                let req_count = tx.message.header.num_required_signatures as usize;
                let keys = tx.message.static_keys[..req_count].to_vec();
                let msg_bytes = tx.message.serialize();
                for sk in [&payer_sk, &auth_sk] {
                    let pk = parnote_sdk_core::keys::address(sk);
                    if keys.contains(&pk) {
                        use ed25519_dalek::Signer;
                        let sig = sk.sign(&msg_bytes).to_bytes();
                        tx.attach_signature(&pk, sig).map_err(ParnoteError::from)?;
                    }
                }
            } else {
                tx.sign(&[&payer_sk]).map_err(ParnoteError::from)?;
            }
            let sig_b58 = bs58::encode(tx.signature()).into_string();
            Ok(FfiSignedTransaction { wire_bytes: tx.serialize(), signature_b58: sig_b58 })
        })
    }

    /// Inspects and co-signs a counterparty `cancel_mutual` message (Section 6.4
    /// item 7). For Bob, `LOCAL_ABORTED` is persisted durably before returning.
    pub fn authorize_cancel(&self, req: FfiCosignRequest) -> FfiResult<FfiCosignResult> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            let msg = Message::decode(&req.message_bytes).map_err(ParnoteError::from)?;
            let own_bh = parse_pubkey(&req.own_blockhash_b58)?.0;
            let clocks = Clocks { now_lo: req.now_lo, now_hi: req.now_hi };
            let clock = FfiClock::new(inner.clock_cb.clone());
            let device_utc = clock.device_utc();
            let dead =
                lock_provably_dead(req.conflicting_self_spend_confirmations, inner.session.terms().target_min_conf);
            let creq = CosignRequest {
                msg: &msg,
                own_blockhash: &own_bh,
                clocks: &clocks,
                device_utc,
                max_fee_lamports: req.max_fee_lamports,
            };
            inner.session.authorize_cancel(&creq, dead, &mut OsRng).map_err(ParnoteError::from)?;
            let auth_sk = Self::auth_signing_key(&inner);
            use ed25519_dalek::Signer;
            let sig = auth_sk.sign(&msg.serialize()).to_bytes();
            Ok(FfiCosignResult {
                signature_bytes: sig.to_vec(),
                signer_pubkey: parnote_sdk_core::keys::address(&auth_sk).to_base58(),
            })
        })
    }

    /// Inspects and co-signs a counterparty early `close_settled_state` message
    /// (Section 6.4 item 12), verifying quorum `vault_settled` on chain first.
    pub fn authorize_close(&self, req: FfiCosignRequest) -> FfiResult<FfiCosignResult> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            let msg = Message::decode(&req.message_bytes).map_err(ParnoteError::from)?;
            let own_bh = parse_pubkey(&req.own_blockhash_b58)?.0;
            let clocks = Clocks { now_lo: req.now_lo, now_hi: req.now_hi };
            let clock = FfiClock::new(inner.clock_cb.clone());
            let device_utc = clock.device_utc();

            // Check quorum `vault_settled` directly from >= 2 finalized operators.
            let state_addr = inner.session.addresses().state;
            let escrow_prog = inner.session.deployment().program_id;
            let quorum_settled = inner.router.exec(move |router, _, _| {
                let view =
                    block_on(router.finalized_view_at(&state_addr, &escrow_prog, None)).map_err(ParnoteError::from)?;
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
            inner.session.authorize_close(&creq, quorum_settled, &mut OsRng).map_err(ParnoteError::from)?;
            let auth_sk = Self::auth_signing_key(&inner);
            use ed25519_dalek::Signer;
            let sig = auth_sk.sign(&msg.serialize()).to_bytes();
            Ok(FfiCosignResult {
                signature_bytes: sig.to_vec(),
                signer_pubkey: parnote_sdk_core::keys::address(&auth_sk).to_base58(),
            })
        })
    }

    /// Records the user's explicit confirmation for an `Action::NeedsUser` prompt.
    pub fn confirm_user(&self, confirmation: FfiUserConfirmation) -> FfiResult<()> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            inner.session.confirm_user(confirmation.into(), &mut OsRng).map_err(ParnoteError::from)
        })
    }

    /// Manually reconciles an `INTENT_TARGET_LOCK` against explicit target-chain
    /// facts (for hosts driving custom lock loops outside `step`).
    pub fn reconcile_lock(&self, view: FfiLockVerdict, own_outgoing: FfiOwnOutgoing, tip: u64) -> FfiResult<()> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            inner
                .session
                .reconcile_lock(
                    &LockReconcile { view: view.into(), own_outgoing: own_outgoing.into(), tip },
                    &mut OsRng,
                )
                .map_err(ParnoteError::from)
        })
    }

    /// Records a confirmed sweep receipt hash in the WAL.
    pub fn mark_sweep_confirmed(&self, tx_hash: String) -> FfiResult<()> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            inner.session.mark_sweep_confirmed(&tx_hash, &mut OsRng).map_err(ParnoteError::from)
        })
    }

    /// Reports an opening error (`StateAlreadyExists` on `Unfunded` -> `Renegotiate`).
    pub fn on_open_failed(&self, kind: FfiEscrowIxKind, custom_code: Option<u32>) -> FfiResult<()> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            let core_kind = EscrowIxKind::try_from(kind)?;
            let state_addr = inner.session.addresses().state;
            let escrow_prog = inner.session.deployment().program_id;
            let observed = inner.router.exec(move |router, _, _| {
                let view =
                    block_on(router.finalized_view_at(&state_addr, &escrow_prog, None)).map_err(ParnoteError::from)?;
                let state = match view.data.as_deref() {
                    Some(bytes) => Some(EscrowState::decode(bytes).map_err(ParnoteError::from)?),
                    None => None,
                };
                Ok(state)
            })?;
            inner
                .session
                .on_open_failed(core_kind, custom_code, observed.as_ref(), &mut OsRng)
                .map_err(ParnoteError::from)
        })
    }

    /// Records a externally signed escrow transaction in the WAL before sending.
    pub fn mark_signed_external(
        &self,
        kind: FfiEscrowIxKind,
        sig_hex: String,
        last_valid_block_height: u64,
        wire: Vec<u8>,
    ) -> FfiResult<()> {
        guard_ffi(|| {
            let mut inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            let core_kind = EscrowIxKind::try_from(kind)?;
            let sig: [u8; 64] = parse_hex_n(&sig_hex)?;
            inner
                .session
                .mark_signed(core_kind, &sig, last_valid_block_height, &wire, &mut OsRng)
                .map_err(ParnoteError::from)
        })
    }

    /// Broadcasts a raw signed transaction on the router's safety/fan-out route.
    pub fn broadcast_raw(&self, wire: Vec<u8>) -> FfiResult<Vec<String>> {
        guard_ffi(|| {
            let inner =
                self.inner.lock().map_err(|_| ParnoteError::Other { message: "session lock poisoned".into() })?;
            inner.router.exec(move |router, _, _| {
                let b = block_on(router.broadcast_all(&wire)).map_err(ParnoteError::from)?;
                let _ = Route::Safety;
                Ok(b.acks)
            })
        })
    }
}
