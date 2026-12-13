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

use std::{
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex, MutexGuard, TryLockError},
    thread::{self, ThreadId},
};

use ed25519_dalek::{Signer, SigningKey};
use parnote_sdk_core::{
    consts::{CU_MAX_REQUEST, CU_TRANSACT_PATH_LIMIT},
    escrow::{
        Status,
        ix::{self as eix, EscrowDeployment, EscrowIxKind},
        state::EscrowState,
    },
    hex,
    keys::WalletRoot,
    pins::VerifiedPins,
    pool::{PoolAccounts, TransactArgs},
    solana::{
        build::{TxParams, unsigned, unsigned_memo_with_fallback},
        compute_budget::{
            DEADLINE_IX_CU_LIMIT, DEADLINE_IX_WITH_MEMO_CU_LIMIT, PriorityFeePolicy, claim_memo_fee_policy,
            default_limit,
        },
        message::{Message, decode_transaction},
        pubkey::{Pubkey, well_known},
        rent::check_credit,
    },
    swap::{
        engine::{
            Action, CosignRequest, LockReconcile, Observation, Prepared, QuorumHeight, QuorumObs, SwapSession,
            TargetObs, asset_wire_tag,
        },
        rules::{Clocks, lock_provably_dead},
        wal::{Role, SecretKind},
    },
    wallet::{BuiltLock, CryptoNoteChainWallet, LockVerdict, SWEEP_MIN_CONF},
};

use crate::{
    callbacks::{CommonWalletBridge, HostFeePayerCallback, HostWalletCallback, HostWalletTwoPhaseCallback},
    clock::SharedFfiClock,
    error::{CommonError, CommonResult},
    router_actor::RouterActor,
    rt::{OsRng, block_on},
    types::{
        CommonCosignRequest, CommonCosignResult, CommonEscrowIxKind, CommonLockVerdict, CommonOwnOutgoing,
        CommonSignedTransaction, CommonStepResult, CommonSwapAction, CommonUserConfirmation, parse_hex_n, parse_pubkey,
    },
    wal_storage::FfiWalStorage,
    wallet_state::KeyAllocatorManager,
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
    pub key_allocator: Arc<Mutex<KeyAllocatorManager>>,
    pub key_evidenced_recorded: bool,
    pub recovered_full_terms: bool,
    pub bound_lock: Option<(String, String)>,
    pub settle_shielded: bool,
    pub forbid_main_account_linkage: bool,
    pub fee_payer_cb: Option<Arc<dyn HostFeePayerCallback>>,
    pub pending_pool_action: Option<EscrowIxKind>,
    pub pending_external_action: Option<EscrowIxKind>,
    pub issued_cosign_blockhashes: Vec<[u8; 32]>,
    pub last_deployer_fee_recipient_unpayable: bool,
    /// Sticky: a quorum observation in this process has shown the escrow
    /// funded on chain (any status other than `Unfunded`). Re-derived from
    /// the chain on the first step after a restart (audit `O-F3`).
    pub escrow_funded_seen: bool,
}

struct SessionOwnerGuard<'a> {
    owner: &'a Mutex<Option<ThreadId>>,
}

impl Drop for SessionOwnerGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.owner.lock() {
            *g = None;
        }
    }
}

struct LockedSession<'a> {
    // Field drop order: clear `active_owner_thread` BEFORE unlocking `inner`.
    _owner_guard: SessionOwnerGuard<'a>,
    inner: MutexGuard<'a, SessionInner>,
}

impl Deref for LockedSession<'_> {
    type Target = SessionInner;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for LockedSession<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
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
    include_oracle_memo: bool,
    oracle_memo: Option<String>,
    // P32-F-I-04: track owning thread and router worker thread to refuse
    // re-entrant non-cached calls from host callbacks instead of deadlocking.
    router_worker_thread_id: ThreadId,
    active_owner_thread: Mutex<Option<ThreadId>>,
    inner: Mutex<SessionInner>,
}

impl CommonSwapSession {
    pub fn new(inner: SessionInner) -> Self {
        let swap_id_hex = hex::encode(&inner.session.addresses().terms_hash);
        let state_address = inner.session.addresses().state.to_base58();
        let vault_address = inner.session.addresses().vault.to_base58();
        let deployer_fee_bps = inner.session.deployment().deployer_fee_bps;
        let include_oracle_memo = inner.session.include_oracle_memo();
        let oracle_memo = inner.session.oracle_memo().map(String::from);
        let router_worker_thread_id = inner.router.worker_thread_id();
        CommonSwapSession {
            swap_id_hex,
            state_address,
            vault_address,
            deployer_fee_bps,
            include_oracle_memo,
            oracle_memo,
            router_worker_thread_id,
            active_owner_thread: Mutex::new(None),
            inner: Mutex::new(inner),
        }
    }

    fn lock_inner(&self) -> CommonResult<LockedSession<'_>> {
        let tid = thread::current().id();
        {
            let owner = self
                .active_owner_thread
                .lock()
                .map_err(|_| CommonError::Other { message: "session owner mutex poisoned".into() })?;
            if *owner == Some(tid) {
                return Err(CommonError::Refused {
                    message: "re-entrant call into ParnoteSwapSession from host callback is forbidden".into(),
                });
            }
        }
        let guard = if tid == self.router_worker_thread_id {
            match self.inner.try_lock() {
                Ok(g) => g,
                Err(TryLockError::WouldBlock) => {
                    return Err(CommonError::Refused {
                        message: "re-entrant call into ParnoteSwapSession from router worker callback is forbidden"
                            .into(),
                    });
                }
                Err(TryLockError::Poisoned(_)) => {
                    return Err(CommonError::Other { message: "session lock poisoned".into() });
                }
            }
        } else {
            self.inner.lock().map_err(|_| CommonError::Other { message: "session lock poisoned".into() })?
        };
        {
            let mut owner = self
                .active_owner_thread
                .lock()
                .map_err(|_| CommonError::Other { message: "session owner mutex poisoned".into() })?;
            *owner = Some(tid);
        }
        Ok(LockedSession { _owner_guard: SessionOwnerGuard { owner: &self.active_owner_thread }, inner: guard })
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
                | EscrowIxKind::CloseUnfunded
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

    /// Selects the fee payer for `kind` (`P32-C-P0-2`, `P32-F-P2-07`), enforcing:
    /// 1. Reads rent floor via `rent_floor_safety()` (`skip_registry = true`)
    ///    and candidate balances via `router.quorum_balances(...)` (backed by
    ///    `quorum_accounts`, never a single untrusted `Route::Generic` registry node).
    /// 2. Prefers `auth_sk` for `Claim`/`Punish`/`SettlePublic`/`SettleToPool`/
    ///    `SetReady`/`Refund`/`CloseSettledState`/`CloseUnfunded` whenever
    ///    `auth_balance >= rent_floor + 5_000 + fee_policy.max_total_lamports`.
    /// 3. Otherwise uses `fee_payer_cb` if provided.
    /// 4. Otherwise falls back to `solana_main_account` ONLY if
    ///    `!forbid_main_account_linkage`.
    /// 5. For `Refund`, NEVER refuses when any allowed payer covers
    ///    `rent_floor + 5_000` (capping the priority fee to available balance).
    ///    For other `require_funded` actions (initial `Claim`), refuses before
    ///    writing `SECRET_BROADCAST` if no allowed payer covers full `needed`.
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
        let query_main = !forbid_main && ext_pk_opt.is_none();

        let (rent_lamports, auth_bal, ext_bal, main_bal, bal_read_ok) =
            inner.router.exec_high(move |router, _, _| {
                let rent = block_on(router.rent_floor_safety()).map_err(CommonError::from)?.lamports();
                let mut keys = Vec::with_capacity(3);
                let auth_idx = if check_auth {
                    let idx = keys.len();
                    keys.push(auth_pk);
                    Some(idx)
                } else {
                    None
                };
                let ext_idx = ext_pk_opt.map(|epk| {
                    let idx = keys.len();
                    keys.push(epk);
                    idx
                });
                let main_idx = if query_main {
                    let idx = keys.len();
                    keys.push(main_pk);
                    Some(idx)
                } else {
                    None
                };
                let (bals, ok) = if keys.is_empty() {
                    (Vec::new(), true)
                } else if require_funded {
                    (block_on(router.quorum_balances(&keys)).map_err(CommonError::from)?, true)
                } else {
                    match block_on(router.quorum_balances(&keys)) {
                        Ok(b) => (b, true),
                        Err(_) => (vec![0; keys.len()], false),
                    }
                };
                let ab = auth_idx.and_then(|i| bals.get(i).copied()).unwrap_or(0);
                let eb = ext_idx.and_then(|i| bals.get(i).copied()).unwrap_or(0);
                let mb = main_idx.and_then(|i| bals.get(i).copied()).unwrap_or(0);
                Ok((rent, ab, eb, mb, ok))
            })?;

        let min_keep_and_base = rent_lamports.saturating_add(BASE_SIGNATURE_FEE_LAMPORTS);
        let needed = min_keep_and_base.saturating_add(fee_policy.max_total_lamports);
        let cap_for = |bal: u64| -> PriorityFeePolicy {
            let mut capped = *fee_policy;
            capped.max_total_lamports = capped.max_total_lamports.min(bal.saturating_sub(min_keep_and_base));
            capped
        };

        if check_auth && auth_bal >= needed {
            return Ok((SelectedFeePayer::AuthKey(auth_sk), *fee_policy));
        }

        if let Some((ext_pk, cb)) = ext_info {
            if ext_bal >= needed || !require_funded {
                // P32-R3-F-I-06: when balance quorum read fails on a non-funding-gated
                // action, preserve the configured fee policy instead of clamping to 0.
                let policy = if ext_bal >= needed || !bal_read_ok { *fee_policy } else { cap_for(ext_bal) };
                return Ok((SelectedFeePayer::External { pubkey: ext_pk, cb }, policy));
            }
            if kind == EscrowIxKind::Refund {
                if check_auth && auth_bal >= min_keep_and_base {
                    return Ok((SelectedFeePayer::AuthKey(auth_sk), cap_for(auth_bal)));
                }
                if ext_bal >= min_keep_and_base {
                    return Ok((SelectedFeePayer::External { pubkey: ext_pk, cb }, cap_for(ext_bal)));
                }
            }
            return Err(CommonError::Refused {
                message: format!(
                    "external fee payer {ext_pk} balance ({ext_bal}) below required {needed} lamports for {kind:?}"
                ),
            });
        }

        if forbid_main {
            // For Refund or post-SECRET_BROADCAST retry, never refuse when
            // auth_sk covers rent + base fee: cap priority fee to balance.
            if (kind == EscrowIxKind::Refund || !require_funded) && check_auth && auth_bal >= min_keep_and_base {
                return Ok((SelectedFeePayer::AuthKey(auth_sk), cap_for(auth_bal)));
            }
            return Err(CommonError::Refused {
                message: format!(
                    "shielded swap forbids solana_main_account fee-payer linkage for {kind:?}; fund swap authority (balance {auth_bal} < {needed}) or supply HostFeePayerCallback"
                ),
            });
        }

        if main_bal >= needed {
            return Ok((SelectedFeePayer::MainAccount(main_sk), *fee_policy));
        }

        // P32-F-P2-07: for Refund, never refuse when any allowed payer covers
        // rent + 5_000; cap priority fee to available balance.
        if kind == EscrowIxKind::Refund {
            if check_auth && auth_bal >= min_keep_and_base {
                return Ok((SelectedFeePayer::AuthKey(auth_sk), cap_for(auth_bal)));
            }
            if main_bal >= min_keep_and_base {
                return Ok((SelectedFeePayer::MainAccount(main_sk), cap_for(main_bal)));
            }
        }

        if require_funded {
            return Err(CommonError::Refused {
                message: format!(
                    "underfunded fee payer for {kind:?}: auth balance ({auth_bal}) and main account balance ({main_bal}) are both below required {needed} lamports; refusing before SECRET_BROADCAST"
                ),
            });
        }

        // Post-SECRET_BROADCAST zero-SOL-main retry fallback: if main account has
        // less than rent+base while auth_sk can still pay base fee, stay on auth_sk
        // with capped priority fee rather than failing on an empty main account.
        if check_auth && main_bal < min_keep_and_base && auth_bal >= min_keep_and_base {
            return Ok((SelectedFeePayer::AuthKey(auth_sk), cap_for(auth_bal)));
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

    /// Observes the world for one `decide` call.
    ///
    /// `G3-F16`: the target-chain observation runs FIRST. A remote
    /// `check_lock_output` (ephemeral view-wallet restore) can take tens of
    /// seconds, and `mark_signed` bounds `lastValidBlockHeight` by the quorum
    /// height of this observation plus `150 + LVBH_SLACK_BLOCKS` blocks. The
    /// Solana reads (device clocks, quorum height, escrow view, landed
    /// signatures) therefore happen last, so the finalized blockhash that
    /// `build_sign_and_send_escrow` fetches right after `decide` is never
    /// older than the height it is checked against, however slow the
    /// target chain is. The target observation depends only on the session
    /// and its WAL (`lock_check_request`, `bound_lock`, `sweep_sent`), never
    /// on the Solana view, so the order does not change any decision input.
    fn observe_world(inner: &mut SessionInner, wallet: &CommonWalletBridge) -> CommonResult<Observation> {
        let bound = inner.bound_lock.clone();
        let sweep_sent = inner.session.wal_state().sweep_sent.clone();
        // P32-F-I-07: when `lock_check_request` cannot be built, report
        // `target = None` rather than synthesizing `LockVerdict::NotFound`.
        let target = match inner.session.lock_check_request(bound).ok() {
            Some(req) => block_on(async {
                let tip = wallet.get_chain_tip().await.ok()?;
                let paused = wallet.is_chain_paused().await.ok()?;
                let lock = wallet.check_lock_output(&req).await.ok()?;
                let sweep_confirmed = if sweep_sent.is_empty() {
                    None
                } else {
                    wallet.sweep_confirmed(&sweep_sent, SWEEP_MIN_CONF).await.ok().flatten()
                };
                Some(TargetObs { tip, paused, lock, sweep_confirmed })
            }),
            None => None,
        };
        if let Some(TargetObs { lock: LockVerdict::Confirmed { ref tx_hash, ref output_key, .. }, .. }) = target {
            inner.bound_lock = Some((tx_hash.clone(), output_key.clone()));
        }

        let state_addr = inner.session.addresses().state;
        let escrow_prog = inner.session.deployment().program_id;
        let bob_claim_auth = inner.session.terms().bob_claim_auth;
        let dfr_addr = inner.session.deployment().deployer_fee_recipient;
        let in_flight_sigs: Vec<[u8; 64]> = inner.session.wal_state().in_flight.iter().map(|f| f.sig).collect();
        let claim_secret_pending = inner.session.wal_state().secret == Some(SecretKind::Claim);
        // P32-C-P0-1 / P32-F-P2-04: use persistent shared clock and propagate callback errors cleanly.
        // Read after the target observation so the device clock is compared
        // with quorum clocks taken at the same moment (`G3-F16`).
        let device_utc = inner.clock.checked_device_utc()?;
        let monotonic_ms = inner.clock.checked_monotonic_ms()?;

        let (quorum_height, quorum_obs, landed, bob_unpayable, dfr_unpayable, last_restart_slot, safety_slot) =
            inner.router.exec_high(move |router, _, _| {
                // `LastRestartSlot` comes from the same `getMultipleAccounts`
                // call as the escrow state and the clock (one context slot).
                let mut last_restart_slot = None;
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
                        last_restart_slot = v.last_restart_slot;
                        (Some(qh), Some(qobs))
                    }
                    Err(_) => (None, None),
                };
                let landed = if in_flight_sigs.is_empty() {
                    Vec::new()
                } else {
                    block_on(router.quorum_landed(&in_flight_sigs)).unwrap_or_default()
                };
                let need_unpayable = matches!(
                    qobs.as_ref().and_then(|q| q.state.as_ref()),
                    Some(s) if s.status() == Status::Open || (s.status().is_terminal() && !s.vault_settled())
                );
                let (bob_unp, dfr_unp) = if need_unpayable {
                    let bob_u = match block_on(router.quorum_accounts_unpayable(&[bob_claim_auth])) {
                        Ok(flags) if flags.len() == 1 => flags[0],
                        _ => false,
                    };
                    let dfr_u = block_on(router.quorum_fee_recipient_unpayable(&dfr_addr)).unwrap_or(false);
                    (bob_u, dfr_u)
                } else {
                    (false, false)
                };
                // Without a quorum view, a single reachable safety-route
                // endpoint still proves slot progress for `claim` retries.
                let safety_slot =
                    if qobs.is_none() && claim_secret_pending { block_on(router.safety_max_slot()) } else { None };
                Ok((qh, qobs, landed, bob_unp, dfr_unp, last_restart_slot, safety_slot))
            })?;
        inner.last_deployer_fee_recipient_unpayable = dfr_unpayable;

        Ok(Observation {
            quorum: quorum_obs,
            quorum_height,
            landed,
            device_utc,
            monotonic_ms,
            target,
            bob_claim_auth_unpayable: bob_unpayable,
            deployer_fee_recipient_unpayable: dfr_unpayable,
            last_restart_slot,
            safety_slot,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_sign_and_send_escrow(
        inner: &mut SessionInner,
        kind: EscrowIxKind,
        ixs: Vec<parnote_sdk_core::solana::message::Instruction>,
        cu_limit: Option<u32>,
        fee_policy: PriorityFeePolicy,
        claim_base_policy: Option<PriorityFeePolicy>,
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
        let state_addr = inner.session.addresses().state;
        let prefer_private = kind == EscrowIxKind::OpenSwapPublic;
        let is_memo_claim =
            kind == EscrowIxKind::Claim && ixs.len() == 2 && ixs[1].program_id == well_known::spl_memo_v2();
        let payout_amount = inner.session.terms().payout_amount;

        let ixs_for_rpc = ixs.clone();
        let (bh, resolved_cu, unit_price, keep_memo_claim) = inner.router.exec_high(move |router, _, _| {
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
            if is_memo_claim {
                // M1-P2-02: compute per-CU unit price against the non-memo ceiling
                // (`DEADLINE_IX_CU_LIMIT`) so a memo-bearing claim NEVER bids less
                // per CU than the memo-less variant. If scaling the total budget
                // exceeds the payout-relative cap or payer balance cap, omit memo.
                let base_cu = DEADLINE_IX_CU_LIMIT;
                let base_pol = claim_base_policy.unwrap_or(fee_policy);
                let price = block_on(router.bounded_unit_price_urgent(&[state_addr], base_cu, &base_pol, true))
                    .unwrap_or_else(|_| base_pol.cap_price(base_cu));
                let scaled_ok =
                    claim_memo_fee_policy(&base_pol, payout_amount, base_cu, cu, Some(fee_policy.max_total_lamports))
                        .is_some_and(|scaled| {
                            let memo_total = (price as u128 * cu as u128).div_ceil(1_000_000);
                            memo_total <= scaled.max_total_lamports as u128
                        });
                if scaled_ok { Ok((bh, cu, price, true)) } else { Ok((bh, base_cu, price, false)) }
            } else {
                // P32-F-I-09: apply `cap_price` on the first escalated attempt as
                // well as retries, never falling back to 0 on an urgent fee query.
                let price = if urgent {
                    block_on(router.bounded_unit_price_urgent(&[state_addr], cu, &fee_policy, true))
                        .unwrap_or_else(|_| fee_policy.cap_price(cu))
                } else {
                    block_on(router.bounded_unit_price(&[state_addr], cu, &fee_policy)).unwrap_or(0)
                };
                Ok((bh, cu, price, true))
            }
        })?;

        let tx_params = TxParams {
            fee_payer: payer_pk,
            recent_blockhash: bh.blockhash,
            cu_limit: resolved_cu,
            unit_price,
            tables: Vec::new(),
        };
        let mut tx = if ixs.len() == 2 && ixs[1].program_id == well_known::spl_memo_v2() {
            if is_memo_claim && !keep_memo_claim {
                unsigned(std::slice::from_ref(&ixs[0]), &tx_params).map_err(CommonError::from)?
            } else {
                let (t, attached) =
                    unsigned_memo_with_fallback(&ixs[0], Some(&ixs[1]), &tx_params).map_err(CommonError::from)?;
                if is_memo_claim && !attached {
                    let fallback_params = TxParams { cu_limit: DEADLINE_IX_CU_LIMIT, ..tx_params };
                    unsigned(std::slice::from_ref(&ixs[0]), &fallback_params).map_err(CommonError::from)?
                } else {
                    t
                }
            }
        } else {
            unsigned(&ixs, &tx_params).map_err(CommonError::from)?
        };
        Self::sign_transaction(&mut tx, payer, &auth_sk, false)?;

        let wire = tx.serialize();
        let sig = tx.signature();
        let sig_b58 = bs58::encode(sig).into_string();

        // Persist TxSigned BEFORE broadcast (crash-safety invariant).
        inner
            .session
            .mark_signed(kind, &sig, bh.last_valid_block_height, &wire, &mut OsRng)
            .map_err(CommonError::from)?;

        inner.router.exec_high(move |router, _, _| {
            if kind == EscrowIxKind::Claim {
                // `claim` strictly submits with `maxRetries: 0` and `skipPreflight: false`.
                let _ = block_on(router.broadcast_claim(&wire));
            } else if prefer_private {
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

    pub fn include_oracle_memo(&self) -> bool {
        self.include_oracle_memo
    }

    pub fn oracle_memo(&self) -> Option<String> {
        self.oracle_memo.clone()
    }

    pub fn is_recovered(&self) -> CommonResult<bool> {
        let inner = self.lock_inner()?;
        Ok(inner.session.is_recovered())
    }

    /// Durably adopts the recovered-party rules of `ESCROW_ED25519.md`
    /// Section 6.4 item 5 (idempotent): Alice never signs `set_ready`, Bob
    /// never co-signs `cancel_mutual`. For embedders that cannot prove the WAL
    /// head against rollback, or that never lock (seed-only recovery).
    pub fn adopt_recovered_rules(&self, reason: String) -> CommonResult<()> {
        let mut inner = self.lock_inner()?;
        inner.session.adopt_recovered_rules(&reason, &mut OsRng).map_err(CommonError::from)
    }

    /// The swap's exact wire asset (`"ZPH"`, `"ZSD"`, `"ZRS"` or `"ZYS"`),
    /// derived from the WAL-authenticated `SwapTerms` (Phase 3.5b audit R1
    /// `P1-02` / `P1-06`). Never derive it from an unauthenticated sidecar.
    pub fn wire_asset(&self) -> CommonResult<String> {
        let inner = self.lock_inner()?;
        asset_wire_tag(inner.session.terms()).map_err(CommonError::from)
    }

    /// The swap's `asset_chain_tag` (for example `"zephyr:ZSD"`) from the
    /// WAL-authenticated `SwapTerms`.
    pub fn asset_chain_tag(&self) -> CommonResult<String> {
        let inner = self.lock_inner()?;
        Ok(inner.session.terms().asset_chain_tag.as_str().into())
    }

    /// The canonical `SwapTerms` bytes (hex) from the WAL-authenticated
    /// session, for embedders that cache terms in an unauthenticated sidecar.
    pub fn terms_hex(&self) -> CommonResult<String> {
        let inner = self.lock_inner()?;
        Ok(hex::encode(&inner.session.terms().to_bytes()))
    }

    /// The swap's `target_amount` (target-chain atomic units) from the
    /// WAL-authenticated `SwapTerms`.
    pub fn target_amount(&self) -> CommonResult<u64> {
        let inner = self.lock_inner()?;
        Ok(inner.session.terms().target_amount)
    }

    /// `true` once this WAL durably records the target-chain lock as sent
    /// (`TARGET_LOCK_SENT`), including a lock adopted by reconciliation.
    pub fn target_lock_sent(&self) -> CommonResult<bool> {
        let inner = self.lock_inner()?;
        Ok(inner.session.wal_state().lock_tx.is_some())
    }

    /// The swap's target-chain split address string, derived from the
    /// WAL-authenticated terms (lets an embedder restore a wallet-worker pin
    /// before the first step after a restart, audit `O-F1`).
    pub fn split_address(&self) -> CommonResult<String> {
        let inner = self.lock_inner()?;
        let (_, split) = inner.session.split().map_err(CommonError::from)?;
        Ok(crate::types::CommonSplitAddress::from_core(&split).address)
    }

    /// `true` once the escrow has been observed funded on chain: a quorum
    /// observation in this process showed `Open`, `Ready` or any settled
    /// status, or the WAL durably records a settled terminal status. A
    /// broadcast that never landed never makes this `true` (audit `O-F3`).
    pub fn escrow_funded_on_chain(&self) -> CommonResult<bool> {
        let inner = self.lock_inner()?;
        let wal_settled = inner.session.wal_state().terminal.is_some_and(|t| t != Status::Unfunded);
        Ok(inner.escrow_funded_seen || wal_settled)
    }

    pub fn has_full_terms(&self) -> CommonResult<bool> {
        let inner = self.lock_inner()?;
        Ok(!inner.session.has_partial_terms())
    }

    /// Fetches a finalized blockhash from the router and remembers it on this
    /// session for upcoming co-sign requests (`P32-F-I-05`).
    pub fn fetch_cosign_blockhash(&self) -> CommonResult<String> {
        let mut inner = self.lock_inner()?;
        let bh =
            inner.router.exec_high(|router, _, _| block_on(router.finalized_blockhash()).map_err(CommonError::from))?;
        if !inner.issued_cosign_blockhashes.contains(&bh.blockhash) {
            if inner.issued_cosign_blockhashes.len() >= 16 {
                inner.issued_cosign_blockhashes.remove(0);
            }
            inner.issued_cosign_blockhashes.push(bh.blockhash);
        }
        Ok(bs58::encode(bh.blockhash).into_string())
    }

    pub fn step(
        &self,
        wallet: Arc<dyn HostWalletCallback>,
        two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
    ) -> CommonResult<CommonStepResult> {
        let mut inner = self.lock_inner()?;
        // R2-P32-C-I-1 / P32-F-I-06: clear stale pool decision latch at the top
        // of every step so an earlier FundSwapFromPool/SettleToPool never survives
        // across Wait/NeedsUser/Done.
        inner.pending_pool_action = None;

        // The bridge is bound to the swap's exact wire asset from its
        // WAL-authenticated terms (Phase 3.5b audit R1 `P1-02`).
        let asset_type = asset_wire_tag(inner.session.terms()).map_err(CommonError::from)?;
        let bridge = CommonWalletBridge { core: wallet, two_phase, asset_type };
        let obs = Self::observe_world(&mut inner, &bridge)?;
        // Audit `O-F3`: latch the funded-on-chain evidence from the agreeing
        // quorum only, never from a local broadcast.
        if let Some(state) = obs.quorum.as_ref().and_then(|q| q.state.as_ref())
            && state.status() != Status::Unfunded
        {
            inner.escrow_funded_seen = true;
        }

        // P32-F-P2-02 / R3-P32-C-P2-2 / P32-R3-F-I-04: record durable on-chain
        // evidence in KeyIndexAllocator whenever quorum observes a relevant
        // EscrowState, skipping (Role::Bob, Status::Unfunded) because neither
        // create_swap nor close_unfunded references bob_claim_auth. Persistence
        // errors are best-effort here so a transiently failing KeyAllocatorStore
        // never stalls a live claim/refund (it retries on the next step).
        if !inner.key_evidenced_recorded
            && let Some(state) = obs.quorum.as_ref().and_then(|q| q.state.as_ref())
        {
            let role = inner.session.role();
            if !(role == Role::Bob && state.status() == Status::Unfunded) {
                let key_index = inner.session.key_index();
                let recorded = inner
                    .key_allocator
                    .lock()
                    .is_ok_and(|mut alloc| alloc.record_on_chain_evidence(role, key_index).is_ok());
                if recorded {
                    inner.key_evidenced_recorded = true;
                }
            }
        }

        let action = inner.session.decide(&obs, &mut OsRng).map_err(CommonError::from)?;
        let mut ffi_action = CommonSwapAction::from(&action);
        let recovered_full_terms = inner.recovered_full_terms;

        let mut tx_signature_b58 = None;
        let mut lock_tx_hash = None;
        let mut sweep_tx_hashes = Vec::new();

        match &action {
            Action::Wait(_) | Action::NeedsUser(_) | Action::Done(_) => {}
            Action::Rebroadcast { kind, txs } => {
                let is_claim = *kind == EscrowIxKind::Claim;
                let txs_owned = txs.clone();
                inner.router.exec_high(move |router, _, _| {
                    for wire in txs_owned {
                        if is_claim {
                            let _ = block_on(router.broadcast_claim(&wire));
                        } else {
                            let _ = block_on(router.broadcast_all(&wire));
                        }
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
                let is_initial_secret = kind.carries_secret() && inner.session.wal_state().secret.is_none();
                let attempt = inner.session.wal_state().ever_signed.iter().filter(|k| *k == kind).count() as u32;
                let base_policy = if kind.carries_secret() || *kind == EscrowIxKind::Punish {
                    let secs_left = Self::estimate_secs_left(&inner, *kind, &obs);
                    PriorityFeePolicy::deadline_aware(inner.session.terms().payout_amount, secs_left, attempt)
                } else {
                    PriorityFeePolicy::default()
                };
                // M1-P2-02: if initial memo-bearing `claim` scales total fee budget,
                // prefer selecting a fee payer that can cover the scaled budget,
                // falling back to `base_policy` (omitting memo) rather than refusing.
                let scaled_claim_preview = if *kind == EscrowIxKind::Claim
                    && is_initial_secret
                    && attempt == 0
                    && inner.session.include_oracle_memo()
                {
                    claim_memo_fee_policy(
                        &base_policy,
                        inner.session.terms().payout_amount,
                        DEADLINE_IX_CU_LIMIT,
                        DEADLINE_IX_WITH_MEMO_CU_LIMIT,
                        None,
                    )
                } else {
                    None
                };
                // P32-C-P0-2: select and verify fee payer BEFORE `prepare()` so
                // an underfunded initial Claim/Refund fails closed before writing
                // `SECRET_BROADCAST`.
                let (payer, effective_policy) = match scaled_claim_preview {
                    Some(scaled_pol) => match Self::select_fee_payer(&inner, *kind, &scaled_pol, is_initial_secret) {
                        Ok(res) => res,
                        Err(_) => Self::select_fee_payer(&inner, *kind, &base_policy, is_initial_secret)?,
                    },
                    None => Self::select_fee_payer(&inner, *kind, &base_policy, is_initial_secret)?,
                };
                let payer_pk = payer.pubkey();
                let prepared = inner.session.prepare(&action, &payer_pk, &mut OsRng).map_err(CommonError::from)?;
                if let Prepared::Escrow { kind: pk, ixs, cu_limit, fee_policy, escalated } = prepared {
                    debug_assert_eq!(pk, *kind);
                    let mut final_policy = fee_policy;
                    final_policy.max_total_lamports =
                        final_policy.max_total_lamports.min(effective_policy.max_total_lamports);
                    let claim_base = if pk == EscrowIxKind::Claim {
                        let mut bp = base_policy;
                        bp.max_total_lamports = bp.max_total_lamports.min(effective_policy.max_total_lamports);
                        Some(bp)
                    } else {
                        None
                    };
                    let sig = Self::build_sign_and_send_escrow(
                        &mut inner,
                        pk,
                        ixs,
                        cu_limit,
                        final_policy,
                        claim_base,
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
        let mut inner = self.lock_inner()?;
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
            inner.router.exec_high(move |router, _, _| {
                let rent = block_on(router.rent_floor_safety()).map_err(CommonError::from)?;
                let bal = block_on(router.quorum_balances(&[pool_fee_recipient])).map_err(CommonError::from)?[0];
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
            None,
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
        let mut inner = self.lock_inner()?;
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
            inner.router.exec_high(move |router, _, _| {
                let rent = block_on(router.rent_floor_safety()).map_err(CommonError::from)?;
                let bal = block_on(router.quorum_balances(&[pool_fee_recipient])).map_err(CommonError::from)?[0];
                check_credit("pool_fee_recipient", bal, fee_amt, &rent).map_err(CommonError::from)
            })?;
        }
        let (payer, policy) =
            Self::select_fee_payer(&inner, EscrowIxKind::SettleToPool, &PriorityFeePolicy::default(), false)?;
        let payer_pk = payer.pubkey();
        let winner = inner.session.auth();
        let addrs = *inner.session.addresses();
        let terminal_status = inner.session.wal_state().terminal.unwrap_or(Status::Claimed);
        let payout_amount = inner.session.terms().payout_amount;
        let dfr_addr = deployment.deployer_fee_recipient;
        let fallback_unpayable = inner.last_deployer_fee_recipient_unpayable;
        let dfr_unpayable = inner
            .router
            .exec_high(move |router, _, _| {
                Ok(block_on(router.quorum_accounts_unpayable(&[dfr_addr]))
                    .ok()
                    .and_then(|v| v.first().copied())
                    .unwrap_or(fallback_unpayable))
            })
            .unwrap_or(fallback_unpayable);
        let ix = eix::settle_to_pool_ex(
            &deployment,
            &pool,
            &addrs.state,
            &addrs.vault,
            &winner,
            &payer_pk,
            &args,
            &pool_fee_recipient,
            terminal_status,
            payout_amount,
            dfr_unpayable,
        )
        .map_err(CommonError::from)?;
        let sig_b58 = Self::build_sign_and_send_escrow(
            &mut inner,
            EscrowIxKind::SettleToPool,
            vec![ix],
            cu_limit,
            policy,
            None,
            false,
            &payer,
            CU_TRANSACT_PATH_LIMIT,
        )?;
        inner.pending_pool_action = None;
        let wire = inner.session.wal_state().in_flight.last().map(|f| f.wire.clone()).unwrap_or_default();
        Ok(CommonSignedTransaction { wire_bytes: wire, signature_b58: sig_b58 })
    }

    pub fn build_close_settled_state(&self, cosigned: bool) -> CommonResult<CommonSignedTransaction> {
        let mut inner = self.lock_inner()?;
        let deployment = EscrowDeployment::from_verified(&inner.verified_pins).map_err(CommonError::from)?;
        let state_addr = inner.session.addresses().state;
        let escrow_prog = inner.session.deployment().program_id;
        // P32-F-I-05: apply all `authorize_close` Section 6.4 item 12
        // preconditions to the initiator when building an early co-signed close.
        if cosigned {
            let device_utc = inner.clock.checked_device_utc()?;
            let (quorum_settled, clocks) = inner.router.exec_high(move |router, _, _| {
                let view =
                    block_on(router.finalized_view_at(&state_addr, &escrow_prog, None)).map_err(CommonError::from)?;
                let state = view.data.as_deref().and_then(|d| EscrowState::decode(d).ok());
                Ok((
                    matches!(state, Some(EscrowState::Settled(_))),
                    Clocks { now_lo: view.now_lo, now_hi: view.now_hi },
                ))
            })?;
            inner
                .session
                .check_early_close_preconditions(quorum_settled, &clocks, device_utc)
                .map_err(CommonError::from)?;
        }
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
        let bh =
            inner.router.exec_high(|router, _, _| block_on(router.finalized_blockhash()).map_err(CommonError::from))?;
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
        let mut inner = self.lock_inner()?;
        let msg = Message::decode(&req.message_bytes).map_err(CommonError::from)?;
        let device_utc = inner.clock.checked_device_utc()?;
        let state_addr = inner.session.addresses().state;
        let escrow_prog = inner.session.deployment().program_id;
        let need_bh = !inner.issued_cosign_blockhashes.contains(&msg.recent_blockhash);
        // P32-F-I-05: fetch quorum clocks and finalized blockhash inside the SDK.
        let (clocks, fetched_bh) = inner.router.exec_high(move |router, _, _| {
            let view =
                block_on(router.finalized_view_at(&state_addr, &escrow_prog, None)).map_err(CommonError::from)?;
            let bh = if need_bh {
                Some(block_on(router.finalized_blockhash()).map_err(CommonError::from)?.blockhash)
            } else {
                None
            };
            Ok((Clocks { now_lo: view.now_lo, now_hi: view.now_hi }, bh))
        })?;
        let own_bh = fetched_bh.unwrap_or(msg.recent_blockhash);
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
        let mut inner = self.lock_inner()?;
        let msg = Message::decode(&req.message_bytes).map_err(CommonError::from)?;
        let device_utc = inner.clock.checked_device_utc()?;
        let state_addr = inner.session.addresses().state;
        let escrow_prog = inner.session.deployment().program_id;
        let need_bh = !inner.issued_cosign_blockhashes.contains(&msg.recent_blockhash);
        // P32-F-I-05: fetch quorum settled state, quorum clocks, and finalized
        // blockhash directly inside the SDK.
        let (quorum_settled, clocks, fetched_bh) = inner.router.exec_high(move |router, _, _| {
            let view =
                block_on(router.finalized_view_at(&state_addr, &escrow_prog, None)).map_err(CommonError::from)?;
            let state = view.data.as_deref().and_then(|d| EscrowState::decode(d).ok());
            let bh = if need_bh {
                Some(block_on(router.finalized_blockhash()).map_err(CommonError::from)?.blockhash)
            } else {
                None
            };
            Ok((
                matches!(state, Some(EscrowState::Settled(_))),
                Clocks { now_lo: view.now_lo, now_hi: view.now_hi },
                bh,
            ))
        })?;
        let own_bh = fetched_bh.unwrap_or(msg.recent_blockhash);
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
        let mut inner = self.lock_inner()?;
        inner.session.confirm_user(confirmation.into(), &mut OsRng).map_err(CommonError::from)
    }

    pub fn reconcile_lock(
        &self,
        view: CommonLockVerdict,
        own_outgoing: CommonOwnOutgoing,
        tip: u64,
    ) -> CommonResult<()> {
        let mut inner = self.lock_inner()?;
        inner
            .session
            .reconcile_lock(&LockReconcile { view: view.into(), own_outgoing: own_outgoing.into(), tip }, &mut OsRng)
            .map_err(CommonError::from)
    }

    pub fn mark_sweep_confirmed(&self, tx_hash: String) -> CommonResult<()> {
        let mut inner = self.lock_inner()?;
        inner.session.mark_sweep_confirmed(&tx_hash, &mut OsRng).map_err(CommonError::from)
    }

    pub fn on_open_failed(&self, kind: CommonEscrowIxKind, custom_code: Option<u32>) -> CommonResult<()> {
        let mut inner = self.lock_inner()?;
        let core_kind = EscrowIxKind::try_from(kind)?;
        let state_addr = inner.session.addresses().state;
        let escrow_prog = inner.session.deployment().program_id;
        let observed = inner.router.exec_high(move |router, _, _| {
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
        let mut inner = self.lock_inner()?;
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
        // P32-F-I-06: decode wire bytes and verify they contain the expected
        // escrow instruction for this swap's state PDA and carry `sig`.
        let decoded = decode_transaction(&wire).map_err(CommonError::from)?;
        if decoded.signatures.first() != Some(&sig) {
            return Err(CommonError::Refused {
                message: "mark_signed_external wire bytes do not match sig_hex".into(),
            });
        }
        let escrow_prog = inner.session.deployment().program_id;
        let state_addr = inner.session.addresses().state;
        let cb_prog = well_known::compute_budget();
        let memo_prog = well_known::spl_memo_v2();
        let memo_allowed = matches!(core_kind, EscrowIxKind::SetReady | EscrowIxKind::Claim);
        // Carbon M1-P2-01: reject SPL Memo v2 or any unexpected auxiliary
        // instruction on externally signed transactions for forbidden kinds.
        if !memo_allowed && decoded.static_keys.contains(&memo_prog) {
            return Err(CommonError::Refused {
                message: format!("mark_signed_external refuses SPL Memo v2 on forbidden kind {core_kind:?}"),
            });
        }
        for ix in &decoded.instructions {
            let Some(prog) = decoded.static_keys.get(ix.program_id_index as usize) else {
                return Err(CommonError::Refused {
                    message: "mark_signed_external wire bytes contain out-of-range program_id_index".into(),
                });
            };
            if *prog == memo_prog {
                if !memo_allowed {
                    return Err(CommonError::Refused {
                        message: format!("mark_signed_external refuses SPL Memo v2 on forbidden kind {core_kind:?}"),
                    });
                }
                continue;
            }
            if *prog != cb_prog && *prog != escrow_prog {
                return Err(CommonError::Refused {
                    message: format!(
                        "mark_signed_external refuses unexpected auxiliary instruction for program {prog} on {core_kind:?}"
                    ),
                });
            }
        }
        let has_expected_ix = decoded.instructions.iter().any(|ix| {
            let prog_ok = decoded.static_keys.get(ix.program_id_index as usize) == Some(&escrow_prog);
            let disc_ok = ix.data.first().and_then(|&d| EscrowIxKind::from_disc(d)) == Some(core_kind);
            let state_ok =
                ix.accounts.iter().any(|&a_idx| decoded.static_keys.get(a_idx as usize) == Some(&state_addr));
            prog_ok && disc_ok && state_ok
        });
        if !has_expected_ix {
            return Err(CommonError::Refused {
                message: format!(
                    "mark_signed_external wire bytes do not contain a {core_kind:?} instruction for this swap"
                ),
            });
        }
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

    /// Broadcasts a raw signed transaction via `router.broadcast_all` (all
    /// safety-route endpoints) at `RouterPriority::High`.
    pub fn broadcast_raw(&self, wire: Vec<u8>) -> CommonResult<Vec<String>> {
        let inner = self.lock_inner()?;
        inner.router.exec_high(move |router, _, _| {
            let b = block_on(router.broadcast_all(&wire)).map_err(CommonError::from)?;
            Ok(b.acks)
        })
    }
}
