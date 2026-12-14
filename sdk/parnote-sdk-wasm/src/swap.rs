// SPDX-License-Identifier: MIT OR Apache-2.0
//! Browser swap session (`W-2`): [`WasmSwapSession`] over the shared mobile
//! driver `parnote_ffi_common::session::CommonSwapSession` (itself over
//! `parnote_sdk_core::swap::engine::SwapSession`), plus the role-generic
//! negotiation calls of [`WasmClient`].
//!
//! # Step-driven, Worker-friendly execution
//!
//! `CommonSwapSession::step` observes the world, decides, writes the WAL and
//! executes one action. The Solana side runs inside the call (synchronous
//! `XMLHttpRequest` legs, exactly as the wallet's other calls). The Zephyr
//! side cannot: the browser Zephyr wallet (`myzephyr-ts`) is asynchronous
//! and runs in its own worker. The session therefore gets an
//! [`ObservedWallet`] callback that answers only from a target-chain view the
//! Worker gathered *before* the step (tip, pause flag, the Section 10.2 lock
//! verdict, the sweep confirmation, the outcome of a previous lock or
//! sweep), and defers every target-chain write:
//!
//! - **`BuildAndRelayLock`** (`zph_to_sol`, taker Bob): the engine's
//!   `prepare(Lock)` has durably written `INTENT_TARGET_LOCK` before the
//!   callback is reached; the step returns the lock request and the Worker
//!   relays it through its write-ahead-logged `runRelayFlow`. The engine
//!   then never decides `Lock` again (one intent, never a second lock): the
//!   next steps run `ReconcileLock`, which adopts the lock from the Worker's
//!   logged relay outcome (`own_outgoing_to_split`) or from the lock verdict
//!   on chain. An in-doubt relay is reported `Unknown` and is adopted only
//!   once the lock verdict shows it, never re-sent.
//! - **`SweepJoint`** (taker Alice after `Claimed`, taker Bob after
//!   `Refunded`): nothing is written; the Worker sweeps the joint output and
//!   the next step records the sweep (`SWEEP_SENT`) from the receipt it
//!   supplies (`sweep_receipt`), so a later step never sweeps twice.
//!
//! The deferred request's public part is in the step result; the joint spend
//! and view keys are released once through [`WasmSwapSession::take_sweep_keys`]
//! and the lock view key through [`WasmSwapSession::lock_view_key`]: the
//! Worker hands them to its Zephyr session only (under its secret guard),
//! never to the page.
//!
//! # Crash safety
//!
//! Every engine write goes to the per-swap WAL through the host's OPFS
//! `FileSystemSyncAccessHandle` log and `SlotFile` head (`HostWalStorage`,
//! `HostWalHeadStore`, flushed and read back before the engine acts). A
//! resumed session ([`WasmClient::swap_resume`]) adopts the recovered-party
//! rules of `ESCROW_ED25519.md` Section 6.4 item 5 (`ffi-common`, browser
//! build), because a browser has no trusted anti-rollback anchor.

use std::sync::{Arc, Mutex, MutexGuard};

use parnote_ffi_common::{
    callbacks::{HostWalletCallback, HostWalletTwoPhaseCallback},
    error::{CommonError, CommonResult},
    session::CommonSwapSession,
    types::{
        CommonBuiltLock, CommonCheckedTermsToken, CommonCreateSwapParams, CommonEscrowIxKind, CommonLockCheckRequest,
        CommonLockReceipt, CommonLockVerdict, CommonOpeningKind, CommonOwnOutgoing, CommonPartyPoks,
        CommonResumeSwapParams, CommonRole, CommonSplitAddress, CommonStepResult, CommonSwapAction, CommonSwapOutcome,
        CommonSwapTerms, CommonSweepReceipt, CommonSweepRequest, CommonT0Profile, CommonUserConfirmation,
    },
};
use parnote_sdk_core::{consts::SDK_HINT_RESCAN_MARGIN, escrow::SwapTerms, hex};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::{WasmClient, coded, pure};

/// Marker error of a deferred target-chain write (never shown: the session
/// returns the deferred request instead).
const DEFERRED: &str = "deferred to the Worker's Zephyr session";

// ---------------------------------------------------------------- names ----

pub fn role_of(s: &str) -> Result<CommonRole, JsError> {
    match s {
        "alice" => Ok(CommonRole::Alice),
        "bob" => Ok(CommonRole::Bob),
        _ => Err(coded("SWAP", format!("role {s:?} must be alice or bob"))),
    }
}

fn role_name(r: CommonRole) -> &'static str {
    match r {
        CommonRole::Alice => "alice",
        CommonRole::Bob => "bob",
    }
}

fn t0_profile_of(s: &str) -> Result<CommonT0Profile, JsError> {
    match s {
        "standard" => Ok(CommonT0Profile::Standard),
        "maker_bob" => Ok(CommonT0Profile::MakerBobForSolTaker),
        _ => Err(coded("SWAP", format!("t0_profile {s:?} must be standard or maker_bob"))),
    }
}

fn t0_profile_name(p: CommonT0Profile) -> &'static str {
    match p {
        CommonT0Profile::Standard => "standard",
        CommonT0Profile::MakerBobForSolTaker => "maker_bob",
    }
}

fn kind_name(k: CommonEscrowIxKind) -> &'static str {
    match k {
        CommonEscrowIxKind::OpenSwapPublic => "open_swap_public",
        CommonEscrowIxKind::CreateSwap => "create_swap",
        CommonEscrowIxKind::FundSwapFromPool => "fund_swap_from_pool",
        CommonEscrowIxKind::CloseUnfunded => "close_unfunded",
        CommonEscrowIxKind::SetReady => "set_ready",
        CommonEscrowIxKind::Claim => "claim",
        CommonEscrowIxKind::Refund => "refund",
        CommonEscrowIxKind::Punish => "punish",
        CommonEscrowIxKind::CancelMutual => "cancel_mutual",
        CommonEscrowIxKind::SettlePublic => "settle_public",
        CommonEscrowIxKind::SettleToPool => "settle_to_pool",
        CommonEscrowIxKind::CloseSettledState => "close_settled_state",
        CommonEscrowIxKind::Unknown => "unknown",
    }
}

fn outcome_name(o: CommonSwapOutcome) -> &'static str {
    match o {
        CommonSwapOutcome::AliceGotTarget => "alice_got_target",
        CommonSwapOutcome::AliceGotSol => "alice_got_sol",
        CommonSwapOutcome::BobGotSol => "bob_got_sol",
        CommonSwapOutcome::BobSweptBack => "bob_swept_back",
        CommonSwapOutcome::BobNeverLocked => "bob_never_locked",
        CommonSwapOutcome::NeverOpened => "never_opened",
        CommonSwapOutcome::AlicePunished => "alice_punished",
        CommonSwapOutcome::Renegotiate => "renegotiate",
        CommonSwapOutcome::Unknown => "unknown",
    }
}

/// The public JSON of a step action.
pub fn action_json(a: &CommonSwapAction) -> Value {
    match a {
        CommonSwapAction::Wait { reason } => json!({ "type": "wait", "reason": reason }),
        CommonSwapAction::NeedsUser { reason } => json!({ "type": "needs_user", "reason": reason }),
        CommonSwapAction::Escrow { kind } => json!({ "type": "escrow", "kind": kind_name(*kind) }),
        CommonSwapAction::Rebroadcast { kind, tx_count } => {
            json!({ "type": "rebroadcast", "kind": kind_name(*kind), "tx_count": tx_count })
        }
        CommonSwapAction::Lock => json!({ "type": "lock" }),
        CommonSwapAction::RelayLock => json!({ "type": "relay_lock" }),
        CommonSwapAction::ReconcileLock => json!({ "type": "reconcile_lock" }),
        CommonSwapAction::Sweep => json!({ "type": "sweep" }),
        CommonSwapAction::Done { outcome } => json!({ "type": "done", "outcome": outcome_name(*outcome) }),
        CommonSwapAction::Unknown { detail } => json!({ "type": "unknown", "detail": detail }),
    }
}

/// `CommonSwapTerms` as JSON (the field names [`pure::terms_from_json`] reads).
pub fn terms_json(t: &CommonSwapTerms) -> Value {
    json!({
        "asset_chain_tag": t.asset_chain_tag,
        "alice_refund_auth": t.alice_refund_auth,
        "bob_claim_auth": t.bob_claim_auth,
        "s_a_hex": t.s_a_hex,
        "s_b_hex": t.s_b_hex,
        "u_a_hex": t.u_a_hex,
        "u_b_hex": t.u_b_hex,
        "alice_salt_hex": t.alice_salt_hex,
        "bob_salt_hex": t.bob_salt_hex,
        "zeph_height_hint": t.zeph_height_hint,
        "payout_amount": t.payout_amount,
        "claim_stipend": t.claim_stipend,
        "target_amount": t.target_amount,
        "t0": t.t0,
        "t_ready_deadline": t.t_ready_deadline,
        "t2": t.t2,
        "claim_window": t.claim_window,
        "target_min_conf": t.target_min_conf,
        "integrator_id": t.integrator_id,
    })
}

fn wire_asset_of(tag: &str) -> Result<&'static str, String> {
    pure::swap_assets()
        .into_iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, w)| w)
        .ok_or_else(|| format!("asset {tag:?} is not a swap asset of this build"))
}

// ---------------------------------------------------------- observation ----

/// The target-chain view the Worker gathered before one step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetView {
    pub tip: Option<u64>,
    pub paused: Option<bool>,
    pub lock: Option<CommonLockVerdict>,
    pub sweep_confirmed: Option<String>,
    pub own_outgoing: Option<CommonOwnOutgoing>,
    pub sweep_receipt: Option<CommonSweepReceipt>,
}

fn opt_u64(v: Option<&Value>, what: &str) -> Result<Option<u64>, String> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| format!("{what} must be a u64")),
        Some(Value::String(s)) => pure::parse_u64_amount(s).map(Some).map_err(|e| format!("{what}: {e}")),
        _ => Err(format!("{what} must be a u64")),
    }
}

fn tx_hash(v: Option<&Value>, what: &str) -> Result<String, String> {
    let s = v.and_then(Value::as_str).ok_or_else(|| format!("{what} missing"))?;
    hex::decode_n::<32>(s).map_err(|_| format!("{what} must be a 64-character lowercase hex hash"))?;
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("{what} must be lowercase hex"));
    }
    Ok(s.into())
}

impl TargetView {
    /// Parses the Worker's view (strict: an unknown verdict or a malformed
    /// hash is an error, never a silent "nothing seen").
    pub fn parse(s: &str) -> Result<Self, String> {
        let v: Value = serde_json::from_str(s).map_err(|e| format!("observation: {e}"))?;
        let tip = opt_u64(v.get("tip"), "tip")?;
        let paused = match v.get("paused") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(*b),
            _ => return Err("paused must be a boolean".into()),
        };
        let lock = match v.get("lock") {
            None | Some(Value::Null) => None,
            Some(l) => Some(match l.get("verdict").and_then(Value::as_str) {
                Some("not_found") => CommonLockVerdict::NotFound,
                Some("pending") => CommonLockVerdict::Pending {
                    tx_hash: tx_hash(l.get("tx_hash"), "lock.tx_hash")?,
                    confirmations: opt_u64(l.get("confirmations"), "lock.confirmations")?.unwrap_or(0),
                },
                Some("confirmed") => CommonLockVerdict::Confirmed {
                    tx_hash: tx_hash(l.get("tx_hash"), "lock.tx_hash")?,
                    output_key: tx_hash(l.get("output_key"), "lock.output_key")?,
                    amount: opt_u64(l.get("amount"), "lock.amount")?.ok_or("lock.amount missing")?,
                },
                Some("rejected") => CommonLockVerdict::Rejected {
                    reasons: l
                        .get("reasons")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).take(16).collect())
                        .unwrap_or_default(),
                },
                other => return Err(format!("unknown lock verdict {other:?}")),
            }),
        };
        let sweep_confirmed = match v.get("sweep_confirmed") {
            None | Some(Value::Null) => None,
            x => Some(tx_hash(x, "sweep_confirmed")?),
        };
        let own_outgoing = match v.get("own_outgoing") {
            None | Some(Value::Null) => None,
            Some(o) => Some(match o.get("status").and_then(Value::as_str) {
                Some("found") => {
                    CommonOwnOutgoing::Found { tx_hash: tx_hash(o.get("tx_hash"), "own_outgoing.tx_hash")? }
                }
                Some("not_found") => CommonOwnOutgoing::NotFound,
                Some("unknown") => CommonOwnOutgoing::Unknown,
                other => return Err(format!("unknown own_outgoing status {other:?}")),
            }),
        };
        let sweep_receipt = match v.get("sweep_receipt") {
            None | Some(Value::Null) => None,
            Some(r) => {
                let hashes = r
                    .get("tx_hashes")
                    .and_then(Value::as_array)
                    .ok_or("sweep_receipt.tx_hashes missing")?
                    .iter()
                    .map(|h| tx_hash(Some(h), "sweep_receipt.tx_hashes[]"))
                    .collect::<Result<Vec<_>, _>>()?;
                if hashes.is_empty() || hashes.len() > 16 {
                    return Err("sweep_receipt needs 1 to 16 transaction hashes".into());
                }
                Some(CommonSweepReceipt {
                    tx_hashes: hashes,
                    amount: opt_u64(r.get("amount"), "sweep_receipt.amount")?.unwrap_or(0),
                    fee: opt_u64(r.get("fee"), "sweep_receipt.fee")?.unwrap_or(0),
                    remaining_balance: None,
                })
            }
        };
        Ok(TargetView { tip, paused, lock, sweep_confirmed, own_outgoing, sweep_receipt })
    }
}

/// A target-chain write the step handed back to the Worker.
pub enum Deferred {
    Lock { split_address: String, amount: u64 },
    Sweep(CommonSweepRequest),
}

impl core::fmt::Debug for Deferred {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Deferred::Lock { split_address, amount } => {
                f.debug_struct("Lock").field("split_address", split_address).field("amount", amount).finish()
            }
            // `CommonSweepRequest`'s own Debug redacts both keys.
            Deferred::Sweep(r) => f.debug_tuple("Sweep").field(r).finish(),
        }
    }
}

/// What the callback learned during one step (shared with the session).
#[derive(Debug, Default)]
pub struct Learned {
    pub deferred: Option<Deferred>,
    /// The engine's own lock-check request (split, view key, depth, bound
    /// lock): what the Worker must observe for the next step.
    pub plan: Option<CommonLockCheckRequest>,
    /// The sweep hashes the engine waits on, with the depth it needs.
    pub sweep_query: Option<(Vec<String>, u32)>,
}

/// The observation plan of [`WasmSwapSession::observe_plan`] (public data):
/// the engine's last lock-check request and the sweep hashes it waits on.
///
/// A session resumed after the escrow was already `Claimed` or `Refunded`
/// never asks for a lock check (the engine only sweeps and waits for the
/// sweep's depth), so the plan may carry the sweep query alone: the lock
/// fields are then `null` and the Worker skips the lock observation but
/// still confirms the sweep (`W2-03`). `None` only when there is neither.
pub fn observe_plan_json(l: &Learned) -> Option<Value> {
    let sweep_query = l.sweep_query.as_ref().map(|(h, c)| json!({ "tx_hashes": h, "min_conf": c }));
    match l.plan.as_ref() {
        Some(p) => Some(json!({
            "split_address": p.split.address,
            "asset": p.asset_type,
            "target_amount": p.target_amount.to_string(),
            "min_conf": p.target_min_conf,
            "zeph_height_hint": p.zeph_height_hint,
            "restore_height": p.zeph_height_hint.saturating_sub(SDK_HINT_RESCAN_MARGIN),
            "bound_tx_hash": p.bound_tx_hash,
            "bound_output_key": p.bound_output_key,
            "sweep_query": sweep_query,
        })),
        None => sweep_query.map(|q| {
            json!({
                "split_address": null,
                "asset": null,
                "target_amount": null,
                "min_conf": null,
                "zeph_height_hint": null,
                "restore_height": null,
                "bound_tx_hash": null,
                "bound_output_key": null,
                "sweep_query": q,
            })
        }),
    }
}

fn learned(m: &Mutex<Learned>) -> CommonResult<MutexGuard<'_, Learned>> {
    m.lock().map_err(|_| CommonError::Other { message: "swap observation mutex poisoned".into() })
}

/// The target-chain wallet callback of one step (`ffi-common`'s
/// `HostWalletCallback` + `HostWalletTwoPhaseCallback`): reads come from the
/// Worker's [`TargetView`], writes are deferred to the Worker.
#[derive(Debug)]
pub struct ObservedWallet {
    pub view: TargetView,
    pub wire_asset: String,
    pub learned: Arc<Mutex<Learned>>,
}

impl ObservedWallet {
    fn same_asset(&self, asset_type: &str) -> CommonResult<()> {
        if asset_type != self.wire_asset {
            return Err(CommonError::Refused {
                message: format!(
                    "the engine asked for asset {asset_type}, the session is bound to {}",
                    self.wire_asset
                ),
            });
        }
        Ok(())
    }

    fn unavailable(what: &str) -> CommonError {
        CommonError::Other { message: format!("no target-chain {what} in this observation") }
    }
}

impl HostWalletCallback for ObservedWallet {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.view.tip.ok_or_else(|| Self::unavailable("tip"))
    }

    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.view.paused.ok_or_else(|| Self::unavailable("pause flag"))
    }

    fn get_receive_address(&self) -> CommonResult<String> {
        Err(CommonError::Refused { message: "the browser session never asks for a receive address".into() })
    }

    fn estimate_fee(&self, _amount: u64) -> CommonResult<u64> {
        Err(CommonError::Refused { message: "the browser Zephyr wallet prices its own transactions".into() })
    }

    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        self.same_asset(&asset_type)?;
        learned(&self.learned)?.deferred = Some(Deferred::Lock { split_address: split.address, amount });
        Err(CommonError::Other { message: DEFERRED.into() })
    }

    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        self.same_asset(&req.asset_type)?;
        let verdict = self.view.lock.clone();
        learned(&self.learned)?.plan = Some(req);
        verdict.ok_or_else(|| Self::unavailable("lock verdict"))
    }

    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.same_asset(&req.asset_type)?;
        if let Some(r) = &self.view.sweep_receipt {
            return Ok(r.clone());
        }
        learned(&self.learned)?.deferred = Some(Deferred::Sweep(req));
        Err(CommonError::Other { message: DEFERRED.into() })
    }
}

impl HostWalletTwoPhaseCallback for ObservedWallet {
    fn build_split_lock(
        &self,
        _split: CommonSplitAddress,
        asset_type: String,
        _amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        // The library's prepared build lives in its worker's memory only (no
        // relayable `tx_metadata`), so the lock is sent in one step: the
        // Worker's own write-ahead log covers build, intent and relay.
        self.same_asset(&asset_type)?;
        Ok(None)
    }

    fn relay_lock(&self, _built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        Err(CommonError::Refused { message: "the browser session never persists a built lock".into() })
    }

    fn own_outgoing_to_split(&self, _split: CommonSplitAddress, asset_type: String) -> CommonResult<CommonOwnOutgoing> {
        self.same_asset(&asset_type)?;
        Ok(self.view.own_outgoing.clone().unwrap_or(CommonOwnOutgoing::Unknown))
    }

    fn sweep_confirmed(&self, tx_hashes: Vec<String>, min_conf: u32) -> CommonResult<Option<String>> {
        let hit = self.view.sweep_confirmed.clone().filter(|h| tx_hashes.contains(h));
        learned(&self.learned)?.sweep_query = Some((tx_hashes, min_conf));
        Ok(hit)
    }

    fn incoming_amounts_for_split(
        &self,
        _split: CommonSplitAddress,
        _view_key_hex: String,
        _restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        Err(CommonError::Refused { message: "seed-only Bob recovery is not available in the browser".into() })
    }
}

// -------------------------------------------------------------- session ----

/// One swap's durable session (opaque to JavaScript).
#[wasm_bindgen]
pub struct WasmSwapSession {
    inner: CommonSwapSession,
    learned: Arc<Mutex<Learned>>,
    role: CommonRole,
    t0_profile: CommonT0Profile,
    asset_tag: String,
    wire_asset: String,
    terms: CommonSwapTerms,
    sweep_keys: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for WasmSwapSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WasmSwapSession")
            .field("swap_id", &self.inner.swap_id_hex())
            .field("role", &self.role)
            .field("asset", &self.asset_tag)
            .finish_non_exhaustive()
    }
}

impl WasmSwapSession {
    fn wrap(inner: CommonSwapSession, t0_profile: CommonT0Profile) -> Result<Self, JsError> {
        let terms_hex = inner.terms_hex().map_err(|e| coded("SWAP", e))?;
        let bytes = hex::decode(&terms_hex).map_err(|e| coded("SWAP", e))?;
        let terms = CommonSwapTerms::from_core(&SwapTerms::from_bytes(&bytes).map_err(|e| coded("SWAP", e))?);
        let asset_tag = inner.asset_chain_tag().map_err(|e| coded("SWAP", e))?;
        let wire_asset = inner.wire_asset().map_err(|e| coded("SWAP", e))?;
        if wire_asset_of(&asset_tag).map_err(|e| coded("ASSET", e))? != wire_asset {
            return Err(coded("ASSET", "the session's wire asset does not match its asset_chain_tag"));
        }
        Ok(WasmSwapSession {
            inner,
            learned: Arc::new(Mutex::new(Learned::default())),
            role: CommonRole::Alice,
            t0_profile,
            asset_tag,
            wire_asset,
            terms,
            sweep_keys: None,
        })
    }

    fn with_role(mut self, role: CommonRole) -> Self {
        self.role = role;
        self
    }

    fn learned(&self) -> Result<MutexGuard<'_, Learned>, JsError> {
        self.learned.lock().map_err(|_| coded("SWAP", "swap observation mutex poisoned"))
    }

    fn step_json(&self, r: &CommonStepResult, deferred: Value) -> Value {
        json!({
            "action": if deferred.is_null() { action_json(&r.action) } else { json!({ "type": "deferred" }) },
            "tx_signature": r.tx_signature_b58,
            "lock_tx_hash": r.lock_tx_hash,
            "sweep_tx_hashes": r.sweep_tx_hashes,
            "deferred": deferred,
            "lock_sent": self.inner.target_lock_sent().unwrap_or(false),
            "funded_on_chain": self.inner.escrow_funded_on_chain().unwrap_or(false),
        })
    }
}

#[wasm_bindgen]
impl WasmSwapSession {
    #[wasm_bindgen(js_name = swapId)]
    pub fn swap_id(&self) -> String {
        self.inner.swap_id_hex()
    }

    #[wasm_bindgen(js_name = stateAddress)]
    pub fn state_address(&self) -> String {
        self.inner.state_address()
    }

    #[wasm_bindgen(js_name = vaultAddress)]
    pub fn vault_address(&self) -> String {
        self.inner.vault_address()
    }

    /// `"alice"` (`SOL` sender) or `"bob"` (`SOL` receiver).
    pub fn role(&self) -> String {
        role_name(self.role).into()
    }

    #[wasm_bindgen(js_name = t0Profile)]
    pub fn t0_profile(&self) -> String {
        t0_profile_name(self.t0_profile).into()
    }

    /// The escrow `asset_chain_tag` (`zephyr:ZPH`, ...) from the
    /// WAL-authenticated terms.
    pub fn asset(&self) -> String {
        self.asset_tag.clone()
    }

    #[wasm_bindgen(js_name = wireAsset)]
    pub fn wire_asset(&self) -> String {
        self.wire_asset.clone()
    }

    /// The WAL-authenticated terms as JSON (public data: keys are points).
    pub fn terms(&self) -> String {
        terms_json(&self.terms).to_string()
    }

    #[wasm_bindgen(js_name = splitAddress)]
    pub fn split_address(&self) -> Result<String, JsError> {
        self.inner.split_address().map_err(|e| coded("SWAP", e))
    }

    #[wasm_bindgen(js_name = lockSent)]
    pub fn lock_sent(&self) -> Result<bool, JsError> {
        self.inner.target_lock_sent().map_err(|e| coded("SWAP", e))
    }

    #[wasm_bindgen(js_name = fundedOnChain)]
    pub fn funded_on_chain(&self) -> Result<bool, JsError> {
        self.inner.escrow_funded_on_chain().map_err(|e| coded("SWAP", e))
    }

    #[wasm_bindgen(js_name = isRecovered)]
    pub fn is_recovered(&self) -> Result<bool, JsError> {
        self.inner.is_recovered().map_err(|e| coded("SWAP", e))
    }

    /// What the Worker must observe before the next step (public data): the
    /// split address, asset, amount, depth, rescan height and bound lock of
    /// the engine's last lock-check request, and the sweep hashes it waits
    /// on. `undefined` until the first step has run.
    #[wasm_bindgen(js_name = observePlan)]
    pub fn observe_plan(&self) -> Result<Option<String>, JsError> {
        Ok(observe_plan_json(&*self.learned()?).map(|v| v.to_string()))
    }

    /// The split address's view key (hex) of the last lock-check request:
    /// the Worker's Zephyr session opens a view-only wallet with it. Kept in
    /// the Worker under its secret guard; never posted to the page.
    #[wasm_bindgen(js_name = lockViewKey)]
    pub fn lock_view_key(&self) -> Result<Option<String>, JsError> {
        Ok(self.learned()?.plan.as_ref().map(|p| p.view_key_hex.clone()))
    }

    /// One step. `observation` is the Worker's [`TargetView`] JSON. Returns
    /// the action, the signature or hashes it produced, and the deferred
    /// Zephyr request (public part only), if any.
    pub fn step(&mut self, observation: &str) -> Result<String, JsError> {
        let view = TargetView::parse(observation).map_err(|e| coded("SWAP", e))?;
        {
            let mut l = self.learned()?;
            l.deferred = None;
            l.sweep_query = None;
        }
        self.sweep_keys = None;
        let wallet =
            Arc::new(ObservedWallet { view, wire_asset: self.wire_asset.clone(), learned: Arc::clone(&self.learned) });
        let core: Arc<dyn HostWalletCallback> = wallet.clone();
        let two: Arc<dyn HostWalletTwoPhaseCallback> = wallet;
        let res = self.inner.step(core, Some(two));
        let deferred = self.learned()?.deferred.take();
        match (res, deferred) {
            (Ok(r), None) => Ok(self.step_json(&r, Value::Null).to_string()),
            (_, Some(d)) => {
                let swap_id = self.inner.swap_id_hex();
                let public = match d {
                    Deferred::Lock { split_address, amount } => {
                        if amount != self.terms.target_amount {
                            return Err(coded("SWAP", "the engine's lock amount differs from the terms"));
                        }
                        json!({
                            "type": "BuildAndRelayLock",
                            "asset": self.wire_asset,
                            "asset_chain_tag": self.asset_tag,
                            "split_address": split_address,
                            "amount_atomic": amount.to_string(),
                            "swap_id": swap_id,
                        })
                    }
                    Deferred::Sweep(req) => {
                        let public = json!({
                            "type": "SweepJoint",
                            "asset": self.wire_asset,
                            "asset_chain_tag": self.asset_tag,
                            "split_address": req.split.address,
                            "restore_height": req.restore_height,
                            "destination_address": req.destination,
                            "swap_id": swap_id,
                        });
                        self.sweep_keys = Some(Zeroizing::new(
                            json!({
                                "spend_key_hex": req.spend_key_hex.as_str(),
                                "view_key_hex": req.view_key_hex.as_str(),
                                "address": req.split.address,
                            })
                            .to_string(),
                        ));
                        public
                    }
                };
                let empty = CommonStepResult {
                    action: CommonSwapAction::Wait { reason: "deferred".into() },
                    tx_signature_b58: None,
                    lock_tx_hash: None,
                    sweep_tx_hashes: Vec::new(),
                    recovered_full_terms: false,
                };
                Ok(self.step_json(&empty, public).to_string())
            }
            (Err(e), None) => Err(coded("SWAP", e)),
        }
    }

    /// The joint spend and view keys (and the joint address) of the last
    /// deferred `SweepJoint`, released once. The Worker passes them to its
    /// Zephyr session only, under its secret guard.
    #[wasm_bindgen(js_name = takeSweepKeys)]
    pub fn take_sweep_keys(&mut self) -> Option<String> {
        self.sweep_keys.take().map(|k| k.as_str().to_owned())
    }

    /// Records the user's answer to `needs_user` ("the fresh refund timer
    /// cannot finish before t2 - 900"): refund from `Ready` without it.
    #[wasm_bindgen(js_name = confirmRefundWithoutTimer)]
    pub fn confirm_refund_without_timer(&self) -> Result<(), JsError> {
        self.inner.confirm_user(CommonUserConfirmation::RefundFromReadyWithoutFullTimer).map_err(|e| coded("SWAP", e))
    }
}

// ----------------------------------------------------- client: swap calls --

fn parse_json(s: &str, what: &str) -> Result<Value, JsError> {
    serde_json::from_str(s).map_err(|e| coded("SWAP", format!("{what}: {e}")))
}

fn st(v: &Value, k: &str) -> Result<String, JsError> {
    v.get(k).and_then(Value::as_str).map(String::from).ok_or_else(|| coded("SWAP", format!("{k} missing")))
}

fn poks_of(v: &Value) -> Result<CommonPartyPoks, JsError> {
    Ok(CommonPartyPoks { spend_pok_hex: st(v, "spend_pok_hex")?, view_pok_hex: st(v, "view_pok_hex")? })
}

fn token_json(t: &CommonCheckedTermsToken) -> Value {
    json!({
        "terms_hash_hex": t.terms_hash_hex,
        "role": role_name(t.role),
        "t0_profile": t0_profile_name(t.t0_profile),
        "signature_hex": t.signature_hex,
    })
}

fn token_of(v: &Value) -> Result<CommonCheckedTermsToken, JsError> {
    Ok(CommonCheckedTermsToken {
        terms_hash_hex: st(v, "terms_hash_hex")?,
        role: role_of(&st(v, "role")?)?,
        t0_profile: t0_profile_of(&st(v, "t0_profile")?)?,
        signature_hex: st(v, "signature_hex")?,
    })
}

#[wasm_bindgen]
impl WasmClient {
    fn require_swaps(&self) -> Result<(), JsError> {
        if self.gate.get("swaps_allowed").and_then(Value::as_bool) == Some(true) {
            Ok(())
        } else {
            Err(coded(
                "QUORUM_BLOCKED",
                self.gate.get("reason").and_then(Value::as_str).unwrap_or("fewer than 2 diverse RPC legs"),
            ))
        }
    }

    /// The wallet's own Zephyr standard address (`ADR-004` spend key of the
    /// root, view key `H_s(spend)`), derived in Rust: the swap's target
    /// destination is never taken from the page or from a stored record.
    #[wasm_bindgen(js_name = zephyrAddress)]
    pub fn zephyr_address(&self) -> Result<String, JsError> {
        let k = Zeroizing::new(
            self.inner.derive_cryptonote_spend_key(pure::ADR004_CHAIN_TAG_ZPH.into()).map_err(|e| coded("SWAP", e))?,
        );
        pure::zephyr_primary_address(&k).map_err(|e| coded("SWAP", e))
    }

    /// Reserves the next swap key index for `role` (persisted allocator).
    #[wasm_bindgen(js_name = swapKeyIndex)]
    pub fn swap_key_index(&self, role: &str) -> Result<u32, JsError> {
        self.inner.allocate_swap_key_index(role_of(role)?).map_err(|e| coded("SWAP", e))
    }

    /// Releases a key index whose negotiation failed before any WAL existed.
    #[wasm_bindgen(js_name = swapAbandonKey)]
    pub fn swap_abandon_key(&self, role: &str, key_index: u32) -> Result<(), JsError> {
        self.inner.mark_swap_key_abandoned(role_of(role)?, key_index).map_err(|e| coded("SWAP", e))
    }

    /// `alice_refund_auth` / `bob_claim_auth` of a key index (public).
    #[wasm_bindgen(js_name = swapAuthAddress)]
    pub fn swap_auth_address(&self, role: &str, key_index: u32) -> Result<String, JsError> {
        Ok(self.inner.wallet_swap_auth_address(role_of(role)?, key_index))
    }

    /// A fresh offer (`S`, `U`, salt) for `role` (public points).
    #[wasm_bindgen(js_name = swapOffer)]
    pub fn swap_offer(&self, role: &str) -> Result<String, JsError> {
        let o = self.inner.new_swap_offer(role_of(role)?).map_err(|e| coded("SWAP", e))?;
        Ok(json!({ "spend_pub_hex": o.spend_pub_hex, "view_pub_hex": o.view_pub_hex, "salt_hex": o.salt_hex })
            .to_string())
    }

    /// This party's proofs of knowledge for the agreed terms.
    #[wasm_bindgen(js_name = swapProveKeys)]
    pub fn swap_prove_keys(&self, role: &str, terms_json: &str) -> Result<String, JsError> {
        let terms = pure::terms_from_json(&parse_json(terms_json, "terms")?).map_err(|e| coded("SWAP", e))?;
        let p = self.inner.prove_swap_keys(role_of(role)?, terms).map_err(|e| coded("SWAP", e))?;
        Ok(json!({ "spend_pok_hex": p.spend_pok_hex, "view_pok_hex": p.view_pok_hex }).to_string())
    }

    /// `check_agreed_terms` over the quorum clocks (profile floors, own keys,
    /// the counterparty's proofs): the token [`Self::swap_open`] requires.
    #[wasm_bindgen(js_name = swapCheckTerms)]
    pub fn swap_check_terms(
        &self,
        role: &str,
        terms_json: &str,
        counterparty_poks_json: &str,
        t0_profile: &str,
        target_tip: f64,
    ) -> Result<String, JsError> {
        self.require_swaps()?;
        let terms = pure::terms_from_json(&parse_json(terms_json, "terms")?).map_err(|e| coded("SWAP", e))?;
        if !(0.0..9.0e15).contains(&target_tip) || target_tip.fract() != 0.0 {
            return Err(coded("SWAP", "target_tip must be a non-negative integer"));
        }
        let token = self
            .inner
            .check_agreed_terms(
                role_of(role)?,
                terms,
                poks_of(&parse_json(counterparty_poks_json, "poks")?)?,
                t0_profile_of(t0_profile)?,
                target_tip as u64,
            )
            .map_err(|e| coded("TERMS", e))?;
        Ok(token_json(&token).to_string())
    }

    /// Opens a new durable session (the WAL is written before this returns):
    /// `{ role, terms, key_index, opening, t0_profile, settle_destination,
    /// checked_terms_token, include_oracle_memo, oracle_memo }`. The target
    /// destination is always [`Self::zephyr_address`]; the opening is public
    /// (`open_swap_public`) or none (the maker opens); the settle destination
    /// is a public address (shielded swap legs need pool-flow proofs the SDK
    /// does not build yet).
    #[wasm_bindgen(js_name = swapOpen)]
    pub fn swap_open(&self, params_json: &str) -> Result<WasmSwapSession, JsError> {
        self.require_swaps()?;
        let p = parse_json(params_json, "params")?;
        let role = role_of(&st(&p, "role")?)?;
        let t0 = t0_profile_of(&st(&p, "t0_profile")?)?;
        let terms = pure::terms_from_json(p.get("terms").ok_or_else(|| coded("SWAP", "terms missing"))?)
            .map_err(|e| coded("SWAP", e))?;
        wire_asset_of(&terms.asset_chain_tag).map_err(|e| coded("ASSET", e))?;
        let opening = match p.get("opening").and_then(Value::as_str) {
            Some("open_swap_public") => Some(CommonOpeningKind::OpenSwapPublic),
            None => None,
            Some(other) => {
                return Err(coded("SWAP", format!("opening {other:?}: only open_swap_public in the browser")));
            }
        };
        if (role == CommonRole::Alice) != opening.is_some() {
            return Err(coded("SWAP", "the taker opens the escrow exactly when it is Alice"));
        }
        let key_index =
            u32::try_from(p.get("key_index").and_then(Value::as_u64).ok_or_else(|| coded("SWAP", "key_index"))?)
                .map_err(|_| coded("SWAP", "key_index"))?;
        let settle = st(&p, "settle_destination")?;
        parnote_sdk_core::solana::pubkey::Pubkey::from_base58(&settle).map_err(|e| coded("SWAP", e))?;
        let include = p.get("include_oracle_memo").and_then(Value::as_bool).unwrap_or(false);
        let memo = p.get("oracle_memo").and_then(Value::as_str).map(String::from);
        let token = token_of(p.get("checked_terms_token").ok_or_else(|| coded("SWAP", "checked_terms_token"))?)?;
        let params = CommonCreateSwapParams {
            role,
            terms,
            key_index,
            opening,
            t0_profile: t0,
            target_destination: self.zephyr_address()?,
            settle_destination: settle,
            wal_path: None,
            head_path: None,
            settle_shielded: false,
            forbid_main_account_linkage: None,
            checked_terms_token: token,
            include_oracle_memo: include,
            oracle_memo: memo,
        };
        let s =
            self.inner.open_swap_session(params, Some(Arc::new(self.host)), None).map_err(|e| coded("SWAP_OPEN", e))?;
        Ok(WasmSwapSession::wrap(s, t0)?.with_role(role))
    }

    /// Resumes a session from its WAL: `{ swap_id_hex, role, key_index,
    /// t0_profile, settle_destination }` (an unauthenticated sidecar). The
    /// WAL-authenticated terms must carry this wallet's authority for that
    /// role and key index, or the resume fails closed.
    #[wasm_bindgen(js_name = swapResume)]
    pub fn swap_resume(&self, params_json: &str) -> Result<WasmSwapSession, JsError> {
        let p = parse_json(params_json, "params")?;
        let swap_id = st(&p, "swap_id_hex")?;
        hex::decode_n::<32>(&swap_id).map_err(|_| coded("SWAP", "swap_id_hex must be 64 hex characters"))?;
        let role = role_of(&st(&p, "role")?)?;
        let key_index =
            u32::try_from(p.get("key_index").and_then(Value::as_u64).ok_or_else(|| coded("SWAP", "key_index"))?)
                .map_err(|_| coded("SWAP", "key_index"))?;
        let t0 = t0_profile_of(&st(&p, "t0_profile")?)?;
        let settle = st(&p, "settle_destination")?;
        let params = CommonResumeSwapParams {
            swap_id_hex: swap_id,
            target_destination: self.zephyr_address()?,
            settle_destination: settle,
            t0_profile: t0,
            wal_path: String::new(),
            head_path: None,
            settle_shielded: false,
            forbid_main_account_linkage: None,
        };
        let s = self
            .inner
            .resume_swap_session(params, Some(Arc::new(self.host)), None)
            .map_err(|e| coded("SWAP_RESUME", e))?;
        let w = WasmSwapSession::wrap(s, t0)?;
        let mine = self.inner.wallet_swap_auth_address(role, key_index);
        let slot = match role {
            CommonRole::Alice => &w.terms.alice_refund_auth,
            CommonRole::Bob => &w.terms.bob_claim_auth,
        };
        if mine != *slot {
            return Err(coded("SWAP_RESUME", "the swap log does not carry this wallet's authority in the stated role"));
        }
        Ok(w.with_role(role))
    }
}

// ---------------------------------------------------------- negotiation ----

fn offer_of(v: &Value) -> Result<crate::negotiate::TakerOffer, JsError> {
    Ok(crate::negotiate::TakerOffer {
        auth: st(v, "auth")?,
        spend_pub_hex: st(v, "spend_pub_hex")?,
        view_pub_hex: st(v, "view_pub_hex")?,
        salt_hex: st(v, "salt_hex")?,
        zeph_height_hint: v
            .get("zeph_height_hint")
            .and_then(Value::as_u64)
            .ok_or_else(|| coded("SWAP", "zeph_height_hint"))?,
        include_oracle_memo: v.get("include_oracle_memo").and_then(Value::as_bool).unwrap_or(true),
    })
}

/// Checks a `GET /quote` answer (`MAKER_API.md` Section 3) for the requested
/// direction, asset and payout on the pinned deployment, inside the
/// user-approved price bounds (`bounds_json`: `min_target_amount`,
/// `max_target_amount`, `max_claim_stipend_lamports`, `W2-01`).
#[wasm_bindgen(js_name = checkMakerQuote)]
pub fn check_maker_quote(
    raw_json: &str,
    direction: &str,
    asset: &str,
    payout_lamports: &str,
    bounds_json: &str,
    now_utc: f64,
) -> Result<String, JsError> {
    let bounds = crate::negotiate::PriceBounds::parse(&parse_json(bounds_json, "price bounds")?)
        .map_err(|e| coded("SWAP_BOUNDS", e))?;
    let req = crate::negotiate::QuoteRequest {
        direction: direction.into(),
        asset: asset.into(),
        payout_amount: pure::parse_u64_amount(payout_lamports).map_err(|e| coded("AMOUNT", e))?,
        bounds,
    };
    crate::negotiate::check_quote(&parse_json(raw_json, "quote")?, &req, now_utc as i64)
        .map(|v| v.to_string())
        .map_err(|e| coded("MAKER", e))
}

/// The `/swap/init` body (without the PoW solution) and its `request_hash`.
#[wasm_bindgen(js_name = makerInitBody)]
pub fn maker_init_body(quote_json: &str, offer_json: &str) -> Result<String, JsError> {
    let (body, h) =
        crate::negotiate::init_body(&parse_json(quote_json, "quote")?, &offer_of(&parse_json(offer_json, "offer")?)?)
            .map_err(|e| coded("MAKER", e))?;
    Ok(json!({ "body": body, "request_hash_hex": hex::encode(&h) }).to_string())
}

/// One chunk of the maker proof of work (`undefined` when the chunk has no
/// solution).
#[wasm_bindgen(js_name = solveMakerPow)]
pub fn solve_maker_pow(
    maker_key: &str,
    nonce_hex: &str,
    request_hash_hex: &str,
    bits: u32,
    start: f64,
    max_iters: f64,
) -> Result<Option<String>, JsError> {
    crate::negotiate::solve_maker_pow(maker_key, nonce_hex, request_hash_hex, bits, start as u64, max_iters as u64)
        .map_err(|e| coded("MAKER", e))
}

/// Checks the `/swap/init` answer; returns the agreed terms and the public
/// negotiation fields.
#[wasm_bindgen(js_name = checkMakerInit)]
pub fn check_maker_init(raw_json: &str, quote_json: &str, offer_json: &str) -> Result<String, JsError> {
    crate::negotiate::check_init(
        &parse_json(raw_json, "init")?,
        &parse_json(quote_json, "quote")?,
        &offer_of(&parse_json(offer_json, "offer")?)?,
    )
    .map(|v| v.to_string())
    .map_err(|e| coded("MAKER", e))
}

/// The `/swap/confirm` body.
#[wasm_bindgen(js_name = makerConfirmBody)]
pub fn maker_confirm_body(swap_id_hex: &str, session_token: &str, poks_json: &str) -> Result<String, JsError> {
    crate::negotiate::confirm_body(swap_id_hex, session_token, &parse_json(poks_json, "poks")?)
        .map(|v| v.to_string())
        .map_err(|e| coded("MAKER", e))
}

/// The swap id (terms hash), escrow state PDA and canonical `SwapTermsV3`
/// bytes of `terms` on the pinned escrow program (public data).
#[wasm_bindgen(js_name = swapTermsIds)]
pub fn swap_terms_ids(terms_json: &str) -> Result<String, JsError> {
    let terms = pure::terms_from_json(&parse_json(terms_json, "terms")?).map_err(|e| coded("SWAP", e))?;
    let core = terms.to_core().map_err(|e| coded("SWAP", e))?;
    let prog = parnote_sdk_core::solana::pubkey::Pubkey::from_base58(crate::profile::ESCROW_PROGRAM_ID)
        .map_err(|e| coded("SWAP", e))?;
    let a = core.addresses(&prog);
    Ok(json!({ "swap_id_hex": hex::encode(&a.terms_hash), "state_pda": a.state.to_base58(),
                "terms_hex": hex::encode(&core.to_bytes()) })
    .to_string())
}
