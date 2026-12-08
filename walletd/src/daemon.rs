// SPDX-License-Identifier: AGPL-3.0-or-later
//! The transport-independent daemon core: method dispatch, intent
//! lifecycle, push fan-out and the expiry sweeper.
//!
//! [`Daemon::handle_payload`] takes one frame payload and returns the one
//! response frame, so the whole IPC contract is testable without a socket.
//! `swap.prepare` checks run in a fixed, documented order so the same
//! request in the same state always yields the same error code:
//!
//! 1. params (`E_PARAMS`)
//! 2. `idem` replay (`E_IDEMPOTENT_REPLAY`)
//! 3. keystore unlocked (`E_LOCKED`)
//! 4. static policy bounds (`E_BOUNDS`)
//! 5. Tor `READY` (`E_TOR_DOWN`)
//! 6. firm quote re-fetch over Tor (`E_TOR_DOWN`, `E_MAKER_UNREACHABLE`, `E_QUOTE_STALE`)
//! 7. quote terms, amount and id, fee math (`fee_mismatch`, `fee_overflow`)
//!    and expiry (`E_QUOTE_STALE`), output floor (`E_BOUNDS`), windows
//!    (`E_DEADLINE`)
//! 8. Node A / Node B tips over Tor (`E_TOR_DOWN`, `E_NODE_UNREACHABLE`) and
//!    their agreement (`E_NODES_DIVERGED`)
//! 9. Tor still `READY` after the network round trips (`E_TOR_DOWN`)
//! 10. capacity (`E_CAPACITY`), then the intent is recorded and its prompt
//!     queued for the out-of-band confirmer.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use parnote_sdk_core::hex;
use parnote_sdk_core::solana::pubkey::Pubkey;
use serde_json::{Value, json};

use crate::clock::Clock;
use crate::config::{INTENT_TTL_MS, Policy};
use crate::confirmer::{ConfirmPrompt, ConfirmQueue, OobGesture};
use crate::error::{ErrorCode, WireError};
use crate::frame::{self, FrameError, MAX_FRAME};
use crate::intent::{ConfirmInput, Intent, IntentStore, Summary, new_intent_id};
use crate::keystore::UnlockedKeys;
use crate::nodes::{NodePair, check_agreement};
use crate::proto::{self, EVENT_NET_STATE, EVENT_SWAP_STATE, METHODS, PROTO_VERSION, Params, Parsed, Request};
use crate::quote::{Direction, QuoteRequest, QuoteSource, check_quote, is_hex32};
use crate::receipt::{OriginReceipt, SignedReceipt, sign};
use crate::tor::NetMonitor;

pub const WALLETD_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Depth of each connection's outbound queue (responses and pushes).
pub const OUTBOX_DEPTH: usize = 64;

/// A frame queued for one connection.
pub type OutFrame = Arc<Vec<u8>>;

/// One connection, as the core sees it.
#[derive(Clone)]
pub struct ConnCtx {
    pub id: u64,
    pub outbox: SyncSender<OutFrame>,
    /// Forcibly closes the connection (slow subscriber).
    pub close: Arc<dyn Fn() + Send + Sync>,
}

impl core::fmt::Debug for ConnCtx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnCtx").field("id", &self.id).finish_non_exhaustive()
    }
}

/// Push fan-out to subscribed connections. A subscriber whose queue is full
/// is disconnected rather than silently skipped, so a client never misses
/// an event without knowing it.
#[derive(Default)]
pub struct Hub {
    subs: Mutex<Vec<ConnCtx>>,
}

impl core::fmt::Debug for Hub {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hub").field("subscribers", &lock(&self.subs).len()).finish()
    }
}

impl Hub {
    pub fn add(&self, c: ConnCtx) {
        let mut g = lock(&self.subs);
        if !g.iter().any(|s| s.id == c.id) {
            g.push(c);
        }
    }

    pub fn remove(&self, id: u64) {
        lock(&self.subs).retain(|s| s.id != id);
    }

    pub fn count(&self) -> usize {
        lock(&self.subs).len()
    }

    /// Sends one event to every subscriber. Returns how many got it.
    pub fn broadcast(&self, name: &str, params: Value) -> usize {
        let Ok(bytes) = frame::encode_json(&proto::event(name, params)) else {
            return 0;
        };
        let f: OutFrame = Arc::new(bytes);
        let mut delivered = 0;
        let mut g = lock(&self.subs);
        g.retain(|s| match s.outbox.try_send(f.clone()) {
            Ok(()) => {
                delivered += 1;
                true
            }
            Err(TrySendError::Full(_)) => {
                (s.close)();
                false
            }
            Err(TrySendError::Disconnected(_)) => false,
        });
        delivered
    }
}

#[derive(Default)]
struct KeyState {
    pubkey: Option<VerifyingKey>,
    unlocked: Option<UnlockedKeys>,
}

/// Construction inputs.
pub struct Deps {
    pub policy: Policy,
    pub clock: Arc<dyn Clock>,
    pub net: Arc<NetMonitor>,
    pub quotes: Arc<dyn QuoteSource>,
    pub nodes: Arc<dyn NodePair>,
    /// Readable while locked (from the keystore header).
    pub device_pubkey: Option<VerifyingKey>,
    pub confirmer: &'static str,
}

impl core::fmt::Debug for Deps {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Deps").field("confirmer", &self.confirmer).finish_non_exhaustive()
    }
}

pub struct Daemon {
    policy: Policy,
    clock: Arc<dyn Clock>,
    keys: Mutex<KeyState>,
    intents: Mutex<IntentStore>,
    receipts: Mutex<BTreeMap<String, SignedReceipt>>,
    net: Arc<NetMonitor>,
    quotes: Arc<dyn QuoteSource>,
    nodes: Arc<dyn NodePair>,
    hub: Arc<Hub>,
    queue: ConfirmQueue,
    swap_seq: AtomicU64,
    sweep_wake: (Mutex<bool>, Condvar),
    stopping: AtomicBool,
    confirmer: &'static str,
}

impl core::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Daemon").field("net", &self.net).field("confirmer", &self.confirmer).finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Daemon {
    pub fn new(d: Deps) -> Arc<Self> {
        let hub = Arc::new(Hub::default());
        let h2 = hub.clone();
        d.net.on_change(move |s| {
            h2.broadcast(EVENT_NET_STATE, s.to_json());
        });
        Arc::new(Daemon {
            intents: Mutex::new(IntentStore::new(d.policy.max_prepared_intents)),
            policy: d.policy,
            clock: d.clock,
            keys: Mutex::new(KeyState { pubkey: d.device_pubkey, unlocked: None }),
            receipts: Mutex::new(BTreeMap::new()),
            net: d.net,
            quotes: d.quotes,
            nodes: d.nodes,
            hub,
            queue: ConfirmQueue::default(),
            swap_seq: AtomicU64::new(0),
            sweep_wake: (Mutex::new(false), Condvar::new()),
            stopping: AtomicBool::new(false),
            confirmer: d.confirmer,
        })
    }

    /// Unlocks with keys opened out of band (TTY or passphrase file).
    pub fn unlock(&self, keys: UnlockedKeys) {
        let mut g = lock(&self.keys);
        g.pubkey = Some(keys.device_pubkey());
        g.unlocked = Some(keys);
    }

    pub fn lock_wallet(&self) {
        lock(&self.keys).unlocked = None;
    }

    pub fn is_locked(&self) -> bool {
        lock(&self.keys).unlocked.is_none()
    }

    pub fn device_pubkey(&self) -> Option<VerifyingKey> {
        lock(&self.keys).pubkey
    }

    pub fn hub(&self) -> &Hub {
        &self.hub
    }

    pub fn net(&self) -> &Arc<NetMonitor> {
        &self.net
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub(crate) fn confirm_queue(&self) -> &ConfirmQueue {
        &self.queue
    }

    /// Handles one frame payload. `Err` carries the `E_FRAME` answer after
    /// which the connection must close.
    pub fn handle_payload(&self, conn: &ConnCtx, payload: &[u8]) -> Result<Value, Value> {
        let obj = match frame::parse_object(payload) {
            Ok(o) => o,
            Err(e) => return Err(proto::frame_err(&e, e.reason())),
        };
        match proto::parse_request(obj) {
            Parsed::Ok(req) => Ok(self.handle(conn, req)),
            Parsed::Reject { id, err } => Ok(proto::err(id, &err)),
            Parsed::Frame(e, reason) => Err(proto::frame_err(&e, reason)),
        }
    }

    /// Dispatches a validated request.
    pub fn handle(&self, conn: &ConnCtx, req: Request) -> Value {
        let id = req.id;
        let r = match req.method.as_str() {
            "hello" => self.hello(req),
            "status" => self.status(req),
            "subscribe" => self.subscribe(conn, req),
            "swap.prepare" => self.swap_prepare(req),
            "swap.cancel" => self.swap_cancel(req),
            "swap.status" => self.swap_status(req),
            "maker.inventory" => self.maker_inventory(req),
            "receipt.get" => self.receipt_get(req),
            // Unreachable: `parse_request` only admits `METHODS`.
            other => Err(WireError::new(ErrorCode::Method).with("method", other)),
        };
        match r {
            Ok(v) => proto::ok(id, v),
            Err(e) => proto::err(id, &e),
        }
    }

    fn hello(&self, req: Request) -> Result<Value, WireError> {
        let mut p = Params::new(req.params);
        for k in ["client", "client_version"] {
            if let Some(s) = p.opt_str(k)?
                && (s.is_empty() || s.len() > 64)
            {
                return Err(WireError::params(k, "length_1_to_64"));
            }
        }
        if let Some(v) = p.opt("proto") {
            let list = v.as_array().ok_or_else(|| WireError::params("proto", "not_array"))?;
            if !list.iter().any(|x| frame::as_u64(x) == Some(PROTO_VERSION)) {
                return Err(WireError::new(ErrorCode::Version).with("supported", json!([PROTO_VERSION])));
            }
        }
        p.finish()?;
        let k = lock(&self.keys);
        Ok(json!({
            "walletd_version": WALLETD_VERSION,
            "proto": PROTO_VERSION,
            "network": self.policy.network.as_str(),
            "tor": self.net.snapshot().to_json(),
            "methods": METHODS,
            "events": [EVENT_SWAP_STATE, EVENT_NET_STATE],
            "max_frame": MAX_FRAME as u64,
            "intent_ttl_ms": INTENT_TTL_MS,
            "locked": k.unlocked.is_none(),
            "device_pubkey": k.pubkey.map(|p| hex::encode(p.as_bytes())),
            "confirmer": self.confirmer,
            "net_policy": self.net.policy().as_str(),
        }))
    }

    fn status(&self, req: Request) -> Result<Value, WireError> {
        Params::new(req.params).finish()?;
        let now = self.clock.now_ms();
        let (active, expired) = lock(&self.intents).active(now);
        self.push_intents(&expired);
        let swaps: Vec<Value> = active
            .iter()
            .map(|i| json!({"intent_id": i.id, "state": i.state.as_str(), "expires_at_ms": i.expires_at_ms}))
            .collect();
        Ok(json!({
            "locked": self.is_locked(),
            "network": self.policy.network.as_str(),
            "tor": self.net.snapshot().state.as_str(),
            // Filled by the Part 2 wallet backend; `null` means "not known",
            // never "zero".
            "balances": Value::Null,
            "active_swaps": swaps,
        }))
    }

    fn subscribe(&self, conn: &ConnCtx, req: Request) -> Result<Value, WireError> {
        Params::new(req.params).finish()?;
        // Register first, snapshot second: a transition in between is
        // delivered twice (same `seq`), never lost.
        self.hub.add(conn.clone());
        Ok(json!({
            "subscribed": true,
            "events": [EVENT_SWAP_STATE, EVENT_NET_STATE],
            "net": self.net.snapshot().to_json(),
        }))
    }

    fn swap_prepare(&self, req: Request) -> Result<Value, WireError> {
        let idem = req.idem.clone().ok_or_else(|| WireError::params("idem", "required"))?;
        // 1. params
        let mut p = Params::new(req.params);
        let pair = p.str("pair")?;
        let direction_s = p.str("direction")?;
        let direction =
            Direction::parse(&direction_s).ok_or_else(|| WireError::params("direction", "not_a_direction"))?;
        let amount_in = p.dec_u64("amount_in")?;
        let min_out = p.dec_u64("min_out")?;
        let max_slippage_bps = p.u64("max_slippage_bps")?;
        let maker_id = p.str("maker_id")?;
        let quote_id = p.str("quote_id")?;
        p.finish()?;
        if Pubkey::from_base58(&maker_id).is_err() {
            return Err(WireError::params("maker_id", "not_base58_32_bytes"));
        }
        if !is_hex32(&quote_id) {
            return Err(WireError::params("quote_id", "not_128_bit_lowercase_hex"));
        }
        if pair.is_empty() || pair.len() > 32 {
            return Err(WireError::params("pair", "length_1_to_32"));
        }
        // 2. idem
        lock(&self.intents).check_idem(&idem, self.clock.now_ms())?;
        // 3. locked
        if self.is_locked() {
            return Err(WireError::new(ErrorCode::Locked));
        }
        // 4. static bounds
        let pol = &self.policy;
        if !pol.served_assets.iter().any(|a| a == &pair) {
            return Err(WireError::bounds("pair", "not_served", json!(pol.served_assets)));
        }
        let range = match direction {
            Direction::SolToZph => pol.sol_in,
            Direction::ZphToSol => pol.asset_in,
        };
        if amount_in < range.min {
            return Err(WireError::bounds("amount_in", "below_min", range.min.to_string()));
        }
        if amount_in > range.max {
            return Err(WireError::bounds("amount_in", "above_max", range.max.to_string()));
        }
        if min_out == 0 {
            return Err(WireError::bounds("min_out", "zero", "1"));
        }
        if max_slippage_bps > pol.max_slippage_bps {
            return Err(WireError::bounds("max_slippage_bps", "above_max", pol.max_slippage_bps));
        }
        if !pol.makers.contains_key(&maker_id) {
            return Err(WireError::bounds("maker_id", "unknown_maker", Value::Null));
        }
        // 5. Tor
        self.net.require_ready()?;
        // 6. firm quote over Tor
        let qreq = QuoteRequest { asset: pair.clone(), direction, amount_in, maker_key: maker_id.clone() };
        let q = self.quotes.firm_quote(&qreq)?;
        // 7. quote checks
        check_quote(&qreq, min_out, &q, self.clock.now_ms(), pol)?;
        let fees =
            q.fee_summary().ok_or_else(|| WireError::new(ErrorCode::QuoteStale).with("reason", "fee_overflow"))?;
        // 8. nodes
        let (a, b) = self.nodes.observe()?;
        check_agreement(&a, &b, pol.max_node_height_skew)?;
        // 9. Tor still up after the round trips
        self.net.require_ready()?;
        // 10. record
        let now = self.clock.now_ms();
        let intent_id = new_intent_id();
        let summary = Summary::new(json!({
            "intent_id": intent_id,
            "network": pol.network.as_str(),
            "pair": pair,
            "direction": direction.as_str(),
            "amount_in": amount_in.to_string(),
            "min_out": min_out.to_string(),
            "quoted_out": q.amount_out().to_string(),
            "max_slippage_bps": max_slippage_bps,
            "maker_id": maker_id,
            "quote_id": quote_id,
            "firm_quote_id": q.quote_id,
            "quote_expires_at": q.expires_at,
            "deployer_fee_bps": q.deployer_fee_bps,
            "deployer_fee_lamports": q.deployer_fee_lamports.to_string(),
            "claim_stipend_lamports": q.claim_stipend_lamports.to_string(),
            "payout_lamports": q.payout_amount.to_string(),
            "target_amount": q.target_amount.to_string(),
            "vault_required_lamports": fees.vault_required.to_string(),
            "taker_role": fees.taker_role,
            "taker_sol_debit_lamports": fees.taker_sol_debit.to_string(),
            "taker_sol_credit_lamports": fees.taker_sol_credit.to_string(),
            "t0_offset_s": q.t0_offset_s,
            "claim_window_s": q.claim_window_s,
            "t2_offset_s": q.t2_offset_s,
            "target_min_conf": q.target_min_conf,
            "node_a": a.to_json(),
            "node_b": b.to_json(),
            "created_at_ms": now,
            "expires_at_ms": now + INTENT_TTL_MS,
        }));
        let it =
            lock(&self.intents).insert_prepared(idem, intent_id, summary, q.expires_at.saturating_mul(1000), now)?;
        self.push_intents(std::slice::from_ref(&it));
        self.queue.push(ConfirmPrompt::from_intent(&it));
        self.wake_sweeper();
        Ok(json!({
            "intent_id": it.id,
            "state": it.state.as_str(),
            "summary": it.summary.json(),
            "summary_digest": hex::encode(&it.digest),
            "confirm_code": it.code,
            "expires_at_ms": it.expires_at_ms,
            "confirm_via": self.confirmer,
        }))
    }

    fn intent_id_param(p: &mut Params) -> Result<String, WireError> {
        let id = p.str("intent_id")?;
        if !is_hex32(&id) {
            return Err(WireError::params("intent_id", "not_128_bit_lowercase_hex"));
        }
        Ok(id)
    }

    fn swap_cancel(&self, req: Request) -> Result<Value, WireError> {
        let idem = req.idem.clone().ok_or_else(|| WireError::params("idem", "required"))?;
        let mut p = Params::new(req.params);
        let id = Self::intent_id_param(&mut p)?;
        p.finish()?;
        let now = self.clock.now_ms();
        let mut st = lock(&self.intents);
        // Apply expiry first so an expiry discovered here is still announced.
        let pre = st.get(&id, now);
        let r = st.cancel(idem, &id, now);
        drop(st);
        if let Some((it, true)) = pre {
            self.push_intents(&[it]);
        }
        let events = r?;
        self.push_intents(&events);
        Ok(json!({"intent_id": id, "state": "cancelled"}))
    }

    fn swap_status(&self, req: Request) -> Result<Value, WireError> {
        let mut p = Params::new(req.params);
        let id = Self::intent_id_param(&mut p)?;
        p.finish()?;
        let got = lock(&self.intents).get(&id, self.clock.now_ms());
        match got {
            Some((it, changed)) => {
                if changed {
                    self.push_intents(std::slice::from_ref(&it));
                }
                Ok(it.to_json())
            }
            None => Err(WireError::new(ErrorCode::NotFound).with("intent_id", id)),
        }
    }

    fn maker_inventory(&self, req: Request) -> Result<Value, WireError> {
        Params::new(req.params).finish()?;
        // Milestone 2 keeps maker admin actions out of the GUI; the read-only
        // maker backend lands with Part 2.
        Ok(
            json!({"enabled": false, "reason": "maker_role_not_configured", "balances": Value::Null, "open_escrows": []}),
        )
    }

    fn receipt_get(&self, req: Request) -> Result<Value, WireError> {
        let mut p = Params::new(req.params);
        let swap_id = p.str("swap_id")?;
        p.finish()?;
        if swap_id.is_empty() || swap_id.len() > 128 {
            return Err(WireError::params("swap_id", "length_1_to_128"));
        }
        match lock(&self.receipts).get(&swap_id) {
            Some(r) => Ok(r.to_json()),
            None => Err(WireError::new(ErrorCode::NotFound).with("swap_id", swap_id)),
        }
    }

    /// Signs and stores a receipt (called by the swap executor).
    pub fn record_receipt(&self, r: OriginReceipt) -> Result<SignedReceipt, WireError> {
        let k = lock(&self.keys);
        let keys = k.unlocked.as_ref().ok_or_else(|| WireError::new(ErrorCode::Locked))?;
        let s =
            sign(r, keys.device()).map_err(|_| WireError::new(ErrorCode::Internal).with("reason", "receipt_sign"))?;
        drop(k);
        lock(&self.receipts).insert(s.receipt.swap_id.clone(), s.clone());
        Ok(s)
    }

    fn push_intents(&self, its: &[Intent]) {
        for it in its {
            let mut v = it.event_json();
            v["seq"] = json!(self.swap_seq.fetch_add(1, Ordering::SeqCst) + 1);
            self.hub.broadcast(EVENT_SWAP_STATE, v);
        }
    }

    /// How long the confirmer may take for this intent; `None` if it is no
    /// longer `prepared`.
    pub(crate) fn time_left(&self, id: &str) -> Option<Duration> {
        let now = self.clock.now_ms();
        let (it, changed) = lock(&self.intents).get(id, now)?;
        if changed {
            self.push_intents(std::slice::from_ref(&it));
        }
        if it.state != crate::intent::IntentState::Prepared {
            return None;
        }
        Some(Duration::from_millis(it.expires_at_ms.saturating_sub(now)))
    }

    /// Applies an approval. Requires an [`OobGesture`], which only the
    /// confirmer module can create.
    pub(crate) fn confirm_with_gesture(&self, g: &OobGesture, id: &str, code: &str) -> Result<Intent, WireError> {
        let input = ConfirmInput {
            intent_id: id,
            typed_code: code,
            tor_ready: self.net.is_ready(),
            now_ms: self.clock.now_ms(),
        };
        let r = lock(&self.intents).confirm(g, input);
        match r {
            Ok(it) => {
                self.push_intents(std::slice::from_ref(&it));
                Ok(it)
            }
            Err(f) => {
                if let Some(it) = f.changed {
                    self.push_intents(&[*it]);
                }
                Err(f.error)
            }
        }
    }

    /// Cancels after a denial, a timeout or an unavailable confirmer.
    pub(crate) fn cancel_from_confirmer(&self, id: &str, reason: &'static str) -> WireError {
        let now = self.clock.now_ms();
        let changed = lock(&self.intents).cancel_internal(id, reason, now);
        let expired = matches!(&changed, Some(it) if it.state == crate::intent::IntentState::Expired);
        if let Some(it) = changed {
            self.push_intents(&[it]);
        }
        if expired {
            WireError::new(ErrorCode::IntentExpired).with("intent_id", id)
        } else {
            WireError::new(ErrorCode::ConfirmDenied).with("intent_id", id).with("reason", reason)
        }
    }

    /// Expires overdue intents and pushes their `swap.state`.
    pub fn sweep(&self) {
        let ex = lock(&self.intents).sweep(self.clock.now_ms());
        self.push_intents(&ex);
    }

    fn wake_sweeper(&self) {
        let (m, cv) = &self.sweep_wake;
        *lock(m) = true;
        cv.notify_all();
    }

    /// Sleeps until the next expiry (no idle wakeups when nothing is
    /// pending), then sweeps.
    pub fn spawn_sweeper(self: &Arc<Self>) -> std::io::Result<std::thread::JoinHandle<()>> {
        let me = self.clone();
        std::thread::Builder::new().name("walletd-sweeper".into()).spawn(move || {
            while !me.stopping.load(Ordering::SeqCst) {
                let next = lock(&me.intents).next_expiry();
                let (m, cv) = &me.sweep_wake;
                let mut woke = lock(m);
                if !*woke {
                    woke = match next {
                        None => cv.wait(woke).unwrap_or_else(|e| e.into_inner()),
                        Some(t) => {
                            let wait = t.saturating_add(1).saturating_sub(me.clock.now_ms());
                            cv.wait_timeout(woke, Duration::from_millis(wait.max(1)))
                                .unwrap_or_else(|e| e.into_inner())
                                .0
                        }
                    };
                }
                *woke = false;
                drop(woke);
                me.sweep();
            }
        })
    }

    pub fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.queue.shutdown();
        self.wake_sweeper();
    }

    /// Every intent's state (tests and audits).
    pub fn intent_states(&self) -> Vec<(String, crate::intent::IntentState)> {
        lock(&self.intents).states()
    }
}

/// The `E_FRAME` answer for a transport-level frame error.
pub fn frame_error_reply(e: &FrameError) -> Value {
    proto::frame_err(e, e.reason())
}
