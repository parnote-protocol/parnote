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
//! 7. the maker's Ed25519 signature over the quote echo with the pinned
//!    maker key (`signed_quote_*`), quote terms, amount and id, fee math
//!    (`fee_mismatch`, `fee_overflow`) and expiry (`E_QUOTE_STALE`), output
//!    floor (`E_BOUNDS`), windows (`E_DEADLINE`)
//! 8. Node A / Node B tips over Tor (`E_TOR_DOWN`, `E_NODE_UNREACHABLE`) and
//!    their agreement (`E_NODES_DIVERGED`), the block hashes at the common
//!    height included when the tips differ in height
//! 9. Tor still `READY` after the network round trips (`E_TOR_DOWN`)
//! 10. capacity (`E_CAPACITY`), then the intent is recorded and its prompt
//!     queued for the out-of-band confirmer.
//!
//! The executor runs confirmed swaps on a bounded pool of
//! [`EXECUTOR_WORKERS`] threads with a per-swap lock (one swap never runs
//! twice at once), so a stalled swap holds one worker and never starves the
//! others. The workers wait on one condition variable paired with the
//! queue's own lock (no shared wake flag a peer could clear), so no wakeup
//! is lost and shutdown always reaches every worker. Any swap with a WAL
//! (resumed after a restart, or negotiated in this run) waits for Tor
//! `READY` before it steps, and an `E_TOR_DOWN` is retried with bounded
//! backoff by resuming from the WAL instead of failing it: a live WAL swap
//! is never abandoned because Tor was bootstrapping or dropped. Resumed swaps
//! stay visible in `swap.status` and `status.active_swaps`, with the
//! `confirm_code` recomputed from their confirmed digest (display only).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
use crate::executor::{EngineCtx, EngineEvent, EscrowView, ExecFailure, Outcome, SwapEngine, SwapJob};
use crate::frame::{self, FrameError, MAX_FRAME};
use crate::intent::{ConfirmInput, Intent, IntentStore, Owner, Summary, new_intent_id};
use crate::keystore::UnlockedKeys;
use crate::nodes::{NodePair, verify_agreement};
use crate::proto::{self, EVENT_NET_STATE, EVENT_SWAP_STATE, METHODS, PROTO_VERSION, Params, Parsed, Request};
use crate::quote::{Direction, QuoteRequest, QuoteSource, check_quote, is_hex32};
use crate::receipt::{EscrowSignatures, NodeView, OriginReceipt, ReceiptStore, SignedReceipt, ZephyrLeg, sign};
use crate::telemetry::Telemetry;
use crate::tor::NetMonitor;
use crate::zephyr::{ZEPHYR_ASSETS, ZephyrWalletBackend};
use zeroize::Zeroizing;

pub const WALLETD_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Depth of each connection's outbound queue (responses and pushes).
pub const OUTBOX_DEPTH: usize = 64;
/// Swaps the executor runs at once.
pub const EXECUTOR_WORKERS: usize = 4;
/// First and largest pause between attempts of a resumed swap that found
/// Tor down.
pub const RESUME_BACKOFF: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(60));

/// A frame queued for one connection.
pub type OutFrame = Arc<Vec<u8>>;

/// One connection, as the core sees it.
#[derive(Clone)]
pub struct ConnCtx {
    pub id: u64,
    /// The peer's process id, from the kernel (`SO_PEERCRED`), when known.
    pub peer_pid: Option<i64>,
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

    /// Whether connection `id` is subscribed.
    pub fn contains(&self, id: u64) -> bool {
        lock(&self.subs).iter().any(|s| s.id == id)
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
    /// `telemetry.nodes` and `maker.market` (`None`: both answer
    /// `E_NODES_DIVERGED` / `E_BOUNDS` as unconfigured).
    pub telemetry: Option<Arc<Telemetry>>,
    /// The swap engine (`None`: confirmed intents fail closed with
    /// `E_STATE` `engine_unconfigured`).
    pub engine: Option<Arc<dyn SwapEngine>>,
    /// The Zephyr wallet behind `status.balances.zephyr`.
    pub zephyr: Option<Arc<dyn ZephyrWalletBackend>>,
    /// Where signed receipts are kept (a private directory); `None` keeps
    /// them in memory only (tests).
    pub receipts_dir: Option<std::path::PathBuf>,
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
    telemetry: Option<Arc<Telemetry>>,
    engine: Option<Arc<dyn SwapEngine>>,
    zephyr: Option<Arc<dyn ZephyrWalletBackend>>,
    /// Raw firm quotes of prepared intents (the executor needs the PoW
    /// challenge and the signed quote echo).
    quote_raw: Mutex<BTreeMap<String, Value>>,
    /// Escrow views by intent id.
    escrows: Mutex<BTreeMap<String, EscrowView>>,
    /// Summaries of resumed jobs whose intent predates this process.
    resumed: Mutex<BTreeMap<String, (Value, String)>>,
    /// Queued jobs and the per-swap lock, under one lock with `exec_cv`.
    exec: Mutex<ExecQueue>,
    exec_cv: Condvar,
    /// Wakes sleeping jobs only at shutdown.
    stop_wake: (Mutex<()>, Condvar),
    resume_backoff: Mutex<(Duration, Duration)>,
    receipt_store: Option<ReceiptStore>,
    balances: Mutex<BalanceCache>,
    me: std::sync::Weak<Daemon>,
}

/// The executor's queue and the swaps workers run (the per-swap lock).
#[derive(Debug, Default)]
struct ExecQueue {
    jobs: VecDeque<SwapJob>,
    running: BTreeSet<String>,
}

impl ExecQueue {
    /// The oldest queued job whose swap no worker runs, marked running.
    fn take(&mut self) -> Option<SwapJob> {
        let i = self.jobs.iter().position(|j| !self.running.contains(&j.intent_id))?;
        let j = self.jobs.remove(i)?;
        self.running.insert(j.intent_id.clone());
        Some(j)
    }
}

/// The last balance observation and whether a refresh runs.
#[derive(Debug, Default)]
struct BalanceCache {
    value: Option<Value>,
    at_ms: u64,
    refreshing: bool,
}

/// Balances are refreshed in the background at most this often.
pub const BALANCE_REFRESH_MS: u64 = 15_000;
/// A snapshot older than this is reported `stale: true`.
pub const BALANCE_STALE_MS: u64 = 60_000;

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
        let receipt_store = d.receipts_dir.map(ReceiptStore::new);
        // Receipts signed before a restart, by this device's key only.
        let loaded: BTreeMap<String, SignedReceipt> = receipt_store
            .as_ref()
            .map(|st| st.load(d.device_pubkey.as_ref()).into_iter().collect())
            .unwrap_or_default();
        Arc::new_cyclic(|me| Daemon {
            me: me.clone(),
            intents: Mutex::new(IntentStore::new(d.policy.max_prepared_intents)),
            policy: d.policy,
            clock: d.clock,
            keys: Mutex::new(KeyState { pubkey: d.device_pubkey, unlocked: None }),
            receipts: Mutex::new(loaded),
            net: d.net,
            quotes: d.quotes,
            nodes: d.nodes,
            hub,
            queue: ConfirmQueue::default(),
            swap_seq: AtomicU64::new(0),
            sweep_wake: (Mutex::new(false), Condvar::new()),
            stopping: AtomicBool::new(false),
            confirmer: d.confirmer,
            telemetry: d.telemetry,
            engine: d.engine,
            zephyr: d.zephyr,
            quote_raw: Mutex::new(BTreeMap::new()),
            escrows: Mutex::new(BTreeMap::new()),
            resumed: Mutex::new(BTreeMap::new()),
            exec: Mutex::new(ExecQueue::default()),
            exec_cv: Condvar::new(),
            stop_wake: (Mutex::new(()), Condvar::new()),
            resume_backoff: Mutex::new(RESUME_BACKOFF),
            receipt_store,
            balances: Mutex::new(BalanceCache::default()),
        })
    }

    /// The backoff of resumed swaps that find Tor down (tests shorten it).
    pub fn set_resume_backoff(&self, first: Duration, max: Duration) {
        *lock(&self.resume_backoff) = (first, max.max(first));
    }

    /// Unlocks with keys opened out of band (TTY or passphrase file).
    pub fn unlock(&self, keys: UnlockedKeys) {
        let mut g = lock(&self.keys);
        if let Some(z) = &self.zephyr {
            z.unlock(keys.seed());
        }
        g.pubkey = Some(keys.device_pubkey());
        g.unlocked = Some(keys);
    }

    pub fn lock_wallet(&self) {
        let mut g = lock(&self.keys);
        g.unlocked = None;
        if let Some(z) = &self.zephyr {
            z.lock();
        }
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

    fn self_arc(&self) -> Option<Arc<Daemon>> {
        self.me.upgrade()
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
            "swap.prepare" => self.swap_prepare(conn, req),
            "swap.cancel" => self.swap_cancel(conn, req),
            "swap.status" => self.swap_status(req),
            "maker.inventory" => self.maker_inventory(req),
            "receipt.get" => self.receipt_get(req),
            "receipt.verify" => self.receipt_verify(req),
            "telemetry.nodes" => self.telemetry_nodes(req),
            "maker.market" => self.maker_market(req),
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
            "engine": self.engine.as_ref().map(|e| e.name()),
            "zephyr_backend": self.zephyr.as_ref().map(|z| z.name()),
            "profile": crate::profile::to_json(),
        }))
    }

    fn status(&self, req: Request) -> Result<Value, WireError> {
        Params::new(req.params).finish()?;
        let now = self.clock.now_ms();
        let (active, expired) = lock(&self.intents).active(now);
        self.push_intents(&expired);
        let mut swaps: Vec<Value> = active
            .iter()
            .map(|i| json!({"intent_id": i.id, "state": i.state.as_str(), "expires_at_ms": i.expires_at_ms}))
            .collect();
        // Swaps resumed from their WAL have no intent in this process; they
        // are listed too, so a client learns of them after a restart.
        for (id, (summary, _)) in lock(&self.resumed).iter() {
            swaps.push(json!({
                "intent_id": id,
                "state": "confirmed",
                "reason": "resumed_from_wal",
                "expires_at_ms": summary.get("expires_at_ms").cloned().unwrap_or(Value::Null),
            }));
        }
        Ok(json!({
            "locked": self.is_locked(),
            "network": self.policy.network.as_str(),
            "tor": self.net.snapshot().state.as_str(),
            // `null` means "not known", never "zero".
            "balances": self.balances_snapshot(),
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

    fn swap_prepare(&self, conn: &ConnCtx, req: Request) -> Result<Value, WireError> {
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
        verify_agreement(self.nodes.as_ref(), &a, &b, pol.max_node_height_skew)?;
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
        let owner = Owner { conn: conn.id, pid: conn.peer_pid };
        let it = lock(&self.intents).insert_prepared(
            idem,
            intent_id,
            summary,
            q.expires_at.saturating_mul(1000),
            now,
            owner,
        )?;
        // Keep raw quotes of prepared intents only (cancelled and expired
        // intents never reach the executor).
        let prepared: Vec<String> = lock(&self.intents)
            .states()
            .into_iter()
            .filter(|(_, st)| *st == crate::intent::IntentState::Prepared)
            .map(|(i, _)| i)
            .collect();
        {
            let mut g = lock(&self.quote_raw);
            g.retain(|k, _| prepared.contains(k));
            g.insert(it.id.clone(), q.raw.clone());
        }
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

    /// `swap.cancel`: only the client that prepared the intent (same
    /// connection, or same process after a reconnect) may cancel it. The
    /// intent's queued prompt is dropped and a confirmer asking about it is
    /// stopped at once (a hook's process group is killed).
    fn swap_cancel(&self, conn: &ConnCtx, req: Request) -> Result<Value, WireError> {
        let idem = req.idem.clone().ok_or_else(|| WireError::params("idem", "required"))?;
        let mut p = Params::new(req.params);
        let id = Self::intent_id_param(&mut p)?;
        p.finish()?;
        let now = self.clock.now_ms();
        let who = Owner { conn: conn.id, pid: conn.peer_pid };
        let mut st = lock(&self.intents);
        // Apply expiry first so an expiry discovered here is still announced.
        let pre = st.get(&id, now);
        let r = st.cancel(idem, &id, now, &who);
        drop(st);
        if let Some((it, true)) = pre {
            self.push_intents(&[it]);
        }
        let events = r?;
        self.queue.cancel(&id);
        self.push_intents(&events);
        Ok(json!({"intent_id": id, "state": "cancelled"}))
    }

    fn swap_status(&self, req: Request) -> Result<Value, WireError> {
        let mut p = Params::new(req.params);
        let id = Self::intent_id_param(&mut p)?;
        p.finish()?;
        let got = lock(&self.intents).get(&id, self.clock.now_ms());
        let escrow = lock(&self.escrows).get(&id).map(EscrowView::to_json).unwrap_or(Value::Null);
        match got {
            Some((it, changed)) => {
                if changed {
                    self.push_intents(std::slice::from_ref(&it));
                }
                let mut v = it.to_json();
                v["escrow"] = escrow;
                Ok(v)
            }
            None => match lock(&self.resumed).get(&id) {
                // A swap resumed from its WAL after a restart: its intent is
                // gone, its confirmed summary is in the sidecar. Its code is
                // recomputed from the digest the user confirmed (display
                // only: the swap is past confirmation), so a client checks
                // it exactly as it checks a prepared intent.
                Some((summary, digest)) => Ok(json!({
                    "intent_id": id,
                    "state": "confirmed",
                    "reason": "resumed_from_wal",
                    "summary": summary,
                    "summary_digest": digest,
                    "confirm_code": hex::decode_n::<32>(digest)
                        .map(|d| Value::String(crate::intent::confirm_code(&d)))
                        .unwrap_or(Value::Null),
                    "created_at_ms": summary.get("created_at_ms").cloned().unwrap_or(Value::Null),
                    "expires_at_ms": summary.get("expires_at_ms").cloned().unwrap_or(Value::Null),
                    "escrow": escrow,
                })),
                None => Err(WireError::new(ErrorCode::NotFound).with("intent_id", id)),
            },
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

    /// Signs and stores a receipt (called by the swap executor), findable
    /// by its `swap_id` and, when given, by the intent id. It is written to
    /// disk (`0600`) before it is served; a failed write is reported (the
    /// receipt stays served from memory).
    pub fn record_receipt(&self, r: OriginReceipt, intent_id: Option<&str>) -> Result<SignedReceipt, WireError> {
        let k = lock(&self.keys);
        let keys = k.unlocked.as_ref().ok_or_else(|| WireError::new(ErrorCode::Locked))?;
        let s =
            sign(r, keys.device()).map_err(|_| WireError::new(ErrorCode::Internal).with("reason", "receipt_sign"))?;
        drop(k);
        let saved = match &self.receipt_store {
            Some(st) => st.save(&s, intent_id),
            None => Ok(()),
        };
        {
            let mut g = lock(&self.receipts);
            g.insert(s.receipt.swap_id.clone(), s.clone());
            if let Some(i) = intent_id {
                g.insert(i.to_owned(), s.clone());
            }
        }
        saved.map_err(|_| WireError::new(ErrorCode::Internal).with("reason", "receipt_not_persisted"))?;
        Ok(s)
    }

    fn receipt_verify(&self, req: Request) -> Result<Value, WireError> {
        let mut p = Params::new(req.params);
        let receipt = p.opt("receipt").ok_or_else(|| WireError::params("receipt", "required"))?;
        if !receipt.is_object() {
            return Err(WireError::params("receipt", "not_object"));
        }
        let pin = match p.opt_str("pubkey")? {
            Some(h) => {
                let b: [u8; 32] = hex::decode_n(&h).map_err(|_| WireError::params("pubkey", "not_64_lowercase_hex"))?;
                if h != h.to_ascii_lowercase() {
                    return Err(WireError::params("pubkey", "not_64_lowercase_hex"));
                }
                Some(VerifyingKey::from_bytes(&b).map_err(|_| WireError::params("pubkey", "not_ed25519"))?)
            }
            None => None,
        };
        p.finish()?;
        let env_key = receipt.get("device_pubkey").and_then(Value::as_str).map(str::to_owned);
        let own = self.device_pubkey().map(|k| hex::encode(k.as_bytes()));
        let device_key_match = env_key.is_some() && env_key == own;
        let text = serde_json::to_string(&receipt).map_err(|_| WireError::new(ErrorCode::Internal))?;
        // A self-consistent signature proves nothing on its own: `valid`
        // needs the signer to be the pinned key or this walletd's own.
        Ok(match crate::receipt::verify(&text, pin.as_ref()) {
            Ok(r) => {
                let trusted = pin.is_some() || device_key_match;
                json!({
                    "valid": trusted,
                    "signature_valid": true,
                    "trusted_key_verified": trusted,
                    "pinned": pin.is_some(),
                    "device_key_match": device_key_match,
                    "device_pubkey": env_key,
                    "swap_id": r.swap_id,
                    "summary_digest": r.summary_digest,
                    "outcome": r.outcome,
                    "error": if trusted { Value::Null } else { json!("UntrustedSigner") },
                })
            }
            Err(e) => json!({
                "valid": false,
                "signature_valid": false,
                "trusted_key_verified": false,
                "pinned": pin.is_some(),
                "device_key_match": device_key_match,
                "device_pubkey": env_key,
                "error": format!("{e:?}"),
            }),
        })
    }

    fn telemetry_nodes(&self, req: Request) -> Result<Value, WireError> {
        Params::new(req.params).finish()?;
        match &self.telemetry {
            Some(t) => t.nodes(),
            None => {
                self.net.require_ready()?;
                Err(WireError::new(ErrorCode::NodesDiverged).with("reason", "unconfigured"))
            }
        }
    }

    fn maker_market(&self, req: Request) -> Result<Value, WireError> {
        let mut p = Params::new(req.params);
        let maker = p.opt_str("maker_id")?;
        let asset = p.opt_str("asset")?;
        p.finish()?;
        if let Some(m) = &maker
            && Pubkey::from_base58(m).is_err()
        {
            return Err(WireError::params("maker_id", "not_base58_32_bytes"));
        }
        if let Some(a) = &asset
            && (a.is_empty() || a.len() > 32)
        {
            return Err(WireError::params("asset", "length_1_to_32"));
        }
        match &self.telemetry {
            Some(t) => t.market(maker, asset),
            None => Err(WireError::bounds("maker_id", "no_default_maker", Value::Null)),
        }
    }

    /// The `status.balances` snapshot; starts a background refresh when it
    /// is older than [`BALANCE_REFRESH_MS`] (never blocks the caller).
    fn balances_snapshot(self: &Daemon) -> Value {
        let now = self.clock.now_ms();
        let mut g = lock(&self.balances);
        let want = !g.refreshing
            && (g.value.is_none() || now.saturating_sub(g.at_ms) >= BALANCE_REFRESH_MS)
            && !self.is_locked()
            && self.net.is_ready()
            && (self.engine.is_some() || self.zephyr.is_some());
        if want && let Some(me) = self.self_arc() {
            g.refreshing = true;
            let seed = lock(&self.keys).unlocked.as_ref().map(|k| Zeroizing::new(*k.seed()));
            let spawned = std::thread::Builder::new().name("walletd-balances".into()).spawn(move || {
                me.refresh_balances(seed);
            });
            if spawned.is_err() {
                g.refreshing = false;
            }
        }
        match &g.value {
            Some(v) => {
                let mut v = v.clone();
                v["stale"] = json!(now.saturating_sub(g.at_ms) >= BALANCE_STALE_MS);
                v
            }
            None => Value::Null,
        }
    }

    /// Whether a background balance refresh runs (tests).
    #[cfg(test)]
    pub(crate) fn balances_refreshing(&self) -> bool {
        lock(&self.balances).refreshing
    }

    /// One balance observation (SOL through the engine, Zephyr through the
    /// backend).
    pub fn refresh_balances(&self, seed: Option<Zeroizing<[u8; 64]>>) {
        let (sol, sol_err) = match (&self.engine, &seed) {
            (Some(e), Some(s)) => match e.sol_balance(s) {
                Ok((addr, lamports)) => (json!({"address": addr, "lamports": lamports.to_string()}), Value::Null),
                Err(r) => (Value::Null, json!(r)),
            },
            (None, _) => (Value::Null, json!("engine_unconfigured")),
            (_, None) => (Value::Null, json!("locked")),
        };
        let (zephyr, z_err) = match &self.zephyr {
            Some(z) => match z.balances() {
                Ok(b) => {
                    let mut o = serde_json::Map::new();
                    o.insert("backend".into(), json!(z.name()));
                    for a in ZEPHYR_ASSETS {
                        o.insert(a.into(), json!(b.get(a).copied().unwrap_or(0).to_string()));
                    }
                    (Value::Object(o), Value::Null)
                }
                Err(e) => (Value::Null, json!(e.0)),
            },
            None => (Value::Null, json!("zephyr_backend_unconfigured")),
        };
        let now = self.clock.now_ms();
        let mut g = lock(&self.balances);
        g.refreshing = false;
        if sol.is_null() && zephyr.is_null() && g.value.is_some() {
            // Keep the last good snapshot (it turns stale), record the errors.
            if let Some(v) = g.value.as_mut() {
                v["errors"] = json!({"sol": sol_err, "zephyr": z_err});
            }
            return;
        }
        g.value = Some(json!({
            "observed_at_ms": now,
            "stale": false,
            "sol": sol,
            "zephyr": zephyr,
            "errors": {"sol": sol_err, "zephyr": z_err},
        }));
        g.at_ms = now;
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
                self.enqueue_confirmed(&it);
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

    /// Cancels after a denial, a mismatch, a timeout or an unavailable
    /// confirmer.
    pub(crate) fn cancel_from_confirmer(&self, id: &str, reason: &'static str) -> WireError {
        let now = self.clock.now_ms();
        let changed = lock(&self.intents).cancel_internal(id, reason, now);
        let expired = matches!(&changed, Some(it) if it.state == crate::intent::IntentState::Expired);
        if let Some(it) = changed {
            self.push_intents(&[it]);
        }
        if expired {
            WireError::new(ErrorCode::IntentExpired).with("intent_id", id)
        } else if reason == "confirm_mismatch" {
            WireError::new(ErrorCode::ConfirmMismatch).with("intent_id", id)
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
        self.wake_executor();
        let (m, cv) = &self.stop_wake;
        let _g = lock(m);
        cv.notify_all();
    }

    /// Sleeps up to `d`; `false` once walletd is shutting down.
    fn sleep_unless_stopping(&self, d: Duration) -> bool {
        let (m, cv) = &self.stop_wake;
        let g = lock(m);
        if !self.stopping.load(Ordering::SeqCst) {
            let _ = cv.wait_timeout(g, d).unwrap_or_else(|e| e.into_inner());
        }
        !self.stopping.load(Ordering::SeqCst)
    }

    // ------------------------------------------------------------ executor

    /// Queues a confirmed intent for the engine. Reached only from
    /// [`Daemon::confirm_with_gesture`] (an out-of-band approval).
    fn enqueue_confirmed(&self, it: &Intent) {
        let quote = lock(&self.quote_raw).remove(&it.id).unwrap_or(Value::Null);
        let job = SwapJob {
            intent_id: it.id.clone(),
            summary: it.summary.json().clone(),
            summary_digest: hex::encode(&it.digest),
            quote,
            resume_swap_id: None,
        };
        let now = self.clock.now_ms();
        let mut v = EscrowView { reason: "queued".into(), at_ms: now, ..Default::default() };
        if self.engine.is_none() {
            v.fail(&ExecFailure::new(ErrorCode::State, "engine_unconfigured"), now);
            lock(&self.escrows).insert(it.id.clone(), v.clone());
            self.push_escrow(&it.id, &job.summary_digest, &v);
            return;
        }
        lock(&self.escrows).insert(it.id.clone(), v.clone());
        self.push_escrow(&it.id, &job.summary_digest, &v);
        lock(&self.exec).jobs.push_back(job);
        self.wake_executor();
    }

    /// Wakes every worker. The queue's lock is taken first, so a worker that
    /// just found nothing to run is either already waiting (and woken) or
    /// will see the change before it waits.
    fn wake_executor(&self) {
        let _g = lock(&self.exec);
        self.exec_cv.notify_all();
    }

    fn push_escrow(&self, intent_id: &str, digest: &str, v: &EscrowView) {
        self.hub.broadcast(
            EVENT_SWAP_STATE,
            json!({
                "intent_id": intent_id,
                "state": "confirmed",
                "reason": v.reason,
                "summary_digest": digest,
                "at_ms": v.at_ms,
                "seq": self.swap_seq.fetch_add(1, Ordering::SeqCst) + 1,
                "escrow": v.to_json(),
            }),
        );
    }

    /// The escrow view of an intent (tests and audits).
    pub fn escrow_view(&self, intent_id: &str) -> Option<EscrowView> {
        lock(&self.escrows).get(intent_id).cloned()
    }

    /// Starts the executor's [`EXECUTOR_WORKERS`] worker threads.
    /// Unfinished swaps found on disk are queued first, so a restart resumes
    /// them from their WAL (each one waiting for Tor `READY`).
    pub fn spawn_executor(self: &Arc<Self>) -> std::io::Result<Vec<std::thread::JoinHandle<()>>> {
        self.queue_resumed_jobs();
        self.spawn_workers(EXECUTOR_WORKERS)
    }

    /// Starts `n` executor workers (see [`Daemon::spawn_executor`]).
    pub fn spawn_workers(self: &Arc<Self>, n: usize) -> std::io::Result<Vec<std::thread::JoinHandle<()>>> {
        let mut out = Vec::new();
        for i in 0..n.max(1) {
            let me = self.clone();
            out.push(std::thread::Builder::new().name(format!("walletd-executor-{i}")).spawn(move || {
                loop {
                    // Check and wait under the queue's own lock: a job or a
                    // shutdown can never slip in between.
                    let job = {
                        let mut g = lock(&me.exec);
                        loop {
                            if me.stopping.load(Ordering::SeqCst) {
                                return;
                            }
                            if let Some(j) = g.take() {
                                break j;
                            }
                            g = me.exec_cv.wait(g).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    let id = job.intent_id.clone();
                    me.run_job(job);
                    lock(&me.exec).running.remove(&id);
                    // A job held back by the per-swap lock may run now.
                    me.wake_executor();
                }
            })?);
        }
        Ok(out)
    }

    /// How many swaps workers run now (tests and audits).
    pub fn running_jobs(&self) -> usize {
        lock(&self.exec).running.len()
    }

    /// Queues the engine's unfinished swaps (WAL and sidecar on disk).
    pub fn queue_resumed_jobs(&self) -> usize {
        let Some(e) = &self.engine else { return 0 };
        let jobs = e.pending_jobs();
        let n = jobs.len();
        for job in jobs {
            let now = self.clock.now_ms();
            lock(&self.resumed).insert(job.intent_id.clone(), (job.summary.clone(), job.summary_digest.clone()));
            lock(&self.escrows).insert(
                job.intent_id.clone(),
                EscrowView { reason: "resuming".into(), at_ms: now, ..Default::default() },
            );
            lock(&self.exec).jobs.push_back(job);
        }
        self.wake_executor();
        n
    }

    /// Runs every queued job on the calling thread (tests and audits; the
    /// daemon uses [`Daemon::spawn_executor`]).
    pub fn run_queued_jobs(&self) -> usize {
        let mut n = 0;
        loop {
            let Some(j) = lock(&self.exec).jobs.pop_front() else { break };
            self.run_job(j);
            n += 1;
        }
        n
    }

    /// How many jobs wait for the executor.
    pub fn queued_jobs(&self) -> usize {
        lock(&self.exec).jobs.len()
    }

    /// Shows a resumed swap waiting (for Tor) without failing it.
    fn note_waiting(&self, job: &SwapJob, reason: &str) {
        let now = self.clock.now_ms();
        let v = {
            let mut g = lock(&self.escrows);
            let v = g.entry(job.intent_id.clone()).or_default();
            if v.reason == reason && v.phase == crate::executor::Phase::Waiting {
                return;
            }
            v.phase = crate::executor::Phase::Waiting;
            v.reason = reason.to_owned();
            v.at_ms = now;
            v.clone()
        };
        self.push_escrow(&job.intent_id, &job.summary_digest, &v);
    }

    /// Runs one job to its end. A job with a WAL on disk (resumed after a
    /// restart, or negotiated earlier in this run) first waits for Tor
    /// `READY`, and an `E_TOR_DOWN` is retried with bounded backoff by
    /// resuming from the WAL (never turned into a failure, never
    /// renegotiated): its funds may be on chain. A job that negotiates in
    /// this run takes its swap id as `resume_swap_id` at once. Returns early
    /// only at shutdown (the WAL resumes it next start).
    pub fn run_job(&self, mut job: SwapJob) {
        let Some(engine) = self.engine.clone() else { return };
        let mut backoff = lock(&self.resume_backoff).0;
        loop {
            if job.resume_swap_id.is_some() {
                while !self.net.is_ready() {
                    self.note_waiting(&job, "waiting_for_tor");
                    if !self.sleep_unless_stopping(lock(&self.resume_backoff).0) {
                        return;
                    }
                }
            }
            let seed = lock(&self.keys).unlocked.as_ref().map(|k| Zeroizing::new(*k.seed()));
            let Some(seed) = seed else {
                self.finish_job(&job, Err(ExecFailure::new(ErrorCode::Locked, "wallet_locked")), self.clock.now_ms());
                return;
            };
            let mut ctx = JobCtx {
                d: self,
                intent_id: job.intent_id.clone(),
                digest: job.summary_digest.clone(),
                negotiated: None,
            };
            let r = engine.execute(&job, &seed, &mut ctx);
            drop(seed);
            // Negotiated in this run: the WAL and the sidecar are on disk, so
            // any retry resumes the session rather than negotiating again.
            if job.resume_swap_id.is_none()
                && let Some(id) = ctx.negotiated.take()
            {
                job.resume_swap_id = Some(id);
            }
            let wal = job.resume_swap_id.is_some();
            match r {
                Err(f) if wal && f.code == ErrorCode::TorDown => {
                    self.note_waiting(&job, "tor_down_retrying");
                    if !self.sleep_unless_stopping(backoff) {
                        return;
                    }
                    backoff = (backoff * 2).min(lock(&self.resume_backoff).1);
                }
                Err(f) if wal && f.reason == "shutdown_resume_on_restart" => return,
                r => {
                    self.finish_job(&job, r, self.clock.now_ms());
                    return;
                }
            }
        }
    }

    fn finish_job(&self, job: &SwapJob, r: Result<Outcome, ExecFailure>, now: u64) {
        let mut v = lock(&self.escrows).get(&job.intent_id).cloned().unwrap_or_default();
        match r {
            Ok(o) => {
                v.apply(&EngineEvent::Finished(o), now);
                if v.swap_id.is_some() {
                    match self.record_receipt(self.receipt_for(job, &v, now), Some(&job.intent_id)) {
                        Ok(_) => v.receipt = true,
                        Err(e) => {
                            v.error_code = Some(e.code.as_str());
                            v.error_reason = Some("receipt_not_signed".into());
                        }
                    }
                }
                v.at_ms = now;
            }
            Err(f) => v.fail(&f, now),
        }
        lock(&self.escrows).insert(job.intent_id.clone(), v.clone());
        self.push_escrow(&job.intent_id, &job.summary_digest, &v);
    }

    fn receipt_for(&self, job: &SwapJob, v: &EscrowView, now: u64) -> OriginReceipt {
        let node = |n: Option<crate::nodes::NodeObs>| match n {
            Some(n) => NodeView { height: n.height, top_hash: hex::encode(&n.top_hash) },
            None => NodeView { height: 0, top_hash: "00".repeat(32) },
        };
        let (a, b) = job.nodes();
        let swap_id = v.swap_id.clone().unwrap_or_default();
        OriginReceipt {
            swap_id: swap_id.clone(),
            network: self.policy.network.as_str().into(),
            created_at_ms: now,
            quote_id: job.str("firm_quote_id").into(),
            maker_key: job.str("maker_id").into(),
            maker_announcement_hash: v.announcement_hash.clone(),
            maker_announcement_sig: v.announcement_sig.clone(),
            // The swap id is the terms hash (`SwapTermsV3`, the escrow seed).
            terms_hash: swap_id,
            escrow_pda: v.escrow_pda.clone(),
            solana: EscrowSignatures {
                open: v.sig_open.clone(),
                set_ready: v.sig_set_ready.clone(),
                claim: v.sig_claim.clone(),
                refund: v.sig_refund.clone(),
                settle_ix: v.settle_ix.clone(),
                settle: v.sig_settle.clone(),
            },
            zephyr: ZephyrLeg {
                txid: v.zephyr_sweep_txid.clone().or_else(|| v.zephyr_lock_txid.clone()),
                confirmations: v.zephyr_confirmations,
            },
            node_a: node(a),
            node_b: node(b),
            summary_digest: job.summary_digest.clone(),
            outcome: v.outcome.map(crate::executor::Outcome::as_str).unwrap_or("unknown").to_owned(),
        }
    }

    /// Every intent's state (tests and audits).
    pub fn intent_states(&self) -> Vec<(String, crate::intent::IntentState)> {
        lock(&self.intents).states()
    }
}

/// The executor's view of one running job.
struct JobCtx<'a> {
    d: &'a Daemon,
    intent_id: String,
    digest: String,
    /// The swap id once the engine reported its terms (WAL on disk).
    negotiated: Option<String>,
}

impl EngineCtx for JobCtx<'_> {
    fn event(&mut self, e: EngineEvent) {
        if let EngineEvent::Negotiated { swap_id, .. } = &e {
            self.negotiated = Some(swap_id.clone());
        }
        let now = self.d.clock.now_ms();
        let v = {
            let mut g = lock(&self.d.escrows);
            let v = g.entry(self.intent_id.clone()).or_default();
            if !v.apply(&e, now) {
                return;
            }
            v.clone()
        };
        self.d.push_escrow(&self.intent_id, &self.digest, &v);
    }

    fn sleep(&mut self, dur: Duration) -> bool {
        self.d.sleep_unless_stopping(dur)
    }

    fn now_ms(&self) -> u64 {
        self.d.clock.now_ms()
    }
}

/// The `E_FRAME` answer for a transport-level frame error.
pub fn frame_error_reply(e: &FrameError) -> Value {
    proto::frame_err(e, e.reason())
}
