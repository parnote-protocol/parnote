// SPDX-License-Identifier: MIT OR Apache-2.0
//! `wallet2`-backed [`CryptoNoteChainWallet`] for `zephyr:ZPH` over stock
//! `zephyrd` and `zephyr-wallet-rpc` JSON-RPC (wire schemas of KS2 Section 9).
//!
//! Scanning and sweeping stay delegated to `wallet2`, which handles
//! `tx_extra` tag `0x04` correctly; the SDK adds the Section 9.5 key checks
//! before every `generate_from_keys` and takes every chain fact from the
//! daemon (`/get_transactions`), never from the view-only wallet.
//!
//! Hardening:
//!
//! - One `zephyr-wallet-rpc` process holds one open wallet. Every
//!   open-to-close sequence on `ephemeral_wallet_rpc_url` runs behind an
//!   async mutex, and `get_address` must equal the split address before and
//!   after transfers are read. Exactly one client may use one
//!   `ephemeral_wallet_rpc_url`; run it with a dedicated, ephemeral
//!   `--wallet-dir` (the RPC has no delete call, so leftover files are only
//!   removed with that directory).
//! - Ephemeral wallets get random 128-bit names and random passwords, so a
//!   restart never collides with an earlier file and leftovers stay encrypted.
//! - Daemon answers must carry `status == "OK"` and `untrusted != true`, and
//!   every returned entry must be one of the requested hashes. An optional
//!   second, independently operated daemon must agree on every transaction.
//! - Locks are two-phase (`do_not_relay`, persist, `relay_tx`), and the
//!   sending wallet's own history is reconciled before anything else.

use alloc::{
    collections::VecDeque,
    string::{String, ToString},
    vec::Vec,
};
use core::{
    cell::{Cell, RefCell},
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use rand_core::{CryptoRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    crypto::ed25519::scalar_canonical,
    error::{Result, err},
    hex,
    platform::HttpTransport,
    wallet::{
        BuiltLock, CryptoNoteChainWallet, LockCheckRequest, LockReceipt, LockVerdict, OwnOutgoing, SplitAddress,
        SweepReceipt, SweepRequest,
        lock::{collect_facts, is_pending_pool_lock, verdict},
    },
};

/// Endpoints of one target chain.
#[derive(Clone, Debug)]
pub struct Wallet2Config {
    pub daemon_url: String,
    /// Optional second, independently operated daemon: when set, both must
    /// agree on every transaction fact.
    pub second_daemon_url: Option<String>,
    /// The user's own wallet (lock sends, receive address, own history).
    pub wallet_rpc_url: String,
    /// A separate `wallet-rpc` used only for ephemeral split wallets.
    pub ephemeral_wallet_rpc_url: String,
    /// Exact wire asset tag, case-sensitive (`"ZPH"`).
    pub asset_type: String,
}

/// A minimal async mutex for single-threaded executors (the SDK's futures
/// are not `Send`).
#[derive(Debug, Default)]
struct EphLock {
    busy: Cell<bool>,
    waiters: RefCell<VecDeque<Waker>>,
}

struct EphGuard<'a>(&'a EphLock);

impl Drop for EphGuard<'_> {
    fn drop(&mut self) {
        self.0.busy.set(false);
        if let Some(w) = self.0.waiters.borrow_mut().pop_front() {
            w.wake();
        }
    }
}

struct Acquire<'a>(&'a EphLock);

impl<'a> Future for Acquire<'a> {
    type Output = EphGuard<'a>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if !self.0.busy.get() {
            self.0.busy.set(true);
            return Poll::Ready(EphGuard(self.0));
        }
        self.0.waiters.borrow_mut().push_back(cx.waker().clone());
        Poll::Pending
    }
}

/// The implementation.
pub struct Wallet2<T> {
    http: T,
    cfg: Wallet2Config,
    seq: Cell<u64>,
    /// Secret per-instance entropy for ephemeral wallet names and passwords.
    entropy: Zeroizing<[u8; 32]>,
    eph: EphLock,
}

impl<T: core::fmt::Debug> core::fmt::Debug for Wallet2<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Wallet2").field("http", &self.http).field("cfg", &self.cfg).finish_non_exhaustive()
    }
}

fn le_hex(s: &curve25519_dalek::scalar::Scalar) -> Zeroizing<String> {
    Zeroizing::new(hex::encode(s.as_bytes()))
}

impl<T: HttpTransport> Wallet2<T> {
    /// `rng` seeds the ephemeral wallet names and passwords.
    pub fn new<R: RngCore + CryptoRng>(http: T, cfg: Wallet2Config, rng: &mut R) -> Self {
        let mut e = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(e.as_mut());
        Wallet2 { http, cfg, seq: Cell::new(0), entropy: e, eph: EphLock::default() }
    }

    async fn post(&self, url: &str, body: Value) -> Result<Value> {
        let r = self
            .http
            .post(url, &serde_json::to_vec(&body).expect("json"))
            .await
            .map_err(|e| err!(Wallet, "{url}: {e:?}"))?;
        if r.status != 200 {
            return Err(err!(Wallet, "{url}: HTTP {}", r.status));
        }
        serde_json::from_slice(&r.body).map_err(|e| err!(Wallet, "{url}: {e}"))
    }

    async fn rpc(&self, base: &str, method: &str, params: Value) -> Result<Value> {
        self.seq.set(self.seq.get() + 1);
        let v = self
            .post(
                &alloc::format!("{base}/json_rpc"),
                json!({"jsonrpc": "2.0", "id": self.seq.get(), "method": method, "params": params}),
            )
            .await?;
        if let Some(e) = v.get("error") {
            return Err(err!(Wallet, "{method}: {e}"));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    /// A random 128-bit name and a random password for one ephemeral wallet.
    fn eph_credentials(&self, kind: &str) -> (String, Zeroizing<String>) {
        self.seq.set(self.seq.get() + 1);
        let h: [u8; 32] =
            Sha256::new().chain_update(*self.entropy).chain_update(self.seq.get().to_le_bytes()).finalize().into();
        let name = alloc::format!("parnote-{kind}-{}", hex::encode(&h[..16]));
        (name, Zeroizing::new(hex::encode(&h[16..])))
    }

    async fn daemon_txs_at(&self, daemon: &str, hashes: &[String]) -> Result<Vec<Value>> {
        let v = self
            .post(&alloc::format!("{daemon}/get_transactions"), json!({"txs_hashes": hashes, "decode_as_json": true}))
            .await?;
        if v.get("status").and_then(Value::as_str) != Some("OK") {
            return Err(err!(Wallet, "{daemon}: get_transactions status is not OK"));
        }
        if v.get("untrusted").and_then(Value::as_bool) == Some(true) {
            return Err(err!(Wallet, "{daemon}: answer from an untrusted (bootstrap) daemon"));
        }
        let txs = v.get("txs").and_then(Value::as_array).cloned().unwrap_or_default();
        for t in &txs {
            let h = t.get("tx_hash").and_then(Value::as_str).unwrap_or("");
            if !hashes.iter().any(|x| x == h) {
                return Err(err!(Wallet, "{daemon}: returned a transaction that was not requested"));
            }
        }
        Ok(txs)
    }

    /// Daemon facts, cross-checked with the optional second daemon.
    async fn daemon_txs(&self, hashes: &[String]) -> Result<Vec<Value>> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let a = self.daemon_txs_at(&self.cfg.daemon_url, hashes).await?;
        if let Some(second) = &self.cfg.second_daemon_url {
            let b = self.daemon_txs_at(second, hashes).await?;
            let proj = |v: &[Value]| {
                let mut p: Vec<Value> = v
                    .iter()
                    .map(|t| {
                        json!([t["tx_hash"], t["in_pool"], t["block_height"], t["double_spend_seen"], t["as_json"]])
                    })
                    .collect();
                p.sort_by_key(|x| x[0].as_str().unwrap_or("").to_string());
                p
            };
            if proj(&a) != proj(&b) {
                return Err(err!(Wallet, "the two daemons disagree on the lock transaction facts"));
            }
        }
        Ok(a)
    }

    async fn address_of_open_wallet(&self, eph: &str) -> Result<String> {
        let v = self.rpc(eph, "get_address", json!({"account_index": 0})).await?;
        v.get("address").and_then(Value::as_str).map(String::from).ok_or_else(|| err!(Wallet, "no address"))
    }

    async fn check_identity(&self, eph: &str, split: &SplitAddress) -> Result<()> {
        if self.address_of_open_wallet(eph).await? != split.address {
            return Err(err!(Wallet, "the open ephemeral wallet is not the split wallet (concurrent use?)"));
        }
        Ok(())
    }
}

impl<T: HttpTransport> CryptoNoteChainWallet for Wallet2<T> {
    async fn get_chain_tip(&self) -> Result<u64> {
        let v = self.rpc(&self.cfg.daemon_url, "get_info", json!({})).await?;
        v.get("height").and_then(Value::as_u64).ok_or_else(|| err!(Wallet, "get_info without height"))
    }

    async fn is_chain_paused(&self) -> Result<bool> {
        let v = self.rpc(&self.cfg.daemon_url, "get_info", json!({})).await?;
        let synced = v.get("synchronized").and_then(Value::as_bool).unwrap_or(false);
        let busy = v.get("busy_syncing").and_then(Value::as_bool).unwrap_or(true);
        let offline = v.get("offline").and_then(Value::as_bool).unwrap_or(true);
        let untrusted = v.get("untrusted").and_then(Value::as_bool).unwrap_or(false);
        Ok(!synced || busy || offline || untrusted || v.get("status").and_then(Value::as_str) != Some("OK"))
    }

    async fn get_receive_address(&self) -> Result<String> {
        let v = self.rpc(&self.cfg.wallet_rpc_url, "get_address", json!({"account_index": 0})).await?;
        v.get("address").and_then(Value::as_str).map(String::from).ok_or_else(|| err!(Wallet, "no address"))
    }

    async fn estimate_fee(&self, _amount: u64) -> Result<u64> {
        let v = self.rpc(&self.cfg.daemon_url, "get_fee_estimate", json!({})).await?;
        let per_byte = v.get("fee").and_then(Value::as_u64).ok_or_else(|| err!(Wallet, "no fee estimate"))?;
        // A 2-input, 2-output CLSAG transaction is about 1.5 kB.
        Ok(per_byte.saturating_mul(1_600))
    }

    /// One-step send (prefer [`CryptoNoteChainWallet::build_split_lock`]).
    async fn send_to_split_address(&self, split: &SplitAddress, amount: u64) -> Result<LockReceipt> {
        let b = self.build(split, amount, false).await?;
        Ok(LockReceipt { tx_hash: b.tx_hash, fee: b.fee })
    }

    async fn check_lock_output(&self, req: &LockCheckRequest) -> Result<LockVerdict> {
        req.split.check(&req.view_key, None)?;
        let _guard = Acquire(&self.eph).await;
        let eph = &self.cfg.ephemeral_wallet_rpc_url;
        let (name, password) = self.eph_credentials("view");
        let vk = le_hex(&req.view_key);
        self.rpc(
            eph,
            "generate_from_keys",
            json!({
                "filename": name, "address": req.split.address, "viewkey": vk.as_str(),
                "restore_height": req.zeph_height_hint.saturating_sub(crate::consts::SDK_HINT_RESCAN_MARGIN),
                "password": password.as_str(), "autosave_current": false
            }),
        )
        .await?;
        let result = async {
            self.check_identity(eph, &req.split).await?;
            self.rpc(eph, "refresh", json!({})).await?;
            let inc = self.rpc(eph, "incoming_transfers", json!({"transfer_type": "all", "account_index": 0})).await?;
            let incoming = inc.get("transfers").and_then(Value::as_array).cloned().unwrap_or_default();
            // Mempool entries: wallet2 lists them in get_transfers "pool" (item 9 input).
            let pool = self.rpc(eph, "get_transfers", json!({"in": true, "pool": true, "account_index": 0})).await?;
            let pool_entries = pool.get("pool").and_then(Value::as_array).cloned().unwrap_or_default();
            self.check_identity(eph, &req.split).await?;
            let mut hashes: Vec<String> = incoming
                .iter()
                .chain(pool_entries.iter())
                .filter_map(|o| o.get("tx_hash").or_else(|| o.get("txid")).and_then(Value::as_str).map(String::from))
                .collect();
            hashes.sort();
            hashes.dedup();
            let txs = self.daemon_txs(&hashes).await?;
            let facts = collect_facts(&incoming, &txs)?;
            let v = verdict(&facts, &req.asset_type, req.target_amount, req.target_min_conf, req.bound.as_ref());
            // A dust output that makes the verdict `Rejected` must not hide a
            // pending real lock from item 9, so the pool check runs for both.
            if matches!(v, LockVerdict::NotFound | LockVerdict::Rejected { .. })
                && let Some(p) = pool_entries
                    .iter()
                    .find(|p| is_pending_pool_lock(p, &pool_entries, &txs, &req.asset_type, req.target_amount))
            {
                return Ok(LockVerdict::Pending {
                    tx_hash: p.get("txid").and_then(Value::as_str).unwrap_or("").to_string(),
                    confirmations: 0,
                });
            }
            Ok(v)
        }
        .await;
        let _ = self.rpc(eph, "close_wallet", json!({"autosave_current": false})).await;
        result
    }

    async fn sweep_split_output(&self, req: &SweepRequest) -> Result<SweepReceipt> {
        if !scalar_canonical(req.spend_key.as_bytes()) {
            return Err(err!(Crypto, "spend key is zero or not canonical"));
        }
        req.split.check(&req.view_key, Some(&req.spend_key))?;
        let _guard = Acquire(&self.eph).await;
        let eph = &self.cfg.ephemeral_wallet_rpc_url;
        let (name, password) = self.eph_credentials("sweep");
        let (sk, vk) = (le_hex(&req.spend_key), le_hex(&req.view_key));
        self.rpc(
            eph,
            "generate_from_keys",
            json!({
                "filename": name, "address": req.split.address, "spendkey": sk.as_str(),
                "viewkey": vk.as_str(), "restore_height": req.restore_height,
                "password": password.as_str(), "autosave_current": false
            }),
        )
        .await?;
        let result = async {
            self.check_identity(eph, &req.split).await?;
            self.rpc(eph, "refresh", json!({})).await?;
            self.check_identity(eph, &req.split).await?;
            let v = self
                .rpc(
                    eph,
                    "sweep_all",
                    json!({"address": req.destination, "asset_type": req.asset_type, "account_index": 0}),
                )
                .await?;
            let tx_hashes: Vec<String> = v
                .get("tx_hash_list")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if tx_hashes.is_empty() {
                return Err(err!(Wallet, "sweep_all produced no transaction"));
            }
            let sum = |k: &str| {
                v.get(k)
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_u64).fold(0u64, |s, x| s.saturating_add(x)))
                    .unwrap_or(0)
            };
            self.rpc(eph, "refresh", json!({})).await?;
            let bal = self.rpc(eph, "get_balance", json!({"account_index": 0, "all_assets": true})).await?;
            let remaining: u64 = bal
                .get("balances")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter(|b| b.get("asset_type").and_then(Value::as_str) == Some(req.asset_type.as_str()))
                        .filter_map(|b| b.get("balance").and_then(Value::as_u64))
                        .fold(0u64, |s, x| s.saturating_add(x))
                })
                .unwrap_or_else(|| bal.get("balance").and_then(Value::as_u64).unwrap_or(u64::MAX));
            if remaining != 0 {
                return Err(err!(Wallet, "split wallet balance is {remaining} after sweep_all"));
            }
            // Broadcast only: the caller records the hashes (SweepSent) and
            // waits for `sweep_confirmed` before treating the sweep as done.
            Ok(SweepReceipt { tx_hashes, amount: sum("amount_list"), fee: sum("fee_list") })
        }
        .await;
        let _ = self.rpc(eph, "close_wallet", json!({"autosave_current": false})).await;
        result
    }

    async fn build_split_lock(&self, split: &SplitAddress, amount: u64) -> Result<Option<BuiltLock>> {
        self.build(split, amount, true).await.map(Some)
    }

    async fn relay_lock(&self, built: &BuiltLock) -> Result<LockReceipt> {
        let v = self.rpc(&self.cfg.wallet_rpc_url, "relay_tx", json!({"hex": hex::encode(&built.blob)})).await;
        match v {
            Ok(v) => {
                let h = v.get("tx_hash").and_then(Value::as_str).unwrap_or("");
                if h != built.tx_hash {
                    return Err(err!(Wallet, "relay_tx returned another transaction hash"));
                }
                Ok(LockReceipt { tx_hash: built.tx_hash.clone(), fee: built.fee })
            }
            // A re-relay of an already known transaction is fine when the
            // daemon reports it (mempool or mined).
            Err(e) => {
                let txs = self.daemon_txs(core::slice::from_ref(&built.tx_hash)).await?;
                if txs.iter().any(|t| t.get("double_spend_seen").and_then(Value::as_bool) == Some(false)) {
                    Ok(LockReceipt { tx_hash: built.tx_hash.clone(), fee: built.fee })
                } else {
                    Err(e)
                }
            }
        }
    }

    async fn own_outgoing_to_split(&self, split: &SplitAddress) -> Result<OwnOutgoing> {
        let v = self
            .rpc(
                &self.cfg.wallet_rpc_url,
                "get_transfers",
                json!({"out": true, "pending": true, "pool": true, "failed": true, "account_index": 0}),
            )
            .await?;
        let pays = |e: &Value| {
            e.get("destinations").and_then(Value::as_array).is_some_and(|d| {
                d.iter().any(|x| x.get("address").and_then(Value::as_str) == Some(split.address.as_str()))
            })
        };
        for part in ["out", "pending", "pool"] {
            if let Some(e) = v.get(part).and_then(Value::as_array).and_then(|a| a.iter().find(|e| pays(e))) {
                let h = e.get("txid").and_then(Value::as_str).ok_or_else(|| err!(Wallet, "transfer without txid"))?;
                return Ok(OwnOutgoing::Found { tx_hash: h.into() });
            }
        }
        Ok(OwnOutgoing::NotFound)
    }

    async fn sweep_confirmed(&self, tx_hashes: &[String], min_conf: u32) -> Result<Option<String>> {
        let txs = self.daemon_txs(tx_hashes).await?;
        if txs.len() != tx_hashes.len() {
            return Ok(None);
        }
        let all = txs.iter().all(|t| {
            t.get("in_pool").and_then(Value::as_bool) == Some(false)
                && t.get("double_spend_seen").and_then(Value::as_bool) == Some(false)
                && t.get("confirmations").and_then(Value::as_u64).is_some_and(|c| c >= min_conf as u64)
        });
        Ok(all.then(|| tx_hashes[0].clone()))
    }
}

impl<T: HttpTransport> Wallet2<T> {
    async fn build(&self, split: &SplitAddress, amount: u64, two_phase: bool) -> Result<BuiltLock> {
        let d = crate::wallet::cryptonote::StdAddress::decode(&split.address)?;
        if d.spend != split.spend || d.view != split.view || d.prefix != split.prefix {
            return Err(err!(Wallet, "split address does not encode (S, V)"));
        }
        let v = self
            .rpc(
                &self.cfg.wallet_rpc_url,
                "transfer",
                json!({
                    "destinations": [{"amount": amount, "address": split.address}],
                    "source_asset": self.cfg.asset_type,
                    "destination_asset": self.cfg.asset_type,
                    "account_index": 0,
                    "priority": 0,
                    "unlock_time": 0,
                    "get_tx_key": false,
                    "do_not_relay": two_phase,
                    "get_tx_hex": two_phase
                }),
            )
            .await?;
        let tx_hash = v.get("tx_hash").and_then(Value::as_str).ok_or_else(|| err!(Wallet, "no tx_hash"))?.to_string();
        let blob = if two_phase {
            hex::decode(v.get("tx_blob").and_then(Value::as_str).ok_or_else(|| err!(Wallet, "no tx_blob"))?)?
        } else {
            Vec::new()
        };
        Ok(BuiltLock { tx_hash, blob, fee: v.get("fee").and_then(Value::as_u64).unwrap_or(0) })
    }
}
