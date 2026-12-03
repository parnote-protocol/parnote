// SPDX-License-Identifier: MIT OR Apache-2.0
//! `wallet2`-backed [`CryptoNoteChainWallet`] for `zephyr:ZPH` over stock
//! `zephyrd` and `zephyr-wallet-rpc` JSON-RPC (wire schemas of KS2 Section 9).
//!
//! Scanning and sweeping stay delegated to `wallet2`, which handles
//! `tx_extra` tag `0x04` correctly; the SDK adds the Section 9.5 key checks
//! before every `generate_from_keys`, takes every chain fact from the
//! daemon (`/get_transactions`), and independently cross-checks RingCT v2
//! output amounts from the daemon-agreed `as_json` (`rct_signatures.ecdhInfo`)
//! whenever present (`R3-F-P2-03`). Normative deployment requirement:
//! `ephemeral_wallet_rpc_url` MUST sync from a trusted user-operated daemon.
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
    collections::{BTreeMap, VecDeque},
    string::{String, ToString},
    vec::Vec,
};
use core::{
    cell::{Cell, RefCell},
    fmt::Write as _,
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
        lock::{collect_facts_verified, is_pending_pool_lock_verified, verdict},
    },
};

/// Maximum permitted confirmation/depth skew between primary and secondary
/// target-chain daemons before failing closed.
pub const MAX_DAEMON_CONF_SKEW: u64 = 5;
/// Maximum permitted chain-tip height skew between primary and secondary
/// target-chain daemons before failing closed.
pub const MAX_DAEMON_TIP_SKEW: u64 = 5;

/// Endpoints of one target chain.
#[derive(Clone, Debug)]
pub struct Wallet2Config {
    pub daemon_url: String,
    /// Optional second, independently operated daemon: when set, both must
    /// agree on transaction facts, block headers, tips, and pause status.
    pub second_daemon_url: Option<String>,
    /// The user's own wallet (lock sends, receive address, own history).
    pub wallet_rpc_url: String,
    /// A separate `wallet-rpc` used only for ephemeral split wallets.
    /// Must point to loopback (`127.0.0.1`, `::1`, `localhost`) unless
    /// `allow_non_loopback_ephemeral_rpc` is explicitly enabled.
    ///
    /// Normative requirement (`R3-F-P2-03`): this `wallet-rpc` process MUST
    /// sync from a trusted user-operated daemon (never an untrusted remote node).
    pub ephemeral_wallet_rpc_url: String,
    /// Opt-in flag allowing a non-loopback `ephemeral_wallet_rpc_url`
    /// (off by default: view/spend keys and amounts trust the ephemeral RPC).
    pub allow_non_loopback_ephemeral_rpc: bool,
    /// Exact wire asset tag, case-sensitive (`"ZPH"`).
    pub asset_type: String,
}

fn is_loopback_url(raw: &str) -> Result<bool> {
    let u = url::Url::parse(raw).map_err(|e| err!(Config, "wallet RPC URL {raw:?}: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(err!(Config, "wallet RPC URL {raw:?} must use http or https"));
    }
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return Err(err!(Config, "wallet RPC URL {raw:?} must not carry userinfo or fragment"));
    }
    Ok(match u.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
        None => false,
    })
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
    /// Validates `cfg` (requiring a loopback `ephemeral_wallet_rpc_url` unless
    /// `allow_non_loopback_ephemeral_rpc` is set) and seeds ephemeral wallet
    /// names and passwords from `rng`.
    pub fn new<R: RngCore + CryptoRng>(http: T, cfg: Wallet2Config, rng: &mut R) -> Result<Self> {
        if !cfg.allow_non_loopback_ephemeral_rpc && !is_loopback_url(&cfg.ephemeral_wallet_rpc_url)? {
            return Err(err!(
                Config,
                "ephemeral_wallet_rpc_url {} must be loopback (127.0.0.1, ::1, or localhost) unless allow_non_loopback_ephemeral_rpc is enabled",
                cfg.ephemeral_wallet_rpc_url
            ));
        }
        let mut e = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(e.as_mut());
        Ok(Wallet2 { http, cfg, seq: Cell::new(0), entropy: e, eph: EphLock::default() })
    }

    async fn post_raw(&self, url: &str, body: &[u8]) -> Result<Value> {
        let r = self.http.post(url, body).await.map_err(|e| err!(Wallet, "{url}: {e:?}"))?;
        if r.status != 200 {
            return Err(err!(Wallet, "{url}: HTTP {}", r.status));
        }
        serde_json::from_slice(&r.body).map_err(|e| err!(Wallet, "{url}: {e}"))
    }

    async fn post(&self, url: &str, body: Value) -> Result<Value> {
        let bytes = Zeroizing::new(serde_json::to_vec(&body).expect("json"));
        self.post_raw(url, &bytes).await
    }

    async fn rpc_raw(&self, base: &str, method: &str, payload: Zeroizing<Vec<u8>>) -> Result<Value> {
        let v = self.post_raw(&alloc::format!("{base}/json_rpc"), &payload).await?;
        if let Some(e) = v.get("error") {
            return Err(err!(Wallet, "{method}: {e}"));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn rpc(&self, base: &str, method: &str, params: Value) -> Result<Value> {
        self.seq.set(self.seq.get() + 1);
        let bytes = Zeroizing::new(
            serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": self.seq.get(), "method": method, "params": params}))
                .expect("json"),
        );
        self.rpc_raw(base, method, bytes).await
    }

    /// Formats a sensitive `generate_from_keys` JSON-RPC request directly into
    /// a `Zeroizing<Vec<u8>>` without intermediate unzeroized `serde_json::Value`
    /// strings holding `spendkey`, `viewkey`, or `password`.
    #[allow(clippy::too_many_arguments)]
    async fn rpc_generate_from_keys(
        &self,
        eph: &str,
        filename: &str,
        address: &str,
        spendkey: Option<&str>,
        viewkey: &str,
        restore_height: u64,
        password: &str,
    ) -> Result<Value> {
        self.seq.set(self.seq.get() + 1);
        let id = self.seq.get();
        let mut s = Zeroizing::new(String::with_capacity(1024));
        let _ = write!(
            s,
            r#"{{"jsonrpc":"2.0","id":{id},"method":"generate_from_keys","params":{{"filename":"{filename}","address":"{address}""#
        );
        if let Some(sk) = spendkey {
            let _ = write!(s, r#","spendkey":"{sk}""#);
        }
        let _ = write!(
            s,
            r#","viewkey":"{viewkey}","restore_height":{restore_height},"password":"{password}","autosave_current":false}}}}"#
        );
        self.rpc_raw(eph, "generate_from_keys", Zeroizing::new(s.as_bytes().to_vec())).await
    }

    /// Formats `relay_tx` directly into `Zeroizing<Vec<u8>>` so `tx_metadata`
    /// (which embeds wallet accounting and tx secret key material) never
    /// resides in unzeroized JSON trees.
    async fn rpc_relay_tx(&self, tx_metadata: &[u8]) -> Result<Value> {
        self.seq.set(self.seq.get() + 1);
        let id = self.seq.get();
        let hex_meta = Zeroizing::new(hex::encode(tx_metadata));
        let mut s = Zeroizing::new(String::with_capacity(96 + hex_meta.len()));
        let _ = write!(
            s,
            r#"{{"jsonrpc":"2.0","id":{id},"method":"relay_tx","params":{{"hex":"{}"}}}}"#,
            hex_meta.as_str()
        );
        self.rpc_raw(&self.cfg.wallet_rpc_url, "relay_tx", Zeroizing::new(s.as_bytes().to_vec())).await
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

    async fn block_header_at(&self, daemon: &str, height: u64) -> Result<(String, u64)> {
        let v = self.rpc(daemon, "get_block_header_by_height", json!({"height": height})).await?;
        if v.get("status").and_then(Value::as_str) != Some("OK") {
            return Err(err!(Wallet, "{daemon}: get_block_header_by_height status is not OK"));
        }
        if v.get("untrusted").and_then(Value::as_bool) == Some(true) {
            return Err(err!(Wallet, "{daemon}: get_block_header_by_height from an untrusted daemon"));
        }
        let hdr = v.get("block_header").ok_or_else(|| err!(Wallet, "{daemon}: missing block_header"))?;
        if hdr.get("orphan_status").and_then(Value::as_bool) != Some(false) {
            return Err(err!(Wallet, "{daemon}: block at height {height} is orphaned or orphan_status missing"));
        }
        let hash = hdr
            .get("hash")
            .and_then(Value::as_str)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| err!(Wallet, "{daemon}: missing block hash at height {height}"))?;
        let depth = hdr
            .get("depth")
            .and_then(Value::as_u64)
            .ok_or_else(|| err!(Wallet, "{daemon}: missing block depth at height {height}"))?;
        Ok((hash.to_string(), depth))
    }

    /// Daemon facts, cross-checked with the optional second daemon:
    /// compares `[tx_hash, in_pool, block_height, double_spend_seen, as_hex, as_json]`,
    /// requires `confirmations` on both daemons for mined txs within
    /// [`MAX_DAEMON_CONF_SKEW`], cross-checks `get_block_header_by_height`
    /// (`status == "OK"`, `!untrusted`, `!orphan_status`, identical `hash`,
    /// bounded `depth`), and replaces returned `confirmations` with the
    /// conservative `min(conf_a, conf_b, min(depth_a, depth_b) + 1)`.
    async fn daemon_txs(&self, hashes: &[String]) -> Result<Vec<Value>> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let mut a = self.daemon_txs_at(&self.cfg.daemon_url, hashes).await?;
        if let Some(second) = &self.cfg.second_daemon_url {
            let mut b = self.daemon_txs_at(second, hashes).await?;
            if a.len() != b.len() {
                return Err(err!(Wallet, "the two daemons returned different transaction counts"));
            }
            a.sort_by_key(|x| x.get("tx_hash").and_then(Value::as_str).unwrap_or("").to_string());
            b.sort_by_key(|x| x.get("tx_hash").and_then(Value::as_str).unwrap_or("").to_string());
            let mut checked_headers: BTreeMap<u64, u64> = BTreeMap::new();
            for (ea, eb) in a.iter_mut().zip(b.iter()) {
                let proj = |t: &Value| {
                    json!([
                        t.get("tx_hash"),
                        t.get("in_pool"),
                        t.get("block_height"),
                        t.get("double_spend_seen"),
                        t.get("as_hex"),
                        t.get("as_json"),
                    ])
                };
                if proj(ea) != proj(eb) {
                    return Err(err!(Wallet, "the two daemons disagree on the transaction facts"));
                }
                if ea.get("in_pool").and_then(Value::as_bool) == Some(false) {
                    let ca = ea
                        .get("confirmations")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| err!(Wallet, "primary daemon omitted confirmations for mined tx"))?;
                    let cb = eb
                        .get("confirmations")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| err!(Wallet, "secondary daemon omitted confirmations for mined tx"))?;
                    if ca.abs_diff(cb) > MAX_DAEMON_CONF_SKEW {
                        return Err(err!(
                            Wallet,
                            "daemon confirmation skew exceeds {}: primary {ca}, secondary {cb}",
                            MAX_DAEMON_CONF_SKEW
                        ));
                    }
                    let bh = ea
                        .get("block_height")
                        .and_then(Value::as_u64)
                        .filter(|h| *h > 0)
                        .ok_or_else(|| err!(Wallet, "mined tx missing positive block_height"))?;
                    let min_depth = if let Some(&d) = checked_headers.get(&bh) {
                        d
                    } else {
                        let (ha, da) = self.block_header_at(&self.cfg.daemon_url, bh).await?;
                        let (hb, db) = self.block_header_at(second, bh).await?;
                        if ha != hb {
                            return Err(err!(
                                Wallet,
                                "the two daemons disagree on block hash at height {bh} (fork detected)"
                            ));
                        }
                        if da.abs_diff(db) > MAX_DAEMON_CONF_SKEW {
                            return Err(err!(
                                Wallet,
                                "daemon block depth skew exceeds {} at height {bh}: {da} vs {db}",
                                MAX_DAEMON_CONF_SKEW
                            ));
                        }
                        let md = da.min(db);
                        checked_headers.insert(bh, md);
                        md
                    };
                    let conservative_conf = ca.min(cb).min(min_depth.saturating_add(1));
                    ea["confirmations"] = json!(conservative_conf);
                }
            }
        }
        Ok(a)
    }

    async fn chain_tip_at(&self, daemon: &str) -> Result<u64> {
        let v = self.rpc(daemon, "get_info", json!({})).await?;
        if v.get("status").and_then(Value::as_str) != Some("OK") {
            return Err(err!(Wallet, "{daemon}: get_info status is not OK"));
        }
        if v.get("untrusted").and_then(Value::as_bool) == Some(true) {
            return Err(err!(Wallet, "{daemon}: get_info from an untrusted daemon"));
        }
        v.get("height").and_then(Value::as_u64).ok_or_else(|| err!(Wallet, "{daemon}: get_info without height"))
    }

    async fn chain_paused_at(&self, daemon: &str) -> Result<bool> {
        let v = self.rpc(daemon, "get_info", json!({})).await?;
        let synced = v.get("synchronized").and_then(Value::as_bool).unwrap_or(false);
        let busy = v.get("busy_syncing").and_then(Value::as_bool).unwrap_or(true);
        let offline = v.get("offline").and_then(Value::as_bool).unwrap_or(true);
        let untrusted = v.get("untrusted").and_then(Value::as_bool).unwrap_or(false);
        Ok(!synced || busy || offline || untrusted || v.get("status").and_then(Value::as_str) != Some("OK"))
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
        let tip_a = self.chain_tip_at(&self.cfg.daemon_url).await?;
        if let Some(second) = &self.cfg.second_daemon_url {
            let tip_b = self.chain_tip_at(second).await?;
            if tip_a.abs_diff(tip_b) > MAX_DAEMON_TIP_SKEW {
                return Err(err!(
                    Wallet,
                    "target-chain daemon tip skew exceeds {}: primary {tip_a}, secondary {tip_b}",
                    MAX_DAEMON_TIP_SKEW
                ));
            }
            return Ok(tip_a.min(tip_b));
        }
        Ok(tip_a)
    }

    async fn is_chain_paused(&self) -> Result<bool> {
        let paused_a = self.chain_paused_at(&self.cfg.daemon_url).await?;
        if let Some(second) = &self.cfg.second_daemon_url {
            let paused_b = self.chain_paused_at(second).await?;
            return Ok(paused_a || paused_b);
        }
        Ok(paused_a)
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
        Ok(LockReceipt { tx_hash: b.tx_hash.clone(), fee: b.fee })
    }

    async fn check_lock_output(&self, req: &LockCheckRequest) -> Result<LockVerdict> {
        req.split.check(&req.view_key, None)?;
        let _guard = Acquire(&self.eph).await;
        let eph = &self.cfg.ephemeral_wallet_rpc_url;
        let (name, password) = self.eph_credentials("view");
        let vk = le_hex(&req.view_key);
        self.rpc_generate_from_keys(
            eph,
            &name,
            &req.split.address,
            None,
            vk.as_str(),
            req.zeph_height_hint.saturating_sub(crate::consts::SDK_HINT_RESCAN_MARGIN),
            password.as_str(),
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
            let view_ctx = Some((&req.view_key, &req.split.spend));
            let facts = collect_facts_verified(&incoming, &txs, view_ctx)?;
            let v = verdict(&facts, &req.asset_type, req.target_amount, req.target_min_conf, req.bound.as_ref());
            // A dust output that makes the verdict `Rejected` must not hide a
            // pending real lock from item 9, so the pool check runs for both.
            if matches!(v, LockVerdict::NotFound | LockVerdict::Rejected { .. })
                && let Some(p) = pool_entries.iter().find(|p| {
                    is_pending_pool_lock_verified(p, &pool_entries, &txs, &req.asset_type, req.target_amount, view_ctx)
                })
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
        self.rpc_generate_from_keys(
            eph,
            &name,
            &req.split.address,
            Some(sk.as_str()),
            vk.as_str(),
            req.restore_height,
            password.as_str(),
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
            // Best-effort post-broadcast diagnostic: NEVER discard already-broadcast
            // `tx_hashes` if `refresh` or `get_balance` fails or dust remains.
            let remaining_balance = async {
                self.rpc(eph, "refresh", json!({})).await.ok()?;
                let bal = self.rpc(eph, "get_balance", json!({"account_index": 0, "all_assets": true})).await.ok()?;
                Some(
                    bal.get("balances")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter(|b| {
                                    b.get("asset_type").and_then(Value::as_str) == Some(req.asset_type.as_str())
                                })
                                .filter_map(|b| b.get("balance").and_then(Value::as_u64))
                                .fold(0u64, |s, x| s.saturating_add(x))
                        })
                        .unwrap_or_else(|| bal.get("balance").and_then(Value::as_u64).unwrap_or(u64::MAX)),
                )
            }
            .await;
            // Broadcast only: the caller records the hashes (SweepSent) and
            // waits for `sweep_confirmed` before treating the sweep as done.
            Ok(SweepReceipt { tx_hashes, amount: sum("amount_list"), fee: sum("fee_list"), remaining_balance })
        }
        .await;
        let _ = self.rpc(eph, "close_wallet", json!({"autosave_current": false})).await;
        result
    }

    async fn build_split_lock(&self, split: &SplitAddress, amount: u64) -> Result<Option<BuiltLock>> {
        self.build(split, amount, true).await.map(Some)
    }

    async fn relay_lock(&self, built: &BuiltLock) -> Result<LockReceipt> {
        let v = self.rpc_relay_tx(&built.tx_metadata).await;
        match v {
            Ok(v) => {
                let h = v.get("tx_hash").and_then(Value::as_str).unwrap_or("");
                if h != built.tx_hash {
                    return Err(err!(Wallet, "relay_tx returned another transaction hash"));
                }
                let _ = self.rpc(&self.cfg.wallet_rpc_url, "store", json!({})).await;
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
        let mut saw_missing_destinations = false;
        for part in ["out", "pending", "pool"] {
            if let Some(arr) = v.get(part).and_then(Value::as_array) {
                for e in arr {
                    if pays(e) {
                        let h = e
                            .get("txid")
                            .and_then(Value::as_str)
                            .ok_or_else(|| err!(Wallet, "transfer without txid"))?;
                        return Ok(OwnOutgoing::Found { tx_hash: h.into() });
                    }
                    let empty_or_missing = e.get("destinations").and_then(Value::as_array).is_none_or(|d| d.is_empty());
                    if empty_or_missing {
                        saw_missing_destinations = true;
                    }
                }
            }
        }
        if saw_missing_destinations {
            return Ok(OwnOutgoing::Unknown);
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
                    "get_tx_metadata": two_phase
                }),
            )
            .await?;
        // Best-effort cache flush so outgoing `destinations` survive a crash.
        let _ = self.rpc(&self.cfg.wallet_rpc_url, "store", json!({})).await;
        let tx_hash = v.get("tx_hash").and_then(Value::as_str).ok_or_else(|| err!(Wallet, "no tx_hash"))?.to_string();
        let tx_metadata = if two_phase {
            hex::decode(v.get("tx_metadata").and_then(Value::as_str).ok_or_else(|| err!(Wallet, "no tx_metadata"))?)?
        } else {
            Vec::new()
        };
        Ok(BuiltLock { tx_hash, tx_metadata, fee: v.get("fee").and_then(Value::as_u64).unwrap_or(0) })
    }
}
