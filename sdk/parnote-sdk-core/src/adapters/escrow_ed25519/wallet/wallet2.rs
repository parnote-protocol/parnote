// SPDX-License-Identifier: MIT OR Apache-2.0
//! `wallet2`-backed [`CryptoNoteChainWallet`] for the Zephyr assets
//! (`zephyr:ZPH`, `zephyr:ZSD`, `zephyr:ZRS`, `zephyr:ZYS`; one instance per
//! asset, [`Wallet2Config::asset_type`]) over stock `zephyrd` and
//! `zephyr-wallet-rpc` JSON-RPC (wire schemas of KS2 Section 9).
//!
//! Scanning and sweeping stay delegated to `wallet2`, which handles
//! `tx_extra` tag `0x04` correctly; the SDK adds the Section 9.5 key checks
//! before every `generate_from_keys`, takes every chain fact from the
//! daemon (`/get_transactions`), and runs a RingCT v2 wire consistency check
//! on `rct_signatures.ecdhInfo` against the daemon-agreed `as_json`
//! (`R3-F-P2-03`, `P32-F-P2-01`; does not verify Pedersen commitments `outPk`).
//! Normative deployment requirement: `ephemeral_wallet_rpc_url` MUST sync from
//! a trusted user-operated daemon, paired with an independent secondary daemon
//! for dual-daemon verification.
//!
//! Hardening:
//!
//! - One `zephyr-wallet-rpc` process holds one open wallet. Every
//!   open-to-close sequence on `ephemeral_wallet_rpc_url` runs behind an
//!   async mutex, and `get_address` must equal the split address before and
//!   after transfers are read. Exactly one client may use one
//!   `ephemeral_wallet_rpc_url`; run it with a dedicated, ephemeral
//!   `--wallet-dir`.
//! - Ephemeral wallets are in-memory only: `generate_from_keys` gets an empty
//!   `filename`, so `zephyr-wallet-rpc` never writes a keys or cache file and
//!   nothing accumulates in `--wallet-dir` (the RPC has no delete call; files
//!   left behind once filled a 64 MiB tmpfs and blinded every later lock
//!   check, `G3-F19`). Each wallet still gets a random password.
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
        lock::{
            collect_facts_verified, cross_check_daemon_txs_with_headers, is_pending_pool_lock_verified,
            parse_block_header_response, parse_daemon_txs_response, verdict,
        },
    },
};

/// Maximum permitted confirmation/depth skew between primary and secondary
/// target-chain daemons before failing closed.
pub use super::lock::MAX_DAEMON_CONF_SKEW;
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
    /// Exact wire asset tag of this wallet, case-sensitive: `"ZPH"`, `"ZSD"`,
    /// `"ZRS"` or `"ZYS"` (an enabled row of the adapter asset table). Lock
    /// sends pass it as both `source_asset` and `destination_asset` of
    /// `transfer`, so a `ZSD` wallet can only ever lock `ZSD`.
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
    /// Secret per-instance entropy for ephemeral wallet passwords.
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

/// Parses stock `zephyr-wallet-rpc` `get_balance({"account_index": 0, "all_assets": true})`
/// results (`M1-P2-04`).
///
/// - When `"balances"` is present, it MUST be a JSON array, and every matching
///   `asset_type` entry MUST carry a `u64` `"balance"` (otherwise returns `None`).
/// - When `"balance"` is present, it MUST be a `u64` and `asset_type` MUST be
///   `"ZPH"` (the legacy single-asset total); otherwise returns `None`.
/// - When `"per_subaddress"` is present without valid `"balances"`/`"balance"`,
///   returns `None`.
/// - Returns `Some(0)` ONLY when the result object is strictly empty (`{}`),
///   matching stock Zephyr v2.3 `wallet2` behavior after a full sweep (`C5`).
pub fn parse_get_balance_result(bal: &Value, asset_type: &str) -> Option<u64> {
    if let Some(balances_val) = bal.get("balances") {
        let arr = balances_val.as_array()?;
        let mut total = 0u64;
        for entry in arr {
            if !entry.is_object() {
                return None;
            }
            if entry.get("asset_type").and_then(Value::as_str) == Some(asset_type) {
                let amt = entry.get("balance").and_then(Value::as_u64)?;
                total = total.saturating_add(amt);
            }
        }
        return Some(total);
    }
    // The top-level `"balance"` is the legacy single-asset (`ZPH`) total, or
    // the total of a single-asset chain (`XMR`); it never answers for another
    // Zephyr asset (Phase 3.5b audit R1 Carbon `P2-05`).
    if let Some(balance_val) = bal.get("balance") {
        if asset_type != "ZPH" && !crate::adapters::escrow_ed25519::is_single_asset_wire(asset_type) {
            return None;
        }
        return balance_val.as_u64();
    }
    if bal.get("per_subaddress").is_some() {
        return None;
    }
    if bal.as_object().is_some_and(|m| m.is_empty()) {
        return Some(0);
    }
    None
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
        if !super::lock::is_enabled_wire_asset(&cfg.asset_type) {
            return Err(err!(Config, "asset_type {:?} is not an enabled wire asset", cfg.asset_type));
        }
        let mut e = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(e.as_mut());
        Ok(Wallet2 { http, cfg, seq: Cell::new(0), entropy: e, eph: EphLock::default() })
    }

    /// The exact wire asset type this wallet sends (`source_asset` and
    /// `destination_asset` of every lock `transfer`).
    pub fn asset_type(&self) -> &str {
        &self.cfg.asset_type
    }

    /// `true` for a single-asset chain wallet (`monero-wallet-rpc`).
    pub fn single_asset(&self) -> bool {
        crate::adapters::escrow_ed25519::is_single_asset_wire(&self.cfg.asset_type)
    }

    /// `get_balance` parameters: `all_assets` on Zephyr, none on Monero.
    pub fn balance_params(&self) -> Value {
        if self.single_asset() { json!({"account_index": 0}) } else { json!({"account_index": 0, "all_assets": true}) }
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
            r#"{{"jsonrpc":"2.0","id":{id},"method":"generate_from_keys","params":{{"filename":"","address":"{address}""#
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

    /// A random password for one in-memory ephemeral wallet (`G3-F19`: no
    /// filename, so nothing is written to `--wallet-dir`).
    fn eph_password(&self) -> Zeroizing<String> {
        self.seq.set(self.seq.get() + 1);
        let h: [u8; 32] =
            Sha256::new().chain_update(*self.entropy).chain_update(self.seq.get().to_le_bytes()).finalize().into();
        Zeroizing::new(hex::encode(&h[16..]))
    }

    async fn daemon_txs_at(&self, daemon: &str, hashes: &[String]) -> Result<Vec<Value>> {
        let v = self
            .post(&alloc::format!("{daemon}/get_transactions"), json!({"txs_hashes": hashes, "decode_as_json": true}))
            .await?;
        parse_daemon_txs_response(&v, Some(hashes), daemon)
    }

    async fn block_header_at(&self, daemon: &str, height: u64) -> Result<(String, u64)> {
        let v = self.rpc(daemon, "get_block_header_by_height", json!({"height": height})).await?;
        let (hash, depth, _) = parse_block_header_response(&v, Some(height), daemon)?;
        Ok((hash, depth))
    }

    /// Daemon facts, cross-checked with the optional second daemon using the
    /// pure dual-daemon verification routine in [`crate::wallet::lock`].
    async fn daemon_txs(&self, hashes: &[String]) -> Result<Vec<Value>> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let a = self.daemon_txs_at(&self.cfg.daemon_url, hashes).await?;
        if let Some(second) = &self.cfg.second_daemon_url {
            let b = self.daemon_txs_at(second, hashes).await?;
            let mut heights: Vec<u64> = a
                .iter()
                .filter(|t| t.get("in_pool").and_then(Value::as_bool) == Some(false))
                .filter_map(|t| t.get("block_height").and_then(Value::as_u64).filter(|h| *h > 0))
                .collect();
            heights.sort_unstable();
            heights.dedup();
            let mut headers_a: BTreeMap<u64, (String, u64)> = BTreeMap::new();
            let mut headers_b: BTreeMap<u64, (String, u64)> = BTreeMap::new();
            for bh in heights {
                headers_a.insert(bh, self.block_header_at(&self.cfg.daemon_url, bh).await?);
                headers_b.insert(bh, self.block_header_at(second, bh).await?);
            }
            return cross_check_daemon_txs_with_headers(&a, &b, &headers_a, &headers_b);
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
        // Neg-2: the expected asset is part of the request; an asset the table
        // does not enable never reaches the ephemeral wallet.
        if !super::lock::is_enabled_wire_asset(&req.asset_type) {
            return Err(err!(Refused, "expected asset_type {:?} is not an enabled wire asset", req.asset_type));
        }
        req.split.check(&req.view_key, None)?;
        let _guard = Acquire(&self.eph).await;
        let eph = &self.cfg.ephemeral_wallet_rpc_url;
        let password = self.eph_password();
        let vk = le_hex(&req.view_key);
        self.rpc_generate_from_keys(
            eph,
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
        if !super::lock::is_enabled_wire_asset(&req.asset_type) {
            return Err(err!(Refused, "sweep asset_type {:?} is not an enabled wire asset", req.asset_type));
        }
        req.split.check(&req.view_key, Some(&req.spend_key))?;
        let _guard = Acquire(&self.eph).await;
        let eph = &self.cfg.ephemeral_wallet_rpc_url;
        let password = self.eph_password();
        let (sk, vk) = (le_hex(&req.spend_key), le_hex(&req.view_key));
        self.rpc_generate_from_keys(
            eph,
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
                    if self.single_asset() {
                        json!({"address": req.destination, "account_index": 0})
                    } else {
                        json!({"address": req.destination, "asset_type": req.asset_type, "account_index": 0})
                    },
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
                let bal = self.rpc(eph, "get_balance", self.balance_params()).await.ok()?;
                parse_get_balance_result(&bal, &req.asset_type)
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
        // Only an outgoing transfer in this wallet's asset counts: a transfer
        // of another asset to the same split address is never our lock
        // (Phase 3.5b audit R1 `P1-01`).
        let pays = |e: &Value| {
            super::lock::asset_field_matches(e.get("asset_type").and_then(Value::as_str), &self.cfg.asset_type)
                && e.get("destinations").and_then(Value::as_array).is_some_and(|d| {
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
        let mut params = json!({
            "destinations": [{"amount": amount, "address": split.address}],
            "account_index": 0,
            "priority": 0,
            "unlock_time": 0,
            "get_tx_key": false,
            "do_not_relay": two_phase,
            "get_tx_metadata": two_phase
        });
        // Zephyr's multi-asset `transfer` names the asset; Monero's takes no asset fields.
        if !self.single_asset() {
            params["source_asset"] = json!(self.cfg.asset_type);
            params["destination_asset"] = json!(self.cfg.asset_type);
        }
        let v = self.rpc(&self.cfg.wallet_rpc_url, "transfer", params).await?;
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
