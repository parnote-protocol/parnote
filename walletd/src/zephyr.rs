// SPDX-License-Identifier: AGPL-3.0-or-later
//! The Zephyr side of a swap behind one small trait, [`ZephyrWalletBackend`].
//!
//! The swap engine (`parnote-ffi-common`) asks the target chain only through
//! this trait (via [`WalletBridge`], its `HostWalletCallback` and
//! `HostWalletTwoPhaseCallback`), and walletd's `status` asks it for balances.
//! The trait speaks `parnote-sdk-core`'s protocol types (`SplitAddress`,
//! `LockCheckRequest`, `SweepRequest`, `LockVerdict`, ...), so a pure-Rust
//! wallet crate can implement it later and drop in without touching the
//! executor.
//!
//! | Implementation | Use |
//! | :--- | :--- |
//! | [`ZephyrRpcBackend`] | Optional, when `zephyr_wallet_rpc` is configured: `parnote-sdk-core`'s hardened `Wallet2` over the operator's `zephyr-wallet-rpc` (loopback or onion) and the two `zephyrd` nodes (Node A primary, Node B independent second daemon), every request through [`crate::http::HttpClient`] |
//! | [`crate::zephyr_embedded::EmbeddedZephyrBackend`] | The default: zephyr-rs's pure-Rust wallet inside walletd, its keys derived from the keystore seed at unlock, every daemon request through the Tor gate to both nodes |
//! | [`MockZephyr`] | Deterministic in-memory chain for tests |
//! | none configured | The executor refuses to start a swap (`zephyr_backend_unconfigured`); `status.balances.zephyr` is `null` |
//!
//! Core trait methods: balances, lock an output, sweep an output, and a
//! transaction's confirmation depth, plus the chain facts the engine needs
//! to decide (tip, pause, receive address, fee, lock verdict).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use curve25519_dalek::scalar::Scalar;
use parnote_ffi_common::callbacks::{HostWalletCallback, HostWalletTwoPhaseCallback};
use parnote_ffi_common::error::{CommonError, CommonResult};
use parnote_ffi_common::rt::block_on;
use parnote_ffi_common::types::{
    CommonBuiltLock, CommonLockCheckRequest, CommonLockReceipt, CommonLockVerdict, CommonOwnOutgoing,
    CommonSplitAddress, CommonSweepReceipt, CommonSweepRequest,
};
use parnote_sdk_core::hex;
use parnote_sdk_core::wallet::wallet2::{Wallet2, Wallet2Config, parse_get_balance_result};
use parnote_sdk_core::wallet::{
    BuiltLock, CryptoNoteChainWallet, LockCheckRequest, LockReceipt, LockVerdict, OwnOutgoing, SplitAddress,
    SweepReceipt, SweepRequest,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::http::{HttpClient, SdkHttp};

/// The Zephyr assets walletd reports, in wire form (12 decimals each).
pub const ZEPHYR_ASSETS: [&str; 4] = ["ZPH", "ZSD", "ZRS", "ZYS"];

/// The Monero asset (12 decimals), served only where the SDK enables it
/// (`devnet` builds, Monero stagenet).
pub const MONERO_ASSETS: [&str; 1] = ["XMR"];

/// The wire asset of an escrow `asset_chain_tag` (`zephyr:ZPH` to `ZPH`,
/// `monero:XMR` to `XMR` in `devnet` builds only).
pub fn wire_asset(tag: &str) -> Option<&'static str> {
    if let Some(w) = tag.strip_prefix("zephyr:") {
        return ZEPHYR_ASSETS.iter().copied().find(|a| *a == w);
    }
    if tag == "monero:XMR" && parnote_sdk_core::adapters::escrow_ed25519::is_single_asset_wire("XMR") {
        return Some(MONERO_ASSETS[0]);
    }
    None
}

/// A backend failure: a stable reason token (never a secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError(pub String);

impl BackendError {
    pub fn new(r: impl Into<String>) -> Self {
        BackendError(r.into())
    }
}

impl From<parnote_sdk_core::Error> for BackendError {
    fn from(e: parnote_sdk_core::Error) -> Self {
        BackendError(scrub(&e.to_string()))
    }
}

/// Keeps a reason short and free of anything that looks like key material
/// (long hex runs are elided).
pub(crate) fn scrub(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(200));
    let mut run = 0usize;
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run == 17 {
                out.push_str("...");
            }
            if run > 16 {
                continue;
            }
        } else {
            run = 0;
        }
        out.push(c);
        if out.len() >= 200 {
            break;
        }
    }
    out
}

/// The target-chain wallet.
pub trait ZephyrWalletBackend: Send + Sync + core::fmt::Debug {
    fn name(&self) -> &'static str;

    /// walletd was unlocked out of band: a backend that keeps its own keys
    /// derives them from the keystore seed here (inside walletd only).
    fn unlock(&self, seed: &[u8; 64]) {
        let _ = seed;
    }

    /// walletd was locked: a backend that keeps its own keys wipes them.
    fn lock(&self) {}

    /// The wire assets this backend holds ([`ZEPHYR_ASSETS`] unless overridden).
    fn assets(&self) -> &'static [&'static str] {
        &ZEPHYR_ASSETS
    }

    /// The wallet's balance of every asset in [`Self::assets`], atomic units.
    fn balances(&self) -> Result<BTreeMap<String, u64>, BackendError>;

    /// Sends exactly one output of `amount` of `asset` to `split` (the lock).
    fn lock_output(&self, asset: &str, split: &SplitAddress, amount: u64) -> Result<LockReceipt, BackendError>;

    /// Sweeps the joint output at `req.split` to `req.destination`.
    fn sweep_output(&self, req: &SweepRequest) -> Result<SweepReceipt, BackendError>;

    /// Confirmations of `txid`; `None` when the chain does not know it.
    fn tx_confirmations(&self, txid: &str) -> Result<Option<u64>, BackendError>;

    /// Chain tip height.
    fn chain_tip(&self) -> Result<u64, BackendError>;

    /// `true` when the chain must not be used for `asset`.
    fn chain_paused(&self, asset: &str) -> Result<bool, BackendError>;

    /// The wallet's own standard address (the swap's target destination).
    fn receive_address(&self) -> Result<String, BackendError>;

    fn estimate_fee(&self, asset: &str, amount: u64) -> Result<u64, BackendError>;

    /// The Section 10.2 lock verdict for `req` (its `asset_type`).
    fn check_lock(&self, req: &LockCheckRequest) -> Result<LockVerdict, BackendError>;

    /// Two-phase lock, phase 1 (`None`: not supported, `lock_output` is used).
    fn build_lock(&self, asset: &str, split: &SplitAddress, amount: u64) -> Result<Option<BuiltLock>, BackendError> {
        let _ = (asset, split, amount);
        Ok(None)
    }

    /// Two-phase lock, phase 2.
    fn relay_lock(&self, asset: &str, built: &BuiltLock) -> Result<LockReceipt, BackendError> {
        let _ = (asset, built);
        Err(BackendError::new("two_phase_lock_unsupported"))
    }

    /// The wallet's own outgoing transfer to `split`.
    fn own_outgoing(&self, asset: &str, split: &SplitAddress) -> Result<OwnOutgoing, BackendError> {
        let _ = (asset, split);
        Ok(OwnOutgoing::Unknown)
    }

    /// A sweep transaction with at least `min_conf` confirmations.
    fn sweep_confirmed(&self, tx_hashes: &[String], min_conf: u32) -> Result<Option<String>, BackendError> {
        for h in tx_hashes {
            if self.tx_confirmations(h)?.is_some_and(|c| c >= u64::from(min_conf)) {
                return Ok(Some(h.clone()));
            }
        }
        Ok(None)
    }
}

// ------------------------------------------------------------- bridge ----

/// Adapts a backend to `parnote-ffi-common`'s wallet callbacks.
#[derive(Debug, Clone)]
pub struct WalletBridge(pub Arc<dyn ZephyrWalletBackend>);

fn werr(e: BackendError) -> CommonError {
    CommonError::Wallet { message: e.0 }
}

fn scalar(hex_s: &str, what: &str) -> CommonResult<Scalar> {
    // The bytes of a spend or view scalar are wiped on every path.
    let b: Zeroizing<[u8; 32]> =
        Zeroizing::new(hex::decode_n(hex_s).map_err(|_| CommonError::Encoding { message: format!("{what} hex") })?);
    Option::<Scalar>::from(Scalar::from_canonical_bytes(*b))
        .ok_or_else(|| CommonError::Encoding { message: format!("{what} is not a canonical scalar") })
}

fn lock_req(r: &CommonLockCheckRequest) -> CommonResult<LockCheckRequest> {
    let vk = Zeroizing::new(r.view_key_hex.clone());
    Ok(LockCheckRequest {
        split: r.split.to_core()?,
        view_key: scalar(&vk, "view key")?,
        asset_type: r.asset_type.clone(),
        target_amount: r.target_amount,
        target_min_conf: r.target_min_conf,
        zeph_height_hint: r.zeph_height_hint,
        bound: match (&r.bound_tx_hash, &r.bound_output_key) {
            (Some(t), Some(o)) => Some((t.clone(), o.clone())),
            _ => None,
        },
    })
}

fn sweep_req(r: &CommonSweepRequest) -> CommonResult<SweepRequest> {
    Ok(SweepRequest {
        split: r.split.to_core()?,
        spend_key: scalar(&r.spend_key_hex, "spend key")?,
        view_key: scalar(&r.view_key_hex, "view key")?,
        asset_type: r.asset_type.clone(),
        restore_height: r.restore_height,
        destination: r.destination.clone(),
    })
}

impl HostWalletCallback for WalletBridge {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.0.chain_tip().map_err(werr)
    }

    fn is_chain_paused(&self) -> CommonResult<bool> {
        // The bridge does not know the swap's asset here; the backend answers
        // for the chain (every asset shares one chain and its daemons).
        self.0.chain_paused("ZPH").map_err(werr)
    }

    fn get_receive_address(&self) -> CommonResult<String> {
        self.0.receive_address().map_err(werr)
    }

    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        self.0.estimate_fee("ZPH", amount).map_err(werr)
    }

    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        let r = self.0.lock_output(&asset_type, &split.to_core()?, amount).map_err(werr)?;
        Ok(CommonLockReceipt { tx_hash: r.tx_hash, fee: r.fee })
    }

    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        let v = self.0.check_lock(&lock_req(&req)?).map_err(werr)?;
        Ok(CommonLockVerdict::from(&v))
    }

    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        let r = self.0.sweep_output(&sweep_req(&req)?).map_err(werr)?;
        Ok(CommonSweepReceipt {
            tx_hashes: r.tx_hashes,
            amount: r.amount,
            fee: r.fee,
            remaining_balance: r.remaining_balance,
        })
    }
}

impl HostWalletTwoPhaseCallback for WalletBridge {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        Ok(self.0.build_lock(&asset_type, &split.to_core()?, amount).map_err(werr)?.map(|b| CommonBuiltLock::from(&b)))
    }

    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        let b = BuiltLock::from(built);
        let r = self.0.relay_lock("", &b).map_err(werr)?;
        Ok(CommonLockReceipt { tx_hash: r.tx_hash, fee: r.fee })
    }

    fn own_outgoing_to_split(&self, split: CommonSplitAddress, asset_type: String) -> CommonResult<CommonOwnOutgoing> {
        Ok(match self.0.own_outgoing(&asset_type, &split.to_core()?).map_err(werr)? {
            OwnOutgoing::Found { tx_hash } => CommonOwnOutgoing::Found { tx_hash },
            OwnOutgoing::NotFound => CommonOwnOutgoing::NotFound,
            _ => CommonOwnOutgoing::Unknown,
        })
    }

    fn sweep_confirmed(&self, tx_hashes: Vec<String>, min_conf: u32) -> CommonResult<Option<String>> {
        self.0.sweep_confirmed(&tx_hashes, min_conf).map_err(werr)
    }

    fn incoming_amounts_for_split(
        &self,
        _split: CommonSplitAddress,
        _view_key_hex: String,
        _restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        // Seed-only recovery scans are not offered by walletd (Milestone 3).
        Err(CommonError::Wallet { message: "incoming_amounts_for_split is not offered by walletd".into() })
    }
}

// --------------------------------------------------------- wallet-rpc ----

/// Endpoints of the `zephyr-wallet-rpc` backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZephyrRpcConfig {
    /// Node A (`zephyrd`), the primary daemon for chain facts.
    pub daemon_url: String,
    /// Node B, the independent second daemon every fact must agree with.
    pub second_daemon_url: String,
    /// The operator's own `zephyr-wallet-rpc` (lock sends, balances, address).
    pub wallet_rpc_url: String,
    /// A separate loopback `zephyr-wallet-rpc` for ephemeral split wallets.
    pub ephemeral_wallet_rpc_url: String,
}

/// `Wallet2` per asset over the walletd HTTP client.
pub struct ZephyrRpcBackend {
    http: Arc<HttpClient>,
    cfg: ZephyrRpcConfig,
    assets: &'static [&'static str],
    wallets: Mutex<BTreeMap<&'static str, Wallet2<SdkHttp>>>,
}

impl core::fmt::Debug for ZephyrRpcBackend {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZephyrRpcBackend").field("cfg", &self.cfg).finish_non_exhaustive()
    }
}

impl ZephyrRpcBackend {
    pub fn new(http: Arc<HttpClient>, cfg: ZephyrRpcConfig) -> Result<Self, String> {
        Self::new_for(http, cfg, &ZEPHYR_ASSETS)
    }

    /// One `Wallet2` per wire asset of `assets` over the same RPC pair:
    /// [`ZEPHYR_ASSETS`] on `zephyr-wallet-rpc`, or [`MONERO_ASSETS`] on
    /// `monero-wallet-rpc` (single-asset dialect; refused where the SDK does
    /// not enable `XMR`).
    pub fn new_for(
        http: Arc<HttpClient>,
        cfg: ZephyrRpcConfig,
        assets: &'static [&'static str],
    ) -> Result<Self, String> {
        let mut wallets = BTreeMap::new();
        for a in assets.iter().copied() {
            let c = Wallet2Config {
                daemon_url: cfg.daemon_url.clone(),
                second_daemon_url: Some(cfg.second_daemon_url.clone()),
                wallet_rpc_url: cfg.wallet_rpc_url.clone(),
                ephemeral_wallet_rpc_url: cfg.ephemeral_wallet_rpc_url.clone(),
                allow_non_loopback_ephemeral_rpc: false,
                asset_type: a.to_owned(),
            };
            let w = Wallet2::new(SdkHttp(http.clone()), c, &mut rand_core::OsRng).map_err(|e| e.to_string())?;
            wallets.insert(a, w);
        }
        Ok(ZephyrRpcBackend { http, cfg, assets, wallets: Mutex::new(wallets) })
    }

    fn with<T>(
        &self,
        asset: &str,
        f: impl FnOnce(&Wallet2<SdkHttp>) -> Result<T, parnote_sdk_core::Error>,
    ) -> Result<T, BackendError> {
        let key = self
            .assets
            .iter()
            .copied()
            .find(|a| *a == asset)
            .ok_or_else(|| BackendError::new(format!("asset_not_served:{asset}")))?;
        let g = self.wallets.lock().unwrap_or_else(|p| p.into_inner());
        let w = g.get(key).ok_or_else(|| BackendError::new("asset_wallet_missing"))?;
        f(w).map_err(BackendError::from)
    }

    fn wallet_rpc(&self, method: &str, params: Value) -> Result<Value, BackendError> {
        let body = json!({"jsonrpc": "2.0", "id": "0", "method": method, "params": params});
        let url = format!("{}/json_rpc", self.cfg.wallet_rpc_url.trim_end_matches('/'));
        let r = self
            .http
            .post_json(&url, body.to_string().as_bytes())
            .map_err(|e| BackendError::new(format!("wallet_rpc_{}", e.reason())))?;
        if r.status != 200 {
            return Err(BackendError::new(format!("wallet_rpc_http_{}", r.status)));
        }
        let v = crate::frame::parse_strict(
            core::str::from_utf8(&r.body).map_err(|_| BackendError::new("wallet_rpc_not_utf8"))?,
        )
        .map_err(|_| BackendError::new("wallet_rpc_not_strict_json"))?;
        if let Some(e) = v.get("error") {
            let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
            return Err(BackendError::new(format!("wallet_rpc_error_{code}")));
        }
        v.get("result").cloned().ok_or_else(|| BackendError::new("wallet_rpc_no_result"))
    }
}

impl ZephyrWalletBackend for ZephyrRpcBackend {
    fn name(&self) -> &'static str {
        if self.assets == MONERO_ASSETS { "monero-wallet-rpc" } else { "zephyr-wallet-rpc" }
    }

    fn assets(&self) -> &'static [&'static str] {
        self.assets
    }

    fn balances(&self) -> Result<BTreeMap<String, u64>, BackendError> {
        // `all_assets` is a zephyr-wallet-rpc parameter; monero-wallet-rpc takes none.
        let params = if self.assets == MONERO_ASSETS {
            json!({"account_index": 0})
        } else {
            json!({"account_index": 0, "all_assets": true})
        };
        let r = self.wallet_rpc("get_balance", params)?;
        let mut out = BTreeMap::new();
        for a in self.assets.iter().copied() {
            let b = parse_get_balance_result(&r, a).ok_or_else(|| BackendError::new("get_balance_schema"))?;
            out.insert(a.to_owned(), b);
        }
        Ok(out)
    }

    fn lock_output(&self, asset: &str, split: &SplitAddress, amount: u64) -> Result<LockReceipt, BackendError> {
        self.with(asset, |w| block_on(w.send_to_split_address(split, amount)))
    }

    fn sweep_output(&self, req: &SweepRequest) -> Result<SweepReceipt, BackendError> {
        self.with(&req.asset_type, |w| block_on(w.sweep_split_output(req)))
    }

    fn tx_confirmations(&self, txid: &str) -> Result<Option<u64>, BackendError> {
        if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BackendError::new("txid_not_64_hex"));
        }
        match self.wallet_rpc("get_transfer_by_txid", json!({"txid": txid})) {
            Ok(r) => Ok(r.get("transfer").and_then(|t| t.get("confirmations")).and_then(Value::as_u64)),
            // `-8`: the wallet has no such transfer.
            Err(e) if e.0 == "wallet_rpc_error_-8" => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn chain_tip(&self) -> Result<u64, BackendError> {
        self.with("ZPH", |w| block_on(w.get_chain_tip()))
    }

    fn chain_paused(&self, asset: &str) -> Result<bool, BackendError> {
        self.with(asset, |w| block_on(w.is_chain_paused()))
    }

    fn receive_address(&self) -> Result<String, BackendError> {
        self.with("ZPH", |w| block_on(w.get_receive_address()))
    }

    fn estimate_fee(&self, asset: &str, amount: u64) -> Result<u64, BackendError> {
        self.with(asset, |w| block_on(w.estimate_fee(amount)))
    }

    fn check_lock(&self, req: &LockCheckRequest) -> Result<LockVerdict, BackendError> {
        self.with(&req.asset_type, |w| block_on(w.check_lock_output(req)))
    }

    fn build_lock(&self, asset: &str, split: &SplitAddress, amount: u64) -> Result<Option<BuiltLock>, BackendError> {
        self.with(asset, |w| block_on(w.build_split_lock(split, amount)))
    }

    fn relay_lock(&self, _asset: &str, built: &BuiltLock) -> Result<LockReceipt, BackendError> {
        // `relay_tx` is asset-agnostic (the metadata names the asset).
        self.with("ZPH", |w| block_on(w.relay_lock(built)))
    }

    fn own_outgoing(&self, asset: &str, split: &SplitAddress) -> Result<OwnOutgoing, BackendError> {
        self.with(asset, |w| block_on(w.own_outgoing_to_split(split)))
    }

    fn sweep_confirmed(&self, tx_hashes: &[String], min_conf: u32) -> Result<Option<String>, BackendError> {
        self.with("ZPH", |w| block_on(w.sweep_confirmed(tx_hashes, min_conf)))
    }
}

// --------------------------------------------------------------- mock ----

/// A deterministic in-memory Zephyr chain: balances, locks that confirm when
/// the tip advances, sweeps, and an operation log.
#[derive(Debug, Default)]
pub struct MockZephyr {
    pub state: Mutex<MockZephyrState>,
}

#[derive(Debug, Default)]
pub struct MockZephyrState {
    pub balances: BTreeMap<String, u64>,
    pub tip: u64,
    /// `txid -> (height mined, asset, amount, split address)`.
    pub txs: BTreeMap<String, (u64, String, u64, String)>,
    pub log: Vec<String>,
    pub fail: Option<String>,
    pub next: u64,
}

impl MockZephyr {
    pub fn funded(tip: u64, zph: u64) -> Self {
        let m = MockZephyr::default();
        {
            let mut s = m.state.lock().unwrap_or_else(|p| p.into_inner());
            s.tip = tip;
            for a in ZEPHYR_ASSETS {
                s.balances.insert(a.into(), 0);
            }
            s.balances.insert("ZPH".into(), zph);
        }
        m
    }

    pub fn advance(&self, blocks: u64) {
        self.st().tip += blocks;
    }

    pub fn log(&self) -> Vec<String> {
        self.st().log.clone()
    }

    fn st(&self) -> std::sync::MutexGuard<'_, MockZephyrState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn check_fail(s: &MockZephyrState) -> Result<(), BackendError> {
        match &s.fail {
            Some(f) => Err(BackendError::new(f.clone())),
            None => Ok(()),
        }
    }

    fn new_txid(s: &mut MockZephyrState) -> String {
        s.next += 1;
        format!("{:064x}", s.next)
    }
}

impl ZephyrWalletBackend for MockZephyr {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn balances(&self) -> Result<BTreeMap<String, u64>, BackendError> {
        let s = self.st();
        Self::check_fail(&s)?;
        Ok(s.balances.clone())
    }

    fn lock_output(&self, asset: &str, split: &SplitAddress, amount: u64) -> Result<LockReceipt, BackendError> {
        let mut s = self.st();
        Self::check_fail(&s)?;
        let bal = s.balances.get(asset).copied().unwrap_or(0);
        if bal < amount {
            return Err(BackendError::new("insufficient_funds"));
        }
        s.balances.insert(asset.into(), bal - amount);
        let id = Self::new_txid(&mut s);
        let tip = s.tip;
        s.txs.insert(id.clone(), (tip, asset.into(), amount, split.address.clone()));
        s.log.push(format!("lock {asset} {amount}"));
        Ok(LockReceipt { tx_hash: id, fee: 0 })
    }

    fn sweep_output(&self, req: &SweepRequest) -> Result<SweepReceipt, BackendError> {
        let mut s = self.st();
        Self::check_fail(&s)?;
        let amount =
            s.txs.values().filter(|t| t.3 == req.split.address && t.1 == req.asset_type).map(|t| t.2).sum::<u64>();
        let id = Self::new_txid(&mut s);
        let tip = s.tip;
        s.txs.insert(id.clone(), (tip, req.asset_type.clone(), amount, req.destination.clone()));
        *s.balances.entry(req.asset_type.clone()).or_insert(0) += amount;
        s.log.push(format!("sweep {} {amount}", req.asset_type));
        Ok(SweepReceipt { tx_hashes: vec![id], amount, fee: 0, remaining_balance: Some(0) })
    }

    fn tx_confirmations(&self, txid: &str) -> Result<Option<u64>, BackendError> {
        let s = self.st();
        Self::check_fail(&s)?;
        Ok(s.txs.get(txid).map(|t| s.tip.saturating_sub(t.0)))
    }

    fn chain_tip(&self) -> Result<u64, BackendError> {
        let s = self.st();
        Self::check_fail(&s)?;
        Ok(s.tip)
    }

    fn chain_paused(&self, _asset: &str) -> Result<bool, BackendError> {
        Ok(false)
    }

    fn receive_address(&self) -> Result<String, BackendError> {
        Ok("ZEPHYR_MOCK_ADDRESS".into())
    }

    fn estimate_fee(&self, _asset: &str, _amount: u64) -> Result<u64, BackendError> {
        Ok(0)
    }

    fn check_lock(&self, req: &LockCheckRequest) -> Result<LockVerdict, BackendError> {
        let s = self.st();
        Self::check_fail(&s)?;
        for (id, t) in &s.txs {
            if t.3 == req.split.address && t.1 == req.asset_type && t.2 == req.target_amount {
                let conf = s.tip.saturating_sub(t.0);
                return Ok(if conf >= u64::from(req.target_min_conf) {
                    LockVerdict::Confirmed { tx_hash: id.clone(), output_key: "00".repeat(32), amount: t.2 }
                } else {
                    LockVerdict::Pending { tx_hash: id.clone(), confirmations: conf }
                });
            }
        }
        Ok(LockVerdict::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split() -> SplitAddress {
        SplitAddress { prefix: 1, spend: [1; 32], view: [2; 32], address: "SPLIT".into() }
    }

    #[test]
    fn wire_assets() {
        assert_eq!(wire_asset("zephyr:ZSD"), Some("ZSD"));
        assert_eq!(wire_asset("zephyr:XMR"), None);
        assert_eq!(wire_asset("monero:ZPH"), None);
        // monero:XMR maps only where the SDK enables it (devnet builds, stagenet soak).
        assert_eq!(wire_asset("monero:XMR"), cfg!(feature = "devnet").then_some("XMR"));
    }

    #[test]
    fn mock_lock_confirms_with_depth_and_sweeps() {
        let m = MockZephyr::funded(100, 5_000);
        let r = m.lock_output("ZPH", &split(), 2_000).unwrap();
        assert_eq!(m.balances().unwrap()["ZPH"], 3_000);
        assert_eq!(m.tx_confirmations(&r.tx_hash).unwrap(), Some(0));
        let req = LockCheckRequest {
            split: split(),
            view_key: Scalar::ONE,
            asset_type: "ZPH".into(),
            target_amount: 2_000,
            target_min_conf: 10,
            zeph_height_hint: 100,
            bound: None,
        };
        assert!(matches!(m.check_lock(&req).unwrap(), LockVerdict::Pending { confirmations: 0, .. }));
        m.advance(10);
        assert!(matches!(m.check_lock(&req).unwrap(), LockVerdict::Confirmed { amount: 2_000, .. }));
        assert!(m.lock_output("ZPH", &split(), 10_000).is_err());
        // The default sweep_confirmed uses the confirmation depth.
        assert_eq!(m.sweep_confirmed(std::slice::from_ref(&r.tx_hash), 10).unwrap(), Some(r.tx_hash.clone()));
        assert_eq!(m.sweep_confirmed(&[r.tx_hash], 11).unwrap(), None);
    }

    #[test]
    fn bridge_maps_backend_errors_and_rejects_bad_scalars() {
        let m = Arc::new(MockZephyr::funded(1, 0));
        m.state.lock().unwrap().fail = Some("node_down".into());
        let b = WalletBridge(m);
        assert_eq!(b.get_chain_tip().unwrap_err(), CommonError::Wallet { message: "node_down".into() });
        assert!(scalar(&"ff".repeat(32), "k").is_err());
        assert!(scalar("zz", "k").is_err());
    }

    #[test]
    fn scrub_elides_long_hex() {
        let s = scrub(&format!("bad key {} end", "ab".repeat(32)));
        assert!(s.contains("...") && !s.contains(&"ab".repeat(9)), "{s}");
    }
}
