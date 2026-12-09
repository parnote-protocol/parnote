// SPDX-License-Identifier: AGPL-3.0-or-later
//! The embedded pure-Rust Zephyr wallet: walletd's default
//! [`ZephyrWalletBackend`], built on zephyr-rs (`zephyr-wallet`,
//! `zephyr-crypto`, `zephyr-wallet-rpc`'s `WalletService`) at the pinned
//! commit, inside the walletd process. No external `zephyr-wallet-rpc`
//! binary, no C or C++ code, no `unsafe`.
//!
//! **Keys.** The Zephyr spend key is derived from the keystore's 64-byte
//! seed at unlock ([`derive_keys`]: `Hs("parnote-walletd-zephyr-spend-v1" ||
//! seed)`, the view key `Hs(spend)` as in every CryptoNote wallet). The keys
//! live in walletd memory only (`SecretKey` wipes itself on drop), are
//! dropped by [`ZephyrWalletBackend::lock`], and never cross IPC or a log.
//! While walletd is locked every wallet method answers `wallet_locked`.
//!
//! **State.** `<data>/walletd/zephyr/` (`0700`): `wallet.json` (the scanned
//! outputs, history and transaction keys, written `0600` by zephyr-rs),
//! `locks.json` (every lock this wallet built, written before it is
//! relayed), and `split/` (the ephemeral view and sweep wallets of split
//! addresses).
//!
//! **Network.** Every daemon request goes through walletd's Tor gate to
//! both configured nodes ([`crate::zephyr_daemon::DualDaemon`]); a
//! disagreement is `E_NODES_DIVERGED`. Each method first asks the gate: Tor
//! not `READY` is `E_TOR_DOWN` with no request made. There is no clear-net
//! fallback.
//!
//! | Method | How |
//! | :--- | :--- |
//! | `balances` | refresh, then the unspent total of `ZPH`, `ZSD`, `ZRS`, `ZYS` (account 0) |
//! | `build_lock` | refresh, `transfer` of exactly `amount` to the split address (`unlock_time` 0, not relayed), local RingCT self-verification (CLSAG, Bulletproofs+, balance), the lock recorded in `locks.json` |
//! | `relay_lock` | the blob's hash checked, then `send_raw_transaction` (idempotent: a transaction either node already knows counts as relayed) |
//! | `lock_output` | `build_lock` then `relay_lock` |
//! | `own_outgoing` | `locks.json` (a lock ever built for the split is `Found`, so a lock is never sent twice) |
//! | `check_lock` | an ephemeral view-only wallet of `(S, v)` refreshed from `zeph_height_hint - 10`, plus the pool, scanned; each output's facts from both nodes; `parnote-sdk-core`'s Section 10.2 predicate decides |
//! | `sweep_output` | an ephemeral spend wallet of `(s, v)` refreshed from `restore_height - 10`, `sweep_all` of the asset to the destination (idempotent: a sweep already relayed is reported again) |
//! | `tx_confirmations`, `chain_tip`, `chain_paused` | both nodes |
//!
//! Known limits: a lock relayed through `relay_lock` is not marked as a
//! pending spend in `wallet.json` until it is mined, so a second lock built
//! before then may pick the same inputs; the daemons then reject it as a
//! double spend (fails closed).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use parnote_sdk_core::wallet::cryptonote::parse_tx_extra;
use parnote_sdk_core::wallet::lock::{OutputFacts, verdict};
use parnote_sdk_core::wallet::{BuiltLock, LockCheckRequest, LockReceipt, LockVerdict, OwnOutgoing, SplitAddress};
use parnote_sdk_core::wallet::{SweepReceipt, SweepRequest};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zephyr_crypto::{Address, AddressKind, PublicKey, SecretKey, hash_to_scalar, public_key_from_secret, to_hex};
use zephyr_primitives::types::{Transaction, TxOutTarget};
use zephyr_primitives::{Asset, Network};
use zephyr_wallet::tx_builder::{calculate_fee_from_weight, estimate_tx_weight};
use zephyr_wallet::{
    BalanceTracker, DEFAULT_RING_SIZE, Destination, OwnedOutput, ScannableTransaction, TransferKind, WalletScanner,
};
use zephyr_wallet_rpc::daemon::DaemonError;
use zephyr_wallet_rpc::wallet::{
    DEFAULT_MAX_FEE_PER_BYTE, Daemon, ServiceError, WalletKeys, WalletService, keys_from_secrets,
};
use zeroize::Zeroizing;

use crate::http::HttpClient;
use crate::paths::{ensure_private_dir, write_private_atomic};
use crate::zephyr::{BackendError, ZEPHYR_ASSETS, ZephyrWalletBackend, scrub};
use crate::zephyr_daemon::{ChainFacts, DualDaemon, TorDaemon};

/// Domain of the Zephyr spend key derived from the keystore seed.
pub const ZEPHYR_KEY_DOMAIN: &[u8] = b"parnote-walletd-zephyr-spend-v1";
/// Zephyr network of every address walletd builds or accepts. Parnote's
/// Devnet `zephyrd` runs a private chain with the mainnet address prefixes
/// (`parnote-sdk-core`'s `ZEPHYR_STD_PREFIX`).
pub const ZEPHYR_NETWORK: Network = Network::Mainnet;
/// The `get_fee_estimate` priority of every transaction walletd builds.
pub const FEE_PRIORITY: u32 = 1;
/// The scan of a split address starts this many blocks before its hint.
pub const SCAN_MARGIN: u64 = 10;

const WALLET_FILE: &str = "wallet.json";
const LOCKS_FILE: &str = "locks.json";
const LOCKS_MAX: u64 = 4 * 1024 * 1024;

/// Asks whether network calls may be made (walletd's Tor gate).
pub type Gate = Arc<dyn Fn() -> Result<(), BackendError> + Send + Sync>;

/// The Zephyr wallet keys of a keystore seed (see the module docs).
pub fn derive_keys(seed: &[u8; 64]) -> WalletKeys {
    let mut pre = Zeroizing::new(Vec::with_capacity(ZEPHYR_KEY_DOMAIN.len() + seed.len()));
    pre.extend_from_slice(ZEPHYR_KEY_DOMAIN);
    pre.extend_from_slice(seed);
    let spend = hash_to_scalar(&pre);
    let view = hash_to_scalar(&spend.0);
    keys_from_secrets(ZEPHYR_NETWORK, spend, view)
}

/// The standard address of a key set.
pub fn primary_address(keys: &WalletKeys) -> Address {
    Address {
        network: ZEPHYR_NETWORK,
        kind: AddressKind::Standard,
        spend: keys.spend_public,
        view: public_key_from_secret(&keys.view_secret),
        payment_id: None,
    }
}

/// The asset of a wire ticker, exactly one of [`ZEPHYR_ASSETS`].
fn wire(asset: &str) -> Result<Asset, BackendError> {
    if !ZEPHYR_ASSETS.contains(&asset) {
        return Err(BackendError::new(format!("asset_not_served:{}", scrub(asset))));
    }
    Asset::parse_any(asset).ok_or_else(|| BackendError::new("asset_not_served"))
}

/// A standard address of walletd's Zephyr network.
fn standard_address(s: &str) -> Result<Address, BackendError> {
    let a = Address::decode(s).map_err(|_| BackendError::new("address_invalid"))?;
    if a.kind != AddressKind::Standard || a.network != ZEPHYR_NETWORK || a.payment_id.is_some() {
        return Err(BackendError::new("address_not_standard"));
    }
    Ok(a)
}

/// A stable reason: walletd's own `E_*` code when the message carries one,
/// else the scrubbed message.
fn reason(message: &str) -> BackendError {
    for code in ["E_TOR_DOWN", "E_NODES_DIVERGED", "E_NODE_UNREACHABLE", "E_BOUNDS"] {
        if let Some(i) = message.find(code) {
            return BackendError::new(scrub(&message[i..]));
        }
    }
    BackendError::new(scrub(message))
}

fn svc(e: ServiceError) -> BackendError {
    reason(&e.message)
}

fn dmn(e: DaemonError) -> BackendError {
    reason(&e.to_string())
}

/// One lock this wallet built (`locks.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockRecord {
    pub split: String,
    pub asset: String,
    pub amount: u64,
    pub tx_hash: String,
    pub fee: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocksFile {
    v: u32,
    locks: Vec<LockRecord>,
}

/// zephyr-rs's `WalletService` over the dual daemon.
fn open_wallet(chain: &DualDaemon, keys: WalletKeys, path: PathBuf) -> Result<WalletService, BackendError> {
    WalletService::open(keys, path, Box::new(chain.clone()) as Box<dyn Daemon>).map_err(svc)
}

/// The embedded backend (see the module docs).
pub struct EmbeddedZephyrBackend {
    chain: DualDaemon,
    gate: Gate,
    dir: PathBuf,
    restore_height: u64,
    max_skew: u64,
    keys: Mutex<Option<WalletKeys>>,
    wallet: Mutex<Option<WalletService>>,
}

impl core::fmt::Debug for EmbeddedZephyrBackend {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EmbeddedZephyrBackend")
            .field("dir", &self.dir)
            .field("restore_height", &self.restore_height)
            .field("locked", &self.keys().is_none())
            .finish_non_exhaustive()
    }
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl EmbeddedZephyrBackend {
    /// A backend over `chain`, its state in the private directory `dir`.
    pub fn new(
        chain: DualDaemon,
        gate: Gate,
        dir: PathBuf,
        restore_height: u64,
        max_skew: u64,
    ) -> std::io::Result<Self> {
        ensure_private_dir(&dir)?;
        ensure_private_dir(&dir.join("split"))?;
        Ok(EmbeddedZephyrBackend {
            chain,
            gate,
            dir,
            restore_height,
            max_skew,
            keys: Mutex::new(None),
            wallet: Mutex::new(None),
        })
    }

    /// The production backend: Node A and Node B through walletd's HTTP
    /// client, gated by its Tor monitor.
    pub fn over_tor(
        http: Arc<HttpClient>,
        node_a: &str,
        node_b: &str,
        max_skew: u64,
        dir: PathBuf,
        restore_height: u64,
    ) -> std::io::Result<Self> {
        let a = Arc::new(TorDaemon::new(http.clone(), node_a));
        let b = Arc::new(TorDaemon::new(http.clone(), node_b));
        let net = http.net().clone();
        let gate: Gate = Arc::new(move || net.require_ready().map_err(|w| BackendError::new(w.code.as_str())));
        Self::new(DualDaemon::new(a, b, max_skew), gate, dir, restore_height, max_skew)
    }

    fn keys(&self) -> Option<WalletKeys> {
        guard(&self.keys).clone()
    }

    fn ready(&self) -> Result<(), BackendError> {
        (self.gate)()
    }

    fn split_path(&self, kind: &str, address: &str) -> PathBuf {
        let h = Sha256::digest(address.as_bytes());
        self.dir.join("split").join(format!("{kind}-{}.json", to_hex(&h[..16])))
    }

    /// Runs `f` on the main wallet (opened on first use), refreshed first
    /// when `refresh`. Locked: `wallet_locked`; Tor down: `E_TOR_DOWN`.
    fn with_wallet<T>(
        &self,
        refresh: bool,
        f: impl FnOnce(&mut WalletService) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let keys = self.keys().ok_or_else(|| BackendError::new("wallet_locked"))?;
        self.ready()?;
        let mut g = guard(&self.wallet);
        if g.is_none() {
            *g = Some(open_wallet(&self.chain, keys, self.dir.join(WALLET_FILE))?);
        }
        let Some(w) = g.as_mut() else {
            return Err(BackendError::new("wallet_unavailable"));
        };
        if refresh {
            w.refresh(self.restore_height).map_err(svc)?;
            w.store().map_err(svc)?;
        }
        let r = f(w);
        // Locked meanwhile: the service and its keys go now.
        if self.keys().is_none() {
            *g = None;
        }
        r
    }

    fn read_locks(&self) -> Result<LocksFile, BackendError> {
        let p = self.dir.join(LOCKS_FILE);
        if !p.exists() {
            return Ok(LocksFile { v: 1, locks: Vec::new() });
        }
        let b = crate::paths::read_private_file(&p, LOCKS_MAX).map_err(|_| BackendError::new("locks_unreadable"))?;
        let f: LocksFile = serde_json::from_slice(&b).map_err(|_| BackendError::new("locks_corrupt"))?;
        if f.v != 1 {
            return Err(BackendError::new("locks_version"));
        }
        Ok(f)
    }

    fn record_lock(&self, rec: LockRecord) -> Result<(), BackendError> {
        let mut f = self.read_locks()?;
        f.v = 1;
        f.locks.push(rec);
        let bytes = serde_json::to_vec(&f).map_err(|_| BackendError::new("locks_encode"))?;
        write_private_atomic(&self.dir.join(LOCKS_FILE), &bytes).map_err(|_| BackendError::new("locks_write"))
    }

    /// Every lock this wallet built.
    pub fn locks(&self) -> Result<Vec<LockRecord>, BackendError> {
        Ok(self.read_locks()?.locks)
    }

    fn info(&self) -> Result<zephyr_wallet_rpc::daemon::DaemonInfo, BackendError> {
        self.chain.get_info().map_err(dmn)
    }
}

/// The unspent total of `asset` in account 0.
fn total(w: &WalletService, asset: Asset) -> u64 {
    w.balance_per_subaddress(asset, 0).values().fold(0u64, |t, b| t.saturating_add(b.balance))
}

/// The facts of one candidate output (`parnote-sdk-core` Section 10.2).
fn output_facts(
    o: &OwnedOutput,
    in_tx: usize,
    d: Option<&crate::zephyr_daemon::TxFact>,
    tip: u64,
    adjusted_time: u64,
) -> OutputFacts {
    let mined = d.filter(|d| !d.in_pool);
    let mut f = OutputFacts {
        tx_hash: to_hex(&o.tx_hash.0),
        output_key: to_hex(&o.public_key.0),
        amount: Some(o.amount),
        wallet_asset_type: Some(o.asset.ticker().to_owned()),
        wallet_subaddr_index: Some(o.subaddress.map_or((0, 0), |(a, b)| (u64::from(a), u64::from(b)))),
        wallet_frozen: Some(false),
        wallet_unlocked: Some(mined.is_some() && BalanceTracker::output_unlocked(o, tip, adjusted_time)),
        daemon_in_pool: d.map(|d| d.in_pool),
        daemon_double_spend_seen: d.and_then(|d| d.double_spend_seen),
        daemon_block_height: mined.map(|d| d.block_height),
        daemon_confirmations: mined.map(|d| tip.saturating_sub(d.block_height)),
        unlock_time: None,
        wire_key_matches: 0,
        wire_asset_type: None,
        outputs_to_split_in_tx: in_tx,
        extra_ok: false,
        // The amount was decrypted from this transaction's own RingCT
        // `ecdhInfo` by the scanner, which also checked the commitment.
        wire_amount_ok: Some(true),
    };
    if let Some(tx) = d.and_then(|d| Transaction::from_bytes(&d.blob).ok()) {
        f.unlock_time = Some(tx.prefix.unlock_time);
        let hits: Vec<&[u8]> = tx
            .prefix
            .vout
            .iter()
            .filter_map(|v| match &v.target {
                TxOutTarget::TaggedKey { key, asset_type, .. } if *key == o.public_key.0 => Some(asset_type.as_slice()),
                _ => None,
            })
            .collect();
        f.wire_key_matches = hits.len();
        if let [one] = hits.as_slice() {
            f.wire_asset_type = std::str::from_utf8(one).ok().map(str::to_owned);
        }
        f.extra_ok = parse_tx_extra(&tx.prefix.extra).is_ok_and(|x| !x.padding_followed_by_data);
    }
    f
}

impl ZephyrWalletBackend for EmbeddedZephyrBackend {
    fn name(&self) -> &'static str {
        "embedded-zephyr-rs"
    }

    fn unlock(&self, seed: &[u8; 64]) {
        *guard(&self.keys) = Some(derive_keys(seed));
    }

    fn lock(&self) {
        *guard(&self.keys) = None;
        // A refresh in progress keeps the service until it returns
        // (`with_wallet` drops it then); an idle one goes now.
        if let Ok(mut w) = self.wallet.try_lock() {
            *w = None;
        }
    }

    fn balances(&self) -> Result<BTreeMap<String, u64>, BackendError> {
        self.with_wallet(true, |w| {
            Ok(ZEPHYR_ASSETS
                .iter()
                .filter_map(|a| Asset::parse_any(a).map(|x| ((*a).to_owned(), total(w, x))))
                .collect())
        })
    }

    fn lock_output(&self, asset: &str, split: &SplitAddress, amount: u64) -> Result<LockReceipt, BackendError> {
        let built = self.build_lock(asset, split, amount)?.ok_or_else(|| BackendError::new("lock_not_built"))?;
        self.relay_lock(asset, &built)
    }

    fn sweep_output(&self, req: &SweepRequest) -> Result<SweepReceipt, BackendError> {
        self.ready()?;
        req.split.check(&req.view_key, Some(&req.spend_key)).map_err(BackendError::from)?;
        let asset = wire(&req.asset_type)?;
        let dest = standard_address(&req.destination)?;
        let keys =
            keys_from_secrets(ZEPHYR_NETWORK, SecretKey(req.spend_key.to_bytes()), SecretKey(req.view_key.to_bytes()));
        if keys.spend_public.0 != req.split.spend {
            return Err(BackendError::new("split_spend_key_mismatch"));
        }
        let mut w = open_wallet(&self.chain, keys, self.split_path("sweep", &req.split.address))?;
        w.refresh(req.restore_height.saturating_sub(SCAN_MARGIN)).map_err(svc)?;
        w.store().map_err(svc)?;
        // Idempotent: a sweep this split wallet already relayed is the answer.
        let earlier: Vec<_> = w
            .history(Some(0))
            .into_iter()
            .filter(|h| h.record.asset == asset && matches!(h.record.kind, TransferKind::Out | TransferKind::Pending))
            .collect();
        if !earlier.is_empty() {
            return Ok(SweepReceipt {
                tx_hashes: earlier.iter().map(|h| to_hex(&h.record.txid.0)).collect(),
                amount: earlier.iter().fold(0u64, |t, h| t.saturating_add(h.record.amount)),
                fee: earlier.iter().fold(0u64, |t, h| t.saturating_add(h.record.fee)),
                remaining_balance: Some(total(&w, asset)),
            });
        }
        if total(&w, asset) == 0 {
            return Err(BackendError::new("split_output_not_found"));
        }
        let built = w.sweep_all(asset, dest, 0, Vec::new(), FEE_PRIORITY, 1, 0, 0, false).map_err(svc)?;
        Ok(SweepReceipt {
            tx_hashes: built.iter().map(|t| to_hex(&t.tx_hash.0)).collect(),
            amount: built.iter().fold(0u64, |t, b| t.saturating_add(b.amount)),
            fee: built.iter().fold(0u64, |t, b| t.saturating_add(b.fee)),
            // Pending spends leave the unspent set: what is left is dust or
            // a locked output (`Some(0)` for the exact sweep).
            remaining_balance: Some(total(&w, asset)),
        })
    }

    fn tx_confirmations(&self, txid: &str) -> Result<Option<u64>, BackendError> {
        if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BackendError::new("txid_not_64_hex"));
        }
        self.ready()?;
        let facts = self.chain.tx_facts(&[txid.to_ascii_lowercase()]).map_err(dmn)?;
        match facts.first() {
            None => Ok(None),
            Some(f) if f.in_pool => Ok(Some(0)),
            Some(f) => Ok(Some(self.info()?.height.saturating_sub(f.block_height))),
        }
    }

    fn chain_tip(&self) -> Result<u64, BackendError> {
        self.ready()?;
        Ok(self.info()?.height)
    }

    fn chain_paused(&self, asset: &str) -> Result<bool, BackendError> {
        wire(asset)?;
        self.ready()?;
        let i = self.info()?;
        // A node still syncing is not a chain to decide on.
        Ok(i.target_height > i.height.saturating_add(self.max_skew))
    }

    fn receive_address(&self) -> Result<String, BackendError> {
        let keys = self.keys().ok_or_else(|| BackendError::new("wallet_locked"))?;
        Ok(primary_address(&keys).encode())
    }

    fn estimate_fee(&self, asset: &str, _amount: u64) -> Result<u64, BackendError> {
        wire(asset)?;
        self.ready()?;
        let fees = self.chain.fee_estimate().map_err(dmn)?;
        let base = fees.base_fee(FEE_PRIORITY);
        if base > DEFAULT_MAX_FEE_PER_BYTE {
            return Err(BackendError::new("fee_estimate_above_ceiling"));
        }
        // Two inputs, the destination and change.
        let weight = estimate_tx_weight(2, DEFAULT_RING_SIZE, 2, 44);
        Ok(calculate_fee_from_weight(base, weight, fees.quantization_mask))
    }

    fn check_lock(&self, req: &LockCheckRequest) -> Result<LockVerdict, BackendError> {
        self.ready()?;
        req.split.check(&req.view_key, None).map_err(BackendError::from)?;
        let view = SecretKey(req.view_key.to_bytes());
        let spend_public = PublicKey(req.split.spend);
        let keys = WalletKeys { network: ZEPHYR_NETWORK, spend_secret: None, view_secret: view.clone(), spend_public };
        let mut w = open_wallet(&self.chain, keys, self.split_path("view", &req.split.address))?;
        w.refresh(req.zeph_height_hint.saturating_sub(SCAN_MARGIN)).map_err(svc)?;
        w.store().map_err(svc)?;
        let info = self.info()?;

        let mut cands: Vec<OwnedOutput> = w.tracker().outputs().cloned().collect();
        // The pool: a lock relayed but not mined yet is visible (pending).
        let scanner = WalletScanner::new(ZEPHYR_NETWORK, spend_public, view, &[]);
        for p in self.chain.pool().map_err(dmn)? {
            let Ok(tx) = Transaction::from_bytes(&p.blob) else { continue };
            let Ok(stx) = ScannableTransaction::from_transaction(&tx) else { continue };
            for o in scanner.scan_transaction(&stx, 0).unwrap_or_default() {
                if !cands.iter().any(|c| c.tx_hash == o.tx_hash && c.output_index == o.output_index) {
                    cands.push(o);
                }
            }
        }
        let mut txids: Vec<String> = cands.iter().map(|o| to_hex(&o.tx_hash.0)).collect();
        txids.sort();
        txids.dedup();
        let daemon = self.chain.tx_facts(&txids).map_err(dmn)?;
        let facts: Vec<OutputFacts> = cands
            .iter()
            .map(|o| {
                let in_tx = cands.iter().filter(|c| c.tx_hash == o.tx_hash).count();
                let h = to_hex(&o.tx_hash.0);
                output_facts(o, in_tx, daemon.iter().find(|d| d.tx_hash == h), info.height, info.adjusted_time)
            })
            .collect();
        Ok(verdict(&facts, &req.asset_type, req.target_amount, req.target_min_conf, req.bound.as_ref()))
    }

    fn build_lock(&self, asset: &str, split: &SplitAddress, amount: u64) -> Result<Option<BuiltLock>, BackendError> {
        let a = wire(asset)?;
        let dest = standard_address(&split.address)?;
        if dest.spend.0 != split.spend || dest.view.0 != split.view {
            return Err(BackendError::new("split_address_mismatch"));
        }
        if amount == 0 {
            return Err(BackendError::new("lock_amount_zero"));
        }
        if self.read_locks()?.locks.iter().any(|l| l.split == split.address) {
            // One lock per split address, ever.
            return Err(BackendError::new("lock_already_built"));
        }
        let built = self.with_wallet(true, |w| {
            w.transfer(a, a, vec![Destination { address: dest, amount }], 0, Vec::new(), FEE_PRIORITY, 0, false, true)
                .map_err(svc)
        })?;
        let [tx] = built.as_slice() else {
            return Err(BackendError::new("lock_not_one_transaction"));
        };
        // Local RingCT self-verification: CLSAG over the rings, Bulletproofs+
        // and the commitment balance, before anything leaves walletd.
        tx.verify().map_err(|e| reason(&format!("lock_self_verification:{e}")))?;
        if tx.tx.prefix.unlock_time != 0 {
            return Err(BackendError::new("lock_unlock_time_not_zero"));
        }
        let tx_hash = to_hex(&tx.tx_hash.0);
        self.record_lock(LockRecord {
            split: split.address.clone(),
            asset: asset.to_owned(),
            amount,
            tx_hash: tx_hash.clone(),
            fee: tx.fee,
        })?;
        Ok(Some(BuiltLock { tx_hash, tx_metadata: tx.blob(), fee: tx.fee }))
    }

    fn relay_lock(&self, _asset: &str, built: &BuiltLock) -> Result<LockReceipt, BackendError> {
        self.ready()?;
        let tx = Transaction::from_bytes(&built.tx_metadata).map_err(|_| BackendError::new("lock_blob_invalid"))?;
        let hash = to_hex(&tx.hash());
        if hash != built.tx_hash.to_ascii_lowercase() {
            return Err(BackendError::new("lock_blob_hash_mismatch"));
        }
        match self.chain.send_raw_transaction(&to_hex(&built.tx_metadata), false) {
            Ok(r) if !r.not_relayed => {}
            Ok(_) => return Err(BackendError::new("lock_not_relayed")),
            Err(e) => {
                // Relayed before (a resumed swap): either node knows it.
                let known = self.chain.tx_facts(std::slice::from_ref(&hash)).map_err(dmn)?;
                if known.is_empty() {
                    return Err(dmn(e));
                }
            }
        }
        Ok(LockReceipt { tx_hash: hash, fee: built.fee })
    }

    fn own_outgoing(&self, _asset: &str, split: &SplitAddress) -> Result<OwnOutgoing, BackendError> {
        match self.read_locks() {
            Ok(f) => Ok(match f.locks.iter().find(|l| l.split == split.address) {
                Some(l) => OwnOutgoing::Found { tx_hash: l.tx_hash.clone() },
                None => OwnOutgoing::NotFound,
            }),
            Err(_) => Ok(OwnOutgoing::Unknown),
        }
    }
}

/// The directory of the embedded wallet under a walletd data directory.
pub fn data_dir(walletd_dir: &Path) -> PathBuf {
    walletd_dir.join("zephyr")
}

#[cfg(test)]
#[path = "zephyr_embedded_tests.rs"]
mod tests;
