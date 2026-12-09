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
//! | `build_lock` | under the process-wide ledger lock: the one-lock-per-split check, refresh, `transfer` of exactly `amount` to the split address (`unlock_time` 0, not relayed), local RingCT self-verification (CLSAG, Bulletproofs+, balance), the fee policy ceiling, the lock recorded in `locks.json` |
//! | `relay_lock` | the blob's hash checked, then `send_raw_transaction` (idempotent: a transaction either node already knows counts as relayed) |
//! | `lock_output` | `build_lock` then `relay_lock` |
//! | `own_outgoing` | `locks.json` (a lock ever built for the split is `Found`, so a lock is never sent twice) |
//! | `check_lock` | an ephemeral view-only wallet of `(S, v)` refreshed from `zeph_height_hint - 10`, plus the pool, scanned; each output's facts from both nodes, its amount re-checked against the transaction both nodes serve (`ecdhInfo` and the Pedersen commitment `outPk`); `parnote-sdk-core`'s Section 10.2 predicate decides |
//! | `sweep_output` | an ephemeral spend wallet of `(s, v)` refreshed from `restore_height - 10`, `sweep_all` of the asset to the destination built without relaying, the fee policy ceiling, the sweep recorded (`split/sweep-relay-*.json`), then relayed and the wallet stored. Idempotent: a recorded sweep still in the pool or mined is reported again; one both nodes dropped is swept anew |
//! | `tx_confirmations`, `chain_tip`, `chain_paused` | both nodes |
//!
//! **Fees.** Every wallet walletd opens has `max_fee_per_byte` set to
//! [`POLICY_MAX_FEE_PER_BYTE`] (zephyr-rs refuses a higher daemon estimate
//! before building), the dual daemon refuses a quantization mask the nodes
//! disagree on or above `MAX_FEE_QUANTIZATION_MASK`, and every built
//! transaction's on-chain fee is checked against [`fee_ceiling`] of its own
//! weight before anything is recorded or relayed.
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
use zephyr_crypto::pedersen::CommitmentOpening;
use zephyr_crypto::{
    Address, AddressKind, PublicKey, SecretKey, decode_ecdh_v2, derivation_to_secret_key, from_hex, hash_to_scalar,
    public_key_from_secret, to_hex,
};
use zephyr_primitives::types::{Transaction, TxOutTarget};
use zephyr_primitives::{Asset, Network};
use zephyr_wallet::tx_builder::{BuiltTransaction, calculate_fee_from_weight, estimate_tx_weight, transaction_weight};
use zephyr_wallet::{
    BalanceTracker, DEFAULT_RING_SIZE, Destination, OwnedOutput, ScannableTransaction, TransferKind, WalletScanner,
};
use zephyr_wallet_rpc::daemon::DaemonError;
use zephyr_wallet_rpc::wallet::{
    DEFAULT_MAX_FEE_PER_BYTE, Daemon, MAX_FEE_QUANTIZATION_MASK, ServiceError, WalletKeys, WalletService,
    keys_from_secrets,
};
use zeroize::Zeroizing;

use crate::http::HttpClient;
use crate::paths::{ensure_private_dir, write_private_atomic};
use crate::zephyr::{BackendError, ZEPHYR_ASSETS, ZephyrWalletBackend, scrub};
use crate::zephyr_daemon::{ChainFacts, DualDaemon, TorDaemon, check_quantization_mask};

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

/// walletd's ceiling on the per-byte fee of every transaction it builds:
/// zephyr-rs's default ceiling (100 times `FEE_PER_BYTE`), set explicitly on
/// every wallet walletd opens, so a change of that default upstream cannot
/// loosen it.
pub const POLICY_MAX_FEE_PER_BYTE: u64 = DEFAULT_MAX_FEE_PER_BYTE;

const WALLET_FILE: &str = "wallet.json";
const LOCKS_FILE: &str = "locks.json";
const LOCKS_MAX: u64 = 4 * 1024 * 1024;
const SWEEP_RECORD_MAX: u64 = 1024 * 1024;

/// Held across the one-lock-per-split check, the build and the record of
/// every `build_lock` (and every write of `locks.json`), process-wide: two
/// executor workers can neither lock the same split twice nor lose each
/// other's record.
static LOCK_LEDGER: Mutex<()> = Mutex::new(());

/// Held across every `sweep_output`, process-wide: two sweeps of one split
/// never interleave their check, build, record and relay.
static SWEEP_LEDGER: Mutex<()> = Mutex::new(());

/// The most walletd lets a transaction of `weight` pay: `weight` times
/// [`POLICY_MAX_FEE_PER_BYTE`], rounded up to the largest quantization mask
/// walletd accepts.
pub fn fee_ceiling(weight: u64) -> u64 {
    calculate_fee_from_weight(POLICY_MAX_FEE_PER_BYTE, weight, MAX_FEE_QUANTIZATION_MASK)
}

/// The fee policy of one built transaction, before it is recorded or
/// relayed: the fee its RingCT section pays (what the chain burns) equals
/// the builder's and is within [`fee_ceiling`] of the weight of its own
/// bytes.
fn check_fee(tx: &BuiltTransaction) -> Result<(), BackendError> {
    let paid = tx.tx.rct().map_err(|_| BackendError::new("fee_unreadable"))?.base.fee;
    if paid != tx.fee {
        return Err(BackendError::new("fee_mismatch"));
    }
    let weight = transaction_weight(&tx.tx, tx.blob().len());
    if paid > fee_ceiling(weight) {
        return Err(BackendError::new(format!("fee_above_policy_ceiling:{paid}>{}", fee_ceiling(weight))));
    }
    Ok(())
}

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

/// One sweep walletd built and relayed (`split/sweep-relay-*.json`),
/// written before the first relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SweepRecord {
    v: u32,
    asset: String,
    txs: Vec<SweptTx>,
    remaining_balance: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SweptTx {
    tx_hash: String,
    blob: String,
    amount: u64,
    fee: u64,
}

impl SweepRecord {
    fn receipt(&self) -> SweepReceipt {
        SweepReceipt {
            tx_hashes: self.txs.iter().map(|t| t.tx_hash.clone()).collect(),
            amount: self.txs.iter().fold(0u64, |a, t| a.saturating_add(t.amount)),
            fee: self.txs.iter().fold(0u64, |a, t| a.saturating_add(t.fee)),
            remaining_balance: Some(self.remaining_balance),
        }
    }
}

/// zephyr-rs's `WalletService` over the dual daemon, under walletd's fee
/// policy ([`POLICY_MAX_FEE_PER_BYTE`]).
fn open_wallet(chain: &DualDaemon, keys: WalletKeys, path: PathBuf) -> Result<WalletService, BackendError> {
    let mut w = WalletService::open(keys, path, Box::new(chain.clone()) as Box<dyn Daemon>).map_err(svc)?;
    w.max_fee_per_byte = POLICY_MAX_FEE_PER_BYTE;
    Ok(w)
}

fn guard_static(m: &'static Mutex<()>) -> MutexGuard<'static, ()> {
    m.lock().unwrap_or_else(|p| p.into_inner())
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

    /// `locks.json`; a missing file is an empty ledger, any other failure
    /// (an I/O error asking whether it exists included) is an error, never
    /// an empty ledger.
    fn read_locks(&self) -> Result<LocksFile, BackendError> {
        let p = self.dir.join(LOCKS_FILE);
        if !p.try_exists().map_err(|_| BackendError::new("locks_unreadable"))? {
            return Ok(LocksFile { v: 1, locks: Vec::new() });
        }
        let b = crate::paths::read_private_file(&p, LOCKS_MAX).map_err(|_| BackendError::new("locks_unreadable"))?;
        let f: LocksFile = serde_json::from_slice(&b).map_err(|_| BackendError::new("locks_corrupt"))?;
        if f.v != 1 {
            return Err(BackendError::new("locks_version"));
        }
        Ok(f)
    }

    /// Appends `rec` to `locks.json`. The caller holds [`LOCK_LEDGER`].
    fn record_lock(&self, _ledger: &MutexGuard<'static, ()>, rec: LockRecord) -> Result<(), BackendError> {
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

    /// Relays one transaction through Node A. Idempotent: a transaction
    /// either node already knows counts as relayed.
    fn relay_blob(&self, blob: &[u8], hash: &str) -> Result<(), BackendError> {
        match self.chain.send_raw_transaction(&to_hex(blob), false) {
            Ok(r) if !r.not_relayed => Ok(()),
            Ok(_) => Err(BackendError::new("not_relayed")),
            Err(e) => {
                let known = self.chain.tx_facts(&[hash.to_owned()]).map_err(dmn)?;
                if known.is_empty() { Err(dmn(e)) } else { Ok(()) }
            }
        }
    }

    /// Whether every transaction of `hashes` is still in a pool or mined
    /// (known to either node). A divergence or an unreachable node is an
    /// error, never a "dropped".
    fn all_alive(&self, hashes: &[String]) -> Result<bool, BackendError> {
        if hashes.is_empty() {
            return Ok(true);
        }
        let known = self.chain.tx_facts(hashes).map_err(dmn)?;
        Ok(hashes.iter().all(|h| known.iter().any(|k| k.tx_hash == h.to_ascii_lowercase())))
    }

    fn read_sweep_record(&self, p: &Path) -> Result<Option<SweepRecord>, BackendError> {
        if !p.try_exists().map_err(|_| BackendError::new("sweep_record_unreadable"))? {
            return Ok(None);
        }
        let b = crate::paths::read_private_file(p, SWEEP_RECORD_MAX)
            .map_err(|_| BackendError::new("sweep_record_unreadable"))?;
        let r: SweepRecord = serde_json::from_slice(&b).map_err(|_| BackendError::new("sweep_record_corrupt"))?;
        if r.v != 1 {
            return Err(BackendError::new("sweep_record_version"));
        }
        Ok(Some(r))
    }

    /// Forgets a sweep both nodes dropped: its record and the split wallet
    /// that still counts its inputs as spent (the wallet is rebuilt from
    /// the chain by the next refresh).
    fn forget_sweep(&self, record: &Path, wallet: &Path) -> Result<(), BackendError> {
        for p in [record, wallet] {
            match std::fs::remove_file(p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(BackendError::new("sweep_reset_failed")),
            }
        }
        Ok(())
    }

    /// The split wallet of a sweep, refreshed and stored.
    fn sweep_wallet(&self, keys: &WalletKeys, path: &Path, restore_height: u64) -> Result<WalletService, BackendError> {
        let mut w = open_wallet(&self.chain, keys.clone(), path.to_path_buf())?;
        w.refresh(restore_height.saturating_sub(SCAN_MARGIN)).map_err(svc)?;
        w.store().map_err(svc)?;
        Ok(w)
    }
}

/// The unspent total of `asset` in account 0.
fn total(w: &WalletService, asset: Asset) -> u64 {
    w.balance_per_subaddress(asset, 0).values().fold(0u64, |t, b| t.saturating_add(b.balance))
}

/// The amount of a candidate output, checked again by walletd against the
/// transaction both nodes serve (`blob`), independently of the scan that
/// found it: the blob hashes to the output's transaction, the output at its
/// index carries its one-time key and is RingCT (never a miner output's
/// plaintext amount), its `ecdhInfo` decodes under the output's own
/// derivation to the scanned amount and mask, and that opening is the
/// output's Pedersen commitment, `mask * G + amount * H == outPk`. A forged
/// encrypted amount against a commitment to another amount fails here.
fn wire_amount_check(o: &OwnedOutput, blob: &[u8]) -> bool {
    let Ok(tx) = Transaction::from_bytes(blob) else { return false };
    if tx.hash() != o.tx_hash.0 {
        return false;
    }
    let Ok(stx) = ScannableTransaction::from_transaction(&tx) else { return false };
    if stx.coinbase {
        return false;
    }
    let Some(out) = stx.outputs.iter().find(|x| x.index == o.output_index) else { return false };
    let (Some(masked), Some(commitment)) = (out.rct_amount, out.out_pk) else { return false };
    if out.key != o.public_key {
        return false;
    }
    let decoded = decode_ecdh_v2(masked, &derivation_to_secret_key(&o.derivation, o.output_index));
    decoded.amount == o.amount
        && decoded.mask == o.mask
        && CommitmentOpening::new(decoded.mask.clone(), decoded.amount).commitment() == commitment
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
        // Checked against the transaction both nodes serve (below); `None`
        // while no node knows it (the predicate then fails on the daemon
        // facts anyway).
        wire_amount_ok: None,
    };
    f.wire_amount_ok = d.map(|d| wire_amount_check(o, &d.blob));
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
        let _one = guard_static(&SWEEP_LEDGER);
        let wallet_path = self.split_path("sweep", &req.split.address);
        let record_path = self.split_path("sweep-relay", &req.split.address);

        // Idempotent: a sweep walletd recorded is the answer while it is in
        // a pool or mined; dropped by both nodes, it is swept anew.
        if let Some(rec) = self.read_sweep_record(&record_path)? {
            if rec.asset != req.asset_type {
                return Err(BackendError::new("sweep_asset_mismatch"));
            }
            let hashes: Vec<String> = rec.txs.iter().map(|t| t.tx_hash.clone()).collect();
            if self.all_alive(&hashes)? {
                return Ok(rec.receipt());
            }
            self.forget_sweep(&record_path, &wallet_path)?;
        }
        let mut w = self.sweep_wallet(&keys, &wallet_path, req.restore_height)?;
        // A sweep the split wallet's own history holds: mined (`Out`, found
        // by the scan) or relayed by zephyr-rs itself (`Pending`). It is the
        // answer only while every `Pending` one is still known to a node.
        let earlier: Vec<_> = w
            .history(Some(0))
            .into_iter()
            .filter(|h| h.record.asset == asset && matches!(h.record.kind, TransferKind::Out | TransferKind::Pending))
            .collect();
        if !earlier.is_empty() {
            let pending: Vec<String> = earlier
                .iter()
                .filter(|h| h.record.kind == TransferKind::Pending)
                .map(|h| to_hex(&h.record.txid.0))
                .collect();
            if self.all_alive(&pending)? {
                return Ok(SweepReceipt {
                    tx_hashes: earlier.iter().map(|h| to_hex(&h.record.txid.0)).collect(),
                    amount: earlier.iter().fold(0u64, |t, h| t.saturating_add(h.record.amount)),
                    fee: earlier.iter().fold(0u64, |t, h| t.saturating_add(h.record.fee)),
                    remaining_balance: Some(total(&w, asset)),
                });
            }
            drop(w);
            self.forget_sweep(&record_path, &wallet_path)?;
            w = self.sweep_wallet(&keys, &wallet_path, req.restore_height)?;
        }
        let before = total(&w, asset);
        if before == 0 {
            return Err(BackendError::new("split_output_not_found"));
        }
        // Built, checked and recorded before any relay.
        let built = w.sweep_all(asset, dest, 0, Vec::new(), FEE_PRIORITY, 1, 0, 0, true).map_err(svc)?;
        if built.is_empty() {
            return Err(BackendError::new("sweep_not_built"));
        }
        for tx in &built {
            check_fee(tx)?;
        }
        // What the inputs of the sweep leave unspent: dust or a locked
        // output (`0` for the exact sweep).
        let spent: u64 = w
            .tracker()
            .outputs()
            .filter(|o| {
                o.asset == asset && built.iter().any(|t| o.key_image.is_some_and(|k| t.spent_key_images.contains(&k)))
            })
            .fold(0u64, |t, o| t.saturating_add(o.amount));
        let rec = SweepRecord {
            v: 1,
            asset: req.asset_type.clone(),
            txs: built
                .iter()
                .map(|t| SweptTx {
                    tx_hash: to_hex(&t.tx_hash.0),
                    blob: to_hex(&t.blob()),
                    amount: t.amount,
                    fee: t.fee,
                })
                .collect(),
            remaining_balance: before.saturating_sub(spent),
        };
        let bytes = serde_json::to_vec(&rec).map_err(|_| BackendError::new("sweep_record_encode"))?;
        write_private_atomic(&record_path, &bytes).map_err(|_| BackendError::new("sweep_record_write"))?;
        for t in &rec.txs {
            let blob = from_hex(&t.blob).map_err(|_| BackendError::new("sweep_record_corrupt"))?;
            self.relay_blob(&blob, &t.tx_hash)?;
        }
        w.store().map_err(svc)?;
        Ok(rec.receipt())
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
        check_quantization_mask(fees.quantization_mask).map_err(dmn)?;
        let base = fees.base_fee(FEE_PRIORITY);
        if base > POLICY_MAX_FEE_PER_BYTE {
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
        // Check, build and record under one process-wide lock.
        let ledger = guard_static(&LOCK_LEDGER);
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
        check_fee(tx)?;
        let tx_hash = to_hex(&tx.tx_hash.0);
        self.record_lock(
            &ledger,
            LockRecord {
                split: split.address.clone(),
                asset: asset.to_owned(),
                amount,
                tx_hash: tx_hash.clone(),
                fee: tx.fee,
            },
        )?;
        Ok(Some(BuiltLock { tx_hash, tx_metadata: tx.blob(), fee: tx.fee }))
    }

    fn relay_lock(&self, _asset: &str, built: &BuiltLock) -> Result<LockReceipt, BackendError> {
        self.ready()?;
        let tx = Transaction::from_bytes(&built.tx_metadata).map_err(|_| BackendError::new("lock_blob_invalid"))?;
        let hash = to_hex(&tx.hash());
        if hash != built.tx_hash.to_ascii_lowercase() {
            return Err(BackendError::new("lock_blob_hash_mismatch"));
        }
        // Relayed before (a resumed swap): either node knows it.
        self.relay_blob(&built.tx_metadata, &hash)
            .map_err(|e| if e.0 == "not_relayed" { BackendError::new("lock_not_relayed") } else { e })?;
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
